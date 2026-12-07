"""Actieve controles tijdens de scan (met toestemming): ping naar netwerkapparatuur en de gateways van
alle locaties (via SD-WAN/VPN), en het TLS-certificaat van diensten die via een port forward open staan.
Geen poortscans: alleen adressen en poorten die al uit Omada bekend zijn."""
import datetime as dt
import ipaddress
import os
import socket
import ssl
import tempfile
from concurrent.futures import ThreadPoolExecutor

from collector import ping

TLS_PORTS = {443, 8443, 8043, 9443, 11443, 4443, 10443, 2083, 2087}


def targets(snap):
    """{ip: {name, site, kind}} – infra van alle sites + SD-WAN-adressen."""
    out = {}
    for s in snap["sites"]:
        for d in s["devices"]:
            if d.get("ip") and d.get("online", True):
                out[d["ip"]] = {"name": d["name"], "site": s["id"], "kind": d["type"], "mac": d["mac"]}
    for t in snap.get("tunnels") or []:
        for m in t.get("members") or []:
            ip = m.get("sdwan_ip")
            if ip:
                out.setdefault(ip, {"name": f"{m.get('name') or 'gateway'} (SD-WAN)", "site": m["site"], "kind": "sdwan"})
    return out


def run_pings(snap, count=5):
    tg = targets(snap)
    with ThreadPoolExecutor(max_workers=16) as ex:
        res = dict(zip(tg, ex.map(lambda ip: ping(ip, count=count, timeout=1, interval=0.3), tg)))
    return {ip: {**tg[ip], **{k: v for k, v in r.items() if k != "host"}} for ip, r in res.items()}


def _cert(ip, port, timeout=4):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((ip, port), timeout=timeout) as sock, ctx.wrap_socket(sock) as tls:
            der = tls.getpeercert(binary_form=True)
    except (OSError, ssl.SSLError) as e:
        return {"error": type(e).__name__}
    if not der:
        return {"error": "geen certificaat"}
    fd, path = tempfile.mkstemp(suffix=".pem")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(ssl.DER_cert_to_PEM_cert(der))
        info = ssl._ssl._test_decode_cert(path)  # noqa: SLF001 – CPython, geen extra pakket nodig
    except Exception as e:
        return {"error": repr(e)}
    finally:
        os.unlink(path)
    end = dt.datetime.strptime(info["notAfter"], "%b %d %H:%M:%S %Y %Z")
    subj = dict(x[0] for x in info.get("subject", ()))
    iss = dict(x[0] for x in info.get("issuer", ()))
    sans = [v for k, v in info.get("subjectAltName", ()) if k == "DNS"]
    return {"subject": subj.get("commonName") or (sans[0] if sans else None), "issuer": iss.get("organizationName") or iss.get("commonName"),
            "names": sans[:6], "not_after": int(end.replace(tzinfo=dt.timezone.utc).timestamp()),
            "days": (end - dt.datetime.utcnow()).days, "self_signed": subj == iss}


def _port(v):
    try:
        return int(str(v).split("-")[0].split(",")[0])
    except (ValueError, TypeError):
        return None


def certs(chains):
    """TLS-certificaat per (ip, poort) van de ketens die naar een LAN-dienst wijzen."""
    want = {}
    for c in chains:
        t = c.get("target") or {}
        ip, port = t.get("ip"), _port(t.get("port"))
        try:
            if not ip or not port or not ipaddress.ip_address(ip).is_private:
                continue
        except ValueError:
            continue
        if port in TLS_PORTS or _port(c.get("entry_port")) == 443:
            want[(ip, port)] = None
    with ThreadPoolExecutor(max_workers=8) as ex:
        res = dict(zip(want, ex.map(lambda k: _cert(*k), want)))
    for c in chains:
        t = c.get("target") or {}
        k = (t.get("ip"), _port(t.get("port")))
        if k in res:
            c["cert"] = res[k]
