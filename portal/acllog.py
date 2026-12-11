"""ACL-logboek: de gateway stuurt per ACL-treffer een syslog-regel; de portal ontvangt die (UDP, standaard poort
5514), haalt bron/doel/poort/uitkomst eruit en toont ze op een eigen pagina.

Instellen: op de pagina 'ACL-logboek' zet de portal Remote Logging van de site op dit adres; welke regels loggen
bepaal je daar ook (blokkeerregels standaard aan, toestaan-regels optioneel). De container moet de UDP-poort
doorgeven (ZimaOS: poort 5514/UDP toevoegen aan de app).
"""
import ipaddress
import os
import re
import socket
import threading
import time

from flask import flash, redirect, render_template, request, url_for

import app as A
import db
import extras as X
from omada import norm_mac

app = A.app
PORT = int(os.environ.get("ACL_SYSLOG_PORT", "5514"))
KEEP_DAYS = 7
STATE = {"listening": False, "error": "", "last": None, "count": 0, "other": 0}

with X._sigdb() as _c:
    _c.executescript("""
    CREATE TABLE IF NOT EXISTS acllog (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, action TEXT, rule TEXT,
        proto TEXT, src TEXT, sport INTEGER, dst TEXT, dport INTEGER, iface TEXT, raw TEXT);
    CREATE INDEX IF NOT EXISTS acllog_ts ON acllog(ts);
    CREATE TABLE IF NOT EXISTS acllog_raw (ts INTEGER, raw TEXT);
    """)

KV = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT|IN|OUT|TYPE)=(\S*)")
IP = re.compile(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b")


ACLKV = re.compile(r"\[ACL\](.*)$")


def _parse_omada(msg):
    """Omada-gateway (ER-serie): '... firewall<5>: [ACL]GATEWAY=..,DESC=..,ACTION=Block,SRC_MAC=..,DST_MAC=..,
    SRC=10.0.50.2,DST=10.0.0.100,PROTO=TCP,Sport=43606,Dport=60128'."""
    m = ACLKV.search(msg)
    if not m:
        return None
    kv = {}
    for part in m.group(1).strip().split(","):
        k, _, v = part.partition("=")
        kv[k.strip().upper()] = v.strip()
    if not (kv.get("SRC") and kv.get("DST")):
        return None
    act = kv.get("ACTION", "").lower()
    def num(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None
    return {"action": "geblokkeerd" if act in ("block", "deny", "drop", "reject") else
                      ("toegestaan" if act in ("permit", "allow", "accept", "pass") else act or "?"),
            "rule": f"#{kv['DESC']}" if kv.get("DESC") else "", "proto": kv.get("PROTO", "").upper(),
            "src": kv["SRC"], "sport": num(kv.get("SPORT")), "dst": kv["DST"], "dport": num(kv.get("DPORT")),
            "iface": kv.get("SRC_MAC", "")}


def parse(msg):
    """Logregel → dict, of None als het geen ACL-treffer lijkt. Ondersteunt de kernel/iptables-vorm
    (SRC= DST= PROTO= SPT= DPT=) en valt anders terug op de eerste twee IP-adressen."""
    om = _parse_omada(msg)
    if om:
        return om
    low = msg.lower()
    if "ap mac=" in low:                    # verkeerslog van een AP (client-log), geen ACL-treffer
        return None
    kv = dict(KV.findall(msg))
    if kv.get("SRC") and kv.get("DST") and not any(w in low for w in (
            "acl", "firewall", "deny", "drop", "block", "reject", "permit", "accept", "allow", "portal:")):
        return None                         # wel adressen, maar niets dat op een ACL-regel wijst
    if not (kv.get("SRC") and kv.get("DST")):
        if "acl" not in low and "firewall" not in low:
            return None
        ips = IP.findall(msg)
        if len(ips) < 2:
            return None
        kv.setdefault("SRC", ips[0])
        kv.setdefault("DST", ips[1])
        m = re.search(r"(tcp|udp|icmp)", low)
        kv.setdefault("PROTO", m.group(1).upper() if m else "")
        ports = re.findall(r"(?:port|:)\s*(\d{1,5})\b", msg)
        if len(ports) >= 2:
            kv.setdefault("SPT", ports[0]); kv.setdefault("DPT", ports[1])
    if any(w in low for w in ("deny", "drop", "block", "reject", "geweigerd")):
        action = "geblokkeerd"
    elif any(w in low for w in ("permit", "accept", "allow", "pass")):
        action = "toegestaan"
    else:
        action = "?"
    rule = ""
    m = re.search(r"(portal: [^\]\[]{1,120}|rule[ _-]?(?:id|index|name)?[=: ]+[\w-]+)", msg, re.I)
    if m:
        rule = m.group(1).strip()
    def num(v):
        try:
            return int(v)
        except (TypeError, ValueError):
            return None
    return {"action": action, "rule": rule, "proto": (kv.get("PROTO") or "").upper(), "src": kv["SRC"],
            "sport": num(kv.get("SPT")), "dst": kv["DST"], "dport": num(kv.get("DPT")), "iface": kv.get("IN", "")}


def _listen():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("0.0.0.0", PORT))
    except OSError as e:
        STATE["error"] = f"Kan UDP-poort {PORT} niet openen: {e}"
        return
    STATE["listening"] = True
    buf, last_flush, last_clean = [], time.time(), 0
    while True:
        s.settimeout(2)
        try:
            data, _addr = s.recvfrom(8192)
            msg = data.decode("utf-8", "replace").strip()
            now = int(time.time())
            STATE["last"] = now
            if "AP MAC=" in msg:                # client-logs van de AP's: niet bewaren
                STATE["other"] += 1
                continue
            p = parse(msg)
            if p:
                STATE["count"] += 1
                buf.append((now, p["action"], p["rule"], p["proto"], p["src"], p["sport"], p["dst"], p["dport"], p["iface"], msg[:600]))
            else:
                STATE["other"] += 1
                buf.append((now, None, None, None, None, None, None, None, None, msg[:600]))
        except socket.timeout:
            pass
        except Exception as e:  # noqa: BLE001
            STATE["error"] = str(e)[:200]
        if buf and (len(buf) >= 50 or time.time() - last_flush > 3):
            try:
                with db._lock, X._sigdb() as c:
                    c.executemany("INSERT INTO acllog (ts, action, rule, proto, src, sport, dst, dport, iface, raw) "
                                  "VALUES (?,?,?,?,?,?,?,?,?,?)", [b for b in buf if b[1] is not None])
                    c.executemany("INSERT INTO acllog_raw VALUES (?,?)", [(b[0], b[9]) for b in buf if b[1] is None])
                    if time.time() - last_clean > 3600:
                        old = int(time.time()) - KEEP_DAYS * 86400
                        c.execute("DELETE FROM acllog WHERE ts < ?", (old,))
                        c.execute("DELETE FROM acllog_raw WHERE ts < ?", (int(time.time()) - 86400,))
                        last_clean = time.time()
            except Exception as e:  # noqa: BLE001
                STATE["error"] = f"Opslaan mislukt: {e}"[:200]
            buf, last_flush = [], time.time()


if os.environ.get("PORTAL_NO_SYNC") != "1":
    threading.Thread(target=_listen, name="acllog", daemon=True).start()


def _remote():
    sid = A.cfg()["site"]
    try:
        r = X.OMADA.call("GET", f"/v1/{{cid}}/sites/{sid}/remote-logging")
        return (r or {}).get("remoteLog", r) or {}
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)[:160]}


def _names():
    """IP → naam/VLAN, voor leesbare regels."""
    out = {}
    try:
        inv = db.devices()
        live = {norm_mac(c["mac"]): c for c in X.clients()}
        for mac, d in inv.items():
            ip = (live.get(mac) or {}).get("ip") or d.get("ip")
            if ip:
                out[ip] = X.dev_name(mac, live.get(mac), inv)
        for n in X.OMADA.networks(A.cfg()["site"]):
            gw = n["subnet"].split("/")[0]
            out.setdefault(gw, f"gateway ({n['name']})")
    except Exception:  # noqa: BLE001
        pass
    return out


def _macnames():
    try:
        inv = db.devices()
        live = {norm_mac(c["mac"]): c for c in X.clients()}
        return {m: X.dev_name(m, live.get(m), inv) for m in inv}
    except Exception:  # noqa: BLE001
        return {}


def _ipmacs():
    """IP → MAC van bekende apparaten (live eerst, anders het laatst bekende IP uit de inventaris)."""
    out = {}
    try:
        inv = db.devices()
        for mac, d in inv.items():
            if d.get("ip"):
                out[d["ip"]] = mac
        for c in X.clients():
            if c.get("ip"):
                out[c["ip"]] = norm_mac(c["mac"])
    except Exception:  # noqa: BLE001
        pass
    return out


def _make_rule(f, c):
    """Regel maken vanuit een logregel: wordt een uitzondering op de ACL-pagina (nog niet toegepast)."""
    a = X._load_acl()
    sid = c["site"]
    nets_ = X.OMADA.networks(sid)
    inv = db.devices()
    notes = []

    def net_of(ip):
        n = X._client_net(ip or "", nets_)
        if not n:
            raise X.OmadaError(f"{ip} hoort bij geen VLAN van deze site")
        return n

    def dev(mac, ip, side):
        try:
            mac = norm_mac(mac or "")
        except ValueError:
            mac = ""
        if not mac or mac not in inv:
            raise X.OmadaError(f"Apparaat met {ip} is niet bekend in de portal; kies bij {'Van' if side == 'src' else 'Naar'} het hele VLAN")
        fixed, how = X._ensure_fixed_ip(sid, mac, nets_)
        notes.append(f"{'bron' if side == 'src' else 'doel'} {fixed} ({how})")
        return {"kind": "device", "val": mac, "ip": fixed, "name": inv[mac].get("name") or mac}

    sip, dip = f.get("src", ""), f.get("dst", "")
    if f.get("src_mode") == "vlan":
        n = net_of(sip)
        s_ = {"kind": "vlan", "val": n["vlan"], "ip": None, "name": f"VLAN {n['name']}", "net": n}
    else:
        s_ = dev(f.get("src_mac"), sip, "src")
    dm = f.get("dst_mode", "dev")
    if dm in ("ip", "inet"):
        d = {"dst_kind": dm, "dst": dip if dm == "ip" else "internet", "dst_name": "internet" if dm == "inet" else dip}
        if dm == "ip":
            d["dst_ip"] = dip
        fields = {k: v for k, v in X._ex_fields(s_, {"kind": "vlan", "val": 0, "ip": None, "name": "", "net": {"name": ""}}).items()
                  if k.startswith("src")}
        fields.update(d)
    else:
        if dm == "vlan":
            n = net_of(dip)
            d_ = {"kind": "vlan", "val": n["vlan"], "ip": None, "name": f"VLAN {n['name']}", "net": n}
        else:
            d_ = dev(f.get("dst_mac"), dip, "dst")
        if X._ex_same(s_, d_, nets_):
            raise X.OmadaError("Bron en doel zitten in hetzelfde VLAN; dat verkeer gaat niet langs de gateway")
        fields = X._ex_fields(s_, d_)
    proto = f.get("proto") if f.get("proto") in X.PROTO else "all"
    ports = X._check_ports(proto, f.get("ports", "")) if proto in ("tcp", "udp", "tcpudp") else ""
    x = {"id": int(time.time() * 1000), **fields, "proto": proto, "ports": ports,
         "note": (f.get("note") or "uit het ACL-logboek")[:200], "retour": False,
         "log": f.get("log") == "1", "policy": "block" if f.get("policy") == "block" else "allow"}
    a["exceptions"].append(x)
    X._save_acl(a)
    db.log(None, "acl", f"Regel gemaakt vanuit het ACL-logboek: {'blokkeren' if x['policy'] == 'block' else 'toestaan'} "
                        f"{X._ex_label(x)}", "portal")
    return x, notes


def _vlan_of(ip, nets_):
    try:
        n = X._client_net(ip, nets_)
        return n["name"] if n else ("internet" if not ipaddress.ip_address(ip).is_private else "")
    except ValueError:
        return ""


@app.route("/acl-log", methods=["GET", "POST"])
@A.login_required
def acllog_page():
    c = A.cfg()
    if request.method == "POST":
        f = request.form
        act = f.get("action")
        if act == "settings":
            X.cfg_set(acllog_block=f.get("block") == "1", acllog_allow=f.get("allow") == "1",
                      acllog_host=(f.get("host") or "").strip())
            flash("Opgeslagen. Welke regels loggen geldt vanaf de volgende keer Toepassen op de ACL-pagina.", "ok")
        elif act == "remote":
            host = (c.get("acllog_host") or "").strip() or "10.0.0.2"
            try:
                X.OMADA.call("PATCH", f"/v1/{{cid}}/sites/{c['site']}/remote-logging",
                             json={"remoteLog": {"enable": True, "host": host, "port": PORT,
                                                 "moreClientLog": False}})   # geen verkeerslog per client van de AP's
                db.log(None, "acl", f"Remote logging van de site gezet op {host}:{PORT} (ACL-logboek)", "portal")
                flash(f"Remote logging van de site staat nu op {host}:{PORT}.", "ok")
            except Exception as e:  # noqa: BLE001
                flash(f"Remote logging instellen mislukt: {e}", "err")
        elif act == "mk":
            try:
                x, notes = _make_rule(f, c)
                flash(f"Regel klaargezet: {'blokkeren' if x['policy'] == 'block' else 'toestaan'} {X._ex_label(x)}"
                      f"{' — ' + '; '.join(notes) if notes else ''}. Nog niet op de gateway: klik op de ACL-pagina op "
                      "Toepassen.", "ok")
            except Exception as e:  # noqa: BLE001
                flash(f"Regel maken mislukt: {e}", "err")
            return redirect(request.referrer or url_for("acllog_page"))
        elif act == "clear":
            with db._lock, X._sigdb() as conn:
                conn.execute("DELETE FROM acllog")
                conn.execute("DELETE FROM acllog_raw")
            flash("ACL-logboek leeggemaakt", "ok")
        return redirect(url_for("acllog_page"))
    q = (request.args.get("q") or "").strip()
    res = request.args.get("res", "")
    hours = int(request.args.get("h", "24") or 24)
    since = int(time.time()) - hours * 3600
    names = _names()
    nets_ = X.OMADA.networks(c["site"]) if c.get("site") else []
    sql, args = "SELECT * FROM acllog WHERE ts > ?", [since]
    if res in ("toegestaan", "geblokkeerd"):
        sql += " AND action = ?"; args.append(res)
    with X._sigdb() as conn:
        rows = [dict(r) for r in conn.execute(sql + " ORDER BY id DESC LIMIT 3000", args)]
        raw = [dict(r) for r in conn.execute("SELECT * FROM acllog_raw ORDER BY ts DESC LIMIT 5")]
    macname = _macnames()
    ipmac = _ipmacs()
    try:
        import acl2
        rules_, groups_ = X._acl_osg(), X._groups()
    except Exception:  # noqa: BLE001
        acl2 = rules_ = groups_ = None
    cache = {}
    for r in rows:
        r["src_name"] = macname.get((r.get("iface") or "").upper().replace(":", "-")) or names.get(r["src"], "")
        r["dst_name"] = names.get(r["dst"], "")
        if acl2 and r.get("src") and r.get("dst"):          # welke regel dit was: zelf uitrekenen
            k = (r["src"], r["dst"], r["proto"], r["dport"])
            k = k + (r["action"],)
            if k not in cache:
                try:
                    pol = 0 if r["action"] == "geblokkeerd" else 1 if r["action"] == "toegestaan" else None
                    proto_ = (r["proto"] or "").lower()
                    _res, rule, _n = acl2.check(r["src"], r["dst"], proto_, r["dport"], rules_, nets_, groups_,
                                                policy=pol, any_state=True)
                    name = (rule or {}).get("description", "")
                    if rule and pol == 0:
                        new_res, _r2, _n2 = acl2.check(r["src"], r["dst"], proto_, r["dport"], rules_, nets_, groups_)
                        if new_res in ("toegestaan", "zelfde VLAN"):
                            # een nieuwe verbinding zou mogen: dit is antwoord- of nakomend verkeer buiten een
                            # bekende verbinding (status 'ongeldig'), vaak na een time-out of een herstart
                            name += (" · klopt niet met de huidige regels: de gateway draaide toen nog oude regels "
                                     "(bezig met configureren) of het was een los antwoord buiten een verbinding")
                    cache[k] = name
                except Exception:  # noqa: BLE001
                    cache[k] = ""
            r["rule"] = cache[k] or r["rule"]
        r["src_vlan"], r["dst_vlan"] = _vlan_of(r["src"] or "", nets_), _vlan_of(r["dst"] or "", nets_)
        try:
            sm = norm_mac(r.get("iface") or "")
        except ValueError:
            sm = ""
        r["src_mac"] = sm if sm in macname else ipmac.get(r["src"], "")
        r["dst_mac"] = ipmac.get(r["dst"], "")
        r["wan"] = not (r["src_vlan"] and r["dst_vlan"]) or "internet" in (r["src_vlan"], r["dst_vlan"])
    if q:
        ql = q.lower()
        rows = [r for r in rows if any(ql in str(r.get(k) or "").lower()
                                       for k in ("src", "dst", "src_name", "dst_name", "rule", "src_vlan", "dst_vlan", "dport"))]
    top = {}
    for r in rows:
        if r["action"] == "geblokkeerd":
            k = (r["src"], r["src_name"], r["dst"], r["dst_name"], r["proto"], r["dport"])
            top[k] = top.get(k, 0) + 1
    top = sorted(top.items(), key=lambda kv: -kv[1])[:10]
    cnt = {"toegestaan": sum(r["action"] == "toegestaan" for r in rows),
           "geblokkeerd": sum(r["action"] == "geblokkeerd" for r in rows)}
    lan = [r for r in rows if not r["wan"]]
    wan = [r for r in rows if r["wan"]]
    return render_template("acllog.html", lan=lan[:300], wan=wan[:300], nlan=len(lan), nwan=len(wan), total=len(rows), top=top, cnt=cnt, q=q, res=res, hours=hours,
                           state=STATE, port=PORT, remote=_remote(), raw=raw,
                           block=c.get("acllog_block", True), allow=c.get("acllog_allow", False),
                           host=c.get("acllog_host") or "10.0.0.2", proto=X.PROTO)
