"""Netwerkgezondheid, meldingen via Homey en het weekrapport.

- Elke 5 minuten: internetkwaliteit (verbindingstijd, DNS, HTTP), WAN-status van de gateway en bereikbaarheid
  van de andere sites (SD-WAN). Eens per 3 uur een korte snelheidsmeting (10 MB).
- Elke 6 uur: firmware-overzicht uit Omada.
- Meldingen via Homey (tijdlijn/push): onbekend apparaat, kritiek apparaat offline, internet of een site weg,
  firmware-update beschikbaar. Homey-adres en -sleutel: instelling in de portal, anders HOMEY_URL/HOMEY_TOKEN,
  anders de Homey-koppeling van NetMap.
"""
import json
import os
import socket
import ssl
import threading
import time
import urllib.request

from flask import flash, jsonify, redirect, render_template, request, url_for

import app as A
import db
import extras as X
from omada import norm_mac

app = A.app
NOTIFY_KINDS = {"nieuw": "Onbekend apparaat verbonden", "offline": "Kritiek apparaat offline",
                "wan": "Internet of SD-WAN weg", "firmware": "Firmware-update beschikbaar"}
STATE = {"wan": None, "sites": {}, "firmware": [], "fw_ts": 0, "last": None, "speed_ts": 0}

with X._sigdb() as _c:
    _c.executescript("""
    CREATE TABLE IF NOT EXISTS health (ts INTEGER PRIMARY KEY, tcp_ms REAL, dns_ms REAL, http_ms REAL, ok INTEGER,
                                       mbps REAL, wan TEXT, sites TEXT);
    """)


# ---------------------------------------------------------------- metingen
def _ms(fn):
    t = time.perf_counter()
    try:
        fn()
        return round((time.perf_counter() - t) * 1000, 1)
    except Exception:  # noqa: BLE001
        return None


def _tcp(host, port, timeout=4):
    socket.create_connection((host, port), timeout=timeout).close()


DNS_NAMES = ("www.google.com", "www.cloudflare.com", "www.nu.nl", "www.microsoft.com", "www.wikipedia.org")


def _dns():
    socket.getaddrinfo(DNS_NAMES[int(time.time() // 300) % len(DNS_NAMES)], 443)


def _http():
    ctx = ssl.create_default_context()
    urllib.request.urlopen("https://www.google.com/generate_204", timeout=8, context=ctx).read()


def _speed():
    t = time.perf_counter()
    req = urllib.request.Request("https://speed.cloudflare.com/__down?bytes=10000000", headers={"User-Agent": "curl/8.5"})
    n = len(urllib.request.urlopen(req, timeout=40).read())
    return round(n * 8 / (time.perf_counter() - t) / 1e6, 1)


def _reachable(ip):
    """Een site is bereikbaar als de gateway antwoordt, ook met 'geweigerd' (dan is de host er wel)."""
    for port in (443, 80, 22, 53):
        try:
            _tcp(ip, port, 3)
            return True
        except ConnectionRefusedError:
            return True
        except OSError:
            continue
    return False


def sites():
    """Andere sites: uit de Omada-groepen 'SDWAN - Controller <naam>' (eerste adres = gateway), of instelling."""
    conf = (A.cfg().get("health_sites") or "").strip()
    out = []
    if conf:
        for ln in conf.splitlines():
            if "=" in ln:
                n, ip = ln.split("=", 1)
                out.append({"name": n.strip(), "ip": ip.strip()})
        return out
    try:
        for g in X._groups():
            nm = str(g.get("name", ""))
            if nm.lower().startswith("sdwan - controller") and g.get("ipList"):
                out.append({"name": nm[len("sdwan - controller"):].strip() or nm, "ip": g["ipList"][0]["ip"]})
    except Exception:  # noqa: BLE001
        pass
    return out


def _wan():
    sid = A.cfg()["site"]
    mac = X.OMADA.gateway_mac(sid)
    res = X.OMADA.call("GET", f"/v1/{{cid}}/sites/{sid}/gateways/{mac}/wan-status")
    ports = res if isinstance(res, list) else (res or {}).get("data") or (res or {}).get("wanPortStatus") or []
    out = []
    for p in ports if isinstance(ports, list) else []:
        out.append({"name": p.get("name") or p.get("portName") or f"WAN {p.get('port', '')}",
                    "up": bool(p.get("internetState", p.get("status", 0)) in (1, True) or p.get("linkStatus") == 1),
                    "ip": p.get("ip") or p.get("wanIp") or "", "isp": p.get("ispName") or p.get("isp") or "",
                    "speed": {1: "10 Mbit/s", 2: "100 Mbit/s", 3: "1 Gbit/s", 4: "2,5 Gbit/s", 5: "10 Gbit/s"}.get(p.get("speed"), ""),
                    "latency": p.get("latency"), "loss": p.get("loss"),
                    "dns": (p.get("wanPortIpv4Config") or {}).get("priDns", "")})
    return out


def _firmware():
    res = X.OMADA.call("GET", "/v1/{cid}/grid/devices/upgradeable", params={"page": 1, "pageSize": 200})
    rows = (res or {}).get("data", []) if isinstance(res, dict) else res or []
    return [{"name": r.get("name"), "model": r.get("model"), "type": r.get("type"), "version": r.get("version"),
             "need": bool(r.get("needUpgrade")), "mac": r.get("mac")} for r in rows]


def sample():
    now = int(time.time())
    tcp = _ms(lambda: _tcp("1.1.1.1", 443))
    dns = _ms(_dns)
    http = _ms(_http)
    ok = int(tcp is not None and http is not None)
    mbps = None
    if ok and now - STATE["speed_ts"] > 3 * 3600:
        try:
            mbps = _speed()
            STATE["speed_ts"] = now
        except Exception as e:  # noqa: BLE001
            STATE["speed_err"] = str(e)[:160]
    try:
        wan = _wan()
    except Exception as e:  # noqa: BLE001
        wan = [{"name": "WAN", "up": None, "error": str(e)[:160]}]
    site_st = {s["name"]: _reachable(s["ip"]) for s in sites()}
    _transitions(ok, wan, site_st)
    STATE.update(wan=wan, sites=site_st, last=now)
    with db._lock, X._sigdb() as c:
        c.execute("INSERT OR REPLACE INTO health VALUES (?,?,?,?,?,?,?,?)",
                  (now, tcp, dns, http, ok, mbps, json.dumps([{k: w.get(k) for k in ("name", "up")} for w in wan]),
                   json.dumps(site_st)))
        c.execute("DELETE FROM health WHERE ts < ?", (now - 31 * 86400,))
    if now - STATE["fw_ts"] > 6 * 3600:
        try:
            fw = _firmware()
            new = [f for f in fw if f["need"] and not any(o["mac"] == f["mac"] and o["need"] for o in STATE["firmware"])]
            STATE.update(firmware=fw, fw_ts=now)
            for f in new:
                notify("firmware", f"Firmware-update beschikbaar voor {f['name']} ({f['model']}, nu {f['version']})")
        except Exception:  # noqa: BLE001
            pass


_down = {"internet": 0}


def _transitions(ok, wan, site_st):
    """Melding na twee mislukte metingen op rij (10 minuten), en een 'weer terug' als het herstelt."""
    def chk(key, up, what):
        prev = _down.get(key, 0)
        if up:
            if prev >= 2:
                notify("wan", f"{what} is weer bereikbaar")
                db.log(None, "wan", f"{what} weer bereikbaar", "gezondheid")
            _down[key] = 0
        else:
            _down[key] = prev + 1
            if _down[key] == 2:
                notify("wan", f"{what} is niet bereikbaar (al 10 minuten)")
                db.log(None, "wan", f"{what} niet bereikbaar", "gezondheid")
    chk("internet", ok, "Internet")
    for name, up in site_st.items():
        chk("site:" + name, up, f"Site {name} (SD-WAN)")


# ---------------------------------------------------------------- Homey-meldingen
def _homey():
    c = A.cfg()
    url, tok = c.get("homey_url") or os.environ.get("HOMEY_URL", ""), c.get("homey_token") or os.environ.get("HOMEY_TOKEN", "")
    if not (url and tok):
        try:
            nm = json.load(open(os.path.join(os.environ.get("DATA_DIR", "/data"), "netmap", "settings.json")))
            h = (nm.get("connections") or {}).get("homey") or {}
            url, tok = url or h.get("url", ""), tok or h.get("token", "")
        except Exception:  # noqa: BLE001
            pass
    url = (url or "").strip().strip("\"'")
    if url and "://" not in url:
        url = "http://" + url
    return url.rstrip("/"), (tok or "").strip().strip("\"'")


HOMEY_VAR = os.environ.get("HOMEY_VAR", "Netwerkmelding")
_VAR_ID = {}


def _homey_req(url, tok, method, path, body=None):
    req = urllib.request.Request(url + path, method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read() or b"null")


def _homey_var(url, tok):
    """Id van de tekst-variabele HOMEY_VAR in Homey Logic; maakt hem aan als hij er nog niet is."""
    if _VAR_ID.get(url):
        return _VAR_ID[url]
    vs = _homey_req(url, tok, "GET", "/api/manager/logic/variable") or {}
    v = next((x for x in vs.values() if x.get("name") == HOMEY_VAR and x.get("type") == "string"), None)
    if not v:
        v = _homey_req(url, tok, "POST", "/api/manager/logic/variable",
                       {"name": HOMEY_VAR, "type": "string", "value": ""})
    _VAR_ID[url] = v["id"]
    return v["id"]


def notify(kind, text, force=False):
    c = A.cfg()
    if not force and kind not in (c.get("notify_kinds") or list(NOTIFY_KINDS)):
        return False, "uit"
    url, tok = _homey()
    if not (url and tok):
        return False, "geen Homey-adres of -sleutel"
    # De Homey Web API kan zelf geen meldingen maken; de portal vult daarom de Logic-variabele
    # HOMEY_VAR (tekst) en de Homey-Flow "Als <variabele> verandert" stuurt de melding/push door.
    # Tijd vooraan, zodat twee gelijke meldingen na elkaar de Flow toch allebei starten.
    try:
        vid = _homey_var(url, tok)
        _homey_req(url, tok, "PUT", f"/api/manager/logic/variable/{vid}",
                   {"value": f"{time.strftime('%H:%M')} Netwerk: {text}"})
        return True, "verstuurd"
    except Exception as e:  # noqa: BLE001
        msg = str(e)
        if "403" in msg or "401" in msg:
            msg += " — de API-sleutel heeft het recht 'Logic' (homey.logic) nodig"
        try:
            db.log(None, "fout", f"Homey-melding mislukt: {msg[:200]}", "gezondheid")
        except Exception:  # noqa: BLE001
            pass
        return False, msg


def _events_tick():
    """Nieuwe gebeurtenissen uit het logboek doorsturen naar Homey."""
    c = A.cfg()
    last = c.get("notify_last_id")
    with X._sigdb() as conn:
        if last is None:
            r = conn.execute("SELECT MAX(id) FROM events").fetchone()
            X.cfg_set(notify_last_id=r[0] or 0)
            return
        rows = conn.execute("SELECT id, kind, detail FROM events WHERE id > ? AND kind IN ('nieuw','offline') ORDER BY id",
                            (last,)).fetchall()
        mx = conn.execute("SELECT MAX(id) FROM events").fetchone()[0] or last
    for r in rows[:10]:
        notify(r["kind"], r["detail"])
    X.cfg_set(notify_last_id=mx)


def _loop():
    time.sleep(60)
    n = 0
    while True:
        try:
            if A.cfg().get("site"):
                _events_tick()
                if n % 5 == 0:
                    sample()
        except Exception as e:  # noqa: BLE001
            if n % 60 == 0:
                try:
                    db.log(None, "fout", f"Gezondheid: {e}", "gezondheid")
                except Exception:  # noqa: BLE001
                    pass
        n += 1
        time.sleep(60)


if os.environ.get("PORTAL_NO_SYNC") != "1":
    threading.Thread(target=_loop, name="gezondheid", daemon=True).start()


# ---------------------------------------------------------------- pagina's
def history(hours=168):
    since = int(time.time()) - hours * 3600
    with X._sigdb() as c:
        rows = [dict(r) for r in c.execute("SELECT * FROM health WHERE ts > ? ORDER BY ts", (since,))]
    return rows


def _avg(xs):
    xs = [x for x in xs if x is not None]
    return round(sum(xs) / len(xs), 1) if xs else None


@app.route("/gezondheid", methods=["GET", "POST"])
@A.login_required
def health_page():
    if request.method == "POST":
        f = request.form
        if f.get("action") == "notify":
            X.cfg_set(notify_kinds=[k for k in NOTIFY_KINDS if f.get("k_" + k)],
                      health_sites=f.get("sites", "").strip())
            if f.get("homey_url") is not None:
                X.cfg_set(homey_url=f.get("homey_url", "").strip())
            if f.get("homey_token"):
                X.cfg_set(homey_token=f.get("homey_token").strip())
            flash("Instellingen opgeslagen", "ok")
        elif f.get("action") == "test":
            ok, msg = notify("test", "testmelding van de wifi-portal", force=True)
            flash(f"Testmelding: {msg}", "ok" if ok else "err")
        elif f.get("action") == "measure":
            try:
                STATE["speed_ts"] = 0
                sample()
                flash("Nieuwe meting gedaan", "ok")
            except Exception as e:  # noqa: BLE001
                flash(f"Meting mislukt: {e}", "err")
        return redirect(url_for("health_page"))
    rows = history(168)
    day = [r for r in rows if r["ts"] > time.time() - 86400]
    speeds = [r for r in rows if r.get("mbps")]
    summ = {"tcp": _avg([r["tcp_ms"] for r in day]), "dns": _avg([r["dns_ms"] for r in day]),
            "http": _avg([r["http_ms"] for r in day]),
            "up": round(100 * sum(r["ok"] for r in rows) / len(rows), 2) if rows else None,
            "mbps": speeds[-1]["mbps"] if speeds else None, "mbps_ts": speeds[-1]["ts"] if speeds else None}
    url, tok = _homey()
    c = A.cfg()
    return render_template("health.html", rows=rows, summ=summ, state=STATE, sites=sites(),
                           kinds=NOTIFY_KINDS, on=c.get("notify_kinds") or list(NOTIFY_KINDS), homey_url=url,
                           homey_set=bool(tok), homey_own=bool(c.get("homey_token")), sites_conf=c.get("health_sites", ""),
                           data=json.dumps([[r["ts"], r["tcp_ms"], r["dns_ms"], r["http_ms"], r["mbps"]] for r in rows]))


@app.route("/rapport")
@A.login_required
def report_page():
    now = time.time()
    since = int(now - 7 * 86400)
    inv = db.devices()
    with X._sigdb() as c:
        ev = [dict(r) for r in c.execute("SELECT * FROM events WHERE ts > ? ORDER BY ts DESC", (since,))]
    by = {}
    for e in ev:
        by.setdefault(e["kind"], []).append(e)
    new = sorted((d for d in inv.values() if (d.get("first_seen") or 0) > since), key=lambda d: -(d.get("first_seen") or 0))
    rows = history(168)
    weak = []
    try:
        import dashboard
        act = {norm_mac(x["mac"]): x for x in X.clients()}
        weak, _thr = dashboard._weak(act, inv)
    except Exception:  # noqa: BLE001
        pass
    q = {"up": round(100 * sum(r["ok"] for r in rows) / len(rows), 2) if rows else None,
         "tcp": _avg([r["tcp_ms"] for r in rows]), "dns": _avg([r["dns_ms"] for r in rows]),
         "mbps": _avg([r["mbps"] for r in rows]), "n": len(rows)}
    outages = [e for e in by.get("wan", [])]
    return render_template("report.html", since=since, new=new, by=by, weak=weak, q=q, outages=outages,
                           fw=STATE["firmware"], dev_name=lambda m: X.dev_name(m, None, inv) if m else "")
