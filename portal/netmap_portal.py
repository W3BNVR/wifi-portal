"""NetMap in de wifi-portal.

- /netmap/…        doorgeefluik (proxy) naar de netmap-container: de kaart draait zo binnen de portal,
                   achter de portal-login (één keer inloggen) en zonder dat poort 8102 open hoeft.
- /nm/kaart        de kaart in de portal-opmaak
- /nm/scans        status, 'nu synchroniseren' en de momentopnames
- /nm/instellingen planning, scanopties, eigen namen, verborgen apparaten, uplinks, externe locaties, poortkoppelingen
- /nm/koppelingen  Omada, Homey, MQTT, Docker (+ adres/wachtwoord van netmap zelf) met verbindingstest

Alle instellingen worden in netmap zelf bewaard (settings.json); de portal leest en schrijft ze via de netmap-API.
Geheimen (secret, token, wachtwoord) komen nooit terug naar de browser.
"""
import json
import os
import re
import time
from urllib.parse import urlparse

import requests
from flask import Response, abort, flash, jsonify, redirect, render_template, request, session, url_for

import app as A
import extras as X

app = A.app
DEFAULT_URL = os.environ.get("NETMAP_URL", "http://10.0.0.2:8102")
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding",
       "upgrade", "content-encoding", "content-length", "www-authenticate"}
DAYS = [("ma", "maandag"), ("di", "dinsdag"), ("wo", "woensdag"), ("do", "donderdag"), ("vr", "vrijdag"),
        ("za", "zaterdag"), ("zo", "zondag")]
GROUPS = [  # (groep, titel, uitleg, [(veld, label, soort, hint)])
    ("omada", "Omada-controller", "Open API-app (client credentials). Voor SD-WAN moet de app de rol Administrator met alle sites hebben.",
     [("url", "Controller-URL", "url", "https://10.0.0.2:8443"), ("client_id", "Client ID", "text", ""),
      ("client_secret", "Client secret", "secret", "")]),
    ("homey", "Homey (Zigbee, Thread, Matter)", "Adres van de Homey Pro en een API-sleutel met leesrechten.",
     [("url", "Homey-URL", "url", "http://10.0.50.2"), ("token", "API-sleutel", "secret", "")]),
    ("mqtt", "MQTT-broker", "Een eigen alleen-lezen account; netmap luistert alleen mee, publiceert nooit.",
     [("host", "Host", "text", "10.0.50.2"), ("port", "Poort", "number", "1883"), ("user", "Gebruiker", "text", ""),
      ("password", "Wachtwoord", "secret", ""), ("seconds", "Meeluisteren (seconden)", "number", "10")]),
    ("docker", "Docker (NAS1)", "Alleen-lezen socket-proxy; containers, netwerken en live verbindingen via /proc.",
     [("api", "Docker-API (proxy)", "url", "http://netmap-docker-proxy:2375"), ("host_ip", "IP van de Docker-host", "text", "10.0.0.2"),
      ("host_name", "Naam van de Docker-host", "text", "NAS1"), ("samples", "Metingen van live verbindingen", "number", "4"),
      ("proc", "Pad naar /proc van de host", "text", "/host/proc")]),
]
SCAN_FIELDS = [("offline_days", "Offline apparaten tonen tot", "number", "30", "dagen"),
               ("keep_snapshots", "Momentopnames bewaren", "number", "52", "stuks"),
               ("wifiportal_db", "Database van de wifi-portal (voor namen en ACL)", "text", "/wifiportal/portal.db", "")]
MAC_RE = re.compile(r"([0-9A-Fa-f]{2}[-:]?){5}[0-9A-Fa-f]{2}")


# ------------------------------------------------------------------ verbinding met netmap
def conf():
    return {"url": (X.cfg_get("netmap_url", "") or DEFAULT_URL).rstrip("/"), "password": X.cfg_get("netmap_password", "")}


def nm(method, path, timeout=20, **kw):
    c = conf()
    return requests.request(method, c["url"] + path, auth=("netmap", c["password"]) if c["password"] else None,
                            timeout=timeout, **kw)


def nm_json(method, path, **kw):
    try:
        r = nm(method, path, **kw)
    except requests.RequestException as e:
        raise RuntimeError(f"NetMap niet bereikbaar op {conf()['url']} ({type(e).__name__})")
    if r.status_code == 401:
        raise RuntimeError("NetMap vraagt om een wachtwoord; vul het in bij NetMap → Koppelingen")
    try:
        j = r.json()
    except ValueError:
        raise RuntimeError(f"Onverwacht antwoord van NetMap (HTTP {r.status_code})")
    if r.status_code >= 400:
        raise RuntimeError(j.get("msg") or j.get("error") or f"HTTP {r.status_code}")
    return j


def _same_origin():
    src = request.headers.get("Origin") or request.headers.get("Referer") or ""
    return bool(src) and urlparse(src).netloc == request.host


def norm_mac(m):
    h = re.sub(r"[^0-9a-fA-F]", "", m or "")
    return "-".join(h[i:i + 2] for i in range(0, 12, 2)).upper() if len(h) == 12 else (m or "").strip()


# ------------------------------------------------------------------ proxy
@app.route("/netmap/", defaults={"path": ""}, methods=["GET", "POST", "PUT"])
@app.route("/netmap/<path:path>", methods=["GET", "POST", "PUT"])
def netmap_proxy(path):
    if not session.get("ok"):
        if request.method == "GET" and not path.startswith(("api/", "static/")):
            return redirect(url_for("login", next=request.path))
        return jsonify(error="niet ingelogd"), 401
    if request.method != "GET" and not _same_origin():
        abort(403)
    if path == "healthz" or ".." in path:
        abort(404)
    hdr = {k: v for k, v in request.headers.items() if k.lower() in ("content-type", "accept")}
    try:
        r = nm(request.method, "/" + path, params=request.args, data=request.get_data(), headers=hdr,
               timeout=120 if path.startswith("api/") else 30)
    except requests.RequestException:
        if path.startswith("api/"):
            return jsonify(error="NetMap niet bereikbaar", msg="NetMap niet bereikbaar"), 502
        return render_template("error.html", error=f"NetMap is niet bereikbaar op {conf()['url']}. "
                                                   "Controleer het adres bij NetMap → Koppelingen."), 502
    resp = Response(r.content, r.status_code, [(k, v) for k, v in r.headers.items() if k.lower() not in HOP])
    resp.headers["Cache-Control"] = "no-store" if path.startswith("api/") or not path else "max-age=300"
    return resp


# ------------------------------------------------------------------ pagina's
@app.get("/nm/kaart")
@A.login_required
def nm_map():
    st, err = None, None
    try:
        st = nm_json("GET", "/api/status", timeout=8)
    except RuntimeError as e:
        err = str(e)
    return render_template("netmap_map.html", st=st, err=err)


@app.route("/nm/scans", methods=["GET", "POST"])
@A.login_required
def nm_scans():
    if request.method == "POST":
        try:
            nm_json("POST", "/api/sync")
            flash("Scan gestart. Dit duurt meestal één tot een paar minuten.", "ok")
        except RuntimeError as e:
            flash(f"Scan niet gestart: {e}", "err")
        return redirect(url_for("nm_scans"))
    st, snaps, err = None, [], None
    try:
        st = nm_json("GET", "/api/status", timeout=8)
        snaps = nm_json("GET", "/api/snapshots", timeout=30)
    except RuntimeError as e:
        err = str(e)
    return render_template("netmap_scans.html", st=st, snaps=snaps, err=err, days=dict(DAYS))


@app.get("/nm/status.json")
@A.login_required
def nm_status_json():
    try:
        return jsonify(nm_json("GET", "/api/status", timeout=8))
    except RuntimeError as e:
        return jsonify(error=str(e)), 502


def _lines(text):
    return [ln.strip() for ln in (text or "").replace("\r", "").split("\n") if ln.strip() and not ln.strip().startswith("#")]


@app.route("/nm/instellingen", methods=["GET", "POST"])
@A.login_required
def nm_settings():
    try:
        s = nm_json("GET", "/api/settings")
    except RuntimeError as e:
        return render_template("netmap_settings.html", s=None, err=str(e), days=DAYS, fields=SCAN_FIELDS)
    if request.method == "POST":
        f = request.form
        try:
            new = {k: v for k, v in s.items() if k not in ("connections", "connections_info")}
            new["schedule"] = {"day": f.get("day", "zo"), "time": f.get("time", "03:30")}
            # eigen namen: MAC = naam
            names = {}
            for ln in _lines(f.get("names")):
                if "=" not in ln:
                    raise ValueError(f"Eigen namen: regel '{ln}' mist '='")
                m, n = ln.split("=", 1)
                names[norm_mac(m)] = n.strip()
            new["names"] = names
            new["hide"] = [norm_mac(ln.split("#")[0]) for ln in _lines(f.get("hide"))]
            # uplinks: MAC => uplink-MAC [poort N]
            ups = {}
            for ln in _lines(f.get("uplinks")):
                mm = re.match(r"(\S+)\s*(=>|->|=)\s*(\S+)(?:\s+(?:poort|port)?\s*(\S+))?$", ln, re.I)
                if not mm:
                    raise ValueError(f"Uplinks: regel '{ln}' klopt niet (vorm: MAC => uplink-MAC poort 12)")
                ups[norm_mac(mm.group(1))] = {k: v for k, v in (("uplink", norm_mac(mm.group(3))), ("port", mm.group(4))) if v}
            new["uplinks"] = ups
            # externe locaties
            sites = []
            for i in range(int(f.get("rs_count", 0)) + 1):
                name = (f.get(f"rs_name_{i}") or "").strip()
                if not name or f.get(f"rs_del_{i}"):
                    continue
                hosts = []
                for ln in _lines(f.get(f"rs_hosts_{i}")):
                    if "=" in ln:
                        hn, ip = ln.split("=", 1)
                        hosts.append({"name": hn.strip(), "ip": ip.strip()})
                    else:
                        hosts.append({"name": ln, "ip": ln})
                site = {"name": name, "label": (f.get(f"rs_label_{i}") or "").strip(), "via": (f.get(f"rs_via_{i}") or "").strip(),
                        "subnets": [x.strip() for x in re.split(r"[,\s]+", f.get(f"rs_subnets_{i}") or "") if x.strip()],
                        "hosts": hosts}
                extra = (s.get("remote_sites") or [])[i] if i < len(s.get("remote_sites") or []) else {}
                sites.append({**{k: v for k, v in (extra or {}).items() if k not in site}, **{k: v for k, v in site.items() if v}})
            new["remote_sites"] = sites
            pm = (f.get("port_map") or "").strip()
            new["port_map"] = json.loads(pm) if pm else {}
            if not isinstance(new["port_map"], dict):
                raise ValueError("Poortkoppelingen moeten een JSON-object zijn")
            # scanopties horen bij 'connections.scan' in netmap
            scan = {k: (f.get(f"scan_{k}") or "").strip() for k, *_ in SCAN_FIELDS}
            scan["probe"] = "1" if f.get("scan_probe") else "0"
            new["connections"] = {"scan": {k: (v if v else "__clear__") for k, v in scan.items()}}
            res = nm_json("PUT", "/api/settings", json=new)
            flash(f"NetMap-instellingen opgeslagen. Volgende scan: {res.get('next_run', '').replace('T', ' ')}. "
                  "Wijzigingen zie je na de volgende scan (of klik op Nu synchroniseren).", "ok")
        except (ValueError, RuntimeError) as e:
            flash(f"Niet opgeslagen: {e}", "err")
        return redirect(url_for("nm_settings"))
    return render_template("netmap_settings.html", s=s, err=None, days=DAYS, fields=SCAN_FIELDS, norm_mac=norm_mac)


@app.route("/nm/koppelingen", methods=["GET", "POST"])
@A.login_required
def nm_conn():
    if request.method == "POST":
        f = request.form
        X.cfg_set(netmap_url=(f.get("nm_url") or "").strip().rstrip("/"))
        if f.get("nm_pw_clear"):
            X.cfg_set(netmap_password="")
        elif f.get("nm_pw"):
            X.cfg_set(netmap_password=f.get("nm_pw"))
        conn = {}
        for grp, _t, _u, fields in GROUPS:
            g = {}
            for key, _l, kind, _h in fields:
                v = (f.get(f"{grp}_{key}") or "").strip()
                if kind == "secret":
                    g[key] = "__clear__" if f.get(f"{grp}_{key}_clear") else v   # leeg = huidige houden
                else:
                    g[key] = v if v else "__clear__"                             # leeg = terug naar omgevingswaarde
            conn[grp] = g
        try:
            cur = nm_json("GET", "/api/settings")
            new = {k: v for k, v in cur.items() if k not in ("connections", "connections_info")}
            scan = {k: (i.get("value") if i.get("source") == "instelling" else "__clear__")
                    for k, i in (cur.get("connections_info") or {}).get("scan", {}).items()}
            conn["scan"] = scan
            new["connections"] = conn
            nm_json("PUT", "/api/settings", json=new)
            flash("Koppelingen opgeslagen. Ze gelden vanaf de volgende scan.", "ok")
        except RuntimeError as e:
            flash(f"Portal-instellingen opgeslagen, maar NetMap niet: {e}", "err")
        return redirect(url_for("nm_conn"))
    s, err = None, None
    try:
        s = nm_json("GET", "/api/settings", timeout=8)
    except RuntimeError as e:
        err = str(e)
    return render_template("netmap_conn.html", s=s, err=err, groups=GROUPS, c=conf(), default_url=DEFAULT_URL)


@app.post("/nm/test/<grp>")
def nm_test(grp):
    if not session.get("ok"):
        return jsonify(ok=False, msg="Niet ingelogd"), 401
    if not _same_origin():
        abort(403)
    if grp == "netmap":
        t0 = time.time()
        try:
            st = nm_json("GET", "/api/status", timeout=8)
            return jsonify(ok=True, ms=int((time.time() - t0) * 1000),
                           msg=f"NetMap bereikbaar · {st.get('snapshots', 0)} momentopnames · volgende scan {str(st.get('next_run', '')).replace('T', ' ')}")
        except RuntimeError as e:
            return jsonify(ok=False, msg=str(e))
    try:
        body = request.get_json(silent=True) or {}
        return jsonify(nm_json("POST", f"/api/test/{grp}", json=body, timeout=40))
    except RuntimeError as e:
        return jsonify(ok=False, msg=str(e))
