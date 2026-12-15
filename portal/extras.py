"""Uitbreidingen van de wifi-portal:

- gebeurtenissen + API voor de Homey-app (Flow-kaarten)
- waakhond voor kritieke apparaten, melding bij nieuwe apparaten
- gastsleutels met tijdslimiet (QR + printbaar kaartje)
- internetpauze per apparaat (direct, tijdelijk of op schema)
- onderhoud: zwak signaal, VLAN-check, opruimlijst, backup/herstel
- ACL-pagina: VLAN-matrix (standaard dicht) + uitzonderingen per apparaat/poort

Wordt onderaan app.py geïmporteerd en gebruikt de helpers daaruit.
"""
import ipaddress
import json
import os
import re
import shutil
import sqlite3
import threading
import time

from flask import Response, abort, flash, has_request_context, redirect, render_template, request, url_for

import app as A
import db
from omada import OmadaError, is_random_mac, norm_mac

app = A.app
OMADA = A.OMADA
ACL_FILE = os.path.join(A.DATA, "acl.json")
BACKUP_DIR = os.path.join(A.DATA, "backups")
# tweede backupmap: BACKUP_DIR, of standaard /backup zodra die gemount is (bv. /DATA/Backup/wifiportal:/backup)
EXTRA_BACKUP_DIR = os.environ.get("BACKUP_DIR") or ("/backup" if os.path.isdir("/backup") else "")
SNAP_DIR = os.path.join(A.DATA, "acl_snapshots")
PREFIX = "portal: "

# -- gedeelde cache, gevuld door de monitor (elke 30 s) ----------------------
CACHE = {"clients": [], "ts": 0, "nets": []}
WATCH = {}  # mac -> {"last_on": ts, "alerted": bool}
_lock = threading.Lock()


def cfg_get(key, default):
    v = A.cfg().get(key)
    return default if v is None else v


def cfg_set(**kw):
    c = A.cfg()
    c.update(kw)
    A._save(A.CFG_FILE, c)


def nets():
    if CACHE["nets"] and time.time() - CACHE.get("nets_ts", 0) < 300:
        return CACHE["nets"]
    n = OMADA.networks(A.cfg()["site"])
    CACHE.update(nets=n, nets_ts=time.time())
    return n


def clients(fresh=False):
    if fresh or time.time() - CACHE["ts"] > 45:
        CACHE.update(clients=OMADA.clients(A.cfg()["site"]), ts=time.time())
    return CACHE["clients"]


def vname_map():
    return {n["vlan"]: n["name"] for n in nets()}


def dev_name(mac, cl=None, inv=None):
    cl = cl or {}
    if cl.get("name") and cl["name"] != cl.get("mac"):
        return cl["name"]
    d = (inv or {}).get(mac) or db.device(mac) or {}
    return d.get("name") or cl.get("hostName") or d.get("hostname") or mac


def now_local():
    return time.localtime()


# =============================================================================
# Database-uitbreiding: signaalmetingen
# =============================================================================
def _sigdb():
    c = sqlite3.connect(db._path, timeout=15)
    c.row_factory = sqlite3.Row
    return c


with _sigdb() as _c:
    _c.executescript("""
    CREATE TABLE IF NOT EXISTS signal (mac TEXT, ts INTEGER, rssi INTEGER, ap TEXT, radio INTEGER);
    CREATE INDEX IF NOT EXISTS sig_mac ON signal(mac, ts);
    """)


def _sample_signal(cl):
    now = int(time.time())
    rows = [(norm_mac(c["mac"]), now, int(c["rssi"]), c.get("apName") or "", c.get("radioId"))
            for c in cl if c.get("wireless") and c.get("rssi") is not None]
    with db._lock, _sigdb() as c:
        c.executemany("INSERT INTO signal VALUES (?,?,?,?,?)", rows)
        c.execute("DELETE FROM signal WHERE ts < ?", (now - 8 * 86400,))


def signal_stats():
    now = int(time.time())
    with _sigdb() as c:
        q = c.execute("""SELECT mac, AVG(CASE WHEN ts > ? THEN rssi END) a24, AVG(rssi) a7, MIN(rssi) mn, COUNT(*) n
                         FROM signal WHERE ts > ? GROUP BY mac""", (now - 86400, now - 7 * 86400))
        return {r["mac"]: dict(r) for r in q}


# =============================================================================
# Monitor: nieuwe apparaten, waakhond, internetpauze, gastsleutels, backup
# =============================================================================
def _watch_tick(cl):
    ov = A.overrides()
    active = {norm_mac(c["mac"]): c for c in cl if c.get("active", True)}
    now = time.time()
    inv = None
    for mac, o in ov.items():
        if not o.get("critical"):
            WATCH.pop(mac, None)
            continue
        w = WATCH.setdefault(mac, {"last_on": now, "alerted": False})
        if w.get("init") is None:  # na een herstart: laatst gezien uit de database
            d = db.device(mac) or {}
            w["last_on"] = d.get("last_seen") or now
            w["init"] = True
        mins = max(1, int(o.get("crit_min") or 5))
        if mac in active:
            if w["alerted"]:
                inv = inv or db.devices()
                down = int((now - w["last_on"]) / 60)
                db.log(mac, "online", f"{dev_name(mac, active[mac], inv)} is weer online (was ±{down} min weg)", "waakhond")
            w.update(last_on=now, alerted=False)
        elif not w["alerted"] and now - w["last_on"] >= mins * 60:
            inv = inv or db.devices()
            db.log(mac, "offline", f"{dev_name(mac, None, inv)} is al {int((now - w['last_on']) / 60)} min offline", "waakhond")
            w["alerted"] = True


def in_schedule(sched, t=None):
    if not sched or not sched.get("on"):
        return False
    t = t or now_local()
    days = sched.get("days") or list(range(7))
    try:
        fh, fm = map(int, sched.get("from", "21:00").split(":"))
        th, tm = map(int, sched.get("to", "07:00").split(":"))
    except ValueError:
        return False
    cur, frm, to = t.tm_hour * 60 + t.tm_min, fh * 60 + fm, th * 60 + tm
    if frm == to:
        return False
    if frm < to:
        return t.tm_wday in days and frm <= cur < to
    # over middernacht: het deel na middernacht hoort bij de dag ervoor
    if cur >= frm:
        return t.tm_wday in days
    return cur < to and (t.tm_wday - 1) % 7 in days


def pause_wanted(o):
    return bool(o.get("pause") or (o.get("pause_until") or 0) > time.time() or in_schedule(o.get("sched")))


def _pause_tick():
    ov = A.overrides()
    st = A.state()
    paused = set(st.get("paused", []))
    sid = A.cfg()["site"]
    changed = False
    inv = None
    for mac in set(ov) | paused:
        o = ov.get(mac, {})
        want = pause_wanted(o)
        if want and mac not in paused:
            OMADA.call("POST", f"/v1/{{cid}}/sites/{sid}/clients/{mac}/block")
            paused.add(mac)
            changed = True
            inv = inv or db.devices()
            why = "handmatig" if o.get("pause") else ("tijdelijk" if (o.get("pause_until") or 0) > time.time() else "schema")
            db.log(mac, "pauze", f"Internetpauze aan voor {dev_name(mac, None, inv)} ({why})", "portal")
        elif not want and mac in paused:
            OMADA.call("POST", f"/v1/{{cid}}/sites/{sid}/clients/{mac}/unblock")
            paused.discard(mac)
            changed = True
            inv = inv or db.devices()
            db.log(mac, "pauze", f"Internetpauze uit voor {dev_name(mac, None, inv)}", "portal")
            if o.get("pause_until") and o["pause_until"] <= time.time():
                ov2 = A.overrides()
                ov2.get(mac, {}).pop("pause_until", None)
                A._save(A.OVR_FILE, ov2)
    if changed:
        st = A.state()
        st["paused"] = sorted(paused)
        A._save(A.STATE_FILE, st)


def _guest_tick():
    st = A.state()
    g = st.get("guest", {})
    now = time.time()
    due = [n for n, m in g.items() if m.get("expires", now + 1) <= now]
    if not due:
        return
    c = A.cfg()
    sid, pid = c["site"], c["profile"]
    entries = {e["name"]: e for e in OMADA.ppsk(sid, pid)["entries"]}
    for name in due:
        e = entries.get(name)
        if e and not e["mac"]:
            A.psk_delete(sid, pid, e)
        db.log(None, "verlopen", f"Gastsleutel '{name}' verlopen en verwijderd", "portal")
        s2 = A.state()
        s2.get("guest", {}).pop(name, None)
        A._save(A.STATE_FILE, s2)


def _monitor_loop():
    n = 0
    while True:
        try:
            c = A.cfg()
            if c.get("site") and c.get("profile"):
                cl = clients(fresh=True)
                vn = vname_map()
                A._restore(c["site"], db.sync(cl, [], vn))  # logt nieuwe apparaten direct
                _watch_tick(cl)
                if n % 2 == 0:
                    _pause_tick()
                    _guest_tick()
                    _acl_deadman()
                if n % 10 == 0:
                    _sample_signal(cl)
                    import dashboard
                    dashboard.sample(cl)
                if n % 20 == 0:
                    _backup_if_due()
        except Exception as e:  # noqa: BLE001
            try:
                if n % 20 == 0:
                    db.log(None, "fout", f"Monitor: {e}", "portal")
            except Exception:  # noqa: BLE001
                pass
        n += 1
        time.sleep(30)


# =============================================================================
# Gastsleutels
# =============================================================================
def guest_until(choice, hours=None):
    now = time.time()
    if choice == "weekend":  # tot maandag 09:00
        t = now_local()
        days = (7 - t.tm_wday) % 7 or 7
        return time.mktime((t.tm_year, t.tm_mon, t.tm_mday + days, 9, 0, 0, 0, 0, -1))
    h = float(hours if choice == "custom" else choice)
    if not 0 < h <= 24 * 31:
        raise OmadaError("Kies een duur tussen een uur en een maand")
    return now + h * 3600


def create_guest(label, until):
    c, sid, pid, prof, nets_, vname, st = A.context()
    label = (label or "").strip() or "Gast " + time.strftime("%d-%m %H:%M")
    name = A.psk_name(label)
    if any(e["name"] == name for e in prof["entries"]):
        name = A.psk_name(f"{name}-{time.strftime('%H%M')}")
    psk = A.new_psk({e["psk"] for e in prof["entries"]})
    OMADA.add_psk(sid, pid, {"name": name, "psk": psk, "vlan": c["guest_vlan"]})
    s = A.state()
    s.setdefault("guest", {})[name] = {"created": time.time(), "expires": until, "label": label}
    A._save(A.STATE_FILE, s)
    db.log(None, "gast", f"Gastsleutel '{name}' gemaakt, geldig tot {time.strftime('%d-%m-%Y %H:%M', time.localtime(until))}",
           "portal")
    return name, psk, prof["ssids"], vname.get(c["guest_vlan"], c["guest_vlan"])


@app.post("/guest/new")
@A.login_required
@A.configured
def guest_new():
    try:
        until = guest_until(request.form.get("dur", "24"), request.form.get("hours") or 0)
        name = create_guest(request.form.get("name", ""), until)[0]
    except Exception as e:  # noqa: BLE001
        flash(f"Gastsleutel maken mislukt: {e}", "err")
        return redirect(url_for("index"))
    return redirect(url_for("guest_card", name=name))


@app.get("/guest/<path:name>")
@A.login_required
@A.configured
def guest_card(name):
    try:
        c, sid, pid, prof, nets_, vname, st = A.context()
    except Exception as e:  # noqa: BLE001
        return render_template("error.html", error=e)
    meta = A.state().get("guest", {}).get(name)
    e = next((x for x in prof["entries"] if x["name"] == name), None)
    if not meta or not e:
        flash("Deze gastsleutel bestaat niet (meer)", "err")
        return redirect(url_for("index"))
    ssid = request.args.get("ssid") or (prof["ssids"][0] if prof["ssids"] else "")
    return render_template("guest.html", e=e, meta=meta, ssids=prof["ssids"], ssid=ssid,
                           qr=A.wifi_qr(ssid, e["psk"]), vlan=vname.get(e["vlan"], e["vlan"]))


@app.post("/guest/delete")
@A.login_required
@A.configured
def guest_delete():
    name = request.form["name"]
    try:
        c, sid, pid, prof, *_ = A.context()
        if name not in A.state().get("guest", {}):
            raise OmadaError("Geen gastsleutel van de portal")
        e = next((x for x in prof["entries"] if x["name"] == name), None)
        if e:
            A.psk_delete(sid, pid, e)
        s = A.state()
        s["guest"].pop(name, None)
        A._save(A.STATE_FILE, s)
        flash(f"Gastsleutel '{name}' verwijderd", "ok")
    except Exception as e:  # noqa: BLE001
        flash(f"Verwijderen mislukt: {e}", "err")
    return redirect(url_for("index"))


# =============================================================================
# Waakhond en pauze per apparaat (kaart op de apparaatpagina)
# =============================================================================
@app.post("/client/<mac>/extra")
@A.login_required
@A.configured
def client_extra(mac):
    mac = norm_mac(mac)
    act = request.form.get("action")
    ov = A.overrides()
    o = ov.setdefault(mac, {})
    try:
        if act == "watch":
            o["critical"] = request.form.get("critical") == "1"
            o["crit_min"] = max(1, min(1440, int(request.form.get("crit_min") or 5)))
            if not o["critical"]:
                o.pop("critical"), o.pop("crit_min")
            flash("Waakhond " + ("aan" if o.get("critical") else "uit"), "ok")
        elif act == "pause":
            what = request.form.get("what")
            if what == "on":
                o["pause"] = True
                o.pop("pause_until", None)
            elif what == "off":
                o.pop("pause", None)
                o.pop("pause_until", None)
            elif what == "for":
                o.pop("pause", None)
                o["pause_until"] = time.time() + max(1, int(request.form.get("minutes") or 30)) * 60
            flash("Internetpauze bijgewerkt (binnen een minuut actief)", "ok")
        elif act == "sched":
            days = [int(d) for d in request.form.getlist("days")]
            fr, to = request.form.get("from", "21:00"), request.form.get("to", "07:00")
            for v in (fr, to):
                h, m = map(int, v.split(":"))
                assert 0 <= h < 24 and 0 <= m < 60
            o["sched"] = {"on": request.form.get("on") == "1", "from": fr, "to": to, "days": days or list(range(7))}
            if not o["sched"]["on"]:
                o.pop("sched")
            flash("Pauzeschema opgeslagen", "ok")
        if not o:
            ov.pop(mac, None)
        A._save(A.OVR_FILE, ov)
        if act in ("pause", "sched"):
            try:
                _pause_tick()
            except Exception as e:  # noqa: BLE001
                flash(f"Pauze direct toepassen mislukt ({e}); de portal probeert het over een minuut opnieuw", "err")
    except Exception as e:  # noqa: BLE001
        flash(f"Mislukt: {e}", "err")
    return redirect(url_for("client", mac=mac) + "#extra")


@app.template_global()
def client_extra_info(mac):
    o = A.overrides().get(mac, {})
    w = WATCH.get(mac, {})
    return {"critical": bool(o.get("critical")), "crit_min": o.get("crit_min", 5), "alerted": w.get("alerted"),
            "pause": bool(o.get("pause")), "pause_until": o.get("pause_until") if (o.get("pause_until") or 0) > time.time() else None,
            "sched": o.get("sched") or {"on": False, "from": "21:00", "to": "07:00", "days": list(range(7))},
            "paused_now": mac in set(A.state().get("paused", [])), "in_sched": in_schedule(o.get("sched"))}


@app.template_global()
def index_extra():
    """Gastsleutels + waakhond-overzicht voor de Sleutels-pagina (uit de cache van de monitor)."""
    st = A.state()
    now = time.time()
    guests = sorted(({"name": n, **m} for n, m in st.get("guest", {}).items()), key=lambda g: g.get("expires", 0))
    ov = A.overrides()
    try:
        cl = clients()
    except Exception:  # noqa: BLE001
        cl = []
    active = {norm_mac(c["mac"]): c for c in cl if c.get("active", True)}
    inv = db.devices()
    crit = []
    for mac, o in ov.items():
        if o.get("critical"):
            w = WATCH.get(mac, {})
            crit.append({"mac": mac, "name": dev_name(mac, active.get(mac), inv), "online": mac in active,
                         "since": w.get("last_on"), "alerted": w.get("alerted"), "min": o.get("crit_min", 5)})
    crit.sort(key=lambda x: (x["online"], x["name"].lower()))
    paused = [{"mac": m, "name": dev_name(m, active.get(m), inv)} for m in st.get("paused", [])]
    return {"guests": guests, "crit": crit, "paused": paused, "now": now}


# =============================================================================
# API voor de Homey-app
# =============================================================================
EVENT_KINDS = ("nieuw", "offline", "online", "gast", "verlopen", "pauze", "acl")


@app.get("/api/v1/events")
@A.api_auth
def api_events():
    after = request.args.get("after", type=int)
    with db._conn() as c:
        last = c.execute("SELECT COALESCE(MAX(id),0) FROM events").fetchone()[0]
        if after is None:
            return {"last": last, "events": []}
        rows = [dict(r) for r in c.execute(
            f"SELECT * FROM events WHERE id > ? AND kind IN ({','.join('?' * len(EVENT_KINDS))}) ORDER BY id LIMIT 100",
            (after, *EVENT_KINDS))]
    inv = db.devices()
    vn = vname_map()
    out = []
    for r in rows:
        d = inv.get(r["mac"] or "", {})
        out.append({"id": r["id"], "ts": r["ts"], "kind": r["kind"], "detail": r["detail"] or "", "mac": r["mac"] or "",
                    "name": d.get("name") or d.get("hostname") or r["mac"] or "", "ip": d.get("ip") or "",
                    "vlan": vn.get(d.get("vlan"), d.get("vlan") or "")})
    return {"last": rows[-1]["id"] if len(rows) == 100 else last, "events": out}


@app.get("/api/v1/devices")
@A.api_auth
def api_devices():
    q = (request.args.get("q") or "").lower()
    inv = db.devices()
    act = {norm_mac(c["mac"]) for c in clients() if c.get("active", True)}
    out = []
    for mac, d in inv.items():
        nm = d.get("name") or d.get("hostname") or mac
        if q and q not in f"{nm} {mac} {d.get('ip') or ''}".lower():
            continue
        out.append({"mac": mac, "name": nm, "ip": d.get("ip") or "", "online": mac in act,
                    "vlan": d.get("network") or ""})
    out.sort(key=lambda x: (not x["online"], x["name"].lower()))
    return {"devices": out[:50]}


@app.post("/api/v1/guest")
@A.api_auth
def api_guest():
    j = request.get_json(silent=True) or {}
    try:
        until = guest_until("custom", j.get("hours") or 24)
        name, psk, ssids, vlan = create_guest(str(j.get("name") or ""), until)
    except Exception as e:  # noqa: BLE001
        return {"error": str(e)}, 400
    ssid = j.get("ssid") if j.get("ssid") in ssids else (ssids[0] if ssids else "")
    return {"name": name, "psk": psk, "ssid": ssid, "vlan": vlan, "expires": until,
            "qr": str(A.wifi_qr(ssid, psk))}


@app.post("/api/v1/pause")
@A.api_auth
def api_pause():
    j = request.get_json(silent=True) or {}
    try:
        mac = norm_mac(j.get("mac") or "")
    except Exception:  # noqa: BLE001
        return {"error": "Ongeldig MAC-adres"}, 400
    ov = A.overrides()
    o = ov.setdefault(mac, {})
    if j.get("pause"):
        if j.get("minutes"):
            o.pop("pause", None)
            o["pause_until"] = time.time() + int(j["minutes"]) * 60
        else:
            o["pause"] = True
    else:
        o.pop("pause", None)
        o.pop("pause_until", None)
    if not o:
        ov.pop(mac, None)
    A._save(A.OVR_FILE, ov)
    try:
        _pause_tick()
    except Exception as e:  # noqa: BLE001
        return {"error": f"Opgeslagen, maar direct toepassen mislukt: {e}"}, 502
    return {"mac": mac, "paused": mac in set(A.state().get("paused", []))}


# =============================================================================
# Onderhoud: zwak signaal, VLAN-check, opruimlijst, backup
# =============================================================================
DEFAULT_VLAN_RULES = "IoT => IoT\nUser => User\nSecurity => Security\nGuest => Guest\nipc => Security\ncamera => Security\ndoorbell => Security"
RADIO = {0: "2,4 GHz", 1: "5 GHz", 2: "5 GHz-2", 3: "6 GHz"}


def parse_vlan_rules(text, nets_):
    by_name = {n["name"].lower(): n for n in nets_}
    by_vlan = {str(n["vlan"]): n for n in nets_}
    rules = []
    for line in (text or "").splitlines():
        if "=>" not in line:
            continue
        term, target = (x.strip() for x in line.split("=>", 1))
        t = target.lower()
        n = by_vlan.get(t) or by_name.get(t) or next((v for k, v in by_name.items() if k.startswith(t)), None)
        if term and n:
            rules.append((term.lower(), n))
    return rules


def expected_vlan(c, d, ov, rules):
    """Welk VLAN hoort dit apparaat volgens de regels? Eerst het naam-voorvoegsel ('IoT - ...'),
    dan type/categorie/merk/model."""
    name = (c.get("name") or d.get("name") or "")
    prefix = name.split(" - ", 1)[0].strip().lower() if " - " in name else ""
    for term, n in rules:
        if prefix and prefix == term:
            return n, f"naam begint met '{name.split(' - ', 1)[0].strip()}'"
    hay = " ".join(str(x or "") for x in (ov.get("type"), d.get("corr_type"), c.get("deviceType"), c.get("deviceCategory"),
                                         d.get("dtype"), d.get("category"))).lower()
    for term, n in rules:
        if term in hay:
            return n, f"type bevat '{term}'"
    low = name.lower()
    for term, n in rules:
        if term in low:
            return n, f"naam bevat '{term}'"
    return None, ""


@app.route("/onderhoud", methods=["GET", "POST"])
@A.login_required
@A.configured
def maintenance():
    if request.method == "POST":
        act = request.form.get("action")
        try:
            if act == "settings":
                cfg_set(vlan_rules=request.form.get("vlan_rules", "")[:4000],
                        signal_threshold=int(request.form.get("signal_threshold") or -72),
                        cleanup_days=max(1, int(request.form.get("cleanup_days") or 30)))
                flash("Instellingen opgeslagen", "ok")
            elif act == "retention":
                bd = max(1, min(60, int(request.form.get("backup_days") or 7)))
                bw = max(0, min(52, int(request.form.get("backup_weeks") or 0)))
                bm = max(0, min(60, int(request.form.get("backup_months") or 0)))
                dev_days = max(0, min(3650, int(request.form.get("backup_device_days") or 0)))
                log_days = max(0, min(3650, int(request.form.get("backup_log_days") or 0)))
                cfg_set(backup_days=bd, backup_weeks=bw, backup_months=bm, backup_device_days=dev_days,
                        backup_log_days=log_days)
                n = prune_backups()
                flash(f"Bewaren: {bd} dagelijks, {bw} wekelijks, {bm} maandelijks; apparaten: "
                      + (f"gezien in de laatste {dev_days} dagen" if dev_days else "alles")
                      + "; logboek: " + (f"laatste {log_days} dagen" if log_days else "niet")
                      + (f"; {n} oudere backup(s) verwijderd" if n else ""), "ok")
            elif act == "cleanup":
                c, sid, pid, prof, *_ = A.context()
                n = 0
                for name in request.form.getlist("key"):
                    e = next((x for x in prof["entries"] if x["name"] == name and x["mac"]), None)
                    if e:
                        A.psk_delete(sid, pid, e)
                        db.log(e["mac"], "opgeruimd", f"Sleutel '{name}' opgeruimd (lang niet gezien)", "portal")
                        n += 1
                m = 0
                for mac in request.form.getlist("forget"):
                    with db._lock, db._conn() as cx:
                        cx.execute("DELETE FROM devices WHERE mac=?", (norm_mac(mac),))
                    m += 1
                flash(f"{n} sleutel(s) verwijderd, {m} apparaat/apparaten uit de portal-inventaris gehaald", "ok")
            elif act == "backup":
                path = make_backup()
                flash(f"Backup gemaakt: {os.path.basename(path)}", "ok")
            elif act == "restore":
                parts = request.form.getlist("part")
                if not parts:
                    raise OmadaError("Kies minstens één onderdeel om te herstellen")
                flash(restore_backup(request.form["file"], parts), "ok")
            elif act == "upload":
                f = request.files.get("backup")
                if not f or not f.filename:
                    raise OmadaError("Kies een backupbestand")
                try:
                    data = json.loads(f.read().decode("utf-8"))
                except ValueError:
                    raise OmadaError("Dit is geen geldig backupbestand (geen JSON)")
                if not isinstance(data, dict) or "ppsk" not in data or "version" not in data:
                    raise OmadaError("Dit is geen backup van de wifi-portal")
                os.makedirs(BACKUP_DIR, exist_ok=True)
                name = time.strftime("wifi-portal-upload-%Y%m%d-%H%M%S.json")
                with open(os.path.join(BACKUP_DIR, name), "w") as out:
                    json.dump(data, out, indent=1)
                os.chmod(os.path.join(BACKUP_DIR, name), 0o600)
                parts = request.form.getlist("part")
                if parts:
                    flash(restore_backup(name, parts), "ok")
                else:
                    flash(f"Backup ingelezen als {name}; kies hieronder wat je wilt herstellen", "ok")
        except Exception as e:  # noqa: BLE001
            flash(f"Mislukt: {e}", "err")
        anchor = request.form.get("action") or ""
        return redirect(url_for("maintenance") + "#" + ("backup" if anchor in ("retention", "restore", "upload") else anchor))

    try:
        c, sid, pid, prof, nets_, vname, st = A.context()
        cl = clients(fresh=True)
    except Exception as e:  # noqa: BLE001
        return render_template("error.html", error=e)
    inv = db.devices()
    ov_all = A.overrides()
    now = time.time()

    # zwak signaal
    thr = int(cfg_get("signal_threshold", -72))
    stats = signal_stats()
    weak = []
    for x in cl:
        if not x.get("wireless") or x.get("rssi") is None:
            continue
        mac = norm_mac(x["mac"])
        s = stats.get(mac, {})
        a7 = s.get("a7")
        if x["rssi"] < thr or (a7 is not None and a7 < thr):
            weak.append({"mac": mac, "name": dev_name(mac, x, inv), "rssi": x["rssi"], "a24": s.get("a24"), "a7": a7,
                         "mn": s.get("mn"), "ap": x.get("apName"), "band": RADIO.get(x.get("radioId"), "?"),
                         "ch": x.get("channel"), "snr": x.get("snr"),
                         "structural": a7 is not None and a7 < thr and (s.get("n") or 0) >= 12})
    weak.sort(key=lambda w: (w["a7"] if w["a7"] is not None else w["rssi"]))

    # VLAN-check
    rules_text = cfg_get("vlan_rules", DEFAULT_VLAN_RULES)
    rules = parse_vlan_rules(rules_text, nets_)
    wrong = []
    for x in cl:
        mac = norm_mac(x["mac"])
        d = inv.get(mac, {})
        exp, why = expected_vlan(x, d, ov_all.get(mac, {}), rules)
        vid = x.get("vid")
        if exp and vid and exp["vlan"] != vid:
            wrong.append({"mac": mac, "name": dev_name(mac, x, inv), "now": vname.get(vid, vid), "exp": exp["name"],
                          "why": why, "wireless": x.get("wireless")})
    wrong.sort(key=lambda w: w["name"].lower())

    # opruimlijst
    days = int(cfg_get("cleanup_days", 30))
    act_macs = {norm_mac(x["mac"]) for x in cl}
    old_keys = []
    for e in prof["entries"]:
        if e["mac"] and e["mac"] not in act_macs:
            ls = (inv.get(e["mac"]) or {}).get("last_seen")
            if not ls or now - ls > days * 86400:
                old_keys.append({"name": e["name"], "mac": e["mac"], "last": ls, "vlan": vname.get(e["vlan"], e["vlan"])})
    bound = {e["mac"] for e in prof["entries"] if e["mac"]}
    old_inv = sorted(({"mac": m, "name": d.get("name") or d.get("hostname") or m, "last": d.get("last_seen")}
                      for m, d in inv.items()
                      if m not in act_macs and m not in bound and m not in ov_all
                      and (d.get("last_seen") or 0) < now - max(days, 90) * 86400),
                     key=lambda r: r["last"] or 0)

    return render_template("maintenance.html", weak=weak, thr=thr, wrong=wrong, rules_text=rules_text,
                           old_keys=old_keys, old_inv=old_inv, days=days, backups=list_backups(),
                           keep=retention(), extra_dir=EXTRA_BACKUP_DIR, nets=nets_,
                           dev_days=int(cfg_get("backup_device_days", 0)), log_days=int(cfg_get("backup_log_days", 0)))


# -- backup ------------------------------------------------------------------
def _backup_dirs():
    return [BACKUP_DIR] + ([EXTRA_BACKUP_DIR] if EXTRA_BACKUP_DIR and os.path.isdir(EXTRA_BACKUP_DIR) else [])


def _bpath(name):
    """Pad van een backup: eerst /data/backups, anders de tweede backupmap (bv. na een verse installatie)."""
    for d in _backup_dirs():
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    return os.path.join(BACKUP_DIR, name)


def list_backups():
    os.makedirs(BACKUP_DIR, exist_ok=True)
    out, seen = [], set()
    files = []
    for d in _backup_dirs():
        files += [(f, d) for f in os.listdir(d) if f.startswith("wifi-portal-") and f.endswith(".json")]
    for f, d in sorted(files, key=lambda x: x[0], reverse=True):
        if f in seen:
            continue
        seen.add(f)
        if True:
            p = os.path.join(d, f)
            info = ""
            try:  # korte samenvatting van de inhoud
                d = json.load(open(p))
                ct = d.get("content") or {}
                info = (f"{len(d.get('ppsk') or [])} sleutels, {len(d.get('devices') or [])} apparaten"
                        + (f" (gezien ≤{ct['device_days']} d)" if ct.get("device_days") else "")
                        + (f", logboek {ct['log_days']} d" if ct.get("log_days") else ""))
            except Exception:  # noqa: BLE001
                pass
            out.append({"file": f, "size": os.path.getsize(p), "ts": os.path.getmtime(p), "upload": "-upload-" in f,
                        "info": info, "only_extra": d != BACKUP_DIR})
    return out


def make_backup():
    c = A.cfg()
    sid, pid = c["site"], c["profile"]
    now = int(time.time())
    ppsk = OMADA.ppsk(sid, pid)["entries"]
    ov = A.overrides()
    dev_days = int(cfg_get("backup_device_days", 0))
    log_days = int(cfg_get("backup_log_days", 0))
    keep_macs = {e["mac"] for e in ppsk if e["mac"]} | set(ov)  # met sleutel of eigen instellingen: altijd mee
    devices = [d for d in db.devices().values()
               if not dev_days or d["mac"] in keep_macs or (d.get("last_seen") or 0) >= now - dev_days * 86400]
    data = {
        "version": 1, "ts": now,
        "ppsk": ppsk,
        "state": A.state(), "overrides": ov,
        "config": {k: v for k, v in c.items() if k not in ("api_token", "api_token_hash")},
        "acl": _load_acl(),
        "devices": devices,
        "content": {"device_days": dev_days, "log_days": log_days},
    }
    if log_days:
        with db._conn() as cx:
            data["events"] = [dict(r) for r in cx.execute("SELECT * FROM events WHERE ts >= ? ORDER BY id",
                                                          (now - log_days * 86400,))]
    os.makedirs(BACKUP_DIR, exist_ok=True)
    name = time.strftime("wifi-portal-%Y%m%d-%H%M.json")
    path = os.path.join(BACKUP_DIR, name)
    with open(path + ".tmp", "w") as f:
        json.dump(data, f, indent=1)
    os.replace(path + ".tmp", path)
    os.chmod(path, 0o600)
    if EXTRA_BACKUP_DIR and os.path.isdir(EXTRA_BACKUP_DIR):
        dst = os.path.join(EXTRA_BACKUP_DIR, name)
        shutil.copy2(path, dst)
        try:  # eigenaar gelijk aan de map, zodat je hem via de share kunt openen
            st = os.stat(EXTRA_BACKUP_DIR)
            os.chown(dst, st.st_uid, st.st_gid)
        except OSError:
            pass
    prune_backups()
    return path


def _bts(d, f):
    """Tijdstip van een backup: uit de naam (wifi-portal-JJJJMMDD-UUMM), anders de bestandsdatum."""
    m = re.search(r"([0-9]{8})-([0-9]{4,6})", f)
    if m:
        try:
            return time.mktime(time.strptime(m.group(1) + m.group(2)[:4], "%Y%m%d%H%M"))
        except ValueError:
            pass
    return os.path.getmtime(os.path.join(d, f))


def retention():
    return {"days": int(cfg_get("backup_days", 7)), "weeks": int(cfg_get("backup_weeks", 4)),
            "months": int(cfg_get("backup_months", 3))}


def keep_set(items, now=None):
    """Grootvader-vader-zoon: per dag de nieuwste voor N dagen, per week voor N weken, per maand voor N maanden.
    items = [(naam, ts)]. De nieuwste blijft altijd staan."""
    now = now or time.time()
    r = retention()
    keep = set()
    items = sorted(items, key=lambda x: -x[1])
    if items:
        keep.add(items[0][0])
    t = time.localtime(now)
    today = time.mktime((t.tm_year, t.tm_mon, t.tm_mday, 0, 0, 0, 0, 0, -1))
    seen = set()
    for name, ts in items:  # nieuwste eerst: de eerste per periode is de nieuwste
        lt = time.localtime(ts)
        if ts >= today - (r["days"] - 1) * 86400 and ("d", lt[:3]) not in seen:
            seen.add(("d", lt[:3]))
            keep.add(name)
        wk = time.strftime("%G-%V", lt)
        if ts >= today - r["weeks"] * 7 * 86400 and ("w", wk) not in seen:
            seen.add(("w", wk))
            keep.add(name)
        mo = (lt.tm_year, lt.tm_mon)
        if (t.tm_year * 12 + t.tm_mon) - (mo[0] * 12 + mo[1]) < r["months"] and ("m", mo) not in seen:
            seen.add(("m", mo))
            keep.add(name)
    return keep


def prune_backups():
    """Ruimt backups op volgens het schema (dagelijks/wekelijks/maandelijks). Geüploade backups blijven 90 dagen."""
    n = 0
    for d in _backup_dirs():
        if not os.path.isdir(d):
            continue
        files = [f for f in os.listdir(d) if f.startswith("wifi-portal-") and f.endswith(".json")]
        auto = [(f, _bts(d, f)) for f in files if "-upload-" not in f]
        keep = keep_set(auto)
        for f in files:
            p = os.path.join(d, f)
            if "-upload-" in f:
                if time.time() - os.path.getmtime(p) > 90 * 86400:
                    os.remove(p)
                    n += 1
            elif f not in keep:
                os.remove(p)
                n += 1
    return n


def _backup_if_due():
    t = now_local()
    last = A.state().get("last_backup", 0)
    if t.tm_hour == 3 and time.time() - last > 20 * 3600:
        make_backup()
        st = A.state()
        st["last_backup"] = time.time()
        A._save(A.STATE_FILE, st)


@app.get("/onderhoud/backup/<name>")
@A.login_required
def backup_download(name):
    if not (name.startswith("wifi-portal-") and name.endswith(".json") and "/" not in name):
        abort(404)
    p = _bpath(name)
    if not os.path.exists(p):
        abort(404)
    return Response(open(p, "rb").read(), mimetype="application/json",
                    headers={"Content-Disposition": f"attachment; filename={name}"})


def restore_backup(name, parts):
    if not (name.startswith("wifi-portal-") and name.endswith(".json") and "/" not in name):
        raise OmadaError("Onbekende backup")
    data = json.load(open(_bpath(name)))
    c, sid, pid, prof, *_ = A.context()
    done = []
    if "names" in parts:
        cur = {norm_mac(x["mac"]): x for x in clients(fresh=True)}
        n = 0
        for d in data.get("devices", []):
            mac = d["mac"]
            if d.get("name") and mac in cur and (cur[mac].get("name") in (None, "", cur[mac]["mac"], cur[mac].get("hostName"))):
                OMADA.set_client_name(sid, mac, d["name"])
                db.remember_name(mac, d["name"])
                n += 1
        done.append(f"{n} naam/namen teruggezet")
    if "keys" in parts:
        have = {e["name"] for e in prof["entries"]}
        have_mac = {e["mac"] for e in prof["entries"] if e["mac"]}
        n = 0
        for e in data.get("ppsk", []):
            # alleen eigen (aan een MAC gebonden) sleutels; gedeelde sleutels raakt de portal nooit aan
            if e.get("mac") and e["name"] not in have and e["mac"] not in have_mac:
                OMADA.add_psk(sid, pid, e)
                n += 1
        done.append(f"{n} ontbrekende eigen sleutel(s) teruggezet")
    if "overrides" in parts:
        ov = A.overrides()
        for mac, o in (data.get("overrides") or {}).items():
            ov[mac] = {**o, **ov.get(mac, {})}
        A._save(A.OVR_FILE, ov)
        done.append("notities, iconen, waakhond en pauze-instellingen teruggezet")
    if "acl" in parts and data.get("acl"):
        a = _load_acl()
        a["allow"], a["exceptions"] = data["acl"].get("allow", []), data["acl"].get("exceptions", [])
        a["no_wan"] = data["acl"].get("no_wan", [])
        a["retour"] = data["acl"].get("retour", [])
        a["invalid"] = data["acl"].get("invalid", [])
        _save_acl(a)
        done.append("ACL-instellingen teruggezet (nog niet toegepast; doe dat op de ACL-pagina)")
    db.log(None, "hersteld", f"Backup {name}: " + "; ".join(done), "portal")
    return "Hersteld uit " + name + ": " + ("; ".join(done) or "niets gekozen")


# =============================================================================
# ACL: VLAN-matrix (standaard dicht) + uitzonderingen
# =============================================================================
PROTO = {"all": ([256], "alles"), "tcp": ([6], "TCP"), "udp": ([17], "UDP"), "tcpudp": ([6, 17], "TCP+UDP"),
         "icmp": ([1], "ICMP")}


def _load_acl():
    a = A._load(ACL_FILE, {})
    a.setdefault("enabled", False)
    a.setdefault("allow", [])          # ["25>50", ...] = VLAN 25 mag verbindingen starten naar VLAN 50
    a.setdefault("exceptions", [])     # zie acl_add_exception
    a.setdefault("retour", [])         # ["25>40", ...] = ⇄: bij toegestaan 25 → 40 mag 40 ook zelf terug naar 25
    for x in a["exceptions"]:          # dubbele stukjes in opmerkingen (na samenvoegen) opruimen
        if x.get("note") and ";" in x["note"]:
            x["note"] = _join_notes([x])
    a["invalid"] = []                  # vroeger ✓↩; vervallen: de blokkade laat 'ongeldige' pakketten nu altijd door
    a.setdefault("no_wan", [])         # [40, ...] = VLAN 40 mag niet naar internet
    a.setdefault("custom", [])         # eigen / overgenomen Omada-regels (ook site-naar-site), zie acl2.py
    a.setdefault("versions", [])       # toegepaste versies (voor terugzetten)
    return a


def _save_acl(a):
    A._save(ACL_FILE, a)


def _acl_osg():
    sid = A.cfg()["site"]
    return list(OMADA.pages(f"/v1/{{cid}}/sites/{sid}/acls/osg-acls"))


def _groups():
    sid = A.cfg()["site"]
    r = OMADA.call("GET", f"/v1/{{cid}}/sites/{sid}/profiles/groups")
    return r if isinstance(r, list) else (r or {}).get("data", [])


def _ex_label(x, inv=None):
    inv = inv or {}
    if x.get("src_kind") == "vlan":
        src = x.get("src_name") if str(x.get("src_name", "")).startswith("VLAN") else f"VLAN {x.get('src_name') or x['src']}"
    else:
        src = x.get("src_name") or (inv.get(x["src"]) or {}).get("name") or x["src"]
    if x["dst_kind"] == "vlan":
        dst = f"VLAN {x.get('dst_name') or x['dst']}"
    elif x["dst_kind"] == "inet":
        dst = "internet"
    elif x["dst_kind"] == "ip":
        dst = x.get("dst_name") or x.get("dst_ip") or x["dst"]
    else:
        dst = x.get("dst_name") or (inv.get(x["dst"]) or {}).get("name") or x["dst"]
    p = PROTO.get(x.get("proto") or "all", PROTO["all"])[1]
    ports = f" poort {x['ports']}" if x.get("ports") else ""
    return f"{src} {'⇄' if x.get('retour') else '→'} {dst} ({p}{ports})"


def _ex_side(f, side, sid, nets_, notes, multi=False):
    """Bron of doel uit het formulier: [{'kind','val','ip','name'}]; bij VLAN's eventueel meerdere."""
    inv = db.devices()
    if f.get(f"{side}_kind", "vlan") == "vlan":
        vals = f.getlist(f"{side}_vlan") if multi else [f.get(f"{side}_vlan")]
        out = []
        for v in vals:
            if v in (None, ""):
                continue
            n = next((n for n in nets_ if n["vlan"] == int(v)), None)
            if n:
                out.append({"kind": "vlan", "val": int(v), "ip": None, "name": f"VLAN {n['name']}", "net": n})
        if not out:
            raise OmadaError(f"Kies minstens één VLAN bij {'Van' if side == 'src' else 'Naar'}")
        return out
    mac = norm_mac(f.get(f"{side}_dev") or f.get("src" if side == "src" else "dst_dev") or "")
    if not mac:
        raise OmadaError(f"Kies een apparaat bij {'Van' if side == 'src' else 'Naar'}")
    ip, how = _ensure_fixed_ip(sid, mac, nets_)
    notes.append(f"{'bron' if side == 'src' else 'doel'} {ip} ({how})")
    return [{"kind": "device", "val": mac, "ip": ip, "name": (inv.get(mac) or {}).get("name") or mac}]


def _ex_same(s_, d_, nets_):
    """Zitten bron en doel in hetzelfde VLAN (dan gaat het verkeer niet langs de gateway)?"""
    def vl(e):
        if e["kind"] == "vlan":
            return e["val"]
        n = _client_net(e["ip"] or "", nets_) if e["ip"] else None
        return n["vlan"] if n else None
    if s_["kind"] == "device" and d_["kind"] == "device" and s_["val"] == d_["val"]:
        return True
    a, b = vl(s_), vl(d_)
    return a is not None and a == b


def _ex_fields(s_, d_):
    out = {"src_kind": s_["kind"], "src": s_["val"], "src_ip": s_["ip"], "src_name": s_["name"],
           "dst_kind": d_["kind"], "dst": d_["val"],
           "dst_name": d_["net"]["name"] if d_["kind"] == "vlan" else d_["name"]}
    if d_["kind"] != "vlan":
        out["dst_ip"] = d_["ip"]
    return out


def _check_ports(proto, ports):
    """Controleert poorten ('443,1883,8000-8010'); geeft de opgeschoonde tekst terug."""
    ports = (ports or "").replace(" ", "")
    if ports:
        for p in ports.split(","):
            lo, _, hi = p.partition("-")
            if not (lo.isdigit() and 0 < int(lo) < 65536 and (not hi or (hi.isdigit() and int(lo) <= int(hi) < 65536))):
                raise OmadaError(f"Ongeldige poort '{p}' (gebruik bv. 443,1883 of 8000-8010)")
        if proto not in ("tcp", "udp", "tcpudp"):
            raise OmadaError("Kies bij poorten TCP, UDP of TCP+UDP")
    return ports


def _port_ranges(ports):
    out = []
    for p in (ports or "").split(","):
        if p:
            lo, _, hi = p.partition("-")
            out.append((int(lo), int(hi or lo)))
    return out


def _ports_text(ranges):
    """Poortbereiken samenvoegen en sorteren: [(80,80),(443,443),(8000,8001),(8001,8010)] -> '80,443,8000-8010'."""
    merged = []
    for lo, hi in sorted(ranges):
        if merged and lo <= merged[-1][1] + 1:
            merged[-1][1] = max(merged[-1][1], hi)
        else:
            merged.append([lo, hi])
    return ",".join(str(lo) if lo == hi else f"{lo}-{hi}" for lo, hi in merged)


def _covers(big, small):
    """Dekt uitzondering 'big' alles wat 'small' toestaat (zelfde bron en doel)?"""
    pb, ps = set(PROTO[big.get("proto") or "all"][0]), set(PROTO[small.get("proto") or "all"][0])
    if 256 not in pb and not ps <= pb:
        return False
    if not big.get("ports"):
        return True
    if not small.get("ports") or 256 in ps:
        return False
    rb = _port_ranges(big["ports"])
    return all(any(blo <= lo and hi <= bhi for blo, bhi in rb) for lo, hi in _port_ranges(small["ports"]))


def acl_optimize(exs, inv=None, live=None, nets_=None):
    """Verbetervoorstel voor de uitzonderingen: overbodige regels weg en regels tussen dezelfde apparaten met
    hetzelfde protocol samenvoegen tot één regel. Verandert niets; geeft voorstellen + waarschuwingen terug."""
    inv, live = inv or {}, live or {}
    groups = {}
    for x in exs:
        groups.setdefault((x["src"], x["dst_kind"], str(x["dst"]), x.get("policy") or "allow"), []).append(x)
    props = []
    for key, xs in groups.items():
        if len(xs) < 2:
            continue
        rest = list(xs)
        # a. overbodig: een andere regel staat al alles toe wat deze regel toestaat
        for x in list(rest):
            big = next((y for y in rest if y is not x and _covers(y, x) and not (_covers(x, y) and y["id"] > x["id"])), None)
            if big:
                rest.remove(x)
                props.append({"kind": "weg", "ids": [x["id"], big["id"]], "keep": big["id"],
                              "new": {**big, "retour": bool(big.get("retour") or x.get("retour")),
                                      "note": _join_notes([big, x])},
                              "before": [x, big], "why": "wordt al helemaal gedekt door de andere regel"})
        # b. samenvoegen: zelfde protocol, alleen poorten verschillen
        by_proto = {}
        for x in rest:
            if x.get("ports"):
                by_proto.setdefault(x.get("proto"), []).append(x)
        for proto, ys in by_proto.items():
            if len(ys) < 2:
                continue
            ys.sort(key=lambda y: y["id"])
            # overbodige regels die door één van deze regels gedekt worden, gaan mee in dit ene voorstel
            ids = {y["id"] for y in ys}
            absorbed = [pr for pr in props if pr["kind"] == "weg" and pr["keep"] in ids]
            for pr in absorbed:
                props.remove(pr)
            extra = [pr["before"][0] for pr in absorbed]
            allx = sorted(ys + extra, key=lambda y: y["id"])
            ports = _ports_text([r for y in ys for r in _port_ranges(y["ports"])])
            new = {**ys[0], "ports": ports, "retour": any(y.get("retour") for y in allx), "note": _join_notes(allx)}
            why = f"{len(allx)} regels met {PROTO[proto][1]} tussen dezelfde apparaten → één regel"
            props.append({"kind": "samen", "ids": [y["id"] for y in allx], "keep": ys[0]["id"], "new": new,
                          "before": allx, "why": why})
    # verouderde IP's: de regel gebruikt een ander IP dan het apparaat nu heeft
    warns, done = [], {i for pr in props for i in pr["ids"]}
    for x in exs:
        if x["id"] in done:
            continue
        upd = {}
        for side, mac, key in (("bron", x["src"], "src_ip"), ("doel", x["dst"] if x["dst_kind"] == "device" else None, "dst_ip")):
            now = (live.get(mac) or {}).get("ip") if mac else None
            if mac and x.get(key) and now and now != x[key]:
                upd[key] = now
        if not upd:
            sn = _client_net(x.get("src_ip") or "", nets_ or []) if x.get("src_ip") and nets_ else None
            dn = _client_net(x.get("dst_ip") or "", nets_ or []) if x.get("dst_ip") and nets_ else None
            if x["dst_kind"] == "device" and sn and dn and sn["vlan"] == dn["vlan"]:
                props.append({"kind": "zelfde", "ids": [x["id"]], "keep": None, "new": x, "before": [x],
                              "why": f"beide apparaten zitten in {sn['name']}; verkeer binnen één VLAN gaat niet door de "
                                     "gateway, dus deze regel doet niets"})
            continue
        new = {**x, **upd}
        sip, dip = new.get("src_ip"), new.get("dst_ip")
        sn = _client_net(sip, nets_ or []) if sip and nets_ else None
        dn = _client_net(dip, nets_ or []) if dip and nets_ else None
        if x["dst_kind"] == "device" and sn and dn and sn["vlan"] == dn["vlan"]:
            props.append({"kind": "zelfde", "ids": [x["id"]], "keep": None, "new": new, "before": [x],
                          "why": f"beide apparaten zitten nu in {sn['name']}; verkeer binnen één VLAN gaat niet door de "
                                 "gateway, dus deze regel is niet meer nodig"})
        else:
            what = ", ".join(f"{'bron' if k == 'src_ip' else 'doel'} {x[k]} → {v}" for k, v in upd.items())
            props.append({"kind": "ip", "ids": [x["id"]], "keep": x["id"], "new": new, "before": [x],
                          "why": f"IP-adres veranderd ({what}); de portal zet het nieuwe IP ook vast"})
    return props, warns


def _join_notes(xs):
    seen = []
    for x in xs:
        for n in (x.get("note") or "").split(";"):
            n = n.strip()
            if n and n not in seen:
                seen.append(n)
    return "; ".join(seen)[:200]


def _site_dir(d, a):
    """Richting van een site-regel: 'in' = binnenkomend via SD-WAN/WAN, 'out' = van hier naar een andere site."""
    if d == "out":
        return {"lanToWan": True, "lanToLan": False, "wanInIds": [], "vpnInIds": []}
    wan_in = next((r["direction"]["wanInIds"] for r in _acl_osg() + [c["raw"] for c in a.get("custom", [])]
                   if (r.get("direction") or {}).get("wanInIds")), None)
    if not wan_in:
        raise OmadaError("Geen SD-WAN/WAN-poort gevonden om de regel aan te koppelen")
    return {"lanToWan": False, "lanToLan": False, "wanInIds": wan_in, "vpnInIds": []}


def _log_rule(r):
    """Syslog per portal-regel (ACL-logboek): blokkeerregels standaard aan, toestaan alleen als ingesteld."""
    if r.get("log"):                       # per uitzondering aangezet
        return True
    c = A.cfg()
    if r.get("policy", 1) == 0:
        return bool(c.get("acllog_block", True))
    return bool(c.get("acllog_allow", False))


def pending_flag(a):
    v = a["versions"][0] if a["versions"] else {}
    return bool(a.get("custom_dirty")) or sorted(a["allow"]) != sorted(v.get("allow", [])) or \
        a["exceptions"] != v.get("exceptions", []) or a["enabled"] != v.get("enabled", False) or \
        sorted(a.get("no_wan", [])) != sorted(v.get("no_wan", [])) or \
        sorted(a.get("retour", [])) != sorted(v.get("retour", [])) or \
        sorted(a.get("invalid", [])) != sorted(v.get("invalid", []))


def custom_rules(a):
    """Eigen regels (overgenomen uit Omada of in de portal gemaakt), in de bewaarde volgorde."""
    return [{"desc": f"{PREFIX}* {c['name']}"[:512], "raw": c["raw"], "policy": c["raw"].get("policy", 1), "custom": True}
            for c in a.get("custom", [])]


PRIVATE_NETS = [{"ip": "10.0.0.0", "mask": 8}, {"ip": "172.16.0.0", "mask": 12}, {"ip": "192.168.0.0", "mask": 16}]


def desired_rules(a, nets_):
    """Bouwt de gewenste portal-regels in volgorde: uitzonderingen, toegestane VLAN-paren, blokkade."""
    by_vlan = {n["vlan"]: n for n in nets_}
    groups, rules = {}, []

    def ip_group(ip, mask=32, ports=None):
        if ports:
            name = f"{PREFIX}{ip}/{mask} :{ports}"[:64]
            groups[name] = {"name": name, "type": 1, "ipList": [{"ip": ip, "mask": mask}], "portType": 0,
                            "portList": [p.strip() for p in ports.split(",") if p.strip()]}
        else:
            name = f"{PREFIX}{ip}/{mask}"[:64]
            groups[name] = {"name": name, "type": 0, "ipList": [{"ip": ip, "mask": mask}]}
        return name

    for i, x in enumerate(a["exceptions"], 1):
        src_vlan = x.get("src_kind") == "vlan"          # bron = heel VLAN (src = VLAN-id)
        if src_vlan:
            sn_ = by_vlan.get(int(x["src"]))
            if not sn_:
                continue
        elif not x.get("src_ip"):
            continue
        proto, _ = PROTO.get(x.get("proto") or "all", PROTO["all"])
        ports = (x.get("ports") or "").replace(" ", "")
        src = ("net", sn_["id"]) if src_vlan else ("grp", ip_group(x["src_ip"]))
        stype = 0 if src_vlan else 1
        wan = False
        if x["dst_kind"] == "vlan":
            n = by_vlan.get(int(x["dst"]))
            if not n:
                continue
            if ports:
                net = ipaddress.ip_interface(n["subnet"]).network
                dst, dtype = ip_group(str(net.network_address), net.prefixlen, ports), 2
            else:
                dst, dtype = ("net", n["id"]), 0
        elif x["dst_kind"] == "inet":           # heel internet = alles behalve privé-adressen
            dst = f"{PREFIX}privé-netwerken" + (f" :{ports}" if ports else "")
            groups[dst] = {"name": dst[:64], "type": 1 if ports else 0, "ipList": PRIVATE_NETS,
                           **({"portType": 0, "portList": ports.split(",")} if ports else {})}
            dst, dtype, wan = dst[:64], (13 if ports else 12), True
        else:
            if not x.get("dst_ip"):
                continue
            dst, dtype = ip_group(x["dst_ip"], 32, ports or None), (2 if ports else 1)
            wan = x["dst_kind"] == "ip" and _client_net(x["dst_ip"], nets_) is None
        block = x.get("policy") == "block"
        rules.append({"desc": f"{PREFIX}[{i:02d}] {'blok.' if block else 'uitz.'} {_ex_label(x)}"[:512],
                      "policy": 0 if block else 1, "protocols": proto,
                      "src": src, "stype": stype, "dst": dst if dtype == 0 else ("grp", dst), "dtype": dtype,
                      "state": "auto", "log": bool(x.get("log")), "wan": wan})
        if x.get("retour") and not block and not wan:
            # retourverkeer: alles van het doel terug naar de bron toestaan, ook verbindingen die het doel zelf
            # opent (bv. de videostroom van een camera over UDP/RTP); poorten aan die kant zijn willekeurig
            if x["dst_kind"] == "vlan":
                rsrc, rstype = ("net", by_vlan[int(x["dst"])]["id"]), 0
            else:
                rsrc, rstype = ("grp", ip_group(x["dst_ip"])), 1
            rules.append({"desc": f"{PREFIX}[{i:02d}] retour {_ex_label(x)}"[:512], "policy": 1, "protocols": [256],
                          "src": rsrc, "stype": rstype, "dst": src, "dtype": stype, "state": "auto",
                          "log": bool(x.get("log"))})
    for pair in sorted(a["allow"]):
        s, d = (int(v) for v in pair.split(">"))
        if s in by_vlan and d in by_vlan:
            rules.append({"desc": f"{PREFIX}{by_vlan[s]['name']} → {by_vlan[d]['name']} toegestaan", "policy": 1,
                          "protocols": [256], "src": ("net", by_vlan[s]["id"]), "stype": 0,
                          "dst": ("net", by_vlan[d]["id"]), "dtype": 0, "state": "auto"})
            if pair in (a.get("retour") or []) and f"{d}>{s}" not in a["allow"]:
                # retour: het doel-VLAN mag zelf ook verbindingen terug openen naar de bron
                rules.append({"desc": f"{PREFIX}{by_vlan[d]['name']} → {by_vlan[s]['name']} retour", "policy": 1,
                              "protocols": [256], "src": ("net", by_vlan[d]["id"]), "stype": 0,
                              "dst": ("net", by_vlan[s]["id"]), "dtype": 0, "state": "auto"})
    # blokkade: per VLAN één regel naar alle andere VLAN's (Omada staat niet toe dat bron en doel
    # hetzelfde netwerk bevatten); alleen nieuwe verbindingen, zodat antwoorden altijd terugkomen
    for n in nets_:
        others = [m["id"] for m in nets_ if m["id"] != n["id"]]
        if others:
            rules.append({"desc": f"{PREFIX}{n['name']} → andere VLAN's dicht (nieuwe verbindingen)", "policy": 0,
                          "protocols": [256], "src": ("net", n["id"]), "stype": 0, "dst": ("nets", others), "dtype": 0,
                          "state": "new"})
    # internet dicht: alles wat het VLAN naar WAN stuurt, behalve naar privé-adressen (andere sites via SD-WAN/VPN)
    for v in sorted(a.get("no_wan") or []):
        n = by_vlan.get(int(v))
        if n:
            name = f"{PREFIX}privé-netwerken"
            groups[name] = {"name": name, "type": 0, "ipList": PRIVATE_NETS}
            rules.append({"desc": f"{PREFIX}{n['name']} → internet dicht", "policy": 0, "protocols": [256],
                          "src": ("net", n["id"]), "stype": 0, "dst": ("grp", name), "dtype": 12, "state": "auto",
                          "wan": True})
    return rules, groups


def _rule_body(r, gid):
    if r.get("raw"):                       # overgenomen / eigen regel: zoals bewaard, met portal-naam
        return {**r["raw"], "description": r["desc"]}

    def ids(v):
        kind, val = v
        if kind == "net":
            return [val]
        if kind == "nets":
            return list(val)
        return [gid[val]]
    b = {"description": r["desc"], "status": True, "policy": r["policy"], "protocols": r["protocols"],
         "sourceType": r["stype"], "sourceIds": ids(r["src"]), "destinationType": r["dtype"],
         "destinationIds": ids(r["dst"]), "syslog": _log_rule(r),
         "direction": ({"lanToWan": True, "lanToLan": False, "wanInIds": [], "vpnInIds": []} if r.get("wan") else
                       {"lanToWan": False, "lanToLan": True, "wanInIds": [], "vpnInIds": []})}
    if r["state"] == "new":
        # alleen nieuwe verbindingen; 'ongeldige' pakketten (bv. antwoorden op een verbinding die de gateway na
        # Toepassen of een herstart vergeten is) gaan door: daarmee kan niemand een verbinding openen
        b.update(stateMode=1, states={"stateNew": True, "established": False, "related": False, "invalid": False})
    elif r["state"] == "reply":
        b.update(stateMode=1, states={"stateNew": False, "established": True, "related": True, "invalid": True})
    else:
        b["stateMode"] = 0
    return b


GW_BUSY = {0: "niet verbonden", 1: "niet verbonden", 10: "bezig met inrichten", 11: "bezig met configureren",
           12: "bezig met updaten", 13: "bezig met herstarten"}


def gateway_state(sid):
    """(ok, tekst): kan de gateway nu een nieuwe configuratie aan?"""
    try:
        for d in OMADA.pages(f"/v1/{{cid}}/sites/{sid}/devices"):
            if d.get("type") == "gateway":
                if d.get("status") == 0:
                    return False, f"{d.get('name') or 'De gateway'} is niet verbonden met de controller"
                busy = GW_BUSY.get(d.get("detailStatus"))
                if busy:
                    return False, f"{d.get('name') or 'De gateway'} is {busy}"
                return True, ""
    except Exception:  # noqa: BLE001
        pass
    return True, ""


LAST_APPLY = {}
_CMP = ("status", "policy", "protocols", "sourceType", "sourceIds", "destinationType", "destinationIds", "syslog",
        "stateMode", "direction", "states")


def _norm_rule(r):
    out = {}
    for k in _CMP:
        v = r.get(k)
        if k == "states" and r.get("stateMode") != 1:
            continue
        if k == "direction":
            v = {kk: (sorted(vv) if isinstance(vv, list) else bool(vv)) for kk, vv in (v or {}).items()
                 if kk in ("lanToLan", "lanToWan", "wanInIds", "vpnInIds")}
        elif k == "states":
            v = {kk: bool(vv) for kk, vv in (v or {}).items()}
        elif isinstance(v, list):
            v = sorted(v, key=str)
        elif k in ("syslog", "status"):
            v = bool(v)
        out[k] = v
    return out


def acl_apply(a, reason="toegepast"):
    """Zet de portal-regels op de gateway. Bestaande (eigen) regels van de gebruiker blijven ongemoeid.
    Alleen wat echt verandert wordt aangepast: elke wijziging laat de gateway opnieuw configureren."""
    sid = A.cfg()["site"]
    base = f"/v1/{{cid}}/sites/{sid}"
    ok, why = gateway_state(sid)
    if not ok:
        raise OmadaError(f"{why}. Wacht tot de gateway weer 'Connected' is en probeer het dan opnieuw.")
    nets_ = OMADA.networks(sid)
    existing = _acl_osg()
    groups_now = _groups()
    # snapshot vooraf
    os.makedirs(SNAP_DIR, exist_ok=True)
    snap = os.path.join(SNAP_DIR, time.strftime("acl-%Y%m%d-%H%M%S.json"))
    json.dump({"acls": existing, "groups": [g for g in groups_now if str(g.get("name", "")).startswith(PREFIX)],
               "config": {"enabled": a["enabled"], "allow": a["allow"], "exceptions": a["exceptions"],
                          "no_wan": a.get("no_wan", []), "retour": a.get("retour", []),
                          "invalid": a.get("invalid", [])}},
              open(snap, "w"), indent=1)
    for f in sorted(os.listdir(SNAP_DIR))[:-30]:
        os.remove(os.path.join(SNAP_DIR, f))

    mine = [x for x in existing if str(x.get("description", "")).startswith(PREFIX)]
    want_rules, want_groups = desired_rules(a, nets_) if a["enabled"] else ([], {})
    import acl2
    acl2.normalize(a, nets_, _groups())            # verkeerde bron/doel-soort in eigen regels rechtzetten
    want_rules = custom_rules(a) + want_rules      # eigen regels altijd, ook als de VLAN-ACL uit staat
    adopted = {c["orig_id"] for c in a.get("custom", []) if c.get("orig_id")}
    # 2. groepen: ontbrekende maken, gewijzigde bijwerken
    gid = {}
    have = {g["name"]: g for g in groups_now if str(g.get("name", "")).startswith(PREFIX)}
    freed = []

    def free_one(gtype):
        """Omada-limiet op groepen bereikt: een portal-groep die niet meer nodig is (bv. van een oud IP) eerst
        weghalen, samen met de vervallen portal-regel(s) die hem nog gebruiken."""
        for name, g in list(have.items()):
            if name in want_groups or g.get("type") != gtype:
                continue
            for x in [x for x in mine if g["groupId"] in (x.get("sourceIds") or []) + (x.get("destinationIds") or [])]:
                OMADA.call("DELETE", f"{base}/acls/{x['id']}")
                mine.remove(x)
            OMADA.call("DELETE", f"{base}/profiles/groups/{g['type']}/{g['groupId']}")
            have.pop(name)
            freed.append(name[len(PREFIX):])
            return True
        return False

    for name, g in want_groups.items():
        if name in have:
            gid[name] = have[name]["groupId"]
            continue
        while True:
            try:
                r = OMADA.call("POST", f"{base}/profiles/groups", json=g)
                break
            except OmadaError as e:
                if "-33724" not in str(e) and "limit" not in str(e).lower():
                    raise
                if not free_one(g.get("type", 0)):
                    soort = "IP-poort-groepen" if g.get("type") == 1 else "IP-groepen"
                    raise OmadaError(f"Omada zit aan het maximum aantal {soort} (eigen groepen tellen mee). "
                                     "Voeg uitzonderingen samen (Optimalisatievoorstel), gebruik waar het kan een heel "
                                     "VLAN, of verwijder ongebruikte groepen in Omada.") from e
        gid[name] = (r or {}).get("id")
    if any(v is None for v in gid.values()):
        fresh = {g["name"]: g["groupId"] for g in _groups()}
        gid = {k: v or fresh.get(k) for k, v in gid.items()}
    # 3. alleen nieuwe of gewijzigde regels aanmaken; ongewijzigde blijven gewoon staan
    wan_err, keep, made = [], set(), 0
    by_desc = {}
    for x in mine:
        by_desc.setdefault(x.get("description"), []).append(x)
    for r in want_rules:
        body = _rule_body(r, gid)
        same = next((x for x in by_desc.get(body["description"], []) if x["id"] not in keep
                     and _norm_rule(x) == _norm_rule(body)), None)
        if same:
            keep.add(same["id"])
            continue
        try:
            OMADA.call("POST", f"{base}/acls/osg-acls", json=body)
            made += 1
        except Exception as e:  # noqa: BLE001 - internetregels als laatste; een fout daar mag de rest niet tegenhouden
            if not r.get("wan"):
                raise
            wan_err.append(f"{r['desc'][len(PREFIX):]}: {e}")
    want_rules = [r for r in want_rules if not (r.get("wan") and any(r["desc"][len(PREFIX):] in w for w in wan_err))]
    # 3a. vervallen en vervangen portal-regels weg (pas nu: de nieuwe versie staat er al)
    gone = [x for x in mine if x["id"] not in keep]
    for x in gone:
        OMADA.call("DELETE", f"{base}/acls/{x['id']}")
    # 3b. overgenomen Omada-regels: het origineel pas weghalen nu de portal-versie er staat
    for x in existing:
        if x["id"] in adopted and not str(x.get("description", "")).startswith(PREFIX):
            OMADA.call("DELETE", f"{base}/acls/{x['id']}")
    for c in a.get("custom", []):
        c.pop("orig_id", None)
    # 4. volgorde: regels van de gebruiker eerst (ongewijzigd), dan de portal-regels in onze volgorde
    if want_rules and (made or gone or adopted):
        after = _acl_osg()
        user = sorted((x for x in after if not str(x.get("description", "")).startswith(PREFIX)), key=lambda x: x["index"])
        pos = {r["desc"]: i for i, r in enumerate(want_rules)}
        portal = sorted((x for x in after if x.get("description") in pos), key=lambda x: pos[x["description"]])
        order = {x["id"]: i + 1 for i, x in enumerate(user + portal)}
        if [x["id"] for x in sorted(after, key=lambda x: x["index"])] != list(order):
            OMADA.call("POST", f"{base}/acls/modifyIndex", json={"type": "gateway", "indexes": order})
    # 5. ongebruikte portal-groepen opruimen
    for name, g in have.items():
        if name not in want_groups:
            try:
                OMADA.call("DELETE", f"{base}/profiles/groups/{g['type']}/{g['groupId']}")
            except Exception:  # noqa: BLE001
                pass
    a["versions"] = ([{"ts": int(time.time()), "enabled": a["enabled"], "allow": list(a["allow"]),
                       "no_wan": list(a.get("no_wan", [])), "retour": list(a.get("retour", [])),
                       "invalid": list(a.get("invalid", [])),
                       "exceptions": json.loads(json.dumps(a["exceptions"])), "reason": reason}] + a["versions"])[:20]
    a["applied"] = int(time.time())
    a.pop("custom_dirty", None)
    _save_acl(a)
    db.log(None, "acl", f"ACL {reason}: {len(want_rules)} portal-regel(s); {made} nieuw/gewijzigd, {len(gone)} weg, "
                        f"{len(keep)} ongewijzigd" + (f"; oude groepen eerst opgeruimd: {', '.join(freed)}" if freed else ""),
           "portal")
    LAST_APPLY.update(made=made, gone=len(gone), keep=len(keep))
    if wan_err:
        db.log(None, "acl", "Internetregel niet geplaatst: " + "; ".join(wan_err), "portal")
        if has_request_context():
            flash("Internetblokkade niet geplaatst (de rest wel): " + "; ".join(wan_err), "err")
    return len(want_rules)


def _acl_deadman():
    """Na toepassen moet de pagina binnen 3 minuten 'bevestigen'; anders terug naar de vorige versie
    (voor als je jezelf hebt buitengesloten)."""
    a = _load_acl()
    if not a.get("confirm_by") or time.time() < a["confirm_by"]:
        return
    prev = a.get("rollback") or {"enabled": False, "allow": [], "exceptions": []}
    a.update(enabled=prev["enabled"], allow=prev["allow"], exceptions=prev["exceptions"], no_wan=prev.get("no_wan", []),
             retour=prev.get("retour", []), invalid=prev.get("invalid", []))
    a.pop("confirm_by", None)
    a.pop("rollback", None)
    _save_acl(a)
    acl_apply(a, "automatisch teruggezet (niet bevestigd binnen 3 minuten)")


def _client_net(ip, nets_):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    return next((n for n in nets_ if n.get("subnet") and addr in ipaddress.ip_interface(n["subnet"]).network), None)


def _ensure_fixed_ip(sid, mac, nets_):
    """Zorg dat het apparaat een vast IP heeft (nodig: de gateway-ACL werkt op IP-adressen)."""
    if is_random_mac(mac):
        raise OmadaError("Dit apparaat gebruikt een privé-MAC en krijgt nooit een vast IP; kies een ander apparaat "
                         "of zet het privé-adres uit")
    info = OMADA.client_info(sid, mac) or {}
    ips = info.get("ipSetting") or {}
    cur = info.get("ip") or (db.device(mac) or {}).get("ip")
    if ips.get("useFixedAddr") and ips.get("ip"):
        return ips["ip"], "al vast"
    if not cur:
        raise OmadaError("Het apparaat heeft nu geen IP-adres; verbind het eerst")
    net = _client_net(cur, nets_)
    if not net:
        raise OmadaError(f"{cur} valt in geen enkel netwerk")
    if not net.get("dhcp"):
        return cur, f"let op: {net['name']} heeft geen DHCP in Omada; zorg zelf dat {cur} vast blijft"
    server = ips.get("serverMac") or OMADA.gateway_mac(sid)
    OMADA.set_fixed_ip(sid, mac, True, net["id"], cur, server)
    db.log(mac, "vast-ip", f"Vast IP {cur} ingesteld voor een ACL-uitzondering", "portal")
    return cur, "vast gezet"


@app.route("/acl", methods=["GET", "POST"])
@A.login_required
@A.configured
def acl_page():
    a = _load_acl()
    sid = A.cfg()["site"]
    if request.method == "POST":
        act = request.form.get("action")
        try:
            nets_ = OMADA.networks(sid)
            if act == "matrix":
                vl = {n["vlan"] for n in nets_}
                cells = {}                      # vakje: 0 dicht, 1 ✓, 3 ⇄
                for c_ in request.form.getlist("cell"):
                    p, _, st = c_.partition("=")
                    if ">" in p and st.isdigit() and all(v.isdigit() and int(v) in vl for v in p.split(">")) \
                            and p.split(">")[0] != p.split(">")[1]:
                        cells[p] = int(st)
                a["allow"] = sorted(p for p, st in cells.items() if st >= 1)
                a["invalid"] = []                # ✓↩ is niet meer nodig: de blokkade laat 'ongeldig' altijd door
                wan_ok = {int(v) for v in request.form.getlist("wan") if v.isdigit()}
                a["no_wan"] = sorted(v for v in vl if v not in wan_ok)
                a["retour"] = sorted(p for p, st in cells.items() if st == 3)
                _save_acl(a)
                flash("Matrix opgeslagen (nog niet toegepast)", "ok")
            elif act == "add_ex":
                proto = request.form.get("proto", "all")
                ports = _check_ports(proto, request.form.get("ports", ""))
                notes = []
                srcs = _ex_side(request.form, "src", sid, nets_, notes, multi=True)
                dsts = _ex_side(request.form, "dst", sid, nets_, notes, multi=True)
                made, skipped, base = [], [], int(time.time() * 1000)
                for s_ in srcs:
                    for d_ in dsts:
                        why = _ex_same(s_, d_, nets_)
                        if why:
                            skipped.append(f"{s_['name']} → {d_['name']}")
                            continue
                        x = {"id": base + len(made), **_ex_fields(s_, d_), "proto": proto, "ports": ports,
                             "note": request.form.get("note", "")[:200], "retour": request.form.get("retour") == "1",
                             "log": request.form.get("log") == "1",
                             "policy": "block" if request.form.get("policy") == "block" else "allow"}
                        a["exceptions"].append(x)
                        made.append(x)
                if not made:
                    raise OmadaError("Geen uitzondering gemaakt: bron en doel zitten in hetzelfde VLAN, dat verkeer gaat niet langs de gateway")
                _save_acl(a)
                msg = (f"Uitzondering toegevoegd: {_ex_label(made[0])}" if len(made) == 1
                       else f"{len(made)} uitzonderingen toegevoegd: " + "; ".join(_ex_label(x) for x in made))
                if skipped:
                    msg += f". Overgeslagen (zelfde VLAN): {', '.join(skipped)}"
                flash(f"{msg}{' — ' + '; '.join(notes) if notes else ''}. Nog niet toegepast.", "ok")
            elif act == "edit_ex":
                xid = int(request.form["id"])
                x = next((x for x in a["exceptions"] if x["id"] == xid), None)
                if not x:
                    raise OmadaError("Uitzondering niet gevonden")
                proto = request.form.get("proto", "all")
                if proto not in PROTO:
                    raise OmadaError("Onbekend protocol")
                notes, extra = [], []
                x.update(proto=proto, ports=_check_ports(proto, request.form.get("ports", "")),
                         note=request.form.get("note", "")[:200], retour=request.form.get("retour") == "1",
                         log=request.form.get("log") == "1",
                         policy="block" if request.form.get("policy") == "block" else "allow")
                if request.form.get("src_kind") and request.form.get("dst_kind"):
                    srcs = _ex_side(request.form, "src", sid, nets_, notes, multi=True)
                    dsts = _ex_side(request.form, "dst", sid, nets_, notes, multi=True)
                    combos = [(s_, d_) for s_ in srcs for d_ in dsts if not _ex_same(s_, d_, nets_)]
                    if not combos:
                        raise OmadaError("Bron en doel zitten in hetzelfde VLAN; dat verkeer gaat niet langs de gateway")
                    for k in ("src_ip", "dst_ip"):
                        x.pop(k, None)
                    x.update(_ex_fields(*combos[0]))
                    base = int(time.time() * 1000)
                    pos = a["exceptions"].index(x) + 1
                    for j, (s_, d_) in enumerate(combos[1:]):   # extra VLAN's: eigen uitzondering, direct eronder
                        y = {"id": base + j, **_ex_fields(s_, d_),
                             **{k: x.get(k) for k in ("proto", "ports", "note", "retour", "log", "policy")}}
                        a["exceptions"].insert(pos + j, y)
                        extra.append(y)
                _save_acl(a)
                flash(f"Uitzondering aangepast: {_ex_label(x)}"
                      + (f"; extra toegevoegd: {'; '.join(_ex_label(y) for y in extra)}" if extra else "")
                      + f"{' — ' + '; '.join(notes) if notes else ''}. Nog niet toegepast.", "ok")
            elif act == "opt_apply":
                live = {norm_mac(c["mac"]): c for c in clients()}
                props, _w = acl_optimize(a["exceptions"], db.devices(), live, nets_)
                pick = {int(v) for v in request.form.getlist("p")}
                done, gone = 0, set()
                for i, pr in enumerate(props):
                    if i not in pick or gone & set(pr["ids"]):
                        continue            # overlapt met een voorstel dat al is overgenomen: volgende keer opnieuw
                    for x in a["exceptions"]:
                        if x["id"] == pr["keep"]:
                            if pr["kind"] == "ip":
                                if x.get("src_ip") != pr["new"].get("src_ip"):
                                    x["src_ip"], _h = _ensure_fixed_ip(sid, x["src"], nets_)
                                if x["dst_kind"] == "device" and x.get("dst_ip") != pr["new"].get("dst_ip"):
                                    x["dst_ip"], _h = _ensure_fixed_ip(sid, x["dst"], nets_)
                            else:
                                x.update({k: pr["new"][k] for k in ("proto", "ports", "note", "retour")})
                    drop = set(pr["ids"]) - {pr["keep"]}
                    a["exceptions"] = [x for x in a["exceptions"] if x["id"] not in drop]
                    gone |= set(pr["ids"])
                    done += 1
                _save_acl(a)
                flash(f"{done} verbetering(en) overgenomen. Nog niet toegepast: controleer en klik op Toepassen.", "ok")
            elif act in ("adopt", "custom_edit", "custom_del", "site_new"):
                import acl2
                groups = _groups()
                if act == "adopt":
                    rule = next((r for r in _acl_osg() if r["id"] == request.form["rid"]), None)
                    if not rule or str(rule.get("description", "")).startswith(PREFIX):
                        raise OmadaError("Regel niet gevonden")
                    acl2.adopt(a, rule)
                    flash(f"“{rule.get('description')}” wordt bij Toepassen een portal-regel. Tot die tijd blijft het origineel staan.", "ok")
                elif act == "custom_del":
                    cid = int(request.form["id"])
                    a["custom"] = [c for c in a["custom"] if c["id"] != cid]
                    a["custom_dirty"] = True
                    flash("Regel verwijderd (nog niet toegepast)", "ok")
                else:
                    f = request.form
                    def ids(prefix):
                        vals = [v for v in f.getlist(prefix) if v]
                        if not vals:
                            raise OmadaError("Kies bij " + ("Van" if prefix == "src" else "Naar") + " minstens één netwerk of groep")
                        return acl2.resolve_type(f.get(prefix + "_neg") == "1", vals, nets_, groups), vals
                    st, sids = ids("src")
                    dt, dids = ids("dst")
                    proto = f.get("proto", "all")
                    upd = {"policy": int(f.get("policy", "1")), "status": f.get("status", "1") == "1",
                           "syslog": f.get("syslog") == "1",
                           "protocols": PROTO.get(proto, PROTO["all"])[0], "sourceType": st, "sourceIds": sids,
                           "destinationType": dt, "destinationIds": dids}
                    name = (f.get("name") or "").strip()[:200] or "regel"
                    if act == "custom_edit":
                        c = next((c for c in a["custom"] if c["id"] == int(f["id"])), None)
                        if not c:
                            raise OmadaError("Regel niet gevonden")
                        c["name"], c["raw"] = name, {**c["raw"], **upd}
                        if f.get("dir") in ("in", "out"):
                            c["raw"]["direction"] = _site_dir(f.get("dir"), a)
                    else:
                        a["custom"].append({"id": int(time.time() * 1000), "name": name, "kind": "site",
                                            "raw": {**upd, "stateMode": 0,
                                                    "direction": _site_dir(f.get("dir", "in"), a)}})
                    a["custom_dirty"] = True
                    flash(f"Regel “{name}” opgeslagen (nog niet toegepast)", "ok")
                _save_acl(a)
            elif act == "retour_ex":
                xid = int(request.form["id"])
                for x in a["exceptions"]:
                    if x["id"] == xid:
                        x["retour"] = not x.get("retour")
                        flash(f"Retourverkeer {'aan' if x['retour'] else 'uit'}: {_ex_label(x)}. Nog niet toegepast.", "ok")
                _save_acl(a)
            elif act == "del_ex":
                xid = int(request.form["id"])
                a["exceptions"] = [x for x in a["exceptions"] if x["id"] != xid]
                _save_acl(a)
                flash("Uitzondering verwijderd (nog niet toegepast)", "ok")
            elif act in ("apply", "disable", "restore"):
                prev = {"enabled": (a["versions"][0]["enabled"] if a["versions"] else False),
                        "allow": (a["versions"][0]["allow"] if a["versions"] else []),
                        "exceptions": (a["versions"][0]["exceptions"] if a["versions"] else []),
                        "no_wan": (a["versions"][0].get("no_wan", []) if a["versions"] else []),
                        "retour": (a["versions"][0].get("retour", []) if a["versions"] else []),
                        "invalid": (a["versions"][0].get("invalid", []) if a["versions"] else [])}
                if act == "disable":
                    a["enabled"] = False
                elif act == "restore":
                    v = a["versions"][int(request.form["v"])]
                    a.update(enabled=v["enabled"], allow=v["allow"], exceptions=v["exceptions"], no_wan=v.get("no_wan", []),
                             retour=v.get("retour", []), invalid=v.get("invalid", []))
                else:
                    a["enabled"] = True
                    me = _client_net(request.remote_addr or "", nets_)
                    portal_net = _client_net(request.host.split(":")[0], nets_) or next((n for n in nets_ if n["vlan"] == 1), None)
                    if (me and portal_net and me["vlan"] != portal_net["vlan"]
                            and f"{me['vlan']}>{portal_net['vlan']}" not in a["allow"]
                            and request.form.get("force") != "1"):
                        raise OmadaError(f"Je zit zelf in {me['name']} en de portal staat in {portal_net['name']}. Met deze "
                                         f"instellingen kun je de portal daarna niet meer bereiken. Zet {me['name']} → "
                                         f"{portal_net['name']} open, of vink 'toch toepassen' aan.")
                a["rollback"] = prev
                n = acl_apply(a, {"apply": "toegepast", "disable": "uitgezet", "restore": "versie teruggezet"}[act])
                a = _load_acl()
                ch = LAST_APPLY
                if not (ch.get("made") or ch.get("gone")):
                    flash(f"Niets veranderd: alle {n} portal-regels stonden al zo op de gateway; de gateway hoeft niet "
                          "opnieuw te configureren.", "ok")
                    return redirect(url_for("acl_page"))
                a["confirm_by"] = time.time() + 180
                a["rollback"] = prev
                _save_acl(a)
                flash(f"Toegepast: {n} portal-regel(s) op de gateway ({ch.get('made', 0)} nieuw of gewijzigd, "
                      f"{ch.get('gone', 0)} weg, {ch.get('keep', 0)} ongewijzigd). Deze pagina bevestigt automatisch; lukt dat niet "
                      "binnen 3 minuten, dan zet de portal de vorige instellingen terug.", "ok")
        except Exception as e:  # noqa: BLE001
            flash(f"Mislukt: {e}", "err")
        return redirect(url_for("acl_page"))

    try:
        nets_ = OMADA.networks(sid)
        existing = _acl_osg()
        cl = clients()
    except Exception as e:  # noqa: BLE001
        return render_template("error.html", error=e)
    inv = db.devices()
    user_rules = [x for x in existing if not str(x.get("description", "")).startswith(PREFIX)]
    portal_rules = [x for x in existing if str(x.get("description", "")).startswith(PREFIX)]
    want, _ = desired_rules({**a, "enabled": True}, nets_)
    act = {norm_mac(x["mac"]): x for x in cl}
    devs = []
    for mac, d in inv.items():
        x = act.get(mac, {})
        ip = x.get("ip") or d.get("ip")
        if not ip:
            continue
        devs.append({"mac": mac, "name": dev_name(mac, x, inv), "ip": ip, "online": mac in act,
                     "vlan": d.get("network") or "", "random": is_random_mac(mac)})
    def _ipkey(ip):
        try:
            return (0, int(ipaddress.ip_address(ip)))
        except ValueError:
            return (1, 0)
    devs.sort(key=lambda r: (r["vlan"], _ipkey(r["ip"]), r["name"].lower()))   # per VLAN op IP-adres
    me = _client_net(request.remote_addr or "", nets_)
    _props, _warns = acl_optimize(a["exceptions"], inv, act, nets_)
    import acl2
    groups = _groups()
    adopted_ids = {c.get("orig_id") for c in a.get("custom", []) if c.get("orig_id")}
    custom = [{**c, "label": acl2.label(c["raw"], nets_, groups), "kind": c.get("kind") or acl2.kind_of(c["raw"])}
              for c in a.get("custom", [])]
    for r in user_rules:
        r["label"] = acl2.label(r, nets_, groups)
        r["kind"] = acl2.kind_of(r)
    choices = [{"id": n["id"], "name": f"{n['name']} ({n['subnet']})", "t": "net"} for n in nets_] + \
              [{"id": g["groupId"], "name": g["name"] + ("" if not g.get("ipList") else " · " + ", ".join(
                  f"{e['ip']}/{e.get('mask', 32)}" for e in g["ipList"][:3]) + ("…" if len(g["ipList"]) > 3 else "")),
                "t": "grp"} for g in groups if g.get("type") in (0, 1)]
    test = None
    if request.args.get("t_src"):
        def _ip(v):
            if v == "internet":
                return "1.1.1.1"
            d = act.get(v) or {}
            return d.get("ip") or (inv.get(v) or {}).get("ip") or v
        tsrc, tdst = _ip(request.args["t_src"]), _ip(request.args.get("t_dst", ""))
        tport = request.args.get("t_port", "").strip()
        try:
            res, rule, notes = acl2.check(tsrc, tdst, request.args.get("t_proto", "tcp"), int(tport) if tport.isdigit() else None,
                                          existing, nets_, groups)
            back, brule, _n = acl2.check(tdst, tsrc, request.args.get("t_proto", "tcp"), None, existing, nets_, groups) \
                if request.args.get("t_dst") != "internet" else (None, None, [])
        except ValueError:
            res, rule, notes, back, brule = "onzeker", None, ["Ongeldig IP-adres"], None, None
        test = {"src": tsrc, "dst": tdst, "res": res, "rule": rule, "notes": notes, "back": back, "brule": brule,
                "pending": bool(pending_flag(a))}
    opt = (_props, _warns) if request.args.get("opt") else None
    opt_count = len(_props) + len(_warns)
    pending = bool(a.get("custom_dirty")) or sorted(a["allow"]) != sorted((a["versions"][0]["allow"] if a["versions"] else [])) or \
        a["exceptions"] != (a["versions"][0]["exceptions"] if a["versions"] else []) or \
        a["enabled"] != (a["versions"][0]["enabled"] if a["versions"] else False) or \
        sorted(a.get("no_wan", [])) != sorted((a["versions"][0].get("no_wan", []) if a["versions"] else [])) or \
        sorted(a.get("retour", [])) != sorted((a["versions"][0].get("retour", []) if a["versions"] else [])) or \
        sorted(a.get("invalid", [])) != sorted((a["versions"][0].get("invalid", []) if a["versions"] else []))
    by_vlan = {n["vlan"]: n["name"] for n in nets_}

    def vlan_name(kind, val, ip):
        if kind == "vlan":
            return by_vlan.get(int(val), str(val))
        if kind in ("ip", "inet"):
            n = _client_net(ip or "", nets_) if kind == "ip" else None
            return n["name"] if n else "internet"
        n = _client_net(ip or "", nets_) if ip else None
        return n["name"] if n else "onbekend"
    order = {n["name"]: i for i, n in enumerate(sorted(nets_, key=lambda n: n["vlan"]))}
    exv = sorted(({"x": x, "sv": vlan_name(x.get("src_kind", "device"), x["src"], x.get("src_ip")),
                   "dv": vlan_name(x["dst_kind"], x["dst"], x.get("dst_ip")), "label": _ex_label(x, inv)}
                  for x in a["exceptions"]),
                 key=lambda e: (order.get(e["sv"], 99), e["x"].get("src_kind") != "vlan", e["label"].lower()))
    for e in exv:
        e["g"] = f"{order.get(e['sv'], 99):02d}{e['sv']}"
    gw_ok, gw_why = gateway_state(sid)
    return render_template("acl.html", a=a, nets=nets_, exv=exv, gw_ok=gw_ok, gw_why=gw_why, user_rules=user_rules, portal_rules=portal_rules, want=want,
                           devs=devs, inv=inv, ex_label=_ex_label, me=me, pending=pending, proto=PROTO, opt=opt, opt_count=opt_count,
                           custom=custom, adopted_ids=adopted_ids, choices=choices, test=test, types=acl2.TYPES,
                           confirm_left=int(a["confirm_by"] - time.time()) if a.get("confirm_by") else 0)


@app.post("/acl/confirm")
@A.login_required
def acl_confirm():
    a = _load_acl()
    if a.get("confirm_by"):
        a.pop("confirm_by", None)
        a.pop("rollback", None)
        _save_acl(a)
        db.log(None, "acl", "ACL-wijziging bevestigd (portal nog bereikbaar)", "portal")
    return {"ok": True}


# =============================================================================
if os.environ.get("PORTAL_NO_SYNC") != "1":
    threading.Thread(target=_monitor_loop, daemon=True, name="monitor").start()


import dashboard  # noqa: E402,F401  - startpagina
import aplock  # noqa: E402,F401  - AP vastzetten + AP-scan
import netmap_portal  # noqa: E402,F401  - NetMap (netwerkkaart) in de portal
import optimization  # noqa: E402,F401
import health  # noqa: E402,F401  - netwerkgezondheid, Homey-meldingen, weekrapport
import acllog  # noqa: E402,F401  - ACL-logboek (syslog van de gateway)
import mdns  # noqa: E402,F401  - mDNS-regels tussen VLAN's (uitleg + beheer)
