"""netmap: wekelijkse (of handmatige) netwerkkaart van een Omada-netwerk."""
import datetime as dt
import logging
import os
import threading
import time
import traceback
from functools import wraps

from flask import Flask, Response, jsonify, request, send_from_directory

from collector import Collector
import history
from store import Store, diff

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("netmap")

DATA = os.environ.get("NETMAP_DATA", "/data")
DAYS = {"ma": 0, "di": 1, "wo": 2, "do": 3, "vr": 4, "za": 5, "zo": 6,
        "mon": 0, "tue": 1, "wed": 2, "thu": 3, "fri": 4, "sat": 5, "sun": 6}
DEFAULT_SETTINGS = {
    "schedule": {"day": os.environ.get("SCAN_DAY", "zo"), "time": os.environ.get("SCAN_TIME", "03:30")},
    "uplinks": {},
    "names": {},
    "hide": [],
    "remote_sites": [],
    "port_map": {},
    "connections": {},
}

# Koppelingen en scanopties: instelbaar in de webpagina (en de wifi-portal); omgevingsvariabelen blijven de terugvaloptie.
# (groep, veld) -> (omgevingsvariabele, geheim?)
CONN_FIELDS = {
    "omada": [("url", "OMADA_URL", False), ("client_id", "OMADA_CLIENT_ID", False), ("client_secret", "OMADA_CLIENT_SECRET", True)],
    "homey": [("url", "HOMEY_URL", False), ("token", "HOMEY_TOKEN", True)],
    "mqtt": [("host", "MQTT_HOST", False), ("port", "MQTT_PORT", False), ("user", "MQTT_USER", False),
             ("password", "MQTT_PASSWORD", True), ("seconds", "MQTT_SECONDS", False)],
    "docker": [("api", "DOCKER_API", False), ("host_ip", "DOCKER_HOST_IP", False), ("host_name", "DOCKER_HOST_NAME", False),
               ("samples", "DOCKER_SAMPLES", False), ("proc", "HOST_PROC", False)],
    "scan": [("offline_days", "OFFLINE_DAYS", False), ("keep_snapshots", "KEEP_SNAPSHOTS", False), ("probe", "PROBE", False),
             ("wifiportal_db", "WIFIPORTAL_DB", False)],
}
CLEAR = "__clear__"   # waarde om een opgeslagen instelling te wissen (dan geldt de omgevingsvariabele weer)

store = Store(DATA, keep=int(os.environ.get("KEEP_SNAPSHOTS", 52)))
app = Flask(__name__, static_folder="static", static_url_path="/static")
state = {"running": False, "started": None, "last_ok": None, "last_error": None, "last_id": None}
_lock = threading.Lock()


def settings():
    s = store.read_json("settings.json", None)
    if s is None:
        s = DEFAULT_SETTINGS
        store.write_json("settings.json", s)
    return {**DEFAULT_SETTINGS, **s}


ENV_FIRST = {"omada", "homey", "mqtt", "docker"}   # koppelingen: de omgeving van de container is leidend


LOCKED = {x.strip() for x in os.environ.get("NETMAP_LOCKED", "").split(",") if x.strip()}   # door de portal gezet


def _clean(grp, env, v):
    """Veelgemaakte invoerfouten opvangen: spaties en aanhalingstekens eromheen, adres zonder http(s)://."""
    if v is None:
        return None
    v = str(v).strip()
    while len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
        v = v[1:-1].strip()
    if v and env in ("OMADA_URL", "HOMEY_URL", "DOCKER_API") and "://" not in v:
        v = ("https://" if env == "OMADA_URL" else "http://") + v
    if v and env == "MQTT_HOST":
        v = v.split("://")[-1].rstrip("/")
    return v


def _pick(grp, stored, envv, env=""):
    stored, envv = _clean(grp, env, stored), _clean(grp, env, envv)
    return _pick_raw(grp, stored, envv, env)


def _pick_raw(grp, stored, envv, env=""):
    """(waarde, bron): koppelingen eerst uit de omgeving (oude opgeslagen waarde als terugval), scanopties eerst uit de instelling.
    Omada: de OMADA_*-waarden van de portal zijn alleen een standaard (bron 'portal'); NETMAP_OMADA_* in Docker is leidend."""
    has_s, has_e = stored not in (None, ""), envv not in (None, "")
    if grp == "omada":
        if env in LOCKED and has_e:
            return envv, "omgeving"
        return (stored, "instelling") if has_s else ((envv, "portal") if has_e else (None, "leeg"))
    if grp in ENV_FIRST:
        return (envv, "omgeving") if has_e else ((stored, "instelling") if has_s else (None, "leeg"))
    return (stored, "instelling") if has_s else ((envv, "omgeving") if has_e else (None, "leeg"))


def effective():
    """Omgevingsvariabele-naam -> waarde."""
    conn = settings().get("connections") or {}
    out = {}
    for grp, fields in CONN_FIELDS.items():
        for key, env, _secret in fields:
            v, _src = _pick(grp, (conn.get(grp) or {}).get(key), os.environ.get(env), env)
            out[env] = str(v) if v not in (None, "") else None
    return out


def public_settings():
    """Instellingen voor de browser: geheimen worden nooit teruggestuurd, wel of ze ingevuld zijn en waar ze vandaan komen."""
    s = settings()
    conn = s.get("connections") or {}
    shown, info = {}, {}
    for grp, fields in CONN_FIELDS.items():
        shown[grp], info[grp] = {}, {}
        for key, env, secret in fields:
            stored = (conn.get(grp) or {}).get(key)
            eff, src = _pick(grp, stored, os.environ.get(env), env)
            shown[grp][key] = "" if secret else (stored if stored not in (None, "") else "")
            info[grp][key] = {"env": env, "secret": secret, "source": src, "set": bool(eff),
                              "value": None if secret else (eff or "")}
    return {**s, "connections": shown, "connections_info": info}


def merge_connections(new, old):
    """Nieuwe koppelingen samenvoegen: lege geheimen = bestaande houden; __clear__ = wissen."""
    out = {}
    for grp, fields in CONN_FIELDS.items():
        o, n, g = (old or {}).get(grp) or {}, (new or {}).get(grp) or {}, {}
        for key, _env, secret in fields:
            v = n.get(key, None)
            if v == CLEAR:
                continue
            if v in (None, "") and secret:
                v = o.get(key)
            if v not in (None, ""):
                g[key] = str(v).strip() if not isinstance(v, bool) else v
        if g:
            out[grp] = g
    return out


def next_run(now=None):
    sch = settings()["schedule"]
    day = DAYS.get(str(sch.get("day", "zo")).lower()[:3], DAYS.get(str(sch.get("day", "zo")).lower()[:2], 6))
    hh, mm = (int(x) for x in str(sch.get("time", "03:30")).split(":")[:2])
    now = now or dt.datetime.now()
    cand = now.replace(hour=hh, minute=mm, second=0, microsecond=0) + dt.timedelta(days=(day - now.weekday()) % 7)
    if cand <= now:
        cand += dt.timedelta(days=7)
    return cand


def run_scan(trigger):
    with _lock:
        if state["running"]:
            return False
        state.update(running=True, started=time.time())
    try:
        cfg = effective()
        cfg["OFFLINE_DAYS"] = cfg.get("OFFLINE_DAYS") or 30
        cfg["overrides"] = settings()
        try:
            store.keep = max(1, int(cfg.get("KEEP_SNAPSHOTS") or store.keep))
        except ValueError:
            pass
        if not all(cfg[k] for k in ("OMADA_URL", "OMADA_CLIENT_ID", "OMADA_CLIENT_SECRET")):
            raise RuntimeError("OMADA_URL / OMADA_CLIENT_ID / OMADA_CLIENT_SECRET ontbreken")
        snap = Collector(cfg).scan(prev=store.load("latest"))
        try:
            hist = store.read_json("history.json", None) or history.bootstrap(store)
            new = history.record(snap, hist, time.strftime("%Y%m%d-%H%M%S", time.localtime(snap["ts"])))
            snap["findings"] = history.new_findings(snap, new) + snap.get("findings", [])
            store.write_json("history.json", hist, compact=True)
        except Exception:
            log.exception("geschiedenis")
        sid = store.save(snap, trigger)
        state.update(last_ok=time.time(), last_error=None, last_id=sid)
        log.info("scan %s klaar (%s): %s", sid, trigger, f"{len(snap['errors'])} fouten")
    except Exception as e:
        log.error("scan mislukt: %s\n%s", e, traceback.format_exc())
        state.update(last_error=f"{type(e).__name__}: {e}")
    finally:
        state["running"] = False
        st = store.read_json("state.json", {})
        st.update(last_run=time.time())
        store.write_json("state.json", st)
    return True


def scheduler():
    time.sleep(5)
    if not store.ids():
        run_scan("eerste start")
    while True:
        try:
            st = store.read_json("state.json", {})
            last = dt.datetime.fromtimestamp(st.get("last_run", 0))
            due = next_run(last)  # eerstvolgende moment na de laatste run
            if dt.datetime.now() >= due:
                run_scan("wekelijks")
        except Exception:
            log.exception("planner")
        time.sleep(30)


# ---------------------------------------------------------------- web
def auth(f):
    pw = os.environ.get("NETMAP_PASSWORD")

    @wraps(f)
    def wrapper(*a, **kw):
        if pw:
            au = request.authorization
            if not au or au.password != pw:
                return Response("Inloggen vereist", 401, {"WWW-Authenticate": 'Basic realm="netmap"'})
        return f(*a, **kw)
    return wrapper


@app.get("/")
@auth
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.get("/api/status")
@auth
def api_status():
    return jsonify({**state, "next_run": next_run().isoformat(timespec="minutes"),
                    "schedule": settings()["schedule"], "snapshots": len(store.ids())})


@app.post("/api/sync")
@auth
def api_sync():
    if state["running"]:
        return jsonify(ok=False, msg="Er loopt al een scan"), 409
    threading.Thread(target=run_scan, args=("handmatig",), daemon=True).start()
    return jsonify(ok=True)


@app.get("/api/snapshots")
@auth
def api_snapshots():
    return jsonify(store.summaries())


@app.get("/api/snapshot/<sid>")
@auth
def api_snapshot(sid):
    s = store.load(sid)
    return jsonify(s) if s else (jsonify(error="niet gevonden"), 404)


@app.get("/api/diff")
@auth
def api_diff():
    ids = store.ids()
    to = request.args.get("to") or (ids[0] if ids else None)
    frm = request.args.get("from")
    if not frm and to in ids and ids.index(to) + 1 < len(ids):
        frm = ids[ids.index(to) + 1]
    return jsonify(diff(store.load(frm) if frm else None, store.load(to) if to else None))


@app.get("/api/history")
@auth
def api_history():
    h = store.read_json("history.json", None)
    if h is None:
        h = history.bootstrap(store)
        store.write_json("history.json", h, compact=True)
    return jsonify(h)


@app.get("/api/settings")
@auth
def api_settings_get():
    return jsonify(public_settings())


@app.put("/api/settings")
@auth
def api_settings_put():
    s = request.get_json(silent=True)
    if not isinstance(s, dict):
        return jsonify(ok=False, msg="Ongeldige JSON"), 400
    sch = s.get("schedule") or {}
    try:
        assert str(sch.get("day", "zo")).lower()[:2] in DAYS or str(sch.get("day")).lower()[:3] in DAYS
        hh, mm = (int(x) for x in str(sch.get("time", "03:30")).split(":")[:2])
        assert 0 <= hh < 24 and 0 <= mm < 60
    except Exception:
        return jsonify(ok=False, msg="Planning ongeldig: dag (ma..zo) en tijd (UU:MM)"), 400
    for r in s.get("remote_sites") or []:
        if not isinstance(r, dict) or not r.get("name"):
            return jsonify(ok=False, msg="Elke externe locatie heeft minstens een 'name' nodig"), 400
    cur = settings()
    s.pop("connections_info", None)
    s["connections"] = merge_connections(s["connections"], cur.get("connections")) if "connections" in s \
        else cur.get("connections") or {}
    store.write_json("settings.json", {**DEFAULT_SETTINGS, **s})
    return jsonify(ok=True, next_run=next_run().isoformat(timespec="minutes"))


@app.post("/api/test/<grp>")
@auth
def api_test(grp):
    """Snelle verbindingstest per koppeling, met de waarden die nu gelden (of die uit het formulier, nog niet opgeslagen)."""
    body = request.get_json(silent=True) or {}
    eff = effective()
    if body:  # formulierwaarden testen zonder op te slaan; lege geheimen = huidige
        merged = merge_connections({grp: body}, settings().get("connections"))
        for key, env, _s in CONN_FIELDS.get(grp, []):
            v = (merged.get(grp) or {}).get(key)
            eff[env] = str(v) if v not in (None, "") else os.environ.get(env)
    t0 = time.time()
    try:
        if grp == "omada":
            from omada import Omada
            o = Omada(eff["OMADA_URL"], eff["OMADA_CLIENT_ID"], eff["OMADA_CLIENT_SECRET"], timeout=10)
            sites = list(o.pages("/v1/{cid}/sites"))
            msg = f"Omada {o.info.get('controllerVer', '')} · {len(sites)} site(s): " + ", ".join(x.get("name", "?") for x in sites[:6])
        elif grp == "homey":
            from homey_scan import HomeyScan
            h = HomeyScan(eff["HOMEY_URL"], eff["HOMEY_TOKEN"])
            d = h.get("/api/manager/devices/device")
            msg = f"Homey bereikbaar · {len(d)} apparaten"
        elif grp == "mqtt":
            from mqtt_scan import scan
            errs = []
            m = scan(eff["MQTT_HOST"], eff.get("MQTT_PORT") or 1883, eff.get("MQTT_USER"), eff.get("MQTT_PASSWORD"), 3, errs)
            if errs:
                raise RuntimeError("; ".join(str(e.get("msg", e)) if isinstance(e, dict) else str(e) for e in errs))
            msg = f"MQTT verbonden · {len((m or {}).get('sources') or [])} bronnen in 3 s gezien"
        elif grp == "docker":
            import requests
            r = requests.get((eff["DOCKER_API"] or "").rstrip("/") + "/containers/json", timeout=8)
            r.raise_for_status()
            msg = f"Docker-proxy bereikbaar · {len(r.json())} containers"
        else:
            return jsonify(ok=False, msg="Onbekende koppeling"), 404
        return jsonify(ok=True, msg=msg, ms=int((time.time() - t0) * 1000))
    except Exception as e:  # noqa: BLE001
        return jsonify(ok=False, msg=f"{type(e).__name__}: {e}"[:400], ms=int((time.time() - t0) * 1000))


@app.get("/healthz")
def healthz():
    return "ok"


if os.environ.get("NETMAP_NO_SCHEDULER") != "1":
    threading.Thread(target=scheduler, daemon=True).start()
