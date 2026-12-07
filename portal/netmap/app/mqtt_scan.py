"""MQTT: luistert een paar seconden passief mee (alleen abonneren, nooit publiceren) en
vat de topics samen per 'bron' (eerste topic-niveau, bv. zigbee2mqtt, OTGW, frigate)."""
import time

import paho.mqtt.client as mqtt


def scan(host, port, user, password, seconds, errors):
    topics, sys = {}, {}
    state = {"ok": None}

    def on_connect(c, u, flags, rc, props=None):
        rc = getattr(rc, "value", rc)
        state["ok"] = rc == 0
        if rc == 0:
            c.subscribe([("#", 0), ("$SYS/#", 0)])
        else:
            state["err"] = f"MQTT-login geweigerd (code {rc})"

    def on_message(c, u, m):
        t = m.topic
        if t.startswith("$SYS/"):
            if len(sys) < 200:
                try:
                    sys[t] = m.payload.decode(errors="replace")[:60]
                except Exception:
                    pass
            return
        root = t.split("/")[0] or "/"
        e = topics.setdefault(root, {"root": root, "topics": set(), "messages": 0, "retained": 0, "children": set()})
        e["messages"] += 1
        e["retained"] += 1 if m.retain else 0
        if len(e["topics"]) < 400:
            e["topics"].add(t)
        parts = t.split("/")
        if len(parts) > 1 and len(e["children"]) < 200 and parts[1] not in ("bridge", "set", "get"):
            e["children"].add(parts[1])

    try:
        c = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id=f"netmap-{int(time.time())}", clean_session=True)
    except AttributeError:  # oudere paho
        c = mqtt.Client(client_id=f"netmap-{int(time.time())}", clean_session=True)
    if user:
        c.username_pw_set(user, password or None)
    c.on_connect, c.on_message = on_connect, on_message
    try:
        c.connect(host, int(port), keepalive=30)
    except Exception as e:
        errors.append(f"MQTT: geen verbinding met {host}:{port} ({e})")
        return None
    c.loop_start()
    end = time.time() + seconds
    while time.time() < end:
        if state["ok"] is False:
            break
        time.sleep(.2)
    c.loop_stop()
    try:
        c.disconnect()
    except Exception:
        pass
    if state["ok"] is False:
        errors.append(state.get("err", "MQTT-login mislukt"))
        return None
    clients = next((v for k, v in sys.items() if k.endswith("clients/connected")), None)
    return {"broker": f"{host}:{port}", "seconds": seconds, "clients_connected": clients,
            "sources": sorted(({"root": e["root"], "topics": len(e["topics"]), "messages": e["messages"],
                                "retained": e["retained"], "children": sorted(e["children"])[:60]}
                               for e in topics.values()), key=lambda x: -x["messages"])}
