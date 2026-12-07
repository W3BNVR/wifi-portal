"""Momentopnames op schijf + verschillen tussen twee scans."""
import json
import os
import threading
import time

FIELDS = ("name", "ip", "vlan", "parent", "parent_port", "ssid", "online")
FIELD_NL = {"name": "naam", "ip": "IP", "vlan": "VLAN", "parent": "aangesloten op", "parent_port": "poort",
            "ssid": "SSID", "online": "online"}


class Store:
    def __init__(self, root, keep=52):
        self.root = root
        self.dir = os.path.join(root, "snapshots")
        os.makedirs(self.dir, exist_ok=True)
        self.keep = keep
        self._lock = threading.Lock()

    # -- snapshots -------------------------------------------------------
    def ids(self):
        return sorted((f[:-5] for f in os.listdir(self.dir) if f.endswith(".json")), reverse=True)

    def load(self, sid):
        if sid == "latest":
            ids = self.ids()
            if not ids:
                return None
            sid = ids[0]
        if not sid or "/" in sid or ".." in sid:
            return None
        p = os.path.join(self.dir, sid + ".json")
        if not os.path.exists(p):
            return None
        with open(p) as f:
            snap = json.load(f)
        snap["id"] = sid
        return snap

    def save(self, snap, trigger):
        sid = time.strftime("%Y%m%d-%H%M%S", time.localtime(snap["ts"]))
        snap["trigger"] = trigger
        with self._lock:
            tmp = os.path.join(self.dir, sid + ".tmp")
            with open(tmp, "w") as f:
                json.dump(snap, f, separators=(",", ":"))
            os.replace(tmp, os.path.join(self.dir, sid + ".json"))
            for old in self.ids()[self.keep:]:
                os.remove(os.path.join(self.dir, old + ".json"))
        return sid

    def summaries(self):
        out = []
        cache = getattr(self, "_sum", {})
        for sid in self.ids():
            if sid in cache:
                out.append(cache[sid]); continue
            try:
                s = self.load(sid)
            except Exception:
                continue
            out.append({"id": sid, "ts": s["ts"], "trigger": s.get("trigger"),
                        "sites": len(s["sites"]), "devices": sum(len(x["devices"]) for x in s["sites"]),
                        "clients": sum(len(x["clients"]) for x in s["sites"]),
                        "online": sum(1 for x in s["sites"] for c in x["clients"] if c.get("online")),
                        "errors": len(s.get("errors") or [])})
            cache[sid] = out[-1]
        self._sum = cache
        return out

    # -- json-bestanden (instellingen/status) ---------------------------
    def read_json(self, name, default):
        p = os.path.join(self.root, name)
        try:
            with open(p) as f:
                return json.load(f)
        except (OSError, ValueError):
            return default

    def write_json(self, name, data, compact=False):
        p = os.path.join(self.root, name)
        with open(p + ".tmp", "w") as f:
            json.dump(data, f, ensure_ascii=False, **({"separators": (",", ":")} if compact else {"indent": 2}))
        os.replace(p + ".tmp", p)


def _items(snap):
    out = {}
    for s in snap.get("sites", []):
        for d in s.get("devices", []):
            out[d["mac"]] = dict(d, kind="device", site=s["name"])
        for c in s.get("clients", []):
            out[c["mac"]] = dict(c, kind="client", site=s["name"])
    return out


def diff(old, new):
    """Wat is er nieuw / verdwenen / verplaatst tussen twee momentopnames."""
    if not old or not new:
        return {"from": (old or {}).get("id"), "to": (new or {}).get("id"), "added": [], "removed": [],
                "changed": [], "tunnels": []}
    a, b = _items(old), _items(new)
    names = {m: x.get("name") for m, x in {**a, **b}.items()}
    added = [{"mac": m, "name": x["name"], "kind": x["kind"], "site": x["site"], "vlan": x.get("vlan")}
             for m, x in b.items() if m not in a]
    removed = [{"mac": m, "name": x["name"], "kind": x["kind"], "site": x["site"], "vlan": x.get("vlan")}
               for m, x in a.items() if m not in b]
    changed = []
    for m in a.keys() & b.keys():
        ch = {}
        for f in FIELDS:
            va, vb = a[m].get(f), b[m].get(f)
            if f in ("parent_port", "ssid", "ip", "parent") and (va is None or vb is None):
                continue  # onbekend is geen wijziging (bv. offline client)
            if va != vb:
                if f == "parent":
                    va, vb = names.get(va, va), names.get(vb, vb)
                ch[FIELD_NL[f]] = [va, vb]
        if ch:
            changed.append({"mac": m, "name": b[m]["name"], "kind": b[m]["kind"], "site": b[m]["site"], "changes": ch})
    ta = {t["id"]: t for t in old.get("tunnels", [])}
    tun = []
    for t in new.get("tunnels", []):
        o = ta.get(t["id"])
        if not o:
            tun.append({"name": t["name"], "change": "nieuw"})
        elif (o.get("enabled"), o.get("up")) != (t.get("enabled"), t.get("up")):
            tun.append({"name": t["name"], "change": f"status {o.get('up')} → {t.get('up')}"})
    changed.sort(key=lambda x: (x["kind"] != "device", x["name"] or ""))
    return {"from": old.get("id"), "to": new.get("id"), "added": added, "removed": removed,
            "changed": changed, "tunnels": tun}
