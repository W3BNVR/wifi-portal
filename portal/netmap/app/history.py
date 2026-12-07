"""Geschiedenis per apparaat over alle scans heen (los van de bewaarde momentopnames, die na 52 scans
worden opgeruimd): eerste en laatste keer gezien, IP-, VLAN- en aansluitingswissels."""
KEEP = 12


def _randomized(mac):
    try:
        return int(mac.replace("-", ":").split(":")[0], 16) & 0x02 == 2
    except (ValueError, IndexError):
        return False


def record(snap, hist, sid=None):
    """Voegt een scan toe aan de geschiedenis. Geeft de MAC's terug die nog nooit eerder gezien waren."""
    ts = snap["ts"]
    scans = hist.setdefault("scans", [])
    if any(x["ts"] == ts for x in scans):
        return []
    macs = hist.setdefault("macs", {})
    new, online = [], 0
    for s in snap["sites"]:
        dname = {d["mac"]: d["name"] for d in s["devices"]}
        for kind, rows in (("device", s["devices"]), ("client", s["clients"])):
            for x in rows:
                if kind == "client" and not x.get("online"):
                    # bekend bij Omada maar nu offline: onthouden, zodat hij later niet als 'nieuw' telt
                    if x["mac"] not in macs:
                        ls = x.get("last_seen")
                        macs[x["mac"]] = {"first": ls if isinstance(ls, (int, float)) and ls < ts else ts, "last": ls or None, "seen": 0,
                                          "ip": [], "vlan": [], "link": [], "name": x.get("name"), "site": s["name"], "kind": kind}
                    continue
                online += kind == "client"
                h = macs.get(x["mac"])
                if not h:
                    h = macs[x["mac"]] = {"first": ts, "seen": 0, "ip": [], "vlan": [], "link": []}
                    new.append(x["mac"])
                h.update(last=ts, name=x.get("name"), site=s["name"], kind=kind)
                h["seen"] += 1
                link = None
                if x.get("parent"):
                    link = dname.get(x["parent"], x["parent"]) + (f" · poort {x['parent_port']}" if x.get("parent_port") else "") + (
                        f" · {x['ssid']}" if x.get("wireless") and x.get("ssid") else "")
                for f, v in (("ip", x.get("ip")), ("vlan", x.get("vlan") if kind == "client" else None), ("link", link)):
                    if v is None:
                        continue
                    if not h[f] or h[f][-1][1] != v:
                        h[f].append([ts, v])
                        h[f] = h[f][-KEEP:]
    scans.append({"ts": ts, "id": sid, "online": online, "new": len(new) if len(scans) else 0})
    scans.sort(key=lambda x: x["ts"])
    return new if len(scans) > 1 else []


def bootstrap(store):
    hist = {}
    for sid in reversed(store.ids()):  # oud -> nieuw
        s = store.load(sid)
        if s:
            record(s, hist, sid)
    return hist


def new_findings(snap, new):
    out = []
    by = {}
    for s in snap["sites"]:
        for x in s["clients"] + s["devices"]:
            by[x["mac"]] = (s, x)
    for mac in new:
        if mac not in by:
            continue
        s, x = by[mac]
        guest = x.get("guest") or str(x.get("network") or "").lower().startswith(("guest", "gast"))
        rnd = _randomized(mac)
        where = (f"via wifi '{x.get('ssid')}'" if x.get("wireless") else "bedraad") + (f", VLAN {x.get('vlan')}" if x.get("vlan") is not None else "")
        out.append({"sev": "info" if guest or rnd else "warn", "kind": "new", "site": s["name"],
                    "title": f"Nieuw apparaat: {x.get('name')}",
                    "detail": f"Nog nooit eerder gezien. {x.get('vendor') or 'Onbekend merk'} · {x.get('ip') or '?'} · {where}"
                              + (". Wisselend (privé) MAC-adres: vaak een telefoon die opnieuw verbindt." if rnd else "."),
                    "refs": [mac]})
    return out
