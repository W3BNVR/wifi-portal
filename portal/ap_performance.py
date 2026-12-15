"""Read-only AP performance from inventory, channel and client snapshots."""
from collections import Counter
from optimization_rules import number

def mac_key(value):
    return str(value or "").replace("-", "").replace(":", "").lower()

def performance(devices, radios, clients):
    entries = {}
    def entry(mac, name):
        key = mac_key(mac)
        if not key:
            return None
        return entries.setdefault(key, dict(name=name or mac, model=None, status=None,
            radios=[], signals=Counter(), clients=0, weakest=None))
    for d in devices:
        if str(d.get("type")).lower() != "ap":
            continue
        ap = entry(d.get("mac"), d.get("name"))
        if ap is not None:
            ap.update(model=d.get("modelName") or d.get("model"), status=d.get("status"))
    for r in radios:
        ap = entry(r.get("mac"), r.get("name"))
        if ap is not None:
            ap["radios"].append(dict(r, clients=number(r.get("clients"),0,100000)))
    unmatched = 0
    for c in clients or []:
        if not c.get("wireless") or not c.get("active",True):
            continue
        ap = entries.get(mac_key(c.get("apMac")))
        if ap is None and not c.get("apMac") and c.get("apName"):
            matches = [a for a in entries.values() if a["name"]==c["apName"]]
            ap = matches[0] if len(matches)==1 else None
        if ap is None:
            unmatched += 1
            continue
        v = number(c.get("rssi"),-120,-1)
        ap["clients"] += 1
        quality = "unknown" if v is None else "good" if v>=-60 else "fair" if v>=-70 else "weak"
        ap["signals"][quality] += 1
        if v is not None:
            ap["weakest"] = v if ap["weakest"] is None else min(v,ap["weakest"])
    busy = 0
    values = []
    for ap in entries.values():
        loads = [r for r in ap["radios"] if r["util"] is not None]
        values.extend(r["util"] for r in loads)
        high = [r["band"] for r in loads if r["util"]>=70]
        busy += len(high)
        ap["radios"].sort(key=lambda r:r["band"])
        ap["measured"] = ap["clients"]-ap["signals"]["unknown"]
        if high:
            ap["advice"],ap["severity"] = "Drukke radio: "+", ".join(high)+". Controleer belasting over tijd.", "warn"
        elif ap["signals"]["weak"]:
            ap["advice"],ap["severity"] = f'{ap["signals"]["weak"]} zwakke client(s). Controleer afstand en dekking.', "warn"
        elif clients is None:
            ap["advice"],ap["severity"] = "Clientgegevens niet beschikbaar.", "neutral"
        elif ap["measured"]:
            ap["advice"],ap["severity"] = "Geen zwakke clients in deze meting.", "ok"
        elif ap["clients"]:
            ap["advice"],ap["severity"] = "Geen RSSI-metingen beschikbaar.", "neutral"
        else:
            ap["advice"],ap["severity"] = "Geen actieve clients in de clientlijst.", "neutral"
    return dict(aps=sorted(entries.values(),key=lambda a:a["name"].lower()),
        mean=round(sum(values)/len(values)) if values else None,
        measured_radios=len(values), busy=busy, unmatched=unmatched, clients_available=clients is not None)
