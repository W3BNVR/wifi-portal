from collections import Counter
import time
from optimization_rules import number

def plan(radios, scans):
    out = {}
    for band, suffix in (("2,4 GHz","2g"),("5 GHz","5g")):
        rows = [dict(r) for r in radios if r["band"] == band]
        counts = Counter()
        for r in sorted(rows,key=lambda r: (r["util"] is None, r["util"] or 0,r["name"])):
            raw = scans.get(r.get("mac"), {})
            stamp = number(raw.get("time"),0,1e15)
            fresh = stamp is not None and 0 <= time.time()-stamp/1000 < 86400
            measured = {}
            for x in raw.get("channel"+suffix) or []:
                c = number(x.get("chan"),1,200)
                u = number(x.get("util"),0,100)
                if c is not None and u is not None and x.get("chanWidth")==2 and fresh and raw.get("status"+suffix,raw.get("status"))==0:
                    measured[int(c)] = u
            r["scan"] = sorted(measured.items())
            r["quiet"] = min(measured,key=measured.get) if measured else None
            current = number(r["channel"],1,200)
            if band == "2,4 GHz":
                candidates = [1,6,11]
                # Spread reuse first; prefer keeping a quiet current radio when tied.
                chosen = min(candidates,key=lambda c:(counts[c], measured.get(c,101) if measured else 0,c!=current,c))
                counts[chosen]+=1
                r["proposal"]=chosen
                r["reason"]="Verdelen (20 MHz)" if chosen!=current else "Behouden"
            else:
                r["proposal"]=current
                r["reason"]="Behouden; kanaalbreedte controleren"
                if measured and current in measured and measured[current]>=70:
                    r["reason"]="Druk; beoordeel RF-scan en kanaalbreedte"
            r["status"]=raw.get("status"+suffix,raw.get("status"))
        out[band]=rows
    return out
