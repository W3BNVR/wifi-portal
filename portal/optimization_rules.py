import math

def number(value, low, high):
    try:
        n = float(value)
        return n if math.isfinite(n) and low <= n <= high else None
    except (TypeError, ValueError):
        return None

def analyze(clients, channels, threshold=-72):
    findings, radios, wifi = [], [], []
    def add(level, subject, evidence, advice):
        findings.append(dict(level=level, subject=subject, evidence=evidence, advice=advice))
    for c in clients:
        if not c.get("active", True) or not c.get("wireless"):
            continue
        rssi = number(c.get("rssi"), -120, -1)
        name = c.get("name") or c.get("hostName") or c.get("mac") or "Onbekend"
        wifi.append(dict(name=name, ap=c.get("apName") or "Onbekend", rssi=rssi))
        if rssi is not None and rssi < threshold:
            add("Hoog" if rssi <= -80 else "Middel", name, f"RSSI {rssi:g} dBm",
                "Controleer afstand, obstakels en bereik van andere AP's; wijzig zendvermogen niet blind.")
    for band, key in (("2,4 GHz","channels2g"),("5 GHz","channels5g"),("6 GHz","channels6g")):
        for group in channels.get(key) or []:
            channel = group.get("channel")
            aps = group.get("apWithClientInfoList") or []
            for ap in aps:
                name = ap.get("name") or ap.get("mac") or "Onbekend"
                util = number(ap.get("channelUtilization"), 0, 100)
                radios.append(dict(mac=ap.get("mac"), name=name, band=band, channel=channel, util=util, clients=ap.get("clientNum")))
                if util is not None and util >= 70:
                    add("Hoog" if util >= 85 else "Middel", name, f"{band}, kanaal {channel}: {util:g}% bezet",
                        "Controleer langdurige kanaalbelasting en naburige netwerken; overweeg een rustiger kanaal.")
            if len(aps) > 1:
                add("Info", f"{band} kanaal {channel}", f"{len(aps)} AP's op hetzelfde kanaal",
                    "Controleer of de AP's elkaar horen. Kanaalhergebruik is normaal bij voldoende afstand.")
            if band == "2,4 GHz" and channel is not None and str(channel) not in ("1","6","11"):
                add("Info", f"{band} kanaal {channel}", "Afwijkend van het gangbare 1/6/11-plan",
                    "Beoordeel lokale interferentie en gebruik bij voorkeur 20 MHz; kies kanalen op basis van metingen.")
    findings.sort(key=lambda f: {"Hoog":0,"Middel":1,"Info":2}[f["level"]])
    return dict(findings=findings, radios=radios, wifi=wifi,
                measured=sum(c["rssi"] is not None for c in wifi),
                radio_measured=sum(r["util"] is not None for r in radios))
