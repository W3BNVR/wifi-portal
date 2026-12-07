"""Homey: Zigbee-mesh (met routes/hops), Thread-mesh (met linkkwaliteit) en Matter-apparaten.
Alleen lezen. Netwerk- en beveiligingssleutels die de API teruggeeft worden nooit overgenomen:
we kopiëren alleen de velden die we nodig hebben."""
from collections import deque

import requests
import urllib3

from omada import norm_mac

urllib3.disable_warnings()


class HomeyScan:
    def __init__(self, url, token):
        self.url, self.token = url.rstrip("/"), token
        self.s = requests.Session()
        self.s.verify = False
        self.s.headers["Authorization"] = f"Bearer {token}"

    def get(self, path):
        r = self.s.get(self.url + path, timeout=20)
        r.raise_for_status()
        return r.json()

    def scan(self, errors):
        out = {"hub": None, "zigbee": None, "thread": None, "matter": [], "counts": {}}
        try:
            sysi = self.get("/api/manager/system/")
        except Exception as e:
            errors.append(f"Homey: niet bereikbaar ({e})")
            return None
        out["hub"] = {"model": sysi.get("homeyModelName"), "version": sysi.get("homeyVersion"),
                      "ip": sysi.get("ethernetAddress") or sysi.get("wifiAddress"),
                      "mac": norm_mac(sysi.get("ethernetMac") or sysi.get("wifiMac") or "")}
        devices, zones = {}, {}
        try:
            devices = self.get("/api/manager/devices/device")
            zones = {k: v.get("name") for k, v in self.get("/api/manager/zones/zone").items()}
        except Exception as e:
            errors.append(f"Homey-apparaten: {e}")
        name_by_id = {k: v.get("name") for k, v in devices.items()}
        out["counts"] = {"devices": len(devices)}

        # ---------------- Zigbee
        try:
            z = self.get("/api/manager/zigbee/state")
            cs = z.get("controllerState") or {}
            routes = cs.get("routes") or {}
            nodes, coord = [], None
            for n in (z.get("nodes") or {}).values():
                t = (n.get("type") or n.get("deviceType") or "").lower()
                nwk = n.get("networkAddress", n.get("nwkAddr"))
                if t == "coordinator" or nwk == 0:
                    coord = nwk if nwk is not None else 0
                    continue
                path = routes.get(str(nwk))
                st = n.get("stats") or {}
                nodes.append({"nwk": nwk, "ieee": n.get("ieeeAddress") or n.get("ieeeAddr"), "name": (n.get("name") or n.get("modelId") or "").strip(),
                              "type": "router" if t == "router" else "end" if t.startswith("end") else "onbekend",
                              "model": n.get("modelId"), "vendor": n.get("manufacturerName"),
                              "last_seen": (n.get("lastSeen") or 0) // 1000 or None,
                              "path": path, "hops": (len(path) + 1) if path is not None else None,
                              "tx": st.get("tx"), "tx_err": st.get("txError")})
            by_nwk = {n["nwk"]: n for n in nodes}
            for n in nodes:  # ouder = laatste hop op de route, anders de coördinator
                n["parent"] = n["path"][-1] if n["path"] else 0
                if n["parent"] not in by_nwk and n["parent"] != 0:
                    n["parent"] = 0
            out["zigbee"] = {"channel": cs.get("channel"), "pan": cs.get("panId"), "coordinator": coord or 0,
                             "nodes": sorted(nodes, key=lambda n: (n["hops"] or 99, n["name"] or ""))}
        except Exception as e:
            errors.append(f"Homey Zigbee: {e}")

        # ---------------- Matter
        matter_by_ip = {}
        try:
            for m in (self.get("/api/manager/matter/nodes") or {}).values():
                net = m.get("network") or {}
                feat = net.get("threadFeatures") or {}
                bi = m.get("basicInformation") or {}
                dev_ids = [d.get("homeyDeviceId") for d in m.get("devices") or []]
                name = next((name_by_id.get(i) for i in dev_ids if name_by_id.get(i)), None) or bi.get("productName")
                ent = {"name": name, "vendor": bi.get("vendorName"), "product": bi.get("productName"),
                       "network": net.get("type"), "ip": m.get("ipAddress"),
                       "sleepy": bool(feat.get("isSleepyEndDeviceCapable")) and not feat.get("isRouterCapable"),
                       "router_capable": bool(feat.get("isRouterCapable")), "bridge": bool(m.get("bridgeDeviceId"))}
                out["matter"].append(ent)
                if ent["ip"]:
                    matter_by_ip[ent["ip"].lower()] = ent
        except Exception as e:
            errors.append(f"Homey Matter: {e}")

        # ---------------- Thread
        try:
            topo = self.get("/api/manager/thread/topology") or []
            tnodes, br = [], None
            for t in topo:
                ips = [str(i).lower() for i in t.get("ipAddresses") or []]
                if any(":ff:fe00:fc" in i for i in ips) and br is None:
                    br = t["rloc"]  # leider/border router heeft de ALOC-adressen
                match = next((matter_by_ip[i] for i in ips if i in matter_by_ip), None)
                tnodes.append({"rloc": t["rloc"], "ext": t.get("extendedAddress"),
                               "type": "router" if t.get("type") == "router" else "child",
                               "links": [{"rloc": l["rloc"], "q": l.get("quality")} for l in t.get("links") or []],
                               "name": match["name"] if match else None, "matter": bool(match)})
            byr = {n["rloc"]: n for n in tnodes}
            if br is not None:
                byr[br]["name"] = byr[br]["name"] or "Homey (border router)"
                byr[br]["border_router"] = True
            # hops vanaf de border router (BFS)
            if br is not None:
                adj = {r: set() for r in byr}  # links gelden in beide richtingen
                for n in tnodes:
                    for l in n["links"]:
                        if l["rloc"] in byr:
                            adj[n["rloc"]].add(l["rloc"]); adj[l["rloc"]].add(n["rloc"])
                dist, q = {br: 0}, deque([br])
                while q:
                    cur = q.popleft()
                    for nb in adj[cur]:
                        if nb not in dist:
                            dist[nb] = dist[cur] + 1
                            q.append(nb)
                for n in tnodes:
                    n["hops"] = dist.get(n["rloc"])
            # slapende kinderen hebben geen IP in de topologie: kandidaten noemen
            unmatched = [m["name"] for m in out["matter"] if m["network"] == "thread" and m["sleepy"]
                         and not any(n["name"] == m["name"] for n in tnodes)]
            for n in tnodes:
                if n["type"] == "child":
                    n["parent"] = n["links"][0]["rloc"] if n["links"] else None
                    if not n["name"]:
                        n["candidates"] = unmatched
            out["thread"] = {"border_router": br, "nodes": tnodes}
        except Exception as e:
            errors.append(f"Homey Thread: {e}")
        out["zones"] = len(zones)
        return out
