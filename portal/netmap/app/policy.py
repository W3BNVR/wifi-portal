"""Toegang en inzicht per site: ACL's (Omada + wifi-portal), port forwards / blootstelling,
poortstatistiek en PoE, kanaalbezetting en IP-beheer. Plus analyse: VLAN-matrix, 'mag A naar B?'
en bevindingen (verouderde IP's, afwijkingen portal↔Omada, live verkeer dat volgens de regels niet zou mogen …).
Alles alleen lezen."""
import ipaddress
import json
import os
import re

from omada import OmadaError, norm_mac

PROTO = {256: "alles", 6: "TCP", 17: "UDP", 1: "ICMP"}
SPEED = {1: 10, 2: 100, 3: 1000, 4: 2500, 5: 10000, 6: 5000}
SENSITIVE = {22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP", 3306: "MySQL", 5432: "Postgres", 6379: "Redis",
             27017: "MongoDB", 1883: "MQTT", 8443: "Omada", 8043: "Omada", 2375: "Docker API", 9000: "Portainer"}


def _pages(o, path):
    return list(o.pages(path))


def _try(errors, label, fn, default=None):
    try:
        return fn()
    except OmadaError as e:
        if e.code not in (-1001, 400, 404, -1007):
            errors.append(f"{label}: {e}")
    except Exception as e:
        errors.append(f"{label}: {e!r}")
    return default


def _ports(spec):
    """'80,443,8000-8010' -> [(80,80),(443,443),(8000,8010)]"""
    out = []
    for part in re.split(r"[,\s]+", str(spec or "")):
        if not part:
            continue
        a, _, b = part.partition("-")
        try:
            out.append((int(a), int(b or a)))
        except ValueError:
            pass
    return out


# ------------------------------------------------------------------ verzamelen
def collect(o, site, errors):
    sid, lbl = site["id"], site["name"]
    pol = {"groups": {}, "rules": [], "forwards": [], "nat11": [], "upnp": None, "portstats": {}, "poe": {},
           "channels": {}, "dhcp": {"reserved": [], "leases": 0}}
    groups = _try(errors, f"{lbl} groepen", lambda: o.call("GET", f"/v1/{{cid}}/sites/{sid}/profiles/groups"), []) or []
    for g in groups if isinstance(groups, list) else groups.get("data", []):
        cidrs = []
        for ip in g.get("ipList") or []:
            try:
                cidrs.append(str(ipaddress.ip_network(f"{ip['ip']}/{ip.get('mask', 32)}", strict=False)))
            except (ValueError, KeyError):
                pass
        ports = []
        for p in g.get("portList") or g.get("ipPortList") or []:
            ports += _ports(p if isinstance(p, str) else p.get("port") or p.get("ports"))
        for ip in g.get("ipList") or []:  # IP-poortgroepen hebben soms per IP een poort
            ports += _ports(ip.get("port") or ip.get("portList"))
        pol["groups"][g.get("groupId")] = {"name": g.get("name"), "type": g.get("type"), "cidrs": cidrs, "ports": ports,
                                           "descr": [ip.get("description") for ip in g.get("ipList") or [] if ip.get("description")]}
    net_by_id = {n["id"]: n for n in site["networks"]}

    def endpoint(t, ids):
        ep = {"type": {0: "netwerk", 1: "IP-groep", 2: "IP-poortgroep", 9: "locatie"}.get(t, f"type {t}"), "ids": ids,
              "labels": [], "cidrs": [], "ports": [], "vlans": []}
        for i in ids or []:
            if t == 0 and i in net_by_id:
                n = net_by_id[i]
                ep["labels"].append(n["name"]); ep["vlans"].append(n["vlan"])
                try:
                    ep["cidrs"].append(str(ipaddress.ip_interface(n["subnet"]).network))
                except ValueError:
                    pass
            elif i in pol["groups"]:
                g = pol["groups"][i]
                ep["labels"].append(g["name"]); ep["cidrs"] += g["cidrs"]; ep["ports"] += g["ports"]
            else:
                ep["labels"].append(str(i))
        return ep

    for layer, path in (("gateway", "osg-acls"), ("switch", "osw-acls"), ("eap", "eap-acls")):
        rows = _try(errors, f"{lbl} {layer}-ACL's", lambda: _pages(o, f"/v1/{{cid}}/sites/{sid}/acls/{path}"), []) or []
        for a in rows:
            d = a.get("direction") or {}
            dirs = [k for k, v in (("LAN→LAN", d.get("lanToLan")), ("LAN→WAN", d.get("lanToWan")),
                                   ("WAN in", d.get("wanInIds")), ("VPN in", d.get("vpnInIds"))) if v]
            st = a.get("states") or {}
            pol["rules"].append({
                "id": a.get("id"), "layer": layer, "index": a.get("index"), "name": a.get("description") or a.get("name") or "",
                "enabled": bool(a.get("status")), "action": "toestaan" if a.get("policy") == 1 else "blokkeren",
                "protos": [PROTO.get(p, str(p)) for p in a.get("protocols") or []],
                "dirs": dirs or (["LAN→LAN"] if layer != "gateway" else []),
                "new_only": a.get("stateMode") == 1 and st.get("stateNew") and not st.get("established"),
                "src": endpoint(a.get("sourceType"), a.get("sourceIds")),
                "dst": endpoint(a.get("destinationType"), a.get("destinationIds")),
                "portal": str(a.get("description", "")).startswith("portal:")})
    pol["rules"].sort(key=lambda r: ({"gateway": 0, "switch": 1, "eap": 2}[r["layer"]], r["index"] or 0))

    for f in _try(errors, f"{lbl} port forwards", lambda: _pages(o, f"/v1/{{cid}}/sites/{sid}/nat/port-forwardings"), []) or []:
        pol["forwards"].append({"name": f.get("name"), "enabled": bool(f.get("status")), "ext": f.get("externalPort"),
                                "ip": f.get("forwardIp"), "port": f.get("forwardPort"),
                                "proto": {1: "TCP+UDP", 2: "TCP", 3: "UDP"}.get(f.get("protocol"), str(f.get("protocol"))),
                                "limited": f.get("limitedAddresses") or [], "any_source": f.get("from") in (0, None),
                                "dmz": bool(f.get("dMZ"))})
    for n in _try(errors, f"{lbl} 1:1 NAT", lambda: _pages(o, f"/v1/{{cid}}/sites/{sid}/nat/one-to-one-nat"), []) or []:
        pol["nat11"].append({"name": n.get("name"), "enabled": bool(n.get("status")), "ip": n.get("privateIp") or n.get("internalIp")})
    up = _try(errors, f"{lbl} UPnP", lambda: o.call("GET", f"/v1/{{cid}}/sites/{sid}/upnp"), {}) or {}
    pol["upnp"] = up.get("enable")

    for p in _try(errors, f"{lbl} poortstatus", lambda: _pages(o, f"/v1/{{cid}}/sites/{sid}/switches/ports/poe-info"), []) or []:
        ps = p.get("portStatus") or {}
        pol["portstats"].setdefault(norm_mac(p.get("switchMac")), {})[str(p.get("port"))] = {
            "up": ps.get("linkStatus") == 1, "speed": SPEED.get(ps.get("linkSpeed")), "duplex": "vol" if ps.get("duplex") == 2 else "half" if ps.get("duplex") == 1 else None,
            "tx": ps.get("tx"), "rx": ps.get("rx"), "txr": ps.get("txRate"), "rxr": ps.get("rxRate"),
            "poe_w": ps.get("poePower") if ps.get("poe") else None, "stp_block": bool(ps.get("stpDiscarding"))}
    for s in _try(errors, f"{lbl} PoE", lambda: o.call("GET", f"/v1/{{cid}}/sites/{sid}/dashboard/poe-usage"), []) or []:
        pol["poe"][norm_mac(s.get("mac"))] = {"used": s.get("totalPowerUsed"), "total": s.get("totalPower"), "pct": s.get("totalPercentUsed")}
    ch = _try(errors, f"{lbl} kanalen", lambda: o.call("GET", f"/v1/{{cid}}/sites/{sid}/dashboard/channels"), {}) or {}
    for band, key in (("2.4 GHz", "channels2g"), ("5 GHz", "channels5g"), ("6 GHz", "channels6g")):
        for c in ch.get(key) or []:
            for ap in c.get("apWithClientInfoList") or []:
                pol["channels"].setdefault(norm_mac(ap.get("mac")), []).append(
                    {"band": band, "channel": c.get("channel"), "util": ap.get("channelUtilization"), "clients": ap.get("clientNum"),
                     "shared_with": [x.get("name") for x in c.get("apWithClientInfoList") if x.get("mac") != ap.get("mac")]})
    gw = next((d for d in site["devices"] if d["type"] == "gateway"), None)
    if gw:
        rows = _try(errors, f"{lbl} DHCP", lambda: _pages(o, f"/v1/{{cid}}/sites/{sid}/gateways/{gw['mac']}/dhcp/user-list"), []) or []
        pol["dhcp"]["leases"] = len(rows)
        pol["dhcp"]["reserved"] = [norm_mac(r.get("macAddress")) for r in rows if r.get("type") == 0]
        pol["dhcp"]["by_ip"] = {}
        for r in rows:
            pol["dhcp"]["by_ip"].setdefault(r.get("ipAddress"), []).append(norm_mac(r.get("macAddress")))
    return pol


def read_portal_acl(db_path):
    """acl.json van de wifi-portal (naast portal.db), alleen-lezen."""
    if not db_path:
        return None
    p = os.path.join(os.path.dirname(db_path), "acl.json")
    try:
        with open(p) as f:
            a = json.load(f)
    except (OSError, ValueError):
        return None
    return {"enabled": a.get("enabled"), "allow": a.get("allow") or [], "applied": a.get("applied"),
            "exceptions": [{k: e.get(k) for k in ("id", "src_kind", "src", "src_ip", "src_name", "dst_kind", "dst", "dst_ip", "dst_name",
                                                   "proto", "ports", "note")} for e in a.get("exceptions") or []]}


# ------------------------------------------------------------------ evaluatie
def _in(ip, cidrs):
    try:
        a = ipaddress.ip_address(ip)
    except (ValueError, TypeError):
        return False
    for c in cidrs:
        try:
            if a in ipaddress.ip_network(c, strict=False):
                return True
        except ValueError:
            pass
    return False


def _port_ok(ep, port):
    return not ep["ports"] or port is None or any(a <= int(port) <= b for a, b in ep["ports"])


def evaluate(pol, src_ip, dst_ip, proto="TCP", port=None, nets=None):
    """Eerste passende gateway-regel (LAN→LAN) wint; geen regel = toegestaan (Omada-standaard)."""
    if nets:
        sn = next((n for n in nets if _in(src_ip, [n["cidr"]])), None)
        dn = next((n for n in nets if _in(dst_ip, [n["cidr"]])), None)
        if sn and dn and sn["vlan"] == dn["vlan"]:
            return {"verdict": "zelfde VLAN", "allowed": True, "rule": None,
                    "why": "Zelfde VLAN: verkeer gaat via de switch, niet langs de gateway-ACL's."}
    for r in pol["rules"]:
        if r["layer"] != "gateway" or not r["enabled"] or "LAN→LAN" not in r["dirs"]:
            continue
        if "alles" not in r["protos"] and proto not in r["protos"]:
            continue
        if _in(src_ip, r["src"]["cidrs"]) and _in(dst_ip, r["dst"]["cidrs"]) and _port_ok(r["dst"], port):
            allowed = r["action"] == "toestaan"
            v = "toegestaan" if allowed else ("alleen antwoordverkeer" if r["new_only"] else "geblokkeerd")
            return {"verdict": v, "allowed": allowed, "rule": r["index"], "rule_name": r["name"],
                    "why": f"Regel {r['index']}: {r['name']}"}
    return {"verdict": "toegestaan", "allowed": True, "rule": None, "why": "Geen regel van toepassing (standaard toegestaan)."}


def matrix(pol, site):
    """VLAN → VLAN op basis van netwerkregels; uitzonderingen (IP-groepen) worden geteld."""
    nets = [n for n in site["networks"]]
    out = []
    for s in nets:
        row = []
        for d in nets:
            if s["vlan"] == d["vlan"]:
                row.append({"verdict": "zelfde", "rule": None, "exceptions": 0}); continue
            cell = {"verdict": "toegestaan", "rule": None, "exceptions": 0}
            for r in pol["rules"]:
                if r["layer"] != "gateway" or not r["enabled"] or "LAN→LAN" not in r["dirs"]:
                    continue
                if r["src"]["type"] == "netwerk" and r["dst"]["type"] == "netwerk" and s["vlan"] in r["src"]["vlans"] and d["vlan"] in r["dst"]["vlans"]:
                    cell = {"verdict": "toegestaan" if r["action"] == "toestaan" else ("alleen antwoord" if r["new_only"] else "geblokkeerd"),
                            "rule": r["index"], "exceptions": 0}
                    break
            try:
                sc, dc = ipaddress.ip_interface(s["subnet"]).network, ipaddress.ip_interface(d["subnet"]).network
                cell["exceptions"] = sum(1 for r in pol["rules"] if r["layer"] == "gateway" and r["enabled"] and r["src"]["type"] != "netwerk"
                                         and any(ipaddress.ip_network(c, strict=False).subnet_of(sc) for c in r["src"]["cidrs"] if _v4(c))
                                         and any(ipaddress.ip_network(c, strict=False).subnet_of(dc) for c in r["dst"]["cidrs"] if _v4(c)))
            except ValueError:
                pass
            row.append(cell)
        out.append(row)
    return {"vlans": [{"vlan": n["vlan"], "name": n["name"]} for n in nets], "cells": out}


def _v4(c):
    try:
        return ipaddress.ip_network(c, strict=False).version == 4 and ipaddress.ip_network(c, strict=False).prefixlen >= 8
    except ValueError:
        return False


# ------------------------------------------------------------------ bevindingen
def findings(snap):
    out = []
    add = lambda sev, kind, site, title, detail="", refs=(): out.append(
        {"sev": sev, "kind": kind, "site": site, "title": title, "detail": detail, "refs": list(refs)})
    portal = snap.get("portal_acl")
    docker = snap.get("docker") or {}
    for site in snap["sites"]:
        pol = site.get("policy")
        if not pol:
            continue
        sn = site["name"]
        # Onbeschermde VLAN-overgangen: gast/IoT → management zonder regel
        try:
            mx = matrix(pol, site)
            names = {v["vlan"]: v["name"].lower() for v in mx["vlans"]}
            mgmt = [i for i, v in enumerate(mx["vlans"]) if v["vlan"] == 1 or "manag" in names[v["vlan"]]]
            open_ = []
            for i, v in enumerate(mx["vlans"]):
                if not any(k in names[v["vlan"]] for k in ("guest", "gast", "iot")):
                    continue
                for j in mgmt:
                    c = mx["cells"][i][j]
                    if c["verdict"] == "toegestaan" and c["rule"] is None:
                        open_.append(f"{v['name']} → {mx['vlans'][j]['name']}")
            if open_:
                add("warn", "acl", sn, f"Geen gateway-regel tussen {', '.join(open_)}",
                    "Deze VLANs mogen volgens de gateway-ACL's vrij naar Management. Controleer of gast-isolatie op de SSID of een switch-ACL dit afvangt; anders is een blokkeerregel (alleen antwoordverkeer) aan te raden.")
        except Exception:
            pass
        everyone = site["clients"] + site["devices"]
        by_ip = {}
        for x in everyone:
            if x.get("ip"):
                by_ip.setdefault(x["ip"], []).append(x)
        nets = []
        for n in site["networks"]:
            try:
                nets.append({"vlan": n["vlan"], "name": n["name"], "cidr": str(ipaddress.ip_interface(n["subnet"]).network)})
            except ValueError:
                pass
        site["policy"]["matrix"] = matrix(pol, site)
        site["policy"]["nets"] = nets

        # --- ACL: regels die naar een IP wijzen dat bij geen apparaat hoort
        for r in pol["rules"]:
            if not r["enabled"]:
                continue
            for side in ("src", "dst"):
                for c in r[side]["cidrs"]:
                    try:
                        net = ipaddress.ip_network(c, strict=False)
                    except ValueError:
                        continue
                    a = str(net.network_address)
                    if net.prefixlen == 32 and a not in by_ip and a not in (pol["dhcp"].get("by_ip") or {}) and any(_in(a, [n["cidr"]]) for n in nets):
                        add("warn", "acl", sn, f"Regel {r['index']} wijst naar {net.network_address}, dat bij geen bekend apparaat hoort",
                            f"'{r['name']}' ({'bron' if side == 'src' else 'doel'}). Mogelijk verouderd IP-adres.", [r["id"]])
        # --- ACL: wifi-portal uitzonderingen met verouderd IP
        if portal and site["networks"] and any(r["portal"] for r in pol["rules"]):
            macs = {x["mac"]: x for x in everyone}
            for e in portal["exceptions"]:
                for role in ("src", "dst"):
                    kind = e.get("src_kind", "device") if role == "src" else e.get("dst_kind")
                    mac = norm_mac(str(e.get(role) or "")) if kind == "device" else None   # VLAN als bron/doel: geen MAC
                    if mac and mac in macs and e.get(f"{role}_ip") and macs[mac].get("ip") and macs[mac]["ip"] != e[f"{role}_ip"]:
                        add("alert", "acl", sn, f"Portal-uitzondering met oud IP: {e.get(role + '_name')}",
                            f"De regel '{e.get('src_name')} → {e.get('dst_name')}' gebruikt {e[role + '_ip']}, maar het apparaat heeft nu {macs[mac]['ip']}. "
                            f"Opnieuw toepassen in de wifi-portal lost dit op.", [mac])
            # portal-VLAN-regels vs Omada
            vl = {n["vlan"]: n["name"] for n in site["networks"]}
            for pair in portal["allow"]:
                try:
                    a, b = (int(x) for x in str(pair).split(">"))
                except ValueError:
                    continue
                if a not in vl or b not in vl:
                    continue
                ok = any(r["portal"] and r["enabled"] and r["action"] == "toestaan" and a in r["src"]["vlans"] and b in r["dst"]["vlans"] for r in pol["rules"])
                if not ok:
                    add("warn", "acl", sn, f"Portal staat {vl[a]} → {vl[b]} toe, maar Omada heeft die regel niet",
                        "De VLAN-instelling in de wifi-portal en de regels op de gateway lopen uit elkaar.")
            pairs = {tuple(int(x) for x in str(p).split(">")) for p in portal["allow"] if re.match(r"^\d+>\d+$", str(p))}
            for r in pol["rules"]:
                if r["portal"] and r["enabled"] and r["action"] == "toestaan" and r["src"]["type"] == "netwerk" and r["dst"]["type"] == "netwerk":
                    for a in r["src"]["vlans"]:
                        for b in r["dst"]["vlans"]:
                            if (a, b) not in pairs:
                                add("warn", "acl", sn, f"Omada staat {vl.get(a, a)} → {vl.get(b, b)} toe, de portal niet",
                                    f"Regel {r['index']} '{r['name']}' staat nog op de gateway.", [r["id"]])
        dis = [r for r in pol["rules"] if not r["enabled"]]
        if dis:
            add("info", "acl", sn, f"{len(dis)} uitgeschakelde ACL-regel(s)", ", ".join(f"{r['index']}: {r['name']}" for r in dis[:6]))

        # --- live verkeer (Docker) tegen de regels
        host = (docker.get("host") or {})
        if host.get("site") == site["id"] and host.get("ip"):
            for c in docker.get("containers", []):
                for x in c["conns"]:
                    if x["kind"] != "lan" or not x.get("ip"):
                        continue
                    src, dst = (host["ip"], x["ip"]) if x["dir"] == "out" else (x["ip"], host["ip"])
                    ev = evaluate(pol, src, dst, "TCP", x["port"], nets)
                    if ev["verdict"] == "geblokkeerd" or (ev["verdict"] == "alleen antwoordverkeer"):
                        who = x.get("name") or x["ip"]
                        add("alert" if ev["verdict"] == "geblokkeerd" else "warn", "live", sn,
                            f"Verkeer gezien dat volgens de ACL's niet zou mogen: {who if x['dir'] == 'in' else c['name']} → "
                            f"{c['name'] if x['dir'] == 'in' else who} :{x['port']}",
                            f"{ev['why']}. Gezien in {x['seen']}/{docker.get('samples')} metingen. Controleer of de regelvolgorde klopt "
                            f"of dat er een andere route is (bv. via VPN of een tweede netwerkkaart).", [c["name"], x.get("target")])

        # --- blootstelling
        for f in pol["forwards"]:
            if not f["enabled"]:
                continue
            tgt = (by_ip.get(f["ip"]) or [{}])[0]
            if not tgt:
                add("warn", "expo", sn, f"Port forward '{f['name']}' wijst naar {f['ip']}, dat nu bij geen apparaat hoort")
            ports = [p for a, b in _ports(f["port"]) for p in range(a, min(b, a + 50) + 1)]
            risky = [SENSITIVE[p] for p in ports if p in SENSITIVE]
            if f["any_source"] and risky:
                add("alert", "expo", sn, f"'{f['name']}' zet {', '.join(risky)} open voor heel internet",
                    f"WAN :{f['ext']} → {f['ip']}:{f['port']}. Overweeg bronbeperking of VPN.")
        if pol["upnp"]:
            add("warn", "expo", sn, "UPnP staat aan", "Apparaten kunnen zelf poorten openzetten op de gateway.")

        # --- gezondheid
        for d in site["devices"]:
            ps = pol["portstats"].get(d["parent"] or "", {}).get(str(d.get("parent_port")))
            if ps and ps["speed"] and ps["speed"] < 1000 and d["type"] in ("ap", "switch"):
                add("warn", "health", sn, f"{d['name']} hangt op {ps['speed']} Mbit/s", "Uplink van een AP/switch hoort op 1 Gbit/s of meer: kabel of poort controleren.", [d["mac"]])
            if ps and ps["duplex"] == "half":
                add("warn", "health", sn, f"{d['name']}: half duplex op de uplink", "", [d["mac"]])
        for sw, ports in pol["portstats"].items():
            for p, ps in ports.items():
                if ps.get("stp_block"):
                    add("info", "health", sn, f"Poort {p} geblokkeerd door STP", "", [sw])
        for mac, b in pol["poe"].items():
            if b.get("pct") and b["pct"] > 80:
                add("warn", "health", sn, f"PoE-budget {b['pct']:.0f}% gebruikt", f"{b['used']} van {b['total']} W", [mac])
        for mac, chans in pol["channels"].items():
            for c in chans:
                if (c.get("util") or 0) >= 70:
                    name = next((d["name"] for d in site["devices"] if d["mac"] == mac), mac)
                    add("warn", "health", sn, f"{name}: kanaal {c['channel']} ({c['band']}) {c['util']:.0f}% bezet",
                        "Veel interferentie of verkeer; overweeg een ander kanaal" + (f" (deelt met {', '.join(c['shared_with'])})" if c["shared_with"] else "") + ".", [mac])
        weak = [c for c in site["clients"] if c.get("online") and c.get("wireless") and c.get("rssi") is not None and c["rssi"] <= -75]
        if weak:
            add("info", "health", sn, f"{len(weak)} wifi-client(s) met zwak signaal (≤ -75 dBm)", ", ".join(c["name"] for c in weak[:8]), [c["mac"] for c in weak])

        # --- IP-beheer
        online = [c for c in site["clients"] if c.get("online")]
        for n in nets:
            net = ipaddress.ip_network(n["cidr"])
            size = max(1, net.num_addresses - 3)
            used = len({c["ip"] for c in online if c.get("ip") and _in(c["ip"], [n["cidr"]])} |
                       {d["ip"] for d in site["devices"] if d.get("ip") and _in(d["ip"], [n["cidr"]])})
            n["size"], n["used"] = size, used
            if used / size >= .8:
                add("warn", "ip", sn, f"{n['name']} ({n['cidr']}) is {used}/{size} vol", "Bijna geen vrije adressen meer: subnet vergroten of opruimen.")
        for ip, xs in by_ip.items():
            live = {x["mac"] for x in xs if x.get("online", True)}
            if len(live) > 1:
                add("alert", "ip", sn, f"IP-conflict: {ip} wordt door {len(live)} apparaten gebruikt", ", ".join(x["name"] for x in xs), list(live))
        prefix = {"iot": "iot", "user": "user", "users": "user", "media": "media", "security": "security", "sec": "security",
                  "guest": "guest", "gast": "guest", "core": "management"}
        vname = {n["vlan"]: n["name"].lower().replace("(default)", "").strip() for n in site["networks"]}
        for c in (online if len(site["networks"]) > 1 and not all(n["vlan"] in (1, 99, 100) for n in site["networks"]) else []):
            m = re.match(r"^\s*(\w+)\s*-\s", c["name"])
            if not m or m.group(1).lower() not in prefix:
                continue
            want = prefix[m.group(1).lower()]
            have = vname.get(c.get("vlan"), "")
            if want and have and want not in have:
                add("info", "ip", sn, f"{c['name']} zit in VLAN '{have}'", f"De naam suggereert '{want}'.", [c["mac"]])
        site["policy"]["reserved"] = pol["dhcp"].get("reserved", [])
    order = {"alert": 0, "warn": 1, "info": 2}
    out.sort(key=lambda f: (order[f["sev"]], f["kind"], f["site"]))
    return out
