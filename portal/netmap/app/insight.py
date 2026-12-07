"""Inzicht over locaties heen en van buiten naar binnen.

- links(snap): per SD-WAN/site-to-site verbinding tussen twee locaties: welke VLAN's elkaar mogen bereiken
  (gateway-ACL's van beide kanten), overlappende subnets, ping vanaf de NAS en gezien verkeer.
- chains(snap): van buiten naar binnen – port forward / Cloudflare-tunnel / VPN-server → apparaat → container.
- findings(snap): bevindingen hierover (aanvulling op policy.findings)."""
import ipaddress
import re

from policy import _ports


def _net(c):
    try:
        return ipaddress.ip_interface(c).network
    except ValueError:
        try:
            return ipaddress.ip_network(c, strict=False)
        except ValueError:
            return None


def _nets(site):
    out = []
    for n in site["networks"]:
        net = _net(n["subnet"])
        if net:
            out.append({"vlan": n["vlan"], "name": n["name"].replace("(Default)", "").strip() or n["name"], "net": net, "cidr": str(net)})
    return out


def _rule_nets(ep):
    return [n for n in (_net(c) for c in ep["cidrs"]) if n and n.version == 4]


def _covers(ep, net):
    return any(net.subnet_of(r) for r in _rule_nets(ep))


def _inside(ep, net):
    return any(r.subnet_of(net) and r != net for r in _rule_nets(ep))


def _first(pol, dirs, src, dst):
    """Eerste ingeschakelde gateway-regel met een van de richtingen die het hele bron- en doelsubnet dekt."""
    for r in pol["rules"]:
        if r["layer"] != "gateway" or not r["enabled"] or not set(r["dirs"]) & dirs:
            continue
        if _covers(r["src"], src) and _covers(r["dst"], dst):
            return r
    return None


def _verdict(r):
    if not r:
        return None
    return "toegestaan" if r["action"] == "toestaan" else ("alleen antwoord" if r["new_only"] else "geblokkeerd")


def cross_cell(pa, pb, na, nb):
    """Verkeer van subnet na (locatie A) naar nb (locatie B): eerst de uitgaande regels op A, dan de inkomende op B."""
    out_r = _first(pa, {"LAN→LAN", "LAN→WAN"}, na, nb)
    in_r = _first(pb, {"VPN in", "WAN in", "LAN→LAN"}, na, nb)
    steps = []
    if out_r:
        steps.append({"side": "a", "rule": out_r["index"], "name": out_r["name"], "verdict": _verdict(out_r)})
    if in_r:
        steps.append({"side": "b", "rule": in_r["index"], "name": in_r["name"], "verdict": _verdict(in_r)})
    v = "toegestaan"
    for s in steps:
        if s["verdict"] != "toegestaan":
            v = s["verdict"]; break
    exc = sum(1 for p, d in ((pa, {"LAN→LAN", "LAN→WAN"}), (pb, {"VPN in", "WAN in", "LAN→LAN"})) for r in p["rules"]
              if r["layer"] == "gateway" and r["enabled"] and set(r["dirs"]) & d
              and (_inside(r["src"], na) or _covers(r["src"], na)) and (_inside(r["dst"], nb) or _covers(r["dst"], nb))
              and not (_covers(r["src"], na) and _covers(r["dst"], nb)))
    return {"verdict": v, "default": not steps, "steps": steps, "exceptions": exc}


def _ev_ip(pol, dirs, src, dst, proto, port):
    from policy import _in, _port_ok
    for r in pol["rules"]:
        if r["layer"] != "gateway" or not r["enabled"] or not set(r["dirs"]) & dirs:
            continue
        if "alles" not in r["protos"] and proto not in r["protos"]:
            continue
        if _in(src, r["src"]["cidrs"]) and _in(dst, r["dst"]["cidrs"]) and _port_ok(r["dst"], port):
            return r
    return None


def cross_eval(pa, pb, src, dst, proto="TCP", port=None):
    steps = []
    for side, p, d in (("a", pa, {"LAN→LAN", "LAN→WAN"}), ("b", pb, {"VPN in", "WAN in", "LAN→LAN"})):
        r = _ev_ip(p, d, src, dst, proto, port)
        if r:
            steps.append({"side": side, "rule": r["index"], "name": r["name"], "verdict": _verdict(r)})
    v = next((s["verdict"] for s in steps if s["verdict"] != "toegestaan"), "toegestaan")
    return {"verdict": v, "steps": steps}


def links(snap, probe=None):
    by_id = {s["id"]: s for s in snap["sites"]}
    pairs = {}
    for t in snap.get("tunnels") or []:
        if t["kind"] == "sdwan":
            m = t.get("members") or []
            # hub-and-spoke: elke spoke met de hub; spokes onderling lopen via de hub
            for x in m[1:]:
                pairs.setdefault(tuple(sorted((m[0]["site"], x["site"]))), []).append(t)
        elif t["kind"] == "s2s" and t.get("remote_site"):
            pairs.setdefault(tuple(sorted((t["site"], t["remote_site"]))), []).append(t)
    home = ((snap.get("docker") or {}).get("host") or {}).get("site")
    lan = {}
    for s in snap["sites"]:
        for x in s["devices"] + s["clients"]:
            if x.get("ip"):
                lan[x["ip"]] = (s["id"], x)
    out = []
    for (a, b), ts in pairs.items():
        if a not in by_id or b not in by_id:
            continue
        A, B = by_id[a], by_id[b]
        pa, pb = A.get("policy"), B.get("policy")
        na, nb = _nets(A), _nets(B)
        L = {"a": a, "b": b, "a_name": A["name"], "b_name": B["name"],
             "tunnels": [{"id": t["id"], "name": t["name"], "kind": t["kind"], "enabled": t.get("enabled"), "up": t.get("up")} for t in ts],
             "nets_a": [{k: v for k, v in n.items() if k != "net"} for n in na],
             "nets_b": [{k: v for k, v in n.items() if k != "net"} for n in nb],
             "overlap": [[x["cidr"], y["cidr"]] for x in na for y in nb if x["net"].overlaps(y["net"])]}
        if pa and pb:
            L["ab"] = [[cross_cell(pa, pb, x["net"], y["net"]) for y in nb] for x in na]
            L["ba"] = [[cross_cell(pb, pa, y["net"], x["net"]) for x in na] for y in nb]
        # ping vanaf de NAS naar de gateway en infra van de andere kant
        if probe:
            for side, S in (("a", A), ("b", B)):
                gw = next((d for d in S["devices"] if d["type"] == "gateway"), None)
                L["ping_" + side] = probe.get(gw["ip"]) if gw and gw.get("ip") else None
            sd = [m for t in snap.get("tunnels") or [] if t["kind"] == "sdwan" for m in t.get("members") or []]
            for side, S in (("a", A), ("b", B)):
                m = next((m for m in sd if m["site"] == S["id"] and m.get("sdwan_ip")), None)
                L["sdwan_ip_" + side] = m["sdwan_ip"] if m else None
                L["sdwan_ping_" + side] = probe.get(m["sdwan_ip"]) if m else None
        L["from"] = home
        # gezien verkeer tussen de locaties (live verbindingen van Docker op de NAS)
        seen = []
        d = snap.get("docker") or {}
        hs = (d.get("host") or {}).get("site")
        if hs in (a, b):
            other = b if hs == a else a
            for c in d.get("containers") or []:
                for x in c["conns"]:
                    ip = x.get("ip")
                    if x["kind"] != "lan" or not ip:
                        continue
                    hit = lan.get(ip)
                    in_other = (hit and hit[0] == other) or any(n["net"].__contains__(ipaddress.ip_address(ip)) for n in (nb if other == b else na))
                    if not in_other:
                        continue
                    src_site, dst_site = (hs, other) if x["dir"] == "out" else (other, hs)
                    src_ip, dst_ip = (d["host"]["ip"], ip) if x["dir"] == "out" else (ip, d["host"]["ip"])
                    ev = None
                    if pa and pb:
                        P = {a: pa, b: pb}
                        ev = cross_eval(P[src_site], P[dst_site], src_ip, dst_ip, "TCP", x["port"])
                    seen.append({"container": c["name"], "dir": x["dir"], "ip": ip, "name": hit[1]["name"] if hit else ip,
                                 "mac": hit[1]["mac"] if hit else None, "port": x["port"], "service": x.get("service"),
                                 "seen": x["seen"], "verdict": ev["verdict"] if ev else None, "steps": ev["steps"] if ev else []})
        L["seen"] = seen
        out.append(L)
    return out


# ------------------------------------------------------------------ van buiten naar binnen
def _svc_target(svc, cons):
    """'http://leerplein-demo:8090' -> (container, poort, host)"""
    m = re.match(r"^(?:\w+://)?\[?([^\]/:]+)\]?(?::(\d+))?", str(svc or ""))
    if not m:
        return None, None, None
    host, port = m.group(1), int(m.group(2)) if m.group(2) else (443 if str(svc).startswith("https") else 80)
    c = next((c for c in cons if c["name"] == host or host in (c.get("networks") or {}).values()), None)
    return c, port, host


def chains(snap):
    out = []
    d = snap.get("docker") or {}
    host = d.get("host") or {}
    cons = d.get("containers") or []
    by_pub = {(p["pub"], p["proto"]): (c, p) for c in cons for p in c["ports"]}
    for s in snap["sites"]:
        pol = s.get("policy")
        if not pol:
            continue
        everyone = {x["ip"]: x for x in s["devices"] + s["clients"] if x.get("ip")}
        for f in pol["forwards"]:
            dev = everyone.get(f["ip"])
            ch = {"site": s["id"], "kind": "forward", "name": f["name"], "enabled": f["enabled"],
                  "entry": f"WAN :{f['ext']}", "entry_port": f["ext"], "proto": f["proto"],
                  "source": "heel internet" if f["any_source"] else f"{len(f['limited'])} adres(sen)",
                  "target": {"ip": f["ip"], "port": f["port"], "mac": dev["mac"] if dev else None, "name": dev["name"] if dev else None}}
            if host.get("ip") == f["ip"]:
                ports = _ports(f["port"])
                for a, _b in ports[:1]:
                    hit = by_pub.get((a, "tcp")) or by_pub.get((a, "udp"))
                    if hit:
                        ch["container"] = {"name": hit[0]["name"], "port": hit[1]["priv"], "image": hit[0].get("image")}
                if "container" not in ch:
                    ch["note"] = "geen container publiceert deze poort op de NAS"
            out.append(ch)
        for t in (snap.get("tunnels") or []):
            if t.get("site") == s["id"] and t["kind"] == "c2s":
                gw = next((x for x in s["devices"] if x["type"] == "gateway"), None)
                out.append({"site": s["id"], "kind": "vpn", "name": t["name"], "enabled": t.get("enabled"), "entry": f"{t.get('proto')} :{t.get('port') or '?'}",
                            "source": f"{t.get('active_clients') or 0} verbonden", "target": {"ip": gw and gw.get("ip"), "mac": gw and gw["mac"], "name": gw and gw["name"],
                                                                                              "port": None},
                            "note": "geeft toegang tot het LAN volgens de VPN-instellingen"})
    if host.get("site"):
        for c in cons:
            tun = c.get("tunnel")
            if not tun:
                continue
            routes = tun.get("routes") or [{"hostname": None, "service": None}]
            for r in routes:
                tc, port, h = _svc_target(r.get("service"), cons)
                out.append({"site": host["site"], "kind": "tunnel", "name": c["name"], "enabled": c.get("state") == "running",
                            "entry": r.get("hostname") or ("trycloudflare (wisselende URL)" if tun.get("quick") else "Cloudflare"),
                            "source": "via Cloudflare", "connected": tun.get("connected"), "quick": tun.get("quick"),
                            "via": c["name"], "service": r.get("service"),
                            "target": {"ip": host.get("ip"), "mac": host.get("mac"), "name": host.get("name"), "port": port},
                            "container": {"name": tc["name"], "port": port, "image": tc.get("image")} if tc else None,
                            "note": None if tc else (f"doel '{h}' is geen container op deze NAS" if h else None)})
    return out


# ------------------------------------------------------------------ bevindingen
def findings(snap):
    out = []
    add = lambda sev, kind, site, title, detail="", refs=(): out.append(
        {"sev": sev, "kind": kind, "site": site, "title": title, "detail": detail, "refs": list(refs)})
    names = {s["id"]: s["name"] for s in snap["sites"]}
    linkref = {}
    for L in snap.get("links") or []:
        lbl = f"{L['a_name']} ↔ {L['b_name']}"
        linkref[lbl] = "link:" + "|".join(sorted((L["a"], L["b"])))
        for x, y in L["overlap"]:
            add("warn", "link", lbl, f"Overlappende subnets {x} en {y}",
                "Twee locaties gebruiken (deels) hetzelfde adresbereik. Verkeer daartussen kan niet via SD-WAN/VPN worden gerouteerd.")
        for side, other in (("a", "b"), ("b", "a")):
            p, sp = L.get("ping_" + side), L.get("sdwan_ping_" + side)
            nm = L[side + "_name"]
            if L.get("from") == L[side]:
                continue
            if p and not p.get("up"):
                add("alert", "link", lbl, f"Gateway van {nm} niet bereikbaar vanaf de NAS",
                    f"Ping naar {p.get('name')} via de tunnel kreeg geen antwoord" + (f"; het SD-WAN-adres {L.get('sdwan_ip_' + side)} wel" if sp and sp.get("up") else "") + ".")
            elif p and (p.get("loss") or 0) >= 20:
                add("warn", "link", lbl, f"{p['loss']:.0f}% pakketverlies naar {nm}", f"Gemiddeld {p.get('rtt')} ms, jitter {p.get('jitter')} ms.")
            elif p and (p.get("rtt") or 0) >= 150:
                add("info", "link", lbl, f"Hoge vertraging naar {nm}: {p['rtt']:.0f} ms", "")
        for key, src, dst in (("ab", "a", "b"), ("ba", "b", "a")):
            M = L.get(key)
            if not M:
                continue
            ns, nd = L["nets_" + src], L["nets_" + dst]
            bad = [f"{ns[i]['name']} ({L[src + '_name']}) → {nd[j]['name']} ({L[dst + '_name']})"
                   for i in range(len(ns)) for j in range(len(nd))
                   if re.search(r"guest|gast|iot", ns[i]["name"], re.I) and (nd[j]["vlan"] == 1 or re.search(r"manag", nd[j]["name"], re.I))
                   and M[i][j]["verdict"] == "toegestaan" and M[i][j]["default"]]
            if bad:
                add("warn", "link", lbl, f"Via de tunnel bereikbaar zonder regel: {', '.join(bad[:3])}" + (" …" if len(bad) > 3 else ""),
                    "Geen ACL op de gateway van een van beide kanten houdt dit tegen. Controleer of het SD-WAN deze subnets uitwisselt; zo ja, blokkeer het met een regel (LAN→WAN aan de bronkant of VPN-in aan de doelkant).")
        for x in L.get("seen") or []:
            if x["verdict"] and x["verdict"] != "toegestaan" and x["dir"] == "out":
                add("warn", "live", lbl, f"Verkeer over de tunnel dat volgens de ACL's niet zou mogen: {x['container']} → {x['name']} :{x['port']}",
                    "; ".join(f"regel {s['rule']} ({names.get(L[s['side']], '?')}): {s['name']}" for s in x["steps"]))
    for c in snap.get("exposure") or []:
        cert = c.get("cert") or {}
        site = names.get(c["site"], "")
        if cert.get("days") is not None and c.get("enabled"):
            if cert["days"] < 0:
                add("alert", "expo", site, f"Certificaat van '{c['name']}' is verlopen", f"{cert.get('subject')} · {-cert['days']} dagen geleden")
            elif cert["days"] < 21:
                add("warn", "expo", site, f"Certificaat van '{c['name']}' verloopt over {cert['days']} dagen", f"{cert.get('subject')} · uitgegeven door {cert.get('issuer')}")
            if cert.get("self_signed") and c.get("source") == "heel internet":
                add("info", "expo", site, f"'{c['name']}' gebruikt een zelfondertekend certificaat", cert.get("subject") or "")
        if c["kind"] == "tunnel" and c.get("enabled") and c.get("connected") is False:
            add("info", "expo", site, f"Cloudflare-tunnel {c['name']} lijkt niet verbonden", "Geen geregistreerde verbinding in de recente logregels.")
        if c["kind"] == "forward" and c.get("enabled") and c.get("note"):
            add("warn", "expo", site, f"Port forward '{c['name']}': {c['note']}", f"{c['entry']} → {c['target']['ip']}:{c['target']['port']}")
    for ip, p in (snap.get("probe") or {}).items():
        if p.get("kind") in ("switch", "ap") and not p.get("up"):
            add("warn", "health", names.get(p["site"], ""), f"{p['name']} reageert niet op ping", f"{ip}. Omada meldt hem wel als online; mogelijk blokkeert een ACL ICMP vanaf de NAS.", [p.get("mac")] if p.get("mac") else [])
    for f in out:
        if not f["refs"] and f["site"] in linkref:
            f["refs"] = [linkref[f["site"]]]
    return out
