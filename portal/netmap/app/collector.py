"""Brengt het netwerk in kaart: sites, VLANs, kabelboom (gateway > switch > poort > apparaat),
alle clients en SD-WAN / site-to-site tunnels. Resultaat is een JSON-momentopname."""
import ipaddress
import logging
import os
import re
import shutil
import sqlite3
import subprocess
import time

from omada import Omada, OmadaError, norm_mac

log = logging.getLogger("netmap.collector")

SECRET_KEY = re.compile(r"(private|secret|psk|password|passwd|preshared|pre_shared|token|publickey|key)$", re.I)
MAC_LIKE = re.compile(r"^([0-9A-F]{2}[-:]){5}[0-9A-F]{2}$", re.I)


def sanitize(x):
    """Haal sleutels/wachtwoorden weg voordat iets in een momentopname belandt."""
    if isinstance(x, dict):
        return {k: sanitize(v) for k, v in x.items() if not SECRET_KEY.search(k)}
    if isinstance(x, list):
        return [sanitize(v) for v in x]
    return x


def _try(errors, label, fn, default=None, quiet_codes=()):
    try:
        return fn()
    except OmadaError as e:
        if e.code not in quiet_codes:
            errors.append(f"{label}: {e}")
        return default
    except Exception as e:  # netwerk e.d.
        errors.append(f"{label}: {e!r}")
        return default


def ping(host, count=2, timeout=2, interval=None):
    cmd = ["ping", "-c", str(count), "-W", str(timeout), "-n"] + (["-i", str(interval)] if interval else []) + [host]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=count * (timeout + (interval or 1)) + 3).stdout
    except Exception:
        return {"host": host, "up": False, "rtt": None, "loss": 100}
    m = re.search(r"= ([\d.]+)/([\d.]+)/([\d.]+)/([\d.]+)", out)
    rcv = re.search(r" (\d+) received", out)
    loss = re.search(r"([\d.]+)% packet loss", out)
    return {"host": host, "up": bool(rcv and int(rcv.group(1)) > 0), "rtt": float(m.group(2)) if m else None,
            "min": float(m.group(1)) if m else None, "max": float(m.group(3)) if m else None,
            "jitter": float(m.group(4)) if m else None, "loss": float(loss.group(1)) if loss else None}


def portal_names(db_path):
    """Namen/types uit de wifi-portal database (optioneel, alleen-lezen)."""
    if not db_path:
        return {}
    try:
        tmp = "/tmp/portal-copy.db"
        for ext in ("", "-wal"):  # kopie lezen: bron staat alleen-lezen gemount en wordt door de portal beschreven
            if os.path.exists(db_path + ext):
                shutil.copyfile(db_path + ext, tmp + ext)
            elif os.path.exists(tmp + ext):
                os.remove(tmp + ext)
        con = sqlite3.connect(tmp, timeout=5)
        rows = con.execute("select mac, name, hostname, vlan, network, wireless, conn, vendor, dtype, "
                           "corr_type, corr_vendor, last_seen from devices").fetchall()
        con.close()
    except Exception as e:
        log.warning("wifi-portal database niet leesbaar: %s", e)
        return {}
    out = {}
    for r in rows:
        out[norm_mac(r[0])] = {"name": r[1], "host": r[2], "vlan": r[3], "network": r[4], "wireless": r[5],
                               "conn": r[6], "vendor": r[9] or r[7], "dtype": r[8], "corr_type": r[9],
                               "last_seen": r[11]}
    return out


def _ms(v):
    """Omada geeft tijden in ms; we bewaren seconden."""
    try:
        v = int(v or 0)
    except (TypeError, ValueError):
        return None
    return v // 1000 if v > 10_000_000_000 else (v or None)


class Collector:
    def __init__(self, cfg):
        self.cfg = cfg
        self.o = Omada(cfg["OMADA_URL"], cfg["OMADA_CLIENT_ID"], cfg["OMADA_CLIENT_SECRET"])

    # ------------------------------------------------------------------ site
    def _site(self, s, errors, prev_clients, portal):
        o, sid = self.o, s["siteId"]
        site = {"id": sid, "name": s.get("name"), "address": s.get("address"),
                "networks": [], "devices": [], "clients": [], "wan": [], "lldp": []}
        lbl = s.get("name")

        nets = _try(errors, f"{lbl} netwerken", lambda: list(o.pages(f"/v1/{{cid}}/sites/{sid}/lan-networks")), [])
        for n in nets:
            site["networks"].append({"id": n.get("id"), "name": n.get("name"), "vlan": int(n.get("vlan") or 1),
                                     "subnet": n.get("gatewaySubnet") or "",
                                     "dhcp": bool((n.get("dhcpSettingsVO") or {}).get("enable"))})
        site["networks"].sort(key=lambda n: n["vlan"])

        devs = _try(errors, f"{lbl} apparaten", lambda: list(o.pages(f"/v1/{{cid}}/sites/{sid}/devices")), [])
        topo = _try(errors, f"{lbl} topologie", lambda: o.call("GET", f"/v2/{{cid}}/sites/{sid}/topology"), {}) or {}
        tnodes = {norm_mac(n.get("mac")): n for n in topo.get("topologyNodes") or []}
        tparent = {norm_mac(e.get("downLinkMac")): norm_mac(e.get("upLinkMac")) for e in topo.get("topologyEdges") or []}
        macs = [d["mac"] for d in devs if d.get("mac")]
        upl = _try(errors, f"{lbl} uplinks", lambda: o.call("POST", f"/v1/{{cid}}/sites/{sid}/devices/uplink-info",
                                                            json={"deviceMacs": macs}), []) if macs else []
        uplink = {norm_mac(u["deviceMac"]): u for u in upl or [] if u.get("deviceMac")}
        over = (self.cfg.get("overrides") or {}).get("uplinks") or {}

        for d in devs:
            mac = norm_mac(d.get("mac"))
            dtype = str(d.get("type") or "").lower()
            u, tn = uplink.get(mac) or {}, tnodes.get(mac) or {}
            parent = norm_mac(u.get("uplinkDeviceMac")) if u.get("uplinkDeviceMac") else tparent.get(mac)
            pport = u.get("uplinkDevicePort")
            if not pport and tn.get("wiredUpLink"):
                pport = ((tn["wiredUpLink"].get("upLinkPort") or {}).get("port"))
            own_port = ((tn.get("upperInfo") or {}).get("port") or {}).get("port")
            src = "omada"
            if mac in {norm_mac(k) for k in over}:
                ov = next(v for k, v in over.items() if norm_mac(k) == mac)
                parent, pport, src = norm_mac(ov.get("uplink")) if ov.get("uplink") else None, ov.get("port"), "override"
            dev = {"mac": mac, "name": d.get("name") or mac, "type": dtype, "model": d.get("model") or d.get("modelName"),
                   "ip": d.get("ip"), "online": d.get("status") == 1, "firmware": d.get("firmwareVersion"),
                   "parent": parent, "parent_port": str(pport) if pport not in (None, "") else None,
                   "own_port": str(own_port) if own_port else None, "uplink_source": src,
                   "speed": u.get("linkSpeed"), "clients": tn.get("clientCount"), "ports": []}
            if dtype == "ap":
                dev["radio"] = {k: tn.get(k) for k in ("channel2g", "channel5g", "rdMode2g", "rdMode5g") if tn.get(k)}
            if dtype == "gateway":
                for w in tn.get("wanPorts") or []:
                    site["wan"].append({"gateway": mac, "port": w.get("port"), "name": w.get("name"),
                                        "up": w.get("status") == 1, "internet": w.get("internetState") == 1})
                gw = _try(errors, f"{lbl} gateway", lambda: o.call("GET", f"/v1/{{cid}}/sites/{sid}/gateways/{mac}"), {}) or {}
                lan_names = {str(p.get("port")): p.get("name") for p in tn.get("lanPorts") or []}
                lan_speed = {str(p.get("port")): p.get("linkSpeed") for p in tn.get("lanPorts") or []}
                wan_names = {str(p.get("port")): p.get("name") for p in tn.get("wanPorts") or []}
                meta = _try(errors, f"{lbl} gatewaypoorten",
                            lambda: o.call("GET", f"/v1/{{cid}}/sites/{sid}/gateways/{mac}/ports"), []) or []
                sfp = {str(m.get("port")) for m in meta if m.get("physicalType") == 1 or "SFP" in str(m.get("name", "")).upper()}
                for p in gw.get("portConfigs") or []:
                    k = str(p.get("port"))
                    dev["ports"].append({"port": k, "name": lan_names.get(k) or wan_names.get(k) or f"Poort {k}",
                                         "pvid": p.get("pvid"), "up": p.get("status") == 1, "wan": k in wan_names,
                                         "speed": lan_speed.get(k), "sfp": k in sfp})
            if dtype == "switch":
                sw = _try(errors, f"{lbl} switch {dev['name']}",
                          lambda: o.call("GET", f"/v1/{{cid}}/sites/{sid}/switches/{mac}"), None, quiet_codes=(-39742,))
                if sw is None:  # Agile/ES-serie heeft een eigen pad
                    sw = _try(errors, f"{lbl} switch {dev['name']}",
                              lambda: o.call("GET", f"/v1/{{cid}}/sites/{sid}/switches/es/{mac}"), {}) or {}
                for p in sw.get("portList") or sw.get("ports") or []:
                    dev["ports"].append({"port": str(p.get("port")), "name": p.get("name"),
                                         "profile": p.get("profileName"), "up": p.get("status") == 1,
                                         "poe": p.get("poeMode")})
                nb = _try(errors, f"{lbl} LLDP {dev['name']}",
                          lambda: list(o.pages(f"/v1/{{cid}}/sites/{sid}/switches/{mac}/lldp-neighbors")), []) or []
                for n in nb:
                    site["lldp"].append({"switch": mac, "port": str(n.get("portId")), "neighbor": n.get("deviceId"),
                                         "system": n.get("systemName"), "neighbor_port": n.get("neighborPortId")})
            site["devices"].append(dev)

        # --- clients (online)
        online = _try(errors, f"{lbl} clients", lambda: list(o.pages(f"/v1/{{cid}}/sites/{sid}/clients")), []) or []
        seen = set()
        for c in online:
            mac = norm_mac(c.get("mac"))
            if not mac or mac in seen:
                continue
            seen.add(mac)
            parent = c.get("apMac") or c.get("switchMac") or c.get("gatewayMac")
            ptype = "ap" if c.get("apMac") else "switch" if c.get("switchMac") else "gateway" if c.get("gatewayMac") else None
            site["clients"].append(self._client(c, mac, portal, online=True, parent=norm_mac(parent) if parent else None,
                                                ptype=ptype))
        # --- bekende maar offline clients (laatste plek uit vorige scan)
        max_age = int(self.cfg.get("OFFLINE_DAYS", 30)) * 86400
        known = _try(errors, f"{lbl} bekende clients",
                     lambda: list(o.pages(f"/v1/{{cid}}/sites/{sid}/insight/clients")), []) or []
        now = time.time()
        for c in known:
            mac = norm_mac(c.get("mac"))
            if not mac or mac in seen or mac == "00-00-00-00-00-00":
                continue
            ls = _ms(c.get("lastSeen"))
            if not ls or now - ls > max_age:
                continue
            seen.add(mac)
            p = prev_clients.get(mac) or {}
            cl = self._client(c, mac, portal, online=False, parent=p.get("parent"), ptype=p.get("parent_type"))
            cl["parent_port"] = cl["parent_port"] or p.get("parent_port")
            cl["ssid"] = cl["ssid"] or p.get("ssid")
            cl["ip"] = cl["ip"] or p.get("ip")
            if cl["vlan"] in (None, 0):
                cl["vlan"] = p.get("vlan") or (portal.get(mac) or {}).get("vlan")
            cl["last_seen"] = ls
            site["clients"].append(cl)
        self._place_by_subnet(site)
        self._apply_port_map(site)
        self._infer_gateway_ports(site)
        import policy
        site["policy"] = policy.collect(o, site, errors)
        return site

    def _infer_gateway_ports(self, site):
        """Omada geeft voor bedrade apparaten op de gateway geen poortnummer door. We leiden het af:
        - een client staat untagged op een poort, dus zijn VLAN moet gelijk zijn aan de PVID van die poort;
        - een switch hoort bij voorkeur op de SFP-poort (uplink), clients niet;
        - linksnelheid: een oude Raspberry Pi (100 Mbit) past bij een 100 Mbit-poort, de rest bij 1 Gbit.
        Alle combinaties worden doorgerekend; de beste wint. Is er een gelijkspel, dan heet het 'vermoedelijk'."""
        nets = []
        for n in site["networks"]:
            try:
                nets.append((ipaddress.ip_interface(n["subnet"]).network, n["vlan"]))
            except ValueError:
                pass

        def vlan_of_ip(ip):
            try:
                a = ipaddress.ip_address(ip)
            except (ValueError, TypeError):
                return None
            return next((v for net, v in nets if a in net), None)

        mbit = {1: 10, 2: 100, 3: 1000, 4: 2500, 5: 10000, 6: 5000}
        old_pi = ("B8-27-EB",)
        for gw in [d for d in site["devices"] if d["type"] == "gateway"]:
            ports = [p for p in gw.get("ports") or [] if not p.get("wan")]
            taken = {str(x.get("parent_port")) for x in site["clients"] + site["devices"]
                     if x.get("parent") == gw["mac"] and x.get("parent_port")}
            free_ports = [p for p in ports if str(p["port"]) not in taken]
            cands = [x for x in site["devices"] if x.get("parent") == gw["mac"] and not x.get("parent_port")]
            cands += [c for c in site["clients"] if c.get("parent") == gw["mac"] and not c.get("parent_port")
                      and not c.get("wireless") and c.get("online")]
            if not cands or not free_ports:
                continue

            def score(x, p):
                is_dev = "type" in x
                v = vlan_of_ip(x.get("ip")) if is_dev else x.get("vlan")
                sc = 0
                if p.get("pvid") is not None and v is not None:
                    sc += 10 if int(p["pvid"]) == int(v) else -20
                if p.get("sfp"):
                    sc += 6 if is_dev and x["type"] == "switch" else -2
                sp = mbit.get(p.get("speed"))
                if sp:
                    want = 100 if any(x["mac"].startswith(o) for o in old_pi) else 1000
                    sc += 3 if sp == want else (-1 if sp > want else -3)
                if not p.get("up", True) or p.get("speed") == 0:
                    sc -= 50
                return sc

            import itertools
            n = min(len(cands), len(free_ports))
            cands = cands[:len(free_ports)] if len(cands) > len(free_ports) else cands
            results = []
            for perm in itertools.permutations(free_ports, n):
                results.append((sum(score(x, p) for x, p in zip(cands, perm)), perm))
            results.sort(key=lambda r: -r[0])
            best, perm = results[0]
            for i, (x, p) in enumerate(zip(cands, perm)):
                # zeker = geen andere combinatie met dezelfde score geeft dit apparaat een andere poort
                alt = {str(r[1][i]["port"]) for r in results if r[0] == best}
                x["parent_port"] = str(p["port"])
                x["port_source"] = "afgeleid" if len(alt) == 1 else "vermoedelijk"
                x["port_reason"] = ", ".join(filter(None, [
                    f"PVID {p.get('pvid')} = VLAN" if p.get("pvid") is not None else None,
                    "SFP-uplink" if p.get("sfp") and x.get("type") == "switch" else None,
                    f"{mbit.get(p.get('speed'))} Mbit" if mbit.get(p.get("speed")) else None]))

    def _apply_port_map(self, site):
        """Handmatig vastgelegde poorten (Omada geeft voor de gateway geen poort per client door).
        Instelling: port_map = {"<MAC of naam van gateway/switch>": {"5": "<MAC of naam van apparaat>"}}"""
        pm = (self.cfg.get("overrides") or {}).get("port_map") or {}
        if not pm:
            return
        devs = {d["mac"]: d for d in site["devices"]}
        byname = {str(d["name"]).lower(): d["mac"] for d in site["devices"]}
        for key, ports in pm.items():
            pmac = norm_mac(key) if norm_mac(key) in devs else byname.get(str(key).lower())
            if not pmac:
                continue
            for port, who in (ports or {}).items():
                w = str(who).lower()
                for x in site["clients"] + site["devices"]:
                    if x["mac"] == norm_mac(who) or str(x.get("name", "")).lower() == w:
                        if x.get("parent") in (None, pmac):
                            x["parent"], x["parent_port"] = pmac, str(port)
                            x["port_source"] = "handmatig"

    def _client(self, c, mac, portal, online, parent, ptype):
        pn = portal.get(mac) or {}
        names = (self.cfg.get("overrides") or {}).get("names") or {}
        name = names.get(mac) or c.get("name") or ""
        if not name or MAC_LIKE.match(name) or name == "?":
            name = pn.get("name") or c.get("hostName") or name or mac
        vid = c.get("vid")
        return {"mac": mac, "name": name, "host": c.get("hostName"), "ip": c.get("ip"),
                "vlan": int(vid) if vid not in (None, "") else None, "network": c.get("networkName"),
                "wireless": bool(c.get("wireless")), "ssid": c.get("ssid"),
                "parent": parent, "parent_type": ptype,
                "parent_port": str(c["port"]) if c.get("port") not in (None, "") else None,
                "rssi": c.get("rssi"), "signal": c.get("signalLevel"), "wifi_mode": c.get("wifiMode"),
                "vendor": (c.get("vendor") if c.get("vendor") not in ("Unknown", "unknown") else None) or pn.get("vendor"),
                "dtype": (c.get("deviceType") if c.get("deviceType") not in ("Unknown", "unknown") else None)
                or pn.get("corr_type") or pn.get("dtype"),
                "category": c.get("deviceCategory"), "os": c.get("osName"),
                "guest": bool(c.get("guest")), "online": online,
                "uptime": c.get("uptime"), "last_seen": _ms(c.get("lastSeen")),
                "traffic": [c.get("trafficDown"), c.get("trafficUp")] if online else None}

    @staticmethod
    def _place_by_subnet(site):
        """VLAN afleiden uit het IP-adres als Omada er geen geeft."""
        nets = []
        for n in site["networks"]:
            try:
                nets.append((ipaddress.ip_interface(n["subnet"]).network, n["vlan"]))
            except ValueError:
                pass
        for c in site["clients"]:
            if c.get("vlan") in (None, 0) and c.get("ip"):
                try:
                    ip = ipaddress.ip_address(c["ip"])
                except ValueError:
                    continue
                for net, vlan in nets:
                    if ip in net:
                        c["vlan"] = vlan
                        break

    # -------------------------------------------------------------- tunnels
    def _tunnels(self, sites, errors, notices):
        o, tunnels = self.o, []
        site_by_id = {s["id"]: s for s in sites}
        # Omada SD-WAN groepen (controller-breed)
        groups = None
        try:
            groups = list(o.pages("/v1/{cid}/sdwan/sdwan-group"))
        except OmadaError as e:
            if e.code == -1007:
                notices.append("SD-WAN-groepen zijn niet leesbaar met deze Open API-app. Geef de app in Omada "
                               "(Instellingen > Platform-integratie > Open API) toegang tot alle sites; helpt dat niet, "
                               "dan ook de rol Administrator.")
            elif e.code not in (400, 404):
                errors.append(f"SD-WAN-groepen: {e}")
        except Exception as e:
            errors.append(f"SD-WAN-groepen: {e!r}")
        for g in groups or []:
            gid = g.get("id") or g.get("groupId")
            mem = g.get("memberList")
            if mem is None:  # oudere controllers: leden apart ophalen
                devs = _try(errors, f"SD-WAN {g.get('name')}",
                            lambda: o.call("GET", f"/v1/{{cid}}/sdwan/sdwan-group/saved/devices/{gid}"), []) or []
                mem = devs if isinstance(devs, list) else devs.get("deviceInfoList") or devs.get("data") or []
            members = [{"site": m.get("siteId"), "site_name": m.get("siteName"), "gateway": norm_mac(m.get("deviceMac") or m.get("mac")),
                        "name": m.get("deviceName"), "role": "hub" if m.get("role") == 0 else "spoke",
                        "online": m.get("onlineStatus", m.get("status")) == 1, "sdwan_ip": m.get("sdWanIp"),
                        "wan": [w.get("name") for w in m.get("wanPortsInfo") or m.get("portInfos") or []]} for m in mem]
            members.sort(key=lambda m: m["role"] != "hub")
            tunnels.append({"id": gid, "kind": "sdwan", "proto": "SD-WAN", "name": g.get("name"), "enabled": True,
                            "up": all(m["online"] for m in members) if members else None, "members": members,
                            "pool": f"{g.get('ipPoolStart', '')} – {g.get('ipPoolEnd', '')}".strip(" –")})
        # site-to-site VPN's per site
        for s in sites:
            sid = s["id"]
            lst = _try(errors, f"{s['name']} site-to-site", lambda: o.call(
                "GET", f"/v2/{{cid}}/sites/{sid}/vpn/site-to-site-vpns", params={"page": 1, "pageSize": 100}), {}) or {}
            peers = _try(errors, f"{s['name']} WireGuard-peers", lambda: list(
                o.pages(f"/v1/{{cid}}/sites/{sid}/vpn/wireguard-peers")), []) or []
            stats = []
            for t in range(0, 5):
                rows = _try([], "", lambda: list(o.pages(f"/v1/{{cid}}/sites/{sid}/setting/vpn/stats/s2s",
                                                         **{"filters.vpnType": t})), []) or []
                stats += rows
            gw = next((d["mac"] for d in s["devices"] if d["type"] == "gateway"), None)
            for v in (lst.get("data") if isinstance(lst, dict) else lst) or []:
                det = _try(errors, f"VPN {v.get('name')}", lambda: o.call(
                    "GET", f"/v2/{{cid}}/sites/{sid}/vpn/site-to-site-vpns/{v['id']}"), {}) or {}
                det = sanitize(det)
                wg = "servicePort" in det or "tunnelIp" in det
                my_peers = [sanitize(p) for p in peers if p.get("interfaceId") == v["id"] or p.get("wireguardId") == v["id"]]
                if not my_peers:
                    my_peers = det.get("peers") or []
                st = [sanitize(r) for r in stats if r.get("vpnId") == v["id"] or r.get("name") == v.get("name")]
                remote_site = det.get("remoteSiteId") or det.get("remoteSite")
                remote_subnets = det.get("remoteSubnets") or det.get("remoteSubnet") or sorted({
                    a for p in my_peers for a in (p.get("allowAddress") or p.get("allowedAddress") or p.get("remoteSubnet") or [])})
                if remote_site not in site_by_id:
                    remote_site = self._site_for_subnets(sites, remote_subnets, exclude=sid)
                if not remote_site and not remote_subnets:
                    remote_site = self._site_for_name(sites, v.get("name"), exclude=sid)
                up = None
                if st:
                    up = any(str(r.get("status")) in ("1", "connected", "up", "True") for r in st)
                tunnels.append({"id": v["id"], "kind": "s2s", "proto": "WireGuard" if wg else "IPsec",
                                "name": v.get("name"), "enabled": bool(v.get("status")), "up": up,
                                "site": sid, "gateway": gw, "local_ip": det.get("tunnelIp") or det.get("localIp"),
                                "port": det.get("servicePort"), "remote_site": remote_site if remote_site in site_by_id else None,
                                "remote_gateway": det.get("remoteGateway") or det.get("remoteIp") or
                                ", ".join(str(p.get("endPoint") or p.get("endpoint") or p.get("remoteIp") or "") for p in my_peers
                                          if p.get("endPoint") or p.get("endpoint") or p.get("remoteIp")) or None,
                                "remote_by": "naam" if remote_site and not remote_subnets else "subnet" if remote_site else None,
                                "remote_subnets": remote_subnets, "peers": my_peers, "stats": st})
        # client-to-site VPN-servers (bv. WireGuard voor onderweg)
        for s in sites:
            sid = s["id"]
            gw = next((d["mac"] for d in s["devices"] if d["type"] == "gateway"), None)
            lst = _try(errors, f"{s['name']} VPN-servers", lambda: o.call(
                "GET", f"/v2/{{cid}}/sites/{sid}/vpn/client-to-site-vpn-servers", params={"page": 1, "pageSize": 100}), {}) or {}
            for v in (lst.get("data") if isinstance(lst, dict) else lst) or []:
                det = sanitize(_try([], "", lambda: o.call(
                    "GET", f"/v2/{{cid}}/sites/{sid}/vpn/client-to-site-vpn-servers/{v['id']}"), {}) or {})
                proto = {4: "WireGuard", 3: "OpenVPN", 2: "L2TP", 1: "PPTP", 0: "IPsec"}.get(v.get("vpnType"), "VPN")
                wan_ids = v.get("wans") or []
                tunnels.append({"id": v["id"], "kind": "c2s", "proto": proto, "name": v.get("name"),
                                "enabled": bool(v.get("status")), "up": bool(v.get("status")),
                                "active_clients": v.get("activeClients"), "site": sid, "gateway": gw,
                                "wan": [str(w).split("_")[0] for w in wan_ids],
                                "port": det.get("listenPort") or det.get("servicePort") or det.get("port"),
                                "local_ip": det.get("tunnelIp") or det.get("localIp") or det.get("ipPool"),
                                "remote_subnets": [], "peers": []})
            cl = _try(errors, f"{s['name']} VPN-clients", lambda: o.call(
                "GET", f"/v2/{{cid}}/sites/{sid}/vpn/client-to-site-vpn-clients", params={"page": 1, "pageSize": 100}), {}) or {}
            for v in (cl.get("data") if isinstance(cl, dict) else cl) or []:
                proto = {4: "WireGuard", 3: "OpenVPN", 2: "L2TP", 1: "PPTP", 0: "IPsec"}.get(v.get("vpnType"), "VPN")
                tunnels.append({"id": v["id"], "kind": "c2s-client", "proto": proto, "name": v.get("name"),
                                "enabled": bool(v.get("status")), "up": None, "site": sid, "gateway": gw,
                                "remote_gateway": v.get("remoteServer") or v.get("serverAddress"), "remote_subnets": [], "peers": []})
        return tunnels

    @staticmethod
    def _site_for_subnets(sites, subnets, exclude):
        """Bij welke andere site horen de subnets aan de overkant van een tunnel?"""
        nets = []
        for x in subnets or []:
            try:
                nets.append(ipaddress.ip_network(str(x), strict=False))
            except ValueError:
                pass
        best, score = None, 0
        for s in sites:
            if s["id"] == exclude:
                continue
            n = 0
            for lan in s["networks"]:
                try:
                    ln = ipaddress.ip_interface(lan["subnet"]).network
                except ValueError:
                    continue
                n += sum(1 for r in nets if r.version == ln.version and r.overlaps(ln) and r.prefixlen <= 30)
            if n > score:
                best, score = s["id"], n
        return best

    @staticmethod
    def _site_for_name(sites, name, exclude):
        """Tunnel zonder subnets (bv. uitgeschakeld): op naam raden, 'ToTweedeHuis' -> 'TweedeHuis'."""
        import difflib
        key = re.sub(r"[^a-z0-9]", "", re.sub(r"^(to|naar|vpn)[ _-]?", "", str(name or ""), flags=re.I).lower())
        best, score = None, 0.0
        for s in sites:
            if s["id"] == exclude:
                continue
            sn = re.sub(r"[^a-z0-9]", "", str(s["name"]).lower())
            r = 1.0 if key and (key in sn or sn in key) else difflib.SequenceMatcher(None, key, sn).ratio()
            if r > score:
                best, score = s["id"], r
        return best if score >= 0.75 else None

    def _remotes(self, sites, tunnels):
        """Externe locaties uit de instellingen (niet in Omada), met ping-controle."""
        out = []
        for r in (self.cfg.get("overrides") or {}).get("remote_sites") or []:
            hosts = []
            for h in r.get("hosts") or []:
                p = ping(h["ip"]) if h.get("ip") else {"up": None, "rtt": None}
                hosts.append({"name": h.get("name") or h.get("ip"), "ip": h.get("ip"), "up": p["up"], "rtt": p["rtt"]})
            via = r.get("via")
            t = next((t for t in tunnels if via and (t.get("name") == via or t.get("id") == via)), None)
            gw_site = (t or {}).get("site") or (sites[0]["id"] if sites else None)
            gw = (t or {}).get("gateway") or next((d["mac"] for s in sites if s["id"] == gw_site
                                                  for d in s["devices"] if d["type"] == "gateway"), None)
            reach = [h["up"] for h in hosts if h["up"] is not None]
            out.append({"name": r.get("name") or "Externe locatie", "subnets": r.get("subnets") or [],
                        "label": r.get("label") or "SD-WAN", "via_tunnel": (t or {}).get("id"),
                        "site": gw_site, "gateway": gw, "hosts": hosts,
                        "up": (any(reach) if reach else None)})
        return out

    # ------------------------------------------------------------------ main
    def scan(self, prev=None):
        t0 = time.time()
        errors, notices = [], []
        prev_clients = {c["mac"]: c for s in (prev or {}).get("sites", []) for c in s.get("clients", [])}
        portal = portal_names(self.cfg.get("WIFIPORTAL_DB"))
        sites_raw = list(self.o.pages("/v1/{cid}/sites"))  # fout hier = hele scan mislukt
        sites = [self._site(s, errors, prev_clients, portal) for s in sites_raw]
        tunnels = self._tunnels(sites, errors, notices)
        remotes = self._remotes(sites, tunnels)
        hide = {norm_mac(m) for m in (self.cfg.get("overrides") or {}).get("hide") or []}
        for s in sites:
            s["clients"] = [c for c in s["clients"] if c["mac"] not in hide]
        extra = self._extra(sites, errors, notices)
        if len(sites) == 1 and not any(t["kind"] == "sdwan" for t in tunnels) and not remotes:
            notices.append("De Open API-app ziet maar één site. Staan er meer sites op de controller, geef de app "
                           "dan toegang tot alle sites; ze verschijnen bij de volgende scan vanzelf. Locaties die niet "
                           "in Omada staan kun je toevoegen onder Instellingen (remote_sites).")
        import policy
        snap = {"version": 1, "ts": int(t0),
                "controller": {"url": self.cfg["OMADA_URL"], "version": self.o.info.get("controllerVer"),
                               "name": self.o.info.get("controllerName") or "Omada"},
                "sites": sites, "tunnels": tunnels, "remote_sites": remotes, **extra,
                "errors": errors, "notices": notices}
        snap["portal_acl"] = policy.read_portal_acl(self.cfg.get("WIFIPORTAL_DB"))
        import insight
        import probe
        if str(self.cfg.get("PROBE", "1")).lower() not in ("0", "false", "nee", "no"):
            try:
                snap["probe"] = probe.run_pings(snap)
            except Exception as e:
                errors.append(f"Ping: {e!r}")
        try:
            snap["exposure"] = insight.chains(snap)
            if snap.get("probe") is not None:
                probe.certs([c for c in snap["exposure"] if c.get("enabled")])
        except Exception as e:
            log.exception("blootstelling")
            errors.append(f"Blootstelling: {e!r}")
        try:  # verbindingen (SD-WAN, sites) los van de analyse: een fout daar mag de kaart niet leeg laten
            snap["links"] = insight.links(snap, snap.get("probe"))
        except Exception as e:
            log.exception("verbindingen")
            errors.append(f"Verbindingen: {e!r}")
        try:
            snap["findings"] = policy.findings(snap)
            order = {"alert": 0, "warn": 1, "info": 2}
            snap["findings"] = sorted(snap["findings"] + insight.findings(snap), key=lambda f: (order[f["sev"]], f["kind"], f["site"]))
        except Exception as e:  # analyse mag de scan nooit laten mislukken
            log.exception("analyse")
            errors.append(f"Analyse: {e!r}")
            snap["findings"] = []
        snap["duration"] = round(time.time() - t0, 1)
        return snap

    # ------------------------------------------------- Docker / Homey / MQTT
    def _extra(self, sites, errors, notices):
        """Docker, IoT-meshes en MQTT tegelijk ophalen (elk is optioneel en faalt los van de rest)."""
        import threading
        cfg = self.cfg
        lan = {}
        for s in sites:
            for x in s["devices"] + s["clients"]:
                if x.get("ip"):
                    lan[x["ip"]] = {"mac": x["mac"], "name": x["name"], "site": s["id"]}
        res = {}

        def docker():
            if not cfg.get("DOCKER_API"):
                return
            from docker_scan import DockerScan
            hip = cfg.get("DOCKER_HOST_IP") or ""
            d = DockerScan(cfg["DOCKER_API"], cfg.get("HOST_PROC") or "/host/proc", host_ips=[hip] if hip else [],
                           samples=int(cfg.get("DOCKER_SAMPLES") or 4)).scan(lan, errors, notices)
            if d:
                d["host"] = dict(lan.get(hip) or {}, ip=hip, label=cfg.get("DOCKER_HOST_NAME") or "NAS1")
                res["docker"] = d

        def homey():
            if not (cfg.get("HOMEY_URL") and cfg.get("HOMEY_TOKEN")):
                return
            from homey_scan import HomeyScan
            h = HomeyScan(cfg["HOMEY_URL"], cfg["HOMEY_TOKEN"]).scan(errors)
            if h:
                hub = h["hub"] or {}
                lanhit = lan.get(hub.get("ip") or "") or {}
                hub["client_mac"] = lanhit.get("mac") or hub.get("mac")
                res["iot"] = h

        def mq():
            if not cfg.get("MQTT_HOST"):
                return
            from mqtt_scan import scan
            m = scan(cfg["MQTT_HOST"], cfg.get("MQTT_PORT") or 1883, cfg.get("MQTT_USER"), cfg.get("MQTT_PASSWORD"),
                     int(cfg.get("MQTT_SECONDS") or 10), errors)
            if m:
                m["broker_ip"] = cfg["MQTT_HOST"]
                m["broker_mac"] = (lan.get(cfg["MQTT_HOST"]) or {}).get("mac")
                res["mqtt"] = m

        ts = [threading.Thread(target=f, daemon=True) for f in (docker, homey, mq)]
        [t.start() for t in ts]
        [t.join(timeout=120) for t in ts]
        if not cfg.get("MQTT_HOST"):
            notices.append("MQTT is nog niet ingesteld (MQTT_HOST/MQTT_USER/MQTT_PASSWORD). Zonder MQTT-account zie je alleen "
                           "de containers die met de broker verbonden zijn, niet welke apparaten via MQTT praten.")
        # MQTT-bronnen koppelen aan containers / apparaten op naam
        m = res.get("mqtt")
        if m:
            import re as _re
            toks = lambda s: set(t for t in _re.split(r"[^a-z0-9]+", s.lower()) if t)
            lanl = [(x["name"], x["mac"]) for x in lan.values()]
            cons = [c["name"] for c in (res.get("docker") or {}).get("containers", [])]
            for src in m["sources"]:
                r = src["root"].lower()
                if r in ("homey", "homie", "athom", "homeassistant"):  # Homey publiceert zelf (MQTT Hub: Homie + HA-discovery)
                    src["match"] = {"kind": "broker", "target": m.get("broker_mac"), "name": "Homey"}
                    continue
                hit = next(((n, mac) for n, mac in lanl if r in toks(n)), None)
                if hit:
                    src["match"] = {"kind": "lan", "target": hit[1], "name": hit[0]}
                    continue
                c = next((c for c in cons if c.lower() == r or c.lower().startswith(r + "-") or r in toks(c)), None)
                if c:
                    src["match"] = {"kind": "container", "target": c, "name": c}
        if "docker" in res and res.get("mqtt"):
            bip = res["mqtt"]["broker_ip"]
            res["mqtt"]["docker_clients"] = sorted({c["name"] for c in res["docker"]["containers"]
                                                    for x in c["conns"] if x.get("ip") == bip and x["port"] in (1883, 8883)
                                                    and c["name"] != "netmap"})  # netmap zelf luistert alleen mee
        return res
