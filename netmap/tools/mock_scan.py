"""Test de collector zonder echte controller (nagebootste Omada-antwoorden) en schrijf een demo-snapshot.
Gebruik: python tools/mock_scan.py <data-map>"""
import os
import random
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "app"))
import collector  # noqa: E402
from omada import OmadaError  # noqa: E402
from store import Store  # noqa: E402

SID = "site1"
GW, SW, SW2 = "02-00-00-00-00-01", "02-00-00-00-00-02", "02-00-00-00-00-03"
APS = {"02-00-00-00-00-04": ("Thuis - EAP Schuur", 12), "02-00-00-00-00-05": ("Thuis - EAP Anna", 8),
       "02-00-00-00-00-06": ("Thuis - EAP Woonkamer", 9), "02-00-00-00-00-07": ("Thuis -EAP Zolder", 1)}
NETS = [("Management(Default)", 1, "10.0.0.1/24"), ("User", 25, "10.0.25.1/26"), ("Media", 40, "10.0.40.1/24"),
        ("IoT", 50, "10.0.50.1/24"), ("Security", 75, "10.0.75.1/28"), ("Guest", 99, "192.168.99.1/27"),
        ("Perimeter (check lan)", 100, "10.0.100.1/29")]
CLIENTS = [("User - Desktop", 1, None, SW2, 4), ("IoT - DeLonghi", 50, "Thuis_IoT", "02-00-00-00-00-06", None),
           ("IoT - Magnetron", 50, "Thuis_IoT", "02-00-00-00-00-06", None), ("android-567b2e3e01df67e0", 50, "Thuis", "02-00-00-00-00-05", None),
           ("IoT - Fotolijstje Anna", 50, "Thuis_IoT", "02-00-00-00-00-05", None), ("IoT - Somfy Connectivity kit", 50, "Thuis_IoT", "02-00-00-00-00-06", None),
           ("Pixel-Watch-4", 50, "Thuis_IoT", "02-00-00-00-00-07", None), ("IoT - Printer", 50, "Thuis_IoT", "02-00-00-00-00-07", None),
           ("Users - Anna Lenovo Tab", 25, "Thuis", "02-00-00-00-00-05", None), ("Mocor", 99, "Thuis", "02-00-00-00-00-06", None),
           ("Nvidia - Bram", 25, "Thuis", "02-00-00-00-00-05", None), ("IoT - OTGW", 50, "Thuis", "02-00-00-00-00-06", None),
           ("Media - Shield Anna", 25, None, SW, 3), ("Cozyla", 50, "Thuis_IoT", "02-00-00-00-00-06", None),
           ("IoT - Hue Bridge Pro", 1, None, SW2, 1), ("IoT - Zaptec Go", 50, "Thuis_IoT", "02-00-00-00-00-04", None),
           ("Security - Deurbel", 75, None, SW, 10), ("IoT - Homey Energy Dongle", 50, "Thuis_IoT", "02-00-00-00-00-06", None),
           ("IoT - Oven", 50, "Thuis_IoT", "02-00-00-00-00-06", None), ("IoT - APSystems", 50, "Thuis_IoT", "02-00-00-00-00-06", None),
           ("Users - Tom Pixel 9", 25, "Thuis", "02-00-00-00-00-06", None), ("IoT - SmartHomey", 50, None, GW, None),
           ("IoT - Vloerverwarming", 50, None, GW, None), ("IoT - Watermeter", 50, "Thuis_IoT", "02-00-00-00-00-06", None),
           ("User - Eva Pixel", 25, "Thuis", "02-00-00-00-00-06", None), ("Security - Camera Parkeerplaats", 75, None, SW, 13),
           ("Lenovo-Tab-M11", 25, "Thuis", "02-00-00-00-00-06", None), ("Core - NAS", 1, None, GW, None),
           ("IoT - Stofzuiger Woonkamer", 50, "Thuis_IoT", "02-00-00-00-00-06", None), ("02-00-00-00-00-08", 50, "Thuis_IoT", "02-00-00-00-00-06", None)]
rnd = random.Random(4)


def mac(i):
    return "02-00-00-00-%02X-%02X" % (i // 256, i % 256)


def clients():
    out = []
    for i, (name, vid, ssid, parent, port) in enumerate(CLIENTS):
        net = next(n for n in NETS if n[1] == vid)
        base = net[2].split("/")[0].rsplit(".", 1)[0]
        c = {"mac": "02-00-00-00-00-09" if "Vloerverwarming" in name else mac(i), "name": name, "vid": vid, "networkName": net[0], "ip": f"{base}.{20 + i}",
             "wireless": bool(ssid), "deviceType": "Unknown", "deviceCategory": "Others", "vendor": "Unknown",
             "lastSeen": int(time.time() * 1000), "uptime": rnd.randint(100, 900000), "trafficDown": rnd.randint(1, 9) * 10**8, "trafficUp": 10**7}
        if ssid:
            c.update(ssid=ssid, apMac=parent, apName=APS[parent][0], rssi=-rnd.randint(40, 75), signalLevel=rnd.randint(40, 99))
        elif parent == GW:
            c.update(gatewayMac=GW, gatewayName="Thuis - Gateway")
        else:
            c.update(switchMac=parent, port=port)
        out.append(c)
    return out


def fake_call(self, method, path, **kw):
    p = path
    if p.endswith("/lan-networks"):
        return [{"id": f"n{v}", "name": n, "vlan": v, "gatewaySubnet": s} for n, v, s in NETS]
    if p.endswith("/devices") and method == "GET":
        d = [{"mac": GW, "name": "Thuis - Gateway", "type": "gateway", "model": "ER7406 v1.0", "ip": "10.0.0.1", "status": 1},
             {"mac": SW, "name": "Thuis - POE Switch", "type": "switch", "model": "SG2218P v1.20", "ip": "10.0.0.5", "status": 1},
             {"mac": SW2, "name": "Thuis - POE Kantoor", "type": "switch", "model": "ES206GP v1.0", "ip": "10.0.0.7", "status": 1}]
        d += [{"mac": m, "name": n, "type": "ap", "model": "EAP615-Wall(EU) v1.0", "ip": f"10.0.0.{3 + i}", "status": 1} for i, (m, (n, _)) in enumerate(APS.items())]
        return d
    if p.endswith("/topology"):
        return {"topologyNodes": [{"mac": GW, "wanPorts": [{"port": "2", "name": "WAN2", "status": 1, "internetState": 1}],
                                   "lanPorts": [{"port": str(i), "name": f"LAN{i}", "linkSpeed": 2 if i == 5 else 3} for i in (1, 3, 4, 5, 6)]},
                                  {"mac": SW, "upperInfo": {"port": {"port": 18}}}],
                "topologyEdges": [{"upLinkMac": GW, "downLinkMac": SW}] + [{"upLinkMac": SW, "downLinkMac": m} for m in [*APS, SW2]]}
    if p.endswith("/uplink-info"):
        return [{"deviceMac": GW}, {"deviceMac": SW, "uplinkDeviceMac": GW}, {"deviceMac": SW2, "uplinkDeviceMac": SW, "uplinkDevicePort": "14"}] + \
               [{"deviceMac": m, "uplinkDeviceMac": SW, "uplinkDevicePort": str(port)} for m, (_, port) in APS.items()]
    if p.endswith(f"/gateways/{GW}/ports"):
        return [{"port": 1, "name": "SFP WAN/LAN1", "physicalType": 1}, {"port": 2, "name": "WAN2", "physicalType": 0}] + \
               [{"port": i, "name": f"WAN/LAN{i}", "physicalType": 0} for i in (3, 4, 5, 6)]
    if f"/gateways/{GW}" in p:
        return {"portConfigs": [{"port": i, "pvid": 300 if i == 2 else 50 if i in (5, 6) else 1, "status": 1} for i in range(1, 7)]}
    if p.endswith(f"/switches/{SW2}"):
        raise OmadaError("The Agile Series Switch should use the corresponding path. (code -39742)", -39742)
    if "/switches/" in p and "lldp" not in p:
        n = 18 if SW in p else 6
        return {"portList": [{"port": i, "name": f"Port{i}", "profileName": "All", "status": 1} for i in range(1, n + 1)]}
    if "lldp-neighbors" in p:
        return {"data": [{"portId": 14, "deviceId": SW2, "systemName": "Thuis - POE Kantoor", "neighborPortId": "port_5"}] if SW in p else [], "totalRows": 1}
    if p.endswith("/insight/clients"):
        return [{"mac": "00-00-00-00-00-00"}, {"mac": mac(99), "name": "Oude laptop", "vid": 25, "lastSeen": int((time.time() - 86400 * 3) * 1000)},
                {"mac": mac(98), "name": "Heel oud", "vid": 25, "lastSeen": int((time.time() - 86400 * 90) * 1000)}]
    if p.endswith("/clients"):
        return clients()
    if "/sdwan/" in p:
        raise OmadaError("The current user does not have permissions to access this page. (code -1007)", -1007)
    if p.endswith("/site-to-site-vpns"):
        return {"data": [{"id": "vpn1", "name": "ToTweedeHuis", "status": False, "vpnType": 4}]}
    if "/site-to-site-vpns/" in p:
        return {"id": "vpn1", "name": "ToTweedeHuis", "status": False, "tunnelIp": "10.0.1.1", "servicePort": 51821, "privateKey": "GEHEIM", "publicKey": "x"}
    if "wireguard-peers" in p:
        return {"data": [], "totalRows": 0}
    if "/stats/s2s" in p:
        raise OmadaError("HTTP 400", 400)
    if p.endswith("/client-to-site-vpn-servers"):
        return {"data": [{"id": "wg1", "name": "WireGuard_Thuis", "status": True, "vpnType": 4, "wans": ["2_abc"], "activeClients": 1}]}
    if "/client-to-site-vpn-servers/" in p:
        return {"id": "wg1", "listenPort": 51820, "privateKey": "GEHEIM"}
    if p.endswith("/client-to-site-vpn-clients"):
        return {"data": []}
    if p.endswith("/profiles/groups"):
        return [{"groupId": "gAny", "name": "IPGroup_Any", "type": 0, "ipList": [{"ip": "0.0.0.0", "mask": 0}]},
                {"groupId": "gPixel", "name": "portal: 10.0.25.40/32", "type": 0, "ipList": [{"ip": "10.0.25.40", "mask": 32}]},
                {"groupId": "gOtgw", "name": "portal: 10.0.50.31/32", "type": 0, "ipList": [{"ip": "10.0.50.31", "mask": 32}]},
                {"groupId": "gHomeyOld", "name": "portal: 10.0.0.10/32 tcp 1883", "type": 1, "ipList": [{"ip": "10.0.0.10", "mask": 32}], "portList": ["1883"]},
                {"groupId": "gNas", "name": "portal: 10.0.0.47/32", "type": 0, "ipList": [{"ip": "10.0.0.47", "mask": 32}]}]
    if "/acls/osg-acls" in p:
        N = {"1": "n1", "25": "n25", "40": "n40", "50": "n50", "75": "n75", "99": "n99"}
        R = [("portal: [01] uitz. Users - Tom Pixel 9 → VLAN Management (alles)", 1, [256], 1, ["gPixel"], 0, ["n1"], 0),
             ("portal: [02] uitz. IoT - OTGW → IoT - SmartHomey (TCP poort 1883)", 1, [6], 1, ["gOtgw"], 2, ["gHomeyOld"], 0),
             ("portal: Management → User toegestaan", 1, [256], 0, ["n1"], 0, ["n25"], 0),
             ("portal: Management → IoT toegestaan", 1, [256], 0, ["n1"], 0, ["n50"], 0),
             ("portal: Management → Security toegestaan", 1, [256], 0, ["n1"], 0, ["n75"], 0),
             ("portal: User → Management toegestaan", 1, [256], 0, ["n25"], 0, ["n1"], 0),
             ("portal: User → IoT toegestaan", 1, [256], 0, ["n25"], 0, ["n50"], 0),
             ("portal: Management → andere VLAN's dicht (nieuwe verbindingen)", 0, [256], 0, ["n1"], 0, ["n25", "n40", "n50"], 1),
             ("portal: User → andere VLAN's dicht (nieuwe verbindingen)", 0, [256], 0, ["n25"], 0, ["n1", "n40", "n50"], 1),
             ("portal: IoT → andere VLAN's dicht (nieuwe verbindingen)", 0, [256], 0, ["n50"], 0, ["n1", "n25", "n40"], 1),
             ("portal: Guest → andere VLAN's dicht (nieuwe verbindingen)", 0, [256], 0, ["n99"], 0, ["n1", "n25", "n40"], 1),
             ("InternetGEO Block", 0, [256], 9, ["x"], 1, ["gAny"], 0)]
        return {"data": [{"id": f"r{i}", "index": i + 1, "description": d, "status": d != "InternetGEO Block", "policy": pol, "protocols": pr,
                          "sourceType": st, "sourceIds": si, "destinationType": dt, "destinationIds": di,
                          "direction": {"lanToLan": d != "InternetGEO Block", "wanInIds": ["2"] if d == "InternetGEO Block" else []},
                          "stateMode": nm, "states": {"stateNew": True, "established": False}} for i, (d, pol, pr, st, si, dt, di, nm) in enumerate(R)], "totalRows": len(R)}
    if "/acls/" in p:
        return {"data": [], "totalRows": 0}
    if p.endswith("/nat/port-forwardings"):
        return {"data": [{"name": "Omada - Update", "status": True, "from": 1, "limitedAddresses": ["1.2.3.4/32"], "externalPort": "29810-29817", "forwardIp": "10.0.0.47", "forwardPort": "29810-29817", "protocol": 1},
                         {"name": "NGINX", "status": False, "from": 0, "externalPort": "443", "forwardIp": "10.0.0.47", "forwardPort": "11443", "protocol": 1},
                         {"name": "Test SSH", "status": True, "from": 0, "externalPort": "2222", "forwardIp": "10.0.0.99", "forwardPort": "22", "protocol": 2}], "totalRows": 3}
    if p.endswith("/nat/one-to-one-nat"):
        return {"data": [], "totalRows": 0}
    if p.endswith("/upnp"):
        return {"enable": False}
    if p.endswith("/switches/ports/poe-info"):
        rows = []
        for i in range(1, 19):
            rows.append({"port": i, "switchMac": SW, "portStatus": {"linkStatus": 1, "linkSpeed": 2 if i == 12 else 3, "duplex": 2, "poe": i in (1, 8, 9, 12, 10, 13),
                                                                     "poePower": 6.5, "tx": 10**9 * i, "rx": 10**8 * i, "txRate": 2000 * i, "rxRate": 900 * i}})
        return {"data": rows, "totalRows": len(rows)}
    if p.endswith("/dashboard/poe-usage"):
        return [{"mac": SW, "totalPowerUsed": 39, "totalPower": 150, "totalPercentUsed": 26}]
    if p.endswith("/dashboard/channels"):
        return {"channels2g": [{"channel": 6, "apWithClientInfoList": [{"mac": "02-00-00-00-00-06", "name": "Thuis - EAP Woonkamer", "clientNum": 16, "channelUtilization": 74.0},
                                                                        {"mac": "02-00-00-00-00-04", "name": "Thuis - EAP Schuur", "clientNum": 1, "channelUtilization": 37.0}]}],
                "channels5g": [{"channel": 48, "apWithClientInfoList": [{"mac": "02-00-00-00-00-06", "name": "Thuis - EAP Woonkamer", "clientNum": 3, "channelUtilization": 22.0}]}]}
    if "/dhcp/user-list" in p:
        return {"data": [{"type": 0, "ipAddress": "10.0.50.41", "macAddress": mac(21)}, {"type": 1, "ipAddress": "10.0.25.40", "macAddress": mac(20)}], "totalRows": 2}
    if p.endswith("/sites"):
        return [{"siteId": SID, "name": "Thuis", "address": "Thuis"}]
    raise OmadaError(f"onbekend pad {p}", 404)


def main(data):
    install_extra_mocks()
    collector.Omada.call = fake_call
    collector.Omada._auth = lambda self: setattr(self, "cid", "cid")
    collector.ping = lambda h, **k: {"host": h, "up": True, "rtt": 11.4}
    cfg = {"OMADA_URL": "https://mock", "OMADA_CLIENT_ID": "x", "OMADA_CLIENT_SECRET": "y",
           "DOCKER_API": "http://mock", "DOCKER_HOST_IP": "10.0.0.47", "HOMEY_URL": "http://mock", "HOMEY_TOKEN": "t",
           "MQTT_HOST": "10.0.50.41", "MQTT_USER": "netmap", "WIFIPORTAL_DB": "/tmp/wp/portal.db",
           "overrides": {"remote_sites": [{"name": "Tweede huis", "label": "SD-WAN", "via": "ToTweedeHuis", "subnets": ["10.10.0.0/24"],
                                           "hosts": [{"name": "NAS2", "ip": "10.10.0.2"}, {"name": "Camera", "ip": "10.10.0.20"}]}]}}
    st = Store(data)
    s1 = collector.Collector(cfg).scan()
    s1["ts"] -= 7 * 86400
    st.save(s1, "wekelijks")
    CLIENTS.append(("Nieuwe TV woonkamer", 40, "Thuis", "02-00-00-00-00-06", None))
    CLIENTS[0] = ("User - Desktop", 1, None, SW2, 5)
    s2 = collector.Collector(cfg).scan(prev=st.load("latest"))
    sid = st.save(s2, "handmatig")
    assert "GEHEIM" not in open(os.path.join(data, "snapshots", sid + ".json")).read(), "sleutel gelekt!"
    print("ok", sid, "fouten:", s2["errors"], "meldingen:", s2["notices"])
    print("clients:", len(s2["sites"][0]["clients"]), "tunnels:", [(t["name"], t["enabled"]) for t in s2["tunnels"]])



# ---------------------------------------------------------------- Docker / Homey / MQTT nabootsen
def install_extra_mocks():
    import docker_scan, homey_scan, mqtt_scan
    C = {  # naam: (netwerk, ip, netmode, poorten, env, verbindingen [(remote_ip, rport, state, inbound?)])
        "grafana": ("bridge", "172.17.0.5", "bridge", [(3000, 3003)], ["GF_INFLUX=http://influxdb:8086"], [("172.17.0.6", 8086)]),
        "influxdb": ("bridge", "172.17.0.6", "bridge", [(8086, 8086)], [], []),
        "frigate": ("bridge", "172.17.0.7", "bridge", [(5000, 5000), (8554, 8554)], [], [("10.0.75.20", 554), ("10.0.75.21", 554), ("10.0.50.2", 1883)]),
        "homey-dashboard": ("bridge", "172.17.0.8", "bridge", [(80, 8096)], ["HOMEY_URL=http://10.0.50.2"], [("10.0.50.2", 80)]),
        "immich-server": ("database", "172.20.0.2", "database", [(2283, 2283)], ["DB_HOSTNAME=immich-postgres", "REDIS_HOSTNAME=immich-redis"], [("172.20.0.3", 5432), ("172.20.0.4", 6379), ("172.20.0.5", 3003)]),
        "immich-postgres": ("database", "172.20.0.3", "database", [], [], []),
        "immich-redis": ("database", "172.20.0.4", "database", [], [], []),
        "immich-machine-learning": ("database", "172.20.0.5", "database", [], [], []),
        "omada-controller": ("bridge", "172.17.0.9", "bridge", [(8043, 8043), (29814, 29814)], ["MONGO_URL=mongodb://omada-mongodb:27017"], [("172.17.0.10", 27017)]),
        "omada-mongodb": ("bridge", "172.17.0.10", "bridge", [(27017, 27017)], [], []),
        "music-assistant-server": ("host", None, "host", [], [], [("10.0.0.20", 60128), ("10.0.50.2", 80)]),
        "linuxserver-sonarr-app-1": ("linuxserver-sonarr_default", "172.21.0.2", "linuxserver-sonarr_default", [(8989, 9992)], [], [("10.0.0.2", 9999), ("10.0.0.2", 9995), ("1.2.3.4", 443)]),
        "linuxserver-prowlarr-app-1": ("linuxserver-prowlarr_default", "172.22.0.2", "linuxserver-prowlarr_default", [(9696, 9999)], [], [("5.6.7.8", 443)]),
        "linuxserver-nzbget-app-1": ("linuxserver-nzbget_default", "172.23.0.2", "linuxserver-nzbget_default", [(6789, 9995)], [], [("9.9.9.9", 563)]),
        "netmap": ("bridge", "172.17.0.11", "bridge", [(8080, 8102)], [], [("10.0.0.2", 8043)]),
    }
    ids = {n: f"{i:012x}" for i, n in enumerate(C)}

    def dget(self, path, **params):
        if path == "/containers/json":
            return [{"Id": ids[n], "Names": ["/" + n]} for n in C]
        if path == "/networks":
            return [{"Name": "bridge", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "172.17.0.0/16"}]}},
                    {"Name": "database", "Driver": "bridge", "IPAM": {"Config": [{"Subnet": "172.20.0.0/16"}]}}]
        cid = path.split("/")[2]
        n = next(k for k, v in ids.items() if v == cid)
        net, ip, mode, ports, env, _ = C[n]
        if path.endswith("/top"):
            return {"Processes": [[str(1000 + list(C).index(n))]]}
        return {"Name": "/" + n, "HostConfig": {"NetworkMode": mode}, "Config": {"Image": f"img/{n}", "Env": env + ["PASSWORD=geheim"], "Labels": {}},
                "State": {"Status": "running", "Pid": 1000 + list(C).index(n), "Health": {"Status": "healthy"} if n != "influxdb" else None},
                "NetworkSettings": {"Networks": {} if mode == "host" else {net: {"IPAddress": ip}},
                                    "Ports": {f"{a}/tcp": [{"HostIp": "0.0.0.0", "HostPort": str(b)}] for a, b in ports}}}

    def dtcp(self, pid):
        n = list(C)[pid - 1000]
        rows = [("0.0.0.0", a, "0.0.0.0", 0, "0A", "1") for a, _ in C[n][3]]
        rows += [(C[n][1] or "10.0.0.2", 40000 + i, rip, rp, "01", f"9{i}{pid}") for i, (rip, rp) in enumerate(C[n][5])]
        return rows
    docker_scan.DockerScan.get = dget
    docker_scan.DockerScan._tcp = dtcp
    docker_scan.DockerScan._inodes = lambda self, pids: {f"9{i}{p}" for p in map(int, pids) for i in range(5)}
    docker_scan.time.sleep = lambda s: None

    Z = {"8c": {"nwk": 0, "type": "coordinator", "name": "Homey"}}
    zn = [("Rolluik kantoor", 43987, "router", []), ("Mechanische ventilator", 50946, "router", []), ("Lamp gang", 8125, "router", [50946]),
          ("Plug serre", 42720, "router", []), ("Plug zolder", 39397, "router", [42720]), ("Sensor Badkamer", 52392, "enddevice", [42720, 39397]),
          ("Deursensor", 7330, "router", []), ("Bewegingssensor hal", 14102, "enddevice", [7330]), ("Knop keuken", 41084, "enddevice", [7330])]
    nodes = {f"n{i}": {"name": n, "networkAddress": nwk, "type": t, "modelId": "TS0001", "manufacturerName": "_TZ",
                       "lastSeen": 1796568289583, "stats": {"tx": 100, "txError": 2}} for i, (n, nwk, t, _) in enumerate(zn)}
    nodes["c"] = {"name": "Homey", "networkAddress": 0, "type": "coordinator"}
    routes = {str(nwk): r for _, nwk, _, r in zn}
    thread = [{"rloc": 29696, "extendedAddress": "468b", "type": "router", "ipAddresses": ["fdf2::ff:fe00:fc11", "fdf4::a"], "links": [{"rloc": 38912, "quality": 1}, {"rloc": 43008, "quality": 2}, {"rloc": 29700, "quality": 3}]},
              {"rloc": 29700, "type": "child", "links": [{"rloc": 29696, "quality": 3}]},
              {"rloc": 38912, "extendedAddress": "2ece", "type": "router", "ipAddresses": ["fdf4::b"], "links": [{"rloc": 29696, "quality": 1}, {"rloc": 48128, "quality": 1}]},
              {"rloc": 43008, "extendedAddress": "4243", "type": "router", "ipAddresses": ["fdf4::c"], "links": [{"rloc": 29696, "quality": 2}, {"rloc": 16384, "quality": 2}]},
              {"rloc": 48128, "extendedAddress": "1e6a", "type": "router", "ipAddresses": ["fdf4::d"], "links": [{"rloc": 38912, "quality": 1}]},
              {"rloc": 16384, "extendedAddress": "cec1", "type": "router", "ipAddresses": ["fdf4::e"], "links": [{"rloc": 43008, "quality": 2}, {"rloc": 16385, "quality": 3}]},
              {"rloc": 16385, "type": "child", "links": [{"rloc": 16384, "quality": 3}]}]
    matter = {"a": {"network": {"type": "thread", "threadFeatures": {"isRouterCapable": True}}, "ipAddress": "fdf4::b", "basicInformation": {"vendorName": "IKEA of Sweden", "productName": "ALPSTUGA"}, "devices": [{"homeyDeviceId": "d1"}]},
              "b": {"network": {"type": "thread", "threadFeatures": {"isRouterCapable": True}}, "ipAddress": "fdf4::c", "basicInformation": {"vendorName": "IKEA of Sweden", "productName": "GRILLPLATS"}, "devices": [{"homeyDeviceId": "d2"}]},
              "c": {"network": {"type": "thread", "threadFeatures": {"isSleepyEndDeviceCapable": True}}, "ipAddress": "fdf4::x", "basicInformation": {"vendorName": "Nuki", "productName": "Smart Lock Pro"}, "devices": [{"homeyDeviceId": "d3"}]},
              "d": {"network": {"type": "thread", "threadFeatures": {"isSleepyEndDeviceCapable": True}}, "ipAddress": "fdf4::y", "basicInformation": {"vendorName": "Nuki", "productName": "Smart Lock Ultra"}, "devices": [{"homeyDeviceId": "d4"}]},
              "e": {"network": {"type": "wifi"}, "ipAddress": "10.0.50.90", "basicInformation": {"vendorName": "Roborock", "productName": "S8"}, "devices": [{"homeyDeviceId": "d5"}]}}
    devs = {"d1": {"name": "Luchtkwaliteit woonkamer"}, "d2": {"name": "Stekker keuken"}, "d3": {"name": "Voordeur slot"}, "d4": {"name": "Achterdeur slot"}, "d5": {"name": "Roborock"}}

    def hget(self, path):
        return {"/api/manager/system/": {"homeyModelName": "Homey Pro (2026)", "homeyVersion": "13.5.5", "ethernetAddress": "10.0.50.2", "ethernetMac": "02-00-00-00-00-0A"},
                "/api/manager/devices/device": devs, "/api/manager/zones/zone": {"z": {"name": "Huis"}},
                "/api/manager/zigbee/state": {"controllerState": {"channel": 25, "panId": 57466, "routes": routes, "networkKey": "GEHEIM"}, "nodes": nodes},
                "/api/manager/matter/nodes": matter, "/api/manager/thread/topology": thread}[path]
    homey_scan.HomeyScan.get = hget

    def mscan(host, port, user, pw, secs, errors):
        return {"broker": f"{host}:{port}", "seconds": secs, "clients_connected": "7",
                "sources": [{"root": "frigate", "topics": 40, "messages": 300, "retained": 10, "children": ["parkeerplaats", "voordeur"]},
                            {"root": "OTGW", "topics": 60, "messages": 200, "retained": 60, "children": ["value"]},
                            {"root": "vloerverwarming", "topics": 5, "messages": 20, "retained": 5, "children": ["pomp", "klep"]},
                            {"root": "homey", "topics": 120, "messages": 150, "retained": 120, "children": []}]}
    mqtt_scan.scan = mscan


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "/tmp/netmap-demo")
