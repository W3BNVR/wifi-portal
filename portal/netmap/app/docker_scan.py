"""Docker op de NAS: containers, netwerken, gepubliceerde poorten en live TCP-verbindingen.

Bronnen (alleen lezen):
- Docker API via een socket-proxy die alleen GET op containers/netwerken doorlaat (DOCKER_API)
- /proc van de host, read-only gemount (HOST_PROC): per container /proc/<pid>/net/tcp(6) geeft de
  verbindingen in zijn eigen netwerk-namespace. Voor containers met network_mode=host worden de
  sockets via /proc/<pid>/fd aan de container gekoppeld (lukt alleen als de rechten het toelaten).
Env-waarden worden nooit opgeslagen; we kijken alleen of ze naar een andere container verwijzen."""
import ipaddress
import logging
import os
import re
import socket
import struct
import time

import requests

log = logging.getLogger("netmap.docker")

SERVICES = {21: "FTP", 22: "SSH", 53: "DNS", 80: "HTTP", 443: "HTTPS", 445: "SMB", 554: "RTSP", 1883: "MQTT",
            8883: "MQTTS", 1984: "go2rtc", 3000: "web", 3306: "MySQL", 5000: "Frigate", 5432: "Postgres",
            5580: "Matter", 6379: "Redis", 6789: "NZBGet", 7878: "Radarr", 8000: "web", 8080: "web", 8086: "InfluxDB",
            8096: "Emby", 8443: "Omada", 8554: "RTSP", 8686: "Lidarr", 8989: "Sonarr", 9696: "Prowlarr",
            27017: "MongoDB", 29810: "Omada", 29811: "Omada", 29814: "Omada", 6767: "Bazarr", 1400: "Sonos",
            8009: "Chromecast", 60128: "Onkyo"}


def _hexip(h):
    if len(h) == 8:
        return socket.inet_ntop(socket.AF_INET, struct.pack("<I", int(h, 16)))
    b = bytes.fromhex(h)
    b = b"".join(b[i:i + 4][::-1] for i in range(0, 16, 4))
    ip = ipaddress.IPv6Address(b)
    return str(ip.ipv4_mapped) if ip.ipv4_mapped else str(ip)


class DockerScan:
    def __init__(self, api, proc="/host/proc", host_ips=(), samples=4, interval=2.5):
        self.api = api.rstrip("/")
        self.proc = proc
        self.host_ips = set(host_ips) | {"127.0.0.1", "::1", "0.0.0.0"}
        self.samples, self.interval = samples, interval
        self.s = requests.Session()

    def get(self, path, **params):
        r = self.s.get(self.api + path, params=params, timeout=15)
        r.raise_for_status()
        return r.json()

    # -------------------------------------------------------------- /proc
    def _tcp(self, pid):
        rows = []
        for f in ("tcp", "tcp6"):
            try:
                with open(f"{self.proc}/{pid}/net/{f}") as fh:
                    lines = fh.read().splitlines()[1:]
            except OSError:
                continue
            for l in lines:
                p = l.split()
                if len(p) < 10:
                    continue
                (la, lp), (ra, rp) = p[1].split(":"), p[2].split(":")
                rows.append((_hexip(la), int(lp, 16), _hexip(ra), int(rp, 16), p[3], p[9]))
        return rows

    def _inodes(self, pids):
        out = set()
        for pid in pids:
            try:
                for fd in os.listdir(f"{self.proc}/{pid}/fd"):
                    try:
                        t = os.readlink(f"{self.proc}/{pid}/fd/{fd}")
                    except OSError:
                        continue
                    if t.startswith("socket:["):
                        out.add(t[8:-1])
            except OSError:
                pass
        return out

    # -------------------------------------------------------------- scan
    def scan(self, lan_by_ip, errors, notices):
        try:
            lst = self.get("/containers/json")
        except Exception as e:
            errors.append(f"Docker: geen verbinding met de socket-proxy ({e})")
            return None
        nets = {}
        try:
            for n in self.get("/networks"):
                nets[n["Name"]] = {"name": n["Name"], "driver": n.get("Driver"),
                                   "subnet": ((n.get("IPAM") or {}).get("Config") or [{}])[0].get("Subnet")}
        except Exception as e:
            errors.append(f"Docker-netwerken: {e}")
        cons, by_ip, by_hostport, names = [], {}, {}, set()
        for c in lst:
            try:
                ins = self.get(f"/containers/{c['Id']}/json")
            except Exception as e:
                errors.append(f"Docker inspect {c.get('Names')}: {e}")
                continue
            name = ins["Name"].lstrip("/")
            names.add(name)
            mode = (ins.get("HostConfig") or {}).get("NetworkMode") or "bridge"
            nwk = {k: (v or {}).get("IPAddress") for k, v in ((ins.get("NetworkSettings") or {}).get("Networks") or {}).items()}
            ports = []
            for k, binds in ((ins.get("NetworkSettings") or {}).get("Ports") or {}).items():
                priv, proto = k.split("/")
                for b in binds or []:
                    hp = b.get("HostPort")
                    if hp and not any(p["pub"] == int(hp) and p["proto"] == proto for p in ports):
                        ports.append({"priv": int(priv), "pub": int(hp), "proto": proto})
                        by_hostport[(int(hp), proto)] = name
            labels = (ins.get("Config") or {}).get("Labels") or {}
            health = ((ins.get("State") or {}).get("Health") or {}).get("Status")
            con = {"id": c["Id"][:12], "name": name, "image": (ins.get("Config") or {}).get("Image"),
                   "state": (ins.get("State") or {}).get("Status"), "health": health,
                   "started": (ins.get("State") or {}).get("StartedAt"), "netmode": mode,
                   "networks": nwk, "ports": sorted(ports, key=lambda p: p["pub"]),
                   "project": labels.get("com.docker.compose.project"),
                   "pid": (ins.get("State") or {}).get("Pid"),
                   "_env": (ins.get("Config") or {}).get("Env") or [], "conns": [], "config_links": []}
            if "cloudflared" in str(con["image"]) or "cloudflared" in name:
                con["tunnel"] = self._cloudflared(c["Id"], (ins.get("Config") or {}).get("Cmd") or ins.get("Args") or [])
            for ip in nwk.values():
                if ip:
                    by_ip[ip] = name
            cons.append(con)

        # verwijzingen in env naar andere containers (alleen namen, nooit waarden)
        for con in cons:
            refs = set()
            for e in con.pop("_env"):
                val = e.split("=", 1)[1] if "=" in e else ""
                for other in names:
                    if other != con["name"] and len(other) > 3 and re.search(rf"(^|[^\w-]){re.escape(other)}([^\w-]|$)", val):
                        refs.add(other)
                for ip, other in by_ip.items():
                    if other != con["name"] and ip in val:
                        refs.add(other)
            con["config_links"] = sorted(refs)

        # live verbindingen: een paar keer meten om korte verbindingen ook te zien
        host_cons = [c for c in cons if c["netmode"] == "host"]
        host_inodes = {}
        if host_cons:
            for c in host_cons:
                try:
                    top = self.get(f"/containers/{c['id']}/top", ps_args="-eo pid")
                    pids = [r[0] for r in top.get("Processes") or []]
                except Exception:
                    pids = [c["pid"]]
                host_inodes[c["name"]] = self._inodes(pids)
            if not any(host_inodes.values()):
                notices.append("Verbindingen van containers met network_mode=host kunnen niet aan een container worden "
                               "gekoppeld (geen leesrechten op /proc/<pid>/fd).")
        seen = {}
        for i in range(self.samples):
            host_rows = None
            for c in cons:
                if not c["pid"]:
                    continue
                if c["netmode"] == "host":
                    if host_rows is None:
                        host_rows = self._tcp(c["pid"])
                    inodes = host_inodes.get(c["name"]) or set()
                    rows = [r for r in host_rows if r[5] in inodes]
                    listen = {r[1] for r in host_rows if r[4] == "0A"}
                else:
                    rows = self._tcp(c["pid"])
                    listen = {r[1] for r in rows if r[4] == "0A"}
                for lip, lport, rip, rport, st, _ in rows:
                    if st != "01":  # ESTABLISHED
                        continue
                    inbound = lport in listen
                    key = (c["name"], rip, rport if not inbound else lport, inbound)
                    seen[key] = seen.get(key, 0) + 1
            if i < self.samples - 1:
                time.sleep(self.interval)

        cmap = {c["name"]: c for c in cons}
        for (name, rip, port, inbound), n in seen.items():
            tgt = self._resolve(rip, port, inbound, by_ip, by_hostport, lan_by_ip)
            if not tgt or tgt.get("container") == name or tgt["kind"] == "host":
                continue
            if inbound and tgt["kind"] == "container":
                continue  # container<->container staat al bij de uitgaande kant
            c = cmap[name]
            ent = next((x for x in c["conns"] if x["kind"] == tgt["kind"] and x.get("target") == tgt.get("target")
                        and x["port"] == port and x["dir"] == ("in" if inbound else "out")), None)
            if ent:
                ent["seen"] = max(ent["seen"], n)
                ent["count"] += 1
            else:
                c["conns"].append({**tgt, "port": port, "service": SERVICES.get(port), "dir": "in" if inbound else "out",
                                   "seen": n, "count": 1})
        for c in cons:
            c.pop("pid", None)
            inet = [x for x in c["conns"] if x["kind"] == "internet"]
            if len(inet) > 3:  # internet samenvatten
                c["conns"] = [x for x in c["conns"] if x["kind"] != "internet"] + [
                    {"kind": "internet", "target": "internet", "port": None, "service": None, "dir": "out",
                     "seen": max(x["seen"] for x in inet), "count": len(inet)}]
            c["conns"].sort(key=lambda x: (x["dir"], x["kind"], str(x.get("target"))))
        return {"host": None, "networks": list(nets.values()), "containers": sorted(cons, key=lambda c: c["name"]),
                "samples": self.samples}

    def _cloudflared(self, cid, args):
        """Waar wijst de Cloudflare-tunnel naar? Uit de startargumenten (--url) en de logregels met de
        hostnaam/ingress. Alleen die velden worden bewaard, nooit de logs of een token."""
        out = {"routes": [], "quick": False}
        args = [str(a) for a in args]
        for i, a in enumerate(args):
            if a == "--url" and i + 1 < len(args):
                out["routes"].append({"hostname": None, "service": args[i + 1]}); out["quick"] = True
            elif a.startswith("--url="):
                out["routes"].append({"hostname": None, "service": a[6:]}); out["quick"] = True
        try:
            r = self.s.get(f"{self.api}/containers/{cid}/logs", params={"stdout": 1, "stderr": 1, "tail": 2000}, timeout=15)
            txt = r.content.decode("utf-8", "replace") if r.ok else ""
        except Exception:
            txt = ""
        quick = re.findall(r"https://([a-z0-9-]+\.trycloudflare\.com)", txt)
        if quick and out["routes"]:
            out["routes"][0]["hostname"] = quick[-1]
        # benoemde tunnel: 'Updated to new configuration config="{\"ingress\":[{\"hostname\":\"x\", ... \"service\":\"http://y\"}'
        cfgs = re.findall(r"Updated to new configuration config=(.*)", txt)
        if cfgs:
            last = cfgs[-1].replace('\\"', '"')
            for m in re.finditer(r'\{[^{}]*?"hostname"\s*:\s*"([^"]+)"[^{}]*?"service"\s*:\s*"([^"]+)"', last):
                out["routes"].append({"hostname": m.group(1), "service": m.group(2)})
            for m in re.finditer(r'\{[^{}]*?"service"\s*:\s*"([^"]+)"[^{}]*?"hostname"\s*:\s*"([^"]+)"', last):
                out["routes"].append({"hostname": m.group(2), "service": m.group(1)})
        out["connected"] = bool(re.search(r"Registered tunnel connection|Connection [0-9a-f-]+ registered", txt))
        seen, uniq = set(), []
        for r in out["routes"]:
            k = (r["hostname"], r["service"])
            if k not in seen and not str(r["service"]).startswith("http_status"):
                seen.add(k); uniq.append(r)
        out["routes"] = uniq
        return out

    def _resolve(self, rip, port, inbound, by_ip, by_hostport, lan_by_ip):
        if rip in by_ip:
            return {"kind": "container", "target": by_ip[rip], "container": by_ip[rip]}
        try:
            docker_net = ipaddress.ip_address(rip) in ipaddress.ip_network("172.16.0.0/12")
        except ValueError:
            docker_net = False
        if rip in self.host_ips or docker_net:  # host of docker-gateway (port-forwarding): herkomst onbekend
            if not inbound and (port, "tcp") in by_hostport:
                n = by_hostport[(port, "tcp")]
                return {"kind": "container", "target": n, "container": n}
            return {"kind": "host", "target": "host"}
        if rip in lan_by_ip:
            return {"kind": "lan", "target": lan_by_ip[rip]["mac"], "name": lan_by_ip[rip]["name"], "ip": rip}
        try:
            ip = ipaddress.ip_address(rip)
        except ValueError:
            return None
        if ip.is_private or ip.is_link_local:
            return {"kind": "lan", "target": rip, "name": rip, "ip": rip}
        return {"kind": "internet", "target": "internet", "ip": None}
