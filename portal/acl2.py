"""ACL, deel 2: eigen Omada-regels overnemen en beheren, regels tussen de sites (SD-WAN) en de verbindingstest.

Eigen regels staan in acl.json onder "custom" als ruwe Omada-regel ("raw"). Bij Toepassen zet de portal ze
(met de naam "portal: * <naam>") vóór de andere portal-regels op de gateway; een overgenomen origineel wordt pas
weggehaald als de portal-versie er staat. Eigen regels blijven ook staan als de VLAN-ACL uit staat en doen niet mee
met terugzetten (versies), zodat ze nooit per ongeluk verdwijnen.
"""
import ipaddress
import time

import extras as X

TYPES = {0: "netwerk", 1: "IP-groep", 2: "IP-poortgroep", 4: "SSID", 6: "IPv6-groep", 7: "IPv6-poortgroep", 8: "land",
         9: "landengroep", 10: "domeingroep", 11: "niet netwerk", 12: "niet IP-groep", 13: "niet IP-poortgroep"}
PROTO_NAMES = {256: "alles", 6: "TCP", 17: "UDP", 1: "ICMP"}


def kind_of(raw):
    d = raw.get("direction") or {}
    if d.get("wanInIds") or d.get("vpnInIds"):
        return "inet" if raw.get("sourceType") in (8, 9) else "site"   # land/landengroep = van internet
    if d.get("lanToWan"):
        return "wan"
    return "lan"


def adopt(a, rule):
    """Omada-regel overnemen in de portal (wordt pas bij Toepassen echt vervangen)."""
    if any(c.get("orig_id") == rule["id"] for c in a["custom"]):
        return None
    raw = {k: rule[k] for k in ("status", "policy", "protocols", "sourceType", "sourceIds", "destinationType",
                                "destinationIds", "direction", "stateMode", "states", "syslog") if k in rule}
    c = {"id": int(time.time() * 1000), "name": rule.get("description") or "regel", "raw": raw,
         "orig_id": rule["id"], "kind": kind_of(raw)}
    a["custom"].append(c)
    a["custom_dirty"] = True
    return c


def names(typ, ids, nets_, groups):
    by_net = {n["id"]: n["name"] for n in nets_}
    by_grp = {g["groupId"]: g["name"] for g in groups}
    out = []
    for i in ids or []:
        out.append(by_net.get(i) or by_grp.get(i, i))
    neg = "niet " if typ in (11, 12, 13, 14, 15) else ""
    return neg + (", ".join(str(x) for x in out) or "—")


def label(raw, nets_, groups):
    p = "/".join(PROTO_NAMES.get(x, str(x)) for x in raw.get("protocols") or [256])
    src = names(raw.get("sourceType"), raw.get("sourceIds"), nets_, groups)
    dst = names(raw.get("destinationType"), raw.get("destinationIds"), nets_, groups)
    return f"{src} → {dst} ({p})"


# ----------------------------------------------------------------- verbindingstest
def _in_ips(ip, iplist):
    a = ipaddress.ip_address(ip)
    for e in iplist or []:
        try:
            if a in ipaddress.ip_network(f"{e['ip']}/{e.get('mask', 32)}", strict=False):
                return True
        except ValueError:
            continue
    return False


def _in_ports(port, plist):
    if port is None:
        return None                         # onbekend: de regel geldt alleen voor bepaalde poorten
    for p in plist or []:
        lo, _, hi = str(p).partition("-")
        if lo.isdigit() and int(lo) <= port <= int(hi or lo):
            return True
    return False


def _match(ip, port, typ, ids, nets_, groups):
    """True/False, of None als de portal het niet kan beoordelen (SSID, land, domein)."""
    by_net = {n["id"]: n for n in nets_}
    by_grp = {g["groupId"]: g for g in groups}
    base = typ - 10 if typ in (11, 12, 13) else typ
    if base == 0:
        hit = any(n and n.get("subnet") and ipaddress.ip_address(ip) in ipaddress.ip_interface(n["subnet"]).network
                  for n in (by_net.get(i) for i in ids or []))
    elif base in (1, 2):
        hit = False
        for i in ids or []:
            g = by_grp.get(i) or {}
            if _in_ips(ip, g.get("ipList")):
                if base == 1 or not g.get("portList"):
                    hit = True
                else:
                    pm = _in_ports(port, g.get("portList"))
                    if pm is None:
                        return None
                    hit = hit or pm
    else:
        return None
    return (not hit) if typ in (11, 12, 13) else hit


def check(src_ip, dst_ip, proto, port, rules, nets_, groups, policy=None, any_state=False):
    """Volgt de regels op de gateway in volgorde voor een NIEUWE verbinding van src naar dst.
    Geeft (uitkomst, regel, uitleg[]) terug; uitkomst = 'toegestaan' / 'geblokkeerd' / 'zelfde VLAN' / 'onzeker'."""
    sn, dn = X._client_net(src_ip, nets_), X._client_net(dst_ip, nets_) if dst_ip else None
    notes = []
    if sn and dn and sn["id"] == dn["id"]:
        return "zelfde VLAN", None, [f"Beide zitten in {sn['name']}: dat verkeer gaat niet langs de gateway en is altijd toegestaan."]
    if sn and dn:
        direction = "lanToLan"
    elif sn:
        direction = "lanToWan"
        notes.append("Verkeer naar buiten (internet of een andere site). Bij een andere site telt ook de ACL op die site.")
    elif dn:
        direction = "wanIn"
        notes.append("Verkeer dat binnenkomt van buiten (bv. een andere site via SD-WAN).")
    else:
        return "onzeker", None, ["Geen van beide adressen hoort bij een netwerk van deze site."]
    pnum = {"tcp": 6, "udp": 17, "icmp": 1}.get(proto)
    for r in sorted(rules, key=lambda x: x.get("index", 0)):
        if not r.get("status"):
            continue
        d = r.get("direction") or {}
        if direction == "lanToLan" and not d.get("lanToLan"):
            continue
        if direction == "lanToWan" and not d.get("lanToWan"):
            continue
        if direction == "wanIn" and not (d.get("wanInIds") or d.get("vpnInIds")):
            continue
        protos = r.get("protocols") or [256]
        if 256 not in protos and (pnum is None or pnum not in protos):
            continue
        if policy is not None and r.get("policy") != policy:
            continue
        if not any_state and r.get("stateMode") == 1 and not (r.get("states") or {}).get("stateNew"):
            continue
        ms = _match(src_ip, None, r.get("sourceType"), r.get("sourceIds"), nets_, groups)
        md = _match(dst_ip, port, r.get("destinationType"), r.get("destinationIds"), nets_, groups) \
            if dst_ip else (True if r.get("destinationType") in (12, 11) else None)
        if ms is False or md is False:
            continue
        if ms is None or md is None:
            notes.append(f"Regel “{r.get('description')}” kan ik niet beoordelen (SSID, land, domein of onbekende poort); "
                         "die heb ik overgeslagen.")
            continue
        return ("toegestaan" if r.get("policy") == 1 else "geblokkeerd"), r, notes
    notes.append("Geen enkele regel past: de gateway laat het standaard door.")
    return "toegestaan", None, notes


def resolve_type(neg, ids, nets_, groups):
    """Bron/doel-soort afleiden uit de gekozen items: netwerken -> 0, IP-groepen -> 1, IP-poortgroepen -> 2
    (negatie: 11/12/13). Gemengd kan niet in één Omada-regel."""
    net_ids = {n["id"] for n in nets_}
    gtype = {g["groupId"]: g.get("type") for g in groups}
    kinds = set()
    for i in ids:
        if i in net_ids:
            kinds.add(0)
        elif i in gtype:
            kinds.add(2 if gtype[i] == 1 else 1)
        else:
            raise X.OmadaError(f"Onbekend netwerk of groep ({i}); ververs de pagina")
    if len(kinds) != 1:
        raise X.OmadaError("Kies aan één kant óf netwerken óf groepen (IP-groepen en IP-poortgroepen ook niet door elkaar)")
    k = kinds.pop()
    return k + 11 if neg else k


def normalize(a, nets_, groups):
    """Eigen regels met een verkeerde bron/doel-soort (bv. een netwerk als 'IP-groep') rechtzetten."""
    changed = False
    for c in a.get("custom", []):
        r = c["raw"]
        for tk, ik in (("sourceType", "sourceIds"), ("destinationType", "destinationIds")):
            if r.get(tk) in (0, 1, 2, 11, 12, 13) and r.get(ik):
                try:
                    want = resolve_type(r[tk] in (11, 12, 13), r[ik], nets_, groups)
                except X.OmadaError:
                    continue
                if want != r[tk]:
                    r[tk] = want
                    changed = True
        d = r.get("direction") or {}
        if (d.get("wanInIds") or d.get("vpnInIds")) and r.get("sourceType") == 0:
            # binnenkomend verkeer komt nooit van een eigen netwerk: dit is bedoeld als uitgaand (hier -> andere site)
            r["direction"] = {"lanToWan": True, "lanToLan": False, "wanInIds": [], "vpnInIds": []}
            changed = True
    return changed
