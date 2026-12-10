"""mDNS (Bonjour) tussen VLAN's: overzicht, uitleg en beheer van de mDNS-regels van de gateway.

mDNS-aankondigingen (_googlecast, _sonos, _airplay, ...) blijven normaal binnen één VLAN. Een mDNS-regel in Omada
laat de gateway ze doorgeven: services uit de 'servicenetwerken' worden zichtbaar voor apparaten in de
'clientnetwerken'. Dat regelt alleen het vinden; het verbinden zelf moet de ACL toestaan.
"""
import ipaddress
import re

from flask import flash, redirect, render_template, request, url_for

import app as A
import extras as X
from omada import OmadaError

app = A.app


def _sid():
    return A.cfg()["site"]


def _list(path):
    r = A.OMADA.call("GET", path, params={"page": 1, "pageSize": 200})
    return r if isinstance(r, list) else (r or {}).get("data", []) or []


def rules():
    return _list(f"/v1/{{cid}}/sites/{_sid()}/setting/service/mdns")


def profiles():
    return _list(f"/v1/{{cid}}/sites/{_sid()}/profiles/bonjour-service")


def _acl_ok(a, src, dst):
    """Mag een apparaat in netwerk src een verbinding openen naar netwerk dst?
    ok = VLAN-matrix staat het toe; deels = alleen via uitzonderingen naar dat VLAN; dicht = geblokkeerd."""
    if not a.get("enabled") or src["vlan"] == dst["vlan"]:
        return "ok"
    if f"{src['vlan']}>{dst['vlan']}" in a.get("allow", []):
        return "ok"
    net = ipaddress.ip_interface(src["subnet"]).network if src.get("subnet") else None
    for x in a.get("exceptions", []):
        if x.get("dst_kind") != "vlan" or str(x.get("dst")) != str(dst["vlan"]):
            continue
        if x.get("src_kind") == "vlan":
            if str(x.get("src")) == str(src["vlan"]):
                return "deels"
        elif net and x.get("src_ip"):
            try:
                if ipaddress.ip_address(x["src_ip"]) in net:
                    return "deels"
            except ValueError:
                pass
    return "dicht"


def _body(f, nets_by_id):
    name = (f.get("name") or "").strip()[:64]
    if not name:
        raise OmadaError("Geef de regel een naam")
    svc = [i for i in f.getlist("svc") if i in nets_by_id]
    cli = [i for i in f.getlist("cli") if i in nets_by_id]
    prof = [p for p in f.getlist("prof") if p]
    if not svc or not cli:
        raise OmadaError("Kies minstens één servicenetwerk en één clientnetwerk")
    if not prof:
        raise OmadaError("Kies minstens één service (bv. Google Cast)")
    return {"name": name, "status": f.get("status", "1") == "1", "type": 1, "profileIds": prof,
            "osg": {"serviceNetworks": svc, "clientNetworks": cli}}


@app.route("/mdns", methods=["GET", "POST"])
@A.login_required
@A.configured
def mdns_page():
    sid = _sid()
    base = f"/v1/{{cid}}/sites/{sid}"
    if request.method == "POST":
        f, act = request.form, request.form.get("action")
        try:
            nets_by_id = {n["id"]: n for n in A.OMADA.networks(sid)}
            if act in ("new", "edit"):
                body = _body(f, nets_by_id)
                if act == "new":
                    A.OMADA.call("POST", f"{base}/setting/service/mdns", json=body)
                else:
                    A.OMADA.call("PATCH", f"{base}/setting/service/mdns/{f['id']}", json=body)
                X.db.log(None, "mdns", f"mDNS-regel {'gemaakt' if act == 'new' else 'gewijzigd'}: {body['name']}", "portal")
                flash(f"mDNS-regel “{body['name']}” {'gemaakt' if act == 'new' else 'opgeslagen'}", "ok")
            elif act == "toggle":
                r = next((r for r in rules() if r["id"] == f["id"]), None)
                if not r:
                    raise OmadaError("Regel niet gevonden")
                body = {k: r[k] for k in ("name", "profileIds", "type") if k in r}
                body.update(status=not r.get("status"), osg=r.get("osg") or {"serviceNetworks": [], "clientNetworks": []})
                A.OMADA.call("PATCH", f"{base}/setting/service/mdns/{r['id']}", json=body)
                X.db.log(None, "mdns", f"mDNS-regel {r['name']} {'aan' if body['status'] else 'uit'}", "portal")
                flash(f"“{r['name']}” staat nu {'aan' if body['status'] else 'uit'}", "ok")
            elif act == "del":
                r = next((r for r in rules() if r["id"] == f["id"]), None)
                if not r:
                    raise OmadaError("Regel niet gevonden")
                A.OMADA.call("DELETE", f"{base}/setting/service/mdns/{r['id']}")
                X.db.log(None, "mdns", f"mDNS-regel verwijderd: {r['name']}", "portal")
                flash(f"“{r['name']}” verwijderd", "ok")
            elif act == "svc_new":
                name = (f.get("pname") or "").strip()[:64]
                ids = [s.strip() for s in re.split(r"[,\s]+", f.get("pids", "")) if s.strip()]
                bad = [s for s in ids if not re.fullmatch(r"_[A-Za-z0-9-]+\._(tcp|udp)(\.local)?", s)]
                if not name or not ids or bad:
                    raise OmadaError("Geef een naam en service-types zoals _sonos._tcp.local"
                                     + (f" (ongeldig: {', '.join(bad)})" if bad else ""))
                ids = [s if s.endswith(".local") else s + ".local" for s in ids]
                A.OMADA.call("POST", f"{base}/profiles/bonjour-service", json={"name": name, "serviceIds": ids})
                X.db.log(None, "mdns", f"Bonjour-service gemaakt: {name} ({', '.join(ids)})", "portal")
                flash(f"Service “{name}” gemaakt; kies hem nu in een regel", "ok")
        except OmadaError as e:
            flash(str(e), "err")
        return redirect(url_for("mdns_page") + ("#r-" + f.get("id") if f.get("id") else ""))

    err = None
    try:
        nets_ = A.OMADA.networks(sid)
        rl, pf = rules(), profiles()
    except OmadaError as e:
        nets_, rl, pf, err = [], [], [], str(e)
    by_id = {n["id"]: n for n in nets_}
    pname = {p["id"]: p["name"] for p in pf}
    a = X._load_acl()
    # wat ziet elk netwerk? {client-net-id: {service-net-id: {profielnamen}}}
    sees = {n["id"]: {} for n in nets_}
    for r in rl:
        if not r.get("status"):
            continue
        osg = r.get("osg") or {}
        for c in osg.get("clientNetworks", []):
            for s in osg.get("serviceNetworks", []):
                if c in sees and s != c:
                    sees[c].setdefault(s, set()).update(pname.get(p, p) for p in r.get("profileIds", []))
    view = []
    for r in rl:
        osg = r.get("osg") or {}
        svc = [by_id[i] for i in osg.get("serviceNetworks", []) if i in by_id]
        cli = [by_id[i] for i in osg.get("clientNetworks", []) if i in by_id]
        acl = [(c, s, _acl_ok(a, c, s)) for c in cli for s in svc if c["id"] != s["id"]]
        view.append({**r, "svc": svc, "cli": cli, "profs": [pname.get(p, p) for p in r.get("profileIds", [])],
                     "acl_bad": [(c, s) for c, s, st in acl if st == "dicht"],
                     "acl_part": [(c, s) for c, s, st in acl if st == "deels"]})
    return render_template("mdns.html", rules=view, profiles=pf, nets=nets_, sees=sees, by_id=by_id, err=err,
                           acl_on=a.get("enabled"))
