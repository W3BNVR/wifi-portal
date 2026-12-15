"""Read-only network optimization and RF results."""
from flask import render_template, request
import app as A
import extras as X
from omada import norm_mac
from optimization_rules import analyze
from channel_plan import plan
from ap_performance import performance

def channels_for(sid):
    data = X.OMADA.call("GET", f"/v1/{{cid}}/sites/{sid}/dashboard/channels")
    if not isinstance(data, dict):
        raise ValueError("Unexpected channel data")
    return data

@A.app.get("/netwerkoptimalisatie")
@A.login_required
@A.configured
def optimization_page():
    errors = []
    sid = A.cfg()["site"]
    try:
        channels = channels_for(sid)
    except Exception:
        channels = {}
        errors.append("Kanaalgegevens zijn niet beschikbaar.")
    aps = {}
    for key in ("channels2g","channels5g","channels6g"):
        for group in channels.get(key) or []:
            for ap in group.get("apWithClientInfoList") or []:
                if ap.get("mac"):
                    aps[ap["mac"]] = ap.get("name") or ap["mac"]
    clients_available = True
    try:
        clients = X.clients(fresh=request.args.get("refresh")=="1")
    except Exception:
        clients = []
        clients_available = False
        errors.append("Clientgegevens konden niet worden opgehaald.")
    result = analyze(clients, channels, int(X.cfg_get("signal_threshold",-72)))
    try:
        devices = list(X.OMADA.pages(f"/v1/{{cid}}/sites/{sid}/devices"))
    except Exception:
        devices = []
        errors.append("AP-statusgegevens konden niet worden opgehaald.")
    ap_stats = performance(devices, result["radios"], clients if clients_available else None)
    scans = {}
    for mac in aps:
        try:
            raw = X.OMADA.call("GET",f"/v2/{{cid}}/sites/{sid}/aps/{norm_mac(mac)}/rf-scan-result")
            scans[mac] = raw if isinstance(raw,dict) else {}
        except Exception:
            scans[mac] = {}
    return render_template("optimization.html",result=result,errors=errors,threshold=X.cfg_get("signal_threshold",-72),plans=plan(result["radios"],scans),aps=aps,performance=ap_stats)
