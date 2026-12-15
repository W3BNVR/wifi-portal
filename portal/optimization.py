"""Network optimization and explicitly requested RF scans."""
from flask import render_template, request, redirect, url_for, flash
import app as A
import extras as X
from omada import norm_mac
from optimization_rules import analyze
from channel_plan import plan

def channels_for(sid):
    data = X.OMADA.call("GET", f"/v1/{{cid}}/sites/{sid}/dashboard/channels")
    if not isinstance(data, dict):
        raise ValueError("Unexpected channel data")
    return data

@A.app.route("/netwerkoptimalisatie", methods=["GET","POST"])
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
    if request.method == "POST":
        mac = request.form.get("mac")
        if mac in aps and request.form.get("confirm")=="yes":
            try:
                X.OMADA.call("POST", f"/v2/{{cid}}/sites/{sid}/aps/{norm_mac(mac)}/start-rf-scan",json={"radioIdList":[0,1]})
                flash("RF-scan gestart. Vernieuw de pagina na afloop.","ok")
            except Exception:
                flash("RF-scan kon niet worden gestart.","err")
        return redirect(url_for("optimization_page"))
    try:
        clients = X.clients(fresh=request.args.get("refresh")=="1")
    except Exception:
        clients = []
        errors.append("Clientgegevens konden niet worden opgehaald.")
    result = analyze(clients, channels, int(X.cfg_get("signal_threshold",-72)))
    scans = {}
    for mac in aps:
        try:
            raw = X.OMADA.call("GET",f"/v2/{{cid}}/sites/{sid}/aps/{norm_mac(mac)}/rf-scan-result")
            scans[mac] = raw if isinstance(raw,dict) else {}
        except Exception:
            scans[mac] = {}
    return render_template("optimization.html",result=result,errors=errors,threshold=X.cfg_get("signal_threshold",-72),plans=plan(result["radios"],scans),aps=aps)
