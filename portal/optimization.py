"""Read-only network optimization dashboard."""
from flask import render_template, request
import app as A
import extras as X
from optimization_rules import analyze

@A.app.get("/netwerkoptimalisatie")
@A.login_required
@A.configured
def optimization_page():
    errors = []
    try:
        clients = X.clients(fresh=request.args.get("refresh") == "1")
    except Exception:
        clients = []
        errors.append("Clientgegevens konden niet worden opgehaald.")
    try:
        sid = A.cfg()["site"]
        channels = X.OMADA.call("GET", f"/v1/{{cid}}/sites/{sid}/dashboard/channels")
        if not isinstance(channels, dict):
            raise ValueError("Unexpected channel data")
    except Exception:
        channels = {}
        errors.append("Kanaalgegevens zijn niet beschikbaar.")
    result = analyze(clients, channels, int(X.cfg_get("signal_threshold", -72)))
    return render_template("optimization.html", result=result, errors=errors,
                           threshold=X.cfg_get("signal_threshold", -72))
