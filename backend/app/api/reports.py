import csv
import io

from fastapi import APIRouter, Query
from fastapi.responses import HTMLResponse, Response

from ..core.reporting import render_html
from ..services import incident_service as inc
from ..services.runtime import get_runtime

router = APIRouter(prefix="/api", tags=["reporting"])


@router.get("/incidents/{incident_id}/report")
def report(incident_id: int, format: str = Query("json", pattern="^(json|html)$")):
    rep = inc.incident_report(get_runtime(), incident_id)
    if format == "html":
        return HTMLResponse(render_html(rep), headers={"Content-Disposition": f'attachment; filename="aegistwin-incident-{incident_id}.html"'})
    return rep


@router.get("/metrics")
def metrics():
    return inc.metrics(get_runtime())


@router.get("/metrics/evaluation.csv")
def evaluation_csv():
    ev = inc.metrics(get_runtime()).get("evaluation")
    buf = io.StringIO()
    if ev and ev.get("cases"):
        w = csv.DictWriter(buf, fieldnames=list(ev["cases"][0].keys()))
        w.writeheader()
        w.writerows(ev["cases"])
    else:
        buf.write("no evaluation results yet - run scripts/run_evaluation.py\n")
    return Response(buf.getvalue(), media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="aegistwin-evaluation.csv"'})
