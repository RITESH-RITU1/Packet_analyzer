import json
from pathlib import Path
from typing import Any, Dict, Optional

from fastapi import FastAPI, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
import csv
import io

from backend import config, database
from backend.schemas.engine_output import NetSentryEngineOutput
from backend.services.analysis_service import AnalysisManager

app = FastAPI(title="NetSentry API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=config.ALLOWED_ORIGINS,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)

manager = AnalysisManager()


@app.on_event("startup")
def on_startup() -> None:
    database.init_db(config.DB_PATH)
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)


@app.middleware("http")
async def validate_origin_for_mutations(request: Request, call_next):
    if request.method in ("POST", "DELETE", "PUT", "PATCH"):
        origin = request.headers.get("origin")
        if origin and origin not in config.ALLOWED_ORIGINS:
            return JSONResponse(status_code=403, content={"detail": "Origin not allowed"})
    return await call_next(request)


def _public_analysis(row: Dict[str, Any]) -> Dict[str, Any]:
    # Never expose absolute filesystem paths
    return {
        "id": row["id"],
        "filename": row["filename"],
        "created_at": row["created_at"],
        "status": row["status"],
        "workers": row["workers"],
        "packet_count": row["packet_count"],
        "alert_count": row["alert_count"],
        "error_summary": row["error_summary"],
    }


@app.get("/api/health")
def health() -> Dict[str, Any]:
    return {
        "status": "ok",
        "engine_available": config.ENGINE_PATH.is_file(),
        "rules_config_available": config.RULES_CONFIG_PATH.is_file(),
        "max_upload_bytes": config.MAX_UPLOAD_BYTES,
        "max_concurrent_jobs": config.MAX_CONCURRENT_JOBS,
    }


@app.post("/api/analyses", status_code=202)
async def create_analysis(
    file: UploadFile = File(...),
    workers: int = Form(4),
) -> Dict[str, Any]:
    content = await file.read(config.MAX_UPLOAD_BYTES + 1)
    try:
        row = await manager.submit(file.filename or "capture.pcap", content, workers)
        return _public_analysis(row)
    except OverflowError as exc:
        raise HTTPException(status_code=413, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    except RuntimeError as exc:
        raise HTTPException(status_code=429, detail=str(exc))


@app.get("/api/analyses")
def list_analyses() -> Dict[str, Any]:
    rows = database.list_analyses(manager.db_path)
    return {"items": [_public_analysis(r) for r in rows]}


@app.get("/api/analyses/{analysis_id}")
def get_analysis(analysis_id: str) -> Dict[str, Any]:
    row = database.get_analysis(manager.db_path, analysis_id)
    if not row or row["status"] == "DELETING":
        raise HTTPException(status_code=404, detail="Analysis not found")
    return _public_analysis(row)


def _load_report(analysis_id: str) -> NetSentryEngineOutput:
    row = database.get_analysis(manager.db_path, analysis_id)
    if not row or row["status"] == "DELETING":
        raise HTTPException(status_code=404, detail="Analysis not found")
    if row["status"] != "COMPLETED":
        raise HTTPException(status_code=409, detail=f"Analysis is {row['status']}")
    report_path = Path(row["report_path"])
    if not report_path.is_file():
        raise HTTPException(status_code=404, detail="Report file missing")
    raw = json.loads(report_path.read_text(encoding="utf-8"))
    return NetSentryEngineOutput.model_validate(raw)


@app.get("/api/analyses/{analysis_id}/report")
def get_report(analysis_id: str) -> Dict[str, Any]:
    return _load_report(analysis_id).model_dump()


@app.get("/api/analyses/{analysis_id}/alerts")
def get_alerts(
    analysis_id: str,
    severity: Optional[str] = Query(None),
    rule: Optional[str] = Query(None),
    search: Optional[str] = Query(None),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
) -> Dict[str, Any]:
    report = _load_report(analysis_id)
    alerts = report.alerts
    if severity:
        alerts = [a for a in alerts if a.severity == severity.upper()]
    if rule:
        alerts = [a for a in alerts if a.type == rule.upper()]
    if search:
        q = search.lower()
        alerts = [
            a for a in alerts
            if q in (a.srcIp or "").lower()
            or q in (a.dstIp or "").lower()
            or q in a.explanation.lower()
            or q in a.alertId.lower()
        ]
    total = len(alerts)
    start = (page - 1) * page_size
    end = start + page_size
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "items": [a.model_dump() for a in alerts[start:end]],
    }


@app.get("/api/analyses/{analysis_id}/download")
def download_report(analysis_id: str) -> FileResponse:
    row = database.get_analysis(manager.db_path, analysis_id)
    if not row or row["status"] != "COMPLETED":
        raise HTTPException(status_code=404, detail="Completed report not found")
    report_path = Path(row["report_path"])
    if not report_path.is_file():
        raise HTTPException(status_code=404, detail="Report file missing")
    return FileResponse(
        path=str(report_path),
        media_type="application/json",
        filename=f"netsentry_{analysis_id}.json",
    )


def _sanitize_csv_text(val: Any) -> str:
    s = "" if val is None else str(val)
    if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + s
    return s


@app.get("/api/analyses/{analysis_id}/flows")
def get_flows(
    analysis_id: str,
    application: Optional[str] = Query(None),
    protocol: Optional[int] = Query(None),
    search: Optional[str] = Query(None),
    sort: str = Query("bytes"),
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=200),
) -> Dict[str, Any]:
    report = _load_report(analysis_id)
    flows = report.flows
    if application:
        flows = [f for f in flows if f.application.lower() == application.lower()]
    if protocol is not None:
        flows = [f for f in flows if f.protocol == protocol]
    if search:
        q = search.lower()
        flows = [f for f in flows if q in f.srcIp.lower() or q in f.dstIp.lower() or q in f.application.lower()]
    if sort == "packets":
        flows = sorted(flows, key=lambda f: (-f.packets, f.flowId))
    elif sort == "flowId":
        flows = sorted(flows, key=lambda f: f.flowId)
    else:
        flows = sorted(flows, key=lambda f: (-f.bytes, f.flowId))
    total = len(flows)
    start = (page - 1) * page_size
    return {
        "total": total,
        "page": page,
        "page_size": page_size,
        "flowsTruncated": report.flowsTruncated,
        "items": [f.model_dump() for f in flows[start : start + page_size]],
    }


@app.get("/api/analyses/{analysis_id}/timeseries")
def get_timeseries(analysis_id: str) -> Dict[str, Any]:
    report = _load_report(analysis_id)
    return {"items": [t.model_dump() for t in report.timeSeries]}


@app.get("/api/analyses/{analysis_id}/applications")
def get_applications(analysis_id: str) -> Dict[str, Any]:
    report = _load_report(analysis_id)
    return {"items": [a.model_dump() for a in report.applications]}


@app.get("/api/analyses/{analysis_id}/flows/export.csv")
def export_flows_csv(analysis_id: str) -> StreamingResponse:
    report = _load_report(analysis_id)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["flowId", "srcIp", "dstIp", "srcPort", "dstPort", "protocol", "packets", "bytes", "application"])
    for f in report.flows:
        writer.writerow([
            f.flowId,
            _sanitize_csv_text(f.srcIp),
            _sanitize_csv_text(f.dstIp),
            f.srcPort,
            f.dstPort,
            f.protocol,
            f.packets,
            f.bytes,
            _sanitize_csv_text(f.application),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="netsentry_{analysis_id}_flows.csv"'},
    )


@app.get("/api/analyses/{analysis_id}/alerts/export.csv")
def export_alerts_csv(analysis_id: str) -> StreamingResponse:
    report = _load_report(analysis_id)
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(["alertId", "type", "severity", "srcIp", "dstIp", "observedValue", "threshold", "explanation"])
    for a in report.alerts:
        writer.writerow([
            _sanitize_csv_text(a.alertId),
            _sanitize_csv_text(a.type),
            _sanitize_csv_text(a.severity),
            _sanitize_csv_text(a.srcIp or ""),
            _sanitize_csv_text(a.dstIp or ""),
            a.observedValue,
            a.threshold,
            _sanitize_csv_text(a.explanation),
        ])
    buf.seek(0)
    return StreamingResponse(
        iter([buf.getvalue()]),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="netsentry_{analysis_id}_alerts.csv"'},
    )


@app.delete("/api/analyses/{analysis_id}")
def delete_analysis(analysis_id: str) -> Dict[str, Any]:
    if not manager.delete_staged(analysis_id):
        raise HTTPException(status_code=404, detail="Analysis not found")
    return {"deleted": True, "id": analysis_id}
