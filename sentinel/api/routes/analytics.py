"""Endpoints de analítica IA / Machine Learning explicable (Isolation Forest + K-Means)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from sentinel.alert_manager.manager import AlertManager
from sentinel.analytics.anomaly_detector import MLSecurityAnalyzer
from sentinel.api.dependencies import get_client_ip, get_store, require_permission
from sentinel.api.schemas import MLRunRequest
from sentinel.database.models import User
from sentinel.database.mongodb import EventDocumentStore
from sentinel.database.postgres import get_db
from sentinel.security.audit import record_audit

router = APIRouter(prefix="/analytics", tags=["Inteligencia Artificial y ML"])


@router.post("/run")
def run_ml_analysis(
    payload: MLRunRequest,
    request: Request,
    actor: User = Depends(require_permission("analytics:run")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    events = store.get_all_events(limit=payload.limit_events)
    analyzer = MLSecurityAnalyzer(contamination=payload.contamination)
    report = analyzer.analyze(events)
    store.save_ml_analysis(report)

    alerts_created = []
    if payload.create_alerts and report.get("findings"):
        findings = analyzer.to_detection_findings(report)
        alerts_created = AlertManager(db).process_findings(findings)

    record_audit(
        db,
        action="analytics.run_ml",
        resource_type="ml_analysis",
        resource_id=report.get("run_id"),
        user=actor,
        ip_address=get_client_ip(request),
        details={
            "events_analyzed": report.get("total_events_analyzed"),
            "anomalies_detected": report.get("anomalies_detected"),
            "alerts_created": len(alerts_created),
        },
    )
    return {
        **report,
        "alerts_processed": len(alerts_created),
    }


@router.get("/latest")
def get_latest_ml_analysis(
    _: User = Depends(require_permission("analytics:read")),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    latest = store.get_latest_ml_analysis()
    if not latest:
        return {
            "status": "no_runs_yet",
            "message": "Aún no se ha ejecutado ningún análisis de Machine Learning.",
            "findings": [],
            "clusters": [],
            "entity_profiles": [],
        }
    return latest


@router.get("/history")
def list_ml_history(
    limit: int = 10,
    _: User = Depends(require_permission("analytics:read")),
    store: EventDocumentStore = Depends(get_store),
) -> list[dict]:
    runs = store.list_ml_analyses(limit=min(50, max(1, limit)))
    return [
        {
            "run_id": r.get("run_id"),
            "executed_at": r.get("executed_at"),
            "status": r.get("status"),
            "total_events_analyzed": r.get("total_events_analyzed", 0),
            "entities_profiled": r.get("entities_profiled", 0),
            "anomalies_detected": r.get("anomalies_detected", 0),
        }
        for r in runs
    ]
