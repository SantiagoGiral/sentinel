"""Endpoints del laboratorio controlado con logs sintéticos [SYNTHETIC_TEST_DATA]."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Request
from sqlalchemy.orm import Session

from lab.generator import build_synthetic_raw_bundle, dataset_summary_metadata
from sentinel.alert_manager.manager import AlertManager
from sentinel.analytics.anomaly_detector import MLSecurityAnalyzer
from sentinel.api.dependencies import get_client_ip, get_store, require_permission
from sentinel.collectors.file_collector import FileCollector
from sentinel.database.models import Alert, User
from sentinel.database.mongodb import EventDocumentStore
from sentinel.database.postgres import get_db
from sentinel.detection_engine.rules_engine import RulesEngine
from sentinel.security.audit import record_audit

router = APIRouter(prefix="/lab", tags=["Laboratorio Sintético"])


@router.get("/info")
def get_lab_info(_: User = Depends(require_permission("dashboard:read"))) -> dict:
    return dataset_summary_metadata()


@router.post("/load-synthetic")
def load_synthetic_lab(
    request: Request,
    run_ml: bool = True,
    actor: User = Depends(require_permission("lab:run")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    """Carga el conjunto completo de logs sintéticos, ejecuta reglas y opcionalmente Isolation Forest."""
    collector = FileCollector(store)
    bundle = build_synthetic_raw_bundle()

    files_summary: list[dict] = []
    total_ingested = 0
    for filename, raw_bytes in bundle:
        res = collector.ingest_bytes(filename, raw_bytes, force_synthetic=True)
        total_ingested += res.parsed_count
        files_summary.append(
            {
                "filename": filename,
                "parsed_count": res.parsed_count,
                "skipped_count": res.skipped_count,
                "error_count": res.error_count,
            }
        )

    all_events = store.get_all_events(limit=10_000)
    rule_findings = RulesEngine(db).evaluate(all_events)
    rule_alerts = AlertManager(db).process_findings(rule_findings)

    ml_anomalies = 0
    ml_alerts_count = 0
    if run_ml:
        analyzer = MLSecurityAnalyzer(contamination=0.15)
        report = analyzer.analyze(all_events)
        store.save_ml_analysis(report)
        ml_anomalies = int(report.get("anomalies_detected", 0))
        ml_findings = analyzer.to_detection_findings(report)
        ml_alerts = AlertManager(db).process_findings(ml_findings)
        ml_alerts_count = len(ml_alerts)

    record_audit(
        db,
        action="lab.load_synthetic",
        resource_type="synthetic_lab",
        user=actor,
        ip_address=get_client_ip(request),
        details={
            "total_ingested": total_ingested,
            "rule_alerts": len(rule_alerts),
            "ml_anomalies": ml_anomalies,
        },
    )
    return {
        "marker": "[SYNTHETIC_TEST_DATA]",
        "files_processed": files_summary,
        "total_events_ingested": total_ingested,
        "rule_alerts_processed": len(rule_alerts),
        "ml_anomalies_detected": ml_anomalies,
        "ml_alerts_processed": ml_alerts_count,
    }


@router.delete("/clear-synthetic")
def clear_synthetic_lab(
    request: Request,
    actor: User = Depends(require_permission("lab:run")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    """Elimina exclusivamente los eventos y alertas marcados como datos sintéticos de prueba."""
    removed_events = store.delete_synthetic_data()
    removed_alerts = db.query(Alert).filter(Alert.is_synthetic.is_(True)).delete(synchronize_session=False)
    db.commit()

    record_audit(
        db,
        action="lab.clear_synthetic",
        resource_type="synthetic_lab",
        user=actor,
        ip_address=get_client_ip(request),
        details={"removed_events": removed_events, "removed_alerts": removed_alerts},
    )
    return {
        "removed_synthetic_events": removed_events,
        "removed_synthetic_alerts": removed_alerts,
    }
