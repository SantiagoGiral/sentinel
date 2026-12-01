"""Endpoints de ingesta de logs/eventos y consulta del almacén normalizado."""

from __future__ import annotations

from fastapi import APIRouter, Depends, File, Form, HTTPException, Request, UploadFile
from sqlalchemy.orm import Session

from sentinel.alert_manager.manager import AlertManager
from sentinel.api.dependencies import get_client_ip, get_store, require_permission
from sentinel.api.schemas import EventIngestBatchRequest, SystemEventRequest
from sentinel.collectors.api_collector import APICollector
from sentinel.collectors.file_collector import FileCollector
from sentinel.collectors.system_collector import SystemCollector
from sentinel.database.models import User
from sentinel.database.mongodb import EventDocumentStore
from sentinel.database.postgres import get_db
from sentinel.detection_engine.rules_engine import RulesEngine
from sentinel.security.audit import record_audit
from sentinel.security.file_validator import FileValidationError

router = APIRouter(prefix="/events", tags=["Recopilación de Eventos"])


@router.post("/ingest")
def ingest_events_api(
    payload: EventIngestBatchRequest,
    request: Request,
    actor: User = Depends(require_permission("events:ingest")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    collector = APICollector(store)
    events = collector.ingest_structured_events(
        payload.events,
        source_name=payload.source_name,
        force_synthetic=payload.is_synthetic,
    )

    alerts_generated = []
    if payload.run_detection and events:
        engine = RulesEngine(db)
        findings = engine.evaluate([ev.to_mongo_doc() for ev in events])
        alerts_generated = AlertManager(db).process_findings(findings)

    record_audit(
        db,
        action="events.ingest_api",
        resource_type="event_batch",
        user=actor,
        ip_address=get_client_ip(request),
        details={
            "source_name": payload.source_name,
            "ingested_count": len(events),
            "alerts_generated": len(alerts_generated),
        },
    )
    return {
        "ingested_count": len(events),
        "alerts_generated": len(alerts_generated),
        "alert_ids": [a.id for a in alerts_generated],
        "event_ids": [e.event_id for e in events[:50]],
    }


@router.post("/upload")
async def upload_log_file(
    request: Request,
    file: UploadFile = File(...),
    run_detection: bool = Form(default=True),
    is_synthetic: bool = Form(default=False),
    actor: User = Depends(require_permission("events:ingest")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    content = await file.read()
    collector = FileCollector(store)
    try:
        summary = collector.ingest_bytes(
            file.filename or "",
            content,
            force_synthetic=is_synthetic,
        )
    except FileValidationError as exc:
        record_audit(
            db,
            action="events.upload_file",
            resource_type="log_file",
            resource_id=file.filename,
            user=actor,
            ip_address=get_client_ip(request),
            status="rejected",
            details={"reason": str(exc)},
        )
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    alerts_generated = []
    if run_detection and summary.events:
        # Evaluar junto con eventos recientes para correlacionar ventanas entre archivos
        recent = store.get_all_events(limit=5000)
        findings = RulesEngine(db).evaluate(recent)
        alerts_generated = AlertManager(db).process_findings(findings)

    record_audit(
        db,
        action="events.upload_file",
        resource_type="log_file",
        resource_id=file.filename,
        user=actor,
        ip_address=get_client_ip(request),
        details={
            "total_lines": summary.total_lines,
            "parsed_count": summary.parsed_count,
            "error_count": summary.error_count,
            "alerts_generated": len(alerts_generated),
        },
    )
    return {
        "filename": file.filename,
        "total_lines": summary.total_lines,
        "parsed_count": summary.parsed_count,
        "skipped_count": summary.skipped_count,
        "error_count": summary.error_count,
        "errors": summary.errors[:20],
        "alerts_generated": len(alerts_generated),
    }


@router.post("/system")
def record_system_event(
    payload: SystemEventRequest,
    request: Request,
    actor: User = Depends(require_permission("events:ingest")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    collector = SystemCollector(store)
    ev = collector.record_system_event(
        service=payload.service,
        action=payload.action,
        message=payload.message,
        severity=payload.severity,
        outcome=payload.outcome,
        username=actor.username,
        source_ip=payload.source_ip or get_client_ip(request),
        metadata=payload.metadata,
    )
    return {"event": ev.to_mongo_doc()}


@router.get("")
def list_events(
    category: str | None = None,
    severity: str | None = None,
    source_ip: str | None = None,
    username: str | None = None,
    search: str | None = None,
    is_synthetic: bool | None = None,
    limit: int = 100,
    offset: int = 0,
    _: User = Depends(require_permission("events:read")),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    items = store.query_events(
        category=category,
        severity=severity,
        source_ip=source_ip,
        username=username,
        search=search,
        is_synthetic=is_synthetic,
        limit=min(500, max(1, limit)),
        offset=max(0, offset),
    )
    return {
        "total_stored": store.count_events(is_synthetic=is_synthetic),
        "returned": len(items),
        "events": items,
    }
