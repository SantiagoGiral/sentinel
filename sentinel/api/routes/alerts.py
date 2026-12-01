"""Endpoints de consulta, triage y promoción de alertas SOC."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request
from sqlalchemy.orm import Session

from sentinel.alert_manager.incidents import IncidentManager
from sentinel.alert_manager.manager import AlertManager
from sentinel.api.dependencies import get_client_ip, require_permission
from sentinel.api.schemas import AlertPromoteRequest, AlertTriageRequest
from sentinel.database.models import Alert, User
from sentinel.database.postgres import get_db
from sentinel.security.audit import record_audit
from sentinel.security.rbac import has_permission

router = APIRouter(prefix="/alerts", tags=["Alertas de Seguridad"])


def _serialize_alert(a: Alert) -> dict:
    return {
        "id": a.id,
        "fingerprint": a.fingerprint,
        "title": a.title,
        "description": a.description,
        "category": a.category,
        "severity": a.severity,
        "status": a.status,
        "detection_source": a.detection_source,
        "classification_type": a.classification_type,
        "is_confirmed_threat": a.classification_type == "confirmed_threat",
        "confidence_score": a.confidence_score,
        "source_ip": a.source_ip,
        "username_target": a.username_target,
        "rule_id": a.rule_id,
        "incident_id": a.incident_id,
        "event_ids": a.event_ids,
        "explanation": a.explanation,
        "occurrence_count": a.occurrence_count,
        "is_synthetic": a.is_synthetic,
        "created_at": a.created_at.isoformat(),
        "updated_at": a.updated_at.isoformat(),
    }


@router.get("")
def list_alerts(
    status_filter: str | None = None,
    severity: str | None = None,
    classification_type: str | None = None,
    detection_source: str | None = None,
    limit: int = 100,
    _: User = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    query = db.query(Alert)
    if status_filter:
        query = query.filter(Alert.status == status_filter)
    if severity:
        query = query.filter(Alert.severity == severity)
    if classification_type:
        query = query.filter(Alert.classification_type == classification_type)
    if detection_source:
        query = query.filter(Alert.detection_source == detection_source)
    alerts = query.order_by(Alert.created_at.desc()).limit(min(500, max(1, limit))).all()
    return [_serialize_alert(a) for a in alerts]


@router.get("/{alert_id}")
def get_alert(
    alert_id: int,
    _: User = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> dict:
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alerta no encontrada.")
    return _serialize_alert(alert)


@router.patch("/{alert_id}/triage")
def triage_alert(
    alert_id: int,
    payload: AlertTriageRequest,
    request: Request,
    actor: User = Depends(require_permission("alerts:triage")),
    db: Session = Depends(get_db),
) -> dict:
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alerta no encontrada.")

    wants_confirm = payload.confirm_threat or payload.status == "confirmed"
    if wants_confirm and not has_permission(actor.role, "alerts:confirm"):
        raise HTTPException(
            status_code=403,
            detail="Solo roles con permiso 'alerts:confirm' (soc_lead o admin) pueden confirmar una amenaza.",
        )

    try:
        updated = AlertManager(db).triage_alert(
            alert,
            new_status=payload.status,
            analyst=actor,
            note=payload.note,
            confirm_threat=payload.confirm_threat,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        db,
        action="alert.triage",
        resource_type="alert",
        resource_id=str(updated.id),
        user=actor,
        ip_address=get_client_ip(request),
        details={
            "status": updated.status,
            "classification_type": updated.classification_type,
            "note": payload.note,
        },
    )
    return _serialize_alert(updated)


@router.post("/{alert_id}/promote")
def promote_alert_to_incident(
    alert_id: int,
    payload: AlertPromoteRequest,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict:
    alert = db.query(Alert).filter(Alert.id == alert_id).first()
    if not alert:
        raise HTTPException(status_code=404, detail="Alerta no encontrada.")

    try:
        incident = IncidentManager(db).promote_alert(
            alert,
            actor=actor,
            assigned_to_id=payload.assigned_to_id,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        db,
        action="alert.promote_to_incident",
        resource_type="incident",
        resource_id=incident.code,
        user=actor,
        ip_address=get_client_ip(request),
        details={"alert_id": alert.id},
    )
    return {
        "incident_id": incident.id,
        "incident_code": incident.code,
        "title": incident.title,
        "status": incident.status,
        "severity": incident.severity,
    }
