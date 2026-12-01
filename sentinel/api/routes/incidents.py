"""Endpoints de gestión de incidentes SOC e historial auditable de resolución."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from sentinel.alert_manager.incidents import IncidentManager
from sentinel.api.dependencies import get_client_ip, require_permission
from sentinel.api.schemas import IncidentCreateRequest, IncidentNoteRequest, IncidentUpdateRequest
from sentinel.database.models import Incident, User
from sentinel.database.postgres import get_db
from sentinel.security.audit import record_audit

router = APIRouter(prefix="/incidents", tags=["Gestión de Incidentes"])


def _serialize_incident(inc: Incident) -> dict:
    return {
        "id": inc.id,
        "code": inc.code,
        "title": inc.title,
        "description": inc.description,
        "category": inc.category,
        "severity": inc.severity,
        "status": inc.status,
        "assigned_to_id": inc.assigned_to_id,
        "assigned_to_username": inc.assignee.username if inc.assignee else None,
        "root_cause": inc.root_cause,
        "containment_actions": inc.containment_actions,
        "linked_alert_ids": [a.id for a in inc.alerts],
        "history": [
            {
                "id": h.id,
                "actor_username": h.actor_username,
                "previous_status": h.previous_status,
                "new_status": h.new_status,
                "note": h.note,
                "created_at": h.created_at.isoformat(),
            }
            for h in inc.history
        ],
        "created_at": inc.created_at.isoformat(),
        "updated_at": inc.updated_at.isoformat(),
        "resolved_at": inc.resolved_at.isoformat() if inc.resolved_at else None,
    }


@router.get("")
def list_incidents(
    status_filter: str | None = None,
    severity: str | None = None,
    _: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    query = db.query(Incident)
    if status_filter:
        query = query.filter(Incident.status == status_filter)
    if severity:
        query = query.filter(Incident.severity == severity)
    incidents = query.order_by(Incident.created_at.desc()).limit(200).all()
    return [_serialize_incident(i) for i in incidents]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreateRequest,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict:
    try:
        inc = IncidentManager(db).create_incident(
            title=payload.title,
            description=payload.description,
            category=payload.category,
            severity=payload.severity,
            actor=actor,
            assigned_to_id=payload.assigned_to_id,
            alert_ids=payload.alert_ids,
            initial_note=payload.initial_note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        db,
        action="incident.create",
        resource_type="incident",
        resource_id=inc.code,
        user=actor,
        ip_address=get_client_ip(request),
        details={"severity": inc.severity, "category": inc.category},
    )
    return _serialize_incident(inc)


@router.get("/{incident_id}")
def get_incident(
    incident_id: int,
    _: User = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> dict:
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incidente no encontrado.")
    return _serialize_incident(inc)


@router.patch("/{incident_id}")
def update_incident(
    incident_id: int,
    payload: IncidentUpdateRequest,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict:
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incidente no encontrado.")

    try:
        updated = IncidentManager(db).update_incident(
            inc,
            actor=actor,
            status=payload.status,
            severity=payload.severity,
            assigned_to_id=payload.assigned_to_id,
            root_cause=payload.root_cause,
            containment_actions=payload.containment_actions,
            note=payload.note,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    record_audit(
        db,
        action="incident.update",
        resource_type="incident",
        resource_id=updated.code,
        user=actor,
        ip_address=get_client_ip(request),
        details={"status": updated.status, "severity": updated.severity},
    )
    return _serialize_incident(updated)


@router.post("/{incident_id}/notes")
def add_incident_note(
    incident_id: int,
    payload: IncidentNoteRequest,
    request: Request,
    actor: User = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> dict:
    inc = db.query(Incident).filter(Incident.id == incident_id).first()
    if not inc:
        raise HTTPException(status_code=404, detail="Incidente no encontrado.")
    entry = IncidentManager(db).add_note(inc, actor=actor, note=payload.note)
    record_audit(
        db,
        action="incident.note",
        resource_type="incident",
        resource_id=inc.code,
        user=actor,
        ip_address=get_client_ip(request),
    )
    return {
        "id": entry.id,
        "actor_username": entry.actor_username,
        "note": entry.note,
        "created_at": entry.created_at.isoformat(),
    }
