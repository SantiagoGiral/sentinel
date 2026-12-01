"""Endpoints para gestionar reglas de seguridad configurables y ejecutar evaluación."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from sentinel.alert_manager.manager import AlertManager
from sentinel.api.dependencies import get_client_ip, get_store, require_permission
from sentinel.api.schemas import RuleCreateRequest, RuleUpdateRequest
from sentinel.database.models import SecurityRule, User
from sentinel.database.mongodb import EventDocumentStore
from sentinel.database.postgres import get_db
from sentinel.detection_engine.rules_engine import RulesEngine
from sentinel.security.audit import record_audit

router = APIRouter(prefix="/rules", tags=["Reglas de Seguridad"])

VALID_RULE_TYPES = {
    "failed_login_threshold",
    "multi_ip_user",
    "unusual_hours",
    "high_criticality_burst",
    "suspicious_connection",
}


def _serialize_rule(rule: SecurityRule) -> dict:
    return {
        "id": rule.id,
        "code": rule.code,
        "name": rule.name,
        "description": rule.description,
        "rule_type": rule.rule_type,
        "severity": rule.severity,
        "enabled": rule.enabled,
        "parameters": rule.parameters,
        "created_at": rule.created_at.isoformat(),
        "updated_at": rule.updated_at.isoformat(),
    }


@router.get("")
def list_rules(
    _: User = Depends(require_permission("rules:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rules = db.query(SecurityRule).order_by(SecurityRule.id.asc()).all()
    return [_serialize_rule(r) for r in rules]


@router.post("", status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: RuleCreateRequest,
    request: Request,
    actor: User = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> dict:
    if payload.rule_type not in VALID_RULE_TYPES:
        raise HTTPException(
            status_code=400,
            detail=f"Tipo de regla inválido. Válidos: {', '.join(sorted(VALID_RULE_TYPES))}",
        )
    if db.query(SecurityRule).filter(SecurityRule.code == payload.code).first():
        raise HTTPException(status_code=409, detail="Ya existe una regla con ese código.")

    rule = SecurityRule(
        code=payload.code.strip().upper(),
        name=payload.name.strip(),
        description=payload.description.strip(),
        rule_type=payload.rule_type,
        severity=payload.severity.lower(),
        enabled=payload.enabled,
        parameters=payload.parameters,
    )
    db.add(rule)
    db.commit()
    db.refresh(rule)
    record_audit(
        db,
        action="rule.create",
        resource_type="security_rule",
        resource_id=rule.code,
        user=actor,
        ip_address=get_client_ip(request),
        details={"parameters": rule.parameters},
    )
    return _serialize_rule(rule)


@router.patch("/{rule_id}")
def update_rule(
    rule_id: int,
    payload: RuleUpdateRequest,
    request: Request,
    actor: User = Depends(require_permission("rules:write")),
    db: Session = Depends(get_db),
) -> dict:
    rule = db.query(SecurityRule).filter(SecurityRule.id == rule_id).first()
    if not rule:
        raise HTTPException(status_code=404, detail="Regla no encontrada.")

    if payload.name is not None:
        rule.name = payload.name.strip()
    if payload.description is not None:
        rule.description = payload.description.strip()
    if payload.severity is not None:
        rule.severity = payload.severity.lower()
    if payload.enabled is not None:
        rule.enabled = payload.enabled
    if payload.parameters is not None:
        merged = dict(rule.parameters or {})
        merged.update(payload.parameters)
        rule.parameters = merged

    db.commit()
    db.refresh(rule)
    record_audit(
        db,
        action="rule.update",
        resource_type="security_rule",
        resource_id=rule.code,
        user=actor,
        ip_address=get_client_ip(request),
        details={"enabled": rule.enabled, "severity": rule.severity, "parameters": rule.parameters},
    )
    return _serialize_rule(rule)


@router.post("/evaluate")
def evaluate_rules_now(
    request: Request,
    actor: User = Depends(require_permission("events:ingest")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    events = store.get_all_events(limit=10_000)
    findings = RulesEngine(db).evaluate(events)
    alerts = AlertManager(db).process_findings(findings)
    record_audit(
        db,
        action="rules.evaluate",
        resource_type="detection_engine",
        user=actor,
        ip_address=get_client_ip(request),
        details={"events_evaluated": len(events), "findings": len(findings), "alerts": len(alerts)},
    )
    return {
        "events_evaluated": len(events),
        "findings_count": len(findings),
        "alerts_processed": len(alerts),
    }
