"""Endpoints de Inteligencia de Amenazas: análisis de IPs y gestión de listas IOC."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from sentinel.api.dependencies import get_client_ip, get_store, require_permission
from sentinel.api.schemas import IOCCreateRequest
from sentinel.database.models import ThreatIOC, User
from sentinel.database.mongodb import EventDocumentStore
from sentinel.database.postgres import get_db
from sentinel.detection_engine.threat_intel import ThreatIntelEngine
from sentinel.security.audit import record_audit

router = APIRouter(prefix="/threat-intel", tags=["Inteligencia de Amenazas"])

VALID_IOC_TYPES = {"ip", "domain", "hash", "pattern"}


def _serialize_ioc(ioc: ThreatIOC) -> dict:
    return {
        "id": ioc.id,
        "ioc_type": ioc.ioc_type,
        "value": ioc.value,
        "threat_level": ioc.threat_level,
        "category": ioc.category,
        "source": ioc.source,
        "description": ioc.description,
        "is_active": ioc.is_active,
        "is_synthetic": ioc.is_synthetic,
        "created_at": ioc.created_at.isoformat(),
    }


@router.get("/ip/{ip_address}")
def analyze_ip_address(
    ip_address: str,
    _: User = Depends(require_permission("threat_intel:read")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    return ThreatIntelEngine(db, store).analyze_ip(ip_address)


@router.get("/iocs")
def list_iocs(
    ioc_type: str | None = None,
    _: User = Depends(require_permission("threat_intel:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    q = db.query(ThreatIOC)
    if ioc_type:
        q = q.filter(ThreatIOC.ioc_type == ioc_type)
    rows = q.order_by(ThreatIOC.created_at.desc()).all()
    return [_serialize_ioc(r) for r in rows]


@router.post("/iocs", status_code=status.HTTP_201_CREATED)
def create_ioc(
    payload: IOCCreateRequest,
    request: Request,
    actor: User = Depends(require_permission("threat_intel:write")),
    db: Session = Depends(get_db),
) -> dict:
    if payload.ioc_type not in VALID_IOC_TYPES:
        raise HTTPException(status_code=400, detail=f"Tipo de IOC inválido. Válidos: {', '.join(sorted(VALID_IOC_TYPES))}")
    value = payload.value.strip()
    if db.query(ThreatIOC).filter(ThreatIOC.value == value).first():
        raise HTTPException(status_code=409, detail="Este indicador IOC ya existe.")

    ioc = ThreatIOC(
        ioc_type=payload.ioc_type,
        value=value,
        threat_level=payload.threat_level.lower(),
        category=payload.category.strip(),
        source=payload.source.strip(),
        description=payload.description.strip(),
        is_active=True,
        is_synthetic=payload.is_synthetic,
    )
    db.add(ioc)
    db.commit()
    db.refresh(ioc)
    record_audit(
        db,
        action="threat_intel.ioc_create",
        resource_type="threat_ioc",
        resource_id=str(ioc.id),
        user=actor,
        ip_address=get_client_ip(request),
        details={"ioc_type": ioc.ioc_type, "value": ioc.value},
    )
    return _serialize_ioc(ioc)


@router.delete("/iocs/{ioc_id}")
def delete_ioc(
    ioc_id: int,
    request: Request,
    actor: User = Depends(require_permission("threat_intel:write")),
    db: Session = Depends(get_db),
) -> dict:
    ioc = db.query(ThreatIOC).filter(ThreatIOC.id == ioc_id).first()
    if not ioc:
        raise HTTPException(status_code=404, detail="IOC no encontrado.")
    value = ioc.value
    db.delete(ioc)
    db.commit()
    record_audit(
        db,
        action="threat_intel.ioc_delete",
        resource_type="threat_ioc",
        resource_id=str(ioc_id),
        user=actor,
        ip_address=get_client_ip(request),
        details={"value": value},
    )
    return {"message": f"IOC '{value}' eliminado."}
