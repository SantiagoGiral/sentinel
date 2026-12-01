"""Registro de auditoría de seguridad en PostgreSQL."""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from sentinel.database.models import AuditLog, User


def record_audit(
    db: Session,
    *,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    user: User | None = None,
    username: str | None = None,
    ip_address: str | None = None,
    status: str = "success",
    details: dict[str, Any] | None = None,
) -> AuditLog:
    """Guarda un registro de auditoría inmutable para acciones relevantes."""
    entry = AuditLog(
        user_id=user.id if user else None,
        username=user.username if user else (username or "system"),
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        ip_address=ip_address,
        status=status,
        details=details or {},
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return entry
