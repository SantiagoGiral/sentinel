"""Control de Acceso Basado en Roles (RBAC) para operaciones SOC."""

from __future__ import annotations

VALID_ROLES = ("admin", "soc_lead", "analyst", "viewer")

ROLE_PERMISSIONS: dict[str, set[str]] = {
    "viewer": {
        "dashboard:read",
        "events:read",
        "alerts:read",
        "incidents:read",
        "rules:read",
        "threat_intel:read",
        "analytics:read",
    },
    "analyst": {
        "dashboard:read",
        "events:read",
        "events:ingest",
        "alerts:read",
        "alerts:triage",
        "incidents:read",
        "incidents:write",
        "rules:read",
        "threat_intel:read",
        "analytics:read",
        "analytics:run",
        "lab:run",
    },
    "soc_lead": {
        "dashboard:read",
        "events:read",
        "events:ingest",
        "alerts:read",
        "alerts:triage",
        "alerts:confirm",
        "incidents:read",
        "incidents:write",
        "incidents:assign",
        "rules:read",
        "rules:write",
        "threat_intel:read",
        "threat_intel:write",
        "analytics:read",
        "analytics:run",
        "lab:run",
        "audit:read",
    },
    "admin": {
        "dashboard:read",
        "events:read",
        "events:ingest",
        "alerts:read",
        "alerts:triage",
        "alerts:confirm",
        "incidents:read",
        "incidents:write",
        "incidents:assign",
        "rules:read",
        "rules:write",
        "threat_intel:read",
        "threat_intel:write",
        "analytics:read",
        "analytics:run",
        "lab:run",
        "users:read",
        "users:write",
        "sessions:manage",
        "audit:read",
    },
}


def has_permission(role: str, permission: str) -> bool:
    """Devuelve True si el rol posee el permiso solicitado."""
    return permission in ROLE_PERMISSIONS.get(role, set())


def list_permissions(role: str) -> list[str]:
    """Lista ordenada de permisos del rol."""
    return sorted(ROLE_PERMISSIONS.get(role, set()))
