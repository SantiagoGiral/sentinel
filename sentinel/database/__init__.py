"""Capa de persistencia políglota (PostgreSQL/SQLAlchemy + MongoDB)."""

from sentinel.database.models import (
    Alert,
    AuditLog,
    Base,
    Incident,
    IncidentHistory,
    SecurityRule,
    ThreatIOC,
    User,
    UserSession,
)
from sentinel.database.mongodb import EventDocumentStore, get_event_store
from sentinel.database.postgres import get_db, init_db

__all__ = [
    "Alert",
    "AuditLog",
    "Base",
    "EventDocumentStore",
    "Incident",
    "IncidentHistory",
    "SecurityRule",
    "ThreatIOC",
    "User",
    "UserSession",
    "get_db",
    "get_event_store",
    "init_db",
]
