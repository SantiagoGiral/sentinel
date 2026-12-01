"""Esquema normalizado de eventos de seguridad inspirado en Elastic Common Schema (ECS)."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field, field_validator

VALID_SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}


class NormalizedEvent(BaseModel):
    """Representación unificada de cualquier evento recopilado por SENTINEL."""

    event_id: str = Field(default_factory=lambda: f"evt-{uuid.uuid4().hex[:16]}")
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    source_type: str = "generic_syslog"
    collector: str = "api_collector"
    source_name: str = "api"
    host: str = "unknown-host"
    service: str = "system"
    category: str = "system"  # authentication | network | web | system | privilege_escalation | security
    action: str = "event_recorded"
    outcome: str = "unknown"  # success | failure | blocked | unknown
    severity: str = "low"
    source_ip: str | None = None
    destination_ip: str | None = None
    source_port: int | None = None
    destination_port: int | None = None
    protocol: str | None = None
    username: str | None = None
    message: str = ""
    raw_log: str = ""
    tags: list[str] = Field(default_factory=list)
    metadata: dict[str, Any] = Field(default_factory=dict)
    is_synthetic: bool = False

    @field_validator("severity", mode="before")
    @classmethod
    def normalize_severity(cls, value: Any) -> str:
        text = str(value or "low").strip().lower()
        mapping = {
            "info": "low",
            "informational": "low",
            "debug": "low",
            "notice": "low",
            "low": "low",
            "warn": "medium",
            "warning": "medium",
            "medium": "medium",
            "error": "high",
            "err": "high",
            "high": "high",
            "crit": "critical",
            "critical": "critical",
            "alert": "critical",
            "emerg": "critical",
            "emergency": "critical",
        }
        return mapping.get(text, "low")

    @field_validator("timestamp", mode="before")
    @classmethod
    def ensure_utc_timestamp(cls, value: Any) -> datetime:
        if isinstance(value, datetime):
            return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
        if isinstance(value, str) and value.strip():
            cleaned = value.strip().replace("Z", "+00:00")
            try:
                dt = datetime.fromisoformat(cleaned)
                return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
            except ValueError:
                pass
        return datetime.now(timezone.utc)

    def to_mongo_doc(self) -> dict[str, Any]:
        """Serializa el evento normalizado para MongoDB / almacenamiento documental."""
        data = self.model_dump()
        data["timestamp"] = self.timestamp.astimezone(timezone.utc).isoformat()
        data.pop("raw_log", None)
        return data

    def to_raw_doc(self) -> dict[str, Any]:
        """Serializa el registro crudo para preservación de evidencia."""
        return {
            "event_id": self.event_id,
            "source_name": self.source_name,
            "collector": self.collector,
            "raw_message": self.raw_log or self.message,
            "ingested_at": datetime.now(timezone.utc).isoformat(),
            "is_synthetic": self.is_synthetic,
        }
