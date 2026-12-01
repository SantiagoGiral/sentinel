"""Colector de eventos del sistema y telemetría local autorizada."""

from __future__ import annotations

import platform
from datetime import datetime, timezone
from typing import Any

from sentinel.database.mongodb import EventDocumentStore
from sentinel.parsers.schema import NormalizedEvent


class SystemCollector:
    """Registra eventos de sistema, salud operativa y auditoría de plataforma."""

    def __init__(self, store: EventDocumentStore) -> None:
        self.store = store

    def record_system_event(
        self,
        *,
        service: str,
        action: str,
        message: str,
        severity: str = "low",
        outcome: str = "success",
        username: str | None = None,
        source_ip: str | None = None,
        metadata: dict[str, Any] | None = None,
        is_synthetic: bool = False,
    ) -> NormalizedEvent:
        event = NormalizedEvent(
            timestamp=datetime.now(timezone.utc),
            source_type="sentinel_system",
            collector="system_collector",
            source_name="sentinel-core",
            host=platform.node() or "sentinel-node",
            service=service,
            category="system",
            action=action,
            outcome=outcome,
            severity=severity,
            source_ip=source_ip,
            username=username,
            message=message,
            raw_log=f"[{service}] {action}: {message}",
            tags=["system", "sentinel"] + (["synthetic_test_data"] if is_synthetic else []),
            metadata=metadata or {},
            is_synthetic=is_synthetic,
        )
        self.store.insert_raw_logs([event.to_raw_doc()])
        self.store.insert_events([event.to_mongo_doc()])
        return event
