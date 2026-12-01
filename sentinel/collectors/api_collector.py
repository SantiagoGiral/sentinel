"""Colector para recepción de eventos estructurados o líneas crudas mediante API REST."""

from __future__ import annotations

from typing import Any

from sentinel.database.mongodb import EventDocumentStore
from sentinel.parsers.log_parser import LogParser
from sentinel.parsers.schema import NormalizedEvent


class APICollector:
    """Normaliza y almacena lotes de eventos enviados a la API de SENTINEL."""

    def __init__(self, store: EventDocumentStore, parser: LogParser | None = None) -> None:
        self.store = store
        self.parser = parser or LogParser()

    def ingest_structured_events(
        self,
        payloads: list[dict[str, Any]],
        *,
        source_name: str = "api_ingest",
        force_synthetic: bool = False,
    ) -> list[NormalizedEvent]:
        events: list[NormalizedEvent] = []
        for item in payloads:
            if "raw_line" in item and isinstance(item["raw_line"], str):
                ev = self.parser.parse_line(
                    item["raw_line"],
                    source_name=str(item.get("source_name") or source_name),
                    collector="api_collector",
                    force_synthetic=force_synthetic or bool(item.get("is_synthetic", False)),
                )
                if ev:
                    events.append(ev)
            else:
                events.append(
                    self.parser.normalize_dict(
                        item,
                        source_name=str(item.get("source_name") or source_name),
                        collector="api_collector",
                        force_synthetic=force_synthetic,
                    )
                )
        if events:
            self.store.insert_raw_logs([ev.to_raw_doc() for ev in events])
            self.store.insert_events([ev.to_mongo_doc() for ev in events])
        return events
