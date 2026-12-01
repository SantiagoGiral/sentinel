"""Colector para importación segura de archivos de logs (.log, .txt, .json, .jsonl, .csv)."""

from __future__ import annotations

from pathlib import Path

from sentinel.config import get_settings
from sentinel.database.mongodb import EventDocumentStore
from sentinel.parsers.log_parser import LogParser, ParseSummary
from sentinel.security.file_validator import validate_uploaded_log


class FileCollector:
    """Valida, parsea y persiste archivos de logs provenientes de entornos autorizados."""

    def __init__(self, store: EventDocumentStore, parser: LogParser | None = None) -> None:
        self.store = store
        self.parser = parser or LogParser()

    def ingest_bytes(
        self,
        filename: str,
        content: bytes,
        *,
        force_synthetic: bool = False,
        max_bytes: int | None = None,
    ) -> ParseSummary:
        cfg = get_settings()
        clean_name, decoded = validate_uploaded_log(
            filename,
            content,
            max_bytes=max_bytes or cfg.max_upload_bytes,
        )
        summary = self.parser.parse_content(
            decoded,
            filename=clean_name,
            collector="file_collector",
            force_synthetic=force_synthetic,
            max_events=cfg.max_events_per_batch,
        )
        if summary.events:
            self.store.insert_raw_logs([ev.to_raw_doc() for ev in summary.events])
            self.store.insert_events([ev.to_mongo_doc() for ev in summary.events])
        return summary

    def ingest_path(self, path: str | Path, *, force_synthetic: bool = False) -> ParseSummary:
        file_path = Path(path)
        return self.ingest_bytes(
            file_path.name,
            file_path.read_bytes(),
            force_synthetic=force_synthetic,
        )
