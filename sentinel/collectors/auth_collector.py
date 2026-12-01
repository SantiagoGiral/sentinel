"""Colector especializado para registros de autenticación (SSH, PAM, SSO)."""

from __future__ import annotations

from sentinel.database.mongodb import EventDocumentStore
from sentinel.parsers.log_parser import LogParser, ParseSummary


class AuthCollector:
    """Procesa líneas o registros de autenticación etiquetando su categoría."""

    def __init__(self, store: EventDocumentStore, parser: LogParser | None = None) -> None:
        self.store = store
        self.parser = parser or LogParser()

    def ingest_auth_lines(
        self,
        lines: list[str],
        *,
        source_name: str = "auth.log",
        force_synthetic: bool = False,
    ) -> ParseSummary:
        content = "\n".join(lines)
        summary = self.parser.parse_content(
            content,
            filename=source_name,
            collector="auth_collector",
            force_synthetic=force_synthetic,
        )
        for ev in summary.events:
            if ev.category == "system" and any(k in ev.message.lower() for k in ("auth", "login", "password", "pam")):
                ev.category = "authentication"
        if summary.events:
            self.store.insert_raw_logs([ev.to_raw_doc() for ev in summary.events])
            self.store.insert_events([ev.to_mongo_doc() for ev in summary.events])
        return summary
