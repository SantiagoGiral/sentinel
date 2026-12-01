"""Pruebas de rendimiento del parser de logs y del motor de reglas de detección."""

from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from sentinel.detection_engine.rules_engine import RulesEngine
from sentinel.parsers.log_parser import LogParser


def test_parser_and_detection_engine_performance_5000_events(db_session: Session) -> None:
    """Verifica que el procesamiento de 5,000 logs + evaluación de reglas complete en < 5 segundos."""
    base = datetime(2026, 11, 30, 10, 0, tzinfo=timezone.utc)
    lines: list[str] = []
    for i in range(5000):
        ts = (base + timedelta(seconds=i)).isoformat()
        if i % 250 < 10:
            # Ráfagas sintéticas de fuerza bruta para ejercitar la ventana deslizante
            ip = f"198.51.100.{(i // 250) + 10}"
            lines.append(
                f"[SYNTHETIC_TEST_DATA] {ts} bastion-01 sshd[{7000 + i}]: "
                f"Failed password for invalid user admin from {ip} port {40000 + (i % 1000)} ssh2"
            )
        else:
            ip = f"10.0.10.{(i % 40) + 10}"
            lines.append(
                f"[SYNTHETIC_TEST_DATA] {ts} auth-srv-01 sshd[{7000 + i}]: "
                f"Accepted publickey for user{i % 20} from {ip} port {45000 + (i % 1000)} ssh2"
            )

    raw_blob = "\n".join(lines)
    parser = LogParser()

    t0 = time.perf_counter()
    summary = parser.parse_content(raw_blob, filename="perf_5000.log")
    parse_elapsed = time.perf_counter() - t0

    assert summary.parsed_count == 5000
    assert summary.error_count == 0

    docs = [ev.to_mongo_doc() for ev in summary.events]
    t1 = time.perf_counter()
    findings = RulesEngine(db_session).evaluate(docs)
    detect_elapsed = time.perf_counter() - t1

    total_elapsed = parse_elapsed + detect_elapsed
    assert len(findings) >= 10
    assert total_elapsed < 5.0, (
        f"Rendimiento degradado: parse={parse_elapsed:.2f}s, detect={detect_elapsed:.2f}s "
        f"(total={total_elapsed:.2f}s > 5.0s)"
    )
