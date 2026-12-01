"""Pruebas del motor de reglas configurables, IOCs, falsos positivos y umbrales dinámicos."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from lab.generator import build_synthetic_raw_bundle
from sentinel.collectors.file_collector import FileCollector
from sentinel.database.models import SecurityRule
from sentinel.database.mongodb import EventDocumentStore
from sentinel.detection_engine.rules_engine import RulesEngine
from sentinel.detection_engine.threat_intel import ThreatIntelEngine


def test_synthetic_lab_triggers_expected_rules_and_avoids_false_positives(
    db_session: Session,
    event_store: EventDocumentStore,
) -> None:
    collector = FileCollector(event_store)
    for filename, raw_bytes in build_synthetic_raw_bundle():
        collector.ingest_bytes(filename, raw_bytes, force_synthetic=True)

    events = event_store.get_all_events(limit=5000)
    findings = RulesEngine(db_session).evaluate(events)
    categories = {f.category for f in findings}
    fingerprints = {f.fingerprint for f in findings}

    # 1. Debe detectar fuerza bruta SSH desde 198.51.100.42
    assert "brute_force" in categories
    assert "RULE-BRUTE-FORCE-001:198.51.100.42" in fingerprints

    # 2. Debe detectar múltiples accesos desde distintas IPs para carlos.mendez
    assert "RULE-MULTI-IP-002:carlos.mendez" in fingerprints

    # 3. Debe detectar actividad en horario inusual para diego.ruiz (03:15 AM)
    assert "RULE-OFFHOURS-003:diego.ruiz" in fingerprints

    # 4. Debe detectar conexiones sospechosas / escaneo de puertos sensibles desde 192.0.2.99
    assert "RULE-SUSPICIOUS-CONN-005:192.0.2.99" in fingerprints

    # 5. Debe detectar ráfaga de alta criticidad y coincidencias IOC
    assert "high_severity_burst" in categories
    assert "threat_intel_match" in categories

    # 6. CONTROL DE FALSOS POSITIVOS:
    #    - ana.lopez (10.0.10.20) tuvo solo 2 errores tipográficos -> NO debe disparar fuerza bruta
    assert "RULE-BRUTE-FORCE-001:10.0.10.20" not in fingerprints
    #    - backup-svc a las 02:30 AM está en ignored_users -> NO debe disparar horario inusual
    assert "RULE-OFFHOURS-003:backup-svc" not in fingerprints


def test_configurable_rule_threshold_changes_detection_behavior(db_session: Session) -> None:
    base = datetime(2026, 11, 30, 12, 0, tzinfo=timezone.utc)
    three_failures = [
        {
            "event_id": f"e-{i}",
            "timestamp": (base + timedelta(seconds=i * 30)).isoformat(),
            "category": "authentication",
            "action": "login_failed",
            "outcome": "failure",
            "severity": "low",
            "source_ip": "198.51.100.200",
            "username": "juan",
            "message": "Failed password",
            "is_synthetic": True,
        }
        for i in range(3)
    ]

    # Con umbral por defecto (>5), 3 intentos NO disparan alerta
    engine = RulesEngine(db_session)
    assert not any(f.category == "brute_force" for f in engine.evaluate(three_failures))

    # Ajustando el umbral dinámicamente a 2, 3 intentos SÍ disparan alerta
    rule = db_session.query(SecurityRule).filter(SecurityRule.code == "RULE-BRUTE-FORCE-001").first()
    assert rule is not None
    rule.parameters = {"threshold": 2, "window_minutes": 15, "group_by": "source_ip"}
    db_session.commit()

    findings = engine.evaluate(three_failures)
    assert any(f.fingerprint == "RULE-BRUTE-FORCE-001:198.51.100.200" for f in findings)


def test_threat_intel_ip_analysis(db_session: Session, event_store: EventDocumentStore) -> None:
    collector = FileCollector(event_store)
    for filename, raw_bytes in build_synthetic_raw_bundle():
        collector.ingest_bytes(filename, raw_bytes, force_synthetic=True)

    ti = ThreatIntelEngine(db_session, event_store)
    report = ti.analyze_ip("198.51.100.42")
    assert report["valid"] is True
    assert report["network"]["is_synthetic_test_range"] is True
    assert report["risk_level"] in ("high", "critical")
    assert len(report["ioc_matches"]) >= 1
    assert report["telemetry"]["failed_auth_count"] >= 10

    benign = ti.analyze_ip("10.0.10.20")
    assert benign["network"]["scope"] == "private_rfc1918"
    assert benign["risk_level"] == "low"
