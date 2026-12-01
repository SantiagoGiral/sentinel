"""Pruebas de correlación/deduplicación de alertas y gestión completa de incidentes."""

from __future__ import annotations

from sqlalchemy.orm import Session

from sentinel.alert_manager.incidents import IncidentManager
from sentinel.alert_manager.manager import AlertManager
from sentinel.database.models import User
from sentinel.detection_engine.rules_engine import DetectionFinding


def test_alert_deduplication_and_incident_resolution_lifecycle(db_session: Session) -> None:
    lead = db_session.query(User).filter(User.username == "soclead").first()
    analyst = db_session.query(User).filter(User.username == "analyst").first()
    assert lead is not None and analyst is not None

    finding = DetectionFinding(
        fingerprint="RULE-BRUTE-FORCE-001:198.51.100.42",
        title="Posible fuerza bruta SSH",
        description="Múltiples intentos fallidos detectados.",
        category="brute_force",
        severity="high",
        detection_source="rule_engine",
        classification_type="rule_detection",
        confidence_score=0.85,
        source_ip="198.51.100.42",
        event_ids=["evt-1", "evt-2"],
        explanation={"trigger_reason": "Umbral superado"},
        is_synthetic=True,
    )

    am = AlertManager(db_session)
    first = am.process_findings([finding])[0]
    assert first.occurrence_count == 1

    # Procesar el mismo fingerprint de nuevo deduplica e incrementa occurrence_count
    finding.event_ids = ["evt-3"]
    second = am.process_findings([finding])[0]
    assert second.id == first.id
    assert second.occurrence_count == 2
    assert set(second.event_ids) == {"evt-1", "evt-2", "evt-3"}

    # Confirmación de amenaza tras verificación humana
    confirmed = am.triage_alert(
        second,
        new_status="confirmed",
        analyst=lead,
        note="Confirmado con logs del firewall perimetral.",
        confirm_threat=True,
    )
    assert confirmed.classification_type == "confirmed_threat"
    assert confirmed.status == "confirmed"

    # Promoción a incidente SOC con historial de resolución
    im = IncidentManager(db_session)
    inc = im.promote_alert(confirmed, actor=lead, assigned_to_id=analyst.id)
    assert inc.code.startswith("INC-")
    assert inc.assigned_to_id == analyst.id
    assert len(inc.history) == 1

    inc = im.update_incident(
        inc,
        actor=analyst,
        status="contained",
        containment_actions="IP bloqueada en firewall de laboratorio.",
        note="Contención aplicada.",
    )
    inc = im.update_incident(
        inc,
        actor=lead,
        status="resolved",
        root_cause="Simulación controlada de fuerza bruta SSH.",
        note="Incidente cerrado tras verificación.",
    )
    assert inc.status == "resolved"
    assert inc.resolved_at is not None
    assert len(inc.history) == 3
