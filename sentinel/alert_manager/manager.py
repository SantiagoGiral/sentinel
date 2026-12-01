"""Gestión, deduplicación y triage de alertas de seguridad."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from sentinel.database.models import Alert, User
from sentinel.detection_engine.rules_engine import DetectionFinding
from sentinel.parsers.schema import SEVERITY_RANK

VALID_ALERT_STATUSES = ("open", "triaging", "escalated", "confirmed", "false_positive", "closed")


class AlertManager:
    """Administra el ciclo de vida de alertas evitando fatiga mediante deduplicación."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def process_findings(self, findings: list[DetectionFinding]) -> list[Alert]:
        """Persiste o actualiza alertas a partir de hallazgos de reglas, IOCs o ML."""
        saved: list[Alert] = []
        for finding in findings:
            # Regla de rigor: el motor ML nunca puede crear una alerta marcada como amenaza confirmada
            classification = (
                "statistical_anomaly"
                if finding.detection_source == "ml_isolation_forest"
                else finding.classification_type
            )
            if classification == "confirmed_threat":
                classification = "rule_detection"

            existing = (
                self.db.query(Alert)
                .filter(
                    Alert.fingerprint == finding.fingerprint,
                    Alert.status.in_(["open", "triaging"]),
                )
                .first()
            )

            if existing:
                existing.occurrence_count += 1
                merged_ids = list(dict.fromkeys([*(existing.event_ids or []), *finding.event_ids]))[-300:]
                existing.event_ids = merged_ids
                if SEVERITY_RANK.get(finding.severity, 1) > SEVERITY_RANK.get(existing.severity, 1):
                    existing.severity = finding.severity
                existing.confidence_score = max(existing.confidence_score, finding.confidence_score)
                existing.explanation = finding.explanation
                existing.description = finding.description
                existing.updated_at = datetime.now(timezone.utc)
                saved.append(existing)
            else:
                alert = Alert(
                    fingerprint=finding.fingerprint,
                    title=finding.title,
                    description=finding.description,
                    category=finding.category,
                    severity=finding.severity,
                    status="open",
                    detection_source=finding.detection_source,
                    classification_type=classification,
                    confidence_score=round(float(finding.confidence_score), 3),
                    source_ip=finding.source_ip,
                    username_target=finding.username_target,
                    rule_id=finding.rule_id,
                    event_ids=finding.event_ids[:300],
                    explanation=finding.explanation,
                    occurrence_count=1,
                    is_synthetic=finding.is_synthetic,
                )
                self.db.add(alert)
                saved.append(alert)

        self.db.commit()
        for a in saved:
            self.db.refresh(a)
        return saved

    def triage_alert(
        self,
        alert: Alert,
        *,
        new_status: str,
        analyst: User,
        note: str | None = None,
        confirm_threat: bool = False,
    ) -> Alert:
        """Actualiza el estado de triage y registra el veredicto del analista."""
        if new_status not in VALID_ALERT_STATUSES:
            raise ValueError(f"Estado de alerta inválido: {new_status}")

        alert.status = new_status
        explanation = dict(alert.explanation or {})
        triage_history = list(explanation.get("triage_history", []))
        triage_history.append(
            {
                "timestamp": datetime.now(timezone.utc).isoformat(),
                "analyst": analyst.username,
                "status": new_status,
                "confirm_threat": confirm_threat,
                "note": note or "",
            }
        )
        explanation["triage_history"] = triage_history

        if confirm_threat or new_status == "confirmed":
            alert.classification_type = "confirmed_threat"
            alert.status = "confirmed"
            explanation["is_confirmed_threat"] = True
            explanation["confirmed_by"] = analyst.username
            explanation["confirmed_at"] = datetime.now(timezone.utc).isoformat()
        elif new_status == "false_positive":
            explanation["is_confirmed_threat"] = False
            explanation["false_positive_by"] = analyst.username

        alert.explanation = explanation
        alert.updated_at = datetime.now(timezone.utc)
        self.db.commit()
        self.db.refresh(alert)
        return alert
