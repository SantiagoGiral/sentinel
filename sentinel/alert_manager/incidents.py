"""Gestión del ciclo de vida de incidentes SOC e historial de resolución."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy.orm import Session

from sentinel.database.models import Alert, Incident, IncidentHistory, User

VALID_INCIDENT_STATUSES = (
    "open",
    "triaging",
    "investigating",
    "contained",
    "resolved",
    "false_positive",
)
VALID_INCIDENT_SEVERITIES = ("low", "medium", "high", "critical")


class IncidentManager:
    """Administra incidentes, asignaciones y trazabilidad de resolución."""

    def __init__(self, db: Session) -> None:
        self.db = db

    def _next_incident_code(self) -> str:
        year = datetime.now(timezone.utc).year
        count = self.db.query(Incident).count() + 1
        while True:
            code = f"INC-{year}-{count:04d}"
            exists = self.db.query(Incident).filter(Incident.code == code).first()
            if not exists:
                return code
            count += 1

    def create_incident(
        self,
        *,
        title: str,
        description: str,
        category: str,
        severity: str,
        actor: User,
        assigned_to_id: int | None = None,
        alert_ids: list[int] | None = None,
        initial_note: str | None = None,
    ) -> Incident:
        if severity not in VALID_INCIDENT_SEVERITIES:
            raise ValueError(f"Criticidad inválida: {severity}")

        if assigned_to_id is not None:
            assignee = self.db.query(User).filter(User.id == assigned_to_id).first()
            if not assignee:
                raise ValueError("Usuario asignado no encontrado.")

        incident = Incident(
            code=self._next_incident_code(),
            title=title,
            description=description,
            category=category,
            severity=severity,
            status="open",
            assigned_to_id=assigned_to_id,
        )
        self.db.add(incident)
        self.db.flush()

        if alert_ids:
            alerts = self.db.query(Alert).filter(Alert.id.in_(alert_ids)).all()
            for alert in alerts:
                alert.incident_id = incident.id
                if alert.status == "open":
                    alert.status = "escalated"

        self.db.add(
            IncidentHistory(
                incident_id=incident.id,
                actor_id=actor.id,
                actor_username=actor.username,
                previous_status=None,
                new_status="open",
                note=initial_note or f"Incidente creado por {actor.username}.",
            )
        )
        self.db.commit()
        self.db.refresh(incident)
        return incident

    def promote_alert(
        self,
        alert: Alert,
        *,
        actor: User,
        assigned_to_id: int | None = None,
        note: str | None = None,
    ) -> Incident:
        """Promueve una alerta a incidente formal SOC conservando su evidencia."""
        if alert.incident_id:
            existing = self.db.query(Incident).filter(Incident.id == alert.incident_id).first()
            if existing:
                return existing

        return self.create_incident(
            title=f"Investigación: {alert.title}",
            description=alert.description,
            category=alert.category,
            severity=alert.severity,
            actor=actor,
            assigned_to_id=assigned_to_id,
            alert_ids=[alert.id],
            initial_note=note or f"Promovido desde alerta #{alert.id} ({alert.classification_type}).",
        )

    def update_incident(
        self,
        incident: Incident,
        *,
        actor: User,
        status: str | None = None,
        severity: str | None = None,
        assigned_to_id: int | None = None,
        root_cause: str | None = None,
        containment_actions: str | None = None,
        note: str | None = None,
    ) -> Incident:
        prev_status = incident.status
        changes: list[str] = []

        if status is not None:
            if status not in VALID_INCIDENT_STATUSES:
                raise ValueError(f"Estado de incidente inválido: {status}")
            if status != incident.status:
                changes.append(f"estado: {incident.status} -> {status}")
                incident.status = status
                if status in ("resolved", "false_positive"):
                    incident.resolved_at = datetime.now(timezone.utc)

        if severity is not None:
            if severity not in VALID_INCIDENT_SEVERITIES:
                raise ValueError(f"Criticidad inválida: {severity}")
            if severity != incident.severity:
                changes.append(f"criticidad: {incident.severity} -> {severity}")
                incident.severity = severity

        if assigned_to_id is not None:
            assignee = self.db.query(User).filter(User.id == assigned_to_id).first()
            if not assignee:
                raise ValueError("Usuario asignado no encontrado.")
            if incident.assigned_to_id != assigned_to_id:
                changes.append(f"asignado a: {assignee.username}")
                incident.assigned_to_id = assigned_to_id

        if root_cause is not None:
            incident.root_cause = root_cause
            changes.append("causa raíz actualizada")

        if containment_actions is not None:
            incident.containment_actions = containment_actions
            changes.append("acciones de contención actualizadas")

        incident.updated_at = datetime.now(timezone.utc)

        summary_note = note or (", ".join(changes) if changes else "Actualización de seguimiento del incidente.")
        self.db.add(
            IncidentHistory(
                incident_id=incident.id,
                actor_id=actor.id,
                actor_username=actor.username,
                previous_status=prev_status,
                new_status=incident.status,
                note=summary_note,
            )
        )
        self.db.commit()
        self.db.refresh(incident)
        return incident

    def add_note(self, incident: Incident, *, actor: User, note: str) -> IncidentHistory:
        entry = IncidentHistory(
            incident_id=incident.id,
            actor_id=actor.id,
            actor_username=actor.username,
            previous_status=incident.status,
            new_status=incident.status,
            note=note,
        )
        self.db.add(entry)
        self.db.commit()
        self.db.refresh(entry)
        return entry
