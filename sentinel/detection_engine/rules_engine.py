"""Motor determinista de reglas configurables de seguridad (SIEM Rule Engine)."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy.orm import Session

from sentinel.database.models import SecurityRule
from sentinel.detection_engine.threat_intel import ThreatIntelEngine


@dataclass
class DetectionFinding:
    """Hallazgo estructurado emitido por una regla o indicador de amenaza."""

    fingerprint: str
    title: str
    description: str
    category: str
    severity: str
    detection_source: str  # rule_engine | threat_intel | ml_isolation_forest
    classification_type: str  # rule_detection | statistical_anomaly
    confidence_score: float
    source_ip: str | None = None
    username_target: str | None = None
    rule_id: int | None = None
    event_ids: list[str] = field(default_factory=list)
    explanation: dict[str, Any] = field(default_factory=dict)
    is_synthetic: bool = False


def _to_dt(value: Any) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    try:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except Exception:
        return datetime.now(timezone.utc)


def _is_hour_in_window(hour: int, start_hour: int, end_hour: int) -> bool:
    """Soporta ventanas continuas (0..5) y que cruzan medianoche (22..5)."""
    if start_hour <= end_hour:
        return start_hour <= hour <= end_hour
    return hour >= start_hour or hour <= end_hour


class RulesEngine:
    """Evalúa eventos normalizados contra las reglas activas configuradas en PostgreSQL."""

    def __init__(self, db: Session) -> None:
        self.db = db
        self.threat_intel = ThreatIntelEngine(db)

    def evaluate(self, events: list[dict[str, Any]]) -> list[DetectionFinding]:
        """Ejecuta todas las reglas habilitadas y correlación IOC sobre un lote de eventos."""
        if not events:
            return []

        rules = self.db.query(SecurityRule).filter(SecurityRule.enabled.is_(True)).all()
        findings: list[DetectionFinding] = []

        # Pre-parsear timestamps una sola vez para rendimiento O(N log N)
        indexed = [(ev, _to_dt(ev.get("timestamp"))) for ev in events]
        indexed.sort(key=lambda pair: pair[1])

        for rule in rules:
            rtype = rule.rule_type
            if rtype == "failed_login_threshold":
                findings.extend(self._eval_failed_login_threshold(rule, indexed))
            elif rtype == "multi_ip_user":
                findings.extend(self._eval_multi_ip_user(rule, indexed))
            elif rtype == "unusual_hours":
                findings.extend(self._eval_unusual_hours(rule, indexed))
            elif rtype == "high_criticality_burst":
                findings.extend(self._eval_high_criticality_burst(rule, indexed))
            elif rtype == "suspicious_connection":
                findings.extend(self._eval_suspicious_connection(rule, indexed))

        # Correlación de Inteligencia de Amenazas (IOCs)
        findings.extend(self._eval_threat_intel(events))
        return findings

    # ------------------------------------------------------------------
    # Regla 1: Más de N intentos fallidos en periodo determinado
    # ------------------------------------------------------------------
    def _eval_failed_login_threshold(
        self,
        rule: SecurityRule,
        indexed: list[tuple[dict[str, Any], datetime]],
    ) -> list[DetectionFinding]:
        params = rule.parameters or {}
        threshold = int(params.get("threshold", 5))
        window_minutes = int(params.get("window_minutes", 15))
        group_by = str(params.get("group_by", "source_ip"))
        window = timedelta(minutes=window_minutes)

        buckets: dict[str, list[tuple[dict[str, Any], datetime]]] = defaultdict(list)
        for ev, ts in indexed:
            if ev.get("action") == "login_failed" or (
                ev.get("category") == "authentication" and ev.get("outcome") == "failure"
            ):
                key = str(ev.get(group_by) or ev.get("source_ip") or ev.get("username") or "unknown")
                if key != "unknown":
                    buckets[key].append((ev, ts))

        findings: list[DetectionFinding] = []
        for key, items in buckets.items():
            # Ventana deslizante para detectar el pico máximo dentro de window_minutes
            best_slice: list[tuple[dict[str, Any], datetime]] = []
            left = 0
            for right in range(len(items)):
                while items[right][1] - items[left][1] > window:
                    left += 1
                current_slice = items[left : right + 1]
                if len(current_slice) > len(best_slice):
                    best_slice = current_slice

            if len(best_slice) > threshold:
                matched_events = [e for e, _ in best_slice]
                users = sorted({str(e["username"]) for e in matched_events if e.get("username")})
                src_ip = key if group_by == "source_ip" else matched_events[0].get("source_ip")
                is_syn = any(e.get("is_synthetic") for e in matched_events)
                findings.append(
                    DetectionFinding(
                        fingerprint=f"{rule.code}:{key}",
                        title=f"Posible fuerza bruta: {len(matched_events)} intentos fallidos desde {key}",
                        description=(
                            f"Se detectaron {len(matched_events)} intentos fallidos de autenticación "
                            f"(umbral configurado: >{threshold} en {window_minutes} min) para '{key}'. "
                            f"Usuarios objetivo: {', '.join(users[:5]) or 'N/A'}."
                        ),
                        category="brute_force",
                        severity="critical" if len(matched_events) >= threshold * 2 else rule.severity,
                        detection_source="rule_engine",
                        classification_type="rule_detection",
                        confidence_score=min(0.95, 0.72 + (len(matched_events) - threshold) * 0.03),
                        source_ip=src_ip,
                        username_target=users[0] if users else None,
                        rule_id=rule.id,
                        event_ids=[str(e["event_id"]) for e in matched_events],
                        explanation={
                            "rule_code": rule.code,
                            "rule_name": rule.name,
                            "trigger_reason": f"Superó el umbral de {threshold} fallos en ventana de {window_minutes} minutos.",
                            "observed_count": len(matched_events),
                            "threshold": threshold,
                            "window_minutes": window_minutes,
                            "targeted_users": users,
                            "assessment_note": "Detección basada en regla determinista; revisar si corresponde a ataque real o servicio mal configurado.",
                        },
                        is_synthetic=is_syn,
                    )
                )
        return findings

    # ------------------------------------------------------------------
    # Regla 2: Múltiples accesos desde diferentes IP para un mismo usuario
    # ------------------------------------------------------------------
    def _eval_multi_ip_user(
        self,
        rule: SecurityRule,
        indexed: list[tuple[dict[str, Any], datetime]],
    ) -> list[DetectionFinding]:
        params = rule.parameters or {}
        distinct_ip_threshold = int(params.get("distinct_ip_threshold", 3))
        window_minutes = int(params.get("window_minutes", 60))
        include_failed = bool(params.get("include_failed", False))
        window = timedelta(minutes=window_minutes)

        by_user: dict[str, list[tuple[dict[str, Any], datetime]]] = defaultdict(list)
        for ev, ts in indexed:
            if ev.get("category") != "authentication":
                continue
            if not include_failed and ev.get("outcome") != "success":
                continue
            user = ev.get("username")
            ip = ev.get("source_ip")
            if user and ip:
                by_user[str(user)].append((ev, ts))

        findings: list[DetectionFinding] = []
        for user, items in by_user.items():
            best_slice: list[tuple[dict[str, Any], datetime]] = []
            best_ips: set[str] = set()
            left = 0
            for right in range(len(items)):
                while items[right][1] - items[left][1] > window:
                    left += 1
                current = items[left : right + 1]
                ips = {str(e["source_ip"]) for e, _ in current if e.get("source_ip")}
                if len(ips) > len(best_ips):
                    best_ips = ips
                    best_slice = current

            if len(best_ips) >= distinct_ip_threshold:
                matched_events = [e for e, _ in best_slice]
                sorted_ips = sorted(best_ips)
                findings.append(
                    DetectionFinding(
                        fingerprint=f"{rule.code}:{user}",
                        title=f"Múltiples accesos de '{user}' desde {len(sorted_ips)} IPs distintas",
                        description=(
                            f"La cuenta '{user}' registró accesos desde {len(sorted_ips)} direcciones IP distintas "
                            f"({', '.join(sorted_ips[:6])}) en una ventana de {window_minutes} minutos."
                        ),
                        category="account_compromise_suspicion",
                        severity=rule.severity,
                        detection_source="rule_engine",
                        classification_type="rule_detection",
                        confidence_score=0.82,
                        source_ip=sorted_ips[-1],
                        username_target=user,
                        rule_id=rule.id,
                        event_ids=[str(e["event_id"]) for e in matched_events],
                        explanation={
                            "rule_code": rule.code,
                            "rule_name": rule.name,
                            "trigger_reason": f"El usuario '{user}' excedió el umbral de {distinct_ip_threshold} IPs distintas en {window_minutes} minutos.",
                            "distinct_ips": sorted_ips,
                            "distinct_ip_count": len(sorted_ips),
                            "threshold": distinct_ip_threshold,
                            "assessment_note": "Validar con el usuario si utilizó VPN/roaming o si existe uso indebido de credenciales.",
                        },
                        is_synthetic=any(e.get("is_synthetic") for e in matched_events),
                    )
                )
        return findings

    # ------------------------------------------------------------------
    # Regla 3: Actividad en horarios inusuales
    # ------------------------------------------------------------------
    def _eval_unusual_hours(
        self,
        rule: SecurityRule,
        indexed: list[tuple[dict[str, Any], datetime]],
    ) -> list[DetectionFinding]:
        params = rule.parameters or {}
        start_hour = int(params.get("start_hour", 0))
        end_hour = int(params.get("end_hour", 5))
        min_events = int(params.get("min_events", 1))
        monitored_cats = {str(c).lower() for c in params.get("monitored_categories", ["authentication", "privilege_escalation"])}
        ignored_users = {str(u).lower() for u in params.get("ignored_users", ["backup-svc", "cron-daemon"])}

        grouped: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for ev, ts in indexed:
            cat = str(ev.get("category", "")).lower()
            if cat not in monitored_cats:
                continue
            # Solo evaluar accesos exitosos o eventos de privilegio / alta severidad en horario inusual
            if cat == "authentication" and ev.get("outcome") != "success":
                continue
            user = str(ev.get("username") or "").lower()
            if user and user in ignored_users:
                continue
            if _is_hour_in_window(ts.hour, start_hour, end_hour):
                entity = str(ev.get("username") or ev.get("source_ip") or ev.get("host") or "unknown")
                grouped[entity].append(ev)

        findings: list[DetectionFinding] = []
        for entity, matched in grouped.items():
            if len(matched) < min_events:
                continue
            has_priv = any(e.get("category") == "privilege_escalation" for e in matched)
            sev = "high" if has_priv else rule.severity
            hours = sorted({_to_dt(e.get("timestamp")).hour for e in matched})
            findings.append(
                DetectionFinding(
                    fingerprint=f"{rule.code}:{entity}",
                    title=f"Actividad fuera de horario habitual detectada para '{entity}'",
                    description=(
                        f"Se registraron {len(matched)} evento(s) sensibles para '{entity}' "
                        f"dentro de la franja inusual {start_hour:02d}:00-{end_hour:02d}:59 UTC "
                        f"(horas observadas: {', '.join(f'{h:02d}h' for h in hours)})."
                    ),
                    category="unusual_activity",
                    severity=sev,
                    detection_source="rule_engine",
                    classification_type="rule_detection",
                    confidence_score=0.78 if has_priv else 0.65,
                    source_ip=next((e.get("source_ip") for e in matched if e.get("source_ip")), None),
                    username_target=next((e.get("username") for e in matched if e.get("username")), None),
                    rule_id=rule.id,
                    event_ids=[str(e["event_id"]) for e in matched],
                    explanation={
                        "rule_code": rule.code,
                        "rule_name": rule.name,
                        "trigger_reason": f"Actividad registrada en franja restringida ({start_hour:02d}:00 - {end_hour:02d}:59 UTC).",
                        "observed_hours_utc": hours,
                        "includes_privilege_escalation": has_priv,
                        "ignored_service_accounts": sorted(ignored_users),
                        "assessment_note": "Confirmar si corresponde a ventana de mantenimiento autorizada.",
                    },
                    is_synthetic=any(e.get("is_synthetic") for e in matched),
                )
            )
        return findings

    # ------------------------------------------------------------------
    # Regla 4: Eventos repetitivos de alta criticidad
    # ------------------------------------------------------------------
    def _eval_high_criticality_burst(
        self,
        rule: SecurityRule,
        indexed: list[tuple[dict[str, Any], datetime]],
    ) -> list[DetectionFinding]:
        params = rule.parameters or {}
        threshold = int(params.get("threshold", 3))
        window_minutes = int(params.get("window_minutes", 30))
        target_sevs = {str(s).lower() for s in params.get("severities", ["high", "critical"])}
        window = timedelta(minutes=window_minutes)

        buckets: dict[str, list[tuple[dict[str, Any], datetime]]] = defaultdict(list)
        for ev, ts in indexed:
            if str(ev.get("severity", "")).lower() in target_sevs:
                key = str(ev.get("source_ip") or ev.get("host") or "unknown")
                buckets[key].append((ev, ts))

        findings: list[DetectionFinding] = []
        for key, items in buckets.items():
            best_slice: list[tuple[dict[str, Any], datetime]] = []
            left = 0
            for right in range(len(items)):
                while items[right][1] - items[left][1] > window:
                    left += 1
                curr = items[left : right + 1]
                if len(curr) > len(best_slice):
                    best_slice = curr

            if len(best_slice) >= threshold:
                matched = [e for e, _ in best_slice]
                findings.append(
                    DetectionFinding(
                        fingerprint=f"{rule.code}:{key}",
                        title=f"Ráfaga de {len(matched)} eventos de alta criticidad en '{key}'",
                        description=(
                            f"Se detectaron {len(matched)} eventos repetitivos de severidad "
                            f"{'/'.join(sorted(target_sevs))} en menos de {window_minutes} minutos asociados a '{key}'."
                        ),
                        category="high_severity_burst",
                        severity=rule.severity,
                        detection_source="rule_engine",
                        classification_type="rule_detection",
                        confidence_score=0.86,
                        source_ip=next((e.get("source_ip") for e in matched if e.get("source_ip")), None),
                        username_target=next((e.get("username") for e in matched if e.get("username")), None),
                        rule_id=rule.id,
                        event_ids=[str(e["event_id"]) for e in matched],
                        explanation={
                            "rule_code": rule.code,
                            "rule_name": rule.name,
                            "trigger_reason": f"Acumuló {len(matched)} eventos críticos/altos (umbral >= {threshold} en {window_minutes} min).",
                            "observed_count": len(matched),
                            "threshold": threshold,
                            "window_minutes": window_minutes,
                        },
                        is_synthetic=any(e.get("is_synthetic") for e in matched),
                    )
                )
        return findings

    # ------------------------------------------------------------------
    # Regla 5: Conexiones sospechosas y escaneo de puertos sensibles
    # ------------------------------------------------------------------
    def _eval_suspicious_connection(
        self,
        rule: SecurityRule,
        indexed: list[tuple[dict[str, Any], datetime]],
    ) -> list[DetectionFinding]:
        params = rule.parameters or {}
        sensitive_ports = {int(p) for p in params.get("sensitive_ports", [23, 135, 139, 445, 1433, 3389, 4444, 5900, 6379])}
        min_blocked = int(params.get("min_blocked_connections", 3))
        window_minutes = int(params.get("window_minutes", 30))
        window = timedelta(minutes=window_minutes)

        buckets: dict[str, list[tuple[dict[str, Any], datetime]]] = defaultdict(list)
        for ev, ts in indexed:
            if ev.get("category") != "network":
                continue
            dst_port = ev.get("destination_port")
            is_blocked = ev.get("outcome") == "blocked" or ev.get("action") == "connection_blocked"
            is_sensitive_port = dst_port is not None and int(dst_port) in sensitive_ports
            if is_blocked and is_sensitive_port and ev.get("source_ip"):
                buckets[str(ev["source_ip"])].append((ev, ts))

        findings: list[DetectionFinding] = []
        for src_ip, items in buckets.items():
            best_slice: list[tuple[dict[str, Any], datetime]] = []
            left = 0
            for right in range(len(items)):
                while items[right][1] - items[left][1] > window:
                    left += 1
                curr = items[left : right + 1]
                if len(curr) > len(best_slice):
                    best_slice = curr

            if len(best_slice) >= min_blocked:
                matched = [e for e, _ in best_slice]
                ports = sorted({int(e["destination_port"]) for e in matched if e.get("destination_port")})
                findings.append(
                    DetectionFinding(
                        fingerprint=f"{rule.code}:{src_ip}",
                        title=f"Conexiones sospechosas / sondeo de puertos sensibles desde {src_ip}",
                        description=(
                            f"El firewall bloqueó {len(matched)} intentos de conexión desde {src_ip} "
                            f"hacia puertos administrativos/sensibles: {', '.join(map(str, ports))}."
                        ),
                        category="suspicious_network",
                        severity=rule.severity,
                        detection_source="rule_engine",
                        classification_type="rule_detection",
                        confidence_score=0.84,
                        source_ip=src_ip,
                        rule_id=rule.id,
                        event_ids=[str(e["event_id"]) for e in matched],
                        explanation={
                            "rule_code": rule.code,
                            "rule_name": rule.name,
                            "trigger_reason": f"Se bloquearon {len(matched)} conexiones hacia puertos sensibles (umbral >= {min_blocked}).",
                            "targeted_ports": ports,
                            "window_minutes": window_minutes,
                        },
                        is_synthetic=any(e.get("is_synthetic") for e in matched),
                    )
                )
        return findings

    # ------------------------------------------------------------------
    # Correlación con Indicadores de Compromiso (Threat Intel)
    # ------------------------------------------------------------------
    def _eval_threat_intel(self, events: list[dict[str, Any]]) -> list[DetectionFinding]:
        matches = self.threat_intel.match_events_against_iocs(events)
        findings: list[DetectionFinding] = []
        for match in matches:
            ioc = match["ioc"]
            ev_ids = match["event_ids"]
            findings.append(
                DetectionFinding(
                    fingerprint=f"IOC:{ioc.ioc_type}:{ioc.value}:{match.get('source_ip') or 'global'}",
                    title=f"Coincidencia IOC ({ioc.ioc_type.upper()}): {ioc.value}",
                    description=(
                        f"Se observaron {len(ev_ids)} evento(s) coincidentes con el indicador '{ioc.value}' "
                        f"({ioc.category}, fuente: {ioc.source}). {ioc.description}"
                    ),
                    category="threat_intel_match",
                    severity=ioc.threat_level,
                    detection_source="threat_intel",
                    classification_type="rule_detection",
                    confidence_score=0.88,
                    source_ip=match.get("source_ip"),
                    username_target=match.get("username"),
                    rule_id=None,
                    event_ids=ev_ids,
                    explanation={
                        "ioc_type": ioc.ioc_type,
                        "ioc_value": ioc.value,
                        "ioc_source": ioc.source,
                        "ioc_category": ioc.category,
                        "matched_events": len(ev_ids),
                        "assessment_note": "Coincidencia con lista de inteligencia de amenazas; verificar contexto y alcance del activo afectado antes de confirmar compromiso.",
                    },
                    is_synthetic=match["is_synthetic"],
                )
            )
        return findings
