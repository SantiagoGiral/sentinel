"""Módulo de Inteligencia de Amenazas: análisis de IP, listas IOC y patrones sospechosos."""

from __future__ import annotations

import ipaddress
from collections import Counter
from typing import Any

from sqlalchemy.orm import Session

from sentinel.database.models import ThreatIOC
from sentinel.database.mongodb import EventDocumentStore

# Rangos reservados RFC 5737 usados en el laboratorio sintético
TEST_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
]


def classify_ip_network(ip_str: str) -> dict[str, Any]:
    """Clasifica una dirección IPv4/IPv6 de forma local y determinista (sin tráfico externo)."""
    try:
        addr = ipaddress.ip_address(ip_str.strip())
    except ValueError:
        return {"valid": False, "ip": ip_str, "scope": "invalid"}

    is_test_net = any(addr in net for net in TEST_NETS) if addr.version == 4 else False
    if is_test_net:
        scope = "rfc5737_synthetic_test"
    elif addr.is_loopback:
        scope = "loopback"
    elif addr.is_private:
        scope = "private_rfc1918"
    elif addr.is_multicast or addr.is_reserved:
        scope = "reserved"
    else:
        scope = "public_external"

    return {
        "valid": True,
        "ip": str(addr),
        "version": addr.version,
        "scope": scope,
        "is_private": addr.is_private,
        "is_synthetic_test_range": is_test_net,
    }


class ThreatIntelEngine:
    """Evalúa direcciones IP y eventos contra listas de Indicadores de Compromiso (IOCs)."""

    def __init__(self, db: Session, store: EventDocumentStore | None = None) -> None:
        self.db = db
        self.store = store

    def get_active_iocs(self) -> list[ThreatIOC]:
        return self.db.query(ThreatIOC).filter(ThreatIOC.is_active.is_(True)).all()

    def analyze_ip(self, ip_address: str) -> dict[str, Any]:
        """Realiza un perfil completo de reputación, red y actividad observada para una IP."""
        net_info = classify_ip_network(ip_address)
        if not net_info["valid"]:
            return {
                "ip": ip_address,
                "valid": False,
                "risk_score": 0,
                "risk_level": "unknown",
                "summary": "Dirección IP con formato inválido.",
            }

        ioc_matches = (
            self.db.query(ThreatIOC)
            .filter(ThreatIOC.is_active.is_(True), ThreatIOC.ioc_type == "ip", ThreatIOC.value == ip_address)
            .all()
        )

        observed_events: list[dict[str, Any]] = []
        if self.store is not None:
            observed_events = self.store.query_events(source_ip=ip_address, limit=1000)

        total_events = len(observed_events)
        failed_auth = sum(1 for e in observed_events if e.get("action") == "login_failed")
        blocked_conn = sum(1 for e in observed_events if e.get("outcome") == "blocked")
        high_crit = sum(1 for e in observed_events if e.get("severity") in ("high", "critical"))
        categories = dict(Counter(e.get("category", "unknown") for e in observed_events))
        targeted_users = sorted({str(e["username"]) for e in observed_events if e.get("username")})
        dst_ports = sorted({int(e["destination_port"]) for e in observed_events if e.get("destination_port")})

        # Cálculo de puntaje de riesgo transparente (0 - 100)
        risk_score = 0
        reasons: list[str] = []

        if ioc_matches:
            lvl_bonus = {"low": 25, "medium": 45, "high": 65, "critical": 80}
            top_bonus = max(lvl_bonus.get(m.threat_level, 50) for m in ioc_matches)
            risk_score += top_bonus
            reasons.append(f"Coincidencia directa con {len(ioc_matches)} indicador(es) IOC activo(s).")

        if failed_auth >= 5:
            risk_score += 25
            reasons.append(f"Se registraron {failed_auth} intentos fallidos de autenticación.")
        elif failed_auth > 0:
            risk_score += 8
            reasons.append(f"Se registraron {failed_auth} intentos fallidos aislados.")

        if blocked_conn >= 3:
            risk_score += 20
            reasons.append(f"Múltiples conexiones bloqueadas por firewall ({blocked_conn}).")

        if high_crit >= 2:
            risk_score += 15
            reasons.append(f"Eventos de alta/crítica severidad asociados ({high_crit}).")

        if len(dst_ports) >= 5:
            risk_score += 15
            reasons.append(f"Acceso/intento hacia {len(dst_ports)} puertos destino distintos (posible reconocimiento).")

        risk_score = min(100, risk_score)
        if risk_score >= 75:
            risk_level = "critical"
        elif risk_score >= 50:
            risk_level = "high"
        elif risk_score >= 25:
            risk_level = "medium"
        else:
            risk_level = "low"

        if not reasons:
            reasons.append("Sin coincidencias IOC ni comportamiento malicioso observado en los registros actuales.")

        return {
            "ip": ip_address,
            "valid": True,
            "network": net_info,
            "risk_score": risk_score,
            "risk_level": risk_level,
            "ioc_matches": [
                {
                    "id": m.id,
                    "ioc_type": m.ioc_type,
                    "value": m.value,
                    "threat_level": m.threat_level,
                    "category": m.category,
                    "source": m.source,
                    "description": m.description,
                    "is_synthetic": m.is_synthetic,
                }
                for m in ioc_matches
            ],
            "telemetry": {
                "total_events": total_events,
                "failed_auth_count": failed_auth,
                "blocked_connections": blocked_conn,
                "high_critical_events": high_crit,
                "categories": categories,
                "targeted_users": targeted_users[:20],
                "destination_ports": dst_ports[:30],
            },
            "reasons": reasons,
        }

    def match_events_against_iocs(self, events: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Cruza un lote de eventos normalizados contra todos los IOCs activos."""
        iocs = self.get_active_iocs()
        if not iocs or not events:
            return []

        ip_iocs = {ioc.value: ioc for ioc in iocs if ioc.ioc_type == "ip"}
        text_iocs = [ioc for ioc in iocs if ioc.ioc_type in ("domain", "pattern", "hash")]

        grouped: dict[tuple[int, str], dict[str, Any]] = {}

        for ev in events:
            ev_id = str(ev.get("event_id", ""))
            src_ip = ev.get("source_ip")
            dst_ip = ev.get("destination_ip")
            msg_lower = str(ev.get("message") or "").lower()

            # Coincidencia por IP
            for candidate_ip in (src_ip, dst_ip):
                if candidate_ip and candidate_ip in ip_iocs:
                    ioc = ip_iocs[candidate_ip]
                    key = (ioc.id, candidate_ip)
                    if key not in grouped:
                        grouped[key] = {
                            "ioc": ioc,
                            "matched_value": candidate_ip,
                            "source_ip": src_ip or candidate_ip,
                            "username": ev.get("username"),
                            "event_ids": [],
                            "is_synthetic": bool(ev.get("is_synthetic") or ioc.is_synthetic),
                        }
                    grouped[key]["event_ids"].append(ev_id)

            # Coincidencia por dominio, hash o patrón textual
            for ioc in text_iocs:
                needle = ioc.value.lower()
                if needle and needle in msg_lower:
                    key = (ioc.id, str(src_ip or ev.get("host") or "unknown"))
                    if key not in grouped:
                        grouped[key] = {
                            "ioc": ioc,
                            "matched_value": ioc.value,
                            "source_ip": src_ip,
                            "username": ev.get("username"),
                            "event_ids": [],
                            "is_synthetic": bool(ev.get("is_synthetic") or ioc.is_synthetic),
                        }
                    grouped[key]["event_ids"].append(ev_id)

        return list(grouped.values())
