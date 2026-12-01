"""Datos semilla iniciales: usuarios demo RBAC, reglas configurables e IOCs de laboratorio."""

from __future__ import annotations

from sqlalchemy.orm import Session

from sentinel.database.models import SecurityRule, ThreatIOC, User
from sentinel.security.auth import hash_password

DEFAULT_USERS = [
    ("admin", "admin@sentinel.local", "SOC Administrator", "SentinelAdmin!2026", "admin"),
    ("soclead", "lead@sentinel.local", "Elena Vargas (SOC Lead)", "SentinelLead!2026", "soc_lead"),
    ("analyst", "analyst@sentinel.local", "Carlos Méndez (SOC Analyst)", "SentinelAnalyst!2026", "analyst"),
    ("viewer", "viewer@sentinel.local", "Auditor ReadOnly", "SentinelViewer!2026", "viewer"),
]

DEFAULT_RULES = [
    {
        "code": "RULE-BRUTE-FORCE-001",
        "name": "Fuerza bruta / Intentos fallidos repetitivos",
        "description": "Detecta más de N intentos de autenticación fallidos desde la misma IP origen dentro de una ventana temporal configurable.",
        "rule_type": "failed_login_threshold",
        "severity": "high",
        "enabled": True,
        "parameters": {
            "threshold": 5,
            "window_minutes": 15,
            "group_by": "source_ip",
        },
    },
    {
        "code": "RULE-MULTI-IP-002",
        "name": "Múltiples accesos desde diferentes IP",
        "description": "Detecta un mismo usuario autenticándose desde múltiples direcciones IP distintas en una ventana corta (posible compromiso o cuenta compartida).",
        "rule_type": "multi_ip_user",
        "severity": "high",
        "enabled": True,
        "parameters": {
            "distinct_ip_threshold": 3,
            "window_minutes": 60,
            "include_failed": False,
        },
    },
    {
        "code": "RULE-OFFHOURS-003",
        "name": "Actividad en horarios inusuales",
        "description": "Detecta autenticaciones exitosas o acciones administrativas fuera del horario laboral estándar configurado.",
        "rule_type": "unusual_hours",
        "severity": "medium",
        "enabled": True,
        "parameters": {
            "start_hour": 0,
            "end_hour": 5,
            "min_events": 1,
            "monitored_categories": ["authentication", "privilege_escalation", "system"],
            "ignored_users": ["backup-svc", "cron-daemon"],
        },
    },
    {
        "code": "RULE-HIGH-CRIT-BURST-004",
        "name": "Eventos repetitivos de alta criticidad",
        "description": "Detecta ráfagas repetitivas de eventos clasificados como high o critical desde una misma fuente o host.",
        "rule_type": "high_criticality_burst",
        "severity": "critical",
        "enabled": True,
        "parameters": {
            "threshold": 3,
            "window_minutes": 30,
            "severities": ["high", "critical"],
        },
    },
    {
        "code": "RULE-SUSPICIOUS-CONN-005",
        "name": "Conexiones sospechosas y puertos sensibles",
        "description": "Detecta múltiples conexiones bloqueadas o intentos hacia puertos sensibles/administrativos (ej. 23, 445, 3389, 4444, 5900).",
        "rule_type": "suspicious_connection",
        "severity": "high",
        "enabled": True,
        "parameters": {
            "sensitive_ports": [23, 135, 139, 445, 1433, 3389, 4444, 5900, 6379],
            "min_blocked_connections": 3,
            "window_minutes": 30,
        },
    },
]

# Todas las IPs usadas corresponden a rangos reservados RFC 5737 (TEST-NET-1/2/3) para datos de prueba seguros
DEFAULT_IOCS = [
    {
        "ioc_type": "ip",
        "value": "198.51.100.42",
        "threat_level": "critical",
        "category": "brute_force_source",
        "source": "SENTINEL_SYNTHETIC_FEED",
        "description": "[SYNTHETIC_TEST_DATA] IP de laboratorio RFC 5737 asociada a simulación de fuerza bruta SSH.",
        "is_synthetic": True,
    },
    {
        "ioc_type": "ip",
        "value": "203.0.113.77",
        "threat_level": "high",
        "category": "c2_suspicious_endpoint",
        "source": "SENTINEL_SYNTHETIC_FEED",
        "description": "[SYNTHETIC_TEST_DATA] IP de laboratorio RFC 5737 simulando nodo de comando y control.",
        "is_synthetic": True,
    },
    {
        "ioc_type": "ip",
        "value": "192.0.2.99",
        "threat_level": "high",
        "category": "port_scanner",
        "source": "SENTINEL_SYNTHETIC_FEED",
        "description": "[SYNTHETIC_TEST_DATA] IP de laboratorio RFC 5737 asociada a escaneo de puertos administrativos.",
        "is_synthetic": True,
    },
    {
        "ioc_type": "pattern",
        "value": "powershell -enc",
        "threat_level": "high",
        "category": "suspicious_execution",
        "source": "SENTINEL_BUILTIN_PATTERNS",
        "description": "Patrón de ejecución ofuscada comúnmente investigado en entornos Windows autorizados.",
        "is_synthetic": False,
    },
    {
        "ioc_type": "pattern",
        "value": "/etc/shadow",
        "threat_level": "critical",
        "category": "credential_file_access",
        "source": "SENTINEL_BUILTIN_PATTERNS",
        "description": "Referencia a archivo sensible de credenciales Unix en registros del sistema.",
        "is_synthetic": False,
    },
    {
        "ioc_type": "domain",
        "value": "malicious-beacon.test.invalid",
        "threat_level": "high",
        "category": "malicious_domain",
        "source": "SENTINEL_SYNTHETIC_FEED",
        "description": "[SYNTHETIC_TEST_DATA] Dominio reservado RFC 2606 para pruebas seguras de detección DNS/HTTP.",
        "is_synthetic": True,
    },
]


def seed_initial_data(db: Session) -> dict[str, int]:
    """Inserta usuarios, reglas e IOCs iniciales de forma idempotente."""
    created = {"users": 0, "rules": 0, "iocs": 0}

    for username, email, full_name, password, role in DEFAULT_USERS:
        exists = db.query(User).filter(User.username == username).first()
        if not exists:
            db.add(
                User(
                    username=username,
                    email=email,
                    full_name=full_name,
                    password_hash=hash_password(password),
                    role=role,
                    is_active=True,
                )
            )
            created["users"] += 1

    for rule_cfg in DEFAULT_RULES:
        exists = db.query(SecurityRule).filter(SecurityRule.code == rule_cfg["code"]).first()
        if not exists:
            db.add(SecurityRule(**rule_cfg))
            created["rules"] += 1

    for ioc_cfg in DEFAULT_IOCS:
        exists = db.query(ThreatIOC).filter(ThreatIOC.value == ioc_cfg["value"]).first()
        if not exists:
            db.add(ThreatIOC(**ioc_cfg))
            created["iocs"] += 1

    db.commit()
    return created
