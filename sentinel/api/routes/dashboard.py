"""Endpoints agregados para el Dashboard SOC (KPIs, actividad por hora, categorías y tendencias)."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from sentinel.api.dependencies import get_store, require_permission
from sentinel.database.models import Alert, Incident, SecurityRule, ThreatIOC, User
from sentinel.database.mongodb import EventDocumentStore
from sentinel.database.postgres import get_db

router = APIRouter(prefix="/dashboard", tags=["Dashboard SOC"])


def _extract_hour(ts_str: str | None) -> int | None:
    if not ts_str:
        return None
    try:
        dt = datetime.fromisoformat(str(ts_str).replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc).hour
    except Exception:
        return None


def _extract_day(ts_str: str | None) -> str:
    if not ts_str:
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")
    return str(ts_str)[:10]


@router.get("/summary")
def get_dashboard_summary(
    _: User = Depends(require_permission("dashboard:read")),
    db: Session = Depends(get_db),
    store: EventDocumentStore = Depends(get_store),
) -> dict:
    events = store.get_all_events(limit=10_000)
    alerts = db.query(Alert).all()
    incidents = db.query(Incident).all()
    active_rules = db.query(SecurityRule).filter(SecurityRule.enabled.is_(True)).count()
    active_iocs = db.query(ThreatIOC).filter(ThreatIOC.is_active.is_(True)).count()

    # KPIs principales
    active_alerts = [a for a in alerts if a.status in ("open", "triaging", "escalated")]
    critical_incidents = [
        i for i in incidents if i.severity == "critical" and i.status not in ("resolved", "false_positive")
    ]
    open_incidents = [i for i in incidents if i.status not in ("resolved", "false_positive")]
    statistical_anomalies = sum(1 for a in active_alerts if a.classification_type == "statistical_anomaly")
    confirmed_threats = sum(1 for a in alerts if a.classification_type == "confirmed_threat")
    false_positives = sum(1 for a in alerts if a.status == "false_positive")

    # Actividad por hora (00..23 UTC)
    hourly_total = {h: 0 for h in range(24)}
    hourly_high_crit = {h: 0 for h in range(24)}
    category_counts: Counter[str] = Counter()
    severity_counts: Counter[str] = Counter()
    source_ip_counts: Counter[str] = Counter()
    daily_events: Counter[str] = Counter()

    for ev in events:
        h = _extract_hour(ev.get("timestamp"))
        if h is not None:
            hourly_total[h] += 1
            if ev.get("severity") in ("high", "critical"):
                hourly_high_crit[h] += 1
        category_counts[str(ev.get("category") or "unknown")] += 1
        severity_counts[str(ev.get("severity") or "low")] += 1
        if ev.get("source_ip"):
            source_ip_counts[str(ev["source_ip"])] += 1
        daily_events[_extract_day(ev.get("timestamp"))] += 1

    # Tendencias de alertas por severidad y origen
    alert_severity = Counter(a.severity for a in alerts)
    alert_classification = Counter(a.classification_type for a in alerts)
    alert_by_category = Counter(a.category for a in alerts)

    latest_ml = store.get_latest_ml_analysis()

    return {
        "kpis": {
            "total_events": len(events),
            "active_alerts": len(active_alerts),
            "total_alerts": len(alerts),
            "critical_incidents": len(critical_incidents),
            "open_incidents": len(open_incidents),
            "statistical_anomalies_active": statistical_anomalies,
            "confirmed_threats": confirmed_threats,
            "false_positives": false_positives,
            "active_rules": active_rules,
            "active_iocs": active_iocs,
        },
        "activity_by_hour": [
            {
                "hour": f"{h:02d}:00",
                "total_events": hourly_total[h],
                "high_critical_events": hourly_high_crit[h],
            }
            for h in range(24)
        ],
        "events_by_category": [
            {"category": k, "count": v} for k, v in category_counts.most_common()
        ],
        "events_by_severity": {
            "low": severity_counts.get("low", 0),
            "medium": severity_counts.get("medium", 0),
            "high": severity_counts.get("high", 0),
            "critical": severity_counts.get("critical", 0),
        },
        "security_trends": {
            "alerts_by_severity": {
                "low": alert_severity.get("low", 0),
                "medium": alert_severity.get("medium", 0),
                "high": alert_severity.get("high", 0),
                "critical": alert_severity.get("critical", 0),
            },
            "alerts_by_classification": {
                "rule_detection": alert_classification.get("rule_detection", 0),
                "statistical_anomaly": alert_classification.get("statistical_anomaly", 0),
                "confirmed_threat": alert_classification.get("confirmed_threat", 0),
            },
            "alerts_by_category": [
                {"category": k, "count": v} for k, v in alert_by_category.most_common(8)
            ],
            "daily_event_volume": [
                {"date": day, "events": count} for day, count in sorted(daily_events.items())
            ],
        },
        "top_source_ips": [
            {"ip": ip, "events": count} for ip, count in source_ip_counts.most_common(8)
        ],
        "ml_status": {
            "has_run": latest_ml is not None,
            "run_id": latest_ml.get("run_id") if latest_ml else None,
            "executed_at": latest_ml.get("executed_at") if latest_ml else None,
            "anomalies_detected": latest_ml.get("anomalies_detected", 0) if latest_ml else 0,
        },
    }
