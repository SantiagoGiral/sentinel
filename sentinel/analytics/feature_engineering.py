"""Ingeniería de características con Pandas para perfiles de comportamiento en el SOC."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

FEATURE_COLUMNS = [
    "event_count",
    "failed_auth_count",
    "failure_ratio",
    "blocked_ratio",
    "unique_users",
    "unique_dst_ports",
    "unique_hosts",
    "off_hours_ratio",
    "high_severity_ratio",
    "events_per_minute",
]

FEATURE_LABELS_ES = {
    "event_count": "Volumen total de eventos",
    "failed_auth_count": "Intentos de autenticación fallidos",
    "failure_ratio": "Proporción de eventos fallidos",
    "blocked_ratio": "Proporción de conexiones bloqueadas",
    "unique_users": "Usuarios distintos contactados",
    "unique_dst_ports": "Puertos destino distintos",
    "unique_hosts": "Hosts distintos impactados",
    "off_hours_ratio": "Actividad en horario inusual (00:00-05:59 UTC)",
    "high_severity_ratio": "Proporción de eventos de alta/crítica severidad",
    "events_per_minute": "Intensidad de ráfaga (eventos/minuto)",
}


def build_entity_feature_frame(events: list[dict[str, Any]]) -> tuple[pd.DataFrame, dict[str, list[str]]]:
    """Construye una matriz de características por entidad (IP origen o host) usando Pandas.

    Retorna ``(dataframe_features, mapa_entidad_a_event_ids)``.
    """
    if not events:
        return pd.DataFrame(columns=["entity_key", *FEATURE_COLUMNS, "is_synthetic"]), {}

    df = pd.DataFrame(events)
    df["entity_key"] = df.get("source_ip", pd.Series(index=df.index, dtype=object)).fillna(
        df.get("host", pd.Series("unknown-host", index=df.index))
    )
    df["entity_key"] = df["entity_key"].astype(str)

    ts = pd.to_datetime(df.get("timestamp"), utc=True, errors="coerce")
    df["_ts"] = ts.fillna(pd.Timestamp.now(tz="UTC"))
    df["_hour"] = df["_ts"].dt.hour
    df["_is_failed_auth"] = (
        (df.get("action", "") == "login_failed")
        | ((df.get("category", "") == "authentication") & (df.get("outcome", "") == "failure"))
    ).astype(int)
    df["_is_failure"] = (df.get("outcome", "") == "failure").astype(int)
    df["_is_blocked"] = (df.get("outcome", "") == "blocked").astype(int)
    df["_is_off_hours"] = ((df["_hour"] >= 0) & (df["_hour"] <= 5)).astype(int)
    df["_is_high_sev"] = df.get("severity", "low").isin(["high", "critical"]).astype(int)
    df["_is_synthetic"] = df.get("is_synthetic", False).fillna(False).astype(bool)

    rows: list[dict[str, Any]] = []
    entity_events: dict[str, list[str]] = {}

    for entity_key, grp in df.groupby("entity_key", sort=True):
        count = int(len(grp))
        span_seconds = max(60.0, float((grp["_ts"].max() - grp["_ts"].min()).total_seconds()))
        events_per_min = round(count / (span_seconds / 60.0), 3)

        unique_users = int(grp["username"].dropna().nunique()) if "username" in grp else 0
        unique_ports = int(grp["destination_port"].dropna().nunique()) if "destination_port" in grp else 0
        unique_hosts = int(grp["host"].dropna().nunique()) if "host" in grp else 0

        rows.append(
            {
                "entity_key": str(entity_key),
                "event_count": float(count),
                "failed_auth_count": float(grp["_is_failed_auth"].sum()),
                "failure_ratio": round(float(grp["_is_failure"].mean()), 4),
                "blocked_ratio": round(float(grp["_is_blocked"].mean()), 4),
                "unique_users": float(unique_users),
                "unique_dst_ports": float(unique_ports),
                "unique_hosts": float(unique_hosts),
                "off_hours_ratio": round(float(grp["_is_off_hours"].mean()), 4),
                "high_severity_ratio": round(float(grp["_is_high_sev"].mean()), 4),
                "events_per_minute": float(events_per_min),
                "is_synthetic": bool(grp["_is_synthetic"].any()),
                "primary_username": (
                    str(grp["username"].dropna().mode().iloc[0])
                    if "username" in grp and not grp["username"].dropna().empty
                    else None
                ),
            }
        )
        entity_events[str(entity_key)] = [str(eid) for eid in grp.get("event_id", pd.Series(dtype=str)).dropna().tolist()]

    result_df = pd.DataFrame(rows)
    for col in FEATURE_COLUMNS:
        result_df[col] = result_df[col].replace([np.inf, -np.inf], 0.0).fillna(0.0)
    return result_df, entity_events
