"""Explicabilidad de anomalías ML y diferenciación formal respecto a amenazas confirmadas."""

from __future__ import annotations

from typing import Any

import numpy as np
import pandas as pd

from sentinel.analytics.feature_engineering import FEATURE_COLUMNS, FEATURE_LABELS_ES

STATISTICAL_DISCLAIMER = (
    "Esta alerta corresponde a una ANOMALÍA ESTADÍSTICA detectada por el modelo Isolation Forest "
    "(desviación respecto a la línea base observada). Por sí sola NO confirma un ataque ni un "
    "compromiso real; requiere correlación con reglas deterministas, IOCs o validación de un analista SOC."
)


def classify_behavioral_pattern(row: pd.Series) -> tuple[str, str]:
    """Clasifica el perfil de comportamiento en una categoría operativa entendible para el SOC."""
    if row["failed_auth_count"] >= 4 or (row["failure_ratio"] >= 0.6 and row["failed_auth_count"] >= 2):
        return (
            "credential_attack_pattern",
            "Patrón atípico de fallos repetitivos de autenticación (posible fuerza bruta o error de credenciales).",
        )
    if row["blocked_ratio"] >= 0.5 and row["unique_dst_ports"] >= 3:
        return (
            "network_reconnaissance_pattern",
            "Patrón atípico de conexiones bloqueadas hacia múltiples puertos destino (posible sondeo de red).",
        )
    if row["high_severity_ratio"] >= 0.4:
        return (
            "high_severity_deviation",
            "Concentración inusual de eventos de severidad alta o crítica respecto a otras entidades.",
        )
    if row["off_hours_ratio"] >= 0.5:
        return (
            "off_hours_behavior_deviation",
            "Actividad concentrada en horarios fuera de la ventana laboral estándar.",
        )
    if row["events_per_minute"] >= 5.0 or row["event_count"] >= 20:
        return (
            "volume_burst_anomaly",
            "Ráfaga volumétrica o tasa de eventos significativamente superior a la línea base.",
        )
    return (
        "general_statistical_outlier",
        "Combinación multivariada de métricas alejada del comportamiento promedio del entorno.",
    )


def explain_anomaly(
    row: pd.Series,
    baseline_means: pd.Series,
    baseline_stds: pd.Series,
    *,
    anomaly_score: float,
    cluster_id: int,
    top_k: int = 4,
) -> dict[str, Any]:
    """Genera una explicación cuantitativa y narrativa del porqué el modelo marcó la entidad."""
    contributions: list[dict[str, Any]] = []

    for col in FEATURE_COLUMNS:
        val = float(row[col])
        mean = float(baseline_means[col])
        std = float(baseline_stds[col])

        if std > 1e-6:
            z_score = (val - mean) / std
        else:
            z_score = 0.0 if abs(val - mean) < 1e-6 else np.sign(val - mean) * 2.5

        if abs(z_score) >= 0.75 and val > 0:
            direction = "por encima" if z_score > 0 else "por debajo"
            contributions.append(
                {
                    "feature": col,
                    "label": FEATURE_LABELS_ES.get(col, col),
                    "observed_value": round(val, 3),
                    "baseline_mean": round(mean, 3),
                    "z_score": round(float(z_score), 2),
                    "reason": (
                        f"{FEATURE_LABELS_ES.get(col, col)}={round(val, 2)} está "
                        f"{abs(round(float(z_score), 1))}σ {direction} de la media base ({round(mean, 2)})."
                    ),
                }
            )

    contributions.sort(key=lambda item: abs(item["z_score"]), reverse=True)
    top_features = contributions[:top_k]

    predicted_class, class_summary = classify_behavioral_pattern(row)

    if top_features:
        summary_factors = "; ".join(f["reason"] for f in top_features[:2])
    else:
        summary_factors = "Desviación multivariada detectada en la combinación conjunta de métricas."

    return {
        "classification_type": "statistical_anomaly",
        "is_confirmed_threat": False,
        "confirmation_disclaimer": STATISTICAL_DISCLAIMER,
        "predicted_class": predicted_class,
        "pattern_summary": class_summary,
        "anomaly_score": round(float(anomaly_score), 4),
        "cluster_id": int(cluster_id),
        "summary": f"{class_summary} Factores principales: {summary_factors}",
        "top_contributing_features": top_features,
    }
