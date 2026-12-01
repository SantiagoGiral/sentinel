"""Pipeline de Machine Learning para detección de anomalías, clustering y clasificación."""

from __future__ import annotations

import uuid
from datetime import datetime, timezone
from typing import Any

import numpy as np
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from sentinel.analytics.explainer import STATISTICAL_DISCLAIMER, classify_behavioral_pattern, explain_anomaly
from sentinel.analytics.feature_engineering import FEATURE_COLUMNS, build_entity_feature_frame
from sentinel.detection_engine.rules_engine import DetectionFinding


class MLSecurityAnalyzer:
    """Combina Isolation Forest, K-Means y clasificación explicable sobre eventos normalizados."""

    def __init__(self, *, contamination: float = 0.15, random_state: int = 42) -> None:
        self.contamination = min(0.45, max(0.02, contamination))
        self.random_state = random_state

    def analyze(self, events: list[dict[str, Any]], *, min_entities: int = 4) -> dict[str, Any]:
        """Ejecuta el pipeline completo de ML y retorna hallazgos + clusters + métricas."""
        run_id = f"ml-{uuid.uuid4().hex[:12]}"
        executed_at = datetime.now(timezone.utc).isoformat()

        feature_df, entity_events = build_entity_feature_frame(events)
        n_entities = len(feature_df)

        if n_entities < min_entities:
            return {
                "run_id": run_id,
                "executed_at": executed_at,
                "status": "insufficient_data",
                "message": (
                    f"Se requieren al menos {min_entities} entidades distintas para entrenar "
                    f"Isolation Forest de forma confiable (actualmente: {n_entities})."
                ),
                "total_events_analyzed": len(events),
                "entities_profiled": n_entities,
                "anomalies_detected": 0,
                "confirmation_policy": STATISTICAL_DISCLAIMER,
                "model_info": {
                    "anomaly_model": "IsolationForest",
                    "clustering_model": "KMeans",
                    "classifier_model": "BehavioralPatternClassifier",
                },
                "clusters": [],
                "findings": [],
                "entity_profiles": [],
            }

        X_raw = feature_df[FEATURE_COLUMNS].to_numpy(dtype=float)
        scaler = StandardScaler()
        X_scaled = scaler.fit_transform(X_raw)

        # 1. Detección de anomalías con Isolation Forest
        iso_forest = IsolationForest(
            n_estimators=150,
            contamination=self.contamination,
            random_state=self.random_state,
        )
        raw_preds = iso_forest.fit_predict(X_scaled)  # -1 anomalía, 1 normal
        decision_scores = iso_forest.decision_function(X_scaled)  # menor => más anómalo

        # 2. Agrupación de comportamientos con K-Means
        n_clusters = min(4, max(2, n_entities // 3))
        kmeans = KMeans(n_clusters=n_clusters, random_state=self.random_state, n_init=10)
        cluster_ids = kmeans.fit_predict(X_scaled)

        # Línea base estadística para explicabilidad
        baseline_means = feature_df[FEATURE_COLUMNS].mean()
        baseline_stds = feature_df[FEATURE_COLUMNS].std(ddof=0).replace(0, 1e-6)

        # Mapeo de puntajes a confianza estadística (0.45 - 0.92; nunca 1.0 como amenaza confirmada)
        score_min = float(np.min(decision_scores))
        score_max = float(np.max(decision_scores))
        score_span = max(1e-6, score_max - score_min)

        clusters_summary: list[dict[str, Any]] = []
        for cid in range(n_clusters):
            mask = cluster_ids == cid
            subset = feature_df.loc[mask]
            anom_in_cluster = int(np.sum(raw_preds[mask] == -1))
            avg_fail = round(float(subset["failed_auth_count"].mean()), 2)
            avg_ev = round(float(subset["event_count"].mean()), 2)
            avg_blk = round(float(subset["blocked_ratio"].mean()), 2)
            if anom_in_cluster > 0 and (avg_fail >= 3 or avg_blk >= 0.4):
                label = "Cluster atípico (alto riesgo estadístico)"
            elif avg_ev >= float(feature_df["event_count"].median()) * 2:
                label = "Cluster de alto volumen / ráfagas"
            else:
                label = "Cluster de línea base habitual"

            clusters_summary.append(
                {
                    "cluster_id": int(cid),
                    "label": label,
                    "entity_count": int(len(subset)),
                    "anomalies_in_cluster": anom_in_cluster,
                    "avg_event_count": avg_ev,
                    "avg_failed_auth": avg_fail,
                    "avg_blocked_ratio": avg_blk,
                    "sample_entities": subset["entity_key"].tolist()[:5],
                }
            )

        findings: list[dict[str, Any]] = []
        entity_profiles: list[dict[str, Any]] = []

        for idx, row in feature_df.iterrows():
            entity_key = str(row["entity_key"])
            score = float(decision_scores[idx])
            is_outlier = int(raw_preds[idx]) == -1
            cid = int(cluster_ids[idx])
            norm_risk = float((score_max - score) / score_span)  # 0 normal .. 1 más anómalo
            predicted_class, _ = classify_behavioral_pattern(row)

            profile = {
                "entity_key": entity_key,
                "cluster_id": cid,
                "is_anomaly": is_outlier,
                "anomaly_score": round(score, 4),
                "statistical_risk_index": round(norm_risk, 3),
                "predicted_class": predicted_class if is_outlier else "baseline_normal_behavior",
                "event_count": int(row["event_count"]),
                "failed_auth_count": int(row["failed_auth_count"]),
                "blocked_ratio": float(row["blocked_ratio"]),
                "off_hours_ratio": float(row["off_hours_ratio"]),
            }
            entity_profiles.append(profile)

            if is_outlier:
                explanation = explain_anomaly(
                    row,
                    baseline_means,
                    baseline_stds,
                    anomaly_score=score,
                    cluster_id=cid,
                )
                # Severidad de triage (nunca afirma confirmación)
                if norm_risk >= 0.8 and (row["failed_auth_count"] >= 5 or row["high_severity_ratio"] >= 0.4):
                    severity = "high"
                elif norm_risk >= 0.5:
                    severity = "medium"
                else:
                    severity = "low"

                confidence = round(min(0.89, 0.50 + norm_risk * 0.38), 2)
                findings.append(
                    {
                        "entity_key": entity_key,
                        "primary_username": row.get("primary_username"),
                        "anomaly_score": round(score, 4),
                        "statistical_risk_index": round(norm_risk, 3),
                        "confidence_score": confidence,
                        "severity": severity,
                        "cluster_id": cid,
                        "predicted_class": explanation["predicted_class"],
                        "classification_type": "statistical_anomaly",
                        "is_confirmed_threat": False,
                        "confirmation_disclaimer": STATISTICAL_DISCLAIMER,
                        "explanation": explanation,
                        "event_ids": entity_events.get(entity_key, []),
                        "is_synthetic": bool(row["is_synthetic"]),
                    }
                )

        findings.sort(key=lambda f: f["anomaly_score"])  # más negativo = más anómalo primero
        return {
            "run_id": run_id,
            "executed_at": executed_at,
            "status": "completed",
            "message": (
                f"Análisis ML completado sobre {len(events)} eventos ({n_entities} entidades). "
                f"Se identificaron {len(findings)} anomalía(s) estadística(s) para triage."
            ),
            "total_events_analyzed": len(events),
            "entities_profiled": n_entities,
            "anomalies_detected": len(findings),
            "confirmation_policy": STATISTICAL_DISCLAIMER,
            "model_info": {
                "anomaly_model": "IsolationForest(n_estimators=150)",
                "clustering_model": f"KMeans(n_clusters={n_clusters})",
                "classifier_model": "BehavioralPatternClassifier",
                "contamination": self.contamination,
                "features": FEATURE_COLUMNS,
            },
            "clusters": clusters_summary,
            "findings": findings,
            "entity_profiles": entity_profiles,
        }

    def to_detection_findings(self, report: dict[str, Any]) -> list[DetectionFinding]:
        """Convierte anomalías del reporte ML en ``DetectionFinding`` listos para el Alert Manager."""
        results: list[DetectionFinding] = []
        for item in report.get("findings", []):
            entity = item["entity_key"]
            exp = item["explanation"]
            results.append(
                DetectionFinding(
                    fingerprint=f"ML-ISOFOREST:{entity}:{item['predicted_class']}",
                    title=f"[Anomalía Estadística ML] Comportamiento atípico en {entity} ({item['predicted_class']})",
                    description=(
                        f"{exp['summary']} "
                        f"(Nota: anomalía estadística con score={item['anomaly_score']}; requiere triage del analista, "
                        "no constituye amenaza confirmada por sí sola)."
                    ),
                    category=f"ml_{item['predicted_class']}",
                    severity=item["severity"],
                    detection_source="ml_isolation_forest",
                    classification_type="statistical_anomaly",
                    confidence_score=float(item["confidence_score"]),
                    source_ip=entity if "." in entity else None,
                    username_target=item.get("primary_username"),
                    rule_id=None,
                    event_ids=list(item.get("event_ids", []))[:200],
                    explanation=exp,
                    is_synthetic=bool(item.get("is_synthetic", False)),
                )
            )
        return results
