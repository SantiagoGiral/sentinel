"""Pruebas del motor IA/ML (Isolation Forest, K-Means, explicabilidad y rigor analítico)."""

from __future__ import annotations

from sqlalchemy.orm import Session

from lab.generator import build_synthetic_raw_bundle
from sentinel.alert_manager.manager import AlertManager
from sentinel.analytics.anomaly_detector import MLSecurityAnalyzer
from sentinel.collectors.file_collector import FileCollector
from sentinel.database.mongodb import EventDocumentStore


def test_ml_isolation_forest_detects_anomalies_with_explanations_and_never_auto_confirms(
    db_session: Session,
    event_store: EventDocumentStore,
) -> None:
    collector = FileCollector(event_store)
    for filename, raw_bytes in build_synthetic_raw_bundle():
        collector.ingest_bytes(filename, raw_bytes, force_synthetic=True)

    events = event_store.get_all_events(limit=5000)
    analyzer = MLSecurityAnalyzer(contamination=0.18, random_state=42)
    report = analyzer.analyze(events)

    assert report["status"] == "completed"
    assert report["entities_profiled"] >= 10
    assert report["anomalies_detected"] >= 2
    assert len(report["clusters"]) >= 2

    anomalous_entities = {f["entity_key"] for f in report["findings"]}
    # Al menos una de las IPs anómalas principales del escenario debe ser aislada
    assert anomalous_entities & {"198.51.100.42", "192.0.2.99", "198.51.100.120", "203.0.113.77"}

    for finding in report["findings"]:
        # Requisito estricto: anomalía estadística != amenaza confirmada
        assert finding["classification_type"] == "statistical_anomaly"
        assert finding["is_confirmed_threat"] is False
        assert "NO confirma" in finding["confirmation_disclaimer"]

        exp = finding["explanation"]
        assert exp["summary"]
        assert isinstance(exp["top_contributing_features"], list)
        assert len(exp["top_contributing_features"]) >= 1
        assert "z_score" in exp["top_contributing_features"][0]

    # Al pasar por el AlertManager, las alertas ML deben persistirse como statistical_anomaly
    det_findings = analyzer.to_detection_findings(report)
    alerts = AlertManager(db_session).process_findings(det_findings)
    assert len(alerts) == len(det_findings)
    for alert in alerts:
        assert alert.classification_type == "statistical_anomaly"
        assert alert.status == "open"
        assert alert.detection_source == "ml_isolation_forest"
