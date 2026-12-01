"""Pruebas E2E de la API FastAPI, Dashboard SOC y flujo del laboratorio sintético."""

from __future__ import annotations

from fastapi.testclient import TestClient

from tests.conftest import auth_headers


def test_full_soc_workflow_end_to_end(client: TestClient) -> None:
    # 1. Health check y Dashboard HTML servidos correctamente
    assert client.get("/api/v1/health").status_code == 200
    html = client.get("/")
    assert html.status_code == 200
    assert "SENTINEL" in html.text

    # 2. Autenticación como SOC Lead
    lead_h = auth_headers(client, "soclead", "SentinelLead!2026")
    analyst_h = auth_headers(client, "analyst", "SentinelAnalyst!2026")

    # 3. Cargar laboratorio sintético (eventos + reglas + Isolation Forest)
    lab_res = client.post("/api/v1/lab/load-synthetic?run_ml=true", headers=lead_h)
    assert lab_res.status_code == 200
    lab_data = lab_res.json()
    assert lab_data["total_events_ingested"] >= 150
    assert lab_data["rule_alerts_processed"] >= 5
    assert lab_data["ml_anomalies_detected"] >= 1

    # 4. Consultar métricas agregadas del Dashboard SOC
    dash = client.get("/api/v1/dashboard/summary", headers=lead_h)
    assert dash.status_code == 200
    summary = dash.json()
    assert summary["kpis"]["total_events"] >= 150
    assert summary["kpis"]["active_alerts"] >= 5
    assert summary["kpis"]["statistical_anomalies_active"] >= 1
    assert summary["kpis"]["confirmed_threats"] == 0  # Ninguna amenaza confirmada automáticamente
    assert len(summary["activity_by_hour"]) == 24

    # 5. Subir archivo de log válido y rechazar archivo malicioso (.exe)
    good_upload = client.post(
        "/api/v1/events/upload",
        headers=analyst_h,
        files={"file": ("extra_test.log", b"[SYNTHETIC_TEST_DATA] 2026-11-30T15:00:00Z srv1 sshd[99]: Accepted publickey for eva from 10.0.10.30 port 50111 ssh2\n", "text/plain")},
        data={"run_detection": "true", "is_synthetic": "true"},
    )
    assert good_upload.status_code == 200
    assert good_upload.json()["parsed_count"] == 1

    bad_upload = client.post(
        "/api/v1/events/upload",
        headers=analyst_h,
        files={"file": ("malware.exe", b"MZ\x90\x00not_a_log", "application/octet-stream")},
    )
    assert bad_upload.status_code == 400

    # 6. Triage: Analyst NO puede confirmar amenaza; SOC Lead SÍ puede y promueve a incidente
    alerts = client.get("/api/v1/alerts", headers=lead_h).json()
    target_alert = alerts[0]
    forbidden_confirm = client.patch(
        f"/api/v1/alerts/{target_alert['id']}/triage",
        headers=analyst_h,
        json={"status": "confirmed", "confirm_threat": True, "note": "Intento sin permiso"},
    )
    assert forbidden_confirm.status_code == 403

    confirmed = client.patch(
        f"/api/v1/alerts/{target_alert['id']}/triage",
        headers=lead_h,
        json={"status": "confirmed", "confirm_threat": True, "note": "Verificado por SOC Lead"},
    )
    assert confirmed.status_code == 200
    assert confirmed.json()["classification_type"] == "confirmed_threat"

    promoted = client.post(
        f"/api/v1/alerts/{target_alert['id']}/promote",
        headers=lead_h,
        json={"note": "Escalado a incidente formal"},
    )
    assert promoted.status_code == 200
    assert promoted.json()["incident_code"].startswith("INC-")

    # 7. Limpiar datos sintéticos del laboratorio
    cleared = client.delete("/api/v1/lab/clear-synthetic", headers=lead_h)
    assert cleared.status_code == 200
    assert cleared.json()["removed_synthetic_events"] >= 150
