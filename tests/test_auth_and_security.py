"""Pruebas de autenticación, sesiones revocables, RBAC, validación de archivos, rate-limit y auditoría."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sentinel.api.main import create_app
from sentinel.config import Settings
from sentinel.security.auth import hash_password, verify_password
from sentinel.security.file_validator import FileValidationError, validate_uploaded_log
from tests.conftest import auth_headers


def test_password_hashing_and_verification() -> None:
    hashed = hash_password("MiPasswordSeguro!2026", iterations=10_000)
    assert hashed.startswith("pbkdf2_sha256$")
    assert verify_password("MiPasswordSeguro!2026", hashed) is True
    assert verify_password("password_incorrecto", hashed) is False


def test_login_logout_revokes_session(client: TestClient) -> None:
    headers = auth_headers(client, "analyst", "SentinelAnalyst!2026")
    assert client.get("/api/v1/auth/me", headers=headers).status_code == 200

    # Logout revoca la sesión en BD
    logout_res = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_res.status_code == 200

    # El mismo JWT debe ser rechazado inmediatamente tras el logout
    after_res = client.get("/api/v1/auth/me", headers=headers)
    assert after_res.status_code == 401


def test_invalid_login_recorded_in_audit_log(client: TestClient) -> None:
    bad = client.post("/api/v1/auth/login", json={"username": "admin", "password": "wrong-password"})
    assert bad.status_code == 401

    admin_headers = auth_headers(client, "admin", "SentinelAdmin!2026")
    audits = client.get("/api/v1/audit-logs", headers=admin_headers)
    assert audits.status_code == 200
    actions = [(row["action"], row["status"]) for row in audits.json()]
    assert ("auth.login", "failure") in actions


def test_rbac_role_permissions_enforced(client: TestClient) -> None:
    viewer_h = auth_headers(client, "viewer", "SentinelViewer!2026")
    analyst_h = auth_headers(client, "analyst", "SentinelAnalyst!2026")
    lead_h = auth_headers(client, "soclead", "SentinelLead!2026")

    # Viewer puede leer dashboard pero no ingerir eventos ni leer auditoría
    assert client.get("/api/v1/dashboard/summary", headers=viewer_h).status_code == 200
    assert (
        client.post(
            "/api/v1/events/ingest",
            headers=viewer_h,
            json={"events": [{"message": "test"}]},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/audit-logs", headers=viewer_h).status_code == 403

    # Analyst puede leer reglas, pero NO modificarlas
    rules = client.get("/api/v1/rules", headers=analyst_h).json()
    rule_id = rules[0]["id"]
    assert client.patch(f"/api/v1/rules/{rule_id}", headers=analyst_h, json={"enabled": False}).status_code == 403

    # SOC Lead SÍ puede modificar reglas
    assert client.patch(f"/api/v1/rules/{rule_id}", headers=lead_h, json={"enabled": True}).status_code == 200


def test_file_validator_security_checks() -> None:
    name, text = validate_uploaded_log("synthetic_auth.log", b"Nov 30 03:00:00 host sshd: test\n")
    assert name == "synthetic_auth.log"
    assert "sshd" in text

    with pytest.raises(FileValidationError):
        validate_uploaded_log("../etc/passwd", b"root:x:0:0")

    with pytest.raises(FileValidationError):
        validate_uploaded_log("payload.exe", b"MZ\x90\x00binary")

    with pytest.raises(FileValidationError):
        validate_uploaded_log("binary.log", b"abc\x00def")

    with pytest.raises(FileValidationError):
        validate_uploaded_log("huge.log", b"a" * 2048, max_bytes=1024)

    with pytest.raises(FileValidationError):
        validate_uploaded_log("empty.log", b"")


def test_rate_limiter_blocks_excessive_requests() -> None:
    tight_settings = Settings(
        env="test",
        database_url="sqlite:///:memory:",
        mongodb_mode="memory",
        jwt_secret="test-secret-key-at-least-32-characters-long-sentinel",
        rate_limit_requests=3,
        rate_limit_window_seconds=60,
        password_hash_iterations=10_000,
    )
    app = create_app(tight_settings)
    with TestClient(app) as tc:
        assert tc.get("/api/v1/health").status_code == 200
        assert tc.get("/api/v1/health").status_code == 200
        assert tc.get("/api/v1/health").status_code == 200
        fourth = tc.get("/api/v1/health")
        assert fourth.status_code == 429
        assert "Retry-After" in fourth.headers
