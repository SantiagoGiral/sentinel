"""Fixtures compartidas y entorno aislado en memoria para Pytest."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from sentinel.api.main import create_app
from sentinel.config import Settings
from sentinel.database.mongodb import EventDocumentStore
from sentinel.database.postgres import get_session_factory, init_db
from sentinel.database.seed import seed_initial_data


@pytest.fixture()
def test_settings() -> Settings:
    return Settings(
        env="test",
        database_url="sqlite:///:memory:",
        mongodb_mode="memory",
        jwt_secret="test-secret-key-at-least-32-characters-long-sentinel",
        rate_limit_requests=1000,
        rate_limit_window_seconds=60,
        password_hash_iterations=10_000,  # más rápido en tests unitarios
    )


@pytest.fixture()
def db_session(test_settings: Settings):
    init_db(test_settings)
    factory = get_session_factory()
    db = factory()
    seed_initial_data(db)
    try:
        yield db
    finally:
        db.close()


@pytest.fixture()
def event_store() -> EventDocumentStore:
    return EventDocumentStore(mode="memory")


@pytest.fixture()
def client(test_settings: Settings):
    app = create_app(test_settings)
    with TestClient(app) as tc:
        yield tc


def auth_headers(client: TestClient, username: str, password: str) -> dict[str, str]:
    resp = client.post("/api/v1/auth/login", json={"username": username, "password": password})
    assert resp.status_code == 200, f"Login fallido para {username}: {resp.text}"
    token = resp.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
