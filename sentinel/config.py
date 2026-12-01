"""Configuración centralizada de SENTINEL mediante Pydantic Settings."""

from __future__ import annotations

from functools import lru_cache
from pathlib import Path
from typing import Literal

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Variables de entorno y valores por defecto seguros para desarrollo."""

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    app_name: str = "SENTINEL SIEM"
    app_version: str = "1.0.0"
    env: str = "development"
    log_level: str = "INFO"

    # Autenticación y sesiones
    jwt_secret: str = Field(
        default="sentinel-dev-only-secret-key-replace-in-production-32bytes",
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    jwt_expire_minutes: int = 480
    password_hash_iterations: int = 200_000

    # PostgreSQL (o SQLite para desarrollo/tests sin daemon externo)
    database_url: str = "sqlite:///./data/sentinel.db"

    # MongoDB (o store local compatible en memoria/archivo)
    mongodb_mode: Literal["mongodb", "file", "memory"] = "file"
    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db: str = "sentinel_events"
    local_store_path: str = "./data/event_store.json"

    # Seguridad y límites operativos
    rate_limit_requests: int = 180
    rate_limit_window_seconds: int = 60
    max_upload_mb: int = 5
    max_events_per_batch: int = 10_000
    cors_origins: str = "http://localhost:8000,http://127.0.0.1:8000"

    # Machine Learning
    ml_contamination: float = 0.15
    ml_min_events: int = 15

    # Rutas base
    base_dir: Path = Path(__file__).resolve().parent.parent

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    @property
    def max_upload_bytes(self) -> int:
        return self.max_upload_mb * 1024 * 1024


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
