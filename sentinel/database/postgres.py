"""Gestión de conexiones SQLAlchemy para PostgreSQL y SQLite."""

from __future__ import annotations

from collections.abc import Generator
from pathlib import Path

from sqlalchemy import Engine, create_engine
from sqlalchemy.orm import Session, sessionmaker
from sqlalchemy.pool import StaticPool

from sentinel.config import Settings, get_settings
from sentinel.database.models import Base

_engine: Engine | None = None
_SessionLocal: sessionmaker[Session] | None = None


def build_engine(database_url: str) -> Engine:
    """Crea un engine SQLAlchemy compatible con PostgreSQL y SQLite."""
    if database_url.startswith("sqlite"):
        if database_url != "sqlite:///:memory:":
            db_file = database_url.replace("sqlite:///", "", 1)
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)
            return create_engine(
                database_url,
                connect_args={"check_same_thread": False},
                future=True,
            )
        return create_engine(
            database_url,
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
            future=True,
        )

    return create_engine(
        database_url,
        pool_pre_ping=True,
        pool_size=10,
        max_overflow=20,
        future=True,
    )


def configure_database(settings: Settings | None = None) -> tuple[Engine, sessionmaker[Session]]:
    """Inicializa el engine global y factory de sesiones."""
    global _engine, _SessionLocal
    cfg = settings or get_settings()
    _engine = build_engine(cfg.database_url)
    _SessionLocal = sessionmaker(bind=_engine, autocommit=False, autoflush=False, expire_on_commit=False)
    return _engine, _SessionLocal


def get_engine() -> Engine:
    if _engine is None:
        configure_database()
    assert _engine is not None
    return _engine


def get_session_factory() -> sessionmaker[Session]:
    if _SessionLocal is None:
        configure_database()
    assert _SessionLocal is not None
    return _SessionLocal


def init_db(settings: Settings | None = None) -> None:
    """Crea las tablas relacionales si aún no existen."""
    engine, _ = configure_database(settings)
    Base.metadata.create_all(bind=engine)


def get_db() -> Generator[Session, None, None]:
    """Dependencia FastAPI que provee una sesión de base de datos por request."""
    session_factory = get_session_factory()
    db = session_factory()
    try:
        yield db
    finally:
        db.close()
