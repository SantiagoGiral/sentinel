"""Almacén documental para logs crudos, eventos normalizados y análisis ML.

Soporta tres modos de operación:
- ``mongodb``: Conexión real a MongoDB vía PyMongo (usado en Docker Compose / producción).
- ``file``: Persistencia local en JSON para desarrollo rápido sin daemon externo.
- ``memory``: Almacén en memoria aislado para pruebas automatizadas (Pytest).
"""

from __future__ import annotations

import json
import logging
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from sentinel.config import Settings, get_settings

logger = logging.getLogger(__name__)


class EventDocumentStore:
    """Interfaz unificada sobre MongoDB o almacenamiento local compatible."""

    def __init__(
        self,
        mode: str = "memory",
        mongodb_uri: str = "mongodb://localhost:27017",
        mongodb_db: str = "sentinel_events",
        local_store_path: str | None = None,
    ) -> None:
        self.mode = mode
        self.mongodb_uri = mongodb_uri
        self.mongodb_db = mongodb_db
        self.local_store_path = Path(local_store_path) if local_store_path else None
        self._lock = threading.RLock()

        self._mongo_client: Any = None
        self._mongo_db: Any = None

        self._raw_logs: list[dict[str, Any]] = []
        self._normalized_events: list[dict[str, Any]] = []
        self._ml_analyses: list[dict[str, Any]] = []

        if self.mode == "mongodb":
            self._init_mongodb()
        elif self.mode == "file":
            self._load_local_file()

    def _init_mongodb(self) -> None:
        try:
            from pymongo import ASCENDING, DESCENDING, MongoClient

            self._mongo_client = MongoClient(self.mongodb_uri, serverSelectionTimeoutMS=4000)
            self._mongo_client.admin.command("ping")
            self._mongo_db = self._mongo_client[self.mongodb_db]
            self._mongo_db["normalized_events"].create_index([("timestamp", DESCENDING)])
            self._mongo_db["normalized_events"].create_index([("source_ip", ASCENDING)])
            self._mongo_db["normalized_events"].create_index([("category", ASCENDING)])
            self._mongo_db["normalized_events"].create_index([("event_id", ASCENDING)], unique=True)
            self._mongo_db["raw_logs"].create_index([("event_id", ASCENDING)])
            self._mongo_db["ml_analyses"].create_index([("executed_at", DESCENDING)])
            logger.info("MongoDB conectado correctamente en %s/%s", self.mongodb_uri, self.mongodb_db)
        except Exception as exc:
            logger.warning(
                "No se pudo conectar a MongoDB (%s); cambiando a almacenamiento local en archivo/memoria.",
                exc,
            )
            self.mode = "file" if self.local_store_path else "memory"
            if self.mode == "file":
                self._load_local_file()

    def _load_local_file(self) -> None:
        if not self.local_store_path or not self.local_store_path.exists():
            return
        try:
            data = json.loads(self.local_store_path.read_text(encoding="utf-8"))
            self._raw_logs = data.get("raw_logs", [])
            self._normalized_events = data.get("normalized_events", [])
            self._ml_analyses = data.get("ml_analyses", [])
        except Exception as exc:
            logger.error("Error leyendo almacenamiento local de eventos: %s", exc)

    def _persist_local_file(self) -> None:
        if self.mode != "file" or not self.local_store_path:
            return
        self.local_store_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "raw_logs": self._raw_logs[-25_000:],
            "normalized_events": self._normalized_events[-25_000:],
            "ml_analyses": self._ml_analyses[-200:],
        }
        tmp_path = self.local_store_path.with_suffix(".tmp")
        tmp_path.write_text(json.dumps(payload, ensure_ascii=False, default=str), encoding="utf-8")
        tmp_path.replace(self.local_store_path)

    # ------------------------------------------------------------------
    # Inserción de logs y eventos
    # ------------------------------------------------------------------
    def insert_raw_logs(self, docs: list[dict[str, Any]]) -> int:
        if not docs:
            return 0
        if self.mode == "mongodb" and self._mongo_db is not None:
            res = self._mongo_db["raw_logs"].insert_many([dict(d) for d in docs])
            return len(res.inserted_ids)

        with self._lock:
            self._raw_logs.extend(dict(d) for d in docs)
            self._persist_local_file()
            return len(docs)

    def insert_events(self, events: list[dict[str, Any]]) -> int:
        if not events:
            return 0
        if self.mode == "mongodb" and self._mongo_db is not None:
            res = self._mongo_db["normalized_events"].insert_many([dict(e) for e in events])
            return len(res.inserted_ids)

        with self._lock:
            self._normalized_events.extend(dict(e) for e in events)
            self._persist_local_file()
            return len(events)

    # ------------------------------------------------------------------
    # Consultas de eventos normalizados
    # ------------------------------------------------------------------
    def query_events(
        self,
        *,
        category: str | None = None,
        severity: str | None = None,
        source_ip: str | None = None,
        username: str | None = None,
        action: str | None = None,
        search: str | None = None,
        is_synthetic: bool | None = None,
        limit: int = 200,
        offset: int = 0,
    ) -> list[dict[str, Any]]:
        if self.mode == "mongodb" and self._mongo_db is not None:
            query: dict[str, Any] = {}
            if category:
                query["category"] = category
            if severity:
                query["severity"] = severity
            if source_ip:
                query["source_ip"] = source_ip
            if username:
                query["username"] = username
            if action:
                query["action"] = action
            if is_synthetic is not None:
                query["is_synthetic"] = is_synthetic
            if search:
                query["$or"] = [
                    {"message": {"$regex": search, "$options": "i"}},
                    {"source_ip": {"$regex": search, "$options": "i"}},
                    {"username": {"$regex": search, "$options": "i"}},
                    {"host": {"$regex": search, "$options": "i"}},
                ]
            cursor = (
                self._mongo_db["normalized_events"]
                .find(query, {"_id": 0})
                .sort("timestamp", -1)
                .skip(offset)
                .limit(limit)
            )
            return list(cursor)

        with self._lock:
            items = list(self._normalized_events)

        def matches(ev: dict[str, Any]) -> bool:
            if category and ev.get("category") != category:
                return False
            if severity and ev.get("severity") != severity:
                return False
            if source_ip and ev.get("source_ip") != source_ip:
                return False
            if username and ev.get("username") != username:
                return False
            if action and ev.get("action") != action:
                return False
            if is_synthetic is not None and bool(ev.get("is_synthetic", False)) != is_synthetic:
                return False
            if search:
                needle = search.lower()
                haystack = " ".join(
                    str(ev.get(k) or "") for k in ("message", "source_ip", "username", "host", "service", "action")
                ).lower()
                if needle not in haystack:
                    return False
            return True

        filtered = [e for e in items if matches(e)]
        filtered.sort(key=lambda e: str(e.get("timestamp", "")), reverse=True)
        return filtered[offset : offset + limit]

    def get_all_events(self, limit: int = 10_000) -> list[dict[str, Any]]:
        return self.query_events(limit=limit, offset=0)

    def count_events(self, *, is_synthetic: bool | None = None) -> int:
        if self.mode == "mongodb" and self._mongo_db is not None:
            q = {} if is_synthetic is None else {"is_synthetic": is_synthetic}
            return int(self._mongo_db["normalized_events"].count_documents(q))
        with self._lock:
            if is_synthetic is None:
                return len(self._normalized_events)
            return sum(1 for e in self._normalized_events if bool(e.get("is_synthetic", False)) == is_synthetic)

    # ------------------------------------------------------------------
    # Análisis de Machine Learning
    # ------------------------------------------------------------------
    def save_ml_analysis(self, report: dict[str, Any]) -> dict[str, Any]:
        doc = dict(report)
        doc.setdefault("executed_at", datetime.now(timezone.utc).isoformat())
        if self.mode == "mongodb" and self._mongo_db is not None:
            self._mongo_db["ml_analyses"].insert_one(dict(doc))
            return doc

        with self._lock:
            self._ml_analyses.append(doc)
            self._persist_local_file()
            return doc

    def get_latest_ml_analysis(self) -> dict[str, Any] | None:
        if self.mode == "mongodb" and self._mongo_db is not None:
            doc = self._mongo_db["ml_analyses"].find_one({}, {"_id": 0}, sort=[("executed_at", -1)])
            return doc

        with self._lock:
            return self._ml_analyses[-1] if self._ml_analyses else None

    def list_ml_analyses(self, limit: int = 10) -> list[dict[str, Any]]:
        if self.mode == "mongodb" and self._mongo_db is not None:
            return list(
                self._mongo_db["ml_analyses"]
                .find({}, {"_id": 0})
                .sort("executed_at", -1)
                .limit(limit)
            )
        with self._lock:
            return list(reversed(self._ml_analyses[-limit:]))

    # ------------------------------------------------------------------
    # Mantenimiento / Laboratorio
    # ------------------------------------------------------------------
    def delete_synthetic_data(self) -> int:
        if self.mode == "mongodb" and self._mongo_db is not None:
            r1 = self._mongo_db["normalized_events"].delete_many({"is_synthetic": True})
            self._mongo_db["raw_logs"].delete_many({"is_synthetic": True})
            return int(r1.deleted_count)

        with self._lock:
            before = len(self._normalized_events)
            self._normalized_events = [e for e in self._normalized_events if not e.get("is_synthetic")]
            self._raw_logs = [r for r in self._raw_logs if not r.get("is_synthetic")]
            self._persist_local_file()
            return before - len(self._normalized_events)

    def clear_all(self) -> None:
        if self.mode == "mongodb" and self._mongo_db is not None:
            self._mongo_db["normalized_events"].delete_many({})
            self._mongo_db["raw_logs"].delete_many({})
            self._mongo_db["ml_analyses"].delete_many({})
            return

        with self._lock:
            self._raw_logs.clear()
            self._normalized_events.clear()
            self._ml_analyses.clear()
            self._persist_local_file()


_store_instance: EventDocumentStore | None = None


def configure_event_store(settings: Settings | None = None) -> EventDocumentStore:
    global _store_instance
    cfg = settings or get_settings()
    _store_instance = EventDocumentStore(
        mode=cfg.mongodb_mode,
        mongodb_uri=cfg.mongodb_uri,
        mongodb_db=cfg.mongodb_db,
        local_store_path=cfg.local_store_path,
    )
    return _store_instance


def get_event_store() -> EventDocumentStore:
    if _store_instance is None:
        return configure_event_store()
    return _store_instance
