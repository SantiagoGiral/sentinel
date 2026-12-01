"""Autenticación segura (PBKDF2-HMAC-SHA256 + JWT HS256 + sesiones revocables)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any

import jwt
from sqlalchemy.orm import Session

from sentinel.config import Settings, get_settings
from sentinel.database.models import User, UserSession


def hash_password(password: str, iterations: int | None = None) -> str:
    """Genera un hash PBKDF2-HMAC-SHA256 con salt aleatorio de 16 bytes."""
    iters = iterations or get_settings().password_hash_iterations
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
    salt_b64 = base64.b64encode(salt).decode("ascii")
    dk_b64 = base64.b64encode(dk).decode("ascii")
    return f"pbkdf2_sha256${iters}${salt_b64}${dk_b64}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Verifica contraseña en tiempo constante evitando timing attacks."""
    try:
        scheme, iter_str, salt_b64, dk_b64 = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iter_str)
        salt = base64.b64decode(salt_b64.encode("ascii"))
        expected_dk = base64.b64decode(dk_b64.encode("ascii"))
        actual_dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(actual_dk, expected_dk)
    except Exception:
        return False


def create_access_token(
    user: User,
    db: Session,
    *,
    ip_address: str | None = None,
    user_agent: str | None = None,
    settings: Settings | None = None,
) -> tuple[str, UserSession]:
    """Emite un JWT y registra la sesión persistida para soportar revocación real."""
    cfg = settings or get_settings()
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(minutes=cfg.jwt_expire_minutes)
    jti = uuid.uuid4().hex
    session_id = f"sess-{uuid.uuid4().hex[:16]}"

    payload: dict[str, Any] = {
        "sub": str(user.id),
        "username": user.username,
        "role": user.role,
        "jti": jti,
        "sid": session_id,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    token = jwt.encode(payload, cfg.jwt_secret, algorithm=cfg.jwt_algorithm)

    user_session = UserSession(
        id=session_id,
        user_id=user.id,
        token_jti=jti,
        ip_address=ip_address,
        user_agent=(user_agent or "")[:256] or None,
        is_revoked=False,
        created_at=now,
        expires_at=expires_at,
    )
    user.last_login_at = now
    db.add(user_session)
    db.commit()
    db.refresh(user_session)
    return token, user_session


def decode_access_token(token: str, settings: Settings | None = None) -> dict[str, Any]:
    """Valida firma y expiración de un token JWT."""
    cfg = settings or get_settings()
    return jwt.decode(token, cfg.jwt_secret, algorithms=[cfg.jwt_algorithm])


def revoke_session(db: Session, token_jti: str) -> bool:
    """Revoca una sesión activa mediante su JTI."""
    sess = db.query(UserSession).filter(UserSession.token_jti == token_jti).first()
    if not sess:
        return False
    sess.is_revoked = True
    db.commit()
    return True
