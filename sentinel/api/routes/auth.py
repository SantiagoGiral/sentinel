"""Endpoints de autenticación, sesiones revocables, usuarios RBAC y auditoría."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Request, status
from sqlalchemy.orm import Session

from sentinel.api.dependencies import (
    get_client_ip,
    get_current_session_and_user,
    get_current_user,
    require_permission,
)
from sentinel.api.schemas import (
    LoginRequest,
    LoginResponse,
    UserCreateRequest,
    UserResponse,
    UserUpdateRequest,
)
from sentinel.database.models import AuditLog, User, UserSession
from sentinel.database.postgres import get_db
from sentinel.security.audit import record_audit
from sentinel.security.auth import create_access_token, hash_password, revoke_session, verify_password
from sentinel.security.rbac import VALID_ROLES, list_permissions

router = APIRouter(tags=["Autenticación y Usuarios"])


def _serialize_user(user: User) -> UserResponse:
    return UserResponse(
        id=user.id,
        username=user.username,
        email=user.email,
        full_name=user.full_name,
        role=user.role,
        is_active=user.is_active,
        permissions=list_permissions(user.role),
        created_at=user.created_at,
        last_login_at=user.last_login_at,
    )


@router.post("/auth/login", response_model=LoginResponse)
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)) -> LoginResponse:
    client_ip = get_client_ip(request)
    user = db.query(User).filter(User.username == payload.username.strip()).first()

    if not user or not verify_password(payload.password, user.password_hash):
        record_audit(
            db,
            action="auth.login",
            resource_type="session",
            username=payload.username.strip(),
            ip_address=client_ip,
            status="failure",
            details={"reason": "invalid_credentials"},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Credenciales inválidas.",
        )

    if not user.is_active:
        record_audit(
            db,
            action="auth.login",
            resource_type="session",
            user=user,
            ip_address=client_ip,
            status="failure",
            details={"reason": "user_disabled"},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="La cuenta de usuario está deshabilitada.",
        )

    token, session_row = create_access_token(
        user,
        db,
        ip_address=client_ip,
        user_agent=request.headers.get("user-agent"),
    )
    record_audit(
        db,
        action="auth.login",
        resource_type="session",
        resource_id=session_row.id,
        user=user,
        ip_address=client_ip,
        status="success",
    )
    return LoginResponse(
        access_token=token,
        session_id=session_row.id,
        expires_at=session_row.expires_at,
        user=_serialize_user(user),
    )


@router.post("/auth/logout")
def logout(
    request: Request,
    pair: tuple[User, UserSession] = Depends(get_current_session_and_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    user, session_row = pair
    revoke_session(db, session_row.token_jti)
    record_audit(
        db,
        action="auth.logout",
        resource_type="session",
        resource_id=session_row.id,
        user=user,
        ip_address=get_client_ip(request),
    )
    return {"message": "Sesión cerrada y revocada correctamente."}


@router.get("/auth/me", response_model=UserResponse)
def get_me(user: User = Depends(get_current_user)) -> UserResponse:
    return _serialize_user(user)


@router.get("/auth/sessions")
def list_sessions(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> list[dict]:
    query = db.query(UserSession)
    if user.role != "admin":
        query = query.filter(UserSession.user_id == user.id)
    sessions = query.order_by(UserSession.created_at.desc()).limit(100).all()
    return [
        {
            "id": s.id,
            "user_id": s.user_id,
            "ip_address": s.ip_address,
            "user_agent": s.user_agent,
            "is_revoked": s.is_revoked,
            "created_at": s.created_at.isoformat(),
            "expires_at": s.expires_at.isoformat(),
        }
        for s in sessions
    ]


@router.delete("/auth/sessions/{session_id}")
def revoke_user_session(
    session_id: str,
    request: Request,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    sess = db.query(UserSession).filter(UserSession.id == session_id).first()
    if not sess:
        raise HTTPException(status_code=404, detail="Sesión no encontrada.")
    if sess.user_id != user.id and user.role != "admin":
        raise HTTPException(status_code=403, detail="No autorizado para revocar esta sesión.")
    sess.is_revoked = True
    db.commit()
    record_audit(
        db,
        action="session.revoke",
        resource_type="session",
        resource_id=session_id,
        user=user,
        ip_address=get_client_ip(request),
    )
    return {"message": f"Sesión {session_id} revocada."}


@router.get("/users", response_model=list[UserResponse])
def list_users(
    _: User = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> list[UserResponse]:
    users = db.query(User).order_by(User.id.asc()).all()
    return [_serialize_user(u) for u in users]


@router.post("/users", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    request: Request,
    actor: User = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserResponse:
    if payload.role not in VALID_ROLES:
        raise HTTPException(status_code=400, detail=f"Rol inválido. Roles válidos: {', '.join(VALID_ROLES)}")

    if db.query(User).filter((User.username == payload.username) | (User.email == payload.email)).first():
        raise HTTPException(status_code=409, detail="Ya existe un usuario con ese nombre o correo.")

    new_user = User(
        username=payload.username.strip(),
        email=payload.email.strip().lower(),
        full_name=payload.full_name.strip(),
        password_hash=hash_password(payload.password),
        role=payload.role,
        is_active=True,
    )
    db.add(new_user)
    db.commit()
    db.refresh(new_user)

    record_audit(
        db,
        action="user.create",
        resource_type="user",
        resource_id=str(new_user.id),
        user=actor,
        ip_address=get_client_ip(request),
        details={"username": new_user.username, "role": new_user.role},
    )
    return _serialize_user(new_user)


@router.patch("/users/{user_id}", response_model=UserResponse)
def update_user(
    user_id: int,
    payload: UserUpdateRequest,
    request: Request,
    actor: User = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserResponse:
    target = db.query(User).filter(User.id == user_id).first()
    if not target:
        raise HTTPException(status_code=404, detail="Usuario no encontrado.")

    if payload.role is not None:
        if payload.role not in VALID_ROLES:
            raise HTTPException(status_code=400, detail=f"Rol inválido. Roles válidos: {', '.join(VALID_ROLES)}")
        target.role = payload.role
    if payload.full_name is not None:
        target.full_name = payload.full_name.strip()
    if payload.is_active is not None:
        target.is_active = payload.is_active

    db.commit()
    db.refresh(target)
    record_audit(
        db,
        action="user.update",
        resource_type="user",
        resource_id=str(target.id),
        user=actor,
        ip_address=get_client_ip(request),
        details={"role": target.role, "is_active": target.is_active},
    )
    return _serialize_user(target)


@router.get("/audit-logs")
def get_audit_logs(
    limit: int = 100,
    _: User = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> list[dict]:
    rows = db.query(AuditLog).order_by(AuditLog.created_at.desc()).limit(min(500, max(1, limit))).all()
    return [
        {
            "id": r.id,
            "username": r.username,
            "action": r.action,
            "resource_type": r.resource_type,
            "resource_id": r.resource_id,
            "ip_address": r.ip_address,
            "status": r.status,
            "details": r.details,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
