"""Módulo de seguridad: autenticación, sesiones revocables, RBAC, rate-limit, validación y auditoría."""

from sentinel.security.audit import record_audit
from sentinel.security.auth import (
    create_access_token,
    decode_access_token,
    hash_password,
    verify_password,
)
from sentinel.security.file_validator import FileValidationError, validate_uploaded_log
from sentinel.security.rate_limit import SlidingWindowRateLimiter
from sentinel.security.rbac import ROLE_PERMISSIONS, has_permission, list_permissions

__all__ = [
    "FileValidationError",
    "ROLE_PERMISSIONS",
    "SlidingWindowRateLimiter",
    "create_access_token",
    "decode_access_token",
    "has_permission",
    "hash_password",
    "list_permissions",
    "record_audit",
    "validate_uploaded_log",
    "verify_password",
]
