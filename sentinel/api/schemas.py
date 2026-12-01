"""Esquemas Pydantic para validación de requests y serialización de respuestas REST."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel, Field


# --- Auth & Users ---
class LoginRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=64)
    password: str = Field(..., min_length=4, max_length=128)


class UserCreateRequest(BaseModel):
    username: str = Field(..., min_length=3, max_length=64)
    email: str = Field(..., min_length=5, max_length=128)
    full_name: str = Field(..., min_length=2, max_length=128)
    password: str = Field(..., min_length=8, max_length=128)
    role: str = Field(default="analyst")


class UserUpdateRequest(BaseModel):
    full_name: str | None = None
    role: str | None = None
    is_active: bool | None = None


class UserResponse(BaseModel):
    id: int
    username: str
    email: str
    full_name: str
    role: str
    is_active: bool
    permissions: list[str] = Field(default_factory=list)
    created_at: datetime
    last_login_at: datetime | None = None


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    session_id: str
    expires_at: datetime
    user: UserResponse


# --- Events Ingestion ---
class EventIngestBatchRequest(BaseModel):
    events: list[dict[str, Any]] = Field(..., min_length=1, max_length=5000)
    source_name: str = Field(default="api_client")
    run_detection: bool = Field(default=True)
    is_synthetic: bool = Field(default=False)


class SystemEventRequest(BaseModel):
    service: str = Field(..., min_length=2, max_length=64)
    action: str = Field(..., min_length=2, max_length=64)
    message: str = Field(..., min_length=2, max_length=1000)
    severity: str = Field(default="low")
    outcome: str = Field(default="success")
    source_ip: str | None = None
    metadata: dict[str, Any] = Field(default_factory=dict)


# --- Security Rules ---
class RuleCreateRequest(BaseModel):
    code: str = Field(..., min_length=3, max_length=64)
    name: str = Field(..., min_length=3, max_length=128)
    description: str = Field(..., min_length=5, max_length=1000)
    rule_type: str = Field(..., min_length=3, max_length=48)
    severity: str = Field(default="medium")
    enabled: bool = Field(default=True)
    parameters: dict[str, Any] = Field(default_factory=dict)


class RuleUpdateRequest(BaseModel):
    name: str | None = None
    description: str | None = None
    severity: str | None = None
    enabled: bool | None = None
    parameters: dict[str, Any] | None = None


# --- Alerts ---
class AlertTriageRequest(BaseModel):
    status: str = Field(..., description="open | triaging | escalated | confirmed | false_positive | closed")
    confirm_threat: bool = Field(default=False)
    note: str | None = None


class AlertPromoteRequest(BaseModel):
    assigned_to_id: int | None = None
    note: str | None = None


# --- Incidents ---
class IncidentCreateRequest(BaseModel):
    title: str = Field(..., min_length=4, max_length=200)
    description: str = Field(..., min_length=5, max_length=4000)
    category: str = Field(default="unauthorized_access")
    severity: str = Field(default="high")
    assigned_to_id: int | None = None
    alert_ids: list[int] = Field(default_factory=list)
    initial_note: str | None = None


class IncidentUpdateRequest(BaseModel):
    status: str | None = None
    severity: str | None = None
    assigned_to_id: int | None = None
    root_cause: str | None = None
    containment_actions: str | None = None
    note: str | None = None


class IncidentNoteRequest(BaseModel):
    note: str = Field(..., min_length=2, max_length=2000)


# --- Threat Intelligence ---
class IOCCreateRequest(BaseModel):
    ioc_type: str = Field(..., description="ip | domain | hash | pattern")
    value: str = Field(..., min_length=2, max_length=256)
    threat_level: str = Field(default="high")
    category: str = Field(default="malicious_infrastructure")
    source: str = Field(default="SOC_MANUAL_ENTRY")
    description: str = Field(..., min_length=3, max_length=1000)
    is_synthetic: bool = Field(default=False)


# --- ML Analytics ---
class MLRunRequest(BaseModel):
    contamination: float = Field(default=0.15, ge=0.02, le=0.45)
    create_alerts: bool = Field(default=True)
    limit_events: int = Field(default=5000, ge=10, le=20000)
