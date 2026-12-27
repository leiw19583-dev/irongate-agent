"""Authentication, session revocation, and admin audit endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, Field

from app.auth.rbac import Principal, UserRecord, has_permission, verify_password
from app.auth.security import create_access_token, get_current_principal
from app.storage.database import AuditDatabase
from app.storage.session_store import SessionStore

router = APIRouter(prefix="/api/v1", tags=["auth-and-audit"])


class LoginRequest(BaseModel):
    username: str = Field(..., min_length=1, max_length=64)
    password: str = Field(..., min_length=1, max_length=128)


class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
    expires_in: int
    username: str
    role: str
    allowed_scopes: list[str]


@router.post("/auth/login", response_model=LoginResponse)
def login(body: LoginRequest, request: Request) -> LoginResponse:
    users: dict[str, UserRecord] = request.app.state.demo_users
    audit_db: AuditDatabase = request.app.state.audit_db
    request_id: str = request.state.request_id

    user = users.get(body.username)
    if user is None or not verify_password(body.password, user.password_salt, user.password_hash):
        audit_db.record(
            request_id=request_id,
            username=body.username,
            role="anonymous",
            action="auth:login",
            resource_scope="system",
            decision="DENY",
            detail="Invalid username or password",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or password.",
        )

    token, _, ttl_seconds = create_access_token(
        user=user,
        settings=request.app.state.settings,
        session_store=request.app.state.session_store,
    )
    audit_db.record(
        request_id=request_id,
        username=user.username,
        role=user.role.value,
        action="auth:login",
        resource_scope=",".join(user.allowed_scopes),
        decision="ALLOW",
        detail="Session issued",
    )
    return LoginResponse(
        access_token=token,
        expires_in=ttl_seconds,
        username=user.username,
        role=user.role.value,
        allowed_scopes=list(user.allowed_scopes),
    )


@router.get("/auth/me", response_model=Principal)
def get_me(principal: Principal = Depends(get_current_principal)) -> Principal:
    return principal


@router.post("/auth/logout")
def logout(
    request: Request,
    principal: Principal = Depends(get_current_principal),
) -> dict[str, str]:
    session_store: SessionStore = request.app.state.session_store
    audit_db: AuditDatabase = request.app.state.audit_db
    session_store.revoke(principal.jti)
    audit_db.record(
        request_id=request.state.request_id,
        username=principal.username,
        role=principal.role.value,
        action="auth:logout",
        resource_scope="session",
        decision="ALLOW",
        detail="Session jti revoked",
    )
    return {"status": "logged_out", "message": "Token immediately invalidated."}


@router.get("/audit/logs")
def list_audit_logs(
    request: Request,
    limit: int = Query(default=50, ge=1, le=200),
    principal: Principal = Depends(get_current_principal),
) -> dict[str, object]:
    audit_db: AuditDatabase = request.app.state.audit_db
    if not has_permission(principal, "audit:read"):
        audit_db.record(
            request_id=request.state.request_id,
            username=principal.username,
            role=principal.role.value,
            action="audit:read",
            resource_scope="system",
            decision="DENY",
            detail="Insufficient permission for audit logs",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Permission denied: audit:read requires admin role.",
        )

    return {"items": audit_db.list_recent(limit=limit)}
