"""JWT issuance, verification, and FastAPI authentication dependencies."""

from __future__ import annotations

import uuid
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.auth.rbac import ROLE_PERMISSIONS, Principal, Role, UserRecord
from app.config import Settings
from app.storage.session_store import SessionStore

bearer_scheme = HTTPBearer(auto_error=False)


def create_access_token(
    user: UserRecord,
    settings: Settings,
    session_store: SessionStore,
) -> tuple[str, str, int]:
    """Create a signed JWT and register its jti in the server-side SessionStore."""
    jti = uuid.uuid4().hex
    ttl_seconds = settings.token_ttl_minutes * 60
    now = datetime.now(timezone.utc)
    payload = {
        "sub": user.username,
        "role": user.role.value,
        "scopes": list(user.allowed_scopes),
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    token = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    session_store.register(jti=jti, username=user.username, ttl_seconds=ttl_seconds)
    return token, jti, ttl_seconds


def get_current_principal(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
) -> Principal:
    """Validate Bearer JWT signature, expiry, and server-side revocation status."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Authorization Bearer token.",
        )

    settings: Settings = request.app.state.settings
    session_store: SessionStore = request.app.state.session_store

    try:
        payload = jwt.decode(
            credentials.credentials,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
        )
    except jwt.PyJWTError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=f"Invalid or expired token: {exc}",
        ) from exc

    jti = str(payload.get("jti", ""))
    if not jti or not session_store.is_active(jti):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has expired or been revoked.",
        )

    role = Role(payload["role"])
    return Principal(
        username=str(payload["sub"]),
        role=role,
        allowed_scopes=list(payload.get("scopes", [])),
        permissions=sorted(ROLE_PERMISSIONS[role]),
        jti=jti,
    )
