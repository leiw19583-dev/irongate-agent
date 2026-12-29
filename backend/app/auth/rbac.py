"""Role-Based Access Control (RBAC) definitions and code-level L1 scope guard."""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass
from enum import Enum

from pydantic import BaseModel


class Role(str, Enum):
    VIEWER = "viewer"
    OPERATOR = "operator"
    ADMIN = "admin"


# Code-level permission matrix — never delegated to LLM prompts
ROLE_PERMISSIONS: dict[Role, frozenset[str]] = {
    Role.VIEWER: frozenset({"agent:stream", "device:read"}),
    Role.OPERATOR: frozenset({"agent:stream", "device:read", "approval:request"}),
    Role.ADMIN: frozenset(
        {
            "agent:stream",
            "device:read",
            "approval:request",
            "approval:sign",
            "audit:read",
        }
    ),
}

# Default zone scopes bound to simulated/proxy principals for each RBAC role
ROLE_DEFAULT_SCOPES: dict[Role, tuple[str, ...]] = {
    Role.VIEWER: ("zone_a",),
    Role.OPERATOR: ("zone_a", "zone_b"),
    Role.ADMIN: ("*",),
}


class Principal(BaseModel):
    """Authenticated user identity injected into every protected endpoint."""

    username: str
    role: Role
    allowed_scopes: list[str]
    permissions: list[str]
    jti: str


@dataclass(frozen=True)
class UserRecord:
    username: str
    password_salt: str
    password_hash: str
    role: Role
    allowed_scopes: tuple[str, ...]


def hash_password(password: str, salt: str) -> str:
    """Derive a salted PBKDF2-HMAC-SHA256 digest using Python stdlib."""
    digest = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        120_000,
    )
    return digest.hex()


def verify_password(password: str, salt: str, expected_hash: str) -> bool:
    actual = hash_password(password, salt)
    return hmac.compare_digest(actual, expected_hash)


def build_demo_users() -> dict[str, UserRecord]:
    """Local development demo accounts for testing L1 RBAC isolation."""
    specs = [
        ("viewer_demo", "viewer123", "salt_viewer_v1", Role.VIEWER, ("zone_a",)),
        ("operator_demo", "operator123", "salt_operator_v1", Role.OPERATOR, ("zone_a", "zone_b")),
        ("admin_demo", "admin123", "salt_admin_v1", Role.ADMIN, ("*",)),
    ]
    return {
        username: UserRecord(
            username=username,
            password_salt=salt,
            password_hash=hash_password(raw_pw, salt),
            role=role,
            allowed_scopes=scopes,
        )
        for username, raw_pw, salt, role, scopes in specs
    }


def can_access_scope(principal: Principal, target_scope: str) -> bool:
    """Deterministic L1 check: verify user role is allowed to access target zone/scope."""
    if "*" in principal.allowed_scopes:
        return True
    return target_scope in principal.allowed_scopes


def has_permission(principal: Principal, permission: str) -> bool:
    """Deterministic L1 check: verify user holds the required action permission."""
    return permission in principal.permissions
