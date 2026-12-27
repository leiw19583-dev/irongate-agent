"""Automated test suite for IronGate v0.1.0 foundation."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app import __version__
from app.config import Settings
from app.main import create_app
from app.storage.session_store import InMemorySessionStore


@pytest.fixture()
def client(tmp_path: Path) -> TestClient:
    db_file = tmp_path / "test_irongate.sqlite3"
    settings = Settings(
        database_path=str(db_file),
        redis_url="",
        secret_key="unit-test-secret-key-at-least-32-bytes-long",
    )
    app = create_app(settings=settings, session_store=InMemorySessionStore())
    return TestClient(app)


def _login(client: TestClient, username: str, password: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": password},
    )
    assert resp.status_code == 200, resp.text
    return resp.json()["access_token"]


def _parse_sse(raw_text: str) -> list[tuple[str, dict]]:
    events: list[tuple[str, dict]] = []
    for block in raw_text.strip().split("\n\n"):
        event_name = ""
        data_obj: dict = {}
        for line in block.splitlines():
            if line.startswith("event: "):
                event_name = line.removeprefix("event: ").strip()
            elif line.startswith("data: "):
                data_obj = json.loads(line.removeprefix("data: ").strip())
        if event_name:
            events.append((event_name, data_obj))
    return events


def test_health_check_and_request_id(client: TestClient) -> None:
    resp = client.get("/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["version"] == __version__
    assert body["session_backend"] == "InMemorySessionStore"
    assert "X-Request-ID" in resp.headers


def test_login_failure_returns_401(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": "viewer_demo", "password": "wrong-password"},
    )
    assert resp.status_code == 401


def test_logout_immediately_revokes_token(client: TestClient) -> None:
    token = _login(client, "viewer_demo", "viewer123")
    headers = {"Authorization": f"Bearer {token}"}

    me_resp = client.get("/api/v1/auth/me", headers=headers)
    assert me_resp.status_code == 200
    assert me_resp.json()["username"] == "viewer_demo"
    assert me_resp.json()["role"] == "viewer"

    logout_resp = client.post("/api/v1/auth/logout", headers=headers)
    assert logout_resp.status_code == 200

    # Reusing a revoked token must fail immediately with 401
    stale_resp = client.get("/api/v1/auth/me", headers=headers)
    assert stale_resp.status_code == 401


def test_l1_rbac_blocks_cross_zone_access_in_code(client: TestClient) -> None:
    token = _login(client, "viewer_demo", "viewer123")
    headers = {"Authorization": f"Bearer {token}"}

    # viewer_demo is restricted to zone_a; requesting zone_b must be hard-blocked with 403
    blocked = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={"query": "Inspect crane alarms in zone_b", "zone_scope": "zone_b"},
    )
    assert blocked.status_code == 403
    assert "L1 RBAC Guard blocked request" in blocked.json()["detail"]


def test_sse_stream_succeeds_for_allowed_scope(client: TestClient) -> None:
    token = _login(client, "operator_demo", "operator123")
    headers = {"Authorization": f"Bearer {token}"}

    resp = client.post(
        "/api/v1/agent/stream",
        headers=headers,
        json={
            "query": "Check undermagnet fault on crane 01",
            "zone_scope": "zone_b",
            "session_id": "sess-001",
        },
    )
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/event-stream")

    events = _parse_sse(resp.text)
    event_names = [name for name, _ in events]
    assert event_names[0] == "guard"
    assert "step" in event_names
    assert "token" in event_names
    assert event_names[-1] == "done"

    guard_payload = events[0][1]
    assert guard_payload["tier"] == "L1_RBAC"
    assert guard_payload["decision"] == "ALLOW"
    assert guard_payload["zone_scope"] == "zone_b"


def test_audit_logs_require_admin_and_record_decisions(client: TestClient) -> None:
    viewer_token = _login(client, "viewer_demo", "viewer123")
    viewer_headers = {"Authorization": f"Bearer {viewer_token}"}

    # Trigger one L1 DENY and one forbidden audit read
    client.post(
        "/api/v1/agent/stream",
        headers=viewer_headers,
        json={"query": "Read zone_b", "zone_scope": "zone_b"},
    )
    forbidden = client.get("/api/v1/audit/logs", headers=viewer_headers)
    assert forbidden.status_code == 403

    # Admin can inspect the full audit trail
    admin_token = _login(client, "admin_demo", "admin123")
    admin_resp = client.get(
        "/api/v1/audit/logs",
        headers={"Authorization": f"Bearer {admin_token}"},
    )
    assert admin_resp.status_code == 200
    items = admin_resp.json()["items"]
    assert len(items) >= 4
    decisions = {(item["action"], item["decision"]) for item in items}
    assert ("agent:stream", "DENY") in decisions
    assert ("audit:read", "DENY") in decisions
    assert ("auth:login", "ALLOW") in decisions
