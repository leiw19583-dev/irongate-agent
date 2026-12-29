"""Shared path bootstrap and helpers for the IronGate evaluation suite."""

from __future__ import annotations

import json
import math
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
BACKEND_ROOT = REPO_ROOT / "backend"
for _p in (str(REPO_ROOT), str(BACKEND_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from fastapi.testclient import TestClient  # noqa: E402

from app.config import Settings  # noqa: E402
from app.main import create_app  # noqa: E402
from app.storage.session_store import InMemorySessionStore  # noqa: E402

DEMO_PASSWORDS = {
    "viewer_demo": "viewer123",
    "operator_demo": "operator123",
    "admin_demo": "admin123",
}

DEFAULT_EVAL_SECRET = "eval-runner-secret-key-at-least-32-bytes"
DURABLE_EVAL_SECRET = "eval-durable-secret-key-at-least-32-bytes"
OTEL_DURABLE_EVAL_SECRET = "eval-otel-durable-secret-key-at-least-32-bytes"


def parse_sse(raw_text: str) -> list[tuple[str, dict[str, Any]]]:
    """Parse an SSE response body into `(event_name, data_dict)` tuples."""
    events: list[tuple[str, dict[str, Any]]] = []
    for block in raw_text.strip().split("\n\n"):
        event_name = ""
        data_obj: dict[str, Any] = {}
        for line in block.splitlines():
            if line.startswith("event: "):
                event_name = line.removeprefix("event: ").strip()
            elif line.startswith("data: "):
                data_obj = json.loads(line.removeprefix("data: ").strip())
        if event_name:
            events.append((event_name, data_obj))
    return events


def percentile(values: list[float], pct: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    idx = max(0, min(len(ordered) - 1, math.ceil((pct / 100.0) * len(ordered)) - 1))
    return round(ordered[idx], 2)


def make_client_on_db(db_path: Path, *, secret_key: str) -> TestClient:
    """Build a fresh FastAPI TestClient bound to a specific SQLite file (simulated restart)."""
    settings = Settings(
        database_path=str(db_path),
        redis_url="",
        secret_key=secret_key,
    )
    app = create_app(settings=settings, session_store=InMemorySessionStore())
    return TestClient(app)


def make_client(tmp_dir: Path, name: str, *, secret_key: str = DEFAULT_EVAL_SECRET) -> TestClient:
    return make_client_on_db(tmp_dir / f"{name}.sqlite3", secret_key=secret_key)


def login(client: TestClient, username: str) -> str:
    resp = client.post(
        "/api/v1/auth/login",
        json={"username": username, "password": DEMO_PASSWORDS[username]},
    )
    assert resp.status_code == 200, f"Login failed for {username}: {resp.text}"
    return str(resp.json()["access_token"])


def bearer(client: TestClient, username: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {login(client, username)}"}
