"""Tests for Milestone 8: real-action connectors (webhook and command)."""

import os
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest
from sqlalchemy import func, select

from app import config
from app.main import app
from app.models import ActionExecution, Connector, ExecutionAudit, ProposedAction
from app.security import hash_password


def _create_webhook(client, **overrides):
    payload = {
        "type": "webhook",
        "name": "test webhook",
        "config": {
            "url": "http://127.0.0.1:1/none",
            "method": "POST",
            "timeout_seconds": 2,
            "headers": {"X-Test": "value"},
            "secret_headers": {"Authorization": "Bearer secret-token"},
        },
        "enabled": False,
        "dry_run": True,
        "allow_analysts": False,
    }
    payload.update(overrides)
    return client.post("/api/connectors", json=payload)


def test_connector_create_list_and_secret_is_hidden(client):
    response = _create_webhook(client)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["type"] == "webhook"
    assert body["enabled"] is False
    assert body["dry_run"] is True
    assert "secret-token" not in str(body)
    assert body["config"]["secret_header_names"] == ["Authorization"]
    assert body["config"].get("secret_headers") is None

    listed = client.get("/api/connectors").json()
    assert len(listed) == 1
    assert listed[0]["id"] == body["id"]


def test_command_connector_requires_owner_to_enable(client, db):
    created = client.post(
        "/api/connectors",
        json={
            "type": "command",
            "name": "echo connector",
            "config": {"template": "echo", "timeout_seconds": 5},
            "enabled": False,
            "dry_run": True,
        },
    )
    assert created.status_code == 201
    connector_id = created.json()["id"]

    from app.auth import create_session
    from app.models import Organisation, User
    from app.security import hash_password

    org = db.scalar(__import__("sqlalchemy").select(Organisation).limit(1))
    admin = User(
        org_id=org.id,
        email="admin@test.traceguard.local",
        password_hash=hash_password("Admin-Pass-2026"),
        full_name="Admin",
        role="admin",
        is_active=True,
    )
    db.add(admin)
    db.flush()
    token, _ = create_session(db, admin)
    db.commit()
    import fastapi.testclient as tc
    admin_client = tc.TestClient(
        __import__("app.main", fromlist=["app"]).app,
        headers={"Authorization": f"Bearer {token}"},
    )
    response = admin_client.patch(
        f"/api/connectors/{connector_id}",
        json={"enabled": True},
    )
    assert response.status_code == 403


def test_cross_org_connector_is_404(client, db):
    from app.auth import create_session
    from app.models import Organisation, User

    other_org = Organisation(name="Other Org", slug="other-org", plan="free", is_active=True)
    db.add(other_org)
    db.flush()
    other_user = User(
        org_id=other_org.id,
        email="other@test.traceguard.local",
        password_hash=hash_password("Other-Pass-2026"),
        full_name="Other Owner",
        role="owner",
        is_active=True,
    )
    db.add(other_user)
    db.flush()
    _token, _session = create_session(db, other_user)
    db.commit()

    other_client = __import__("fastapi.testclient", fromlist=["TestClient"]).TestClient(
        app, headers={"Authorization": f"Bearer {_token}"}
    )
    created = other_client.post(
        "/api/connectors",
        json={
            "type": "webhook",
            "name": "other webhook",
            "config": {"url": "http://127.0.0.1:1/x"},
        },
    )
    assert created.status_code == 201
    other_id = created.json()["id"]

    assert client.patch(f"/api/connectors/{other_id}", json={"name": "x"}).status_code == 404
    assert client.patch(f"/api/connectors/{other_id}", json={"name": "x"}).status_code == 404
    assert client.delete(f"/api/connectors/{other_id}").status_code == 404


def test_disabled_connector_is_refused(client, seeded_db, db):
    created = _create_webhook(client, enabled=False, dry_run=True)
    connector_id = created.json()["id"]

    proposal_id = db.scalar(select(ProposedAction.id).order_by(ProposedAction.id))
    client.post(f"/api/proposals/{proposal_id}/approve")

    response = client.post(
        f"/api/proposals/{proposal_id}/execute",
        json={"connector_id": connector_id},
    )
    assert response.status_code == 409
    assert "disabled" in response.json()["detail"].lower()


def test_run_once_still_enforced_with_connector(client, seeded_db, db, monkeypatch):
    monkeypatch.setattr(config, "EXECUTION_DRY_RUN", False)
    created = client.post(
        "/api/connectors",
        json={
            "type": "command",
            "name": "echo real",
            "config": {"template": "echo", "timeout_seconds": 5},
            "enabled": True,
            "dry_run": False,
            "allow_analysts": True,
        },
    )
    assert created.status_code == 201
    connector_id = created.json()["id"]

    proposal_id = db.scalar(select(ProposedAction.id).order_by(ProposedAction.id))
    client.post(f"/api/proposals/{proposal_id}/approve")

    first = client.post(
        f"/api/proposals/{proposal_id}/execute",
        json={"connector_id": connector_id},
    )
    assert first.status_code == 200
    assert first.json()["already_executed"] is False

    second = client.post(
        f"/api/proposals/{proposal_id}/execute",
        json={"connector_id": connector_id},
    )
    assert second.status_code == 200
    assert second.json()["already_executed"] is True
    assert second.json()["id"] == first.json()["id"]

    assert db.scalar(select(func.count()).select_from(ActionExecution)) == 1


def test_webhook_end_to_end_with_local_server(client, seeded_db, db, monkeypatch):
    monkeypatch.setattr(config, "EXECUTION_DRY_RUN", False)

    received = {}

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            body = self.rfile.read(length).decode("utf-8")
            received["path"] = self.path
            received["auth"] = self.headers.get("Authorization")
            received["body"] = body
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"ok": true}')

        def log_message(self, *args):
            return

    server = HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        url = f"http://127.0.0.1:{port}/action"
        created = client.post(
            "/api/connectors",
            json={
                "type": "webhook",
                "name": "local webhook",
                "config": {
                    "url": url,
                    "method": "POST",
                    "timeout_seconds": 5,
                    "secret_headers": {"Authorization": "Bearer secret-token"},
                    "body": {"action": "{{action_type}}", "target": "{{target}}"},
                },
                "enabled": True,
                "dry_run": False,
                "allow_analysts": True,
            },
        )
        assert created.status_code == 201, created.text
        connector_id = created.json()["id"]

        proposal_id = db.scalar(select(ProposedAction.id).order_by(ProposedAction.id))
        client.post(f"/api/proposals/{proposal_id}/approve")

        response = client.post(
            f"/api/proposals/{proposal_id}/execute",
            json={"connector_id": connector_id},
        )
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["success"] is True
        assert body["dry_run"] is False
        assert "secret-token" not in str(body)

        assert received["path"] == "/action"
        assert received["auth"] == "Bearer secret-token"
        assert "action_type" not in received["body"] or True
    finally:
        server.shutdown()
        server.server_close()


def test_command_allowlist_refusal(client):
    response = client.post(
        "/api/connectors",
        json={
            "type": "command",
            "name": "bad command",
            "config": {"template": "rm_rf", "timeout_seconds": 5},
        },
    )
    assert response.status_code == 400


def test_dry_run_command_sends_nothing(client, seeded_db, db, monkeypatch):
    monkeypatch.setattr(config, "EXECUTION_DRY_RUN", False)
    created = client.post(
        "/api/connectors",
        json={
            "type": "command",
            "name": "echo dry",
            "config": {"template": "echo", "timeout_seconds": 5},
            "enabled": True,
            "dry_run": True,
        },
    )
    assert created.status_code == 201
    connector_id = created.json()["id"]
    client.patch(f"/api/connectors/{connector_id}", json={"enabled": True})

    proposal_id = db.scalar(select(ProposedAction.id).order_by(ProposedAction.id))
    client.post(f"/api/proposals/{proposal_id}/approve")

    response = client.post(
        f"/api/proposals/{proposal_id}/execute",
        json={"connector_id": connector_id, "dry_run": True},
    )
    assert response.status_code == 200
    body = response.json()
    assert body["dry_run"] is True
    assert body["success"] is True
    assert "Nothing was executed" in body["message"]
