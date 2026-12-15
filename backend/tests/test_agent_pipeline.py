"""End-to-end path: real log lines -> agent -> POST /api/ingest -> database.

The agent HTTP client is replaced by a small adapter around the FastAPI test
client, so the whole path runs in the test process without a server.
"""

import pathlib
import sys

from sqlalchemy import select

from app.models import SecurityEvent

AGENT_DIR = pathlib.Path(__file__).resolve().parents[2] / "agent"
if str(AGENT_DIR) not in sys.path:
    sys.path.insert(0, str(AGENT_DIR))

from traceguard_agent.client import AuthError  # noqa: E402
from traceguard_agent.config import load_config  # noqa: E402
from traceguard_agent.runner import AgentRunner  # noqa: E402


class ApiAdapter:
    """Same two methods as IngestClient, backed by the FastAPI test client."""

    agent_version = "0.1.0"

    def __init__(self, anon_client, api_key: str):
        self.anon = anon_client
        self.headers = {"X-API-Key": api_key}

    def send_events(self, events):
        response = self.anon.post("/api/ingest", json=events, headers=self.headers)
        if response.status_code in (401, 403):
            raise AuthError(response.status_code, response.json().get("detail", ""))
        assert response.status_code == 201, response.text
        return response.json()

    def heartbeat(self, hostname, pending=0):
        response = self.anon.post(
            "/api/ingest/heartbeat",
            json={"hostname": hostname, "agent_version": self.agent_version, "pending": pending},
            headers=self.headers,
        )
        if response.status_code in (401, 403):
            raise AuthError(response.status_code, response.json().get("detail", ""))
        assert response.status_code == 200, response.text
        return response.json()


def test_agent_reads_real_auth_log_and_api_stores_events(
    client, anon_client, db, tmp_path, org_ctx
):
    key = client.post("/api/ingest-keys", json={"name": "web-01-agent"}).json()["api_key"]
    log_path = tmp_path / "auth.log"
    log_path.write_text(
        "Dec 15 07:36:46 web-01 sshd[1234]: Accepted password for alice from 203.0.113.10 port 51422 ssh2\n"
        "Dec 15 07:36:50 web-01 sshd[1235]: Failed password for bob from 203.0.113.10 port 51423 ssh2\n"
        "Dec 15 07:37:00 web-01 sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow\n",
        encoding="utf-8",
    )
    config_path = tmp_path / "agent.json"
    config_path.write_text(
        """{
          "api_base_url": "http://testserver",
          "api_key": "%s",
          "batch_size": 2,
          "poll_interval_seconds": 1,
          "state_dir": "%s",
          "sources": [{"name": "linux-auth", "type": "linux_auth", "path": "%s"}]
        }"""
        % (key, (tmp_path / "state").as_posix(), log_path.as_posix()),
        encoding="utf-8",
    )
    config = load_config(config_path)
    adapter = ApiAdapter(anon_client, key)
    runner = AgentRunner(config, client=adapter, hostname="web-01")

    assert runner.run(once=True) == 0

    events = list(db.scalars(select(SecurityEvent).order_by(SecurityEvent.id)))
    assert len(events) == 3
    by_type = {event.event_type: event for event in events}

    login = by_type["login"]
    assert login.org_id == org_ctx["org"].id
    assert login.username == "alice"
    assert login.hostname == "web-01"
    assert login.src_ip == "203.0.113.10"
    assert login.raw["outcome"] == "success"

    failed = by_type["login_failed"]
    assert failed.username == "bob"
    assert failed.src_ip == "203.0.113.10"
    assert failed.raw["outcome"] == "failure"

    process = by_type["process_start"]
    assert process.username == "alice"
    assert process.process_name == "cat"
    assert process.command_line == "/usr/bin/cat /etc/shadow"

    keys = client.get("/api/ingest-keys").json()
    assert keys[0]["events_received"] == 3
    assert keys[0]["agent_hostname"] == "web-01"
    assert keys[0]["agent_version"] == "0.1.0"
    assert keys[0]["last_seen_at"] is not None

    # A restart with the same state does not send the lines again.
    assert runner.run(once=True) == 0
    assert len(list(db.scalars(select(SecurityEvent)))) == 3
    assert client.get("/api/ingest-keys").json()[0]["events_received"] == 3


def test_agent_with_revoked_key_keeps_events_and_logs_error(
    client, anon_client, db, tmp_path, caplog
):
    created = client.post("/api/ingest-keys", json={"name": "old-agent"}).json()
    client.delete(f"/api/ingest-keys/{created['id']}")
    log_path = tmp_path / "auth.log"
    log_path.write_text(
        "Dec 15 07:36:46 web-01 sshd[1]: Accepted password for alice from 203.0.113.10 port 22 ssh2\n",
        encoding="utf-8",
    )
    config_path = tmp_path / "agent.json"
    config_path.write_text(
        """{
          "api_base_url": "http://testserver",
          "api_key": "%s",
          "state_dir": "%s",
          "sources": [{"name": "linux-auth", "type": "linux_auth", "path": "%s"}]
        }"""
        % (created["api_key"], (tmp_path / "state").as_posix(), log_path.as_posix()),
        encoding="utf-8",
    )
    runner = AgentRunner(
        load_config(config_path),
        client=ApiAdapter(anon_client, created["api_key"]),
        hostname="web-01",
    )
    import logging

    with caplog.at_level(logging.INFO, logger="traceguard_agent"):
        assert runner.run(once=True) == 1
    assert "rejected the ingest key" in caplog.text
    assert runner.spool.count() == 1
    assert db.scalar(select(SecurityEvent)) is None
