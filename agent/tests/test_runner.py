"""Agent batching, checkpoint, spool and config tests."""

import json
import logging
import os
from datetime import datetime, timezone

import pytest

from traceguard_agent.buffer import SpoolBuffer
from traceguard_agent.checkpoint import CheckpointStore, read_new_lines
from traceguard_agent.client import ApiError, AuthError, TransportError
from traceguard_agent.config import ConfigError, load_config
from traceguard_agent.parsers import WindowsLogUnavailable
from traceguard_agent.runner import AgentRunner

NOW = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)


def _write(path, text):
    with open(path, "w", encoding="utf-8") as stream:
        stream.write(text)


def _auth_line(index: int) -> str:
    return (
        f"Dec 15 07:36:{index % 60:02d} web-01 sshd[{1000 + index}]: "
        f"Accepted password for user{index} from 203.0.113.{index % 250} port {50000 + index} ssh2"
    )


class FakeClient:
    """Stands in for IngestClient. Records calls; can be told to fail."""

    def __init__(self, fail_with=None, fail_times=0):
        self.sent = []
        self.heartbeats = []
        self.fail_with = fail_with
        self.fail_times = fail_times
        self.agent_version = "test"
        self.calls = 0

    def _maybe_fail(self):
        self.calls += 1
        if self.fail_with is not None and (
            self.fail_times == 0 or self.calls <= self.fail_times
        ):
            raise self.fail_with

    def send_events(self, events):
        self._maybe_fail()
        self.sent.append(list(events))
        return {"accepted": len(events), "stored": len(events), "event_ids": list(range(len(events)))}

    def heartbeat(self, hostname, pending=0):
        self._maybe_fail()
        self.heartbeats.append({"hostname": hostname, "pending": pending})
        return {"status": "ok", "key_name": "k", "organisation": "Org", "events_received": 0}


def _config(tmp_path, sources, batch_size=50, **extra):
    data = {
        "api_base_url": "http://localhost:8000",
        "api_key": "tg_test_key_123456",
        "batch_size": batch_size,
        "poll_interval_seconds": 1,
        "heartbeat_interval_seconds": 300,
        "state_dir": str(tmp_path / "state"),
        "sources": sources,
    }
    data.update(extra)
    path = tmp_path / "agent.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return load_config(path)


def _logger():
    logger = logging.getLogger("test-agent")
    return logger


def test_agent_sends_batches_and_does_not_resend_after_restart(tmp_path):
    log_path = tmp_path / "auth.log"
    _write(log_path, "\n".join(_auth_line(i) for i in range(5)) + "\n")
    config = _config(
        tmp_path,
        [{"name": "linux-auth", "type": "linux_auth", "path": str(log_path)}],
        batch_size=2,
    )
    client = FakeClient()
    runner = AgentRunner(config, client=client, hostname="web-01", now_fn=lambda: NOW, log_fn=_logger())

    assert runner.run(once=True) == 0

    # 5 events, batch size 2 -> 2, 2, 1.
    assert [len(batch) for batch in client.sent] == [2, 2, 1]
    first = client.sent[0][0]
    assert first["event_type"] == "login"
    assert first["user"] == "user0"
    assert first["asset"]["hostname"] == "web-01"
    assert first["raw"]["outcome"] == "success"
    assert client.heartbeats == [{"hostname": "web-01", "pending": 0}]
    assert runner.spool.count() == 0
    checkpoint = runner.checkpoints.get("linux-auth")
    assert checkpoint["offset"] == os.path.getsize(log_path)

    # A new runner on the same state folder must not send the old lines again.
    restarted = AgentRunner(config, client=FakeClient(), hostname="web-01", now_fn=lambda: NOW)
    restarted.tick(heartbeat_forced=True)
    assert restarted.client.sent == []

    # New lines are read from the saved offset only.
    with open(log_path, "a", encoding="utf-8") as stream:
        stream.write(_auth_line(9) + "\n")
    restarted.tick(heartbeat_forced=True)
    assert [len(b) for b in restarted.client.sent] == [1]
    assert restarted.client.sent[0][0]["user"] == "user9"


def test_partial_last_line_waits_until_it_is_complete(tmp_path):
    log_path = tmp_path / "auth.log"
    first = _auth_line(1)
    second = _auth_line(2)
    _write(log_path, first + "\n" + second[:20])
    config = _config(tmp_path, [{"name": "auth", "type": "linux_auth", "path": str(log_path)}])
    client = FakeClient()
    runner = AgentRunner(config, client=client, hostname="web-01", now_fn=lambda: NOW)

    runner.tick(heartbeat_forced=True)
    assert len(client.sent) == 1
    assert len(client.sent[0]) == 1
    # Offset stops before the incomplete line.
    assert runner.checkpoints.get("auth")["offset"] == len(first) + 1

    with open(log_path, "a", encoding="utf-8") as stream:
        stream.write(second[20:] + "\n")
    runner.tick(heartbeat_forced=True)
    assert len(client.sent) == 2
    assert client.sent[1][0]["user"] == "user2"


def test_events_stay_in_spool_while_api_is_down_then_send_once(tmp_path):
    log_path = tmp_path / "auth.log"
    _write(log_path, "\n".join(_auth_line(i) for i in range(4)) + "\n")
    config = _config(
        tmp_path,
        [{"name": "linux-auth", "type": "linux_auth", "path": str(log_path)}],
        batch_size=3,
    )
    down = FakeClient(fail_with=TransportError("cannot reach the API"))
    runner = AgentRunner(config, client=down, hostname="web-01", now_fn=lambda: NOW)

    # Tick 1: API down. Nothing lost: all 4 events are in the spool.
    assert runner.tick(heartbeat_forced=True) is False
    assert down.sent == []
    assert runner.spool.count() == 4
    # The cursor still moved on: the lines are already safely on disk.
    assert runner.checkpoints.get("linux-auth")["offset"] == os.path.getsize(log_path)

    # Tick 2: still down; more events arrive and join the spool.
    with open(log_path, "a", encoding="utf-8") as stream:
        stream.write(_auth_line(8) + "\n")
    assert runner.tick(heartbeat_forced=True) is False
    assert runner.spool.count() == 5

    # Tick 3: new runner (restart) with a working client. All 5 are sent in batches.
    up = FakeClient()
    restarted = AgentRunner(config, client=up, hostname="web-01", now_fn=lambda: NOW)
    assert restarted.tick(heartbeat_forced=True) is True
    assert [len(b) for b in up.sent] == [3, 2]
    assert sum(len(b) for b in up.sent) == 5
    # The flush runs before the heartbeat, so the heartbeat reports 0 pending.
    assert up.heartbeats == [{"hostname": "web-01", "pending": 0}]
    assert restarted.spool.count() == 0
    restarted.tick(heartbeat_forced=True)
    assert sum(len(b) for b in up.sent) == 5  # nothing sent twice


def test_api_500_keeps_the_batch_for_retry(tmp_path, caplog):
    log_path = tmp_path / "auth.log"
    _write(log_path, _auth_line(0) + "\n")
    config = _config(tmp_path, [{"name": "a", "type": "linux_auth", "path": str(log_path)}])
    client = FakeClient(fail_with=ApiError(500, "database reset"), fail_times=1)
    runner = AgentRunner(config, client=client, hostname="web-01", now_fn=lambda: NOW)

    with caplog.at_level(logging.INFO, logger="test-agent"):
        runner.tick(heartbeat_forced=True)
    assert "will be retried" in caplog.text
    assert runner.spool.count() == 1

    runner.tick(heartbeat_forced=True)  # second try (fail_times used up) succeeds
    assert runner.spool.count() == 0
    assert sum(len(b) for b in client.sent) == 1


def test_revoked_key_is_logged_and_events_are_kept(tmp_path, caplog):
    log_path = tmp_path / "auth.log"
    _write(log_path, _auth_line(0) + "\n")
    config = _config(tmp_path, [{"name": "a", "type": "linux_auth", "path": str(log_path)}])
    client = FakeClient(fail_with=AuthError(401, "The ingest API key is not valid."))
    runner = AgentRunner(config, client=client, hostname="web-01", now_fn=lambda: NOW)

    with caplog.at_level(logging.INFO, logger="test-agent"):
        ok = runner.tick(heartbeat_forced=True)
    assert ok is False
    assert "rejected the ingest key" in caplog.text
    assert "not valid" in caplog.text
    assert "Check the key" in caplog.text
    # Nothing is thrown away while the key problem is fixed.
    assert runner.spool.count() == 1
    assert runner.checkpoints.get("a")["offset"] == os.path.getsize(log_path)


def test_missing_log_file_is_skipped_and_logged(tmp_path, caplog):
    missing = tmp_path / "not-yet.log"
    config = _config(tmp_path, [{"name": "a", "type": "linux_auth", "path": str(missing)}])
    runner = AgentRunner(config, client=FakeClient(), hostname="web-01", now_fn=lambda: NOW)
    with caplog.at_level(logging.WARNING, logger="test-agent"):
        ok = runner.tick(heartbeat_forced=True)
    assert ok is True
    assert "does not exist" in caplog.text

    _write(missing, _auth_line(0) + "\n")
    runner.tick(heartbeat_forced=True)
    assert sum(len(b) for b in runner.client.sent) == 1


def test_json_lines_and_csv_sources_end_to_end(tmp_path):
    json_path = tmp_path / "events.jsonl"
    csv_path = tmp_path / "events.csv"
    _write(
        json_path,
        '{"timestamp": "2026-12-15T07:00:00Z", "event_type": "login", "user": "alice", "hostname": "ws-07"}\n'
        "not json\n"
        '{"timestamp": "2026-12-15T07:01:00Z", "event_type": "process_start", "user": "alice", "hostname": "ws-07", "process_name": "cmd.exe"}\n',
    )
    _write(
        csv_path,
        "timestamp,event_type,username,hostname,process_name,outcome\n"
        "2026-12-15T07:02:00Z,login,bob,ws-08,,success\n"
        "bad-time,login,bob,ws-08,,success\n",
    )
    config = _config(
        tmp_path,
        [
            {"name": "app-json", "type": "json_lines", "path": str(json_path)},
            {"name": "app-csv", "type": "csv", "path": str(csv_path)},
        ],
    )
    client = FakeClient()
    runner = AgentRunner(config, client=client, hostname="agent-host", now_fn=lambda: NOW)
    runner.tick(heartbeat_forced=True)
    sent = [event for batch in client.sent for event in batch]
    assert len(sent) == 3
    types = [e["event_type"] for e in sent]
    assert types == ["login", "process_start", "login"]
    assert sent[0]["asset"]["hostname"] == "ws-07"
    assert sent[2]["asset"]["hostname"] == "ws-08"


def test_windows_source_type_on_linux_fails_with_clear_message(tmp_path):
    if os.name == "nt":
        pytest.skip("this check is for non-Windows machines")
    config = _config(tmp_path, [{"name": "win", "type": "windows_security"}])
    runner = AgentRunner(config, client=FakeClient(), hostname="pc-01")
    with pytest.raises(WindowsLogUnavailable) as info:
        runner.run(once=True)
    text = str(info.value)
    assert "Source 'win'" in text
    assert "Windows Security event log" in text
    assert "not Windows" in text


def test_heartbeat_is_sent_at_interval_not_every_tick(tmp_path):
    log_path = tmp_path / "auth.log"
    _write(log_path, "")
    config = _config(
        tmp_path,
        [{"name": "a", "type": "linux_auth", "path": str(log_path)}],
        heartbeat_interval_seconds=300,
    )
    clock = {"now": NOW}
    client = FakeClient()
    runner = AgentRunner(config, client=client, hostname="web-01", now_fn=lambda: clock["now"])
    runner.tick()
    runner.tick()
    assert len(client.heartbeats) == 1
    clock["now"] = NOW.replace(minute=6)
    runner.tick()
    assert len(client.heartbeats) == 2


def test_config_example_loads_and_bad_configs_are_rejected(tmp_path):
    example = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config.example.json")
    with open(example, "r", encoding="utf-8") as stream:
        raw = json.load(stream)
    assert raw["api_key"].startswith("tg_paste")
    # The example still has the placeholder key, so loading it is refused.
    with pytest.raises(ConfigError) as info:
        load_config(example)
    assert "api_key" in str(info.value)

    raw["api_key"] = "tg_real_key_123"
    path = tmp_path / "ok.json"
    path.write_text(json.dumps(raw), encoding="utf-8")
    config = load_config(path)
    assert len(config.sources) == 4
    assert [s.type for s in config.sources] == [
        "linux_auth",
        "windows_security",
        "json_lines",
        "csv",
    ]
    assert config.batch_size == 50

    bad = tmp_path / "bad.json"
    bad.write_text(json.dumps({**raw, "api_key": "tg_x", "sources": [{"name": "x", "type": "nope"}]}))
    with pytest.raises(ConfigError) as info:
        load_config(bad)
    assert "Allowed types" in str(info.value)

    bad.write_text(json.dumps({**raw, "api_key": "tg_x", "sources": [{"name": "x", "type": "csv"}]}))
    with pytest.raises(ConfigError) as info:
        load_config(bad)
    assert "needs a 'path'" in str(info.value)

    bad.write_text(json.dumps({**raw, "api_key": "tg_x", "batch_size": 0}))
    with pytest.raises(ConfigError) as info:
        load_config(bad)
    assert "batch_size" in str(info.value)

    with pytest.raises(ConfigError) as info:
        load_config(tmp_path / "missing.json")
    assert "not found" in str(info.value)


def test_new_log_file_after_rotation_is_read_from_start(tmp_path):
    log_path = tmp_path / "auth.log"
    _write(log_path, _auth_line(0) + "\n" + _auth_line(1) + "\n")
    first_lines, cursor = read_new_lines(log_path, {})
    assert len(first_lines) == 2
    # Same size, new inode -> a rotated file.
    os.remove(log_path)
    _write(log_path, _auth_line(5) + "\n" + _auth_line(6) + "\n")
    lines, new_cursor = read_new_lines(log_path, {**cursor, "inode": -1})
    assert len(lines) == 2
    assert "user5" in lines[0]
    assert new_cursor["offset"] == os.path.getsize(log_path)
    # A shorter file than the saved offset also restarts from 0.
    _write(log_path, _auth_line(7) + "\n")
    lines, _ = read_new_lines(log_path, {"offset": 500, "inode": new_cursor["inode"]})
    assert len(lines) == 1 and "user7" in lines[0]


def test_checkpoint_store_survives_damaged_file(tmp_path):
    path = tmp_path / "checkpoints.json"
    store = CheckpointStore(path)
    store.set("a", {"offset": 42, "inode": 1})
    again = CheckpointStore(path)
    assert again.get("a") == {"offset": 42, "inode": 1}
    path.write_text("{broken", encoding="utf-8")
    damaged = CheckpointStore(path)
    assert damaged.get("a") == {}


def test_spool_append_read_and_replace(tmp_path):
    spool = SpoolBuffer(tmp_path / "spool.jsonl")
    spool.append([{"a": 1}, {"a": 2}])
    spool.append([{"a": 3}])
    assert spool.count() == 3
    spool.write_all([{"a": 3}])
    assert spool.read_all() == [{"a": 3}]
