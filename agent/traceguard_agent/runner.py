"""Agent loop: read sources, spool events, send batches, heartbeat.

Order of work in one tick:

1. Read every source from its saved cursor.
2. Write the new events to the local spool, then save the new cursor.
   (So a crash after this point never loses events and never re-reads a line.)
3. Send spooled events to the API in batches. A batch leaves the spool only
   after the API accepts it (HTTP 201). If the API is down the events stay on
   disk and the next tick tries again.
4. Send a heartbeat (host name, agent version, pending count) when it is due.
"""

from __future__ import annotations

import logging
import os
import platform
import socket
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import __version__
from .buffer import SpoolBuffer
from .checkpoint import CheckpointStore, read_new_lines
from .client import ApiError, AuthError, IngestClient, TransportError
from .config import AgentConfig, SourceConfig
from .normalize import NormalizedEvent, utc_now
from .parsers import (
    WindowsLogUnavailable,
    parse_auth_lines,
    parse_csv,
    parse_json_line,
    read_windows_security,
)

log = logging.getLogger("traceguard_agent")


class SourceUnavailable(RuntimeError):
    """A source cannot be read: for example the log file is missing."""


class AgentRunner:
    def __init__(
        self,
        config: AgentConfig,
        client: IngestClient | None = None,
        hostname: str | None = None,
        os_name: str | None = None,
        now_fn=utc_now,
        sleep_fn=time.sleep,
        log_fn=log,
    ):
        self.config = config
        self.client = client or IngestClient(config.api_base_url, config.api_key)
        self.hostname = config.hostname or hostname or socket.gethostname() or "unknown-host"
        self.os_name = config.os_name or os_name or platform.system() or "Unknown"
        state_dir = Path(config.state_dir)
        self.checkpoints = CheckpointStore(state_dir / "checkpoints.json")
        self.spool = SpoolBuffer(state_dir / "spool.jsonl")
        self.now_fn = now_fn
        self.sleep_fn = sleep_fn
        self.log = log_fn
        self._last_heartbeat: datetime | None = None
        self._reported_missing: set[str] = set()

    # ------------------------------------------------------------------ sources
    def validate_sources(self) -> None:
        """Fail at startup with a clear message when a source cannot work here.

        A Windows event log source on a non-Windows machine is a hard error.
        A missing log file is only a warning: the file may appear later (for
        example a service that starts after the agent).
        """
        for source in self.config.sources:
            if source.type == "windows_security" and os.name != "nt":
                raise WindowsLogUnavailable(
                    f"Source '{source.name}' reads the Windows Security event log, "
                    "but this machine is not Windows. Remove that source from the "
                    "config, or run the agent on Windows as Administrator."
                )
            if source.kind == "file" and source.path and not os.path.exists(source.path):
                self.log.warning(
                    "Source '%s': file %s does not exist yet. "
                    "It will be read when the file appears.",
                    source.name,
                    source.path,
                )

    def _events_to_payloads(self, source: SourceConfig, events: list[NormalizedEvent]) -> list[dict]:
        payloads = []
        for event in events:
            if not event.hostname:
                event.hostname = source.hostname or self.hostname
            if not event.os_name:
                event.os_name = source.os_name or self.os_name
            payloads.append(event.to_payload())
        return payloads

    def _collect_file_source(self, source: SourceConfig) -> int:
        assert source.path is not None
        if not os.path.exists(source.path):
            if source.name not in self._reported_missing:
                self._reported_missing.add(source.name)
                self.log.warning("Source '%s': %s does not exist. Skipping.", source.name, source.path)
            return 0
        self._reported_missing.discard(source.name)
        cursor = self.checkpoints.get(source.name)
        lines, new_cursor = read_new_lines(source.path, cursor)
        if not lines:
            return 0
        host = source.hostname or self.hostname
        labels = source.os_name or self.os_name
        skipped = 0
        if source.type == "linux_auth":
            events = parse_auth_lines(lines, hostname=host, now=self.now_fn(), os_name=labels)
        elif source.type == "json_lines":
            events = []
            for line in lines:
                try:
                    event = parse_json_line(
                        line, source="json_lines", hostname=host, os_name=labels
                    )
                except ValueError:
                    skipped += 1
                    continue
                if event is not None:
                    events.append(event)
        elif source.type == "csv":
            events, skipped = parse_csv(
                "\n".join(lines) + "\n", source="csv", hostname=host, os_name=labels
            )
        else:  # pragma: no cover - config.load_config rejects other types
            return 0
        payloads = self._events_to_payloads(source, events)
        # Durable order: spool first, cursor second.
        self.spool.append(payloads)
        self.checkpoints.set(source.name, new_cursor)
        if skipped:
            self.log.warning(
                "Source '%s': skipped %d line(s) that were not readable events.",
                source.name,
                skipped,
            )
        self.log.info(
            "Source '%s': read %d line(s), %d event(s) spooled.",
            source.name,
            len(lines),
            len(payloads),
        )
        return len(payloads)

    def _collect_windows_source(self, source: SourceConfig) -> int:
        cursor = self.checkpoints.get(source.name)
        try:
            last_record = int(cursor.get("last_record_id", 0) or 0)
        except (TypeError, ValueError):
            last_record = 0
        events, new_last = read_windows_security(last_record, source.max_events)
        if not events and new_last == last_record:
            return 0
        payloads = self._events_to_payloads(source, events)
        self.spool.append(payloads)
        self.checkpoints.set(source.name, {"last_record_id": new_last})
        self.log.info(
            "Source '%s': read %d event(s) up to record %d.",
            source.name,
            len(payloads),
            new_last,
        )
        return len(payloads)

    def collect(self) -> int:
        """Read every source once. Returns the number of new events spooled."""
        total = 0
        for source in self.config.sources:
            try:
                if source.kind == "windows_security":
                    total += self._collect_windows_source(source)
                else:
                    total += self._collect_file_source(source)
            except WindowsLogUnavailable as error:
                self.log.error("Source '%s': %s", source.name, error)
            except SourceUnavailable as error:
                self.log.error("Source '%s': %s", source.name, error)
            except OSError as error:
                self.log.error("Source '%s': cannot read the log: %s", source.name, error)
            except Exception as error:  # keep the agent alive on an unexpected error
                self.log.exception("Source '%s': unexpected error: %s", source.name, error)
        return total

    # ------------------------------------------------------------------- sending
    def flush(self) -> bool:
        """Send spooled events in batches. Returns True when the spool is empty."""
        events = self.spool.read_all()
        if not events:
            return True
        sent_total = 0
        while events:
            batch = events[: self.config.batch_size]
            try:
                result = self.client.send_events(batch)
            except AuthError as error:
                self.log.error(
                    "API rejected the ingest key (HTTP %s): %s. "
                    "%d event(s) stay in the local spool. "
                    "Check the key in the config file or create a new key.",
                    error.status,
                    error.message,
                    len(events),
                )
                return False
            except (ApiError, TransportError) as error:
                self.log.warning(
                    "Could not send %d event(s): %s. "
                    "They stay in the local spool and will be retried.",
                    len(batch),
                    error,
                )
                if sent_total:
                    self.spool.write_all(events)
                return False
            stored = result.get("stored", len(batch)) if isinstance(result, dict) else len(batch)
            events = events[len(batch):]
            self.spool.write_all(events)
            sent_total += len(batch)
            self.log.info(
                "Sent batch of %d event(s); API stored %s. %d event(s) still spooled.",
                len(batch),
                stored,
                len(events),
            )
        if sent_total:
            self.log.info("All spooled events sent (%d this tick).", sent_total)
        return True

    # ---------------------------------------------------------------- heartbeat
    def heartbeat(self, force: bool = False) -> bool:
        now = self.now_fn()
        if not force and self._last_heartbeat is not None:
            due = self._last_heartbeat + timedelta(seconds=self.config.heartbeat_interval_seconds)
            if now < due:
                return True
        pending = self.spool.count()
        try:
            answer = self.client.heartbeat(self.hostname, pending=pending)
        except AuthError as error:
            self.log.error(
                "Heartbeat rejected (HTTP %s): %s. Check the API key.",
                error.status,
                error.message,
            )
            return False
        except (ApiError, TransportError) as error:
            self.log.warning("Heartbeat failed: %s. Will retry.", error)
            return False
        self._last_heartbeat = now
        org = answer.get("organisation") if isinstance(answer, dict) else ""
        events_received = answer.get("events_received") if isinstance(answer, dict) else None
        self.log.info(
            "Heartbeat ok: host=%s agent=%s organisation=%s events_received=%s pending=%d",
            self.hostname,
            self.client.agent_version,
            org or "?",
            events_received if events_received is not None else "?",
            pending,
        )
        return True

    # --------------------------------------------------------------------- loop
    def tick(self, heartbeat_forced: bool = False) -> bool:
        """One full poll: collect, flush, heartbeat. True when all data is sent."""
        self.collect()
        delivered = self.flush()
        self.heartbeat(force=heartbeat_forced)
        return delivered

    def run(self, once: bool = False) -> int:
        """Run until stopped (Ctrl+C) or, with ``once``, for one tick."""
        self.validate_sources()
        self.log.info(
            "TRACEGUARD agent %s starting: host=%s os=%s api=%s sources=%d state=%s",
            __version__,
            self.hostname,
            self.os_name,
            self.config.api_base_url,
            len(self.config.sources),
            self.config.state_dir,
        )
        if self.spool.count():
            self.log.info("%d event(s) from an earlier run wait in the spool.", self.spool.count())
        if once:
            ok = self.tick(heartbeat_forced=True)
            return 0 if ok else 1
        try:
            while True:
                self.tick()
                self.sleep_fn(self.config.poll_interval_seconds)
        except KeyboardInterrupt:
            self.log.info("Stopped by user.")
            return 0
