"""Parser for the Linux auth log: /var/log/auth.log or /var/log/secure.

Supported records (classic syslog and ISO-8601 timestamp form):

  sshd  Accepted <method> for <user> from <ip> port <port> ssh2
  sshd  Failed <method> for [invalid user ]<user> from <ip> port <port> ssh2
  sshd  Invalid user <user> from <ip> port <port>
  sudo  <user> : TTY=<tty> ; PWD=<dir> ; USER=<target> ; COMMAND=<command>

Accepted SSH logins become ``login`` events, so the Behaviour and Footprint
engines treat them as logins. Failed and invalid-user logins become
``login_failed`` events with outcome "failure"; they do not count as logins.
A sudo command becomes ``process_start`` with the command as the process.
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from ..normalize import NormalizedEvent, base_name, parse_utc, utc_now

SOURCE = "linux_auth"

_MONTHS = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Classic syslog: "Dec 15 07:36:46 host sshd[1234]: message"
_SYSLOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)
# ISO timestamp: "2026-12-15T07:36:46.123456+00:00 host sshd[1234]: message"
_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<program>[^\s:\[]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<message>.*)$"
)

_SSH_ACCEPTED_RE = re.compile(
    r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_FAILED_RE = re.compile(
    r"Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_INVALID_RE = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_SUDO_RE = re.compile(
    r"^(?P<user>[^\s:]+) : TTY=(?P<tty>\S+) ; PWD=(?P<pwd>.*?) ; USER=(?P<target>\S+) ; "
    r"COMMAND=(?P<command>.+)$"
)


def _syslog_time(month: str, day: int, clock: str, now: datetime) -> datetime | None:
    """Build a UTC datetime for a year-less syslog stamp.

    The year is the current year. If that lands more than one day in the
    future, the stamp belongs to the previous year (December log read in
    January).
    """
    try:
        hour, minute, second = (int(part) for part in clock.split(":"))
        stamp = datetime(
            now.year, _MONTHS[month], day, hour, minute, second, tzinfo=timezone.utc
        )
    except (KeyError, ValueError):
        return None
    if stamp > now + timedelta(days=1):
        try:
            stamp = stamp.replace(year=now.year - 1)
        except ValueError:
            return None
    return stamp


def _split_line(line: str, now: datetime) -> tuple[datetime, str, str, str, str | None] | None:
    """Return (timestamp, host, program, pid, message) or None."""
    text = line.rstrip("\r\n")
    if not text.strip():
        return None
    match = _ISO_RE.match(text)
    if match:
        when = parse_utc(match.group("ts"))
        if when is None:
            return None
        return (
            when,
            match.group("host"),
            match.group("program"),
            match.group("pid"),
            match.group("message"),
        )
    match = _SYSLOG_RE.match(text)
    if not match:
        return None
    when = _syslog_time(match.group("month"), int(match.group("day")), match.group("time"), now)
    if when is None:
        return None
    return (
        when,
        match.group("host"),
        match.group("program"),
        match.group("pid"),
        match.group("message"),
    )


def parse_auth_line(
    line: str,
    hostname: str | None = None,
    now: datetime | None = None,
    os_name: str = "Linux",
) -> NormalizedEvent | None:
    """Parse one auth log line. Returns None for lines that are not events."""
    now = now or utc_now()
    parts = _split_line(line, now)
    if parts is None:
        return None
    when, host, program, pid, message = parts
    assert message is not None
    host = hostname or host
    program = program.lower()

    if program == "sshd":
        match = _SSH_ACCEPTED_RE.search(message)
        if match:
            return NormalizedEvent(
                event_type="login",
                timestamp=when,
                source=SOURCE,
                user=match.group("user"),
                hostname=host,
                src_ip=match.group("ip"),
                outcome="success",
                os_name=os_name,
                raw={
                    "service": "ssh",
                    "action": "accepted",
                    "auth_method": match.group("method"),
                    "port": int(match.group("port")),
                    "pid": pid,
                    "program": program,
                },
            )
        match = _SSH_FAILED_RE.search(message)
        if match:
            invalid = bool(match.group("invalid"))
            return NormalizedEvent(
                event_type="login_failed",
                timestamp=when,
                source=SOURCE,
                user=match.group("user"),
                hostname=host,
                src_ip=match.group("ip"),
                outcome="failure",
                os_name=os_name,
                raw={
                    "service": "ssh",
                    "action": "failed_password",
                    "reason": "invalid_user" if invalid else "failed_password",
                    "auth_method": match.group("method"),
                    "invalid_user": invalid,
                    "port": int(match.group("port")),
                    "pid": pid,
                    "program": program,
                },
            )
        match = _SSH_INVALID_RE.search(message)
        if match:
            return NormalizedEvent(
                event_type="login_failed",
                timestamp=when,
                source=SOURCE,
                user=match.group("user"),
                hostname=host,
                src_ip=match.group("ip"),
                outcome="failure",
                os_name=os_name,
                raw={
                    "service": "ssh",
                    "action": "invalid_user",
                    "reason": "invalid_user",
                    "invalid_user": True,
                    "port": int(match.group("port")),
                    "pid": pid,
                    "program": program,
                },
            )
        return None

    if program == "sudo":
        match = _SUDO_RE.search(message)
        if match:
            command = match.group("command").strip()
            return NormalizedEvent(
                event_type="process_start",
                timestamp=when,
                source=SOURCE,
                user=match.group("user"),
                hostname=host,
                process_name=base_name(command.split()[0]) if command else "sudo",
                command_line=command,
                parent_process="sudo",
                outcome="success",
                os_name=os_name,
                raw={
                    "service": "sudo",
                    "mechanism": "sudo",
                    "target_user": match.group("target"),
                    "tty": match.group("tty"),
                    "pwd": match.group("pwd"),
                    "pid": pid,
                    "program": program,
                },
            )
        return None

    return None


def parse_auth_lines(
    lines,
    hostname: str | None = None,
    now: datetime | None = None,
    os_name: str = "Linux",
) -> list[NormalizedEvent]:
    """Parse many auth log lines, skipping lines that are not events."""
    now = now or utc_now()
    events: list[NormalizedEvent] = []
    for line in lines:
        try:
            event = parse_auth_line(line, hostname=hostname, now=now, os_name=os_name)
        except Exception:  # one bad line must not stop the batch
            event = None
        if event is not None:
            events.append(event)
    return events
