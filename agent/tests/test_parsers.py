"""Parser tests with real sample log lines and Windows XML."""

from datetime import datetime, timezone

import pytest

from traceguard_agent.parsers import (
    WindowsLogUnavailable,
    parse_auth_line,
    parse_auth_lines,
    parse_csv,
    parse_event_xml,
    parse_json_line,
    read_windows_security,
)

NOW = datetime(2026, 12, 15, 12, 0, 0, tzinfo=timezone.utc)

AUTH_LINES = [
    "Dec 15 07:36:46 web-01 sshd[1234]: Accepted password for alice from 203.0.113.10 port 51422 ssh2",
    "Dec 15 07:36:50 web-01 sshd[1235]: Failed password for bob from 203.0.113.10 port 51423 ssh2",
    "Dec 15 07:36:51 web-01 sshd[1236]: Failed password for invalid user admin from 198.51.100.7 port 40122 ssh2",
    "Dec 15 07:36:52 web-01 sshd[1237]: Invalid user oracle from 198.51.100.8 port 40123",
    "Dec 15 07:37:00 web-01 sudo:   alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow",
    "Dec 15 07:38:00 web-01 CRON[1238]: pam_unix(cron:session): session opened for user root",
    "Dec 15 07:38:05 web-01 sshd[1239]: Accepted publickey for carol from 192.0.2.44 port 60022 ssh2: RSA SHA256:abc",
]


def test_linux_auth_parses_all_four_event_kinds():
    events = parse_auth_lines(AUTH_LINES, now=NOW)
    assert len(events) == 6  # the cron line is not an event

    login = events[0]
    assert login.event_type == "login"
    assert login.user == "alice"
    assert login.hostname == "web-01"
    assert login.src_ip == "203.0.113.10"
    assert login.outcome == "success"
    assert login.timestamp == datetime(2026, 12, 15, 7, 36, 46, tzinfo=timezone.utc)
    payload = login.to_payload()
    assert payload["event_type"] == "login"
    assert payload["timestamp"] == "2026-12-15T07:36:46.000Z"
    assert payload["src_ip"] == "203.0.113.10"
    assert payload["asset"]["hostname"] == "web-01"
    assert payload["raw"]["auth_method"] == "password"
    assert payload["raw"]["outcome"] == "success"
    assert "network" not in payload  # a login is not a flow by itself

    failed = events[1]
    assert failed.event_type == "login_failed"
    assert failed.user == "bob"
    assert failed.outcome == "failure"
    assert failed.raw["reason"] == "failed_password"
    assert failed.raw["invalid_user"] is False

    invalid_user = events[2]
    assert invalid_user.event_type == "login_failed"
    assert invalid_user.user == "admin"
    assert invalid_user.src_ip == "198.51.100.7"
    assert invalid_user.raw["reason"] == "invalid_user"
    assert invalid_user.raw["invalid_user"] is True

    invalid_short = events[3]
    assert invalid_short.event_type == "login_failed"
    assert invalid_short.user == "oracle"
    assert invalid_short.raw["action"] == "invalid_user"

    sudo = events[4]
    assert sudo.event_type == "process_start"
    assert sudo.user == "alice"
    assert sudo.process_name == "cat"
    assert sudo.command_line == "/usr/bin/cat /etc/shadow"
    assert sudo.raw["target_user"] == "root"
    assert sudo.raw["mechanism"] == "sudo"
    sudo_payload = sudo.to_payload()
    assert sudo_payload["process"]["name"] == "cat"
    assert sudo_payload["process"]["command_line"] == "/usr/bin/cat /etc/shadow"

    # Publickey logins with a trailing key comment are still accepted logins.
    assert events[5].user == "carol"
    assert events[5].raw["auth_method"] == "publickey"


def test_linux_auth_iso_timestamp_and_host_override():
    line = "2026-12-15T07:45:01.123456+00:00 web-01 sshd[55]: Accepted password for dave from 10.0.0.9 port 2222 ssh2"
    event = parse_auth_line(line, hostname="web-01.prod", now=NOW)
    assert event is not None
    assert event.hostname == "web-01.prod"
    assert event.timestamp == datetime(2026, 12, 15, 7, 45, 1, 123456, tzinfo=timezone.utc)


def test_linux_auth_new_year_rollover_uses_previous_year():
    event = parse_auth_line(
        "Dec 31 23:59:59 web-01 sshd[1]: Accepted password for alice from 203.0.113.10 port 22 ssh2",
        now=datetime(2027, 1, 1, 0, 0, 30, tzinfo=timezone.utc),
    )
    assert event is not None
    assert event.timestamp.year == 2026


def test_linux_auth_ignores_noise_and_bad_lines():
    assert parse_auth_line("", now=NOW) is None
    assert parse_auth_line("not a syslog line", now=NOW) is None
    assert parse_auth_line(
        "Dec 15 07:36:46 web-01 sshd[1]: Connection closed by 203.0.113.10 port 51424", now=NOW
    ) is None


WIN_4624 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <Provider Name='Microsoft-Windows-Security-Auditing'/>
    <EventID>4624</EventID>
    <TimeCreated SystemTime='2026-12-15T07:10:00.1234567Z'/>
    <EventRecordID>1050</EventRecordID>
    <Computer>WS-01.corp.local</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>alice</Data>
    <Data Name='TargetDomainName'>CORP</Data>
    <Data Name='LogonType'>10</Data>
    <Data Name='IpAddress'>203.0.113.50</Data>
    <Data Name='IpPort'>51500</Data>
    <Data Name='WorkstationName'>LAPTOP-7</Data>
  </EventData>
</Event>"""

WIN_4625 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <EventID>4625</EventID>
    <TimeCreated SystemTime='2026-12-15T07:11:00.0000000Z'/>
    <EventRecordID>1051</EventRecordID>
    <Computer>WS-01.corp.local</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>bob</Data>
    <Data Name='TargetDomainName'>CORP</Data>
    <Data Name='LogonType'>3</Data>
    <Data Name='IpAddress'>203.0.113.99</Data>
    <Data Name='Status'>0xc000006d</Data>
    <Data Name='SubStatus'>0xc000006a</Data>
  </EventData>
</Event>"""

WIN_4648 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <EventID>4648</EventID>
    <TimeCreated SystemTime='2026-12-15T07:12:00.0000000Z'/>
    <EventRecordID>1052</EventRecordID>
    <Computer>WS-01.corp.local</Computer>
  </System>
  <EventData>
    <Data Name='SubjectUserName'>alice</Data>
    <Data Name='TargetUserName'>administrator</Data>
    <Data Name='TargetServerName'>DC-01</Data>
    <Data Name='IpAddress'>10.0.0.5</Data>
    <Data Name='ProcessName'>C:\\Windows\\System32\\runas.exe</Data>
  </EventData>
</Event>"""

WIN_4688 = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <EventID>4688</EventID>
    <TimeCreated SystemTime='2026-12-15T07:13:00.0000000Z'/>
    <EventRecordID>1053</EventRecordID>
    <Computer>WS-01.corp.local</Computer>
  </System>
  <EventData>
    <Data Name='SubjectUserName'>alice</Data>
    <Data Name='NewProcessName'>C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe</Data>
    <Data Name='CommandLine'>powershell.exe -NoP -enc SQBFAFgA</Data>
    <Data Name='ParentProcessName'>C:\\Windows\\explorer.exe</Data>
    <Data Name='TokenElevationType'>%%1938</Data>
  </EventData>
</Event>"""

WIN_MACHINE_LOGON = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <EventID>4624</EventID>
    <TimeCreated SystemTime='2026-12-15T07:14:00.0000000Z'/>
    <EventRecordID>1054</EventRecordID>
    <Computer>WS-01.corp.local</Computer>
  </System>
  <EventData>
    <Data Name='TargetUserName'>WS-01$</Data>
    <Data Name='LogonType'>5</Data>
    <Data Name='IpAddress'>-</Data>
  </EventData>
</Event>"""

WIN_NOISE = """<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>
  <System>
    <EventID>4689</EventID>
    <TimeCreated SystemTime='2026-12-15T07:15:00.0000000Z'/>
    <EventRecordID>1055</EventRecordID>
    <Computer>WS-01.corp.local</Computer>
  </System>
  <EventData><Data Name='SubjectUserName'>alice</Data></EventData>
</Event>"""


def test_windows_xml_parses_4624_4625_4648_4688():
    xml = "<?xml version='1.0' encoding='utf-8' standalone='yes'?>" + "".join(
        [WIN_4624, WIN_4625, WIN_4648, WIN_4688, WIN_MACHINE_LOGON, WIN_NOISE]
    )
    events = parse_event_xml(xml)
    assert [e.event_type for e in events] == [
        "login",
        "login_failed",
        "explicit_credentials",
        "process_start",
    ]

    login = events[0]
    assert login.user == "alice"
    assert login.hostname == "WS-01.corp.local"
    assert login.src_ip == "203.0.113.50"
    assert login.outcome == "success"
    assert login.timestamp == datetime(2026, 12, 15, 7, 10, 0, 123456, tzinfo=timezone.utc)
    assert login.raw["event_id"] == 4624
    assert login.raw["event_record_id"] == 1050
    assert login.raw["LogonType"] == "10"
    payload = login.to_payload()
    assert payload["event_type"] == "login"
    assert payload["asset"] == {"hostname": "WS-01.corp.local", "os": "Windows"}
    assert payload["src_ip"] == "203.0.113.50"
    assert payload["raw"]["outcome"] == "success"

    failed = events[1]
    assert failed.event_type == "login_failed"
    assert failed.user == "bob"
    assert failed.outcome == "failure"
    assert failed.raw["Status"] == "0xc000006d"
    assert failed.raw["SubStatus"] == "0xc000006a"

    explicit = events[2]
    assert explicit.event_type == "explicit_credentials"
    assert explicit.user == "administrator"
    assert explicit.process_name == "runas.exe"
    assert explicit.raw["SubjectUserName"] == "alice"
    assert explicit.raw["TargetServerName"] == "DC-01"

    process = events[3]
    assert process.event_type == "process_start"
    assert process.user == "alice"
    assert process.process_name == "powershell.exe"
    assert process.command_line == "powershell.exe -NoP -enc SQBFAFgA"
    assert process.parent_process == "explorer.exe"
    assert process.raw["NewProcessName"].endswith("powershell.exe")


def test_windows_xml_wrapped_in_events_element():
    xml = f"<Events>{WIN_4688}</Events>"
    events = parse_event_xml(xml)
    assert len(events) == 1
    assert events[0].event_type == "process_start"


def _fake_runner(stdout="", returncode=0, stderr="", exc=None):
    calls = []

    def runner(command, **kwargs):
        calls.append(command)
        if exc is not None:
            raise exc

        class Result:
            pass

        result = Result()
        result.stdout = stdout
        result.stderr = stderr
        result.returncode = returncode
        return result

    runner.calls = calls
    return runner


def test_windows_reader_uses_wevtutil_query_with_last_record():
    runner = _fake_runner(stdout=WIN_4624 + WIN_4688)
    events, last = read_windows_security(last_record_id=1049, max_events=50, runner=runner, which="nt")
    assert [e.event_type for e in events] == ["login", "process_start"]
    assert last == 1053
    command = runner.calls[0]
    assert command[0] == "wevtutil"
    assert command[1] == "qe"
    assert command[2] == "Security"
    assert "EventRecordID > 1049" in command[3]
    for event_id in ("4624", "4625", "4648", "4688"):
        assert f"EventID={event_id}" in command[3]
    assert "/c:50" in command
    assert "/f:xml" in command


def test_windows_reader_no_new_events_keeps_checkpoint():
    runner = _fake_runner(stdout="")
    events, last = read_windows_security(last_record_id=1055, runner=runner, which="nt")
    assert events == []
    assert last == 1055


def test_windows_reader_fails_clearly_off_windows():
    with pytest.raises(WindowsLogUnavailable) as info:
        read_windows_security(which="posix")
    text = str(info.value)
    assert "Windows" in text and "not Windows" in text


def test_windows_reader_fails_clearly_without_wevtutil():
    runner = _fake_runner(exc=FileNotFoundError("wevtutil"))
    with pytest.raises(WindowsLogUnavailable) as info:
        read_windows_security(runner=runner, which="nt")
    assert "wevtutil" in str(info.value)


def test_windows_reader_fails_clearly_without_admin_rights():
    runner = _fake_runner(returncode=5, stderr="Access is denied.")
    with pytest.raises(WindowsLogUnavailable) as info:
        read_windows_security(runner=runner, which="nt")
    text = str(info.value)
    assert "Run as administrator" in text
    assert "Access is denied." in text


def test_generic_json_line_with_aliases_and_api_names():
    line = (
        '{"ts": "2026-12-15T07:20:00Z", "type": "network_flow", "username": "alice", '
        '"host": "ws-07", "src_ip": "10.0.0.7", "dst_ip": "198.51.100.20", "port": 443, '
        '"process_name": "chrome.exe", "bytes_out": 1500, "bytes_in": 900, "outcome": "success"}'
    )
    event = parse_json_line(line)
    assert event is not None
    payload = event.to_payload()
    assert payload["event_type"] == "network_flow"
    assert payload["timestamp"] == "2026-12-15T07:20:00.000Z"
    assert payload["user"] == "alice"
    assert payload["asset"]["hostname"] == "ws-07"
    assert payload["src_ip"] == "10.0.0.7"
    assert payload["process"]["name"] == "chrome.exe"
    assert payload["network"] == {
        "src_ip": "10.0.0.7",
        "dst_ip": "198.51.100.20",
        "dst_port": 443,
        "protocol": "TCP",
        "bytes_in": 900,
        "bytes_out": 1500,
    }
    assert payload["raw"]["outcome"] == "success"

    api_style = (
        '{"event_type": "login", "timestamp": "2026-12-15T07:21:00Z", "user": "bob", '
        '"asset": {"hostname": "ws-07"}, "source": "app", "raw": {"app": "vpn"}}'
    )
    second = parse_json_line(api_style)
    assert second is not None
    assert second.to_payload()["user"] == "bob"
    assert second.to_payload()["source"] == "json_lines"


def test_generic_json_rejects_bad_json_and_missing_time():
    with pytest.raises(ValueError):
        parse_json_line("{not json")
    with pytest.raises(ValueError):
        parse_json_line('{"user": "alice"}')
    assert parse_json_line("   ") is None
    with pytest.raises(ValueError):
        parse_json_line("[1, 2, 3]")


CSV_SAMPLE = """timestamp,event_type,username,hostname,src_ip,process_name,command_line,outcome
2026-12-15T07:10:00Z,login,alice,ws-07,10.0.0.7,,,success
2026-12-15T07:11:00Z,process_start,alice,ws-07,,powershell.exe,powershell -enc AAA,success
not-a-time,login,bob,ws-07,,,,
2026-12-15T07:12:00Z,login,carol,ws-07,10.0.0.8,,,failure
"""


def test_generic_csv_parses_rows_and_skips_bad_time():
    events, skipped = parse_csv(CSV_SAMPLE)
    assert skipped == 1
    assert len(events) == 3
    assert events[0].event_type == "login"
    assert events[0].user == "alice"
    assert events[0].src_ip == "10.0.0.7"
    assert events[0].outcome == "success"
    assert events[1].process_name == "powershell.exe"
    assert events[1].command_line == "powershell -enc AAA"
    payload = events[1].to_payload()
    assert payload["process"] == {"name": "powershell.exe", "command_line": "powershell -enc AAA"}
    assert events[2].user == "carol"
    assert events[2].outcome == "failure"


def test_generic_csv_empty_input():
    assert parse_csv("") == ([], 0)
    events, skipped = parse_csv("timestamp,event_type\n")
    assert events == [] and skipped == 0
