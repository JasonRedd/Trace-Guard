"""Parser for the Windows Security event log.

Supported event IDs:

  4624  a logon succeeded          -> login
  4625  a logon failed             -> login_failed
  4648  logon with explicit creds  -> explicit_credentials
  4688  a process was created      -> process_start

The event log is read with the built-in ``wevtutil`` command:

    wevtutil qe Security /q:"*[System[(EventID=4624 or ...) and (EventRecordID > N)]]" /c:200 /rd:false /f:xml

This needs Windows and a terminal that is "Run as administrator". On other
systems, or without administrator rights, ``read_windows_security`` raises
``WindowsLogUnavailable`` with a clear message.
"""

from __future__ import annotations

import os
import subprocess
import xml.etree.ElementTree as ET
from datetime import datetime, timezone

from ..normalize import NormalizedEvent, base_name, parse_utc, utc_now

SOURCE = "windows_security"
EVENT_TYPES = (4624, 4625, 4648, 4688)

# Fields the agent reads from each event. No secrets, just the account and
# process names that Windows writes into these four events.
_KEEP_FIELDS = {
    4624: ("TargetUserName", "TargetDomainName", "LogonType", "IpAddress",
           "IpPort", "WorkstationName", "LogonProcessName", "ProcessName"),
    4625: ("TargetUserName", "TargetDomainName", "LogonType", "IpAddress",
           "IpPort", "WorkstationName", "Status", "SubStatus", "ProcessName"),
    4648: ("SubjectUserName", "SubjectDomainName", "TargetUserName",
           "TargetDomainName", "TargetServerName", "IpAddress", "IpPort",
           "ProcessName", "ProcessId"),
    4688: ("SubjectUserName", "SubjectDomainName", "NewProcessName",
           "CommandLine", "ProcessId", "ParentProcessName", "CreatorProcessName",
           "TokenElevationType", "NewProcessUserName"),
}


class WindowsLogUnavailable(RuntimeError):
    """The Windows Security log cannot be read on this machine."""


def _local(tag: str) -> str:
    """Strip the XML namespace: '{http://...}Event' -> 'Event'."""
    return tag.rsplit("}", 1)[-1]


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    text = value.strip()
    if not text or text in {"-", "N/A"}:
        return None
    return text


def _usable_ip(value: str | None) -> str | None:
    text = _clean(value)
    if text is None:
        return None
    if text in {"127.0.0.1", "::1", "0.0.0.0"}:
        return None
    return text


def _event_record_to_normalized(system: dict, data: dict) -> NormalizedEvent | None:
    try:
        event_id = int(system.get("EventID") or 0)
    except ValueError:
        return None
    if event_id not in EVENT_TYPES:
        return None
    when = parse_utc(system.get("TimeCreated")) or utc_now()
    host = _clean(system.get("Computer"))
    record_id = system.get("EventRecordID")
    kept = {
        name: data[name]
        for name in _KEEP_FIELDS[event_id]
        if _clean(data.get(name)) is not None
    }
    raw: dict = {
        "event_id": event_id,
        "event_record_id": int(record_id) if record_id and record_id.isdigit() else record_id,
        "channel": "Security",
    }
    if event_id == 4624:
        user = _clean(data.get("TargetUserName"))
        if user is None or user == "-" or user.endswith("$"):
            # Machine accounts (WS-01$) and missing names are not people.
            return None
        raw.update(kept)
        return NormalizedEvent(
            event_type="login",
            timestamp=when,
            source=SOURCE,
            user=user,
            hostname=host,
            src_ip=_usable_ip(data.get("IpAddress")),
            outcome="success",
            os_name="Windows",
            raw=raw,
        )
    if event_id == 4625:
        user = _clean(data.get("TargetUserName"))
        if user is None:
            return None
        raw.update(kept)
        return NormalizedEvent(
            event_type="login_failed",
            timestamp=when,
            source=SOURCE,
            user=user,
            hostname=host,
            src_ip=_usable_ip(data.get("IpAddress")),
            outcome="failure",
            os_name="Windows",
            raw=raw,
        )
    if event_id == 4648:
        # Subject is the account that ran the process; Target is the account
        # whose credentials were used.
        subject = _clean(data.get("SubjectUserName"))
        target = _clean(data.get("TargetUserName"))
        process = _clean(data.get("ProcessName"))
        raw.update(kept)
        return NormalizedEvent(
            event_type="explicit_credentials",
            timestamp=when,
            source=SOURCE,
            user=target or subject,
            hostname=host,
            src_ip=_usable_ip(data.get("IpAddress")),
            process_name=base_name(process),
            outcome="attempted",
            os_name="Windows",
            raw=raw,
        )
    # 4688 process creation
    user = _clean(data.get("SubjectUserName")) or _clean(data.get("NewProcessUserName"))
    if user and user.endswith("$"):
        user = None
    new_process = _clean(data.get("NewProcessName"))
    parent = _clean(data.get("ParentProcessName")) or _clean(data.get("CreatorProcessName"))
    raw.update(kept)
    return NormalizedEvent(
        event_type="process_start",
        timestamp=when,
        source=SOURCE,
        user=user,
        hostname=host,
        process_name=base_name(new_process) or "unknown",
        command_line=_clean(data.get("CommandLine")),
        parent_process=base_name(parent),
        outcome="success",
        os_name="Windows",
        raw=raw,
    )


def _iter_events(xml_text: str):
    """Yield the <Event> elements of wevtutil XML output."""
    text = xml_text.strip()
    if not text:
        return
    # wevtutil can repeat the XML declaration for each record.
    text = text.replace("<?xml version='1.0' encoding='utf-8' standalone='yes'?>", "")
    text = text.replace('<?xml version="1.0" encoding="utf-8" standalone="yes"?>', "")
    if not text.lstrip().startswith("<Events"):
        text = f"<Events>{text}</Events>"
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        # One malformed record must not hide the others: parse one by one.
        for chunk in text.split("<Event ")[1:]:
            try:
                yield ET.fromstring("<Event " + chunk)
            except ET.ParseError:
                continue
        return
    for element in root:
        if _local(element.tag) == "Event":
            yield element


def parse_event_xml(xml_text: str) -> list[NormalizedEvent]:
    """Parse wevtutil XML (one or more <Event> records) into events."""
    events: list[NormalizedEvent] = []
    for element in _iter_events(xml_text):
        system: dict = {}
        data: dict = {}
        for child in element:
            name = _local(child.tag)
            if name == "System":
                for item in child:
                    item_name = _local(item.tag)
                    if item_name == "EventID":
                        system["EventID"] = (item.text or "").strip()
                    elif item_name == "EventRecordID":
                        system["EventRecordID"] = (item.text or "").strip()
                    elif item_name == "TimeCreated":
                        system["TimeCreated"] = item.attrib.get("SystemTime")
                    elif item_name == "Computer":
                        system["Computer"] = (item.text or "").strip()
            elif name == "EventData":
                for item in child:
                    if _local(item.tag) == "Data":
                        field = item.attrib.get("Name")
                        if field:
                            data[field] = (item.text or "").strip()
            elif name == "UserData":
                for item in child.iter():
                    if item is not child and _local(item.tag) != "Data" and item.text:
                        data.setdefault(_local(item.tag), item.text.strip())
        try:
            event = _event_record_to_normalized(system, data)
        except Exception:
            event = None
        if event is not None:
            events.append(event)
    return events


def parse_security_xml(xml_text: str) -> list[NormalizedEvent]:
    """Alias used by the tests and docs for ``parse_event_xml``."""
    return parse_event_xml(xml_text)


def _xpath(last_record: int) -> str:
    ids = " or ".join(f"EventID={event_id}" for event_id in EVENT_TYPES)
    return f"*[System[({ids}) and (EventRecordID > {int(last_record)})]]"


def read_windows_security(
    last_record_id: int = 0,
    max_events: int = 200,
    runner=subprocess.run,
    which=os.name,
) -> tuple[list[NormalizedEvent], int]:
    """Read new Security events after ``last_record_id`` with wevtutil.

    Returns ``(events, new_last_record_id)``. Raises ``WindowsLogUnavailable``
    when the log cannot be read: not Windows, wevtutil missing, or no
    administrator rights.
    """
    if which != "nt":
        raise WindowsLogUnavailable(
            "The Windows Security event log is available on Windows only. "
            "This machine is not Windows. Remove the windows_security source "
            "from the agent config, or run the agent on a Windows PC as "
            "Administrator."
        )
    command = [
        "wevtutil",
        "qe",
        "Security",
        f"/q:{_xpath(last_record_id)}",
        f"/c:{max(1, int(max_events))}",
        "/rd:false",
        "/f:xml",
    ]
    try:
        result = runner(command, capture_output=True, text=True, timeout=60)
    except FileNotFoundError as error:
        raise WindowsLogUnavailable(
            "The Windows Security event log cannot be read: the 'wevtutil' "
            "command was not found. Run the agent on Windows, or remove the "
            "windows_security source from the agent config."
        ) from error
    except subprocess.TimeoutExpired as error:
        raise WindowsLogUnavailable(
            "wevtutil did not answer in 60 seconds. The Security log may be "
            "very large. Try again, or lower max_events in the source."
        ) from error
    except OSError as error:
        raise WindowsLogUnavailable(f"wevtutil could not start: {error}") from error
    if result.returncode != 0:
        detail = (result.stderr or result.stdout or "").strip()
        raise WindowsLogUnavailable(
            "wevtutil could not read the Security event log. Start the agent "
            "from a terminal that is 'Run as administrator'. "
            f"wevtutil said: {detail or 'no detail'}"
        )
    events = parse_event_xml(result.stdout or "")
    new_last = last_record_id
    for event in events:
        record = event.raw.get("event_record_id")
        if isinstance(record, int) and record > new_last:
            new_last = record
    return events, new_last


def utc_stamp() -> str:
    return datetime.now(timezone.utc).isoformat()
