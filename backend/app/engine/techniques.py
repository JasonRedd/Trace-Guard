"""Fixed MITRE ATT&CK table for Attack Path Intelligence.

One small table maps each anomaly type to one technique id and name. No
external service is called. To extend the mapping, add one row here.

Two anomaly types can point at more than one technique:

* ``unusual_process_execution`` is normally ``T1059`` (a script or command
  interpreter). A known credential tool (for example ``mimikatz.exe``) maps
  to ``T1003`` OS Credential Dumping instead.
"""

from __future__ import annotations

# anomaly type -> (technique id, technique name)
TECHNIQUE_TABLE: dict[str, tuple[str, str]] = {
    "off_hours_login": ("T1078", "Valid Accounts"),
    "new_login_pair": ("T1078", "Valid Accounts"),
    "unusual_process_execution": ("T1059", "Command and Scripting Interpreter"),
    "new_process_on_host": ("T1204", "User Execution"),
    "abnormal_data_transfer": ("T1041", "Exfiltration Over C2 Channel"),
    "new_destination": ("T1041", "Exfiltration Over C2 Channel"),
    "unusual_activity_volume": ("T1071", "Application Layer Protocol"),
}

# Used for an anomaly type that is not in the table, so every step still has
# a technique and the screen never shows an empty field.
FALLBACK_TECHNIQUE = ("T1071", "Application Layer Protocol")

CREDENTIAL_DUMPING = ("T1003", "OS Credential Dumping")
CREDENTIAL_TOOLS = frozenset(
    {"mimikatz.exe", "mimikatz", "procdump.exe", "lsass.exe", "pwdump.exe"}
)

# Technique ids used by the path title rule.
EXFILTRATION = "T1041"
VALID_ACCOUNTS = "T1078"


def technique_for(
    anomaly_type: str,
    entity_key: str = "",
    evidence: dict | None = None,
) -> tuple[str, str]:
    """Return the (id, name) pair for one finding.

    ``entity_key`` and ``evidence`` are only needed for the one special case:
    a rare process that is a known credential dumping tool.
    """
    if anomaly_type == "unusual_process_execution":
        name = str((evidence or {}).get("process") or entity_key or "").lower()
        if name in CREDENTIAL_TOOLS:
            return CREDENTIAL_DUMPING
    return TECHNIQUE_TABLE.get(anomaly_type, FALLBACK_TECHNIQUE)
