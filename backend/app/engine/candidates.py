"""One anomaly candidate, shared by all detection engines.

Behaviour Intelligence and Footprint Intelligence both produce candidates.
The orchestrator in ``behaviour.run_engine`` saves them as anomaly rows.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from .scoring import severity_for_score


@dataclass
class Candidate:
    """An anomaly found by a detection pass, before it is saved."""

    entity_type: str
    entity_key: str
    anomaly_type: str
    score: float
    reason: str
    evidence: dict
    event_id: int | None
    window_start: datetime | None
    window_end: datetime | None

    # Footprint findings are once per edge, not once per time window, so they
    # pass their own stable key. Behaviour findings leave this empty.
    dedupe_override: str | None = None

    @property
    def severity(self) -> str:
        return severity_for_score(self.score)

    @property
    def dedupe_key(self) -> str:
        # One anomaly per entity, type and time window. A repeat engine run
        # updates the same row instead of making duplicates.
        if self.dedupe_override:
            return self.dedupe_override
        anchor = self.evidence.get("bucket") or self.event_id or "global"
        return f"{self.anomaly_type}:{self.entity_type}:{self.entity_key}:{anchor}"
