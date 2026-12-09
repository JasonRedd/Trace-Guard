"""Statistics helpers used by the Behaviour Intelligence engine.

The engine uses robust statistics (median and median absolute deviation, MAD)
instead of mean and standard deviation. A single large outlier therefore does
not pull the baseline towards itself, which keeps the demo data honest.
"""

from __future__ import annotations

import math
import statistics
from datetime import datetime, timezone
from typing import Iterable


def median(values: Iterable[float]) -> float:
    data = list(values)
    return float(statistics.median(data)) if data else 0.0


def mad(values: Iterable[float], center: float | None = None) -> float:
    """Median absolute deviation around the median."""
    data = list(values)
    if not data:
        return 0.0
    mid = median(data) if center is None else center
    return float(statistics.median([abs(v - mid) for v in data]))


def mean(values: Iterable[float]) -> float:
    data = list(values)
    return float(statistics.fmean(data)) if data else 0.0


def std_dev(values: Iterable[float]) -> float:
    data = list(values)
    return float(statistics.pstdev(data)) if len(data) > 1 else 0.0


def robust_z(observed: float, center: float, spread: float, floor: float = 0.0) -> float:
    """Robust z-score: 0.6745 * (x - median) / MAD.

    ``floor`` prevents a division by zero (or by a very small MAD) when the
    baseline is almost constant. Without it, tiny MAD values produce huge
    scores that are hard to explain in a report.
    """
    scale = max(spread, floor)
    if scale <= 0:
        return 0.0 if observed == center else 99.0
    return 0.6745 * (observed - center) / scale


def utc_hour(value: datetime) -> int:
    """Hour of day (0-23) in UTC."""
    if value.tzinfo is None:
        return value.hour
    return value.astimezone(timezone.utc).hour


def hour_bucket(value: datetime) -> datetime:
    """Truncate a timestamp to its UTC hour, used as an activity bucket."""
    if value.tzinfo is None:
        return value.replace(minute=0, second=0, microsecond=0)
    utc = value.astimezone(timezone.utc)
    return utc.replace(minute=0, second=0, microsecond=0)


def circular_hour_distance(a: float, b: float) -> float:
    """Shortest distance between two clock hours, in hours (max 12)."""
    diff = abs(a - b) % 24
    return min(diff, 24 - diff)


def severity_for_score(score: float) -> str:
    """Map a 0..100 score to a severity label."""
    if score >= 80:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


def clamp(value: float, low: float, high: float) -> float:
    return max(low, min(high, value))


def format_bytes(value: float) -> str:
    """Human-readable byte size for anomaly reasons."""
    size = float(value)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if size < 1024 or unit == "TB":
            return f"{size:.1f} {unit}"
        size /= 1024
    return f"{math.floor(value)} B"
