"""Tests for the Behaviour Intelligence engine."""

from sqlalchemy import func, select

from app.engine import run_engine
from app.models import Anomaly, BehaviourBaseline
from app.seed import seed

EXPECTED_TYPES = {
    "off_hours_login",
    "unusual_process_execution",
    "abnormal_data_transfer",
}


def test_seed_produces_anomalies_with_reasons(seeded_db, db):
    assert seeded_db["events_scanned"] > 400
    assert seeded_db["baselines_updated"] > 0
    assert seeded_db["anomalies_found"] >= 3

    anomalies = list(db.scalars(select(Anomaly).order_by(Anomaly.score.desc())))
    assert EXPECTED_TYPES.issubset({a.anomaly_type for a in anomalies})

    for anomaly in anomalies:
        assert anomaly.reason, "Every anomaly must explain itself."
        assert anomaly.evidence, "Every anomaly must carry evidence."
        assert 0 <= anomaly.score <= 100
        assert anomaly.severity in {"low", "medium", "high", "critical"}


def test_off_hours_login_uses_login_hour_baseline(seeded_db, db):
    anomaly = db.scalar(select(Anomaly).where(Anomaly.anomaly_type == "off_hours_login"))
    assert anomaly is not None
    assert anomaly.entity_key == "alice"
    assert anomaly.evidence["observed_hour"] == 3
    assert anomaly.evidence["distance_hours"] >= 2
    assert anomaly.evidence["sample_count"] >= 7
    assert "03:12" in anomaly.reason


def test_rare_process_is_flagged(seeded_db, db):
    anomaly = db.scalar(
        select(Anomaly).where(Anomaly.anomaly_type == "unusual_process_execution")
    )
    assert anomaly is not None
    assert anomaly.entity_key == "mimikatz.exe"
    assert anomaly.evidence["trigger"] == "rare_process"
    assert anomaly.evidence["process_share"] < 0.02
    assert anomaly.severity in {"high", "critical"}


def test_large_transfer_is_flagged_with_baseline(seeded_db, db):
    transfers = list(
        db.scalars(select(Anomaly).where(Anomaly.anomaly_type == "abnormal_data_transfer"))
    )
    assert transfers, "The injected large transfers must be flagged."
    assert all(a.evidence["baseline_median_bytes"] > 0 for a in transfers)
    assert all(a.evidence["ratio_to_median"] > 4 for a in transfers)

    carol = next(a for a in transfers if a.entity_key.startswith("10.0.0.7->"))
    # Total bytes = 850 MB out + 2 MB in, as recorded by the flow.
    assert carol.evidence["observed_bytes"] == 852 * 1024 * 1024
    assert carol.severity in {"high", "critical"}


def test_baselines_are_stored_per_entity(seeded_db, db):
    rows = list(db.scalars(select(BehaviourBaseline)))
    metrics = {row.metric for row in rows}
    assert {"login_hour", "events_per_hour", "runs_per_hour", "flow_bytes"} == metrics

    login = db.scalar(
        select(BehaviourBaseline).where(
            BehaviourBaseline.entity_type == "user",
            BehaviourBaseline.entity_key == "alice",
            BehaviourBaseline.metric == "login_hour",
        )
    )
    assert login is not None
    assert 8 <= login.median <= 12
    assert login.sample_count >= 7


def test_engine_is_idempotent(seeded_db, db, org_ctx):
    before = db.scalar(select(func.count()).select_from(Anomaly))
    run_engine(db, org_ctx["org"].id)
    after = db.scalar(select(func.count()).select_from(Anomaly))
    assert before == after, "A repeat run must update rows, not duplicate them."

    keys = list(db.scalars(select(Anomaly.dedupe_key)))
    assert len(keys) == len(set(keys))


def test_normal_seed_only_adds_expected_findings(seeded_db, db):
    """The injected attacks are the only findings, so noise stays low."""
    anomalies = list(db.scalars(select(Anomaly)))
    assert len(anomalies) <= 6, f"Too much noise: {[(a.entity_key, a.anomaly_type) for a in anomalies]}"
