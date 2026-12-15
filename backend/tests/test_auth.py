"""Tests for accounts, roles, sessions, invites, API keys and tenant isolation.

Coverage:
  * register, login, wrong password, lockout (per email and per IP)
  * logout, refresh, session expiry (idle and absolute)
  * password rules (length, common password)
  * each role's permissions on the server (403 with a clear message)
  * tenant isolation: org A cannot read, approve, execute or report on org B
  * ingest with an API key (missing, invalid, revoked, org stamp)
  * invite flow without email, user deactivation, plan change and org delete
  * the demo seed creates the demo org and an owner with a printed password
"""

from datetime import timedelta

from fastapi.testclient import TestClient
from sqlalchemy import select, update

from app import config
from app.main import app
from app.models import (
    ActionExecution,
    LoginAttempt,
    Organisation,
    SecurityEvent,
    Session as UserSession,
)
from app.models import User
from app.seed import seed, seed_data
from app.security import hash_token

from conftest import TEST_EMAIL, TEST_PASSWORD

GOOD_PASSWORD = "Quiet-Harbour-Lantern-42"
SECOND_PASSWORD = "Silver-Compass-Orchard-77"


def _auth(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


def _register(anon_client: TestClient, org_name="Acme Security", email="owner@acme.test", password=GOOD_PASSWORD):
    return anon_client.post(
        "/api/auth/register",
        json={
            "org_name": org_name,
            "email": email,
            "password": password,
            "full_name": "Acme Owner",
        },
    )


def _make_user(owner_client: TestClient, anon_client: TestClient, email: str, role: str, password=GOOD_PASSWORD):
    """Owner creates a user, reads the invite token, the user accepts it."""
    created = owner_client.post(
        "/api/users", json={"email": email, "full_name": f"{role} user", "role": role}
    )
    assert created.status_code == 201, created.text
    token = created.json()["invite_token"]
    accepted = anon_client.post(
        "/api/auth/accept-invite", json={"token": token, "password": password}
    )
    assert accepted.status_code == 200, accepted.text
    body = accepted.json()
    return body["token"], body["user"]["id"]


# ---------------------------------------------------------------------------
# Register and login
# ---------------------------------------------------------------------------
def test_register_creates_org_and_owner(anon_client):
    response = _register(anon_client)
    assert response.status_code == 201, response.text
    body = response.json()
    assert body["token"]
    assert body["user"]["email"] == "owner@acme.test"
    assert body["user"]["role"] == "owner"
    assert body["user"]["is_active"] is True
    assert body["organisation"]["name"] == "Acme Security"
    assert body["organisation"]["slug"] == "acme-security"
    assert body["organisation"]["plan"] == "free"
    # The password is never returned and never stored in plain text.
    assert "password" not in body["user"]
    assert "password_hash" not in body["user"]

    me = anon_client.get("/api/auth/me", headers=_auth(body["token"]))
    assert me.status_code == 200
    assert me.json()["user"]["email"] == "owner@acme.test"
    assert "manage_org" in me.json()["permissions"]


def test_register_rejects_weak_and_common_passwords(anon_client):
    short = _register(anon_client, email="a@acme.test", password="short")
    assert short.status_code == 400
    assert "at least 10" in short.json()["detail"]

    common = _register(anon_client, email="b@acme.test", password="Password123")
    assert common.status_code == 400
    assert "common" in common.json()["detail"].lower()

    repeated = _register(anon_client, email="c@acme.test", password="aaaaaaaaaaaa")
    assert repeated.status_code == 400

    bad_email = _register(anon_client, email="not-an-email", password=GOOD_PASSWORD)
    assert bad_email.status_code == 400

    # Nothing was created by the failed attempts.
    login = anon_client.post(
        "/api/auth/login", json={"email": "a@acme.test", "password": GOOD_PASSWORD}
    )
    assert login.status_code == 401


def test_password_is_hashed_in_the_database(anon_client, db):
    body = _register(anon_client).json()
    user = db.scalar(select(User).where(User.email == "owner@acme.test"))
    assert user is not None
    assert user.password_hash and user.password_hash != GOOD_PASSWORD
    assert user.password_hash.startswith("$2")
    # The session token is stored only as a hash.
    rows = list(db.scalars(select(UserSession)))
    assert len(rows) == 1
    assert rows[0].token_hash == hash_token(body["token"])
    assert rows[0].token_hash != body["token"]


def test_login_works_and_wrong_password_is_401(anon_client):
    _register(anon_client)

    ok = anon_client.post(
        "/api/auth/login",
        json={"email": "OWNER@acme.test", "password": GOOD_PASSWORD},
    )
    assert ok.status_code == 200
    token = ok.json()["token"]
    assert anon_client.get("/api/auth/me", headers=_auth(token)).status_code == 200

    wrong = anon_client.post(
        "/api/auth/login", json={"email": "owner@acme.test", "password": "Wrong-Password-99"}
    )
    assert wrong.status_code == 401
    assert wrong.json()["detail"] == "Email or password is wrong."

    unknown = anon_client.post(
        "/api/auth/login", json={"email": "nobody@acme.test", "password": GOOD_PASSWORD}
    )
    assert unknown.status_code == 401


def test_login_lockout_after_five_failures(anon_client, db):
    _register(anon_client)
    for _ in range(5):
        failed = anon_client.post(
            "/api/auth/login", json={"email": "owner@acme.test", "password": "Wrong-Password-99"}
        )
        assert failed.status_code == 401

    # The right password is refused while the email is locked.
    locked = anon_client.post(
        "/api/auth/login", json={"email": "owner@acme.test", "password": GOOD_PASSWORD}
    )
    assert locked.status_code == 429
    assert "Too many failed sign-in attempts" in locked.json()["detail"]
    assert int(locked.headers["Retry-After"]) > 0

    # The same IP is locked for another email too.
    other_email = anon_client.post(
        "/api/auth/login", json={"email": "other@acme.test", "password": GOOD_PASSWORD}
    )
    assert other_email.status_code == 429

    # Once the attempts are older than the window, login works again.
    from app.models import utcnow

    past = utcnow() - timedelta(minutes=config.LOGIN_ATTEMPT_WINDOW_MINUTES + 1)
    db.execute(update(LoginAttempt).values(created_at=past, success=False))
    db.commit()

    again = anon_client.post(
        "/api/auth/login", json={"email": "owner@acme.test", "password": GOOD_PASSWORD}
    )
    assert again.status_code == 200


def test_logout_revokes_the_session(anon_client):
    token = _register(anon_client).json()["token"]
    assert anon_client.get("/api/auth/me", headers=_auth(token)).status_code == 200

    out = anon_client.post("/api/auth/logout", headers=_auth(token))
    assert out.status_code == 200

    after = anon_client.get("/api/auth/me", headers=_auth(token))
    assert after.status_code == 401
    assert "signed out" in after.json()["detail"].lower()


def test_refresh_replaces_the_token(anon_client):
    token = _register(anon_client).json()["token"]
    refreshed = anon_client.post("/api/auth/refresh", headers=_auth(token))
    assert refreshed.status_code == 200
    new_token = refreshed.json()["token"]
    assert new_token != token

    assert anon_client.get("/api/auth/me", headers=_auth(token)).status_code == 401
    assert anon_client.get("/api/auth/me", headers=_auth(new_token)).status_code == 200


def test_idle_session_expires(client, db, org_ctx):
    row = db.get(UserSession, org_ctx["session"].id)
    row.idle_expires_at = row.last_seen_at - timedelta(seconds=1)
    db.commit()
    response = client.get("/api/auth/me")
    assert response.status_code == 401
    assert "expired" in response.json()["detail"].lower()


def test_session_absolute_expiry(client, db, org_ctx):
    row = db.get(UserSession, org_ctx["session"].id)
    row.expires_at = row.created_at - timedelta(seconds=1)
    db.commit()
    response = client.get("/api/auth/me")
    assert response.status_code == 401


def test_session_idle_window_slides_on_activity(client, db, org_ctx):
    row = db.get(UserSession, org_ctx["session"].id)
    from app.auth import as_utc

    before_naive = row.idle_expires_at
    assert client.get("/api/auth/me").status_code == 200
    db.expire_all()
    row = db.get(UserSession, org_ctx["session"].id)
    before = as_utc(before_naive)
    assert as_utc(row.idle_expires_at) >= before
    # Never beyond the fixed maximum session end.
    assert as_utc(row.idle_expires_at) <= as_utc(row.expires_at)


# ---------------------------------------------------------------------------
# Public routes and sign-in requirement
# ---------------------------------------------------------------------------
def test_public_routes_stay_public(anon_client):
    assert anon_client.get("/").status_code == 200
    health = anon_client.get("/api/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"


def test_data_routes_require_a_session(anon_client):
    for method, path in [
        ("get", "/api/anomalies"),
        ("get", "/api/anomalies/1"),
        ("get", "/api/proposals"),
        ("get", "/api/proposals/1"),
        ("get", "/api/audit/recent"),
        ("get", "/api/footprints"),
        ("get", "/api/attack-paths"),
        ("get", "/api/executions"),
        ("get", "/api/proposals/1/execution"),
        ("get", "/api/reports/incident"),
        ("get", "/api/reports/incident.md"),
        ("post", "/api/proposals/1/approve"),
        ("post", "/api/proposals/1/execute"),
        ("post", "/api/engine/run"),
        ("get", "/api/users"),
        ("get", "/api/ingest-keys"),
        ("get", "/api/org"),
    ]:
        response = getattr(anon_client, method)(path)
        assert response.status_code == 401, f"{method} {path} -> {response.status_code}"
        assert "Not signed in" in response.json()["detail"]

    bad = anon_client.get("/api/anomalies", headers=_auth("not-a-real-token"))
    assert bad.status_code == 401


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------
def _assert_forbidden(response, text="not allowed"):
    assert response.status_code == 403, response.text
    assert text in response.json()["detail"].lower()


def test_viewer_can_read_but_not_change(client, anon_client, seeded_db, db):
    token, _ = _make_user(client, anon_client, "viewer@test.traceguard.local", "viewer")
    viewer = TestClient(app, headers=_auth(token))

    assert viewer.get("/api/anomalies").status_code == 200
    assert viewer.get("/api/proposals").status_code == 200
    assert viewer.get("/api/footprints").status_code == 200
    assert viewer.get("/api/attack-paths").status_code == 200
    assert viewer.get("/api/executions").status_code == 200
    assert viewer.get("/api/reports/incident").status_code == 200
    assert viewer.get("/api/org").status_code == 200

    from app.models import ProposedAction

    proposal_id = db.scalar(select(ProposedAction.id).where(ProposedAction.status == "pending"))
    _assert_forbidden(viewer.post(f"/api/proposals/{proposal_id}/approve"))
    _assert_forbidden(viewer.post(f"/api/proposals/{proposal_id}/reject", json={"note": "no"}))
    _assert_forbidden(viewer.post("/api/proposals/bulk-approve", json={"proposal_ids": [proposal_id]}))
    _assert_forbidden(viewer.post(f"/api/proposals/{proposal_id}/execute"))
    _assert_forbidden(viewer.post("/api/engine/run"))
    _assert_forbidden(viewer.get("/api/users"), "manage users")
    _assert_forbidden(viewer.post("/api/users", json={"email": "x@test.traceguard.local"}))
    _assert_forbidden(viewer.get("/api/ingest-keys"), "ingest api keys")
    _assert_forbidden(viewer.patch("/api/org", json={"plan": "team"}), "change the organisation")
    _assert_forbidden(viewer.delete("/api/org"), "delete the organisation")


def test_analyst_can_decide_and_execute_but_not_manage(client, anon_client, seeded_db, db):
    token, _ = _make_user(client, anon_client, "analyst@test.traceguard.local", "analyst")
    analyst = TestClient(app, headers=_auth(token))

    from app.models import ProposedAction

    ids = list(db.scalars(select(ProposedAction.id).where(ProposedAction.status == "pending").limit(2)))
    approved = analyst.post(f"/api/proposals/{ids[0]}/approve", json={"note": "ok"})
    assert approved.status_code == 200
    assert approved.json()["decided_by"] == "analyst@test.traceguard.local"

    assert analyst.post(f"/api/proposals/{ids[0]}/execute").status_code == 200
    assert analyst.post(f"/api/proposals/{ids[1]}/reject", json={"note": "nope"}).status_code == 200
    assert analyst.post("/api/engine/run").status_code == 200

    # Not an admin, and not an owner.
    _assert_forbidden(analyst.get("/api/users"), "manage users")
    _assert_forbidden(analyst.post("/api/users", json={"email": "y@test.traceguard.local"}))
    _assert_forbidden(analyst.post("/api/ingest-keys", json={"name": "k"}), "ingest api keys")
    _assert_forbidden(analyst.patch("/api/org", json={"plan": "team"}), "change the organisation")
    _assert_forbidden(analyst.delete("/api/org"), "delete the organisation")


def test_admin_manages_users_and_keys_but_not_the_org(client, anon_client, org_ctx):
    token, _ = _make_user(client, anon_client, "admin@test.traceguard.local", "admin")
    admin = TestClient(app, headers=_auth(token))

    listing = admin.get("/api/users")
    assert listing.status_code == 200
    assert "admin@test.traceguard.local" in [u["email"] for u in listing.json()]

    created = admin.post(
        "/api/users", json={"email": "newbie@test.traceguard.local", "role": "analyst"}
    )
    assert created.status_code == 201
    invite = created.json()
    assert invite["user"]["is_active"] is False
    assert invite["invite_path"] == f"/accept-invite?token={invite['invite_token']}"

    key = admin.post("/api/ingest-keys", json={"name": "collector"})
    assert key.status_code == 201
    assert key.json()["api_key"].startswith("tg_")
    assert key.json()["api_key"].startswith(key.json()["prefix"])

    # An admin cannot touch an owner account or grant the owner role.
    owner_id = org_ctx["user"].id
    _assert_forbidden(
        admin.patch(f"/api/users/{owner_id}", json={"role": "viewer"}),
        "only an owner",
    )
    _assert_forbidden(
        admin.patch(f"/api/users/{invite['user']['id']}", json={"role": "owner"}),
        "only an owner",
    )
    _assert_forbidden(admin.patch("/api/org", json={"plan": "team"}), "change the organisation")
    _assert_forbidden(admin.delete("/api/org"), "delete the organisation")


def test_owner_changes_plan_and_owner_only_rules(client, org_ctx, db):
    changed = client.patch("/api/org", json={"name": "Renamed Org", "plan": "team"})
    assert changed.status_code == 200
    assert changed.json()["name"] == "Renamed Org"
    assert changed.json()["plan"] == "team"

    bad_plan = client.patch("/api/org", json={"plan": "platinum"})
    assert bad_plan.status_code == 400

    # The only owner cannot demote or deactivate themselves.
    owner_id = org_ctx["user"].id
    assert client.patch(f"/api/users/{owner_id}", json={"role": "admin"}).status_code == 400
    assert client.post(f"/api/users/{owner_id}/deactivate").status_code == 400
    assert client.patch(f"/api/users/{owner_id}", json={"is_active": False}).status_code == 400


# ---------------------------------------------------------------------------
# Invites, deactivation, org delete
# ---------------------------------------------------------------------------
def test_invite_flow_sets_password_once(client, anon_client, db):
    created = client.post(
        "/api/users",
        json={"email": "Invited@Test.traceguard.local", "full_name": "Invited User", "role": "analyst"},
    )
    assert created.status_code == 201
    body = created.json()
    assert body["user"]["email"] == "invited@test.traceguard.local"
    assert body["user"]["is_active"] is False
    token = body["invite_token"]

    # The user cannot sign in before setting a password.
    early = anon_client.post(
        "/api/auth/login",
        json={"email": "invited@test.traceguard.local", "password": GOOD_PASSWORD},
    )
    assert early.status_code == 401

    # Duplicate email in the same org is refused.
    dup = client.post("/api/users", json={"email": "invited@test.traceguard.local"})
    assert dup.status_code == 409

    # A weak password is refused and the link stays usable.
    weak = anon_client.post("/api/auth/accept-invite", json={"token": token, "password": "password123"})
    assert weak.status_code == 400

    accepted = anon_client.post(
        "/api/auth/accept-invite", json={"token": token, "password": SECOND_PASSWORD}
    )
    assert accepted.status_code == 200, accepted.text
    session = accepted.json()
    assert session["user"]["is_active"] is True
    assert session["user"]["role"] == "analyst"
    me = anon_client.get("/api/auth/me", headers=_auth(session["token"]))
    assert me.status_code == 200

    # The link works once only.
    again = anon_client.post(
        "/api/auth/accept-invite", json={"token": token, "password": GOOD_PASSWORD}
    )
    assert again.status_code == 400

    # An invalid token is refused.
    bad = anon_client.post(
        "/api/auth/accept-invite", json={"token": "x" * 40, "password": GOOD_PASSWORD}
    )
    assert bad.status_code == 400


def test_expired_invite_is_refused(client, anon_client, db):
    from datetime import datetime, timezone

    from app.models import UserInvite

    created = client.post("/api/users", json={"email": "late@test.traceguard.local"})
    token = created.json()["invite_token"]
    invite = db.scalar(select(UserInvite))
    invite.expires_at = datetime(2020, 1, 1, tzinfo=timezone.utc)
    db.commit()
    response = anon_client.post(
        "/api/auth/accept-invite", json={"token": token, "password": GOOD_PASSWORD}
    )
    assert response.status_code == 400


def test_deactivate_blocks_login_and_revokes_sessions(client, anon_client):
    token, user_id = _make_user(client, anon_client, "temp@test.traceguard.local", "analyst")
    user_client = TestClient(app, headers=_auth(token))
    assert user_client.get("/api/auth/me").status_code == 200

    response = client.post(f"/api/users/{user_id}/deactivate")
    assert response.status_code == 200
    assert response.json()["is_active"] is False

    assert user_client.get("/api/auth/me").status_code == 401
    login = anon_client.post(
        "/api/auth/login", json={"email": "temp@test.traceguard.local", "password": GOOD_PASSWORD}
    )
    assert login.status_code == 401

    # Re-activating lets the user sign in again.
    assert client.patch(f"/api/users/{user_id}", json={"is_active": True}).status_code == 200
    login = anon_client.post(
        "/api/auth/login", json={"email": "temp@test.traceguard.local", "password": GOOD_PASSWORD}
    )
    assert login.status_code == 200


def test_delete_org_removes_its_data(client, anon_client, seeded_db, db, org_ctx):
    org_id = org_ctx["org"].id
    response = client.delete("/api/org")
    assert response.status_code == 200
    db.expire_all()
    assert db.get(Organisation, org_id) is None
    assert client.get("/api/anomalies").status_code == 401
    # Logging in again is impossible: the user is gone.
    login = anon_client.post(
        "/api/auth/login", json={"email": TEST_EMAIL, "password": TEST_PASSWORD}
    )
    assert login.status_code == 401


# ---------------------------------------------------------------------------
# Ingest API keys
# ---------------------------------------------------------------------------
def test_ingest_requires_a_valid_api_key(anon_client, client, ingest_headers):
    payload = {
        "event_type": "login",
        "timestamp": "2026-12-08T09:15:00Z",
        "user": "dave",
        "asset": {"hostname": "ws-99", "ip": "10.0.0.99"},
    }
    assert anon_client.post("/api/ingest", json=payload).status_code == 401
    assert (
        anon_client.post("/api/ingest", json=payload, headers={"X-API-Key": "tg_wrong"}).status_code
        == 401
    )
    ok = anon_client.post("/api/ingest", json=payload, headers=ingest_headers)
    assert ok.status_code == 201

    # The key hash is stored, not the key itself, and last_used_at is set.
    keys = client.get("/api/ingest-keys").json()
    assert len(keys) == 1
    assert keys[0]["last_used_at"] is not None
    assert "api_key" not in keys[0]

    # Revoking the key stops ingest at once.
    revoked = client.delete(f"/api/ingest-keys/{keys[0]['id']}")
    assert revoked.status_code == 200
    assert revoked.json()["revoked_at"] is not None
    assert anon_client.post("/api/ingest", json=payload, headers=ingest_headers).status_code == 401


def test_ingest_stamps_the_event_with_the_key_org(anon_client, client, ingest_headers, db, org_ctx):
    payload = {
        "event_type": "login",
        "timestamp": "2026-12-08T09:15:00Z",
        "user": "dave",
        "asset": {"hostname": "ws-99"},
    }
    assert anon_client.post("/api/ingest", json=payload, headers=ingest_headers).status_code == 201
    event = db.scalar(select(SecurityEvent))
    assert event is not None
    assert event.org_id == org_ctx["org"].id


# ---------------------------------------------------------------------------
# Tenant isolation
# ---------------------------------------------------------------------------
def test_two_orgs_are_fully_isolated(anon_client, client, seeded_db, db, org_ctx):
    from app.models import Anomaly, ProposedAction

    org_a = org_ctx["org"]
    a_anomalies = list(db.scalars(select(Anomaly).where(Anomaly.org_id == org_a.id)))
    a_proposal = db.scalar(
        select(ProposedAction).where(
            ProposedAction.org_id == org_a.id, ProposedAction.status == "pending"
        )
    )
    assert a_anomalies and a_proposal is not None

    # Register a second organisation with its own owner.
    reg = _register(anon_client, org_name="Globex", email="owner@globex.test")
    assert reg.status_code == 201
    org_b_id = reg.json()["organisation"]["id"]
    b_client = TestClient(app, headers=_auth(reg.json()["token"]))

    # Before org B has data, every list and report is empty for it.
    assert b_client.get("/api/anomalies").json() == []
    assert b_client.get("/api/proposals").json() == []
    assert b_client.get("/api/footprints").json() == []
    assert b_client.get("/api/attack-paths").json() == []
    assert b_client.get("/api/audit/recent").json() == []
    assert b_client.get("/api/reports/incident").json()["counts"]["events"] == 0
    assert b_client.get("/api/users").json()[0]["email"] == "owner@globex.test"

    # Direct reads of org A objects are 404, not 403.
    a_anomaly = a_anomalies[0]
    assert b_client.get(f"/api/anomalies/{a_anomaly.id}").status_code == 404
    assert b_client.get(f"/api/proposals/{a_proposal.id}").status_code == 404
    assert b_client.get(f"/api/proposals/{a_proposal.id}/audit").status_code == 404
    assert b_client.get(f"/api/proposals/{a_proposal.id}/execution").status_code == 404

    # Org A approves its proposal. Org B still cannot approve, reject, execute
    # or see it.
    assert client.post(f"/api/proposals/{a_proposal.id}/approve").status_code == 200
    assert b_client.post(f"/api/proposals/{a_proposal.id}/approve").status_code == 404
    assert (
        b_client.post(
            f"/api/proposals/{a_proposal.id}/reject", json={"note": "not mine"}
        ).status_code
        == 404
    )
    assert b_client.post(f"/api/proposals/{a_proposal.id}/execute").status_code == 404
    assert (
        b_client.post("/api/proposals/bulk-approve", json={"proposal_ids": [a_proposal.id]}).status_code
        == 404
    )
    assert b_client.patch(f"/api/users/{org_ctx['user'].id}", json={"role": "viewer"}).status_code == 404
    assert b_client.post(f"/api/users/{org_ctx['user'].id}/deactivate").status_code == 404
    db.expire_all()
    assert db.get(ProposedAction, a_proposal.id).status == "approved"
    assert db.scalar(select(ActionExecution)) is None

    # Org A execution stays invisible to org B.
    assert client.post(f"/api/proposals/{a_proposal.id}/execute").status_code == 200
    assert b_client.get("/api/executions").json() == []
    assert b_client.get(f"/api/proposals/{a_proposal.id}/execution").status_code == 404
    assert client.get("/api/executions").json()[0]["proposal_id"] == a_proposal.id

    # Org A's ingest key cannot be listed, used or revoked by org B.
    a_key_id = client.post("/api/ingest-keys", json={"name": "a-agent"}).json()["id"]
    a_keys = client.get("/api/ingest-keys")
    assert a_keys.status_code == 200
    assert [key["id"] for key in a_keys.json()] == [a_key_id]
    assert b_client.delete(f"/api/ingest-keys/{a_key_id}").status_code == 404
    assert b_client.get("/api/ingest-keys").json() == []

    # Org B ingests its own event; org A cannot see it.
    b_key = b_client.post("/api/ingest-keys", json={"name": "b-agent"}).json()["api_key"]
    event = {
        "event_type": "login",
        "timestamp": "2026-12-08T09:15:00Z",
        "user": "globex-user",
        "asset": {"hostname": "b-ws-01"},
    }
    assert (
        anon_client.post("/api/ingest", json=event, headers={"X-API-Key": b_key}).status_code == 201
    )
    b_events = list(
        db.scalars(select(SecurityEvent).where(SecurityEvent.org_id == org_b_id))
    )
    assert len(b_events) == 1 and b_events[0].username == "globex-user"
    a_events = list(
        db.scalars(select(SecurityEvent).where(SecurityEvent.org_id == org_a.id))
    )
    assert all(e.username != "globex-user" for e in a_events)

    # Now give org B the same demo data. Both orgs see the same counts, but
    # each sees only its own ids.
    seed_data(db, org_b_id)
    b_client = TestClient(app, headers=_auth(reg.json()["token"]))
    b_anomalies = b_client.get("/api/anomalies").json()
    a_anomalies_now = client.get("/api/anomalies").json()
    assert len(b_anomalies) == len(a_anomalies_now)
    assert {item["id"] for item in a_anomalies_now}.isdisjoint({item["id"] for item in b_anomalies})
    assert b_client.get(f"/api/anomalies/{a_anomalies[0].id}").status_code == 404
    # Org B has its own one event plus the 551 seeded events.
    report_b = b_client.get("/api/reports/incident").json()
    assert report_b["counts"]["events"] == 552
    assert b_client.get("/api/reports/incident.md").status_code == 200
    report_a = client.get("/api/reports/incident").json()
    assert report_a["counts"]["events"] == 551
    assert set(e["kind"] for e in report_b["audit_trail"]) <= {"proposal", "execution"}


# ---------------------------------------------------------------------------
# The demo seed
# ---------------------------------------------------------------------------
def test_seed_creates_demo_org_owner_and_data(db):
    result = seed(db)
    assert result["events_scanned"] == 551
    assert result["baselines_updated"] == 21
    assert result["anomalies_found"] == 6
    assert result["attack_paths"] == 3
    assert result["proposals_created"] == 14
    assert result["org_slug"] == config.DEMO_ORG_SLUG
    assert result["owner_email"] == config.DEMO_OWNER_EMAIL.lower()
    assert result["owner_password"], "A generated password must be returned once."

    org = db.scalar(select(Organisation).where(Organisation.slug == config.DEMO_ORG_SLUG))
    owner = db.scalar(select(User).where(User.org_id == org.id))
    assert owner.role == "owner"
    assert owner.password_hash != result["owner_password"]

    # The printed password signs the demo owner in.
    anon = TestClient(app)
    login = anon.post(
        "/api/auth/login",
        json={"email": result["owner_email"], "password": result["owner_password"]},
    )
    assert login.status_code == 200
    token = login.json()["token"]
    demo = TestClient(app, headers=_auth(token))
    assert len(demo.get("/api/anomalies").json()) == 6
    assert len(demo.get("/api/attack-paths").json()) == 3
    report = demo.get("/api/reports/incident").json()
    assert report["counts"]["events"] == 551
    assert report["counts"]["proposals"] == 14

    # Re-running the seed keeps the same org and owner (no duplicate rows).
    second = seed(db)
    assert second["owner_password"] is None
    assert len(list(db.scalars(select(Organisation)))) == 1
    assert len(list(db.scalars(select(User)))) == 1
