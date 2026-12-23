import bcrypt
import pytest
from fastapi.testclient import TestClient

from dashboard import auth, notification_settings
from dashboard.app import app, limiter
from dashboard.db_session import get_db

TEST_USERNAME = "testadmin"
TEST_PASSWORD = "correct-horse-battery-staple"


@pytest.fixture()
def client(seeded, monkeypatch):
    """Unlike test_app.py's client fixture, this one does NOT bypass
    require_login -- these tests exercise the real login/session flow
    against a known test username/password, independent of whatever (or
    nothing) is configured in the real dashboard/.env."""
    monkeypatch.setattr(auth, "DASHBOARD_USERNAME", TEST_USERNAME)
    monkeypatch.setattr(
        auth,
        "DASHBOARD_PASSWORD_HASH",
        bcrypt.hashpw(TEST_PASSWORD.encode("utf-8"), bcrypt.gensalt()).decode("utf-8"),
    )

    def override_get_db():
        yield seeded["session"]

    app.dependency_overrides[get_db] = override_get_db
    limiter.reset()
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()
        limiter.reset()


def test_protected_route_redirects_to_login_when_not_authenticated(client):
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303
    assert response.headers["location"].startswith("/login")


@pytest.fixture()
def notification_settings_path(tmp_path, monkeypatch):
    # Never touch the real dashboard/notification_settings.json from a test.
    path = tmp_path / "notification_settings.json"
    monkeypatch.setattr(notification_settings, "SETTINGS_PATH", path)
    return path


def test_opt_in_preview_reachable_without_login(client, notification_settings_path):
    response = client.get("/opt-in-preview")
    assert response.status_code == 200


def test_opt_in_preview_has_no_preview_disclaimer_language(client, notification_settings_path):
    # "preview" legitimately appears in the /opt-in-preview URL itself (the
    # form's action attribute) -- what must NOT appear is copy telling a
    # visitor this isn't the real thing.
    response = client.get("/opt-in-preview")
    assert "this is a" not in response.text.lower()
    assert "compliance verification" not in response.text.lower()


def test_opt_in_preview_shows_cta_and_disclosures(client, notification_settings_path):
    response = client.get("/opt-in-preview")
    assert "I consent to receive recurring SMS security alerts" in response.text
    assert "Message frequency varies" in response.text
    assert "Message and data rates may apply" in response.text
    assert "https://example.com/terms-and-conditions" in response.text
    assert "https://example.com/privacy-policy" in response.text


def test_opt_in_preview_inputs_are_interactive(client, notification_settings_path):
    response = client.get("/opt-in-preview")
    assert 'id="phone_number"' in response.text
    assert 'name="consent"' in response.text


def test_opt_in_preview_save_valid_number_persists_without_login(client, notification_settings_path):
    # The whole point: no session/cookie set anywhere in this test, and the
    # save still genuinely succeeds and persists -- this route is the real
    # opt-in mechanism, not a demo of one.
    response = client.post(
        "/opt-in-preview",
        data={"phone_number": "+15551234567", "consent": "on"},
    )
    assert response.status_code == 200
    assert "Saved." in response.text
    assert "Enabled" in response.text

    persisted = notification_settings.get_notification_settings()
    assert persisted.phone_number == "+15551234567"
    assert persisted.consented is True


def test_opt_in_preview_save_invalid_number_shows_error_and_does_not_persist(client, notification_settings_path):
    response = client.post(
        "/opt-in-preview",
        data={"phone_number": "not-a-number", "consent": "on"},
    )
    assert response.status_code == 400
    assert "E.164" in response.text
    assert not notification_settings_path.exists()


def test_opt_in_preview_save_is_rate_limited(client, notification_settings_path):
    # Same protection /login gets, applied here since this is the one
    # write endpoint in the app reachable with no login at all.
    for _ in range(5):
        response = client.post(
            "/opt-in-preview",
            data={"phone_number": "+15551234567", "consent": "on"},
        )
        assert response.status_code in (200, 400)

    blocked = client.post(
        "/opt-in-preview",
        data={"phone_number": "+15551234567", "consent": "on"},
    )
    assert blocked.status_code == 429


def test_login_wrong_password_rejected_and_still_locked_out(client):
    response = client.post("/login", data={"username": TEST_USERNAME, "password": "wrong"})
    assert response.status_code == 401
    assert "Invalid username or password" in response.text

    # No session was ever granted, so protected routes still redirect.
    protected = client.get("/", follow_redirects=False)
    assert protected.status_code == 303


def test_login_correct_credentials_grants_access(client):
    response = client.post(
        "/login",
        data={"username": TEST_USERNAME, "password": TEST_PASSWORD, "next": "/"},
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/"

    protected = client.get("/")
    assert protected.status_code == 200
    assert "Overview" in protected.text


def test_login_redirect_respects_next_path(client):
    response = client.post(
        "/login",
        data={"username": TEST_USERNAME, "password": TEST_PASSWORD, "next": "/alerts"},
        follow_redirects=False,
    )
    assert response.headers["location"] == "/alerts"


def test_login_rejects_open_redirect_via_next(client):
    response = client.post(
        "/login",
        data={"username": TEST_USERNAME, "password": TEST_PASSWORD, "next": "//evil.example.com"},
        follow_redirects=False,
    )
    assert response.headers["location"] == "/"


def test_logout_clears_session(client):
    client.post("/login", data={"username": TEST_USERNAME, "password": TEST_PASSWORD})
    assert client.get("/").status_code == 200

    client.post("/logout")
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 303


def test_login_sets_session_cookie_with_configured_max_age(client):
    from dashboard.auth import SESSION_MAX_AGE_SECONDS

    response = client.post(
        "/login",
        data={"username": TEST_USERNAME, "password": TEST_PASSWORD},
        follow_redirects=False,
    )
    set_cookie = response.headers["set-cookie"]
    assert f"Max-Age={SESSION_MAX_AGE_SECONDS}" in set_cookie


def test_login_is_rate_limited_after_repeated_attempts(client):
    for _ in range(5):
        response = client.post("/login", data={"username": TEST_USERNAME, "password": "wrong"})
        assert response.status_code == 401

    limited = client.post("/login", data={"username": TEST_USERNAME, "password": "wrong"})
    assert limited.status_code == 429
