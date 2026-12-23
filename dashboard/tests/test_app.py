import inspect
import uuid
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from dashboard import notification_settings
from dashboard.app import app
from dashboard.auth import require_login
from dashboard.db_session import get_db
from dashboard.models import DetectionEvent, Tenant


@pytest.fixture()
def client(seeded):
    # These tests exercise route/query behavior, not the login flow itself
    # (that's covered separately in test_auth.py) -- bypass auth here so a
    # pre-existing session/cookie isn't a precondition for every test below.
    def override_get_db():
        yield seeded["session"]

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[require_login] = lambda: "test-user"
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.clear()


def test_overview_page_renders(client):
    response = client.get("/")
    assert response.status_code == 200
    assert "Overview" in response.text
    assert "Total Tenants" in response.text


def test_tenants_page_lists_both_tenants(client):
    response = client.get("/tenants")
    assert response.status_code == 200
    assert "Customer_A" in response.text
    assert "Customer_B" in response.text


def test_tenant_detail_page_renders_for_valid_tenant(client, seeded):
    response = client.get(f"/tenants/{seeded['tenant_a'].id}")
    assert response.status_code == 200
    assert "Customer_A" in response.text


def test_tenant_detail_page_404s_for_unknown_tenant(client):
    response = client.get(f"/tenants/{uuid.uuid4()}")
    assert response.status_code == 404


def test_map_page_renders_aggregated_points(client):
    response = client.get("/map")
    assert response.status_code == 200
    # All 3 seeded alerts share state="Texas" -> one aggregated point per
    # severity present (HIGH x2, MEDIUM x1), not one marker per alert.
    assert '"count": 2' in response.text
    assert '"count": 1' in response.text
    assert '"label": "Texas"' in response.text


def test_map_page_filters_by_severity(client):
    response = client.get("/map?severity=HIGH")
    assert response.status_code == 200
    assert '"severity": "HIGH"' in response.text
    assert '"severity": "MEDIUM"' not in response.text


def test_map_page_filters_by_tenant(client, seeded):
    response = client.get(f"/map?tenant_id={seeded['tenant_b'].id}")
    assert response.status_code == 200
    # tenant_b's only seeded alert is HIGH -- filtering to it drops the
    # MEDIUM point that belongs to tenant_a.
    assert '"severity": "HIGH"' in response.text
    assert '"severity": "MEDIUM"' not in response.text


def test_map_page_has_tenant_filter_dropdown(client):
    response = client.get("/map")
    assert response.status_code == 200
    assert 'name="tenant_id"' in response.text
    assert "Customer_A" in response.text
    assert "Customer_B" in response.text


def test_alerts_page_renders_cross_tenant(client):
    response = client.get("/alerts")
    assert response.status_code == 200
    assert "Customer_A" in response.text
    assert "Customer_B" in response.text


def test_alerts_page_filters_by_severity(client):
    response = client.get("/alerts?severity=HIGH")
    assert response.status_code == 200
    assert "LEGACY_AUTH" in response.text
    assert "FAILED_LOGIN_BURST" in response.text
    assert "LOCATION_MISMATCH" not in response.text  # MEDIUM, filtered out


def test_alerts_page_filters_by_tenant(client, seeded):
    response = client.get(f"/alerts?tenant_id={seeded['tenant_b'].id}")
    assert response.status_code == 200
    assert "FAILED_LOGIN_BURST" in response.text  # tenant_b's only alert
    # tenant_a's alert types -- checked instead of the tenant name itself,
    # since "Customer_A" legitimately still appears in the dropdown options.
    assert "LEGACY_AUTH" not in response.text
    assert "LOCATION_MISMATCH" not in response.text


def test_alerts_page_has_tenant_filter_dropdown(client):
    response = client.get("/alerts")
    assert response.status_code == 200
    assert 'name="tenant_id"' in response.text
    assert "Customer_A" in response.text
    assert "Customer_B" in response.text


def test_alerts_page_renders_low_severity_with_its_own_chip_class(db_session):
    # chip-low is distinct from chip-lo -- the latter is a shared neutral
    # style (empty "--" placeholder, "Not yet synced") that must not get
    # recolored just because LOW severity now has real alerts.
    now = datetime.now(timezone.utc)
    tenant = Tenant(
        id=uuid.uuid4(), graph_tenant_id="low-chip-test", name="Customer_Low",
        created_at=now, updated_at=now,
    )
    db_session.add(tenant)
    db_session.commit()
    db_session.add(
        DetectionEvent(
            id=uuid.uuid4(),
            tenant_id=tenant.id,
            detection_type="LATE_NIGHT_SIGN_IN",
            severity="LOW",
            reason="test",
            user_principal_name="user@example.invalid",
            detected_at=now,
            metadata_json={},
            sms_sent=False,
            email_sent=True,
            dedupe_key="low-chip-test-key",
        )
    )
    db_session.commit()

    def override_get_db():
        yield db_session

    app.dependency_overrides[get_db] = override_get_db
    app.dependency_overrides[require_login] = lambda: "test-user"
    try:
        response = TestClient(app).get("/alerts")
    finally:
        app.dependency_overrides.clear()

    assert response.status_code == 200
    assert "chip-low" in response.text


def test_travel_exceptions_page_renders_seeded_exception(client, seeded):
    response = client.get("/travel-exceptions")
    assert response.status_code == 200
    assert "a1@example.invalid" in response.text
    assert "Customer_A" in response.text


def test_create_travel_exception_valid_data_redirects_and_appears_in_list(client, seeded):
    tenant_b_id = str(seeded["tenant_b"].id)
    response = client.post(
        "/travel-exceptions",
        data={
            "tenant_id": tenant_b_id,
            "user_principal_name": "traveler@example.invalid",
            "start_date": "2026-09-01",
            "end_date": "2026-09-10",
            "reason": "Conference",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303
    assert response.headers["location"] == "/travel-exceptions"

    listing = client.get("/travel-exceptions")
    assert "traveler@example.invalid" in listing.text
    assert "Conference" in listing.text


def test_create_travel_exception_with_location_appears_in_list(client, seeded):
    tenant_b_id = str(seeded["tenant_b"].id)
    response = client.post(
        "/travel-exceptions",
        data={
            "tenant_id": tenant_b_id,
            "user_principal_name": "scoped-traveler@example.invalid",
            "start_date": "2026-09-01",
            "end_date": "2026-09-10",
            "state": "California",
            "country": "US",
            "reason": "Conference",
        },
        follow_redirects=False,
    )
    assert response.status_code == 303

    listing = client.get("/travel-exceptions")
    assert "scoped-traveler@example.invalid" in listing.text
    assert "California, US" in listing.text


def test_create_travel_exception_without_location_shows_any(client, seeded):
    tenant_b_id = str(seeded["tenant_b"].id)
    client.post(
        "/travel-exceptions",
        data={
            "tenant_id": tenant_b_id,
            "user_principal_name": "anywhere-traveler@example.invalid",
            "start_date": "2026-09-01",
            "end_date": "2026-09-10",
        },
        follow_redirects=False,
    )

    listing = client.get("/travel-exceptions")
    assert "anywhere-traveler@example.invalid" in listing.text
    assert "Any" in listing.text


def test_create_travel_exception_end_before_start_shows_error_not_500(client, seeded):
    response = client.post(
        "/travel-exceptions",
        data={
            "tenant_id": str(seeded["tenant_a"].id),
            "user_principal_name": "bad-range@example.invalid",
            "start_date": "2026-09-10",
            "end_date": "2026-09-01",
        },
    )
    assert response.status_code == 400
    assert "must be on or after" in response.text
    assert "bad-range@example.invalid" not in response.text


def test_delete_travel_exception_removes_it(client, seeded):
    exception_id = str(seeded["exception_a"].id)
    response = client.post(f"/travel-exceptions/{exception_id}/delete", follow_redirects=False)
    assert response.status_code == 303

    listing = client.get("/travel-exceptions")
    assert "a1@example.invalid" not in listing.text


def test_delete_nonexistent_travel_exception_does_not_error(client):
    response = client.post(f"/travel-exceptions/{uuid.uuid4()}/delete", follow_redirects=False)
    assert response.status_code == 303


@pytest.fixture()
def notification_settings_path(tmp_path, monkeypatch):
    path = tmp_path / "notification_settings.json"
    monkeypatch.setattr(notification_settings, "SETTINGS_PATH", path)
    return path


def test_notifications_page_renders_disabled_by_default(client, notification_settings_path):
    response = client.get("/notifications")
    assert response.status_code == 200
    assert "Disabled" in response.text


def test_notifications_save_valid_number_persists_and_shows_enabled(client, notification_settings_path):
    response = client.post(
        "/notifications",
        data={"phone_number": "+15551234567", "consent": "on"},
    )
    assert response.status_code == 200
    assert "Saved." in response.text
    assert "Enabled" in response.text
    assert "+15551234567" in response.text

    persisted = notification_settings.get_notification_settings()
    assert persisted.phone_number == "+15551234567"
    assert persisted.consented is True


def test_notifications_save_without_consent_stores_disabled(client, notification_settings_path):
    response = client.post("/notifications", data={"phone_number": "+15551234567"})
    assert response.status_code == 200

    persisted = notification_settings.get_notification_settings()
    assert persisted.consented is False


def test_notifications_save_invalid_number_shows_error_and_does_not_persist(client, notification_settings_path):
    response = client.post(
        "/notifications",
        data={"phone_number": "not-a-number", "consent": "on"},
    )
    assert response.status_code == 400
    assert "E.164" in response.text
    assert not notification_settings_path.exists()


def test_no_write_endpoints_exist():
    # These routes are the dashboard's three deliberate write capabilities:
    # travel_exceptions_admin.py (narrow INSERT/DELETE grants added to
    # dashboard_reader for the travel_exceptions table only),
    # notification_settings.py (writes a local JSON file, not the database
    # at all) via /notifications, and that same file again via
    # /opt-in-preview -- the one deliberately unauthenticated write in the
    # app, required for A2P 10DLC campaign verification and safe only
    # because notification_settings.json has no per-tenant/multi-user
    # identity for an unauthenticated write to endanger (see
    # notification_settings.py's docstring). Every other route must still
    # expose zero write methods, and even these must never expose
    # PUT/PATCH/DELETE as an HTTP verb -- deletion is done via POST to a
    # /delete path, not a real DELETE verb.
    allowlisted_write_paths = {
        "/travel-exceptions",
        "/travel-exceptions/{exception_id}/delete",
        "/notifications",
        "/opt-in-preview",
    }
    # Auth routes are a separate category: they touch only the signed session
    # cookie, never the monitored tenant/alert dataset, so they're exempt
    # from the "no writes to our data" invariant this test otherwise checks.
    auth_paths = {"/login", "/logout"}

    for route in app.routes:
        path = getattr(route, "path", None)
        methods = getattr(route, "methods", None) or set()
        forbidden = methods & {"POST", "PUT", "PATCH", "DELETE"}

        if path in auth_paths:
            assert methods & {"PUT", "PATCH", "DELETE"} == set(), (
                f"{path} must only ever accept GET/POST: {methods}"
            )
            continue

        if path in allowlisted_write_paths:
            assert methods & {"PUT", "PATCH", "DELETE"} == set(), (
                f"{path} must only ever accept POST, not a real write verb: {methods}"
            )
            continue

        assert not forbidden, f"Unexpected write method on {path or route}: {forbidden}"


def test_dashboard_does_not_import_monitoring_modules():
    import sys

    monitoring_modules = {
        "config",
        "graph_client",
        "sign_in_mapper",
        "email_alert",
        "graph_mail",
        "twilio_alert",
        "report_generator",
        "main",
        "sync_state",
        "alert_manager",
        "failed_login_detector",
        "impossible_travel_detector",
        "legacy_auth_detector",
        "location_check",
        "login_event",
        "db.repository",
        "db.session",
    }
    loaded = set(sys.modules.keys())
    overlap = monitoring_modules & loaded
    assert not overlap, f"Dashboard test run imported monitoring modules: {overlap}"


def test_dashboard_source_never_imports_monitoring_modules():
    """Static check on the actual source, independent of what happens to be
    loaded in this interpreter -- import dashboard.app/queries/models/db_session
    and confirm none of their source text references a monitoring module."""
    from dashboard import app as app_module
    from dashboard import db_session as db_session_module
    from dashboard import models as models_module
    from dashboard import notification_settings as notification_settings_module
    from dashboard import queries as queries_module
    from dashboard import travel_exceptions_admin as travel_exceptions_admin_module

    forbidden_imports = [
        "import config",
        "from config",
        "import graph_client",
        "from graph_client",
        "import sign_in_mapper",
        "from sign_in_mapper",
        "import db.repository",
        "from db.repository",
        "import db.session",
        "from db.session",
        "import db.models",
        "from db.models",
    ]

    for module in (
        app_module,
        db_session_module,
        models_module,
        notification_settings_module,
        queries_module,
        travel_exceptions_admin_module,
    ):
        source = inspect.getsource(module)
        for forbidden in forbidden_imports:
            assert forbidden not in source, f"{module.__name__} source contains forbidden import: {forbidden!r}"


def test_dashboard_uses_dashboard_database_url_not_monitoring_database_url():
    from dashboard import db_session as db_session_module

    source = inspect.getsource(db_session_module)
    assert "DASHBOARD_DATABASE_URL" in source
    assert 'getenv("DATABASE_URL"' not in source
    assert hasattr(db_session_module, "DASHBOARD_DATABASE_URL")


def test_env_example_contains_only_dashboard_config_keys():
    from pathlib import Path

    env_example = Path(__file__).resolve().parents[1] / ".env.example"
    content = env_example.read_text().strip()
    assert content == (
        "DASHBOARD_DATABASE_URL=\n"
        "DASHBOARD_USERNAME=\n"
        "DASHBOARD_PASSWORD_HASH=\n"
        "DASHBOARD_SESSION_SECRET=\n"
        "DASHBOARD_COOKIE_SECURE=true"
    )


def test_tenant_detail_shows_breach_exposure(client, seeded):
    from dashboard.models import BreachExposure

    now = datetime.now(timezone.utc)
    seeded["session"].add(
        BreachExposure(
            id=uuid.uuid4(), tenant_id=seeded["tenant_a"].id, email="leaked@example.invalid",
            breach_names=["Adobe", "LinkedIn"], first_detected_at=now, last_checked_at=now,
        )
    )
    seeded["session"].commit()

    response = client.get(f"/tenants/{seeded['tenant_a'].id}")
    assert response.status_code == 200
    assert "Breach Exposure" in response.text
    assert "leaked@example.invalid" in response.text
    assert "Adobe, LinkedIn" in response.text


def test_tenant_detail_breach_exposure_scoped_to_tenant(client, seeded):
    from dashboard.models import BreachExposure

    now = datetime.now(timezone.utc)
    seeded["session"].add(
        BreachExposure(
            id=uuid.uuid4(), tenant_id=seeded["tenant_a"].id, email="only-a@example.invalid",
            breach_names=["Adobe"], first_detected_at=now, last_checked_at=now,
        )
    )
    seeded["session"].commit()

    response = client.get(f"/tenants/{seeded['tenant_b'].id}")
    assert response.status_code == 200
    assert "only-a@example.invalid" not in response.text
    assert "No breach exposure found." in response.text
