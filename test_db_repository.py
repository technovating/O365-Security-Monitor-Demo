import unittest
import uuid
from datetime import date, datetime, timedelta, timezone
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import db.repository as repository
from db.models import Base, DetectionEvent, Tenant, TravelException
from login_event import LoginEvent


def _new_sqlite_session_factory():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False), engine


class TestRepositoryDisabled(unittest.TestCase):
    """DATABASE_URL blank -> is_enabled False -> everything is a safe no-op."""

    @patch("db.repository.is_enabled", False)
    def test_get_or_create_tenant_is_noop(self):
        result = repository.get_or_create_tenant("tenant-a", "Customer_1")
        self.assertIsNone(result)

    @patch("db.repository.is_enabled", False)
    def test_record_detection_event_is_noop(self):
        event = LoginEvent("user@example.com", "Texas", "US", datetime(2026, 1, 1, tzinfo=timezone.utc))
        alert = {"type": "LEGACY_AUTH", "severity": "HIGH", "reason": "test reason"}

        # Must not raise, and must not attempt any DB connection.
        repository.record_detection_event("tenant-a", "Customer_1", alert, event)

    @patch("db.repository.is_enabled", False)
    def test_claim_detection_event_fails_open(self):
        # DATABASE_URL blank -> alert delivery must never depend on the
        # database, so the caller is always told to proceed.
        event = LoginEvent("user@example.com", "Texas", "US", datetime(2026, 1, 1, tzinfo=timezone.utc))
        alert = {"type": "LEGACY_AUTH", "severity": "HIGH", "reason": "test reason"}

        self.assertTrue(repository.claim_detection_event("tenant-a", "Customer_1", alert, event))

    @patch("db.repository.is_enabled", False)
    def test_is_location_alert_exempt_fails_open_to_false(self):
        # Opposite polarity from claim_detection_event: with the database
        # disabled, there is no way to know about an exception, so the safe
        # default is "not exempt, alert normally" -- never silently suppress.
        when = datetime(2026, 1, 1, tzinfo=timezone.utc)
        self.assertFalse(repository.is_location_alert_exempt("tenant-a", "user@example.com", when))


class TestRepositoryEnabled(unittest.TestCase):
    """DATABASE_URL configured -> repository writes to a real (in-memory SQLite) database."""

    def setUp(self):
        self.SessionLocal, self.engine = _new_sqlite_session_factory()
        self.addCleanup(self.engine.dispose)
        self._is_enabled_patch = patch("db.repository.is_enabled", True)
        self._get_session_patch = patch("db.repository.get_session", side_effect=self.SessionLocal)
        self._is_enabled_patch.start()
        self._get_session_patch.start()
        self.addCleanup(self._is_enabled_patch.stop)
        self.addCleanup(self._get_session_patch.stop)

    def _alert(self, **overrides):
        alert = {"type": "LEGACY_AUTH", "severity": "HIGH", "reason": "test reason"}
        alert.update(overrides)
        return alert

    def _event(self, user="user@example.com", when=None):
        return LoginEvent(user, "Texas", "US", when or datetime(2026, 1, 1, tzinfo=timezone.utc))

    def test_successful_tenant_persistence(self):
        tenant_id = repository.get_or_create_tenant("tenant-a", "Customer_1")
        self.assertIsNotNone(tenant_id)

        with self.SessionLocal() as session:
            tenant = session.get(Tenant, tenant_id)
            self.assertEqual(tenant.graph_tenant_id, "tenant-a")
            self.assertEqual(tenant.name, "Customer_1")

    def test_get_or_create_tenant_reuses_existing_row(self):
        first_id = repository.get_or_create_tenant("tenant-a", "Customer_1")
        second_id = repository.get_or_create_tenant("tenant-a", "Customer_1")
        self.assertEqual(first_id, second_id)

        with self.SessionLocal() as session:
            self.assertEqual(session.query(Tenant).count(), 1)

    def test_successful_detection_event_persistence(self):
        repository.record_detection_event(
            "tenant-a", "Customer_1", self._alert(), self._event(),
            metadata={"k": "v"}, sms_sent=True, email_sent=True,
        )

        with self.SessionLocal() as session:
            rows = session.query(DetectionEvent).all()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].detection_type, "LEGACY_AUTH")
            self.assertEqual(rows[0].severity, "HIGH")
            self.assertEqual(rows[0].reason, "test reason")
            self.assertEqual(rows[0].user_principal_name, "user@example.com")
            self.assertEqual(rows[0].state, "Texas")
            self.assertEqual(rows[0].country, "US")

    def test_database_failure_does_not_raise(self):
        with patch("db.repository.get_session", side_effect=RuntimeError("simulated DB outage")):
            try:
                repository.record_detection_event("tenant-a", "Customer_1", self._alert(), self._event())
            except Exception as exc:  # pragma: no cover - failure path under test
                self.fail(f"record_detection_event raised despite DB failure: {exc}")

    def test_get_or_create_tenant_handles_database_errors_safely(self):
        with patch("db.repository.get_session", side_effect=RuntimeError("simulated DB outage")):
            result = repository.get_or_create_tenant("tenant-a", "Customer_1")
            self.assertIsNone(result)

    def test_two_tenants_remain_isolated(self):
        repository.record_detection_event(
            "tenant-a", "Customer_A", self._alert(), self._event(user="a@tenanta.com")
        )
        repository.record_detection_event(
            "tenant-b", "Customer_B", self._alert(), self._event(user="b@tenantb.com")
        )

        with self.SessionLocal() as session:
            self.assertEqual(session.query(Tenant).count(), 2)
            self.assertEqual(session.query(DetectionEvent).count(), 2)

            tenant_a = session.query(Tenant).filter_by(graph_tenant_id="tenant-a").one()
            tenant_b = session.query(Tenant).filter_by(graph_tenant_id="tenant-b").one()

            events_a = session.query(DetectionEvent).filter_by(tenant_id=tenant_a.id).all()
            events_b = session.query(DetectionEvent).filter_by(tenant_id=tenant_b.id).all()

            self.assertEqual(len(events_a), 1)
            self.assertEqual(len(events_b), 1)
            self.assertEqual(events_a[0].user_principal_name, "a@tenanta.com")
            self.assertEqual(events_b[0].user_principal_name, "b@tenantb.com")

    def test_legacy_auth_metadata_persists(self):
        metadata = {"client_app": "Authenticated SMTP", "success": False}
        repository.record_detection_event("tenant-a", "Customer_1", self._alert(), self._event(), metadata=metadata)

        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.metadata_json, metadata)

    def test_failed_login_burst_metadata_persists(self):
        metadata = {"count": 6, "window_minutes": 15}
        alert = self._alert(type="FAILED_LOGIN_BURST", reason="6 failed sign-in attempts")
        repository.record_detection_event("tenant-a", "Customer_1", alert, self._event(), metadata=metadata)

        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "FAILED_LOGIN_BURST")
            self.assertEqual(row.metadata_json, metadata)

    def test_impossible_travel_metadata_persists(self):
        metadata = {"distance_km": 1200.5, "hours": 1.2, "speed_kmh": 1000.4}
        alert = self._alert(type="IMPOSSIBLE_TRAVEL", reason="travel too fast")
        repository.record_detection_event("tenant-a", "Customer_1", alert, self._event(), metadata=metadata)

        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "IMPOSSIBLE_TRAVEL")
            self.assertEqual(row.metadata_json, metadata)

    def test_location_mismatch_metadata_persists(self):
        alert = self._alert(type="LOCATION_MISMATCH", severity="MEDIUM", reason="state not allowed")
        repository.record_detection_event("tenant-a", "Customer_1", alert, self._event(), metadata={})

        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "LOCATION_MISMATCH")
            self.assertEqual(row.metadata_json, {})

    def test_sms_sent_persists_correctly(self):
        repository.record_detection_event(
            "tenant-a", "Customer_1", self._alert(), self._event(), sms_sent=True, email_sent=False
        )
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertTrue(row.sms_sent)

    def test_email_sent_persists_correctly(self):
        repository.record_detection_event(
            "tenant-a", "Customer_1", self._alert(), self._event(), sms_sent=False, email_sent=True
        )
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertTrue(row.email_sent)

    def test_duplicate_detection_does_not_create_duplicate_rows(self):
        alert = self._alert()
        event = self._event()

        repository.record_detection_event("tenant-a", "Customer_1", alert, event)
        repository.record_detection_event("tenant-a", "Customer_1", alert, event)
        repository.record_detection_event("tenant-a", "Customer_1", alert, event)

        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 1)

    def test_different_findings_are_not_deduplicated(self):
        repository.record_detection_event(
            "tenant-a", "Customer_1", self._alert(), self._event(user="user1@example.com")
        )
        repository.record_detection_event(
            "tenant-a", "Customer_1", self._alert(), self._event(user="user2@example.com")
        )

        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 2)

    def test_record_detection_event_updates_existing_row_delivery_outcome(self):
        # claim_detection_event inserts the row with sms_sent=False,
        # email_sent=False; record_detection_event must update that same
        # row with the real outcome afterward, not leave it untouched.
        alert = self._alert()
        event = self._event()

        claimed = repository.claim_detection_event("tenant-a", "Customer_1", alert, event, metadata={"k": "v"})
        self.assertTrue(claimed)

        repository.record_detection_event(
            "tenant-a", "Customer_1", alert, event, metadata={"k": "v"}, sms_sent=True, email_sent=True
        )

        with self.SessionLocal() as session:
            rows = session.query(DetectionEvent).all()
            self.assertEqual(len(rows), 1)
            self.assertTrue(rows[0].sms_sent)
            self.assertTrue(rows[0].email_sent)


class TestClaimDetectionEvent(unittest.TestCase):
    """Repository-level proof of the idempotency fix: claim_detection_event
    is what a caller must consult BEFORE dispatching a notification."""

    def setUp(self):
        self.SessionLocal, self.engine = _new_sqlite_session_factory()
        self.addCleanup(self.engine.dispose)
        self._is_enabled_patch = patch("db.repository.is_enabled", True)
        self._get_session_patch = patch("db.repository.get_session", side_effect=self.SessionLocal)
        self._is_enabled_patch.start()
        self._get_session_patch.start()
        self.addCleanup(self._is_enabled_patch.stop)
        self.addCleanup(self._get_session_patch.stop)

    def _alert(self, **overrides):
        alert = {"type": "LEGACY_AUTH", "severity": "HIGH", "reason": "test reason"}
        alert.update(overrides)
        return alert

    def _event(self, user="user@example.com", when=None):
        return LoginEvent(user, "Texas", "US", when or datetime(2026, 1, 1, tzinfo=timezone.utc))

    def test_first_claim_succeeds_and_inserts_placeholder_row(self):
        alert = self._alert()
        event = self._event()

        result = repository.claim_detection_event("tenant-a", "Customer_1", alert, event, metadata={"k": "v"})
        self.assertTrue(result)

        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertFalse(row.sms_sent)
            self.assertFalse(row.email_sent)
            self.assertEqual(row.metadata_json, {"k": "v"})

    def test_second_claim_for_same_finding_is_rejected(self):
        alert = self._alert()
        event = self._event()

        first = repository.claim_detection_event("tenant-a", "Customer_1", alert, event)
        second = repository.claim_detection_event("tenant-a", "Customer_1", alert, event)

        self.assertTrue(first)
        self.assertFalse(second)

        with self.SessionLocal() as session:
            # Exactly one row, no matter how many times the same finding is claimed.
            self.assertEqual(session.query(DetectionEvent).count(), 1)

    def test_many_repeated_claims_still_only_one_row(self):
        alert = self._alert()
        event = self._event()

        results = [repository.claim_detection_event("tenant-a", "Customer_1", alert, event) for _ in range(5)]

        self.assertEqual(results, [True, False, False, False, False])
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 1)

    def test_different_findings_are_independently_claimable(self):
        alert = self._alert()
        result_a = repository.claim_detection_event("tenant-a", "Customer_1", alert, self._event(user="a@example.com"))
        result_b = repository.claim_detection_event("tenant-a", "Customer_1", alert, self._event(user="b@example.com"))

        self.assertTrue(result_a)
        self.assertTrue(result_b)
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 2)

    def test_claim_fails_open_on_database_error(self):
        with patch("db.repository.get_session", side_effect=RuntimeError("simulated DB outage")):
            result = repository.claim_detection_event("tenant-a", "Customer_1", self._alert(), self._event())
        # A DB outage must never block alert delivery -- fail open.
        self.assertTrue(result)


class TestIsLocationAlertExempt(unittest.TestCase):
    """is_location_alert_exempt's fail-open direction is inverted from every
    other repository function: it must default to False (not exempt, alert
    normally), never True, whenever the database can't answer confidently."""

    def setUp(self):
        self.SessionLocal, self.engine = _new_sqlite_session_factory()
        self.addCleanup(self.engine.dispose)
        self._is_enabled_patch = patch("db.repository.is_enabled", True)
        self._get_session_patch = patch("db.repository.get_session", side_effect=self.SessionLocal)
        self._is_enabled_patch.start()
        self._get_session_patch.start()
        self.addCleanup(self._is_enabled_patch.stop)
        self.addCleanup(self._get_session_patch.stop)

    def _seed_tenant_and_exception(
        self,
        graph_tenant_id="tenant-a",
        user="traveler@example.com",
        start=date(2026, 8, 20),
        end=date(2026, 8, 25),
    ):
        tenant_id = repository.get_or_create_tenant(graph_tenant_id, "Customer_1")
        with self.SessionLocal() as session:
            session.add(
                TravelException(
                    id=uuid.uuid4(),
                    tenant_id=tenant_id,
                    user_principal_name=user,
                    start_date=start,
                    end_date=end,
                )
            )
            session.commit()
        return tenant_id

    def test_returns_true_inside_exception_window(self):
        self._seed_tenant_and_exception()
        when = datetime(2026, 8, 22, 12, 0, tzinfo=timezone.utc)
        self.assertTrue(repository.is_location_alert_exempt("tenant-a", "traveler@example.com", when))

    def test_returns_true_on_inclusive_start_and_end_boundaries(self):
        self._seed_tenant_and_exception(start=date(2026, 8, 20), end=date(2026, 8, 25))
        start_boundary = datetime(2026, 8, 20, 0, 0, tzinfo=timezone.utc)
        end_boundary = datetime(2026, 8, 25, 23, 59, tzinfo=timezone.utc)
        self.assertTrue(repository.is_location_alert_exempt("tenant-a", "traveler@example.com", start_boundary))
        self.assertTrue(repository.is_location_alert_exempt("tenant-a", "traveler@example.com", end_boundary))

    def test_returns_false_one_day_before_start(self):
        self._seed_tenant_and_exception(start=date(2026, 8, 20), end=date(2026, 8, 25))
        when = datetime(2026, 8, 19, 23, 0, tzinfo=timezone.utc)
        self.assertFalse(repository.is_location_alert_exempt("tenant-a", "traveler@example.com", when))

    def test_returns_false_one_day_after_end(self):
        self._seed_tenant_and_exception(start=date(2026, 8, 20), end=date(2026, 8, 25))
        when = datetime(2026, 8, 26, 1, 0, tzinfo=timezone.utc)
        self.assertFalse(repository.is_location_alert_exempt("tenant-a", "traveler@example.com", when))

    def test_returns_false_for_different_user_same_tenant(self):
        self._seed_tenant_and_exception(user="traveler@example.com")
        when = datetime(2026, 8, 22, tzinfo=timezone.utc)
        self.assertFalse(repository.is_location_alert_exempt("tenant-a", "someone-else@example.com", when))

    def test_returns_false_for_same_user_different_tenant(self):
        self._seed_tenant_and_exception(graph_tenant_id="tenant-a", user="traveler@example.com")
        repository.get_or_create_tenant("tenant-b", "Customer_2")
        when = datetime(2026, 8, 22, tzinfo=timezone.utc)
        self.assertFalse(repository.is_location_alert_exempt("tenant-b", "traveler@example.com", when))

    def test_case_insensitive_user_match(self):
        self._seed_tenant_and_exception(user="User@Example.com")
        when = datetime(2026, 8, 22, tzinfo=timezone.utc)
        self.assertTrue(repository.is_location_alert_exempt("tenant-a", "user@EXAMPLE.com", when))

    def test_returns_false_when_tenant_does_not_exist(self):
        when = datetime(2026, 8, 22, tzinfo=timezone.utc)
        self.assertFalse(repository.is_location_alert_exempt("unknown-tenant", "traveler@example.com", when))

    def test_fails_open_to_false_on_database_error(self):
        self._seed_tenant_and_exception()
        with patch("db.repository.get_session", side_effect=RuntimeError("simulated DB outage")):
            when = datetime(2026, 8, 22, tzinfo=timezone.utc)
            result = repository.is_location_alert_exempt("tenant-a", "traveler@example.com", when)
        self.assertFalse(result)


if __name__ == "__main__":
    unittest.main()
