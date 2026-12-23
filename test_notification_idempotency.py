import unittest
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import sign_in_mapper
from db.models import Base, DetectionEvent


def _new_sqlite_session_factory():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False), engine


SETTINGS = {
    "tenant_id": "idempotency-test-tenant",
    "client_id": "client",
    "client_secret": "secret",
    "allowed_states": ["Texas"],
    "allowed_countries": ["US"],
}

# Shaped to trigger exactly one finding (LEGACY_AUTH) via the real,
# unmodified detectors: clientAppUsed is a legacy protocol, location is
# within the allowed list (no location-mismatch alert), and there's only
# one sign-in (no burst/impossible-travel signal possible from a single row).
LEGACY_AUTH_SIGN_IN = {
    "id": "fixed-sign-in-id-1",
    "userPrincipalName": "user@example.com",
    "createdDateTime": "2026-01-01T12:00:00Z",
    "status": {"errorCode": 0},
    "clientAppUsed": "Authenticated SMTP",
    "location": {
        "state": "Texas",
        "countryOrRegion": "US",
        "geoCoordinates": {"latitude": 29.76, "longitude": -95.36},
    },
}


class TestNotificationIdempotency(unittest.TestCase):
    """Proves the actual fix: processing the same detection more than once
    results in exactly one notification (SMS + email), even though the sync
    pipeline may legitimately run more than once (retry, overlapping
    windows, or the Task Scheduler re-firing behavior observed earlier).

    claim_detection_event / record_detection_event run for real against an
    in-memory SQLite database -- only the external side effects (Graph sync,
    the local report file, Twilio, Graph mail) are mocked.
    """

    def setUp(self):
        self.SessionLocal, self.engine = _new_sqlite_session_factory()
        self.addCleanup(self.engine.dispose)

        self._is_enabled_patch = patch("db.repository.is_enabled", True)
        self._get_session_patch = patch("db.repository.get_session", side_effect=self.SessionLocal)
        self._is_enabled_patch.start()
        self._get_session_patch.start()
        self.addCleanup(self._is_enabled_patch.stop)
        self.addCleanup(self._get_session_patch.stop)

        self._sync_patch = patch("graph_client.sync_sign_ins_for_tenant", return_value=[dict(LEGACY_AUTH_SIGN_IN)])
        self._save_alert_patch = patch("report_generator.save_alert")
        self._sms_patch = patch("twilio_alert.send_sms_alert", return_value=True)
        self._email_patch = patch("email_alert.send_email_alert", return_value=True)

        self.mock_sync = self._sync_patch.start()
        self.mock_save_alert = self._save_alert_patch.start()
        self.mock_sms = self._sms_patch.start()
        self.mock_email = self._email_patch.start()
        self.addCleanup(self._sync_patch.stop)
        self.addCleanup(self._save_alert_patch.stop)
        self.addCleanup(self._sms_patch.stop)
        self.addCleanup(self._email_patch.stop)

    def test_processing_same_detection_twice_sends_exactly_one_notification(self):
        # Same tenant, same underlying sign-in data, processed twice --
        # simulating a re-run/overlapping sync/retry that rediscovers the
        # identical finding.
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.assertEqual(self.mock_sms.call_count, 1)
        self.assertEqual(self.mock_email.call_count, 1)
        self.assertEqual(self.mock_save_alert.call_count, 1)

        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 1)
            row = session.query(DetectionEvent).one()
            self.assertTrue(row.sms_sent)
            self.assertTrue(row.email_sent)

    def test_three_reprocessing_runs_still_send_exactly_one_notification(self):
        for _ in range(3):
            sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.assertEqual(self.mock_sms.call_count, 1)
        self.assertEqual(self.mock_email.call_count, 1)

    def test_genuinely_new_detection_after_a_duplicate_still_notifies(self):
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)  # first: notifies
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)  # duplicate: suppressed

        # A genuinely different finding (different user, different Graph id)
        # for the same tenant must still notify normally -- the fix must
        # not suppress new alerts, only exact repeats.
        different_sign_in = dict(
            LEGACY_AUTH_SIGN_IN, id="fixed-sign-in-id-2", userPrincipalName="someone-else@example.com"
        )
        self.mock_sync.return_value = [different_sign_in]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.assertEqual(self.mock_sms.call_count, 2)
        self.assertEqual(self.mock_email.call_count, 2)
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 2)


if __name__ == "__main__":
    unittest.main()
