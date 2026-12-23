import unittest
from datetime import datetime
from unittest.mock import patch
from zoneinfo import ZoneInfo

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import sign_in_mapper
from db.models import Base, DetectionEvent

CENTRAL_TZ = ZoneInfo("America/Chicago")


def _new_sqlite_session_factory():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False), engine


SETTINGS = {
    "tenant_id": "low-severity-test-tenant",
    "client_id": "client",
    "client_secret": "secret",
    "allowed_states": ["Texas"],
    "allowed_countries": ["US"],
}

VOLUME_USER = "volume-user@example.com"
NIGHT_USER = "night-user@example.com"

_TEXAS_LOCATION = {"state": "Texas", "countryOrRegion": "US", "geoCoordinates": {"latitude": 29.76, "longitude": -95.36}}


def _central_to_utc_iso(hour: int, minute: int = 0, day: int = 22) -> str:
    local = datetime(2026, 9, day, hour, minute, tzinfo=CENTRAL_TZ)
    return local.astimezone(ZoneInfo("UTC")).strftime("%Y-%m-%dT%H:%M:%S.0000000Z")


def _high_volume_sign_ins(user: str, count: int) -> list:
    return [
        {
            "id": f"sign-in-volume-{i}",
            "userPrincipalName": user,
            "createdDateTime": _central_to_utc_iso(10, minute=i),  # daytime, same allowed location
            "status": {"errorCode": 0},
            "clientAppUsed": "Browser",
            "location": _TEXAS_LOCATION,
        }
        for i in range(count)
    ]


LATE_NIGHT_SIGN_IN = {
    "id": "sign-in-late-night",
    "userPrincipalName": NIGHT_USER,
    "createdDateTime": _central_to_utc_iso(2),  # 2:00 AM Central -- inside the 12-4am window
    "status": {"errorCode": 0},
    "clientAppUsed": "Browser",
    "location": _TEXAS_LOCATION,
}

DAYTIME_SIGN_IN = {
    "id": "sign-in-daytime",
    "userPrincipalName": NIGHT_USER,
    "createdDateTime": _central_to_utc_iso(10),  # 10:00 AM Central -- outside the window
    "status": {"errorCode": 0},
    "clientAppUsed": "Browser",
    "location": _TEXAS_LOCATION,
}


class TestLowSeverityDetectors(unittest.TestCase):
    """Proves the two new LOW-severity detectors (high-volume sign-ins,
    late-night sign-ins) fire correctly, are recorded as LOW, and --
    critically -- go to email only, never SMS.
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

        self._sync_patch = patch("graph_client.sync_sign_ins_for_tenant")
        self._save_alert_patch = patch("report_generator.save_alert")
        # Patched one layer deeper than test_travel_exception_suppression.py's
        # style deliberately -- mocking send_sms_alert/send_email_alert
        # wholesale would bypass the exact severity-gating logic (LOW must
        # never reach Twilio) this test suite exists to verify. Patching
        # the Twilio SDK class and the Graph mail sender instead lets the
        # real functions run for real, including their NOTIFY_SEVERITIES
        # checks, while still never hitting a real network call.
        self._twilio_client_patch = patch("twilio_alert.Client")
        self._send_mail_patch = patch("email_alert.send_mail", return_value=True)

        self.mock_sync = self._sync_patch.start()
        self.mock_save_alert = self._save_alert_patch.start()
        self.mock_twilio_client = self._twilio_client_patch.start()
        self.mock_send_mail = self._send_mail_patch.start()
        self.addCleanup(self._sync_patch.stop)
        self.addCleanup(self._save_alert_patch.stop)
        self.addCleanup(self._twilio_client_patch.stop)
        self.addCleanup(self._send_mail_patch.stop)

    def test_high_volume_sign_ins_flagged_low_email_only(self):
        # Config default threshold is 8 within 15 minutes.
        self.mock_sync.return_value = _high_volume_sign_ins(VOLUME_USER, 8)
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_send_mail.assert_called_once()
        self.mock_twilio_client.assert_not_called()
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "HIGH_VOLUME_SIGN_IN")
            self.assertEqual(row.severity, "LOW")
            self.assertEqual(row.user_principal_name, VOLUME_USER)
            self.assertTrue(row.email_sent)
            self.assertFalse(row.sms_sent)

    def test_high_volume_below_threshold_not_flagged(self):
        self.mock_sync.return_value = _high_volume_sign_ins(VOLUME_USER, 4)
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_send_mail.assert_not_called()
        self.mock_twilio_client.assert_not_called()
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 0)

    def test_late_night_sign_in_flagged_low_email_only(self):
        self.mock_sync.return_value = [LATE_NIGHT_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_send_mail.assert_called_once()
        self.mock_twilio_client.assert_not_called()
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "LATE_NIGHT_SIGN_IN")
            self.assertEqual(row.severity, "LOW")
            self.assertEqual(row.user_principal_name, NIGHT_USER)
            self.assertTrue(row.email_sent)
            self.assertFalse(row.sms_sent)

    def test_daytime_sign_in_not_flagged_as_late_night(self):
        self.mock_sync.return_value = [DAYTIME_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_send_mail.assert_not_called()
        self.mock_twilio_client.assert_not_called()
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 0)


if __name__ == "__main__":
    unittest.main()
