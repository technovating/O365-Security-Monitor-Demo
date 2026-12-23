import unittest
from datetime import date
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import sign_in_mapper
from db.models import Base, DetectionEvent, TravelException
from db.repository import get_or_create_tenant


def _new_sqlite_session_factory():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False), engine


SETTINGS = {
    "tenant_id": "travel-exception-test-tenant",
    "client_id": "client",
    "client_secret": "secret",
    "allowed_states": ["Texas"],
    "allowed_countries": ["US"],
}

TRAVELING_USER = "traveler@example.com"
OTHER_USER = "other@example.com"

# Inside the seeded exception window (Aug 20-25, 2026).
EXEMPT_LOCATION_MISMATCH_SIGN_IN = {
    "id": "sign-in-exempt-location",
    "userPrincipalName": TRAVELING_USER,
    "createdDateTime": "2026-08-22T12:00:00Z",
    "status": {"errorCode": 0},
    "clientAppUsed": "Browser",
    "location": {"state": "California", "countryOrRegion": "US", "geoCoordinates": {"latitude": 34.0, "longitude": -118.0}},
}

NON_EXEMPT_LOCATION_MISMATCH_SIGN_IN = {
    "id": "sign-in-non-exempt-location",
    "userPrincipalName": OTHER_USER,
    "createdDateTime": "2026-08-22T12:05:00Z",
    "status": {"errorCode": 0},
    "clientAppUsed": "Browser",
    "location": {"state": "California", "countryOrRegion": "US", "geoCoordinates": {"latitude": 34.0, "longitude": -118.0}},
}

# Same traveling/exempted user, but a legacy-auth sign-in from their normal
# (allowed) location -- travel exemption must never reach this loop.
EXEMPT_USER_LEGACY_AUTH_SIGN_IN = {
    "id": "sign-in-exempt-legacy-auth",
    "userPrincipalName": TRAVELING_USER,
    "createdDateTime": "2026-08-22T13:00:00Z",
    "status": {"errorCode": 0},
    "clientAppUsed": "Authenticated SMTP",
    "location": {"state": "Texas", "countryOrRegion": "US", "geoCoordinates": {"latitude": 29.76, "longitude": -95.36}},
}

# Missing state/country entirely -> UNKNOWN_LOCATION.
EXEMPT_UNKNOWN_LOCATION_SIGN_IN = {
    "id": "sign-in-exempt-unknown-location",
    "userPrincipalName": TRAVELING_USER,
    "createdDateTime": "2026-08-23T09:00:00Z",
    "status": {"errorCode": 0},
    "clientAppUsed": "Browser",
    "location": {},
}

# For the location-scoped exception tests below: same traveling user, same
# window, but a different state than the one the scoped exception names.
SCOPED_USER = "scoped-traveler@example.com"

WRONG_STATE_SIGN_IN = {
    "id": "sign-in-wrong-state",
    "userPrincipalName": SCOPED_USER,
    "createdDateTime": "2026-08-22T12:00:00Z",
    "status": {"errorCode": 0},
    "clientAppUsed": "Browser",
    "location": {"state": "Nevada", "countryOrRegion": "US", "geoCoordinates": {"latitude": 39.16, "longitude": -119.77}},
}

MATCHING_STATE_SIGN_IN = {
    "id": "sign-in-matching-state",
    "userPrincipalName": SCOPED_USER,
    "createdDateTime": "2026-08-22T12:00:00Z",
    "status": {"errorCode": 0},
    "clientAppUsed": "Browser",
    "location": {"state": "California", "countryOrRegion": "US", "geoCoordinates": {"latitude": 34.0, "longitude": -118.0}},
}

SCOPED_UNKNOWN_LOCATION_SIGN_IN = {
    "id": "sign-in-scoped-unknown-location",
    "userPrincipalName": SCOPED_USER,
    "createdDateTime": "2026-08-22T12:00:00Z",
    "status": {"errorCode": 0},
    "clientAppUsed": "Browser",
    "location": {},
}


def _failed_burst_sign_ins(user, count=5):
    return [
        {
            "id": f"sign-in-failed-{i}",
            "userPrincipalName": user,
            "createdDateTime": f"2026-08-22T14:0{i}:00Z",
            "status": {"errorCode": 50126},
            "clientAppUsed": "Browser",
            "location": {"state": "Texas", "countryOrRegion": "US"},
        }
        for i in range(count)
    ]


class TestTravelExceptionSuppression(unittest.TestCase):
    """Proves the travel exception feature: an active exception suppresses
    ONLY LOCATION_MISMATCH/UNKNOWN_LOCATION for the exempted user, and never
    reaches LEGACY_AUTH/FAILED_LOGIN_BURST/IMPOSSIBLE_TRAVEL, and never
    affects a different user at the same tenant.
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

        # Seed the tenant and a travel exception for TRAVELING_USER covering
        # Aug 20-25, 2026, before any sign-in processing happens.
        tenant_id = get_or_create_tenant(SETTINGS["tenant_id"], "Customer_1")
        with self.SessionLocal() as session:
            session.add(
                TravelException(
                    tenant_id=tenant_id,
                    user_principal_name=TRAVELING_USER,
                    start_date=date(2026, 8, 20),
                    end_date=date(2026, 8, 25),
                    reason="Business trip",
                )
            )
            # Scoped to a specific state, unlike the unscoped one above --
            # only sign-ins actually from California should be suppressed.
            session.add(
                TravelException(
                    tenant_id=tenant_id,
                    user_principal_name=SCOPED_USER,
                    start_date=date(2026, 8, 20),
                    end_date=date(2026, 8, 25),
                    state="California",
                    reason="Conference in CA only",
                )
            )
            session.commit()

    def test_exempted_user_location_mismatch_is_suppressed(self):
        self.mock_sync.return_value = [EXEMPT_LOCATION_MISMATCH_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_sms.assert_not_called()
        self.mock_email.assert_not_called()
        self.mock_save_alert.assert_not_called()
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 0)

    def test_non_exempted_user_location_mismatch_still_delivered(self):
        self.mock_sync.return_value = [NON_EXEMPT_LOCATION_MISMATCH_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_sms.assert_called_once()
        self.mock_email.assert_called_once()
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.user_principal_name, OTHER_USER)
            self.assertEqual(row.detection_type, "LOCATION_MISMATCH")

    def test_exemption_scoped_to_specific_user_not_whole_tenant(self):
        # Same run, same tenant: exempted user's mismatch is suppressed,
        # the other user's identical kind of mismatch is not.
        self.mock_sync.return_value = [EXEMPT_LOCATION_MISMATCH_SIGN_IN, NON_EXEMPT_LOCATION_MISMATCH_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.assertEqual(self.mock_email.call_count, 1)
        with self.SessionLocal() as session:
            rows = session.query(DetectionEvent).all()
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0].user_principal_name, OTHER_USER)

    def test_exempted_user_unknown_location_is_also_suppressed(self):
        self.mock_sync.return_value = [EXEMPT_UNKNOWN_LOCATION_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_email.assert_not_called()
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 0)

    def test_exempted_user_legacy_auth_still_delivered(self):
        # Exemption must never reach the legacy-auth loop, even for the
        # same user who is exempt from location alerts.
        self.mock_sync.return_value = [EXEMPT_USER_LEGACY_AUTH_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_email.assert_called_once()
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "LEGACY_AUTH")
            self.assertEqual(row.user_principal_name, TRAVELING_USER)

    def test_exempted_user_failed_login_burst_still_delivered(self):
        # Exemption must never reach the failed-login-burst loop.
        self.mock_sync.return_value = _failed_burst_sign_ins(TRAVELING_USER)
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_email.assert_called_once()
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "FAILED_LOGIN_BURST")
            self.assertEqual(row.user_principal_name, TRAVELING_USER)

    def test_scoped_exception_matching_state_is_suppressed(self):
        self.mock_sync.return_value = [MATCHING_STATE_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_email.assert_not_called()
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 0)

    def test_scoped_exception_wrong_state_still_delivered(self):
        # Same exempted user, same window, but signed in from Nevada, not
        # the California the exception names -- must alert normally.
        self.mock_sync.return_value = [WRONG_STATE_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_email.assert_called_once()
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.user_principal_name, SCOPED_USER)
            self.assertEqual(row.detection_type, "LOCATION_MISMATCH")

    def test_scoped_exception_unknown_location_still_delivered(self):
        # A scoped exception can't cover a sign-in with no resolvable
        # location at all -- there's nothing to confirm it's California.
        self.mock_sync.return_value = [SCOPED_UNKNOWN_LOCATION_SIGN_IN]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_email.assert_called_once()
        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "UNKNOWN_LOCATION")

    def test_exempted_user_outside_window_is_not_suppressed(self):
        # Same user, same kind of mismatch, but dated after the exception's
        # end_date -- must alert normally.
        sign_in = dict(EXEMPT_LOCATION_MISMATCH_SIGN_IN, id="sign-in-after-window", createdDateTime="2026-08-26T12:00:00Z")
        self.mock_sync.return_value = [sign_in]
        sign_in_mapper.run_for_company("Customer_1", SETTINGS)

        self.mock_email.assert_called_once()
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 1)


if __name__ == "__main__":
    unittest.main()
