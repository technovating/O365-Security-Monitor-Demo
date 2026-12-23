import unittest
from unittest.mock import MagicMock, patch

import requests
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import breach_check
import breach_checker
from db.models import Base, BreachExposure, DetectionEvent

SETTINGS = {
    "tenant_id": "breach-test-tenant",
    "client_id": "client",
    "client_secret": "secret",
    "allowed_states": ["Texas"],
    "allowed_countries": ["US"],
}


def _response(status_code, payload=None):
    response = MagicMock()
    response.status_code = status_code
    response.json.return_value = payload
    return response


class TestBreachChecker(unittest.TestCase):
    def test_breached_email_returns_sorted_unique_names(self):
        # Real v3 shape, confirmed against the live paid endpoint.
        payload = {"status": "success", "email": "a@x.com", "breaches": ["Tesco", "KiwiFarms", "Tesco"]}
        with patch("breach_checker.requests.get", return_value=_response(200, payload)):
            self.assertEqual(breach_checker.check_email_breaches("a@x.com", "key"), ["KiwiFarms", "Tesco"])

    def test_clean_email_empty_list_means_clean(self):
        payload = {"status": "success", "email": "a@x.com", "breaches": []}
        with patch("breach_checker.requests.get", return_value=_response(200, payload)):
            self.assertEqual(breach_checker.check_email_breaches("a@x.com", "key"), [])

    def test_nested_v1_shape_still_flattened(self):
        payload = {"breaches": [["Tesco", "KiwiFarms"]], "email": "a@x.com", "status": "success"}
        with patch("breach_checker.requests.get", return_value=_response(200, payload)):
            self.assertEqual(breach_checker.check_email_breaches("a@x.com", "key"), ["KiwiFarms", "Tesco"])

    def test_rejected_key_raises_instead_of_reading_as_clean(self):
        payload = {"detail": {"status": "error", "message": "Invalid API key"}}
        with patch("breach_checker.requests.get", return_value=_response(401, payload)):
            with self.assertRaises(breach_checker.BreachCheckError):
                breach_checker.check_email_breaches("a@x.com", "bad-key")

    def test_uses_paid_endpoint(self):
        with patch("breach_checker.requests.get", return_value=_response(404)) as mock_get:
            breach_checker.check_email_breaches("a@x.com", "key")
        self.assertTrue(mock_get.call_args.args[0].startswith("https://plus-api.xposedornot.com/v3/"))

    def test_not_found_means_clean(self):
        with patch("breach_checker.requests.get", return_value=_response(404, {"Error": "Not found"})):
            self.assertEqual(breach_checker.check_email_breaches("a@x.com", "key"), [])

    def test_server_error_raises_instead_of_reading_as_clean(self):
        with patch("breach_checker.requests.get", return_value=_response(500)):
            with self.assertRaises(breach_checker.BreachCheckError):
                breach_checker.check_email_breaches("a@x.com", "key")

    def test_network_failure_raises(self):
        with patch("breach_checker.requests.get", side_effect=requests.ConnectionError("down")):
            with self.assertRaises(breach_checker.BreachCheckError):
                breach_checker.check_email_breaches("a@x.com", "key")

    def test_api_key_sent_as_header(self):
        with patch("breach_checker.requests.get", return_value=_response(404)) as mock_get:
            breach_checker.check_email_breaches("a@x.com", "secret-key")
        self.assertEqual(mock_get.call_args.kwargs["headers"], {"x-api-key": "secret-key"})


class TestRunBreachCheck(unittest.TestCase):
    def setUp(self):
        engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(engine)
        self.SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)
        self.addCleanup(engine.dispose)

        self.breaches = {"a@x.com": ["Tesco"], "b@x.com": []}

        patches = [
            patch("db.repository.is_enabled", True),
            patch("db.repository.get_session", side_effect=self.SessionLocal),
            patch("graph_client.get_access_token", return_value="token"),
            patch("graph_client.get_tenant_mailboxes", return_value=["a@x.com", "b@x.com"]),
            patch("breach_checker.check_email_breaches", side_effect=lambda email, key: list(self.breaches[email])),
            patch("report_generator.save_alert"),
            patch("twilio_alert.TWILIO_ACCOUNT_SID", "sid"),
            patch("twilio_alert.TWILIO_AUTH_TOKEN", "token"),
            patch("twilio_alert.TWILIO_FROM_NUMBER", "+15550000000"),
            patch("twilio_alert.TWILIO_TO_NUMBER", "+15551111111"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)

        self.mock_twilio = patch("twilio_alert.Client").start()
        self.addCleanup(patch.stopall)
        self.mock_send_mail = patch("email_alert.send_mail", return_value=True).start()

    def _run(self, notify=True):
        return breach_check.run_breach_check_for_company(
            "Customer_1", SETTINGS, "key", delay_seconds=0, notify=notify, sleep=lambda _: None
        )

    def _sms_count(self):
        return self.mock_twilio.return_value.messages.create.call_count

    def test_new_breach_alerts_once_via_sms_and_email(self):
        self.assertEqual(self._run(), 1)
        self.assertEqual(self._sms_count(), 1)
        self.mock_send_mail.assert_called_once()

        with self.SessionLocal() as session:
            row = session.query(DetectionEvent).one()
            self.assertEqual(row.detection_type, "BREACH_EXPOSURE")
            self.assertEqual(row.severity, "HIGH")
            self.assertEqual(row.user_principal_name, "a@x.com")
            self.assertTrue(row.sms_sent)
            self.assertTrue(row.email_sent)

    def test_same_breach_next_day_does_not_realert(self):
        self._run()
        self.assertEqual(self._run(), 0)
        self.assertEqual(self._sms_count(), 1)
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).count(), 1)

    def test_only_the_newly_appeared_breach_alerts(self):
        self._run()
        self.breaches["a@x.com"] = ["Tesco", "KiwiFarms"]
        self.assertEqual(self._run(), 1)
        self.assertEqual(self._sms_count(), 2)
        with self.SessionLocal() as session:
            exposure = session.query(BreachExposure).one()
            self.assertEqual(exposure.breach_names, ["KiwiFarms", "Tesco"])

    def test_baseline_records_without_notifying_and_suppresses_later_alerts(self):
        self.assertEqual(self._run(notify=False), 1)
        self.assertEqual(self._sms_count(), 0)
        self.mock_send_mail.assert_not_called()

        self.assertEqual(self._run(), 0)
        self.assertEqual(self._sms_count(), 0)
        with self.SessionLocal() as session:
            self.assertEqual(session.query(BreachExposure).count(), 1)

    def test_failed_lookup_skips_email_without_crashing(self):
        def flaky(email, key):
            if email == "a@x.com":
                raise breach_checker.BreachCheckError("rate limited")
            return ["Adobe"]

        self.breaches = {"a@x.com": [], "b@x.com": ["Adobe"]}
        with patch("breach_checker.check_email_breaches", side_effect=flaky):
            self.assertEqual(self._run(), 1)
        with self.SessionLocal() as session:
            self.assertEqual(session.query(DetectionEvent).one().user_principal_name, "b@x.com")

    def test_unconfigured_tenant_is_skipped(self):
        unconfigured = dict(SETTINGS, tenant_id="", client_id="", client_secret="")
        self.assertEqual(
            breach_check.run_breach_check_for_company("Customer_5", unconfigured, "key", 0, sleep=lambda _: None), 0
        )


if __name__ == "__main__":
    unittest.main()
