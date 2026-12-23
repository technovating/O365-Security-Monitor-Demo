import unittest
from datetime import datetime, timezone
from unittest.mock import patch

import email_alert
import twilio_alert
from login_event import LoginEvent

# 08:59 UTC on Sep 22 is 03:59 AM CDT the same day.
SIGN_IN_TIME = datetime(2026, 9, 22, 8, 59, 12, tzinfo=timezone.utc)

SIGN_IN_ALERT = {"type": "LOCATION_MISMATCH", "severity": "HIGH", "reason": "Country 'RU' not allowed"}
BREACH_ALERT = {"type": "BREACH_EXPOSURE", "severity": "HIGH", "reason": "found in the 'Adobe' data breach"}


class TestSmsTimestamps(unittest.TestCase):
    def setUp(self):
        patches = [
            patch("twilio_alert.TWILIO_ACCOUNT_SID", "sid"),
            patch("twilio_alert.TWILIO_AUTH_TOKEN", "token"),
            patch("twilio_alert.TWILIO_FROM_NUMBER", "+15550000000"),
            patch("twilio_alert.TWILIO_TO_NUMBER", "+15551111111"),
        ]
        for p in patches:
            p.start()
            self.addCleanup(p.stop)
        self.mock_client = patch("twilio_alert.Client").start()
        self.addCleanup(patch.stopall)

    def _sent_body(self, alert, event):
        self.assertTrue(twilio_alert.send_sms_alert("Lanza", alert, event))
        return self.mock_client.return_value.messages.create.call_args.kwargs["body"]

    def test_sign_in_sms_includes_date_and_time_in_central(self):
        body = self._sent_body(SIGN_IN_ALERT, LoginEvent("a@x.com", "Moscow", "RU", SIGN_IN_TIME))
        self.assertIn("Time: Sep 22, 2026 03:59 AM CDT", body)

    def test_breach_sms_labels_timestamp_as_detected(self):
        body = self._sent_body(BREACH_ALERT, LoginEvent("a@x.com", None, None, SIGN_IN_TIME))
        self.assertIn("Detected: Sep 22, 2026 03:59 AM CDT", body)
        self.assertNotIn("Time:", body)

    def test_date_crossing_midnight_uses_central_date_not_utc(self):
        # 03:30 UTC on Sep 23 is still Sep 22 in Central.
        late = datetime(2026, 9, 23, 3, 30, tzinfo=timezone.utc)
        body = self._sent_body(SIGN_IN_ALERT, LoginEvent("a@x.com", "Texas", "US", late))
        self.assertIn("Sep 22, 2026 10:30 PM CDT", body)


class TestEmailTimestamps(unittest.TestCase):
    def test_sign_in_email_has_time_row_with_date(self):
        html = email_alert._build_html_body("x.com", SIGN_IN_ALERT, LoginEvent("a@x.com", "Moscow", "RU", SIGN_IN_TIME), "cid")
        self.assertIn(">Time<", html)
        self.assertIn("2026-09-22 03:59:12 AM CDT", html)

    def test_breach_email_labels_timestamp_as_detected(self):
        html = email_alert._build_html_body("x.com", BREACH_ALERT, LoginEvent("a@x.com", None, None, SIGN_IN_TIME), "cid")
        self.assertIn(">Detected<", html)
        self.assertNotIn(">Time<", html)


if __name__ == "__main__":
    unittest.main()
