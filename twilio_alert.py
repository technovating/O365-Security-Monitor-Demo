import logging
import os
from datetime import datetime
from typing import Optional
from zoneinfo import ZoneInfo

from dotenv import load_dotenv
from twilio.rest import Client

from alert_manager import time_label

load_dotenv()

CENTRAL_TZ = ZoneInfo("America/Chicago")

# LOW deliberately excluded -- LOW-severity findings (high-volume sign-ins,
# late-night sign-ins) are informational and go to email only, never SMS.
NOTIFY_SEVERITIES = {"MEDIUM", "HIGH"}

TWILIO_ACCOUNT_SID = os.getenv("TWILIO_ACCOUNT_SID", "")
TWILIO_AUTH_TOKEN = os.getenv("TWILIO_AUTH_TOKEN", "")
TWILIO_FROM_NUMBER = os.getenv("TWILIO_FROM_NUMBER", "")
TWILIO_TO_NUMBER = os.getenv("TWILIO_TO_NUMBER", "")


def _format_sms_time(time: Optional[datetime]) -> str:
    # Shorter than the email's format -- every character counts toward SMS
    # segments -- but still carries the full date, not just a clock time.
    if time is None:
        return "unknown"
    if time.tzinfo is not None:
        return time.astimezone(CENTRAL_TZ).strftime("%b %d, %Y %I:%M %p %Z")
    return time.strftime("%b %d, %Y %I:%M %p") + " (local)"


def send_sms_alert(company: str, alert: dict, event) -> bool:
    if alert["severity"] not in NOTIFY_SEVERITIES:
        return False

    if not TWILIO_ACCOUNT_SID or not TWILIO_AUTH_TOKEN or not TWILIO_FROM_NUMBER or not TWILIO_TO_NUMBER:
        logging.warning("Twilio credentials missing in .env; skipping SMS alert for %s", company)
        return False

    # Leads with the sender identity, not just the tenant tag -- this is the
    # A2P 10DLC campaign's actual message content, and TCR expects the
    # registered business to be identifiable in the message itself, not
    # just implied by the "From" number.
    message_body = (
        f"Security Monitor: [{company}] {alert['type']} ({alert['severity']})\n"
        f"{alert['reason']}\n"
        f"User: {event.user}\n"
        f"{time_label(alert['type'])}: {_format_sms_time(event.time)}"
    )

    try:
        client = Client(TWILIO_ACCOUNT_SID, TWILIO_AUTH_TOKEN)
        client.messages.create(
            body=message_body,
            from_=TWILIO_FROM_NUMBER,
            to=TWILIO_TO_NUMBER,
        )
        logging.info("SMS alert sent for %s (%s)", company, alert["severity"])
        return True
    except Exception as exc:
        logging.error("Failed to send SMS alert for %s: %s", company, exc)
        return False
