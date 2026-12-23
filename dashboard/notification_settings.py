"""The dashboard's second deliberate write capability, alongside
travel_exceptions_admin.py -- but this one never touches the shared
Postgres database at all. It persists to a single local JSON file
(dashboard/notification_settings.json, gitignored) instead, because what
it stores -- one phone number and one consent flag, for the single
person who receives every alert (see twilio_alert.py's
TWILIO_TO_NUMBER) -- has no tenant and no multi-user shape, so it doesn't
belong in a per-tenant table. Keeping it filesystem-local also means this
feature never needs the dashboard_reader role's database grants touched.

Not yet wired into delivery: TWILIO_TO_NUMBER in .env remains
twilio_alert.py's actual source of truth for where SMS alerts go. This
file exists first to capture a real, working opt-in flow -- phone number,
consent checkbox (unchecked until the recipient has actually consented),
required disclosures -- for A2P 10DLC campaign verification. Pointing twilio_alert.py at this file
instead is a deliberate follow-up, not assumed here.

Two routes write here, both in dashboard/app.py: the authenticated
POST /notifications, and POST /opt-in-preview -- the one deliberately
unauthenticated write in the whole dashboard, required because A2P 10DLC
verification needs a real public opt-in URL, and safe only because this
file's single phone-number/consent-flag shape has no per-tenant or
multi-user identity for an unauthenticated write to endanger.
"""

import json
import re
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

SETTINGS_PATH = Path(__file__).parent / "notification_settings.json"

# E.164: a leading '+', first digit 1-9, 8-14 more digits. Not full carrier
# validation (Twilio does that at send time) -- just enough to reject
# obviously-wrong input (missing '+', letters, a too-short local number)
# before it's saved.
_E164_PATTERN = re.compile(r"^\+[1-9]\d{7,14}$")


class InvalidPhoneNumber(ValueError):
    """Raised when the submitted number isn't valid E.164, e.g. +15551234567."""


@dataclass
class NotificationSettings:
    phone_number: Optional[str] = None
    consented: bool = False
    updated_at: Optional[str] = None


def get_notification_settings() -> NotificationSettings:
    if not SETTINGS_PATH.exists():
        return NotificationSettings()

    try:
        data = json.loads(SETTINGS_PATH.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        # A corrupt or unreadable settings file shows as "nothing saved
        # yet" rather than a 500 -- this is a convenience file, not a
        # source of truth anything else depends on.
        return NotificationSettings()

    return NotificationSettings(
        phone_number=data.get("phone_number"),
        consented=bool(data.get("consented", False)),
        updated_at=data.get("updated_at"),
    )


def save_notification_settings(phone_number: str, consented: bool) -> NotificationSettings:
    phone_number = phone_number.strip()
    if not _E164_PATTERN.match(phone_number):
        raise InvalidPhoneNumber("Enter the number in E.164 format, e.g. +15551234567.")

    settings = NotificationSettings(
        phone_number=phone_number,
        consented=consented,
        updated_at=datetime.now(timezone.utc).isoformat(),
    )
    SETTINGS_PATH.write_text(json.dumps(asdict(settings), indent=2), encoding="utf-8")
    return settings
