from datetime import datetime
from typing import Optional

from config import UNKNOWN_LOCATION_SEVERITY


def get_alert_level(
    state: Optional[str],
    country: Optional[str],
    allowed_states: list,
    allowed_countries: list,
) -> dict:

    if not state or not country:
        return {
            "type": "UNKNOWN_LOCATION",
            "severity": UNKNOWN_LOCATION_SEVERITY,
            "reason": "Login location could not be determined (missing state or country data)",
        }

    if country not in allowed_countries:
        return {
            "type": "LOCATION_MISMATCH",
            "severity": "HIGH",
            "reason": f"Country '{country}' is not in the allowed list for this tenant",
        }

    if state not in allowed_states:
        return {
            "type": "LOCATION_MISMATCH",
            "severity": "MEDIUM",
            "reason": f"State '{state}' is not in the allowed list for this tenant",
        }

    return {
        "type": "LOCATION_MISMATCH",
        "severity": "LOW",
        "reason": "Location partially matches the allowed list for this tenant",
    }


def get_failed_login_alert_level(user: str, count: int, window_minutes: int) -> dict:
    return {
        "type": "FAILED_LOGIN_BURST",
        "severity": "HIGH",
        "reason": f"{count} failed sign-in attempts for {user} within {window_minutes} minutes",
    }


def get_impossible_travel_alert_level(
    user: str,
    distance_km: float,
    hours: float,
    speed_kmh: float,
) -> dict:
    return {
        "type": "IMPOSSIBLE_TRAVEL",
        "severity": "HIGH",
        "reason": (
            f"{user} signed in from two locations {distance_km} km apart "
            f"within {hours} hours (implied speed {speed_kmh} km/h)"
        ),
    }


def get_legacy_auth_alert_level(user: str, client_app: str, success: bool) -> dict:
    outcome = "succeeded" if success else "failed"
    return {
        "type": "LEGACY_AUTH",
        "severity": "HIGH",
        "reason": (
            f"{user} {outcome} sign-in using legacy/basic authentication "
            f"protocol '{client_app}' (cannot enforce MFA)"
        ),
    }


def get_high_volume_alert_level(user: str, count: int, window_minutes: int) -> dict:
    # LOW, not HIGH/MEDIUM like the other detectors -- a lot of successful
    # sign-ins isn't inherently malicious (could be normal heavy usage), so
    # this is a quiet, email-only flag rather than an urgent one.
    return {
        "type": "HIGH_VOLUME_SIGN_IN",
        "severity": "LOW",
        "reason": f"{count} successful sign-ins for {user} within {window_minutes} minutes",
    }


def get_late_night_alert_level(user: str, local_time: datetime) -> dict:
    return {
        "type": "LATE_NIGHT_SIGN_IN",
        "severity": "LOW",
        "reason": (
            f"{user} signed in at {local_time.strftime('%I:%M %p')} Central time, "
            f"outside normal business hours"
        ),
    }


def time_label(alert_type: str) -> str:
    # A breach alert's timestamp is when *we* found it, not when the breach
    # happened -- labeling it "Time" would read as the breach date.
    return "Detected" if alert_type == "BREACH_EXPOSURE" else "Time"


def get_breach_exposure_alert_level(email: str, breach_name: str) -> dict:
    return {
        "type": "BREACH_EXPOSURE",
        "severity": "HIGH",
        "reason": f"{email} was found in the '{breach_name}' data breach -- reset this password and any reuse of it",
    }
