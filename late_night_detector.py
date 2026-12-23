from typing import List
from zoneinfo import ZoneInfo

from alert_manager import get_late_night_alert_level
from sign_in_mapper import to_login_event

# Matches email_alert.py's CENTRAL_TZ -- sign-in times are judged against
# the business's own local time, not the sign-in's reported location or
# raw UTC, since "late night" is meaningless without a frame of reference.
CENTRAL_TZ = ZoneInfo("America/Chicago")


def detect_late_night_sign_ins(
    successful_sign_ins: List[dict],
    start_hour: int,
    end_hour: int,
) -> List[dict]:
    findings: List[dict] = []

    for sign_in in successful_sign_ins:
        event = to_login_event(sign_in)

        if event.time is None:
            continue

        local_time = event.time.astimezone(CENTRAL_TZ)

        if not (start_hour <= local_time.hour < end_hour):
            continue

        findings.append({
            "user": event.user,
            "local_time": local_time,
            "alert": get_late_night_alert_level(event.user, local_time),
            "event": event,
        })

    return findings
