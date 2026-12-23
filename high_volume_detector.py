from collections import defaultdict
from datetime import timedelta
from typing import Dict, List

from alert_manager import get_high_volume_alert_level
from sign_in_mapper import parse_timestamp, to_login_event


def detect_high_volume_sign_ins(
    successful_sign_ins: List[dict],
    threshold: int,
    window_minutes: int,
) -> List[dict]:
    by_user: Dict[str, list] = defaultdict(list)

    for sign_in in successful_sign_ins:
        user = sign_in.get("userPrincipalName")
        timestamp = parse_timestamp(sign_in.get("createdDateTime"))

        if not user or not timestamp:
            continue

        by_user[user].append((timestamp, sign_in))

    window = timedelta(minutes=window_minutes)
    findings: List[dict] = []

    for user, entries in by_user.items():
        entries.sort(key=lambda entry: entry[0])

        i = 0
        while i < len(entries):
            start_time = entries[i][0]
            j = i

            while j + 1 < len(entries) and entries[j + 1][0] - start_time <= window:
                j += 1

            count = j - i + 1

            if count >= threshold:
                last_sign_in = entries[j][1]

                findings.append({
                    "user": user,
                    "count": count,
                    "window_minutes": window_minutes,
                    "alert": get_high_volume_alert_level(user, count, window_minutes),
                    "event": to_login_event(last_sign_in),
                })

                # Skip past this burst so the same cluster isn't flagged
                # again on overlapping windows -- same reasoning as
                # failed_login_detector's identical loop shape.
                i = j + 1
            else:
                i += 1

    return findings
