from collections import defaultdict
from math import atan2, cos, radians, sin, sqrt
from typing import Dict, List

from alert_manager import get_impossible_travel_alert_level
from sign_in_mapper import parse_timestamp, to_login_event

EARTH_RADIUS_KM = 6371.0


def haversine_km(lat1: float, lon1: float, lat2: float, lon2: float) -> float:
    lat1, lon1, lat2, lon2 = map(radians, [lat1, lon1, lat2, lon2])
    dlat = lat2 - lat1
    dlon = lon2 - lon1

    a = sin(dlat / 2) ** 2 + cos(lat1) * cos(lat2) * sin(dlon / 2) ** 2
    c = 2 * atan2(sqrt(a), sqrt(1 - a))

    return EARTH_RADIUS_KM * c


def detect_impossible_travel(
    successful_sign_ins: List[dict],
    max_speed_kmh: float,
    min_distance_km: float,
) -> List[dict]:
    by_user: Dict[str, list] = defaultdict(list)

    for sign_in in successful_sign_ins:
        user = sign_in.get("userPrincipalName")
        timestamp = parse_timestamp(sign_in.get("createdDateTime"))
        coords = (sign_in.get("location") or {}).get("geoCoordinates") or {}
        lat = coords.get("latitude")
        lon = coords.get("longitude")

        if not user or not timestamp or lat is None or lon is None:
            continue

        by_user[user].append((timestamp, lat, lon, sign_in))

    findings: List[dict] = []

    for user, entries in by_user.items():
        entries.sort(key=lambda entry: entry[0])

        for i in range(1, len(entries)):
            t1, lat1, lon1, _ = entries[i - 1]
            t2, lat2, lon2, sign_in2 = entries[i]

            hours = (t2 - t1).total_seconds() / 3600
            if hours <= 0:
                continue

            distance_km = haversine_km(lat1, lon1, lat2, lon2)
            if distance_km < min_distance_km:
                continue

            speed_kmh = distance_km / hours
            if speed_kmh <= max_speed_kmh:
                continue

            findings.append({
                "user": user,
                "distance_km": round(distance_km, 1),
                "hours": round(hours, 2),
                "speed_kmh": round(speed_kmh, 1),
                "alert": get_impossible_travel_alert_level(
                    user, round(distance_km, 1), round(hours, 2), round(speed_kmh, 1)
                ),
                "event": to_login_event(sign_in2),
            })

    return findings
