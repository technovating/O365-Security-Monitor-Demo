import re
from datetime import datetime
from typing import List, Optional, Tuple

from login_event import LoginEvent


def is_successful(sign_in: dict) -> bool:
    status = sign_in.get("status") or {}
    return status.get("errorCode") == 0


def split_sign_ins(sign_ins: List[dict]) -> Tuple[List[dict], List[dict]]:
    successful = [s for s in sign_ins if is_successful(s)]
    failed = [s for s in sign_ins if not is_successful(s)]
    return successful, failed


def parse_timestamp(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None

    # Graph can return up to 7 fractional-second digits; datetime.fromisoformat
    # only accepts up to 6, so trim any excess before parsing.
    value = re.sub(r"(\.\d{6})\d+", r"\1", value)
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


def to_login_event(sign_in: dict) -> LoginEvent:
    location = sign_in.get("location") or {}

    return LoginEvent(
        user=sign_in.get("userPrincipalName"),
        state=location.get("state"),
        country=location.get("countryOrRegion"),
        time=parse_timestamp(sign_in.get("createdDateTime")),
    )


def run_for_company(company: str, settings: dict) -> None:
    from config import (
        FAILED_LOGIN_THRESHOLD,
        FAILED_LOGIN_WINDOW_MINUTES,
        HIGH_VOLUME_SIGN_IN_THRESHOLD,
        HIGH_VOLUME_SIGN_IN_WINDOW_MINUTES,
        IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH,
        IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM,
        LATE_NIGHT_END_HOUR,
        LATE_NIGHT_START_HOUR,
        LEGACY_AUTH_CLIENT_APPS,
    )
    from graph_client import sync_sign_ins_for_tenant
    from location_check import check_location
    from alert_manager import get_alert_level
    from report_generator import save_alert
    from twilio_alert import send_sms_alert
    from email_alert import send_email_alert
    from failed_login_detector import detect_failed_login_bursts
    from high_volume_detector import detect_high_volume_sign_ins
    from impossible_travel_detector import detect_impossible_travel
    from late_night_detector import detect_late_night_sign_ins
    from legacy_auth_detector import detect_legacy_auth_sign_ins
    from db.repository import (
        claim_detection_event,
        is_location_alert_exempt,
        record_detection_event,
        record_sign_in_events,
    )

    print(f"\nProcessing: {company}")

    sign_ins = sync_sign_ins_for_tenant(company, settings)
    if sign_ins:
        record_sign_in_events(settings["tenant_id"], company, sign_ins)
    successful, failed = split_sign_ins(sign_ins)

    print(f"{len(successful)} successful, {len(failed)} failed")

    legacy_findings = detect_legacy_auth_sign_ins(sign_ins, LEGACY_AUTH_CLIENT_APPS)

    for finding in legacy_findings:
        alert = finding["alert"]
        event = finding["event"]

        print(
            "ALERT:", alert["type"], "-", alert["severity"],
            "-", finding["client_app"], "-", "success" if finding["success"] else "failed",
        )

        metadata = {"client_app": finding["client_app"], "success": finding["success"]}
        if claim_detection_event(settings["tenant_id"], company, alert, event, metadata=metadata):
            save_alert(company, alert, event)
            sms_sent = send_sms_alert(company, alert, event)
            email_sent = send_email_alert(company, alert, event)
            record_detection_event(
                settings["tenant_id"], company, alert, event,
                metadata=metadata, sms_sent=sms_sent, email_sent=email_sent,
            )

    bursts = detect_failed_login_bursts(failed, FAILED_LOGIN_THRESHOLD, FAILED_LOGIN_WINDOW_MINUTES)

    for burst in bursts:
        alert = burst["alert"]
        event = burst["event"]

        print(
            "ALERT:", alert["type"], "-", alert["severity"],
            "-", burst["count"], "failed attempts for", burst["user"],
        )

        metadata = {"count": burst["count"], "window_minutes": burst["window_minutes"]}
        if claim_detection_event(settings["tenant_id"], company, alert, event, metadata=metadata):
            save_alert(company, alert, event)
            sms_sent = send_sms_alert(company, alert, event)
            email_sent = send_email_alert(company, alert, event)
            record_detection_event(
                settings["tenant_id"], company, alert, event,
                metadata=metadata, sms_sent=sms_sent, email_sent=email_sent,
            )

    travel_findings = detect_impossible_travel(
        successful, IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH, IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM
    )

    for finding in travel_findings:
        alert = finding["alert"]
        event = finding["event"]

        print(
            "ALERT:", alert["type"], "-", alert["severity"],
            "-", finding["user"], f"{finding['distance_km']} km in {finding['hours']}h",
        )

        metadata = {
            "distance_km": finding["distance_km"],
            "hours": finding["hours"],
            "speed_kmh": finding["speed_kmh"],
        }
        if claim_detection_event(settings["tenant_id"], company, alert, event, metadata=metadata):
            save_alert(company, alert, event)
            sms_sent = send_sms_alert(company, alert, event)
            email_sent = send_email_alert(company, alert, event)
            record_detection_event(
                settings["tenant_id"], company, alert, event,
                metadata=metadata, sms_sent=sms_sent, email_sent=email_sent,
            )

    volume_findings = detect_high_volume_sign_ins(
        successful, HIGH_VOLUME_SIGN_IN_THRESHOLD, HIGH_VOLUME_SIGN_IN_WINDOW_MINUTES
    )

    for finding in volume_findings:
        alert = finding["alert"]
        event = finding["event"]

        print(
            "ALERT:", alert["type"], "-", alert["severity"],
            "-", finding["count"], "successful sign-ins for", finding["user"],
        )

        metadata = {"count": finding["count"], "window_minutes": finding["window_minutes"]}
        if claim_detection_event(settings["tenant_id"], company, alert, event, metadata=metadata):
            save_alert(company, alert, event)
            sms_sent = send_sms_alert(company, alert, event)
            email_sent = send_email_alert(company, alert, event)
            record_detection_event(
                settings["tenant_id"], company, alert, event,
                metadata=metadata, sms_sent=sms_sent, email_sent=email_sent,
            )

    late_night_findings = detect_late_night_sign_ins(successful, LATE_NIGHT_START_HOUR, LATE_NIGHT_END_HOUR)

    for finding in late_night_findings:
        alert = finding["alert"]
        event = finding["event"]

        print("ALERT:", alert["type"], "-", alert["severity"], "-", finding["user"])

        metadata = {"local_time": finding["local_time"].isoformat()}
        if claim_detection_event(settings["tenant_id"], company, alert, event, metadata=metadata):
            save_alert(company, alert, event)
            sms_sent = send_sms_alert(company, alert, event)
            email_sent = send_email_alert(company, alert, event)
            record_detection_event(
                settings["tenant_id"], company, alert, event,
                metadata=metadata, sms_sent=sms_sent, email_sent=email_sent,
            )

    for sign_in in successful:
        event = to_login_event(sign_in)

        allowed = check_location(
            event.state,
            event.country,
            settings["allowed_states"],
            settings["allowed_countries"],
        )

        if allowed:
            print("Login location looks normal:", event.user)
            continue

        alert = get_alert_level(
            event.state,
            event.country,
            settings["allowed_states"],
            settings["allowed_countries"],
        )

        if is_location_alert_exempt(settings["tenant_id"], event.user, event.time, state=event.state, country=event.country):
            print("Suppressed (active travel exception):", event.user)
            continue

        print("ALERT:", alert["type"], "-", alert["severity"])
        print(event.display())

        if claim_detection_event(settings["tenant_id"], company, alert, event, metadata={}):
            save_alert(company, alert, event)
            sms_sent = send_sms_alert(company, alert, event)
            email_sent = send_email_alert(company, alert, event)
            record_detection_event(
                settings["tenant_id"], company, alert, event,
                metadata={}, sms_sent=sms_sent, email_sent=email_sent,
            )


if __name__ == "__main__":
    from config import companies

    for company, settings in companies.items():
        run_for_company(company, settings)
