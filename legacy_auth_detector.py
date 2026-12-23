from typing import List, Set

from alert_manager import get_legacy_auth_alert_level
from sign_in_mapper import is_successful, to_login_event


def detect_legacy_auth_sign_ins(sign_ins: List[dict], legacy_client_apps: Set[str]) -> List[dict]:
    findings: List[dict] = []

    for sign_in in sign_ins:
        client_app = sign_in.get("clientAppUsed")

        if client_app not in legacy_client_apps:
            continue

        user = sign_in.get("userPrincipalName")
        success = is_successful(sign_in)

        findings.append({
            "user": user,
            "client_app": client_app,
            "success": success,
            "alert": get_legacy_auth_alert_level(user, client_app, success),
            "event": to_login_event(sign_in),
        })

    return findings
