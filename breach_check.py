"""Daily breach exposure check (run by its own systemd timer, not main.py).

    python breach_check.py             # normal daily run: alerts on new breaches
    python breach_check.py --baseline  # first run only: record + dedupe, no alerts

Run --baseline once before enabling the timer. Without it, the first run
alerts on every employee's entire breach history at once -- easily 100+
SMS in one burst -- instead of only on breaches that are new from then on.
"""

import argparse
import hashlib
import logging
import time
from datetime import datetime, timezone
from typing import Callable


def breach_dedupe_key(graph_tenant_id: str, email: str, breach_name: str) -> str:
    # Deliberately time-free: the same breach is re-seen every day, and must
    # claim (and notify) exactly once, ever -- see db.repository's claim.
    raw = "|".join([graph_tenant_id or "", "BREACH_EXPOSURE", email.lower(), breach_name])
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def run_breach_check_for_company(
    company: str,
    settings: dict,
    api_key: str,
    delay_seconds: float,
    notify: bool = True,
    sleep: Callable[[float], None] = time.sleep,
) -> int:
    """Check every mailbox in one tenant. Returns the number of new findings."""
    from alert_manager import get_breach_exposure_alert_level
    from breach_checker import BreachCheckError, check_email_breaches
    from db.repository import claim_detection_event, record_detection_event, upsert_breach_exposure
    from email_alert import send_email_alert
    from graph_client import get_access_token, get_tenant_mailboxes
    from login_event import LoginEvent
    from report_generator import save_alert
    from twilio_alert import send_sms_alert

    if not settings["tenant_id"] or not settings["client_id"] or not settings["client_secret"]:
        return 0

    token = get_access_token(settings["tenant_id"], settings["client_id"], settings["client_secret"])
    if not token:
        logging.error("%s: breach check skipped, Graph authentication failed", company)
        return 0

    try:
        mailboxes = get_tenant_mailboxes(token)
    except Exception as exc:
        logging.error("%s: breach check skipped, couldn't list mailboxes: %s", company, exc)
        return 0

    new_findings = 0
    for index, email in enumerate(mailboxes):
        if index:
            sleep(delay_seconds)

        try:
            breaches = check_email_breaches(email, api_key)
        except BreachCheckError as exc:
            # A failed lookup is skipped, never treated as "clean" -- it'll
            # simply be retried on tomorrow's run.
            logging.warning("%s: breach lookup failed for %s: %s", company, email, exc)
            continue

        if not breaches:
            continue

        upsert_breach_exposure(settings["tenant_id"], company, email, breaches)

        for breach_name in breaches:
            alert = get_breach_exposure_alert_level(email, breach_name)
            event = LoginEvent(user=email, state=None, country=None, time=datetime.now(timezone.utc))
            metadata = {"breach": breach_name, "baseline": not notify}
            dedupe_key = breach_dedupe_key(settings["tenant_id"], email, breach_name)

            if not claim_detection_event(settings["tenant_id"], company, alert, event, metadata=metadata, dedupe_key=dedupe_key):
                continue

            new_findings += 1
            sms_sent = email_sent = False
            if notify:
                save_alert(company, alert, event)
                sms_sent = send_sms_alert(company, alert, event)
                email_sent = send_email_alert(company, alert, event)

            record_detection_event(
                settings["tenant_id"], company, alert, event,
                metadata=metadata, sms_sent=sms_sent, email_sent=email_sent, dedupe_key=dedupe_key,
            )

    logging.info("%s: breach check complete, %s mailboxes, %s new findings", company, len(mailboxes), new_findings)
    return new_findings


def main() -> None:
    parser = argparse.ArgumentParser(description="Daily XposedOrNot breach exposure check")
    parser.add_argument("--baseline", action="store_true", help="record existing breaches without sending alerts")
    args = parser.parse_args()

    logging.basicConfig(
        filename="security_monitor.log",
        level=logging.INFO,
        format="%(asctime)s - %(levelname)s - %(message)s",
    )

    from config import BREACH_CHECK_DELAY_SECONDS, XPOSEDORNOT_API_KEY, companies

    if not XPOSEDORNOT_API_KEY:
        logging.warning("XPOSEDORNOT_API_KEY not configured; skipping breach check")
        print("XPOSEDORNOT_API_KEY not configured; skipping breach check")
        return

    for company, settings in companies.items():
        found = run_breach_check_for_company(
            company, settings, XPOSEDORNOT_API_KEY, BREACH_CHECK_DELAY_SECONDS, notify=not args.baseline
        )
        print(f"{company}: {found} new breach findings{' (baseline, not alerted)' if args.baseline else ''}")


if __name__ == "__main__":
    main()
