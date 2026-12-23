import logging
import time
from datetime import datetime, timedelta, timezone
from typing import Optional

import msal
import requests

from sync_state import get_last_sync, set_last_sync
from db.repository import record_sync_health

GRAPH_SCOPE = ["https://graph.microsoft.com/.default"]
GRAPH_BASE_URL = "https://graph.microsoft.com/v1.0"

MAX_THROTTLE_RETRIES = 2
DEFAULT_RETRY_AFTER_SECONDS = 5

TRANSIENT_STATUS_CODES = {502, 503, 504}
MAX_TRANSIENT_RETRIES = 4
BASE_BACKOFF_SECONDS = 2
MAX_BACKOFF_SECONDS = 60

REQUEST_TIMEOUT_SECONDS = 30

MIN_PAGE_SIZE = 100
MAX_PAGE_SIZE = 500
DEFAULT_PAGE_SIZE = 200

DEFAULT_LOOKBACK_HOURS = 24


def get_access_token(tenant_id: str, client_id: str, client_secret: str) -> Optional[str]:
    authority = f"https://login.microsoftonline.com/{tenant_id}"

    app = msal.ConfidentialClientApplication(
        client_id=client_id,
        client_credential=client_secret,
        authority=authority,
    )

    result = app.acquire_token_for_client(scopes=GRAPH_SCOPE)

    if "access_token" in result:
        return result["access_token"]

    logging.error(
        "Graph authentication failed: %s",
        result.get("error_description", "unknown error"),
    )
    return None


def _get_with_retry(url: str, headers: dict, params: Optional[dict] = None) -> requests.Response:
    throttle_attempt = 0
    transient_attempt = 0

    while True:
        response = requests.get(url, headers=headers, params=params, timeout=REQUEST_TIMEOUT_SECONDS)

        if response.status_code == 429 and throttle_attempt < MAX_THROTTLE_RETRIES:
            throttle_attempt += 1
            retry_after = int(response.headers.get("Retry-After", DEFAULT_RETRY_AFTER_SECONDS))

            logging.warning(
                "Graph request throttled (429). Waiting %s seconds before retry %s/%s",
                retry_after,
                throttle_attempt,
                MAX_THROTTLE_RETRIES,
            )

            time.sleep(retry_after)
            continue

        if response.status_code in TRANSIENT_STATUS_CODES and transient_attempt < MAX_TRANSIENT_RETRIES:
            transient_attempt += 1
            backoff = min(BASE_BACKOFF_SECONDS * (2 ** (transient_attempt - 1)), MAX_BACKOFF_SECONDS)

            logging.warning(
                "Graph request hit transient error %s. Retrying in %s seconds (attempt %s/%s)",
                response.status_code,
                backoff,
                transient_attempt,
                MAX_TRANSIENT_RETRIES,
            )

            time.sleep(backoff)
            continue

        return response


def get_sign_in_logs(
    access_token: str,
    since: datetime,
    page_size: int = DEFAULT_PAGE_SIZE,
) -> list[dict]:
    page_size = max(MIN_PAGE_SIZE, min(page_size, MAX_PAGE_SIZE))
    since_utc = since.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    url = f"{GRAPH_BASE_URL}/auditLogs/signIns"
    headers = {"Authorization": f"Bearer {access_token}"}
    params = {
        "$filter": f"createdDateTime gt {since_utc}",
        "$top": page_size,
        "$orderby": "createdDateTime asc",
    }

    sign_ins: list[dict] = []
    seen_ids: set[str] = set()
    page_number = 0

    while url:
        response = _get_with_retry(url, headers, params)

        if response.status_code != 200:
            logging.error(
                "Failed to retrieve sign-in logs: %s %s",
                response.status_code,
                response.text,
            )
            raise RuntimeError(f"Graph sign-in log retrieval failed with status {response.status_code}")

        page_number += 1
        data = response.json()
        page_items = data.get("value", [])

        new_count = 0
        for item in page_items:
            item_id = item.get("id")
            if item_id in seen_ids:
                continue
            seen_ids.add(item_id)
            sign_ins.append(item)
            new_count += 1

        logging.info(
            "Sign-in log page %s: %s items (%s new), %s total so far",
            page_number,
            len(page_items),
            new_count,
            len(sign_ins),
        )

        # @odata.nextLink is a complete URL with its own query string,
        # so params must not be reapplied on subsequent requests.
        url = data.get("@odata.nextLink")
        params = None

    return sign_ins


def get_tenant_mailboxes(access_token: str) -> list[str]:
    """Every enabled, mail-bearing user in the tenant -- the full employee
    list, not just whoever happened to sign in during a sync window.

    Filtered client-side (not via $filter) so it needs only the plain
    Directory/User read permission, not Graph's advanced-query mode.
    Guest (#EXT#) accounts are skipped: they're outside employees whose
    credentials this tenant doesn't own.
    """
    url = f"{GRAPH_BASE_URL}/users"
    headers = {"Authorization": f"Bearer {access_token}"}
    params = {"$select": "mail,userPrincipalName,accountEnabled", "$top": 999}

    mailboxes: set[str] = set()
    while url:
        response = _get_with_retry(url, headers, params)
        if response.status_code != 200:
            raise RuntimeError(f"Graph user list retrieval failed with status {response.status_code}")

        data = response.json()
        for user in data.get("value", []):
            mail = user.get("mail")
            upn = user.get("userPrincipalName") or ""
            if not user.get("accountEnabled") or not mail or "#EXT#" in upn:
                continue
            mailboxes.add(mail.lower())

        url = data.get("@odata.nextLink")
        params = None

    return sorted(mailboxes)


def sync_sign_ins_for_tenant(company: str, settings: dict) -> list[dict]:
    attempt_started_at = datetime.now(timezone.utc)

    if not settings["tenant_id"] or not settings["client_id"] or not settings["client_secret"]:
        logging.warning("%s: missing Graph credentials, skipping sync", company)
        record_sync_health(settings["tenant_id"], company, "NO_CREDENTIALS", attempted_at=attempt_started_at)
        return []

    try:
        token = get_access_token(
            settings["tenant_id"],
            settings["client_id"],
            settings["client_secret"],
        )
    except Exception as exc:
        logging.error("%s: authentication failed, sync aborted: %s", company, exc)
        record_sync_health(
            settings["tenant_id"], company, "AUTH_FAILURE", error_message=str(exc), attempted_at=attempt_started_at
        )
        return []

    if not token:
        logging.error("%s: authentication failed, sync aborted", company)
        record_sync_health(settings["tenant_id"], company, "AUTH_FAILURE", attempted_at=attempt_started_at)
        return []

    last_sync = get_last_sync(company)
    if last_sync is None:
        last_sync = datetime.now(timezone.utc) - timedelta(hours=DEFAULT_LOOKBACK_HOURS)
        logging.info(
            "%s: no prior sync found, defaulting to last %s hours",
            company,
            DEFAULT_LOOKBACK_HOURS,
        )

    sync_start_time = datetime.now(timezone.utc)

    try:
        sign_ins = get_sign_in_logs(token, since=last_sync)
    except RuntimeError as exc:
        logging.error("%s: sync failed, last_successful_sync not updated: %s", company, exc)
        record_sync_health(
            settings["tenant_id"], company, "GRAPH_ERROR", error_message=str(exc), attempted_at=attempt_started_at
        )
        return []
    except Exception as exc:
        logging.error("%s: sync failed, last_successful_sync not updated: %s", company, exc)
        record_sync_health(
            settings["tenant_id"], company, "UNKNOWN_ERROR", error_message=str(exc), attempted_at=attempt_started_at
        )
        return []

    # Baseline the next sync to when this run started, not when it finished,
    # so events created while this run was in progress aren't skipped.
    set_last_sync(company, sync_start_time)
    logging.info("%s: sync complete, %s sign-in events retrieved", company, len(sign_ins))
    record_sync_health(
        settings["tenant_id"], company, "SUCCESS",
        sign_ins_processed=len(sign_ins), attempted_at=attempt_started_at,
    )

    return sign_ins


if __name__ == "__main__":
    from config import companies

    for company, settings in companies.items():
        print(f"\nSyncing: {company}")
        sign_ins = sync_sign_ins_for_tenant(company, settings)
        print(f"Retrieved {len(sign_ins)} new sign-in log entries")
