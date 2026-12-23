import base64
import logging
import time
from pathlib import Path
from typing import Optional

import requests

from graph_client import (
    BASE_BACKOFF_SECONDS,
    DEFAULT_RETRY_AFTER_SECONDS,
    GRAPH_BASE_URL,
    MAX_BACKOFF_SECONDS,
    MAX_THROTTLE_RETRIES,
    MAX_TRANSIENT_RETRIES,
    REQUEST_TIMEOUT_SECONDS,
    TRANSIENT_STATUS_CODES,
    get_access_token,
)


def _post_with_retry(url: str, headers: dict, json_body: dict) -> requests.Response:
    throttle_attempt = 0
    transient_attempt = 0

    while True:
        response = requests.post(url, headers=headers, json=json_body, timeout=REQUEST_TIMEOUT_SECONDS)

        if response.status_code == 429 and throttle_attempt < MAX_THROTTLE_RETRIES:
            throttle_attempt += 1
            retry_after = int(response.headers.get("Retry-After", DEFAULT_RETRY_AFTER_SECONDS))

            logging.warning(
                "Graph sendMail throttled (429). Waiting %s seconds before retry %s/%s",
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
                "Graph sendMail hit transient error %s. Retrying in %s seconds (attempt %s/%s)",
                response.status_code,
                backoff,
                transient_attempt,
                MAX_TRANSIENT_RETRIES,
            )

            time.sleep(backoff)
            continue

        return response


def _log_graph_error(response: requests.Response) -> None:
    request_id = response.headers.get("request-id")
    error_code = None
    error_message = None

    try:
        error = response.json().get("error", {})
        error_code = error.get("code")
        error_message = error.get("message")
        request_id = error.get("innerError", {}).get("request-id", request_id)
    except ValueError:
        pass

    logging.error(
        "Graph sendMail failed: status=%s code=%s message=%s request_id=%s",
        response.status_code,
        error_code,
        error_message,
        request_id,
    )


def build_inline_image_attachment(path: Path, content_id: str) -> dict:
    return {
        "@odata.type": "#microsoft.graph.fileAttachment",
        "name": path.name,
        "contentType": "image/png",
        "contentBytes": base64.b64encode(path.read_bytes()).decode("ascii"),
        "contentId": content_id,
        "isInline": True,
    }


def send_mail(
    tenant_id: str,
    client_id: str,
    client_secret: str,
    sender_email: str,
    to_email: str,
    subject: str,
    html_body: str,
    attachments: Optional[list] = None,
) -> bool:
    if not tenant_id or not client_id or not client_secret or not sender_email or not to_email:
        logging.warning("Graph mail configuration incomplete; skipping email send")
        return False

    token = get_access_token(tenant_id, client_id, client_secret)
    if not token:
        logging.error("Graph mail authentication failed; email not sent")
        return False

    message = {
        "subject": subject,
        "body": {"contentType": "HTML", "content": html_body},
        "toRecipients": [{"emailAddress": {"address": to_email}}],
    }
    if attachments:
        message["attachments"] = attachments

    url = f"{GRAPH_BASE_URL}/users/{sender_email}/sendMail"
    headers = {
        "Authorization": f"Bearer {token}",
        "Content-Type": "application/json",
    }

    response = _post_with_retry(url, headers, {"message": message, "saveToSentItems": False})

    if response.status_code == 202:
        return True

    _log_graph_error(response)
    return False
