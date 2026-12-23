from typing import List, Optional

import requests

# The paid xonAPI+ endpoint. The free api.xposedornot.com/v1 endpoint looks
# similar but silently ignores the API key (a fake key also gets 200), so
# it isn't the plan that's paid for.
XPOSEDORNOT_CHECK_URL = "https://plus-api.xposedornot.com/v3/check-email/{email}"
REQUEST_TIMEOUT_SECONDS = 15


class BreachCheckError(RuntimeError):
    """Lookup failed (network, auth, rate limit) -- distinct from "not breached"."""


def check_email_breaches(email: str, api_key: str) -> List[str]:
    """Return the names of known breaches containing this email ([] if none).

    Raises BreachCheckError on any failure (including a rejected key), so a
    broken lookup is never mistaken for a clean result.
    """
    headers = {"x-api-key": api_key}

    try:
        response = requests.get(
            XPOSEDORNOT_CHECK_URL.format(email=email),
            headers=headers,
            timeout=REQUEST_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        raise BreachCheckError(f"request failed: {exc}") from exc

    # A clean email normally comes back 200 with "breaches": []; 404 is the
    # documented alternative for "not found", treated the same.
    if response.status_code == 404:
        return []

    if response.status_code != 200:
        raise BreachCheckError(f"unexpected status {response.status_code}")

    try:
        data = response.json()
    except ValueError as exc:
        raise BreachCheckError("response was not JSON") from exc

    return _parse_breach_names(data)


def _parse_breach_names(data: dict) -> List[str]:
    # v3 returns a flat list: {"status": "success", "email": ..., "breaches": ["Tesco", ...]}.
    # Nested lists (the free v1 shape) are flattened too, in case it ever changes back.
    breaches: Optional[list] = data.get("breaches")
    if not breaches:
        return []

    names: List[str] = []
    for group in breaches:
        if isinstance(group, list):
            names.extend(str(name) for name in group if name)
        elif group:
            names.append(str(group))

    return sorted(set(names))
