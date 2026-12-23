import os

from dotenv import load_dotenv

load_dotenv()

# PostgreSQL connection string for detection/alert persistence. Blank means
# the database layer stays completely inert (see db/session.py) -- monitoring
# and alerting behave identically with or without this set.
DATABASE_URL = os.getenv("DATABASE_URL", "")

# Severity applied when a sign-in's location can't be resolved (e.g. VPN,
# corporate proxy). Change this to adjust alert behavior without touching
# detection logic in alert_manager.py.
UNKNOWN_LOCATION_SEVERITY = "MEDIUM"

# Failed sign-in burst detection: flag a user once this many failed
# attempts occur within the given window. Tune here without touching
# detection logic in failed_login_detector.py.
FAILED_LOGIN_THRESHOLD = 5
FAILED_LOGIN_WINDOW_MINUTES = 15

# Impossible travel detection: flag consecutive sign-ins by the same user
# that imply travel faster than this speed. The minimum distance guards
# against false positives from imprecise IP geolocation on nearby sign-ins.
IMPOSSIBLE_TRAVEL_MAX_SPEED_KMH = 900
IMPOSSIBLE_TRAVEL_MIN_DISTANCE_KM = 500

# High-volume sign-in detection: flag a user once this many *successful*
# sign-ins occur within the given window. LOW severity, not HIGH/MEDIUM --
# a lot of successful logins isn't inherently malicious (could just be
# heavy normal usage), so this is a quiet flag, not an urgent one. Tune
# here without touching detection logic in high_volume_detector.py.
HIGH_VOLUME_SIGN_IN_THRESHOLD = 8
HIGH_VOLUME_SIGN_IN_WINDOW_MINUTES = 15

# Late-night sign-in window, Central time, hour-of-day, end hour exclusive
# (0, 4 -> flags sign-ins from 12:00 AM up to but not including 4:00 AM).
# LOW severity for the same reason as above -- outside typical business
# hours isn't inherently suspicious on its own. Tune here without touching
# detection logic in late_night_detector.py.
LATE_NIGHT_START_HOUR = 0
LATE_NIGHT_END_HOUR = 4

# XposedOrNot breach exposure checks (breach_check.py, run daily). Blank key
# means the check is skipped entirely, same as blank Twilio credentials.
# The Basic plan allows 50 requests/min; 1.5s between lookups stays under it.
XPOSEDORNOT_API_KEY = os.getenv("XPOSEDORNOT_API_KEY", "")
BREACH_CHECK_DELAY_SECONDS = 1.5

# Legacy/basic authentication protocols that cannot enforce MFA. Any sign-in
# (successful or failed) using one of these client app types is flagged.
# Values match Microsoft Graph's signIn.clientAppUsed field. Tune here
# without touching detection logic in legacy_auth_detector.py.
LEGACY_AUTH_CLIENT_APPS = {
    "Exchange ActiveSync",
    "IMAP4",
    "POP3",
    "Authenticated SMTP",
    "MAPI Over HTTP",
    "Offline Address Book",
    "Outlook Anywhere (RPC over HTTP)",
    "Autodiscover",
    "Exchange Web Services",
    "Exchange Online PowerShell",
    "Reporting Web Services",
    "Universal Outlook",
    "Other clients",
}

# Microsoft Graph mail transport for alert emails. This is a dedicated Entra
# app registration (with Mail.Send application permission) in the
# example.com tenant, separate from the per-customer tenants monitored below.
ALERT_TENANT_ID = os.getenv("ALERT_TENANT_ID", "")
ALERT_CLIENT_ID = os.getenv("ALERT_CLIENT_ID", "")
ALERT_CLIENT_SECRET = os.getenv("ALERT_CLIENT_SECRET", "")

# Single-mailbox setup: alerts are sent from and to the same monitoring mailbox.
SENDER_EMAIL = os.getenv("SENDER_EMAIL", "alerts@example.com")
ALERT_RECIPIENT = os.getenv("ALERT_RECIPIENT", "alerts@example.com")

# Example tenants. Add one entry per monitored client and set
# allowed_states/allowed_countries to where that client's staff work.
companies = {
    "Customer_1": {
        "tenant_id": os.getenv("CUSTOMER_1_TENANT_ID", ""),
        "client_id": os.getenv("CUSTOMER_1_CLIENT_ID", ""),
        "client_secret": os.getenv("CUSTOMER_1_CLIENT_SECRET", ""),
        "allowed_states": ["Colorado"],
        "allowed_countries": ["US"],
        "test_user": "employee1@example.com"
    },

    "Customer_2": {
        "tenant_id": os.getenv("CUSTOMER_2_TENANT_ID", ""),
        "client_id": os.getenv("CUSTOMER_2_CLIENT_ID", ""),
        "client_secret": os.getenv("CUSTOMER_2_CLIENT_SECRET", ""),
        "allowed_states": ["Oregon"],
        "allowed_countries": ["US"],
        "test_user": "employee2@example.com"
    }
}


class TenantConfigurationError(RuntimeError):
    """Raised when tenant credential configuration is invalid or ambiguous."""


def validate_tenant_configuration(companies_config: dict) -> None:
    """Fail fast on tenant credential misconfiguration.

    A company is only checked once it has at least one non-blank credential
    field set (i.e. onboarding has started for it) -- a fully blank entry is
    treated as not-yet-onboarded, matching the existing skip behavior in
    graph_client.sync_sign_ins_for_tenant. Once a company is considered
    configured, it must have a tenant_id, and that tenant_id must not be
    reused by any other configured company.
    """
    tenant_id_owners: dict[str, str] = {}

    for company, settings in companies_config.items():
        tenant_id = settings.get("tenant_id") or ""
        client_id = settings.get("client_id") or ""
        client_secret = settings.get("client_secret") or ""

        if not (tenant_id or client_id or client_secret):
            continue

        if not tenant_id:
            raise TenantConfigurationError(
                f"{company} has Graph credentials configured but is missing tenant_id. "
                f"Set CUSTOMER_*_TENANT_ID for this customer in .env."
            )

        if tenant_id in tenant_id_owners:
            other_company = tenant_id_owners[tenant_id]
            raise TenantConfigurationError(
                f"Duplicate tenant_id configured for '{other_company}' and '{company}'. "
                f"Each customer must have their own distinct Microsoft Entra tenant_id -- "
                f"check .env for a copy/paste mistake between these two customers."
            )

        tenant_id_owners[tenant_id] = company


validate_tenant_configuration(companies)