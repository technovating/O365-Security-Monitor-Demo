import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Optional

from sqlalchemy import func, or_
from sqlalchemy.exc import IntegrityError

from db import models
from db.session import get_session, is_enabled
from sign_in_mapper import is_successful, parse_timestamp

_MAX_ERROR_MESSAGE_LENGTH = 500
_BEARER_TOKEN_PATTERN = re.compile(r"Bearer\s+[A-Za-z0-9\-_.]+", re.IGNORECASE)
_JWT_PATTERN = re.compile(r"[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
_CONNECTION_STRING_PATTERN = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://\S*:\S*@\S+")


def _sanitize_error_message(text: Optional[str]) -> Optional[str]:
    """Defense-in-depth scrub applied before any error text is persisted.

    The exception text this project actually produces today (MSAL authority
    errors, the Graph-status RuntimeError, requests network exceptions) was
    already confirmed secret-free, but this guards against a future
    dependency change embedding a token/connection string in a message.
    """
    if not text:
        return text

    text = _BEARER_TOKEN_PATTERN.sub("Bearer [REDACTED]", text)
    text = _JWT_PATTERN.sub("[REDACTED]", text)
    text = _CONNECTION_STRING_PATTERN.sub("[REDACTED-CONNECTION-STRING]", text)
    return text[:_MAX_ERROR_MESSAGE_LENGTH]


def get_or_create_tenant(graph_tenant_id: str, name: str) -> Optional[uuid.UUID]:
    if not is_enabled:
        return None

    try:
        with get_session() as session:
            tenant = session.query(models.Tenant).filter_by(graph_tenant_id=graph_tenant_id).one_or_none()

            if tenant is None:
                tenant = models.Tenant(graph_tenant_id=graph_tenant_id, name=name)
                session.add(tenant)
                session.commit()
                session.refresh(tenant)

            return tenant.id
    except Exception as exc:
        logging.error("DB: failed to get/create tenant for %s: %s", name, exc)
        return None


def is_location_alert_exempt(
    graph_tenant_id: str,
    user_principal_name: Optional[str],
    event_time: Optional[datetime],
    state: Optional[str] = None,
    country: Optional[str] = None,
) -> bool:
    """Check whether a user has an active travel exception covering this sign-in date.

    FAIL-OPEN DIRECTION IS INVERTED FROM EVERY OTHER FUNCTION IN THIS FILE.
    This returns True only when the database is reachable, the tenant/user
    is found, and an active exception genuinely covers this date. It returns
    False -- "not exempt, alert normally" -- in every other case, including
    any database error or disabled state. Do not change this default: failing
    toward "assume exempt" here would let a database outage silently
    blanket-suppress every LOCATION_MISMATCH/UNKNOWN_LOCATION alert
    fleet-wide, which is far more dangerous than the alternative (occasionally
    alerting on a legitimate trip if the database happens to be down at that
    exact moment).
    """
    if not is_enabled:
        return False

    try:
        with get_session() as session:
            tenant = session.query(models.Tenant).filter_by(graph_tenant_id=graph_tenant_id).one_or_none()
            if tenant is None:
                return False

            if event_time is None:
                return False
            if event_time.tzinfo is not None:
                event_date = event_time.astimezone(timezone.utc).date()
            else:
                event_date = event_time.date()

            user_principal_name = user_principal_name or ""

            match = (
                session.query(models.TravelException)
                .filter(models.TravelException.tenant_id == tenant.id)
                .filter(func.lower(models.TravelException.user_principal_name) == user_principal_name.lower())
                .filter(models.TravelException.start_date <= event_date)
                .filter(models.TravelException.end_date >= event_date)
                # A blank state/country on the exception is a wildcard (the
                # feature's original all-locations behavior); either one set
                # narrows the exemption to sign-ins matching it exactly. A
                # sign-in with no resolvable location (state/country both
                # None) can never match a narrowed exception -- there's
                # nothing to confirm it's actually the excepted location.
                .filter(or_(models.TravelException.state.is_(None), models.TravelException.state == state))
                .filter(or_(models.TravelException.country.is_(None), models.TravelException.country == country))
                .first()
            )
            return match is not None
    except Exception as exc:
        logging.error("DB: failed to check travel exception for %s: %s", user_principal_name, exc)
        return False


def claim_detection_event(
    graph_tenant_id: str,
    company: str,
    alert: dict,
    event,
    metadata: Optional[dict] = None,
    dedupe_key: Optional[str] = None,
) -> bool:
    """Atomically claim the right to notify for this exact finding.

    Pass dedupe_key explicitly for findings with no meaningful event time
    (e.g. breach exposure, where the same breach is re-seen daily) --
    otherwise it's derived from the event, including its timestamp.

    Call this BEFORE save_alert/send_sms_alert/send_email_alert, not after --
    that ordering is the actual fix: the database's dedupe_key unique
    constraint is what makes it impossible for the same finding to be
    notified twice, rather than merely recorded twice.

    Returns True if the caller should proceed with delivery: either this is
    a genuinely new finding (a placeholder row was just inserted, with
    sms_sent/email_sent both False until record_detection_event below fills
    in the real outcome), or the database is unavailable/disabled -- alert
    delivery must never depend on database availability, so an unreachable
    database fails open rather than silently swallowing a real alert.

    Returns False only when the database is reachable and this exact
    dedupe_key has already been claimed by an earlier call -- i.e. a
    notification for this finding has already been dispatched (or is in
    flight), so it must not be sent again.
    """
    if not is_enabled:
        return True

    try:
        tenant_id = get_or_create_tenant(graph_tenant_id, company)
        if tenant_id is None:
            return True

        dedupe_key = dedupe_key or models.compute_dedupe_key(
            graph_tenant_id, alert["type"], event.user, event.time, alert["reason"]
        )

        with get_session() as session:
            try:
                session.add(
                    models.DetectionEvent(
                        tenant_id=tenant_id,
                        detection_type=alert["type"],
                        severity=alert["severity"],
                        reason=alert["reason"],
                        user_principal_name=event.user,
                        state=event.state,
                        country=event.country,
                        event_time=event.time,
                        metadata_json=metadata or {},
                        sms_sent=False,
                        email_sent=False,
                        dedupe_key=dedupe_key,
                    )
                )
                session.commit()
                return True
            except IntegrityError:
                session.rollback()
                return False
    except Exception as exc:
        logging.error("DB: failed to claim detection event for %s: %s", company, exc)
        return True


def record_detection_event(
    graph_tenant_id: str,
    company: str,
    alert: dict,
    event,
    metadata: Optional[dict] = None,
    sms_sent: bool = False,
    email_sent: bool = False,
    dedupe_key: Optional[str] = None,
) -> None:
    """Record the final delivery outcome for a finding.

    Normally the row already exists (claim_detection_event inserted it
    before delivery was attempted), so this just updates sms_sent/email_sent
    with the real outcome. If no row exists yet -- the database was
    unavailable at claim time but is reachable again now -- this inserts
    one fresh, same as it always has.
    """
    if not is_enabled:
        return

    try:
        tenant_id = get_or_create_tenant(graph_tenant_id, company)
        if tenant_id is None:
            return

        dedupe_key = dedupe_key or models.compute_dedupe_key(
            graph_tenant_id, alert["type"], event.user, event.time, alert["reason"]
        )

        with get_session() as session:
            existing = session.query(models.DetectionEvent).filter_by(dedupe_key=dedupe_key).one_or_none()
            if existing is not None:
                existing.sms_sent = sms_sent
                existing.email_sent = email_sent
                session.commit()
                return

            session.add(
                models.DetectionEvent(
                    tenant_id=tenant_id,
                    detection_type=alert["type"],
                    severity=alert["severity"],
                    reason=alert["reason"],
                    user_principal_name=event.user,
                    state=event.state,
                    country=event.country,
                    event_time=event.time,
                    metadata_json=metadata or {},
                    sms_sent=sms_sent,
                    email_sent=email_sent,
                    dedupe_key=dedupe_key,
                )
            )
            session.commit()
    except Exception as exc:
        logging.error("DB: failed to record detection event for %s: %s", company, exc)


def record_sync_health(
    graph_tenant_id: str,
    company: str,
    status: str,
    error_message: Optional[str] = None,
    sign_ins_processed: Optional[int] = None,
    attempted_at: Optional[datetime] = None,
) -> None:
    if not is_enabled:
        return

    # A fully-unconfigured placeholder tenant has no graph_tenant_id and no
    # real tenant identity yet -- there is nothing meaningful to attach a
    # health row to, so it's skipped entirely, matching how
    # config.validate_tenant_configuration already treats "not yet onboarded".
    if not graph_tenant_id:
        return

    try:
        tenant_id = get_or_create_tenant(graph_tenant_id, company)
        if tenant_id is None:
            return

        attempted_at = attempted_at or datetime.now(timezone.utc)
        sanitized_error = _sanitize_error_message(error_message)

        with get_session() as session:
            row = session.get(models.TenantSyncStatus, tenant_id)

            if row is None:
                row = models.TenantSyncStatus(tenant_id=tenant_id, last_attempt_at=attempted_at, last_attempt_status=status)
                session.add(row)
            else:
                row.last_attempt_at = attempted_at
                row.last_attempt_status = status

            row.last_error_message = sanitized_error
            row.last_sign_ins_processed = sign_ins_processed

            if status == "SUCCESS":
                row.last_success_at = attempted_at

            session.commit()
    except Exception as exc:
        logging.error("DB: failed to record sync health for %s: %s", company, exc)


def record_sign_in_events(graph_tenant_id: str, company: str, sign_ins: list) -> None:
    if not is_enabled:
        return

    # Nothing meaningful to write for a sync that legitimately returned no
    # sign-ins -- mirrors record_sync_health's "nothing to attach" reasoning.
    if not sign_ins:
        return

    try:
        tenant_id = get_or_create_tenant(graph_tenant_id, company)
        if tenant_id is None:
            return

        candidates = []
        for sign_in in sign_ins:
            graph_sign_in_id = sign_in.get("id")
            if not graph_sign_in_id:
                logging.warning("DB: skipping sign-in with no usable id for %s", company)
                continue

            try:
                occurred_at = parse_timestamp(sign_in.get("createdDateTime"))
            except (ValueError, TypeError) as exc:
                logging.warning(
                    "DB: skipping sign-in %s for %s with malformed createdDateTime: %s",
                    graph_sign_in_id, company, exc,
                )
                continue

            if occurred_at is None:
                logging.warning(
                    "DB: skipping sign-in %s for %s with missing createdDateTime", graph_sign_in_id, company
                )
                continue

            location = sign_in.get("location") or {}
            coords = location.get("geoCoordinates") or {}

            candidates.append(
                {
                    "graph_sign_in_id": graph_sign_in_id,
                    "user_principal_name": sign_in.get("userPrincipalName"),
                    "occurred_at": occurred_at,
                    "was_successful": is_successful(sign_in),
                    "client_app_used": sign_in.get("clientAppUsed"),
                    "state": location.get("state"),
                    "country": location.get("countryOrRegion"),
                    "latitude": coords.get("latitude"),
                    "longitude": coords.get("longitude"),
                }
            )

        if not candidates:
            return

        with get_session() as session:
            incoming_ids = [c["graph_sign_in_id"] for c in candidates]
            existing_ids = {
                row[0]
                for row in session.query(models.SignInEvent.graph_sign_in_id)
                .filter(models.SignInEvent.tenant_id == tenant_id)
                .filter(models.SignInEvent.graph_sign_in_id.in_(incoming_ids))
                .all()
            }

            new_rows = [
                models.SignInEvent(tenant_id=tenant_id, **candidate)
                for candidate in candidates
                if candidate["graph_sign_in_id"] not in existing_ids
            ]

            if not new_rows:
                return

            session.add_all(new_rows)
            session.commit()
    except Exception as exc:
        logging.error("DB: failed to record sign-in events for %s: %s", company, exc)


def upsert_breach_exposure(graph_tenant_id: str, company: str, email: str, breach_names: list) -> None:
    if not is_enabled or not breach_names:
        return

    try:
        tenant_id = get_or_create_tenant(graph_tenant_id, company)
        if tenant_id is None:
            return

        now = datetime.now(timezone.utc)
        with get_session() as session:
            row = (
                session.query(models.BreachExposure)
                .filter_by(tenant_id=tenant_id, email=email.lower())
                .one_or_none()
            )
            if row is None:
                row = models.BreachExposure(
                    tenant_id=tenant_id, email=email.lower(), breach_names=sorted(breach_names), last_checked_at=now
                )
                session.add(row)
            else:
                row.breach_names = sorted(set(row.breach_names) | set(breach_names))
                row.last_checked_at = now
            session.commit()
    except Exception as exc:
        logging.error("DB: failed to record breach exposure for %s: %s", company, exc)
