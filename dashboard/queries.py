"""Read-only query layer for the dashboard.

Every function here issues SELECT statements only -- no INSERT, UPDATE,
DELETE, or DDL of any kind. This is a code-level guarantee on top of the
database-level one (the dashboard_reader role will have SELECT-only grants).
Functions take a SQLAlchemy Session as their first argument (dependency
injection) rather than managing their own session, which is what makes them
trivial to unit test against an in-memory SQLite session with no mocking.
"""

from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from sqlalchemy import case, func
from sqlalchemy.orm import Session

from . import models


def get_overview_stats(session: Session) -> dict:
    now = datetime.now(timezone.utc)
    today_start = datetime(now.year, now.month, now.day, tzinfo=timezone.utc)

    total_tenants = session.query(func.count(models.Tenant.id)).scalar() or 0

    unhealthy_tenants = (
        session.query(func.count(models.TenantSyncStatus.tenant_id))
        .filter(models.TenantSyncStatus.last_attempt_status != "SUCCESS")
        .scalar()
        or 0
    )

    alerts_24h = (
        session.query(func.count(models.DetectionEvent.id))
        .filter(models.DetectionEvent.detected_at >= now - timedelta(hours=24))
        .scalar()
        or 0
    )

    alerts_7d = (
        session.query(func.count(models.DetectionEvent.id))
        .filter(models.DetectionEvent.detected_at >= now - timedelta(days=7))
        .scalar()
        or 0
    )

    sign_ins_today = (
        session.query(func.count(models.SignInEvent.id))
        .filter(models.SignInEvent.occurred_at >= today_start)
        .scalar()
        or 0
    )

    return {
        "total_tenants": total_tenants,
        "unhealthy_tenants": unhealthy_tenants,
        "alerts_24h": alerts_24h,
        "alerts_7d": alerts_7d,
        "sign_ins_today": sign_ins_today,
    }


def get_severity_breakdown(session: Session, since: Optional[datetime] = None) -> dict:
    """Counts of open detections per severity, for the overview page's
    severity-mix panel. Always returns all three keys (0 if absent) so the
    template never has to guard against a missing severity."""
    query = session.query(models.DetectionEvent.severity, func.count(models.DetectionEvent.id))
    if since:
        query = query.filter(models.DetectionEvent.detected_at >= since)

    counts = dict(query.group_by(models.DetectionEvent.severity).all())
    return {
        "HIGH": counts.get("HIGH", 0),
        "MEDIUM": counts.get("MEDIUM", 0),
        "LOW": counts.get("LOW", 0),
    }


def list_tenants(session: Session) -> list[dict]:
    rows = (
        session.query(models.Tenant, models.TenantSyncStatus)
        .outerjoin(models.TenantSyncStatus, models.TenantSyncStatus.tenant_id == models.Tenant.id)
        .order_by(models.Tenant.name)
        .all()
    )

    return [
        {
            "id": tenant.id,
            "name": tenant.name,
            "graph_tenant_id": tenant.graph_tenant_id,
            "last_attempt_status": status.last_attempt_status if status else None,
            "last_attempt_at": status.last_attempt_at if status else None,
            "last_success_at": status.last_success_at if status else None,
        }
        for tenant, status in rows
    ]


def get_tenant(session: Session, tenant_id: UUID) -> Optional[models.Tenant]:
    return session.get(models.Tenant, tenant_id)


def get_tenant_sync_status(session: Session, tenant_id: UUID) -> Optional[models.TenantSyncStatus]:
    return session.get(models.TenantSyncStatus, tenant_id)


def get_tenant_alerts(
    session: Session,
    tenant_id: UUID,
    severity: Optional[str] = None,
    detection_type: Optional[str] = None,
    since: Optional[datetime] = None,
    limit: int = 100,
) -> list[models.DetectionEvent]:
    query = session.query(models.DetectionEvent).filter(models.DetectionEvent.tenant_id == tenant_id)

    if severity:
        query = query.filter(models.DetectionEvent.severity == severity)
    if detection_type:
        query = query.filter(models.DetectionEvent.detection_type == detection_type)
    if since:
        query = query.filter(models.DetectionEvent.detected_at >= since)

    return query.order_by(models.DetectionEvent.detected_at.desc()).limit(limit).all()


def get_tenant_sign_in_counts(session: Session, tenant_id: UUID) -> dict:
    successful = (
        session.query(func.count(models.SignInEvent.id))
        .filter(models.SignInEvent.tenant_id == tenant_id, models.SignInEvent.was_successful.is_(True))
        .scalar()
        or 0
    )
    failed = (
        session.query(func.count(models.SignInEvent.id))
        .filter(models.SignInEvent.tenant_id == tenant_id, models.SignInEvent.was_successful.is_(False))
        .scalar()
        or 0
    )
    return {"successful": successful, "failed": failed, "total": successful + failed}


def get_tenant_daily_sign_in_counts(session: Session, tenant_id: UUID, days: int = 30) -> list[dict]:
    since = datetime.now(timezone.utc) - timedelta(days=days)

    rows = (
        session.query(
            func.date(models.SignInEvent.occurred_at).label("day"),
            func.sum(case((models.SignInEvent.was_successful.is_(True), 1), else_=0)).label("successful"),
            func.sum(case((models.SignInEvent.was_successful.is_(False), 1), else_=0)).label("failed"),
        )
        .filter(models.SignInEvent.tenant_id == tenant_id, models.SignInEvent.occurred_at >= since)
        .group_by("day")
        .order_by("day")
        .all()
    )

    return [{"day": str(row.day), "successful": row.successful or 0, "failed": row.failed or 0} for row in rows]


def get_recent_tenant_sign_ins(session: Session, tenant_id: UUID, limit: int = 50) -> list[models.SignInEvent]:
    return (
        session.query(models.SignInEvent)
        .filter(models.SignInEvent.tenant_id == tenant_id)
        .order_by(models.SignInEvent.occurred_at.desc())
        .limit(limit)
        .all()
    )


def list_alerts(
    session: Session,
    severity: Optional[str] = None,
    detection_type: Optional[str] = None,
    tenant_id: Optional[UUID] = None,
    since: Optional[datetime] = None,
    limit: int = 200,
) -> list[dict]:
    query = session.query(models.DetectionEvent, models.Tenant.name).join(
        models.Tenant, models.Tenant.id == models.DetectionEvent.tenant_id
    )

    if severity:
        query = query.filter(models.DetectionEvent.severity == severity)
    if detection_type:
        query = query.filter(models.DetectionEvent.detection_type == detection_type)
    if tenant_id:
        query = query.filter(models.DetectionEvent.tenant_id == tenant_id)
    if since:
        query = query.filter(models.DetectionEvent.detected_at >= since)

    rows = query.order_by(models.DetectionEvent.detected_at.desc()).limit(limit).all()

    return [
        {
            "id": event.id,
            "tenant_id": event.tenant_id,
            "tenant_name": tenant_name,
            "detection_type": event.detection_type,
            "severity": event.severity,
            "reason": event.reason,
            "user_principal_name": event.user_principal_name,
            "detected_at": event.detected_at,
            "event_time": event.event_time,
        }
        for event, tenant_name in rows
    ]


def list_alert_locations(
    session: Session,
    severity: Optional[str] = None,
    since: Optional[datetime] = None,
    tenant_id: Optional[UUID] = None,
    limit: int = 2000,
) -> list[dict]:
    """Raw per-alert rows for the map -- state/country only (no lat/lon;
    that's resolved by dashboard/geo.py, which the map route applies after
    this query, since geocoding isn't something the DB layer should know
    about)."""
    query = session.query(models.DetectionEvent, models.Tenant.name).join(
        models.Tenant, models.Tenant.id == models.DetectionEvent.tenant_id
    )

    if severity:
        query = query.filter(models.DetectionEvent.severity == severity)
    if since:
        query = query.filter(models.DetectionEvent.detected_at >= since)
    if tenant_id:
        query = query.filter(models.DetectionEvent.tenant_id == tenant_id)

    rows = query.order_by(models.DetectionEvent.detected_at.desc()).limit(limit).all()

    return [
        {
            "id": event.id,
            "tenant_name": tenant_name,
            "detection_type": event.detection_type,
            "severity": event.severity,
            "state": event.state,
            "country": event.country,
            "user_principal_name": event.user_principal_name,
            "detected_at": event.detected_at,
        }
        for event, tenant_name in rows
    ]


def list_travel_exceptions(session: Session, tenant_id: Optional[UUID] = None) -> list[dict]:
    query = session.query(models.TravelException, models.Tenant.name).join(
        models.Tenant, models.Tenant.id == models.TravelException.tenant_id
    )

    if tenant_id:
        query = query.filter(models.TravelException.tenant_id == tenant_id)

    rows = query.order_by(models.TravelException.end_date.desc()).all()

    return [
        {
            "id": exception.id,
            "tenant_id": exception.tenant_id,
            "tenant_name": tenant_name,
            "user_principal_name": exception.user_principal_name,
            "start_date": exception.start_date,
            "end_date": exception.end_date,
            "state": exception.state,
            "country": exception.country,
            "reason": exception.reason,
            "created_by": exception.created_by,
            "created_at": exception.created_at,
        }
        for exception, tenant_name in rows
    ]


def list_breach_exposures(session: Session, tenant_id: UUID) -> list[dict]:
    rows = (
        session.query(models.BreachExposure)
        .filter(models.BreachExposure.tenant_id == tenant_id)
        .order_by(models.BreachExposure.email)
        .all()
    )
    return [
        {
            "email": row.email,
            "breach_names": row.breach_names or [],
            "first_detected_at": row.first_detected_at,
            "last_checked_at": row.last_checked_at,
        }
        for row in rows
    ]
