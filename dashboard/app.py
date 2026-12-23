"""FastAPI app for the read-only MSP dashboard.

Every route behind login only ever reads via dashboard/queries.py, which
itself only ever issues SELECT statements, with two deliberate exceptions:

1. POST /travel-exceptions and POST /travel-exceptions/{id}/delete, which
   create/remove rows in the travel_exceptions table only (see
   dashboard/travel_exceptions_admin.py and the narrow dashboard_reader
   grants added for this feature).
2. POST /notifications, which writes to a local JSON file, not the
   database (see dashboard/notification_settings.py for why).
3. POST /opt-in-preview, which writes to the exact same local JSON file
   as #2 above -- this app has a single alert recipient,
   not a multi-tenant population, so a second, public, rate-limited entry
   point onto that one setting is an accepted exception, not a general
   opening. See its own docstring for the full reasoning.

No other route writes anything.

Phase 5 auth: a single session-cookie login (dashboard/auth.py) gates every
route below except /login and /opt-in-preview -- the latter is the one
deliberately unauthenticated exception, built for A2P 10DLC campaign
verification and safe only because
of #3 above. See auth.py's docstring for why login itself is session-based
rather than JWT/OAuth2.
"""

from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote
from uuid import UUID

from fastapi import APIRouter, Depends, FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from slowapi.util import get_remote_address
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from starlette.middleware.sessions import SessionMiddleware

from . import geo, notification_settings, queries, travel_exceptions_admin
from .auth import (
    COOKIE_SECURE,
    NotAuthenticated,
    SESSION_MAX_AGE_SECONDS,
    SESSION_SECRET_KEY,
    log_in,
    log_out,
    require_login,
    verify_credentials,
)
from .db_session import get_db

BASE_DIR = Path(__file__).parent

app = FastAPI(title="O365 Security Monitor Dashboard")
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")
templates = Jinja2Templates(directory=BASE_DIR / "templates")

if not SESSION_SECRET_KEY:
    raise RuntimeError("DASHBOARD_SESSION_SECRET is not configured in dashboard/.env.")

# SameSite=Lax (the default) is the deliberate CSRF mitigation for the
# travel-exceptions POST routes -- see auth.py's docstring.
app.add_middleware(
    SessionMiddleware,
    secret_key=SESSION_SECRET_KEY,
    session_cookie="dashboard_session",
    https_only=COOKIE_SECURE,
    max_age=SESSION_MAX_AGE_SECONDS,
)

limiter = Limiter(key_func=get_remote_address)
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.exception_handler(NotAuthenticated)
def _redirect_to_login(request: Request, exc: NotAuthenticated):
    return RedirectResponse(url=f"/login?next={quote(exc.next_path, safe='')}", status_code=303)


@app.get("/login", response_class=HTMLResponse)
def login_form(request: Request, next: str = "/"):
    return templates.TemplateResponse(request, "login.html", {"next_path": next, "error": None})


@app.get("/opt-in-preview", response_class=HTMLResponse)
def opt_in_preview(request: Request):
    """Deliberately unauthenticated -- unlike every other page, this one
    must be reachable with no login. It reads/writes the exact same
    notification_settings.json that the authenticated /notifications page
    does (see notification_settings.py): there's only one real phone
    number this whole app ever alerts, so a second, public entry point
    onto the same single-recipient setting doesn't create a second identity to
    protect, the way a second login would. See the POST handler below for
    why an unauthenticated write here is an accepted, narrow exception
    rather than a contradiction of "no other route writes anything"."""
    return templates.TemplateResponse(
        request,
        "opt_in_preview.html",
        {"settings": notification_settings.get_notification_settings(), "error": None, "saved": False},
    )


@app.post("/opt-in-preview", response_class=HTMLResponse)
@limiter.limit("5/minute")
def opt_in_preview_save(
    request: Request,
    phone_number: str = Form(...),
    consent: bool = Form(False),
):
    """The one write path in this app that requires no login, by design:
    A2P 10DLC campaign verification
    requires a real, public opt-in URL, and this app's alert
    recipient is a single person, not a multi-tenant population --
    there's no other identity an unauthenticated write here could impersonate
    or damage beyond "which number gets a copy of the recipient's own security
    alerts." Rate-limited the same way /login is, as a deliberate second
    layer against a stranger hammering this specific route."""
    try:
        settings = notification_settings.save_notification_settings(phone_number, consent)
    except notification_settings.InvalidPhoneNumber as exc:
        return templates.TemplateResponse(
            request,
            "opt_in_preview.html",
            {
                "settings": notification_settings.NotificationSettings(
                    phone_number=phone_number, consented=consent
                ),
                "error": str(exc),
                "saved": False,
            },
            status_code=400,
        )

    return templates.TemplateResponse(
        request,
        "opt_in_preview.html",
        {"settings": settings, "error": None, "saved": True},
    )


@app.post("/login", response_class=HTMLResponse)
@limiter.limit("5/minute")
def login_submit(
    request: Request,
    username: str = Form(...),
    password: str = Form(...),
    next: str = Form("/"),
):
    if not verify_credentials(username, password):
        return templates.TemplateResponse(
            request,
            "login.html",
            {"next_path": next, "error": "Invalid username or password."},
            status_code=401,
        )

    log_in(request, username)
    safe_next = next if next.startswith("/") and not next.startswith("//") else "/"
    return RedirectResponse(url=safe_next, status_code=303)


@app.post("/logout")
def logout(request: Request):
    log_out(request)
    return RedirectResponse(url="/login", status_code=303)


router = APIRouter(dependencies=[Depends(require_login)])

_SINCE_WINDOWS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}


def _resolve_since(window: str | None) -> datetime | None:
    if not window or window not in _SINCE_WINDOWS:
        return None
    return datetime.now(timezone.utc) - _SINCE_WINDOWS[window]


def _aggregate_alert_points(alert_rows: list[dict]) -> tuple[list[dict], int]:
    """One marker per (location, severity) pair, not per alert -- state-level
    geocoding (see geo.py) means every alert in the same state lands on the
    exact same point, so raw per-alert markers would just stack invisibly.
    Marker size instead encodes how many alerts are there. Shared by the
    full map page and the overview page's mini preview."""
    points: dict[tuple[float, float, str], dict] = {}
    skipped = 0
    for alert in alert_rows:
        coords = geo.locate(alert["state"], alert["country"])
        if coords is None:
            skipped += 1
            continue
        key = (coords[0], coords[1], alert["severity"])
        if key not in points:
            points[key] = {
                "lat": coords[0],
                "lon": coords[1],
                "severity": alert["severity"],
                "count": 0,
                "label": alert["state"] or alert["country"] or "Unknown",
            }
        points[key]["count"] += 1

    return list(points.values()), skipped


@router.get("/", response_class=HTMLResponse)
def overview(request: Request, db: Session = Depends(get_db)):
    stats = queries.get_overview_stats(db)
    severity_breakdown = queries.get_severity_breakdown(db, since=_resolve_since("7d"))
    recent_alerts = queries.list_alerts(db, limit=8)
    map_points, _ = _aggregate_alert_points(queries.list_alert_locations(db, since=_resolve_since("7d")))
    return templates.TemplateResponse(
        request,
        "overview.html",
        {
            "active": "overview",
            "stats": stats,
            "severity_breakdown": severity_breakdown,
            "recent_alerts": recent_alerts,
            "map_points": map_points,
        },
    )


@router.get("/tenants", response_class=HTMLResponse)
def tenants(request: Request, db: Session = Depends(get_db)):
    tenant_rows = queries.list_tenants(db)
    return templates.TemplateResponse(
        request, "tenants.html", {"active": "tenants", "tenants": tenant_rows}
    )


@router.get("/tenants/{tenant_id}", response_class=HTMLResponse)
def tenant_detail(
    request: Request,
    tenant_id: UUID,
    severity: str | None = None,
    detection_type: str | None = None,
    since: str | None = None,
    db: Session = Depends(get_db),
):
    tenant = queries.get_tenant(db, tenant_id)
    if tenant is None:
        raise HTTPException(status_code=404, detail="Tenant not found")

    since_dt = _resolve_since(since)

    return templates.TemplateResponse(
        request,
        "tenant_detail.html",
        {
            "active": "tenants",
            "tenant": tenant,
            "sync_status": queries.get_tenant_sync_status(db, tenant_id),
            "alerts": queries.get_tenant_alerts(
                db, tenant_id, severity=severity, detection_type=detection_type, since=since_dt
            ),
            "sign_in_counts": queries.get_tenant_sign_in_counts(db, tenant_id),
            "daily_sign_ins": queries.get_tenant_daily_sign_in_counts(db, tenant_id),
            "recent_sign_ins": queries.get_recent_tenant_sign_ins(db, tenant_id),
            "breach_exposures": queries.list_breach_exposures(db, tenant_id),
            "selected_severity": severity,
            "selected_detection_type": detection_type,
            "selected_since": since,
        },
    )


@router.get("/alerts", response_class=HTMLResponse)
def alerts(
    request: Request,
    severity: str | None = None,
    detection_type: str | None = None,
    tenant_id: UUID | None = None,
    since: str | None = None,
    db: Session = Depends(get_db),
):
    since_dt = _resolve_since(since)
    alert_rows = queries.list_alerts(
        db, severity=severity, detection_type=detection_type, tenant_id=tenant_id, since=since_dt
    )
    return templates.TemplateResponse(
        request,
        "alerts.html",
        {
            "active": "alerts",
            "alerts": alert_rows,
            "tenant_options": queries.list_tenants(db),
            "selected_severity": severity,
            "selected_detection_type": detection_type,
            "selected_tenant_id": tenant_id,
            "selected_since": since,
        },
    )


@router.get("/map", response_class=HTMLResponse)
def alerts_map(
    request: Request,
    severity: str | None = None,
    since: str | None = None,
    tenant_id: UUID | None = None,
    db: Session = Depends(get_db),
):
    since_dt = _resolve_since(since)
    alert_rows = queries.list_alert_locations(db, severity=severity, since=since_dt, tenant_id=tenant_id)
    points, skipped = _aggregate_alert_points(alert_rows)

    return templates.TemplateResponse(
        request,
        "map.html",
        {
            "active": "map",
            "points": points,
            "skipped": skipped,
            "tenant_options": queries.list_tenants(db),
            "selected_severity": severity,
            "selected_since": since,
            "selected_tenant_id": tenant_id,
        },
    )


@router.get("/travel-exceptions", response_class=HTMLResponse)
def travel_exceptions_list(request: Request, error: str | None = None, db: Session = Depends(get_db)):
    return templates.TemplateResponse(
        request,
        "travel_exceptions.html",
        {
            "active": "travel",
            "exceptions": queries.list_travel_exceptions(db),
            "tenant_options": queries.list_tenants(db),
            "error": error,
        },
    )


@router.post("/travel-exceptions", response_class=HTMLResponse)
def travel_exceptions_create(
    request: Request,
    tenant_id: UUID = Form(...),
    user_principal_name: str = Form(...),
    start_date: date = Form(...),
    end_date: date = Form(...),
    state: str | None = Form(None),
    country: str | None = Form(None),
    reason: str | None = Form(None),
    created_by: str | None = Form(None),
    db: Session = Depends(get_db),
):
    try:
        travel_exceptions_admin.create_travel_exception(
            db, tenant_id, user_principal_name, start_date, end_date,
            state=state, country=country, reason=reason, created_by=created_by,
        )
    except (travel_exceptions_admin.InvalidDateRange, IntegrityError) as exc:
        db.rollback()
        return templates.TemplateResponse(
            request,
            "travel_exceptions.html",
            {
                "active": "travel",
                "exceptions": queries.list_travel_exceptions(db),
                "tenant_options": queries.list_tenants(db),
                "error": "End date must be on or after start date." if isinstance(
                    exc, travel_exceptions_admin.InvalidDateRange
                ) else "Could not save that exception.",
            },
            status_code=400,
        )

    return RedirectResponse(url="/travel-exceptions", status_code=303)


@router.post("/travel-exceptions/{exception_id}/delete")
def travel_exceptions_delete(exception_id: UUID, db: Session = Depends(get_db)):
    travel_exceptions_admin.delete_travel_exception(db, exception_id)
    return RedirectResponse(url="/travel-exceptions", status_code=303)


@router.get("/notifications", response_class=HTMLResponse)
def notifications_form(request: Request):
    return templates.TemplateResponse(
        request,
        "notifications.html",
        {
            "active": "notifications",
            "settings": notification_settings.get_notification_settings(),
            "error": None,
            "saved": False,
        },
    )


@router.post("/notifications", response_class=HTMLResponse)
def notifications_save(
    request: Request,
    phone_number: str = Form(...),
    consent: bool = Form(False),
):
    try:
        settings = notification_settings.save_notification_settings(phone_number, consent)
    except notification_settings.InvalidPhoneNumber as exc:
        return templates.TemplateResponse(
            request,
            "notifications.html",
            {
                "active": "notifications",
                # Echo back exactly what was submitted, not what's on disk,
                # so a typo'd number doesn't vanish from the field on error.
                "settings": notification_settings.NotificationSettings(
                    phone_number=phone_number, consented=consent
                ),
                "error": str(exc),
                "saved": False,
            },
            status_code=400,
        )

    return templates.TemplateResponse(
        request,
        "notifications.html",
        {"active": "notifications", "settings": settings, "error": None, "saved": True},
    )


app.include_router(router)


if __name__ == "__main__":
    import uvicorn

    # Safe local-only default -- deploying this reachable beyond localhost
    # is an explicit, separate decision, not something this app does itself.
    uvicorn.run(app, host="127.0.0.1", port=8001)
