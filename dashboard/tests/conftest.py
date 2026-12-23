import uuid
from datetime import datetime, timedelta, timezone

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from dashboard.models import Base, DetectionEvent, SignInEvent, Tenant, TenantSyncStatus, TravelException

# Real current time, not a fixed date: get_overview_stats() computes its own
# datetime.now(timezone.utc) internally for the 24h/7d windows, so fixture
# timestamps need to be relative to the same "now" the query will use.
NOW = datetime.now(timezone.utc)


@pytest.fixture()
def db_session():
    # StaticPool + check_same_thread=False: FastAPI's TestClient runs route
    # handlers in a worker thread. Plain sqlite:///:memory: pooling hands out
    # a separate connection (and therefore a separate, empty database) per
    # thread by default, which would make the seeded data invisible to
    # requests made through the app. StaticPool keeps one shared connection
    # for the whole engine regardless of thread.
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_local = sessionmaker(bind=engine, expire_on_commit=False)
    session = session_local()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


def _make_tenant(session, name, graph_tenant_id):
    tenant = Tenant(
        id=uuid.uuid4(),
        graph_tenant_id=graph_tenant_id,
        name=name,
        created_at=NOW,
        updated_at=NOW,
    )
    session.add(tenant)
    session.flush()
    return tenant


def _make_detection_event(session, tenant_id, detection_type, severity, reason, user, detected_at):
    session.add(
        DetectionEvent(
            id=uuid.uuid4(),
            tenant_id=tenant_id,
            detection_type=detection_type,
            severity=severity,
            reason=reason,
            user_principal_name=user,
            state="Texas",
            country="US",
            event_time=detected_at,
            detected_at=detected_at,
            metadata_json={},
            sms_sent=False,
            email_sent=True,
            dedupe_key=str(uuid.uuid4()),
        )
    )


def _make_sign_in(session, tenant_id, user, occurred_at, successful):
    session.add(
        SignInEvent(
            tenant_id=tenant_id,
            graph_sign_in_id=str(uuid.uuid4()),
            user_principal_name=user,
            occurred_at=occurred_at,
            was_successful=successful,
            client_app_used="Browser",
            state="Texas",
            country="US",
            latitude=29.76,
            longitude=-95.36,
            created_at=occurred_at,
        )
    )


def _make_travel_exception(session, tenant_id, user, start_date, end_date, reason=None, created_by=None):
    exception = TravelException(
        id=uuid.uuid4(),
        tenant_id=tenant_id,
        user_principal_name=user,
        start_date=start_date,
        end_date=end_date,
        reason=reason,
        created_by=created_by,
        created_at=NOW,
    )
    session.add(exception)
    session.flush()
    return exception


@pytest.fixture()
def seeded(db_session):
    """Two tenants with alerts, sync status, and sign-in activity, for
    testing real query behavior including cross-tenant isolation."""
    tenant_a = _make_tenant(db_session, "Customer_A", "graph-tenant-a")
    tenant_b = _make_tenant(db_session, "Customer_B", "graph-tenant-b")

    db_session.add(
        TenantSyncStatus(
            tenant_id=tenant_a.id,
            last_attempt_at=NOW,
            last_attempt_status="SUCCESS",
            last_error_message=None,
            last_sign_ins_processed=12,
            last_success_at=NOW,
            updated_at=NOW,
        )
    )
    db_session.add(
        TenantSyncStatus(
            tenant_id=tenant_b.id,
            last_attempt_at=NOW,
            last_attempt_status="GRAPH_ERROR",
            last_error_message="Graph sign-in log retrieval failed with status 403",
            last_sign_ins_processed=None,
            last_success_at=NOW - timedelta(days=2),
            updated_at=NOW,
        )
    )

    _make_detection_event(db_session, tenant_a.id, "LEGACY_AUTH", "HIGH", "legacy auth A", "a1@example.invalid", NOW - timedelta(hours=1))
    _make_detection_event(db_session, tenant_a.id, "LOCATION_MISMATCH", "MEDIUM", "location A", "a2@example.invalid", NOW - timedelta(days=3))
    _make_detection_event(db_session, tenant_b.id, "FAILED_LOGIN_BURST", "HIGH", "burst B", "b1@example.invalid", NOW - timedelta(hours=2))

    _make_sign_in(db_session, tenant_a.id, "a1@example.invalid", NOW - timedelta(hours=1), True)
    _make_sign_in(db_session, tenant_a.id, "a2@example.invalid", NOW - timedelta(hours=2), True)
    _make_sign_in(db_session, tenant_a.id, "a3@example.invalid", NOW - timedelta(hours=3), False)
    _make_sign_in(db_session, tenant_a.id, "a1@example.invalid", NOW - timedelta(days=1, hours=1), True)
    _make_sign_in(db_session, tenant_b.id, "b1@example.invalid", NOW - timedelta(hours=1), True)

    today = NOW.date()
    exception_a = _make_travel_exception(
        db_session,
        tenant_a.id,
        "a1@example.invalid",
        today - timedelta(days=1),
        today + timedelta(days=5),
        reason="Business trip",
        created_by="admin",
    )

    db_session.commit()

    return {
        "session": db_session,
        "tenant_a": tenant_a,
        "tenant_b": tenant_b,
        "exception_a": exception_a,
    }
