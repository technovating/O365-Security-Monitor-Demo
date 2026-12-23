from datetime import timedelta

from dashboard import queries
from dashboard.tests.conftest import NOW


def test_overview_stats_empty_database(db_session):
    stats = queries.get_overview_stats(db_session)
    assert stats == {
        "total_tenants": 0,
        "unhealthy_tenants": 0,
        "alerts_24h": 0,
        "alerts_7d": 0,
        "sign_ins_today": 0,
    }


def test_overview_stats_counts_correctly(seeded):
    session = seeded["session"]
    stats = queries.get_overview_stats(session)

    assert stats["total_tenants"] == 2
    assert stats["unhealthy_tenants"] == 1  # only tenant B (GRAPH_ERROR)
    assert stats["alerts_7d"] == 3  # all three detection events
    assert stats["alerts_24h"] == 2  # excludes tenant A's 3-day-old alert


def test_list_alert_locations_returns_state_and_country_per_alert(seeded):
    session = seeded["session"]
    rows = queries.list_alert_locations(session)

    assert len(rows) == 3
    assert all(r["state"] == "Texas" and r["country"] == "US" for r in rows)


def test_list_alert_locations_filters_by_severity(seeded):
    session = seeded["session"]
    rows = queries.list_alert_locations(session, severity="HIGH")

    assert len(rows) == 2  # tenant_a's legacy auth + tenant_b's burst
    assert all(r["severity"] == "HIGH" for r in rows)


def test_list_alert_locations_filters_by_tenant(seeded):
    session = seeded["session"]
    rows = queries.list_alert_locations(session, tenant_id=seeded["tenant_a"].id)

    assert len(rows) > 0
    assert all(r["tenant_name"] == "Customer_A" for r in rows)


def test_list_tenants_returns_both_with_correct_shape(seeded):
    session = seeded["session"]
    rows = queries.list_tenants(session)

    names = {r["name"] for r in rows}
    assert names == {"Customer_A", "Customer_B"}

    by_name = {r["name"]: r for r in rows}
    assert by_name["Customer_A"]["last_attempt_status"] == "SUCCESS"
    assert by_name["Customer_B"]["last_attempt_status"] == "GRAPH_ERROR"
    assert by_name["Customer_A"]["graph_tenant_id"] == "graph-tenant-a"


def test_list_tenants_handles_tenant_with_no_sync_status(db_session):
    import uuid

    from dashboard.models import Tenant

    tenant = Tenant(id=uuid.uuid4(), graph_tenant_id="lonely-tenant", name="Lonely", created_at=NOW, updated_at=NOW)
    db_session.add(tenant)
    db_session.commit()

    rows = queries.list_tenants(db_session)
    assert len(rows) == 1
    assert rows[0]["last_attempt_status"] is None
    assert rows[0]["last_success_at"] is None


def test_healthy_vs_unhealthy_calculation(seeded):
    session = seeded["session"]
    stats = queries.get_overview_stats(session)
    # Only Customer_B (GRAPH_ERROR) should count as unhealthy; Customer_A
    # (SUCCESS) must not.
    assert stats["unhealthy_tenants"] == 1


def test_get_tenant_returns_correct_tenant(seeded):
    session = seeded["session"]
    tenant_a = seeded["tenant_a"]

    result = queries.get_tenant(session, tenant_a.id)
    assert result is not None
    assert result.name == "Customer_A"


def test_get_tenant_returns_none_for_unknown_id(db_session):
    import uuid

    assert queries.get_tenant(db_session, uuid.uuid4()) is None


def test_get_tenant_sync_status(seeded):
    session = seeded["session"]
    status = queries.get_tenant_sync_status(session, seeded["tenant_b"].id)
    assert status.last_attempt_status == "GRAPH_ERROR"
    assert "403" in status.last_error_message


def test_get_tenant_alerts_isolated_to_tenant(seeded):
    session = seeded["session"]
    alerts_a = queries.get_tenant_alerts(session, seeded["tenant_a"].id)
    alerts_b = queries.get_tenant_alerts(session, seeded["tenant_b"].id)

    assert len(alerts_a) == 2
    assert len(alerts_b) == 1
    assert all(a.tenant_id == seeded["tenant_a"].id for a in alerts_a)
    assert all(a.tenant_id == seeded["tenant_b"].id for a in alerts_b)


def test_get_tenant_alerts_filter_by_severity(seeded):
    session = seeded["session"]
    high_only = queries.get_tenant_alerts(session, seeded["tenant_a"].id, severity="HIGH")
    assert len(high_only) == 1
    assert high_only[0].severity == "HIGH"


def test_get_tenant_alerts_filter_by_detection_type(seeded):
    session = seeded["session"]
    results = queries.get_tenant_alerts(session, seeded["tenant_a"].id, detection_type="LOCATION_MISMATCH")
    assert len(results) == 1
    assert results[0].detection_type == "LOCATION_MISMATCH"


def test_get_tenant_alerts_filter_by_since(seeded):
    session = seeded["session"]
    recent_only = queries.get_tenant_alerts(session, seeded["tenant_a"].id, since=NOW - timedelta(hours=6))
    assert len(recent_only) == 1  # excludes the 3-day-old one


def test_get_tenant_sign_in_counts(seeded):
    session = seeded["session"]
    counts = queries.get_tenant_sign_in_counts(session, seeded["tenant_a"].id)
    assert counts == {"successful": 3, "failed": 1, "total": 4}


def test_get_tenant_sign_in_counts_isolated_from_other_tenant(seeded):
    session = seeded["session"]
    counts_b = queries.get_tenant_sign_in_counts(session, seeded["tenant_b"].id)
    assert counts_b == {"successful": 1, "failed": 0, "total": 1}


def test_get_tenant_daily_sign_in_counts_aggregates_by_day(seeded):
    session = seeded["session"]
    daily = queries.get_tenant_daily_sign_in_counts(session, seeded["tenant_a"].id, days=30)

    total_successful = sum(d["successful"] for d in daily)
    total_failed = sum(d["failed"] for d in daily)
    assert total_successful == 3
    assert total_failed == 1
    assert len(daily) == 2  # today's 3 sign-ins + yesterday's 1, grouped into 2 days


def test_get_recent_tenant_sign_ins_isolated_and_ordered(seeded):
    session = seeded["session"]
    recent = queries.get_recent_tenant_sign_ins(session, seeded["tenant_a"].id)

    assert len(recent) == 4
    assert all(r.tenant_id == seeded["tenant_a"].id for r in recent)
    # Most recent first.
    assert recent[0].occurred_at >= recent[-1].occurred_at


def test_list_alerts_cross_tenant_includes_everyone(seeded):
    session = seeded["session"]
    rows = queries.list_alerts(session)
    assert len(rows) == 3
    tenant_names = {r["tenant_name"] for r in rows}
    assert tenant_names == {"Customer_A", "Customer_B"}


def test_list_alerts_filter_by_tenant_id(seeded):
    session = seeded["session"]
    rows = queries.list_alerts(session, tenant_id=seeded["tenant_b"].id)
    assert len(rows) == 1
    assert rows[0]["tenant_name"] == "Customer_B"


def test_list_alerts_filter_by_severity_and_since(seeded):
    session = seeded["session"]
    rows = queries.list_alerts(session, severity="HIGH", since=NOW - timedelta(hours=6))
    assert len(rows) == 2  # Customer_A's legacy auth + Customer_B's burst, both HIGH and recent
    assert all(r["severity"] == "HIGH" for r in rows)


def test_list_travel_exceptions_returns_seeded_exception(seeded):
    session = seeded["session"]
    rows = queries.list_travel_exceptions(session)

    assert len(rows) == 1
    assert rows[0]["user_principal_name"] == "a1@example.invalid"
    assert rows[0]["tenant_name"] == "Customer_A"
    assert rows[0]["reason"] == "Business trip"


def test_list_travel_exceptions_filters_by_tenant(seeded):
    session = seeded["session"]
    assert queries.list_travel_exceptions(session, tenant_id=seeded["tenant_a"].id) != []
    assert queries.list_travel_exceptions(session, tenant_id=seeded["tenant_b"].id) == []


def test_list_travel_exceptions_empty_database(db_session):
    assert queries.list_travel_exceptions(db_session) == []


def test_empty_database_all_queries_return_empty_without_error(db_session):
    import uuid

    assert queries.list_tenants(db_session) == []
    assert queries.list_alerts(db_session) == []
    assert queries.get_tenant(db_session, uuid.uuid4()) is None
    assert queries.get_tenant_sync_status(db_session, uuid.uuid4()) is None
    assert queries.get_tenant_alerts(db_session, uuid.uuid4()) == []
    assert queries.get_tenant_sign_in_counts(db_session, uuid.uuid4()) == {"successful": 0, "failed": 0, "total": 0}
    assert queries.get_tenant_daily_sign_in_counts(db_session, uuid.uuid4()) == []
    assert queries.get_recent_tenant_sign_ins(db_session, uuid.uuid4()) == []
