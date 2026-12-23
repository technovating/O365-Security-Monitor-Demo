import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import db.repository as repository
from db.models import Base, SignInEvent, Tenant


def _new_sqlite_session_factory():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False), engine


def _sign_in(
    sign_in_id="sign-in-1",
    user="user@example.com",
    when="2026-01-01T12:00:00Z",
    successful=True,
    client_app="Browser",
    state="Texas",
    country="US",
    lat=29.76,
    lon=-95.36,
):
    return {
        "id": sign_in_id,
        "userPrincipalName": user,
        "createdDateTime": when,
        "status": {"errorCode": 0 if successful else 50126},
        "clientAppUsed": client_app,
        "location": {
            "state": state,
            "countryOrRegion": country,
            "geoCoordinates": {"latitude": lat, "longitude": lon},
        },
    }


class TestRecordSignInEventsDisabled(unittest.TestCase):
    """DATABASE_URL blank -> is_enabled False -> safe no-op."""

    @patch("db.repository.is_enabled", False)
    def test_blank_database_url_is_noop(self):
        repository.record_sign_in_events("tenant-a", "Customer_1", [_sign_in()])

    @patch("db.repository.is_enabled", True)
    def test_empty_batch_is_noop_even_when_enabled(self):
        # No get_session patch needed -- an empty batch must short-circuit
        # before ever touching the database layer.
        repository.record_sign_in_events("tenant-a", "Customer_1", [])


class TestRecordSignInEventsEnabled(unittest.TestCase):
    """DATABASE_URL configured -> repository writes to a real (in-memory SQLite) database."""

    def setUp(self):
        self.SessionLocal, self.engine = _new_sqlite_session_factory()
        self.addCleanup(self.engine.dispose)
        self._is_enabled_patch = patch("db.repository.is_enabled", True)
        self._get_session_patch = patch("db.repository.get_session", side_effect=self.SessionLocal)
        self._is_enabled_patch.start()
        self._get_session_patch.start()
        self.addCleanup(self._is_enabled_patch.stop)
        self.addCleanup(self._get_session_patch.stop)

    def _rows_for(self, graph_tenant_id):
        with self.SessionLocal() as session:
            tenant = session.query(Tenant).filter_by(graph_tenant_id=graph_tenant_id).one_or_none()
            if tenant is None:
                return []
            return session.query(SignInEvent).filter_by(tenant_id=tenant.id).all()

    def test_new_batch_persists_all_fields(self):
        sign_ins = [_sign_in(sign_in_id="a1", user="alice@example.com", successful=True, client_app="IMAP4")]
        repository.record_sign_in_events("tenant-a", "Customer_1", sign_ins)

        rows = self._rows_for("tenant-a")
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row.graph_sign_in_id, "a1")
        self.assertEqual(row.user_principal_name, "alice@example.com")
        self.assertTrue(row.was_successful)
        self.assertEqual(row.client_app_used, "IMAP4")
        self.assertEqual(row.state, "Texas")
        self.assertEqual(row.country, "US")
        self.assertAlmostEqual(row.latitude, 29.76)
        self.assertAlmostEqual(row.longitude, -95.36)

    def test_success_and_failure_recorded_correctly(self):
        sign_ins = [
            _sign_in(sign_in_id="ok-1", successful=True),
            _sign_in(sign_in_id="fail-1", successful=False),
        ]
        repository.record_sign_in_events("tenant-a", "Customer_1", sign_ins)

        rows = {r.graph_sign_in_id: r for r in self._rows_for("tenant-a")}
        self.assertTrue(rows["ok-1"].was_successful)
        self.assertFalse(rows["fail-1"].was_successful)

    def test_rerunning_same_batch_does_not_duplicate(self):
        sign_ins = [_sign_in(sign_in_id="dup-1"), _sign_in(sign_in_id="dup-2")]
        repository.record_sign_in_events("tenant-a", "Customer_1", sign_ins)
        repository.record_sign_in_events("tenant-a", "Customer_1", sign_ins)

        rows = self._rows_for("tenant-a")
        self.assertEqual(len(rows), 2)

    def test_mixed_existing_and_new_batch_only_inserts_new(self):
        repository.record_sign_in_events("tenant-a", "Customer_1", [_sign_in(sign_in_id="seen-1")])

        second_batch = [_sign_in(sign_in_id="seen-1"), _sign_in(sign_in_id="new-1")]
        repository.record_sign_in_events("tenant-a", "Customer_1", second_batch)

        rows = self._rows_for("tenant-a")
        self.assertEqual(len(rows), 2)
        ids = {r.graph_sign_in_id for r in rows}
        self.assertEqual(ids, {"seen-1", "new-1"})

    def test_tenant_isolation(self):
        repository.record_sign_in_events("tenant-a", "Customer_A", [_sign_in(sign_in_id="a-1", user="a@tenanta.com")])
        repository.record_sign_in_events("tenant-b", "Customer_B", [_sign_in(sign_in_id="b-1", user="b@tenantb.com")])

        rows_a = self._rows_for("tenant-a")
        rows_b = self._rows_for("tenant-b")
        self.assertEqual(len(rows_a), 1)
        self.assertEqual(len(rows_b), 1)
        self.assertEqual(rows_a[0].user_principal_name, "a@tenanta.com")
        self.assertEqual(rows_b[0].user_principal_name, "b@tenantb.com")

    def test_missing_optional_fields_handled(self):
        bare_sign_in = {
            "id": "bare-1",
            "createdDateTime": "2026-01-01T12:00:00Z",
            "status": {"errorCode": 0},
            # no userPrincipalName, clientAppUsed, or location at all
        }
        repository.record_sign_in_events("tenant-a", "Customer_1", [bare_sign_in])

        rows = self._rows_for("tenant-a")
        self.assertEqual(len(rows), 1)
        self.assertIsNone(rows[0].user_principal_name)
        self.assertIsNone(rows[0].client_app_used)
        self.assertIsNone(rows[0].state)
        self.assertIsNone(rows[0].latitude)

    def test_malformed_created_date_time_is_skipped_without_blocking_batch(self):
        sign_ins = [
            _sign_in(sign_in_id="bad-date", when="not-a-real-timestamp"),
            _sign_in(sign_in_id="good-date"),
        ]
        repository.record_sign_in_events("tenant-a", "Customer_1", sign_ins)

        rows = self._rows_for("tenant-a")
        ids = {r.graph_sign_in_id for r in rows}
        self.assertEqual(ids, {"good-date"})

    def test_missing_created_date_time_is_skipped_without_blocking_batch(self):
        missing_date_sign_in = _sign_in(sign_in_id="no-date")
        del missing_date_sign_in["createdDateTime"]
        sign_ins = [missing_date_sign_in, _sign_in(sign_in_id="good-date-2")]

        repository.record_sign_in_events("tenant-a", "Customer_1", sign_ins)

        rows = self._rows_for("tenant-a")
        ids = {r.graph_sign_in_id for r in rows}
        self.assertEqual(ids, {"good-date-2"})

    def test_missing_graph_sign_in_id_is_skipped_without_blocking_batch(self):
        no_id_sign_in = _sign_in(sign_in_id="")
        del no_id_sign_in["id"]
        sign_ins = [no_id_sign_in, _sign_in(sign_in_id="has-id")]

        repository.record_sign_in_events("tenant-a", "Customer_1", sign_ins)

        rows = self._rows_for("tenant-a")
        ids = {r.graph_sign_in_id for r in rows}
        self.assertEqual(ids, {"has-id"})

    def test_database_failure_does_not_raise(self):
        with patch("db.repository.get_session", side_effect=RuntimeError("simulated outage")):
            try:
                repository.record_sign_in_events("tenant-a", "Customer_1", [_sign_in()])
            except Exception as exc:  # pragma: no cover - failure path under test
                self.fail(f"record_sign_in_events raised despite DB failure: {exc}")


if __name__ == "__main__":
    unittest.main()
