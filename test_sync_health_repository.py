import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import db.repository as repository
from db.models import Base, Tenant, TenantSyncStatus
import graph_client


def _new_sqlite_session_factory():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine, expire_on_commit=False), engine


def _naive(dt):
    # SQLite has no native timestamptz type, so SQLAlchemy round-trips
    # DateTime(timezone=True) values as naive on this backend (Postgres,
    # used in production and already validated against Neon, preserves
    # tzinfo correctly) -- comparisons here are normalized to naive to
    # avoid a SQLite-only test artifact.
    return dt.replace(tzinfo=None) if dt.tzinfo is not None else dt


SETTINGS = {
    "tenant_id": "sync-health-tenant-a",
    "client_id": "client-a",
    "client_secret": "secret-a",
    "allowed_states": ["Texas"],
    "allowed_countries": ["US"],
}


class TestRecordSyncHealthDisabled(unittest.TestCase):
    """DATABASE_URL blank -> is_enabled False -> safe no-op."""

    @patch("db.repository.is_enabled", False)
    def test_blank_database_url_is_noop(self):
        # Must not raise, and must not attempt any DB connection.
        repository.record_sync_health("tenant-a", "Customer_1", "SUCCESS", sign_ins_processed=3)


class TestRecordSyncHealthEnabled(unittest.TestCase):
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

    def _row_for(self, graph_tenant_id):
        with self.SessionLocal() as session:
            tenant = session.query(Tenant).filter_by(graph_tenant_id=graph_tenant_id).one_or_none()
            if tenant is None:
                return None
            return session.get(TenantSyncStatus, tenant.id)

    def test_success_records_status_and_last_success_at(self):
        when = datetime(2026, 1, 1, tzinfo=timezone.utc)
        repository.record_sync_health("tenant-a", "Customer_1", "SUCCESS", sign_ins_processed=5, attempted_at=when)

        row = self._row_for("tenant-a")
        self.assertIsNotNone(row)
        self.assertEqual(row.last_attempt_status, "SUCCESS")
        self.assertEqual(row.last_sign_ins_processed, 5)
        self.assertEqual(_naive(row.last_success_at), _naive(when))
        self.assertIsNone(row.last_error_message)

    def test_success_with_zero_results_still_updates_last_success_at(self):
        when = datetime(2026, 1, 1, tzinfo=timezone.utc)
        repository.record_sync_health("tenant-a", "Customer_1", "SUCCESS", sign_ins_processed=0, attempted_at=when)

        row = self._row_for("tenant-a")
        self.assertEqual(row.last_attempt_status, "SUCCESS")
        self.assertEqual(row.last_sign_ins_processed, 0)
        self.assertEqual(_naive(row.last_success_at), _naive(when))

    def test_no_credentials_recorded_when_tenant_id_present(self):
        repository.record_sync_health("tenant-a", "Customer_1", "NO_CREDENTIALS")
        row = self._row_for("tenant-a")
        self.assertEqual(row.last_attempt_status, "NO_CREDENTIALS")
        self.assertIsNone(row.last_success_at)

    def test_no_credentials_with_blank_tenant_id_creates_no_row(self):
        repository.record_sync_health("", "Customer_4", "NO_CREDENTIALS")
        with self.SessionLocal() as session:
            self.assertEqual(session.query(Tenant).count(), 0)
            self.assertEqual(session.query(TenantSyncStatus).count(), 0)

    def test_auth_failure_recorded(self):
        repository.record_sync_health("tenant-a", "Customer_1", "AUTH_FAILURE", error_message="boom")
        row = self._row_for("tenant-a")
        self.assertEqual(row.last_attempt_status, "AUTH_FAILURE")
        self.assertEqual(row.last_error_message, "boom")

    def test_graph_error_recorded(self):
        repository.record_sync_health("tenant-a", "Customer_1", "GRAPH_ERROR", error_message="status 403")
        row = self._row_for("tenant-a")
        self.assertEqual(row.last_attempt_status, "GRAPH_ERROR")

    def test_unknown_error_recorded(self):
        repository.record_sync_health("tenant-a", "Customer_1", "UNKNOWN_ERROR", error_message="timeout")
        row = self._row_for("tenant-a")
        self.assertEqual(row.last_attempt_status, "UNKNOWN_ERROR")

    def test_failure_after_success_preserves_last_success_at(self):
        success_time = datetime(2026, 1, 1, tzinfo=timezone.utc)
        failure_time = datetime(2026, 1, 2, tzinfo=timezone.utc)

        repository.record_sync_health(
            "tenant-a", "Customer_1", "SUCCESS", sign_ins_processed=2, attempted_at=success_time
        )
        repository.record_sync_health(
            "tenant-a", "Customer_1", "GRAPH_ERROR", error_message="503", attempted_at=failure_time
        )

        row = self._row_for("tenant-a")
        self.assertEqual(row.last_attempt_status, "GRAPH_ERROR")
        self.assertEqual(_naive(row.last_attempt_at), _naive(failure_time))
        self.assertEqual(_naive(row.last_success_at), _naive(success_time))  # not overwritten by the later failure

    def test_multiple_tenants_get_independent_rows(self):
        repository.record_sync_health("tenant-a", "Customer_A", "SUCCESS", sign_ins_processed=1)
        repository.record_sync_health("tenant-b", "Customer_B", "GRAPH_ERROR", error_message="down")

        row_a = self._row_for("tenant-a")
        row_b = self._row_for("tenant-b")
        self.assertEqual(row_a.last_attempt_status, "SUCCESS")
        self.assertEqual(row_b.last_attempt_status, "GRAPH_ERROR")
        self.assertNotEqual(row_a.tenant_id, row_b.tenant_id)

    def test_database_failure_does_not_raise(self):
        with patch("db.repository.get_session", side_effect=RuntimeError("simulated outage")):
            try:
                repository.record_sync_health("tenant-a", "Customer_1", "SUCCESS", sign_ins_processed=1)
            except Exception as exc:  # pragma: no cover - failure path under test
                self.fail(f"record_sync_health raised despite DB failure: {exc}")

    def test_error_messages_are_sanitized(self):
        secret_bearer = "Authorization failed for Bearer abc123.def456.ghi789 -- retry"
        repository.record_sync_health("tenant-a", "Customer_1", "AUTH_FAILURE", error_message=secret_bearer)

        row = self._row_for("tenant-a")
        self.assertNotIn("abc123.def456.ghi789", row.last_error_message)

    def test_connection_string_is_sanitized(self):
        leaky = "failed connecting to postgresql://user:hunter2@example.com/db"
        repository.record_sync_health("tenant-a", "Customer_1", "UNKNOWN_ERROR", error_message=leaky)

        row = self._row_for("tenant-a")
        self.assertNotIn("hunter2", row.last_error_message)

    def test_long_error_message_is_truncated(self):
        long_message = "x" * 5000
        repository.record_sync_health("tenant-a", "Customer_1", "UNKNOWN_ERROR", error_message=long_message)

        row = self._row_for("tenant-a")
        self.assertLessEqual(len(row.last_error_message), 500)


class TestSyncSignInsForTenantHealthRecording(unittest.TestCase):
    """Exercises graph_client.sync_sign_ins_for_tenant's new health-recording
    call sites via mocked Graph responses -- no real Graph, no real Neon, no
    real sync_state.json writes."""

    def setUp(self):
        self.recorded_calls = []

        def fake_record_sync_health(
            graph_tenant_id, company, status, error_message=None, sign_ins_processed=None, attempted_at=None
        ):
            self.recorded_calls.append(
                {
                    "graph_tenant_id": graph_tenant_id,
                    "company": company,
                    "status": status,
                    "error_message": error_message,
                    "sign_ins_processed": sign_ins_processed,
                }
            )

        self._record_patch = patch("graph_client.record_sync_health", side_effect=fake_record_sync_health)
        self._get_last_sync_patch = patch("graph_client.get_last_sync", return_value=None)
        self._set_last_sync_patch = patch("graph_client.set_last_sync")
        self._record_patch.start()
        self._get_last_sync_patch.start()
        self._set_last_sync_patch.start()
        self.addCleanup(self._record_patch.stop)
        self.addCleanup(self._get_last_sync_patch.stop)
        self.addCleanup(self._set_last_sync_patch.stop)

    def test_missing_credentials(self):
        settings = {"tenant_id": "tenant-x", "client_id": "", "client_secret": ""}
        result = graph_client.sync_sign_ins_for_tenant("Customer_X", settings)
        self.assertEqual(result, [])
        self.assertEqual(self.recorded_calls[-1]["status"], "NO_CREDENTIALS")

    def test_auth_failure_via_exception(self):
        settings = dict(SETTINGS)
        with patch("graph_client.get_access_token", side_effect=ValueError("bad tenant authority")):
            result = graph_client.sync_sign_ins_for_tenant("Customer_1", settings)
        self.assertEqual(result, [])
        self.assertEqual(self.recorded_calls[-1]["status"], "AUTH_FAILURE")

    def test_auth_failure_via_falsy_token(self):
        settings = dict(SETTINGS)
        with patch("graph_client.get_access_token", return_value=None):
            result = graph_client.sync_sign_ins_for_tenant("Customer_1", settings)
        self.assertEqual(result, [])
        self.assertEqual(self.recorded_calls[-1]["status"], "AUTH_FAILURE")

    def test_graph_error(self):
        settings = dict(SETTINGS)
        with patch("graph_client.get_access_token", return_value="fake-token"), patch(
            "graph_client.get_sign_in_logs",
            side_effect=RuntimeError("Graph sign-in log retrieval failed with status 403"),
        ):
            result = graph_client.sync_sign_ins_for_tenant("Customer_1", settings)
        self.assertEqual(result, [])
        self.assertEqual(self.recorded_calls[-1]["status"], "GRAPH_ERROR")

    def test_unknown_error(self):
        settings = dict(SETTINGS)
        with patch("graph_client.get_access_token", return_value="fake-token"), patch(
            "graph_client.get_sign_in_logs", side_effect=TimeoutError("read timed out")
        ):
            result = graph_client.sync_sign_ins_for_tenant("Customer_1", settings)
        self.assertEqual(result, [])
        self.assertEqual(self.recorded_calls[-1]["status"], "UNKNOWN_ERROR")

    def test_success_with_new_sign_ins(self):
        settings = dict(SETTINGS)
        fake_sign_ins = [{"id": "1"}, {"id": "2"}]
        with patch("graph_client.get_access_token", return_value="fake-token"), patch(
            "graph_client.get_sign_in_logs", return_value=fake_sign_ins
        ):
            result = graph_client.sync_sign_ins_for_tenant("Customer_1", settings)
        self.assertEqual(result, fake_sign_ins)
        self.assertEqual(self.recorded_calls[-1]["status"], "SUCCESS")
        self.assertEqual(self.recorded_calls[-1]["sign_ins_processed"], 2)

    def test_success_with_zero_sign_ins(self):
        settings = dict(SETTINGS)
        with patch("graph_client.get_access_token", return_value="fake-token"), patch(
            "graph_client.get_sign_in_logs", return_value=[]
        ):
            result = graph_client.sync_sign_ins_for_tenant("Customer_1", settings)
        self.assertEqual(result, [])
        self.assertEqual(self.recorded_calls[-1]["status"], "SUCCESS")
        self.assertEqual(self.recorded_calls[-1]["sign_ins_processed"], 0)

    def test_multiple_tenants_processed_independently(self):
        settings_a = {"tenant_id": "tenant-a", "client_id": "c", "client_secret": "s"}
        settings_b = {"tenant_id": "tenant-b", "client_id": "c", "client_secret": "s"}

        with patch("graph_client.get_access_token", return_value="fake-token"), patch(
            "graph_client.get_sign_in_logs", return_value=[]
        ):
            graph_client.sync_sign_ins_for_tenant("Customer_A", settings_a)

        with patch("graph_client.get_access_token", side_effect=ValueError("bad")):
            graph_client.sync_sign_ins_for_tenant("Customer_B", settings_b)

        statuses = {c["graph_tenant_id"]: c["status"] for c in self.recorded_calls}
        self.assertEqual(statuses["tenant-a"], "SUCCESS")
        self.assertEqual(statuses["tenant-b"], "AUTH_FAILURE")
        # Tenant B's failure must not have prevented tenant A's own result.
        self.assertEqual(len(self.recorded_calls), 2)


class TestSyncSignInsForTenantRealHealthRecordingResilience(unittest.TestCase):
    """Uses the REAL record_sync_health (not mocked away) so its actual
    internal try/except is what's under test -- only the database session
    layer beneath it is made to fail, simulating a real outage."""

    def setUp(self):
        self._get_last_sync_patch = patch("graph_client.get_last_sync", return_value=None)
        self._set_last_sync_patch = patch("graph_client.set_last_sync")
        self._get_last_sync_patch.start()
        self._set_last_sync_patch.start()
        self.addCleanup(self._get_last_sync_patch.stop)
        self.addCleanup(self._set_last_sync_patch.stop)

    def test_database_outage_during_health_recording_does_not_break_sync(self):
        settings = dict(SETTINGS)
        fake_sign_ins = [{"id": "1"}]

        with patch("db.repository.is_enabled", True), patch(
            "db.repository.get_session", side_effect=RuntimeError("simulated Neon outage")
        ), patch("graph_client.get_access_token", return_value="fake-token"), patch(
            "graph_client.get_sign_in_logs", return_value=fake_sign_ins
        ):
            result = graph_client.sync_sign_ins_for_tenant("Customer_1", settings)

        # The sync itself must succeed and return real data despite the
        # health-recording database write failing underneath it.
        self.assertEqual(result, fake_sign_ins)


if __name__ == "__main__":
    unittest.main()
