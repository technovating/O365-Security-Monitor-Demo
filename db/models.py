import hashlib
import uuid
from datetime import date, datetime
from typing import Optional

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Uuid,
    func,
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    graph_tenant_id: Mapped[str] = mapped_column(String, unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )

    detection_events: Mapped[list["DetectionEvent"]] = relationship(back_populates="tenant")


class DetectionEvent(Base):
    __tablename__ = "detection_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    detection_type: Mapped[str] = mapped_column(String, nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String, nullable=False, index=True)
    reason: Mapped[str] = mapped_column(String, nullable=False)
    user_principal_name: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    state: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    event_time: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now(), index=True)
    # Attribute is named metadata_json (not "metadata") because SQLAlchemy's
    # DeclarativeBase already reserves the "metadata" attribute name; the
    # underlying column is still literally named "metadata".
    metadata_json: Mapped[dict] = mapped_column("metadata", JSON, nullable=False, default=dict)
    sms_sent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    email_sent: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    dedupe_key: Mapped[str] = mapped_column(String, unique=True, nullable=False, index=True)

    tenant: Mapped["Tenant"] = relationship(back_populates="detection_events")


class TenantSyncStatus(Base):
    __tablename__ = "tenant_sync_status"

    # One mutable row per tenant (not an append-only log) -- tenant_id is
    # the primary key itself, which both enforces "exactly one row per
    # tenant" and makes cross-tenant writes structurally impossible.
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    last_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_attempt_status: Mapped[str] = mapped_column(String, nullable=False, index=True)
    last_error_message: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    last_sign_ins_processed: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    # Updated only when last_attempt_status == "SUCCESS" -- preserves "when
    # did this tenant last succeed" even across several subsequent failures
    # that keep advancing last_attempt_at.
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class SignInEvent(Base):
    __tablename__ = "sign_in_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "graph_sign_in_id", name="uq_sign_in_events_tenant_graph_sign_in_id"),
    )

    # bigserial, not UUID -- this is an append-mostly, high-volume log
    # (a single tenant can return hundreds of sign-ins in one sync), so a
    # smaller sequential PK is preferred over UUID here,
    # unlike Tenant/DetectionEvent/TenantSyncStatus.
    #
    # SQLite only auto-generates a primary key for a plain INTEGER column
    # (its ROWID-alias mechanism); BIGINT doesn't get that treatment there,
    # even with autoincrement=True. with_variant swaps in plain Integer on
    # SQLite (used for tests) while keeping BigInteger -> BIGSERIAL on
    # PostgreSQL (used in production).
    id: Mapped[int] = mapped_column(
        BigInteger().with_variant(Integer, "sqlite"), primary_key=True, autoincrement=True
    )
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    graph_sign_in_id: Mapped[str] = mapped_column(String, nullable=False)
    user_principal_name: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    was_successful: Mapped[bool] = mapped_column(Boolean, nullable=False)
    client_app_used: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    state: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    latitude: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    longitude: Mapped[Optional[float]] = mapped_column(Float, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class TravelException(Base):
    __tablename__ = "travel_exceptions"
    __table_args__ = (
        CheckConstraint("end_date >= start_date", name="ck_travel_exceptions_end_after_start"),
        Index("ix_travel_exceptions_tenant_user", "tenant_id", "user_principal_name"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    # Stored as entered (for display); the exemption lookup matches this
    # case-insensitively, since email addresses are conventionally
    # case-insensitive.
    user_principal_name: Mapped[str] = mapped_column(String, nullable=False, index=True)
    start_date: Mapped[date] = mapped_column(Date, nullable=False)
    end_date: Mapped[date] = mapped_column(Date, nullable=False)
    # Both blank (the default) exempts every location, matching the
    # feature's original all-locations behavior. Either one set narrows the
    # exemption to sign-ins matching it -- exact match, same as
    # location_check.check_location's allowed_states/allowed_countries,
    # not case-insensitive like user_principal_name above (state/country
    # values come from Graph's fixed vocabulary, e.g. "Texas"/"US", not
    # free-typed like an email address).
    state: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())


class BreachExposure(Base):
    """Current known breach exposure per employee email -- the dashboard's
    status view. Alert dedupe does NOT depend on this table; that's handled
    by DetectionEvent.dedupe_key (see breach_check.py)."""

    __tablename__ = "breach_exposures"
    __table_args__ = (
        UniqueConstraint("tenant_id", "email", name="uq_breach_exposures_tenant_email"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String, nullable=False)
    breach_names: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


def compute_dedupe_key(graph_tenant_id: str, detection_type: str, user: Optional[str], event_time, reason: str) -> str:
    event_time_str = event_time.isoformat() if hasattr(event_time, "isoformat") else str(event_time or "")
    raw = "|".join(
        [
            graph_tenant_id or "",
            detection_type or "",
            user or "",
            event_time_str,
            reason or "",
        ]
    )
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()
