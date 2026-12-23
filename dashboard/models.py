"""Dashboard's own, independently-defined SQLAlchemy models.

Deliberately NOT imported from the monitoring application's db/models.py --
this is a second, standalone definition of the same physical tables
(tenants, detection_events, tenant_sync_status, sign_in_events), kept in
sync manually. This is intentional: the dashboard must not import anything
from the monitoring application's codebase, even schema-only code. Because
the dashboard never writes (enforced both here, by never issuing anything
but SELECT, and at the database role level by dashboard_reader), a missed
schema update here means a query errors or shows a stale column -- never
data corruption. The one exception is travel_exceptions/TravelException
below: the dashboard_reader role has narrow INSERT/DELETE grants on that
one table only (see travel_exceptions_admin.py), so a missed schema update
there could also cause a failed write, not just a stale read.
"""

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
    UniqueConstraint,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class Tenant(Base):
    __tablename__ = "tenants"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    graph_tenant_id: Mapped[str] = mapped_column(String, unique=True, nullable=False, index=True)
    name: Mapped[str] = mapped_column(String, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    detection_events: Mapped[list["DetectionEvent"]] = relationship(back_populates="tenant")
    sign_in_events: Mapped[list["SignInEvent"]] = relationship(back_populates="tenant")
    sync_status: Mapped[Optional["TenantSyncStatus"]] = relationship(back_populates="tenant")


class DetectionEvent(Base):
    __tablename__ = "detection_events"

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    detection_type: Mapped[str] = mapped_column(String, nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String, nullable=False, index=True)
    reason: Mapped[str] = mapped_column(String, nullable=False)
    user_principal_name: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    state: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    event_time: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    # Attribute named metadata_json, not "metadata" -- SQLAlchemy's
    # DeclarativeBase reserves that attribute name; the underlying column
    # is still literally named "metadata".
    metadata_json: Mapped[dict] = mapped_column("metadata", JSON, nullable=False)
    sms_sent: Mapped[bool] = mapped_column(Boolean, nullable=False)
    email_sent: Mapped[bool] = mapped_column(Boolean, nullable=False)
    dedupe_key: Mapped[str] = mapped_column(String, unique=True, nullable=False, index=True)

    tenant: Mapped["Tenant"] = relationship(back_populates="detection_events")


class TenantSyncStatus(Base):
    __tablename__ = "tenant_sync_status"

    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), primary_key=True)
    last_attempt_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_attempt_status: Mapped[str] = mapped_column(String, nullable=False, index=True)
    last_error_message: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    last_sign_ins_processed: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    last_success_at: Mapped[Optional[datetime]] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    tenant: Mapped["Tenant"] = relationship(back_populates="sync_status")


class SignInEvent(Base):
    __tablename__ = "sign_in_events"
    __table_args__ = (
        UniqueConstraint("tenant_id", "graph_sign_in_id", name="uq_sign_in_events_tenant_graph_sign_in_id"),
    )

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
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))

    tenant: Mapped["Tenant"] = relationship(back_populates="sign_in_events")


class TravelException(Base):
    __tablename__ = "travel_exceptions"
    __table_args__ = (
        CheckConstraint("end_date >= start_date", name="ck_travel_exceptions_end_after_start"),
        Index("ix_travel_exceptions_tenant_user", "tenant_id", "user_principal_name"),
    )

    # Unlike the other models on this page, the dashboard is the thing
    # creating rows for this one table (via travel_exceptions_admin.py), so
    # it needs its own client-side default for the PK, matching db/models.py.
    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True, default=uuid.uuid4)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    user_principal_name: Mapped[str] = mapped_column(String, nullable=False, index=True)
    start_date: Mapped[date] = mapped_column(Date, nullable=False)
    end_date: Mapped[date] = mapped_column(Date, nullable=False)
    # Both blank exempts every location (the feature's original behavior).
    # See db/models.py's TravelException for the full rationale -- this is
    # the dashboard's mirror of that same table.
    state: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    country: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    reason: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    created_by: Mapped[Optional[str]] = mapped_column(String, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class BreachExposure(Base):
    __tablename__ = "breach_exposures"
    __table_args__ = (
        UniqueConstraint("tenant_id", "email", name="uq_breach_exposures_tenant_email"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid(as_uuid=True), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenants.id"), nullable=False, index=True)
    email: Mapped[str] = mapped_column(String, nullable=False)
    breach_names: Mapped[list] = mapped_column(JSON, nullable=False)
    first_detected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_checked_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
