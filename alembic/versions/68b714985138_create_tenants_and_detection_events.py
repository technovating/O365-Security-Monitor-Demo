"""create tenants and detection_events

Revision ID: 68b714985138
Revises: 
Create Date: 2026-08-13 02:59:48.879816

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '68b714985138'
down_revision: Union[str, Sequence[str], None] = None
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "tenants",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("graph_tenant_id", sa.String(), nullable=False),
        sa.Column("name", sa.String(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            onupdate=sa.func.now(),
            nullable=False,
        ),
        sa.UniqueConstraint("graph_tenant_id", name="uq_tenants_graph_tenant_id"),
    )
    op.create_index("ix_tenants_graph_tenant_id", "tenants", ["graph_tenant_id"])

    op.create_table(
        "detection_events",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("detection_type", sa.String(), nullable=False),
        sa.Column("severity", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("user_principal_name", sa.String(), nullable=True),
        sa.Column("state", sa.String(), nullable=True),
        sa.Column("country", sa.String(), nullable=True),
        sa.Column("event_time", sa.DateTime(timezone=True), nullable=True),
        sa.Column("detected_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("metadata", sa.JSON(), nullable=False),
        sa.Column("sms_sent", sa.Boolean(), nullable=False),
        sa.Column("email_sent", sa.Boolean(), nullable=False),
        sa.Column("dedupe_key", sa.String(), nullable=False),
        sa.UniqueConstraint("dedupe_key", name="uq_detection_events_dedupe_key"),
    )
    op.create_index("ix_detection_events_tenant_id", "detection_events", ["tenant_id"])
    op.create_index("ix_detection_events_detection_type", "detection_events", ["detection_type"])
    op.create_index("ix_detection_events_severity", "detection_events", ["severity"])
    op.create_index("ix_detection_events_detected_at", "detection_events", ["detected_at"])
    op.create_index("ix_detection_events_dedupe_key", "detection_events", ["dedupe_key"])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("detection_events")
    op.drop_table("tenants")
