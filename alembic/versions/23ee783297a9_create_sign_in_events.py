"""create sign_in_events

Revision ID: 23ee783297a9
Revises: d36e51349fba
Create Date: 2026-08-13 05:14:05.928436

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '23ee783297a9'
down_revision: Union[str, Sequence[str], None] = 'd36e51349fba'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "sign_in_events",
        sa.Column("id", sa.BigInteger(), primary_key=True, autoincrement=True),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("graph_sign_in_id", sa.String(), nullable=False),
        sa.Column("user_principal_name", sa.String(), nullable=True),
        sa.Column("occurred_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("was_successful", sa.Boolean(), nullable=False),
        sa.Column("client_app_used", sa.String(), nullable=True),
        sa.Column("state", sa.String(), nullable=True),
        sa.Column("country", sa.String(), nullable=True),
        sa.Column("latitude", sa.Float(), nullable=True),
        sa.Column("longitude", sa.Float(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("tenant_id", "graph_sign_in_id", name="uq_sign_in_events_tenant_graph_sign_in_id"),
    )
    op.create_index("ix_sign_in_events_tenant_id", "sign_in_events", ["tenant_id"])
    op.create_index("ix_sign_in_events_occurred_at", "sign_in_events", ["occurred_at"])


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("sign_in_events")
