"""create_travel_exceptions

Revision ID: c52b334c38a6
Revises: 23ee783297a9
Create Date: 2026-09-02 05:53:39.229115

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'c52b334c38a6'
down_revision: Union[str, Sequence[str], None] = '23ee783297a9'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "travel_exceptions",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("user_principal_name", sa.String(), nullable=False),
        sa.Column("start_date", sa.Date(), nullable=False),
        sa.Column("end_date", sa.Date(), nullable=False),
        sa.Column("reason", sa.String(), nullable=True),
        sa.Column("created_by", sa.String(), nullable=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.CheckConstraint("end_date >= start_date", name="ck_travel_exceptions_end_after_start"),
    )
    op.create_index("ix_travel_exceptions_tenant_id", "travel_exceptions", ["tenant_id"])
    op.create_index("ix_travel_exceptions_user_principal_name", "travel_exceptions", ["user_principal_name"])
    op.create_index(
        "ix_travel_exceptions_tenant_user", "travel_exceptions", ["tenant_id", "user_principal_name"]
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("travel_exceptions")
