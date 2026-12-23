"""create tenant_sync_status

Revision ID: d36e51349fba
Revises: 68b714985138
Create Date: 2026-08-13 04:24:53.609693

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = 'd36e51349fba'
down_revision: Union[str, Sequence[str], None] = '68b714985138'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "tenant_sync_status",
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), sa.ForeignKey("tenants.id"), primary_key=True),
        sa.Column("last_attempt_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_attempt_status", sa.String(), nullable=False),
        sa.Column("last_error_message", sa.String(), nullable=True),
        sa.Column("last_sign_ins_processed", sa.Integer(), nullable=True),
        sa.Column("last_success_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            onupdate=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_index(
        "ix_tenant_sync_status_last_attempt_status", "tenant_sync_status", ["last_attempt_status"]
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("tenant_sync_status")
