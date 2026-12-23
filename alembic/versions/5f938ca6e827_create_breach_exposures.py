"""create_breach_exposures

Revision ID: 5f938ca6e827
Revises: 4c644d8c7d1d
Create Date: 2026-09-28

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '5f938ca6e827'
down_revision: Union[str, Sequence[str], None] = '4c644d8c7d1d'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.create_table(
        "breach_exposures",
        sa.Column("id", sa.Uuid(as_uuid=True), primary_key=True),
        sa.Column("tenant_id", sa.Uuid(as_uuid=True), sa.ForeignKey("tenants.id"), nullable=False),
        sa.Column("email", sa.String(), nullable=False),
        sa.Column("breach_names", sa.JSON(), nullable=False),
        sa.Column("first_detected_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("tenant_id", "email", name="uq_breach_exposures_tenant_email"),
    )
    op.create_index("ix_breach_exposures_tenant_id", "breach_exposures", ["tenant_id"])

    # The dashboard reads through the SELECT-only dashboard_reader role, whose
    # grants were otherwise applied by hand -- granting here so this table
    # can't silently 500 the dashboard with "permission denied" after deploy.
    op.execute(
        """
        DO $$
        BEGIN
            IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'dashboard_reader') THEN
                GRANT SELECT ON breach_exposures TO dashboard_reader;
            END IF;
        END $$;
        """
    )


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_table("breach_exposures")
