"""add_travel_exception_location

Revision ID: 4c644d8c7d1d
Revises: c52b334c38a6
Create Date: 2026-09-18

"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


# revision identifiers, used by Alembic.
revision: str = '4c644d8c7d1d'
down_revision: Union[str, Sequence[str], None] = 'c52b334c38a6'
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    """Upgrade schema."""
    op.add_column("travel_exceptions", sa.Column("state", sa.String(), nullable=True))
    op.add_column("travel_exceptions", sa.Column("country", sa.String(), nullable=True))


def downgrade() -> None:
    """Downgrade schema."""
    op.drop_column("travel_exceptions", "country")
    op.drop_column("travel_exceptions", "state")
