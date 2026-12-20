"""Who may do what on each service.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects.postgresql import JSONB

revision: str = "0009"
down_revision: str | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "services",
        sa.Column("id", sa.Text, primary_key=True),
        sa.Column("permissions", JSONB, nullable=False),
        sa.Column("admins", JSONB, nullable=False),
    )
    op.create_table(
        "service_people",
        sa.Column("service", sa.Text, sa.ForeignKey("services.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Text, nullable=False),
        sa.Column("login", sa.Text, nullable=False),
        sa.Column("permissions", JSONB, nullable=False),
        sa.PrimaryKeyConstraint("service", "user_id"),
    )
    op.create_index("audit_permissions", "audit", ["id"], postgresql_where=sa.text("event = 'permission.changed'"))


def downgrade() -> None:
    op.drop_index("audit_permissions", "audit")
    op.drop_table("service_people")
    op.drop_table("services")
