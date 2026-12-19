"""Likes and comments on a site's items, and likes on comments. A like may come from a browser with no account.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-19
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007"
down_revision: str | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

TS = sa.DateTime(timezone=True)


def upgrade() -> None:
    op.create_table(
        "likes",
        sa.Column("id", sa.BigInteger, sa.Identity(), primary_key=True),
        sa.Column("site", sa.Text, nullable=False),
        sa.Column("item", sa.Text, nullable=False),
        sa.Column("user_id", sa.Text, sa.ForeignKey("users.id", ondelete="CASCADE")),
        sa.Column("visitor", sa.LargeBinary),  # sha256 of the id in the browser's cookie
        sa.Column("created_at", TS, nullable=False),
        sa.CheckConstraint("num_nonnulls(user_id, visitor) = 1", name="likes_one_liker"),
        # NULLs are distinct, so each constraint only binds its own kind of liker
        sa.UniqueConstraint("site", "item", "user_id", name="likes_user"),
        sa.UniqueConstraint("site", "item", "visitor", name="likes_visitor"),
    )
    op.create_index("likes_user_id", "likes", ["user_id"])
    op.create_index("likes_by_visitor", "likes", ["visitor"])
    op.create_table(
        "comments",
        sa.Column("id", sa.BigInteger, sa.Identity(), primary_key=True),
        sa.Column("site", sa.Text, nullable=False),
        sa.Column("item", sa.Text, nullable=False),
        sa.Column("user_id", sa.Text, sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("body", sa.Text, nullable=False),
        sa.Column("created_at", TS, nullable=False),
    )
    op.create_index("comments_site_item", "comments", ["site", "item", "id"])
    op.create_index("comments_user_id", "comments", ["user_id"])
    op.create_table(
        "comment_likes",
        sa.Column("comment_id", sa.BigInteger, sa.ForeignKey("comments.id", ondelete="CASCADE"), nullable=False),
        sa.Column("user_id", sa.Text, sa.ForeignKey("users.id", ondelete="CASCADE")),
        sa.Column("visitor", sa.LargeBinary),
        sa.Column("created_at", TS, nullable=False),
        sa.CheckConstraint("num_nonnulls(user_id, visitor) = 1", name="comment_likes_one_liker"),
        sa.UniqueConstraint("comment_id", "user_id", name="comment_likes_user"),
        sa.UniqueConstraint("comment_id", "visitor", name="comment_likes_visitor"),
    )
    op.create_index("comment_likes_user_id", "comment_likes", ["user_id"])
    op.create_index("comment_likes_by_visitor", "comment_likes", ["visitor"])


def downgrade() -> None:
    op.drop_table("comment_likes")
    op.drop_table("comments")
    op.drop_table("likes")
