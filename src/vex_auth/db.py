"""The tables, and the migrations that make them.

The service only ever reads and writes these through SQLAlchemy Core. The schema itself is owned by the
Alembic revisions in `migrations/versions`, which run as their own step (`vex-auth db upgrade`)
before the service starts; the tables here must match what the revisions create.
"""

from __future__ import annotations

from pathlib import Path

from alembic import command
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from alembic.script import ScriptDirectory
from sqlalchemy import (
    ARRAY,
    BigInteger,
    CheckConstraint,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Identity,
    Index,
    Integer,
    LargeBinary,
    MetaData,
    PrimaryKeyConstraint,
    Table,
    Text,
    UniqueConstraint,
    create_engine,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB

MIGRATIONS = Path(__file__).parent / "migrations"

metadata = MetaData()

users = Table(
    "users",
    metadata,
    Column("id", Text, primary_key=True),  # the Twitch user id
    Column("login", Text, nullable=False),
    Column("display_name", Text, nullable=False),
    Column("avatar", Text),
    Column("color", Text),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

twitch_tokens = Table(
    "twitch_tokens",
    metadata,
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("access_enc", LargeBinary, nullable=False),
    Column("refresh_enc", LargeBinary),
    Column("scopes", ARRAY(Text), nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
)

sessions = Table(
    "sessions",
    metadata,
    Column("id", Text, primary_key=True),  # the sid backends hold; never the cookie value
    Column("token_hash", LargeBinary, nullable=False, unique=True),
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("csrf", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("revoked_at", DateTime(timezone=True)),
    Index("sessions_user_id", "user_id"),
)

codes = Table(
    "codes",
    metadata,
    Column("code_hash", LargeBinary, primary_key=True),
    Column("client_id", Text, nullable=False),
    Column("redirect_uri", Text, nullable=False),
    Column("session_id", Text, ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False),
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Column("used_at", DateTime(timezone=True)),
    Index("codes_client_session", "client_id", "session_id"),
    Index("codes_client_user", "client_id", "user_id"),
    Index("codes_expires_at", "expires_at"),
)

# Which backend redeemed a code for which session: what GET /v1/sessions/{sid} lets it ask about.
# Kept apart from `codes`, which the cleanup empties a day after expiry.
session_clients = Table(
    "session_clients",
    metadata,
    Column("session_id", Text, ForeignKey("sessions.id", ondelete="CASCADE"), nullable=False),
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("client_id", Text, nullable=False),
    PrimaryKeyConstraint("session_id", "client_id"),
    Index("session_clients_client_user", "client_id", "user_id"),
)

login_states = Table(
    "login_states",
    metadata,
    Column("state_hash", LargeBinary, primary_key=True),
    Column("return_to", Text),  # a site URL, for a browser sign-in
    Column("client_id", Text),  # or the client whose /authorize started it
    Column("client_redirect_uri", Text),
    Column("client_state", Text),
    Column("scopes", ARRAY(Text), nullable=False),
    Column("expires_at", DateTime(timezone=True), nullable=False),
    Index("login_states_expires_at", "expires_at"),
)

progress = Table(
    "progress",
    metadata,
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("vod_id", Text, nullable=False),
    Column("t", Float, nullable=False),
    Column("duration", Float, nullable=False),
    Column("updated_at", BigInteger, nullable=False),  # epoch ms, as the browser saw it
    PrimaryKeyConstraint("user_id", "vod_id"),
    Index("progress_user_updated", "user_id", "updated_at"),
)

# Named sets of settings a user saves per kind (what the settings are for, e.g. one OBS overlay's form).
presets = Table(
    "presets",
    metadata,
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("kind", Text, nullable=False),
    Column("name", Text, nullable=False),
    Column("value", JSONB, nullable=False),
    Column("updated_at", DateTime(timezone=True), nullable=False),
    # What an OBS source's link carries (?p=). The service sets it; the default (revision 0006) covers an insert
    # without one, such as the previous release's while a deploy migrates.
    Column(
        "public_id", Text, nullable=False, unique=True, server_default=text("replace(gen_random_uuid()::text, '-', '')")
    ),
    PrimaryKeyConstraint("user_id", "kind", "name"),
)

# Files a user uploads for their overlays (sounds, images), read publicly by their unguessable id.
files = Table(
    "files",
    metadata,
    Column("id", Text, primary_key=True),
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("name", Text, nullable=False),
    Column("content_type", Text, nullable=False),  # sniffed from the bytes, never the client's word
    Column("size_bytes", Integer, nullable=False),
    Column("data", LargeBinary, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Index("files_user_id", "user_id"),
)

# Likes and comments on a site's items (a photo, say). `site` and `item` are the site's own names for them; this
# service doesn't know which items exist. A like belongs to a user, or to a browser without an account: `visitor`
# is the hash of the id in its cookie.
likes = Table(
    "likes",
    metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("site", Text, nullable=False),
    Column("item", Text, nullable=False),
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE")),
    Column("visitor", LargeBinary),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("num_nonnulls(user_id, visitor) = 1", name="likes_one_liker"),
    UniqueConstraint("site", "item", "user_id", name="likes_user"),
    UniqueConstraint("site", "item", "visitor", name="likes_visitor"),
    Index("likes_user_id", "user_id"),
    Index("likes_by_visitor", "visitor"),
)

comments = Table(
    "comments",
    metadata,
    Column("id", BigInteger, Identity(), primary_key=True),
    Column("site", Text, nullable=False),
    Column("item", Text, nullable=False),
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    Column("body", Text, nullable=False),
    Column("created_at", DateTime(timezone=True), nullable=False),
    Index("comments_site_item", "site", "item", "id"),
    Index("comments_user_id", "user_id"),
)

comment_likes = Table(
    "comment_likes",
    metadata,
    Column("comment_id", BigInteger, ForeignKey("comments.id", ondelete="CASCADE"), nullable=False),
    Column("user_id", Text, ForeignKey("users.id", ondelete="CASCADE")),
    Column("visitor", LargeBinary),
    Column("created_at", DateTime(timezone=True), nullable=False),
    CheckConstraint("num_nonnulls(user_id, visitor) = 1", name="comment_likes_one_liker"),
    UniqueConstraint("comment_id", "user_id", name="comment_likes_user"),
    UniqueConstraint("comment_id", "visitor", name="comment_likes_visitor"),
    Index("comment_likes_user_id", "user_id"),
    Index("comment_likes_by_visitor", "visitor"),
)

# Who a site doesn't let comment. Not tied to `users`: a block outlives "forget me", or that would lift it.
comment_blocks = Table(
    "comment_blocks",
    metadata,
    Column("site", Text, nullable=False),
    Column("user_id", Text, nullable=False),
    PrimaryKeyConstraint("site", "user_id"),
)

# What each backend said when it started: the permissions it knows, [{id, label}], and its admins, who come from its
# own settings.
services = Table(
    "services",
    metadata,
    Column("id", Text, primary_key=True),  # the client's id
    Column("permissions", JSONB, nullable=False),
    Column("admins", JSONB, nullable=False),
)

# Who may do what on a service, besides its admins. Not tied to `users`: someone may be given a permission before they
# ever sign in, so `login` is the name they were added under.
service_people = Table(
    "service_people",
    metadata,
    Column("service", Text, ForeignKey("services.id", ondelete="CASCADE"), nullable=False),
    Column("user_id", Text, nullable=False),
    Column("login", Text, nullable=False),
    Column("permissions", JSONB, nullable=False),
    PrimaryKeyConstraint("service", "user_id"),
)

audit = Table(
    "audit",
    metadata,
    Column("id", BigInteger, primary_key=True, autoincrement=True),
    Column("at", DateTime(timezone=True), nullable=False),
    Column("event", Text, nullable=False),
    Column("user_id", Text),
    Column("client_id", Text),
    Column("ip", Text),
    Column("detail", JSONB),
    Index("audit_at", "at"),
    Index("audit_permissions", "id", postgresql_where=text("event = 'permission.changed'")),
)


def alembic_config(url: str) -> Config:
    cfg = Config()
    cfg.set_main_option("script_location", str(MIGRATIONS))
    cfg.set_main_option("sqlalchemy.url", url.replace("%", "%%"))  # ConfigParser interpolation
    return cfg


def upgrade(url: str, revision: str = "head") -> None:
    command.upgrade(alembic_config(url), revision)


def downgrade(url: str, revision: str) -> None:
    command.downgrade(alembic_config(url), revision)


def current(url: str) -> tuple[str | None, str | None]:
    """(the database's revision, the newest revision this code knows)."""
    engine = create_engine(url)
    try:
        with engine.connect() as conn:
            found = MigrationContext.configure(conn).get_current_revision()
    finally:
        engine.dispose()
    return found, ScriptDirectory.from_config(alembic_config(url)).get_current_head()
