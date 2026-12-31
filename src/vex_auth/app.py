"""The HTTP service.

Browsers (the sites, from their own origins, with credentials):
  GET  /login?return=<site URL>   → Twitch → /callback → back to the site, signed in
  GET  /v1/me                     the signed-in user and their CSRF token, or 401
  DELETE /v1/me {confirm}         forget me: revoke the Twitch grant, delete the user and everything theirs
  POST /v1/logout[?everywhere=1]  ends this session, or every session of the user
  POST /v1/codes {client_id}      a one-time code for that backend, without a redirect
  /v1/progress[/{vodId}]          watch progress (GET, PUT, DELETE; POST /v1/progress/merge imports many,
                                  DELETE /v1/progress clears it all)
  /v2/presets/{kind}[/{name}]     named sets of settings per kind, /v2 only (GET the kind's list; PUT {value}
                                  and DELETE one by name); each has a public_id
  /v2/files[/{id}]                overlay sounds and images the user uploaded (POST raw bytes, GET the list,
                                  DELETE one)

Anyone, with no sign-in (an OBS browser source has only its link), rate-limited per address:
  GET  /v2/public/presets/{public_id}   one preset's kind and value
  GET  /v2/public/files/{id}            one uploaded file's bytes

Anyone, with or without an account, from the sites (/v2 only; a site needs a client with that `social_site`):
  GET  /v2/social/{site}/{item}   an item's likes and comment count, and whether you liked it
  GET  /v2/likes/{site}           what you liked there
  PUT/DELETE /v2/likes/{site}/{item}, /v2/comments/{id}/like   like or unlike. Signed out, a cookie stands for
                                  the browser, and signing in moves its likes to the user
  GET  /v2/comments/{site}        every comment there
  GET  /v2/comments/{site}/{item} the comments. POST {body} and DELETE /v2/comments/{id} need a sign-in

Backends (registered clients, HTTP Basic with their id and secret):
  GET  /authorize?client_id&redirect_uri&state[&scope]   a one-time code; straight back when already signed in
  POST /v1/token                        {code, redirect_uri} → {user, sid, expiresAt}
  GET  /v1/sessions/{sid}               is that session still alive (how sign out everywhere reaches them)
  GET  /v1/users/{id}/moderated-channels   for clients registered with that scope
  GET  /v2/social/{site}                the counts of all the client's own site's items
  DELETE /v2/social/{site}/{item}       the item is gone: drop its likes and comments
  DELETE /v2/social/{site}/comments/{id}          a moderator of the site removed it
  PUT/DELETE /v2/social/{site}/blocks/{user id}   who can't comment there

/v2/... has the same routes in the shape of .conventions/API.md: snake_case, UTC timestamps ending in Z,
lists as {items, next_cursor}, problem details for errors and X-CSRF-Token on writes. /v1 is legacy and
keeps its shapes until every caller has moved.

The session is a host-only cookie on this service's own host. Sites are same-site with it, so their
credentialed fetches carry it; CORS lets only the configured site origins read the answers.
"""

import asyncio
import base64
import binascii
import hashlib
import html
import json
import re
import secrets
import time
import unicodedata
from collections.abc import AsyncIterator, Awaitable, Callable, Iterable, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from http import HTTPStatus
from typing import Annotated, Any, cast
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import structlog
from cryptography.fernet import Fernet, InvalidToken
from fastapi import Depends, FastAPI, Path, Query, Request, Response
from fastapi.exception_handlers import http_exception_handler
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, ValidationError, field_validator
from sqlalchemy import (
    ColumnElement,
    Result,
    Row,
    Select,
    Table,
    Text,
    and_,
    case,
    delete,
    exists,
    false,
    func,
    insert,
    literal,
    literal_column,
    or_,
    select,
    text,
    union_all,
    update,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncConnection, AsyncEngine, create_async_engine
from starlette.exceptions import HTTPException as StarletteHTTPException

from vex_auth import __version__
from vex_auth.config import EXTRA_SCOPES, MODERATED_SCOPE, Client, Settings, origin_of
from vex_auth.db import (
    audit,
    codes,
    comment_blocks,
    comment_likes,
    comments,
    files,
    likes,
    login_states,
    presets,
    progress,
    service_people,
    services,
    session_clients,
    sessions,
    twitch_tokens,
    users,
)
from vex_auth.twitch import (
    AUTHORIZE_URL,
    Profile,
    Token,
    TokenRevoked,
    TwitchClient,
    TwitchError,
    TwitchHttp,
)

log = structlog.get_logger(__name__)

CSRF_HEADER = "X-Vex-CSRF"  # /v1
CSRF_HEADER_V2 = "X-CSRF-Token"
REQUEST_ID_HEADER = "X-Request-ID"
REQUEST_ID_PATTERN = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")  # an incoming id is kept only when it matches
READY_TIMEOUT_S = 5  # /readyz: a database slower than this counts as down
STATE_TTL = timedelta(minutes=10)
CODE_TTL = timedelta(seconds=60)
CLEANUP_INTERVAL = timedelta(minutes=10)  # expired states and codes go at most this often, per process
PROGRESS_MAX = 5000  # per user; the oldest go first
MERGE_MAX = 500  # entries in one merge
VOD_ID_PATTERN = r"^[A-Za-z0-9_.:-]{1,100}$"
PAGE_DEFAULT, PAGE_MAX = 50, 500  # /v2 lists
PRESET_KIND_PATTERN = r"^[a-z0-9._-]{1,64}$"
PRESET_NAME_MAX = 64  # characters, after stripping
PRESET_VALUE_MAX = 16_384  # bytes of compact JSON: a wheel of 100 options with colours and images fits
PRESETS_MAX = 50  # per user per kind
FILE_MAX = 4 * 1024 * 1024  # bytes per uploaded file
FILES_TOTAL_MAX = 50 * 1024 * 1024  # bytes per user, all files together
FILES_MAX = 200  # per user
FILE_NAME_MAX = 120  # characters
PUBLIC_ID_PATTERN = r"^[A-Za-z0-9_-]{16,64}$"
ITEM_PATTERN = VOD_ID_PATTERN  # what a site calls one of its things in likes and comments
COMMENT_MAX = 500  # characters, after tidying
VISITOR_TTL = timedelta(days=400)  # the longest a browser keeps a cookie
BIGINT_MAX = 2**63 - 1
EPOCH = datetime(1970, 1, 1, tzinfo=UTC)
INVALID = "The request did not validate."
HOME_URL = "https://vexoul.net"  # where an error page sends someone it can't place


def sniff(data: bytes) -> str | None:
    """The media type the bytes start like, from the few kinds an overlay may use; None for anything else.

    The client's Content-Type is never believed. No SVG, HTML or anything else a browser could run."""
    head = data[:16]
    if head.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if head.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if head[:6] in (b"GIF87a", b"GIF89a"):
        return "image/gif"
    if head[:4] == b"RIFF" and head[8:12] == b"WEBP":
        return "image/webp"
    if head[:4] == b"RIFF" and head[8:12] == b"WAVE":
        return "audio/wav"
    if head.startswith(b"OggS"):
        return "audio/ogg"
    if head.startswith(b"fLaC"):
        return "audio/flac"
    if head.startswith(b"ID3") or (len(head) > 1 and head[0] == 0xFF and head[1] & 0xE0 == 0xE0 and head[1] & 0x06):
        return "audio/mpeg"  # an ID3 tag, or an MPEG audio frame sync with a layer set
    if head[4:8] == b"ftyp" and head[8:12] in (b"M4A ", b"M4B "):
        return "audio/mp4"
    return None


def _hash(value: str) -> bytes:
    return hashlib.sha256(value.encode()).digest()


def with_query(url: str, **params: str) -> str:
    """`url` with `params` added to its query (replacing any of the same name)."""
    parts = urlsplit(url)
    query = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k not in params]
    return urlunsplit(parts._replace(query=urlencode(query + list(params.items()))))


class Limiter:
    """At most `limit` hits per key in any `window` seconds. In memory: one instance serves the sites."""

    def __init__(self, limit: int, window: float, clock: Callable[[], float] = time.monotonic) -> None:
        self.limit, self.window, self.clock = limit, window, clock
        self._hits: dict[str, list[float]] = {}
        self._pruned = float("-inf")

    def allow(self, key: str) -> bool:
        now = self.clock()
        # Forget quiet keys before the map grows without bound; at most once a window, or a flood of
        # live keys would have every hit rebuild it.
        if len(self._hits) > 10_000 and now - self._pruned >= self.window:
            self._pruned = now
            self._hits = {k: v for k, v in self._hits.items() if v and now - v[-1] < self.window}
        hits = [t for t in self._hits.get(key, ()) if now - t < self.window]
        allowed = len(hits) < self.limit
        if allowed:
            hits.append(now)
        self._hits[key] = hits
        return allowed


@dataclass(frozen=True, slots=True)
class Session:
    id: str
    user_id: str
    csrf: str
    expires_at: datetime


@dataclass(frozen=True, slots=True)
class Liker:
    """Whose like it is: a user's, a browser's without an account, or (falsy) nobody's yet."""

    user_id: str | None = None
    visitor: bytes | None = None

    def __bool__(self) -> bool:
        return self.user_id is not None or self.visitor is not None

    def values(self) -> dict[str, Any]:
        return {"user_id": self.user_id, "visitor": self.visitor}

    def matches(self, table: Table) -> ColumnElement[bool]:
        if self.user_id is not None:
            return table.c.user_id == self.user_id
        return table.c.visitor == self.visitor if self.visitor is not None else false()


# Milliseconds; 9999-12-31, past which datetime.fromtimestamp fails and /v2/progress would 500.
MAX_UPDATED_AT = 253_402_300_799_000


class ProgressIn(BaseModel):
    t: float = Field(ge=0, allow_inf_nan=False)
    duration: float = Field(ge=0, allow_inf_nan=False)
    updatedAt: int = Field(ge=0, le=MAX_UPDATED_AT)  # noqa: N815 - the sites' field name


class ProgressItem(ProgressIn):
    vodId: str = Field(pattern=VOD_ID_PATTERN)  # noqa: N815


class ProgressMerge(BaseModel):
    items: list[ProgressItem] = Field(max_length=MERGE_MAX)


class CodeIn(BaseModel):
    client_id: str = Field(max_length=200)


class ForgetIn(BaseModel):
    confirm: str = Field(max_length=200)  # the user's login, typed out


class TokenIn(BaseModel):
    code: str = Field(max_length=200)
    redirect_uri: str = Field(max_length=2000)


class ErrorOut(BaseModel):
    error: str = Field(description="A stable code, e.g. signed_out, csrf, invalid_request")
    field: str | None = Field(None, description="invalid_request / invalid_progress: the input that failed")
    message: str | None = Field(None, description="invalid_request / invalid_progress: why, in words")


class HealthOut(BaseModel):
    ok: bool
    version: str


class UserOut(BaseModel):
    id: str
    login: str
    displayName: str  # noqa: N815
    avatar: str | None
    color: str | None


class MeOut(UserOut):
    createdAt: str = Field(description="ISO 8601")  # noqa: N815
    csrf: str = Field(description="Send as X-Vex-CSRF on every write")
    expiresAt: str = Field(description="ISO 8601; when this session ends")  # noqa: N815


class ProgressOut(ProgressItem):
    pass


class ProgressList(BaseModel):
    items: list[ProgressOut]


class CodeOut(BaseModel):
    code: str = Field(description="One time, valid for 60 seconds")


class TokenOut(BaseModel):
    user: UserOut
    sid: str = Field(description="The session id; ask GET /v1/sessions/{sid} whether it is still alive")
    expiresAt: str = Field(description="ISO 8601")  # noqa: N815


class SessionStatus(BaseModel):
    active: bool
    user: UserOut | None = None
    expiresAt: str | None = Field(None, description="ISO 8601")  # noqa: N815


class ModeratedChannels(BaseModel):
    channels: list[Any]


# ── /v2 models ─────────────────────────────────────────────────────────────────


class V2In(BaseModel):
    """A /v2 request body: an unknown field is a 422, not ignored."""

    model_config = ConfigDict(extra="forbid")


class ProgressV2In(V2In):
    position_seconds: float = Field(ge=0, allow_inf_nan=False)
    duration_seconds: float = Field(ge=0, allow_inf_nan=False)
    updated_at: AwareDatetime = Field(ge=EPOCH, description="ISO 8601 with a zone; newest wins")


class ProgressV2Item(ProgressV2In):
    vod_id: str = Field(pattern=VOD_ID_PATTERN)


class ProgressV2Merge(V2In):
    items: list[ProgressV2Item] = Field(max_length=MERGE_MAX)


class ProblemOut(BaseModel):
    """RFC 9457 problem details, served as application/problem+json."""

    type: str = "about:blank"
    title: str
    status: int
    code: str = Field(description="A stable code, e.g. signed_out, csrf, invalid, bad_cursor")
    detail: str | None = None
    request_id: str | None = Field(None, description="The response's X-Request-ID")
    errors: list[dict[str, Any]] | None = Field(None, description="invalid: [{loc, msg, type}]")


class UserV2Out(BaseModel):
    id: str
    login: str
    display_name: str
    avatar: str | None
    color: str | None


class MeV2Out(UserV2Out):
    admin: bool = Field(description="May use the permissions page (AUTH_ADMIN_IDS)")
    created_at: str = Field(description="ISO 8601 UTC")
    csrf: str = Field(description="Send as X-CSRF-Token on every write")
    expires_at: str = Field(description="ISO 8601 UTC; when this session ends")


class ProgressV2Out(BaseModel):
    vod_id: str
    position_seconds: float
    duration_seconds: float
    updated_at: str = Field(description="ISO 8601 UTC")


class ProgressPage(BaseModel):
    items: list[ProgressV2Out]
    next_cursor: str | None = Field(description="Pass as ?cursor= for the next page; null on the last")


class PresetIn(BaseModel):
    value: dict[str, Any]

    @field_validator("value")
    @classmethod
    def _storable(cls, value: dict[str, Any]) -> dict[str, Any]:
        encoded = json.dumps(value, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
        if len(encoded.encode()) > PRESET_VALUE_MAX:
            raise ValueError(f"value must be at most {PRESET_VALUE_MAX} bytes of JSON")
        if re.search(r"(?<!\\)(?:\\\\)*\\u0000", encoded):  # an escaped NUL, which jsonb cannot hold
            raise ValueError("value must not contain the NUL character")
        return value


class PresetOut(BaseModel):
    name: str
    value: dict[str, Any]
    updated_at: str = Field(description="ISO 8601 UTC")
    public_id: str = Field(description="Read it with no sign-in at GET /v2/public/presets/{public_id}")


class PublicPresetOut(BaseModel):
    kind: str
    value: dict[str, Any]
    updated_at: str = Field(description="ISO 8601 UTC")


class FileOut(BaseModel):
    id: str = Field(description="Unguessable; anyone may read GET /v2/public/files/{id}")
    name: str
    content_type: str
    size_bytes: int
    created_at: str = Field(description="ISO 8601 UTC")


class FilePage(BaseModel):
    items: list[FileOut]
    next_cursor: None = None
    used_bytes: int
    max_bytes: int


class PresetPage(BaseModel):
    items: list[PresetOut]
    next_cursor: None = None


class TokenV2Out(BaseModel):
    user: UserV2Out
    sid: str = Field(description="The session id; ask GET /v2/sessions/{sid} whether it is still alive")
    expires_at: str = Field(description="ISO 8601 UTC")


class SessionStatusV2(BaseModel):
    active: bool
    user: UserV2Out | None = None
    expires_at: str | None = Field(None, description="ISO 8601 UTC")


class ChannelsPage(BaseModel):
    items: list[Any]
    next_cursor: None = None


class CommentIn(V2In):
    body: str

    @field_validator("body")
    @classmethod
    def _tidy(cls, value: str) -> str:
        value.encode()  # a lone surrogate, which the database can't store, is a ValueError
        # Control characters, and the direction overrides that can garble the text around a comment. Not every
        # "format" character: joiners hold emoji like the black cat together.
        kept = (
            ch
            for ch in value.replace("\r\n", "\n")
            if ch == "\n"
            or not (unicodedata.category(ch) == "Cc" or ch in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")
        )
        value = re.sub(r"\n{3,}", "\n\n", "".join(kept)).strip()
        if not any(ch.isprintable() and not ch.isspace() for ch in value):
            raise ValueError("the comment is empty")
        if len(value) > COMMENT_MAX:
            raise ValueError(f"a comment may be at most {COMMENT_MAX} characters")
        return value


class LikeOut(BaseModel):
    likes: int
    liked: bool = Field(description="By the user, or by this browser when signed out")


class SocialOut(LikeOut):
    comments: int


class CommentOut(LikeOut):
    id: int
    item: str
    user: UserV2Out
    body: str = Field(description="Plain text")
    created_at: str = Field(description="ISO 8601 UTC")
    can_delete: bool = Field(description="Whether the caller may delete it")


# Where the list of people would be a surprise if it ever grew this long.
PEOPLE_MAX = 1000
UserId = Annotated[str, Field(pattern=r"^[0-9]{1,20}$")]
Login = Annotated[str, Field(pattern=r"^[A-Za-z0-9_]{1,40}$")]
PermissionId = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,39}$")]


class Permission(V2In):
    id: PermissionId
    label: str = Field(min_length=1, max_length=60)


class PersonSeed(V2In):
    id: UserId
    login: Login
    permissions: list[PermissionId]


class ServiceIn(V2In):
    permissions: list[Permission] = Field(max_length=50)
    admins: list[UserId] = Field(max_length=PEOPLE_MAX, description="From the service's own settings")
    people: list[PersonSeed] = Field(
        default=[], max_length=PEOPLE_MAX, description="Who had what before; read the first time only"
    )


class PersonIn(V2In):
    login: Login
    permissions: list[PermissionId] = Field(max_length=50)
    comment: bool = True


class PersonByIn(V2In):
    login: Login
    permissions: list[PermissionId] | None = Field(default=None, max_length=50, description="null leaves them alone")
    comment: bool = True
    by: UserId | None = Field(description="Who is changing it; null for someone without a Twitch id there")


class PersonOut(BaseModel):
    id: str
    login: str | None = Field(description="Their name now, or the one they were added under if they never signed in")
    display_name: str | None
    permissions: list[str]
    comment: bool = Field(description="May comment on the service's site")


class PeopleOut(BaseModel):
    items: list[PersonOut]


class AdminOut(BaseModel):
    id: str
    login: str | None
    display_name: str | None


class ServiceOut(BaseModel):
    id: str
    permissions: list[Permission]
    comments: bool = Field(description="It has comments, so someone can be kept from commenting")
    admins: list[AdminOut]
    people: list[PersonOut]


class PermissionsOut(BaseModel):
    page_admins: list[AdminOut] = Field(description="AUTH_ADMIN_IDS")
    comment_moderators: list[AdminOut] = Field(description="AUTH_MODERATOR_IDS")
    services: list[ServiceOut]


class Held(BaseModel):
    permissions: list[str]
    comment: bool


class PermissionChange(BaseModel):
    id: int
    at: str = Field(description="ISO 8601 UTC")
    by: AdminOut | None
    person: AdminOut
    service: str
    before: Held
    after: Held


class PermissionLog(BaseModel):
    items: list[PermissionChange]
    next_cursor: str | None


class RemovedOut(BaseModel):
    item: str = Field(description="What the comment was on")


class CommentPage(BaseModel):
    items: list[CommentOut]
    next_cursor: str | None


class MyLike(BaseModel):
    item: str
    created_at: str = Field(description="ISO 8601 UTC")


class MyLikesPage(BaseModel):
    items: list[MyLike]
    next_cursor: str | None


class ItemCounts(BaseModel):
    item: str
    likes: int
    comments: int


class CountsPage(BaseModel):
    items: list[ItemCounts]
    next_cursor: str | None


FAIL = {"model": ErrorOut}
PROBLEM = {"model": ProblemOut, "content": {"application/problem+json": {}}}


def _error(status: int, error: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": error, **extra}, status_code=status)


def _v2(request: Request) -> bool:
    return request.url.path.startswith("/v2/")


def fail(
    request: Request, status: int, error: str, errors: list[dict[str, Any]] | None = None, **extra: Any
) -> JSONResponse:
    """An error in the shape of the request's version: /v1's `{error, [field, message]}`, or /v2's problem
    details, whose `detail` is /v1's `message`."""
    if not _v2(request):
        return _error(status, error, **extra)
    body: dict[str, Any] = {"type": "about:blank", "title": HTTPStatus(status).phrase, "status": status, "code": error}
    if message := extra.get("message"):
        body["detail"] = message
    if rid := getattr(request.state, "request_id", None):
        body["request_id"] = rid
    if errors is not None:
        body["errors"] = errors
    return JSONResponse(body, status_code=status, media_type="application/problem+json")


def _errors(errors: Sequence[Any], where: str | None = None) -> list[dict[str, Any]]:
    """/v2's `errors[]`: where each input failed and why, never its value."""
    prefix = [where] if where else []
    return [{"loc": [*prefix, *e["loc"]], "msg": str(e["msg"]), "type": str(e["type"])} for e in errors]


def _utc(value: datetime, timespec: str = "auto") -> str:
    """ISO 8601 in UTC ending in Z, as /v2 writes every timestamp."""
    return value.astimezone(UTC).isoformat(timespec=timespec).replace("+00:00", "Z")


def _encode_cursor(key: list[Any]) -> str:
    return base64.urlsafe_b64encode(json.dumps(key, separators=(",", ":")).encode()).rstrip(b"=").decode()


def _page(rows: Sequence[Any], limit: int, key: Callable[[Any], list[Any]]) -> tuple[Sequence[Any], str | None]:
    """A page of `rows`, fetched one past `limit` to tell, and the next page's cursor if there is one."""
    page = rows[:limit]
    return page, _encode_cursor(key(page[-1])) if len(rows) > limit else None


ERROR_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex">
<title>{title} · vexoul.net</title>
<style>
:root{{color-scheme:dark}}
*{{box-sizing:border-box}}
body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:16px;background:#0b0e17;color:#e6e9f2;
font:16px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}}
main{{width:100%;max-width:26rem;padding:28px 24px;background:#141927;border:1px solid #262d45;border-radius:14px}}
h1{{margin:0 0 8px;font-size:1.25rem}}
p{{margin:0 0 20px;color:#a9b0c8}}
a{{display:inline-block;padding:10px 18px;border-radius:8px;background:#8b7cff;color:#0b0e17;font-weight:600;
text-decoration:none}}
a:hover,a:focus-visible{{background:#a89cff}}
</style></head>
<body><main>
<h1>{title}</h1>
<p>{message}</p>
<a href="{back_url}">Back to {back_name}</a>
</main></body></html>
"""


def error_page(status: int, title: str, message: str, back_to: str | None, home: str) -> HTMLResponse:
    """A browser-facing failure: what happened in plain words, and a way back to the site that started it."""
    target = back_to if back_to and origin_of(back_to) else home
    return HTMLResponse(
        ERROR_PAGE.format(
            title=html.escape(title),
            message=html.escape(message),
            back_url=html.escape(target, quote=True),
            back_name=html.escape(urlsplit(target).hostname or "vexoul.net"),
        ),
        status_code=status,
    )


class Refused(Exception):
    """Raised by a guard or a body parser; answered as `fail(request, status, error)`. `errors` is /v2's
    list of validation errors, which /v1 leaves out."""

    def __init__(self, status: int, error: str, *, errors: list[dict[str, Any]] | None = None, **extra: Any) -> None:
        super().__init__(error)
        self.status, self.error, self.errors, self.extra = status, error, errors, extra


def _decode_cursor(value: str | None) -> tuple[int, str] | None:
    """A /v2 cursor, the sort key of the last entry sent: [a whole number, a string]. For progress, [updated_at in
    epoch ms, vod id]; for likes and comments, [row id, ""]; for a site's counts, [0, item]."""
    if not value:
        return None
    try:
        key = json.loads(base64.urlsafe_b64decode(value + "=" * (-len(value) % 4)))
    except (binascii.Error, ValueError):
        key = None
    if not (
        isinstance(key, list)
        and len(key) == 2
        and type(key[0]) is int
        and abs(key[0]) <= BIGINT_MAX
        and isinstance(key[1], str)
        and "\x00" not in key[1]
    ):
        raise Refused(400, "bad_cursor", message="The cursor is not one this API issued.")
    return key[0], key[1]


def _field_error(errors: Sequence[Any]) -> dict[str, Any]:
    """`field` and `message` of the first validation error: which input failed and why, never its value."""
    first = errors[0]
    loc = [str(p) for p in first["loc"] if p not in ("body", "query")]
    return {"field": ".".join(loc) or "body", "message": str(first["msg"])}


def json_body[M: BaseModel](model: type[M], status: int, error: str) -> Callable[[Request], Awaitable[M]]:
    """A dependency giving the request's body as `model`, or refusing it with `status` and `error`.

    Not a plain body parameter: FastAPI validates those only after every dependency has run, and a bad
    body is refused before the session guard looks at the request (so it never counts against a limit).
    An endpoint declares it before its guard. Under /v2 an unknown field is refused too, and every
    failure is a 422 `invalid`."""
    config = {**model.model_config, "extra": "forbid"}
    strict = cast("type[M]", type(model.__name__, (model,), {"model_config": config}))

    async def parse(request: Request) -> M:
        v2 = _v2(request)
        try:
            return (strict if v2 else model).model_validate_json(await request.body())
        except ValidationError as exc:
            if v2:
                raise Refused(422, "invalid", errors=_errors(exc.errors(), "body"), message=INVALID) from None
            raise Refused(status, error, **_field_error(exc.errors())) from None

    return parse


progress_body = json_body(ProgressIn, 422, "invalid_progress")
merge_body = json_body(ProgressMerge, 422, "invalid_progress")
token_body = json_body(TokenIn, 400, "invalid_request")
code_body = json_body(CodeIn, 400, "invalid_request")
forget_body = json_body(ForgetIn, 400, "invalid_request")
progress_v2_body = json_body(ProgressV2In, 422, "invalid")  # /v2 only: always answered as `invalid`
merge_v2_body = json_body(ProgressV2Merge, 422, "invalid")
preset_body = json_body(PresetIn, 422, "invalid")
comment_body = json_body(CommentIn, 422, "invalid")
service_body = json_body(ServiceIn, 422, "invalid")
person_body = json_body(PersonIn, 422, "invalid")
person_by_body = json_body(PersonByIn, 422, "invalid")

PresetKind = Annotated[str, Path(pattern=PRESET_KIND_PATTERN)]


async def preset_name(name: str) -> str:
    name = name.strip()
    if not 1 <= len(name) <= PRESET_NAME_MAX or "\x00" in name:
        msg = f"name must be 1 to {PRESET_NAME_MAX} characters"
        raise _invalid(["path", "name"], msg, "string_length")
    return name


async def progress_item(vod_id: str, body: Annotated[ProgressIn, Depends(progress_body)]) -> ProgressItem:
    try:
        return ProgressItem(vodId=vod_id, **body.model_dump())
    except ValidationError as exc:
        raise Refused(422, "invalid_progress", **_field_error(exc.errors())) from None


async def progress_v2_item(vod_id: str, body: Annotated[ProgressV2In, Depends(progress_v2_body)]) -> ProgressV2Item:
    try:
        return ProgressV2Item(vod_id=vod_id, **body.model_dump())
    except ValidationError as exc:
        raise Refused(422, "invalid", errors=_errors(exc.errors(), "path"), message=INVALID) from None


def _v1_item(item: ProgressV2Item) -> ProgressItem:
    """A /v2 entry as it is stored: epoch ms, the browser's clock."""
    return ProgressItem(
        vodId=item.vod_id,
        t=item.position_seconds,
        duration=item.duration_seconds,
        updatedAt=round(item.updated_at.timestamp() * 1000),
    )


async def progress_limit(request: Request) -> int:
    try:
        return min(max(int(request.query_params.get("limit", PROGRESS_MAX)), 1), PROGRESS_MAX)
    except ValueError:
        raise Refused(400, "invalid_limit", field="limit", message="limit must be a whole number") from None


def _user_json(row: Any) -> dict[str, Any]:
    return {
        "id": row.id,
        "login": row.login,
        "displayName": row.display_name,
        "avatar": row.avatar,
        "color": row.color,
    }


def _progress_json(row: Any) -> dict[str, Any]:
    m = row._mapping  # not row.t: Row has a .t of its own
    return {"vodId": m["vod_id"], "t": m["t"], "duration": m["duration"], "updatedAt": m["updated_at"]}


def _preset(row: Any) -> dict[str, Any]:
    return {"name": row.name, "value": row.value, "updated_at": _utc(row.updated_at), "public_id": row.public_id}


def _file(row: Any) -> dict[str, Any]:
    return {
        "id": row.id,
        "name": row.name,
        "content_type": row.content_type,
        "size_bytes": row.size_bytes,
        "created_at": _utc(row.created_at),
    }


def _invalid(loc: list[str], msg: str, kind: str) -> Refused:
    return Refused(422, "invalid", errors=[{"loc": loc, "msg": msg, "type": kind}], message=INVALID)


def _user_v2(row: Any) -> dict[str, Any]:
    return {
        "id": row.id,
        "login": row.login,
        "display_name": row.display_name,
        "avatar": row.avatar,
        "color": row.color,
    }


def _progress_v2(row: Any) -> dict[str, Any]:
    m = row._mapping
    return {
        "vod_id": m["vod_id"],
        "position_seconds": m["t"],
        "duration_seconds": m["duration"],
        "updated_at": _utc(datetime.fromtimestamp(m["updated_at"] / 1000, UTC), "milliseconds"),
    }


def create_app(
    settings: Settings,
    *,
    twitch: TwitchHttp | None = None,
    engine: AsyncEngine | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
) -> FastAPI:
    key = settings.token_key.get_secret_value()
    if not key:
        raise ValueError("AUTH_TOKEN_KEY is required (a Fernet key: see .env.example)")
    fernet = Fernet(key.encode())
    clients = settings.client_map  # parse now: a bad registration fails at start, not at first sign-in
    owns_engine, owns_twitch = engine is None, twitch is None
    db = engine or create_async_engine(settings.sqlalchemy_url, pool_pre_ping=True)
    tw: TwitchHttp = twitch or TwitchClient(settings.twitch_client_id, settings.twitch_client_secret.get_secret_value())
    secure = settings.cookie_secure

    def page(status: int, title: str, message: str, back_to: str | None = None) -> HTMLResponse:
        return error_page(status, title, message, back_to, settings.home_url)

    # __Host- makes the browser insist on Secure, path=/ and no Domain: the cookie can't leak to or be
    # planted from a sibling host. Plain http in development can't have it.
    session_cookie = "__Host-vxa_session" if secure else "vxa_session"
    visitor_cookie = "__Host-vxa_visitor" if secure else "vxa_visitor"  # likes without an account

    def state_cookie(state: str) -> str:
        # One cookie per sign-in, so two started in one browser (two tabs, /login then /authorize) don't
        # overwrite or clear each other's.
        return "vxa_state_" + _hash(state).hex()[:16]

    session_ttl = timedelta(days=settings.session_days)
    login_limit = Limiter(20, 60)
    backend_limit = Limiter(120, 60)
    write_limit = Limiter(240, 60)
    upload_limit = Limiter(30, 60)  # per user: each upload is up to FILE_MAX bytes into the database
    public_limit = Limiter(300, 60)  # per address, for /v2/public/*
    comment_limit = Limiter(5, 60)  # per user
    # Likes without an account, per address. Clearing the cookie allows another like, so how many new browsers
    # an address may be is what bounds faking; phones on one carrier share addresses, so not too few.
    # shortcut: no cap on how many items one browser likes, add one if the table ever fills with junk
    visitor_like_limit = Limiter(30, 60)
    new_visitor_limit = Limiter(30, 3600)
    last_cleanup: datetime | None = None

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        if owns_twitch and isinstance(tw, TwitchClient):
            await tw.aclose()
        if owns_engine:
            await db.dispose()

    app = FastAPI(
        title="vex-auth",
        version=__version__,
        description=(
            "The Twitch sign-in shared by every vexoul.net site, and per-user data (watch progress). "
            "Sites call it from the browser with credentials (cookie + `X-Vex-CSRF` on writes); registered "
            "backends use `/authorize`, `/v1/token` and `/v1/sessions/{sid}` with HTTP Basic. "
            "Errors are `{error, [field, message]}`; `error` is a stable code. "
            "`/v2` has the same routes in the workspace's wire conventions: snake_case, UTC timestamps "
            "ending in Z, `{items, next_cursor}` lists, `application/problem+json` errors with a stable "
            "`code`, and `X-CSRF-Token` on writes. `/v1` is legacy."
        ),
        lifespan=lifespan,
    )

    @app.exception_handler(Refused)
    async def refused(request: Request, exc: Refused) -> Response:
        return fail(request, exc.status, exc.error, exc.errors, **exc.extra)

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError) -> Response:
        if _v2(request):
            return fail(request, 422, "invalid", _errors(exc.errors()), message=INVALID)
        # this service's error shape, not FastAPI's list of errors
        return _error(422, "invalid_request", **_field_error(exc.errors()))

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException) -> Response:
        if not _v2(request):
            return await http_exception_handler(request, exc)
        code = {404: "not_found", 405: "method_not_allowed"}.get(exc.status_code, "error")
        return fail(request, exc.status_code, code)

    @app.middleware("http")
    async def request_id(request: Request, call_next: Callable[[Request], Awaitable[Response]]) -> Response:
        rid = request.headers.get(REQUEST_ID_HEADER, "")
        request.state.request_id = rid if REQUEST_ID_PATTERN.match(rid) else secrets.token_hex(16)
        resp = await call_next(request)
        resp.headers[REQUEST_ID_HEADER] = request.state.request_id
        return resp

    app.add_middleware(
        CORSMiddleware,
        allow_origins=sorted(settings.origins),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "DELETE"],
        allow_headers=["Content-Type", CSRF_HEADER, CSRF_HEADER_V2],
        expose_headers=[REQUEST_ID_HEADER],
        max_age=600,
    )

    # ── helpers ────────────────────────────────────────────────────────────────

    def ip_of(request: Request) -> str:
        return request.client.host if request.client else "unknown"

    async def record(
        conn: AsyncConnection,
        event: str,
        request: Request,
        *,
        user_id: str | None = None,
        client_id: str | None = None,
        **detail: Any,
    ) -> None:
        await conn.execute(
            insert(audit).values(
                at=clock(),
                event=event,
                user_id=user_id,
                client_id=client_id,
                ip=ip_of(request),
                detail=detail or None,
            )
        )
        log.info(event, user=user_id, client=client_id, **detail)

    def live(now: datetime) -> tuple[ColumnElement[bool], ColumnElement[bool]]:
        """What makes a session row still count: not revoked, not expired."""
        return sessions.c.revoked_at.is_(None), sessions.c.expires_at > now

    async def current_session(conn: AsyncConnection, request: Request) -> Session | None:
        token = request.cookies.get(session_cookie)
        if not token:
            return None
        row = (
            await conn.execute(
                select(sessions.c.id, sessions.c.user_id, sessions.c.csrf, sessions.c.expires_at).where(
                    sessions.c.token_hash == _hash(token),
                    *live(clock()),
                )
            )
        ).first()
        return Session(row.id, row.user_id, row.csrf, row.expires_at) if row else None

    async def live_session_user(conn: AsyncConnection, sid: str, now: datetime) -> Row[Any] | None:
        """The user of session `sid` with its expiry, unless it was revoked or has expired."""
        return (
            await conn.execute(
                select(users, sessions.c.expires_at)
                .join(sessions, sessions.c.user_id == users.c.id)
                .where(sessions.c.id == sid, *live(now))
            )
        ).first()

    def authenticate_client(request: Request) -> Client | None:
        header = request.headers.get("authorization", "")
        scheme, _, value = header.partition(" ")
        if scheme.lower() != "basic":
            return None
        try:
            client_id, _, secret = base64.b64decode(value, validate=True).decode().partition(":")
        except ValueError:  # binascii.Error, UnicodeDecodeError and the str-not-ASCII error are all ValueErrors
            return None
        client = clients.get(client_id)
        if client is None or not secrets.compare_digest(secret.encode(), client.secret.encode()):
            return None
        return client

    async def has_signed_into(conn: AsyncConnection, client: Client, *, sid: str = "", user_id: str = "") -> bool:
        """Whether the client was ever handed this session or user: a backend only asks about its own."""
        where = session_clients.c.session_id == sid if sid else session_clients.c.user_id == user_id
        found = await conn.scalar(select(exists().where(and_(session_clients.c.client_id == client.id, where))))
        return bool(found)

    async def start_twitch(
        conn: AsyncConnection,
        scopes: set[str],
        *,
        return_to: str | None = None,
        client: Client | None = None,
        client_redirect_uri: str | None = None,
        client_state: str | None = None,
        force: bool = False,
    ) -> Response:
        nonlocal last_cleanup
        now = clock()
        if last_cleanup is None or now - last_cleanup >= CLEANUP_INTERVAL:
            # Only tidiness: /callback and /v1/token check expires_at themselves.
            last_cleanup = now
            await conn.execute(delete(login_states).where(login_states.c.expires_at <= now))
            await conn.execute(delete(codes).where(codes.c.expires_at <= now - timedelta(days=1)))
        state = secrets.token_urlsafe(24)
        await conn.execute(
            insert(login_states).values(
                state_hash=_hash(state),
                return_to=return_to,
                client_id=client.id if client else None,
                client_redirect_uri=client_redirect_uri,
                client_state=client_state,
                scopes=sorted(scopes),
                expires_at=now + STATE_TTL,
            )
        )
        query = urlencode(
            {
                "client_id": settings.twitch_client_id,
                "redirect_uri": settings.callback_url,
                "response_type": "code",
                "scope": " ".join(sorted(scopes)),
                "state": state,
                **({"force_verify": "true"} if force else {}),
            }
        )
        resp = RedirectResponse(f"{AUTHORIZE_URL}?{query}", status_code=302)
        resp.set_cookie(
            state_cookie(state),
            state,
            max_age=int(STATE_TTL.total_seconds()),
            path="/callback",
            httponly=True,
            secure=secure,
            samesite="lax",
        )
        return resp

    async def issue_code(conn: AsyncConnection, client: Client, redirect_uri: str, sess: Session) -> str:
        code = secrets.token_urlsafe(32)
        await conn.execute(
            insert(codes).values(
                code_hash=_hash(code),
                client_id=client.id,
                redirect_uri=redirect_uri,
                session_id=sess.id,
                user_id=sess.user_id,
                expires_at=clock() + CODE_TTL,
            )
        )
        return code

    async def token_scopes(conn: AsyncConnection, user_id: str) -> set[str]:
        found = await conn.scalar(select(twitch_tokens.c.scopes).where(twitch_tokens.c.user_id == user_id))
        return set(found or ())

    async def stored_tokens(conn: AsyncConnection, user_id: str) -> list[str] | None:
        """The user's stored access and refresh tokens, decrypted; None if none are stored. Raises InvalidToken."""
        row = (await conn.execute(select(twitch_tokens).where(twitch_tokens.c.user_id == user_id))).first()
        if row is None:
            return None
        held = [fernet.decrypt(row.access_enc).decode()]
        return held + ([fernet.decrypt(row.refresh_enc).decode()] if row.refresh_enc else [])

    async def revoke_tokens(user_id: str, values: list[str]) -> str:
        """Takes `values` back from Twitch: "ok", or "failed" (logged) if Twitch refused or failed any."""
        outcome = "ok"
        for value in values:
            try:
                await tw.revoke(value)
            except TwitchError as exc:
                log.warning("twitch.revoke_failed", user=user_id, error=str(exc))
                outcome = "failed"
        return outcome

    async def store_user(conn: AsyncConnection, profile: Profile, token: Token) -> list[str]:
        """Saves the user, and their token unless the stored one carries more scopes. Gives the tokens it
        replaced, for the caller to revoke once the transaction is done."""
        now = clock()
        values = {
            "login": profile.login,
            "display_name": profile.display_name,
            "avatar": profile.avatar,
            "color": profile.color,
            "updated_at": now,
        }
        await conn.execute(
            pg_insert(users)
            .values(id=profile.id, created_at=now, **values)
            .on_conflict_do_update(index_elements=[users.c.id], set_=values)
        )
        # A plain sign-in asks Twitch for no scope. Its token must not replace one that carries more, or
        # signing in on root would take away what the bot's admin needs.
        if not token.scopes >= await token_scopes(conn, profile.id):
            return []
        try:
            replaced = [
                t for t in await stored_tokens(conn, profile.id) or [] if t not in (token.access, token.refresh)
            ]
        except InvalidToken:
            replaced = []  # AUTH_TOKEN_KEY changed: nothing to hand back, the new token replaces it anyway
        stored = {
            "access_enc": fernet.encrypt(token.access.encode()),
            "refresh_enc": fernet.encrypt(token.refresh.encode()) if token.refresh else None,
            "scopes": sorted(token.scopes),
            "updated_at": now,
        }
        await conn.execute(
            pg_insert(twitch_tokens)
            .values(user_id=profile.id, **stored)
            .on_conflict_do_update(index_elements=[twitch_tokens.c.user_id], set_=stored)
        )
        return replaced

    async def new_session(conn: AsyncConnection, user_id: str) -> tuple[Session, str]:
        token = secrets.token_urlsafe(32)
        now = clock()
        sess = Session(secrets.token_urlsafe(18), user_id, secrets.token_urlsafe(24), now + session_ttl)
        await conn.execute(
            insert(sessions).values(
                id=sess.id,
                token_hash=_hash(token),
                user_id=user_id,
                csrf=sess.csrf,
                created_at=now,
                expires_at=sess.expires_at,
            )
        )
        return sess, token

    def set_session_cookie(resp: Response, token: str, expires_at: datetime) -> None:
        resp.set_cookie(
            session_cookie,
            token,
            max_age=max(0, int((expires_at - clock()).total_seconds())),
            path="/",
            httponly=True,
            secure=secure,
            samesite="lax",
        )

    # ── dependencies ───────────────────────────────────────────────────────────
    # A connection closes (its transaction commits, or rolls back on an exception) when the endpoint
    # returns, before the response goes out. Guards raise Refused, answered by its handler.

    async def reading() -> AsyncIterator[AsyncConnection]:
        async with db.connect() as conn:
            yield conn

    async def writing() -> AsyncIterator[AsyncConnection]:
        async with db.begin() as conn:
            yield conn

    ReadConn = Annotated[AsyncConnection, Depends(reading, scope="function")]  # noqa: N806
    WriteConn = Annotated[AsyncConnection, Depends(writing, scope="function")]  # noqa: N806

    def check_csrf(request: Request, sess: Session) -> None:
        sent = request.headers.get(CSRF_HEADER_V2 if _v2(request) else CSRF_HEADER, "")
        if not secrets.compare_digest(sent.encode(), sess.csrf.encode()):
            raise Refused(403, "csrf")

    def check_write(request: Request, sess: Session) -> None:
        """A signed-in user's state change: their CSRF token, within the limit."""
        check_csrf(request, sess)
        if not write_limit.allow(sess.user_id):
            raise Refused(429, "rate_limited")

    async def require_session(request: Request, conn: ReadConn) -> Session:
        """The session of a browser request that only reads."""
        sess = await current_session(conn, request)
        if sess is None:
            raise Refused(401, "signed_out")
        return sess

    async def require_write_session(request: Request, conn: WriteConn) -> Session:
        """The session of a state-changing browser request: signed in, with its CSRF token, within the limit."""
        sess = await current_session(conn, request)
        if sess is None:
            raise Refused(401, "signed_out")
        check_write(request, sess)
        return sess

    async def signing_out(request: Request, conn: WriteConn) -> Session | None:
        """The session a sign-out ends, CSRF-checked. None (signed out already) is fine; never limited."""
        sess = await current_session(conn, request)
        if sess is not None:
            check_csrf(request, sess)
        return sess

    async def require_client(request: Request) -> Client:
        """The backend making this request: within the limit, with good credentials."""
        if not backend_limit.allow(ip_of(request)):
            raise Refused(429, "rate_limited")
        client = authenticate_client(request)
        if client is None:
            raise Refused(401, "invalid_client")
        return client

    async def code_client(request: Request, body: Annotated[CodeIn, Depends(code_body)]) -> Client:
        """The registered client a browser asks a code for (POST /v1/codes), within /authorize's limit.
        Declared before the session guard, like /authorize checks the client before the session."""
        client = clients.get(body.client_id)
        if client is None:
            raise Refused(400, "unknown_client")
        if not login_limit.allow(ip_of(request)):
            raise Refused(429, "rate_limited")
        return client

    ReadSession = Annotated[Session, Depends(require_session)]  # noqa: N806
    WriteSession = Annotated[Session, Depends(require_write_session)]  # noqa: N806
    Backend = Annotated[Client, Depends(require_client)]  # noqa: N806

    # ── routes ─────────────────────────────────────────────────────────────────

    @app.get("/healthz", response_model=HealthOut, tags=["ops"])
    async def healthz() -> Response:
        """Liveness: the process answers. No dependency checks, so a database outage doesn't get the
        container restarted for nothing."""
        return JSONResponse({"ok": True, "version": __version__})

    @app.get("/readyz", response_model=HealthOut, responses={503: FAIL}, tags=["ops"])
    async def readyz() -> Response:
        """Readiness: the database answers too, within READY_TIMEOUT_S, so a probe gets its 503 promptly."""
        try:
            async with asyncio.timeout(READY_TIMEOUT_S), db.connect() as conn:
                await conn.execute(text("select 1"))
        except Exception as exc:  # noqa: BLE001 - any failure means not healthy
            return _error(503, "database", detail=type(exc).__name__)
        return JSONResponse({"ok": True, "version": __version__})

    @app.get("/login", response_class=HTMLResponse, status_code=302, tags=["sign-in"])
    async def login(request: Request) -> Response:
        return_to = request.query_params.get("return", "")
        if len(return_to) > 2000 or origin_of(return_to) not in settings.origins:
            return page(400, "Can't sign you in from there", "That return address is not one of the vexoul.net sites.")
        if not login_limit.allow(ip_of(request)):
            return page(429, "Too many sign-in attempts", "Wait a minute, then try again.", return_to)
        # force=1 is "Reconnect Twitch": Twitch asks again, for every scope the stored token has, so the
        # fresh token replaces it.
        force = request.query_params.get("force") in ("1", "true")
        async with db.begin() as conn:
            sess = await current_session(conn, request) if force else None
            scopes = await token_scopes(conn, sess.user_id) if sess else set()
            return await start_twitch(conn, scopes, return_to=return_to, force=force)

    @app.get("/authorize", response_class=HTMLResponse, status_code=302, tags=["sign-in"])
    async def authorize(request: Request) -> Response:
        q = request.query_params
        client = clients.get(q.get("client_id", ""))
        redirect_uri = q.get("redirect_uri", "")
        if client is None or redirect_uri not in client.redirect_uris:
            return page(400, "Can't sign you in from there", "That app or redirect address isn't registered here.")
        state = q.get("state", "")
        if not state or len(state) > 500:
            return RedirectResponse(with_query(redirect_uri, error="invalid_request"), status_code=302)
        requested = set(q.get("scope", "").split())
        if not requested <= client.scopes:
            return RedirectResponse(with_query(redirect_uri, error="invalid_scope", state=state), status_code=302)
        if not login_limit.allow(ip_of(request)):
            return page(429, "Too many sign-in attempts", "Wait a minute, then try again.", origin_of(redirect_uri))
        async with db.begin() as conn:
            sess = await current_session(conn, request)
            held = await token_scopes(conn, sess.user_id) if sess else set()
            if sess and requested <= held:
                # Signed in already, with every scope this client needs: straight back, no Twitch.
                code = await issue_code(conn, client, redirect_uri, sess)
                await record(conn, "code.issued", request, user_id=sess.user_id, client_id=client.id)
                return RedirectResponse(with_query(redirect_uri, code=code, state=state), status_code=302)
            return await start_twitch(
                conn,
                requested | held,
                client=client,
                client_redirect_uri=redirect_uri,
                client_state=state,
            )

    @app.get("/callback", response_class=HTMLResponse, status_code=302, tags=["sign-in"])
    async def callback(request: Request) -> Response:
        q = request.query_params
        state = q.get("state", "")
        async with db.begin() as conn:
            row = (
                await conn.execute(
                    delete(login_states).where(login_states.c.state_hash == _hash(state)).returning(login_states)
                )
            ).first()
        if row is None:
            return page(
                400,
                "This sign-in has expired",
                "It took too long, was already used, or was started in another browser. Go back and sign in again.",
            )
        client = clients.get(row.client_id) if row.client_id else None

        def bounce(reason: str, message: str) -> Response:
            log.info("signin.failed", reason=reason, message=message, client=row.client_id)
            if client and row.client_redirect_uri in client.redirect_uris:
                url = with_query(row.client_redirect_uri, error=reason, state=row.client_state or "")
            else:
                url = with_query(row.return_to or "", auth_error=reason)
            resp = RedirectResponse(url, status_code=302)
            resp.delete_cookie(state_cookie(state), path="/callback")
            return resp

        if row.client_id and client is None:
            return page(400, "Can't sign you in", "The app that sent you here is no longer registered.", row.return_to)
        if row.expires_at <= clock():
            return bounce("expired", "sign-in state expired")
        browser_state = request.cookies.get(state_cookie(state), "")
        if not browser_state or not secrets.compare_digest(browser_state.encode(), state.encode()):
            return bounce("expired", "this sign-in was started in another browser")
        if error := q.get("error"):
            return bounce("denied" if error == "access_denied" else "twitch", f"Twitch returned {error}")
        if not (code := q.get("code")):
            return bounce("twitch", "no authorization code")
        try:
            token = await tw.exchange_code(code, settings.callback_url)
            profile = await tw.profile(token.access)
        except TwitchError as exc:
            return bounce("twitch", str(exc))
        if client and row.client_redirect_uri and row.client_redirect_uri not in client.redirect_uris:
            return page(400, "Can't sign you in", "The app that sent you here is no longer registered.", row.return_to)

        async with db.begin() as conn:
            replaced = await store_user(conn, profile, token)
            await claim_likes(conn, request, profile.id)
            if old := await current_session(conn, request):  # this browser's previous sign-in ends here
                await conn.execute(update(sessions).where(sessions.c.id == old.id).values(revoked_at=clock()))
            sess, cookie = await new_session(conn, profile.id)
            await record(conn, "signin", request, user_id=profile.id, client_id=row.client_id, login=profile.login)
            if client and row.client_redirect_uri:
                code_out = await issue_code(conn, client, row.client_redirect_uri, sess)
                url = with_query(row.client_redirect_uri, code=code_out, state=row.client_state or "")
            else:
                url = row.return_to or "/"
        # A token that was replaced (Reconnect Twitch, or a sign-in asking for more scopes) has no use left.
        await revoke_tokens(profile.id, replaced)
        resp = RedirectResponse(url, status_code=302)
        resp.delete_cookie(state_cookie(state), path="/callback")
        resp.delete_cookie(visitor_cookie, path="/", secure=secure, httponly=True, samesite="lax")  # claimed above
        set_session_cookie(resp, cookie, sess.expires_at)
        return resp

    # A route serving /v1 and /v2 alike shapes its answer and its errors by the path it was called on.

    @app.get("/v2/me", response_model=MeV2Out, responses={401: PROBLEM}, tags=["browser"])
    @app.get("/v1/me", response_model=MeOut, responses={401: FAIL}, tags=["browser"])
    async def me(request: Request, conn: ReadConn) -> Response:
        # require_session's lookup and the user in one query
        token = request.cookies.get(session_cookie)
        row = (
            (
                await conn.execute(
                    select(users, sessions.c.csrf, sessions.c.expires_at)
                    .join(sessions, sessions.c.user_id == users.c.id)
                    .where(
                        sessions.c.token_hash == _hash(token),
                        *live(clock()),
                    )
                )
            ).first()
            if token
            else None
        )
        if row is None:
            raise Refused(401, "signed_out")
        if _v2(request):
            return JSONResponse(
                {
                    **_user_v2(row),
                    "admin": row.id in settings.admins,
                    "created_at": _utc(row.created_at),
                    "csrf": row.csrf,
                    "expires_at": _utc(row.expires_at),
                }
            )
        return JSONResponse(
            {
                **_user_json(row),
                "createdAt": row.created_at.isoformat(),
                "csrf": row.csrf,
                "expiresAt": row.expires_at.isoformat(),
            }
        )

    async def revoke_grant(user_id: str, conn: AsyncConnection) -> str:
        """Takes the user's Twitch tokens back from Twitch: "ok", "none" stored, "undecryptable" or "failed"."""
        try:
            held = await stored_tokens(conn, user_id)
        except InvalidToken:
            log.error("token.undecryptable", user=user_id)
            return "undecryptable"
        return "none" if held is None else await revoke_tokens(user_id, held)

    @app.delete(
        "/v2/me", status_code=204, responses={401: PROBLEM, 400: PROBLEM, 403: PROBLEM, 422: PROBLEM}, tags=["browser"]
    )
    @app.delete("/v1/me", status_code=204, responses={400: FAIL, 401: FAIL, 403: FAIL}, tags=["browser"])
    async def forget_me(
        request: Request, body: Annotated[ForgetIn, Depends(forget_body)], sess: WriteSession, conn: WriteConn
    ) -> Response:
        """Forget me. Twitch gets its tokens back (a failure is logged, never a reason to keep the data),
        the user row goes and takes every session, code, token and progress entry with it, and the audit
        log keeps their events under a random `anon-` id with no IP address and no login."""
        login = await conn.scalar(select(users.c.login).where(users.c.id == sess.user_id))
        if body.confirm.strip().lower() != (login or "").lower():
            return fail(request, 400, "confirm_mismatch")
        revoked = await revoke_grant(sess.user_id, conn)
        anon = f"anon-{secrets.token_hex(8)}"  # not a Twitch id: those are digits
        without_login = audit.c.detail.op("-", return_type=JSONB)(literal("login", Text))
        await conn.execute(
            update(audit)
            .where(audit.c.user_id == sess.user_id)
            .values(
                user_id=anon,
                ip=None,
                # an event with no detail holds JSON null, which `-` refuses
                detail=case((func.jsonb_typeof(audit.c.detail) == "object", without_login), else_=audit.c.detail),
            )
        )
        # Changes to what they may do, made by someone else.
        await conn.execute(
            update(audit)
            .where(audit.c.event == "permission.changed", audit.c.detail["person"].astext == sess.user_id)
            .values(detail=without_login.op("||", return_type=JSONB)(func.jsonb_build_object("person", anon)))
        )
        await conn.execute(delete(service_people).where(service_people.c.user_id == sess.user_id))
        await conn.execute(
            insert(audit).values(at=clock(), event="forgotten", user_id=anon, detail={"revoke": revoked})
        )
        await conn.execute(delete(users).where(users.c.id == sess.user_id))
        log.info("forgotten", user=anon, revoke=revoked)
        resp = Response(status_code=204)
        resp.delete_cookie(session_cookie, path="/", secure=secure, httponly=True, samesite="lax")
        return resp

    @app.post("/v2/logout", status_code=204, responses={403: PROBLEM}, tags=["browser"])
    @app.post("/v1/logout", status_code=204, responses={403: FAIL}, tags=["browser"])
    async def logout(
        request: Request, sess: Annotated[Session | None, Depends(signing_out)], conn: WriteConn
    ) -> Response:
        everywhere = request.query_params.get("everywhere") in ("1", "true")
        if sess is not None:
            where = sessions.c.user_id == sess.user_id if everywhere else sessions.c.id == sess.id
            await conn.execute(
                update(sessions).where(where, sessions.c.revoked_at.is_(None)).values(revoked_at=clock())
            )
            event = "signout.everywhere" if everywhere else "signout"
            await record(conn, event, request, user_id=sess.user_id)
        resp = Response(status_code=204)
        resp.delete_cookie(session_cookie, path="/", secure=secure, httponly=True, samesite="lax")
        return resp

    @app.post(
        "/v2/codes",
        response_model=CodeOut,
        responses={400: PROBLEM, 401: PROBLEM, 403: PROBLEM, 409: PROBLEM, 422: PROBLEM},
        tags=["browser"],
    )
    @app.post(
        "/v1/codes", response_model=CodeOut, responses={400: FAIL, 401: FAIL, 403: FAIL, 409: FAIL}, tags=["browser"]
    )
    async def mint_code(
        request: Request,
        client: Annotated[Client, Depends(code_client)],
        sess: WriteSession,
        conn: WriteConn,
    ) -> Response:
        """/authorize without the redirect: the signed-in browser gets a code to hand to the client's backend.

        The code is the one /authorize mints, carrying the client's first registered redirect URI, which
        the backend sends to /v1/token. Any script on a site origin can mint one, but that gives it nothing
        it couldn't do already by calling that site's own backend same-origin."""
        if not client.scopes <= await token_scopes(conn, sess.user_id):
            return fail(request, 409, "scope_missing")  # needs Twitch: the browser goes through /authorize
        code = await issue_code(conn, client, client.default_redirect_uri, sess)
        await record(conn, "code.issued", request, user_id=sess.user_id, client_id=client.id, via="fetch")
        return JSONResponse({"code": code})

    # ── progress ───────────────────────────────────────────────────────────────

    async def upsert_progress(conn: AsyncConnection, user_id: str, items: list[ProgressItem]) -> dict[str, Row[Any]]:
        """Saves `items` and gives the rows it wrote, by vod id. An entry missing from the answer was older
        than the one already saved, or was trimmed straight away."""
        if not items:
            return {}
        # One row per vod: ON CONFLICT cannot touch the same row twice in a statement. The newest entry wins,
        # a later one on a tie.
        newest: dict[str, ProgressItem] = {}
        for i in items:
            if i.vodId not in newest or i.updatedAt >= newest[i.vodId].updatedAt:
                newest[i.vodId] = i
        items = list(newest.values())
        # Newest wins, per entry: an older write (another tab, a merge of stale local data) never undoes
        # a newer one.
        stmt = pg_insert(progress).values(
            [
                {
                    "user_id": user_id,
                    "vod_id": i.vodId,
                    "t": i.t,
                    "duration": i.duration,
                    "updated_at": i.updatedAt,
                }
                for i in items
            ]
        )
        result: Result[Any] = await conn.execute(
            stmt.on_conflict_do_update(
                index_elements=[progress.c.user_id, progress.c.vod_id],
                set_={
                    "t": stmt.excluded.t,
                    "duration": stmt.excluded.duration,
                    "updated_at": stmt.excluded.updated_at,
                },
                where=stmt.excluded.updated_at >= progress.c.updated_at,
            ).returning(*progress.c, literal_column("xmax = 0").label("inserted"))  # Postgres: 0 for a new row
        )
        written = {r.vod_id: r for r in result}
        if not any(r.inserted for r in written.values()):
            return written  # only updates: the user has no more entries than before, so nothing to trim
        keep = (
            select(progress.c.vod_id)
            .where(progress.c.user_id == user_id)
            .order_by(progress.c.updated_at.desc())
            .limit(PROGRESS_MAX)
        )
        trimmed = await conn.scalars(
            delete(progress)
            .where(progress.c.user_id == user_id, progress.c.vod_id.not_in(keep.scalar_subquery()))
            .returning(progress.c.vod_id)
        )
        for vod_id in trimmed:
            written.pop(vod_id, None)
        return written

    async def progress_list(conn: AsyncConnection, user_id: str, limit: int) -> list[dict[str, Any]]:
        rows = await conn.execute(
            select(progress).where(progress.c.user_id == user_id).order_by(progress.c.updated_at.desc()).limit(limit)
        )
        return [_progress_json(r) for r in rows]

    async def progress_row(conn: AsyncConnection, user_id: str, vod_id: str) -> Row[Any] | None:
        return (
            await conn.execute(select(progress).where(progress.c.user_id == user_id, progress.c.vod_id == vod_id))
        ).first()

    # A limit or a body is declared before the session, so it is checked first.

    @app.get("/v1/progress", response_model=ProgressList, responses={401: FAIL}, tags=["progress"])
    async def progress_index(
        limit: Annotated[int, Depends(progress_limit)], sess: ReadSession, conn: ReadConn
    ) -> Response:
        return JSONResponse({"items": await progress_list(conn, sess.user_id, limit)})

    @app.get("/v1/progress/{vod_id}", response_model=ProgressOut, responses={401: FAIL, 404: FAIL}, tags=["progress"])
    async def progress_get(vod_id: str, sess: ReadSession, conn: ReadConn) -> Response:
        row = await progress_row(conn, sess.user_id, vod_id)
        return JSONResponse(_progress_json(row)) if row else _error(404, "not_found")

    @app.put(
        "/v1/progress/{vod_id}",
        response_model=ProgressOut,
        responses={401: FAIL, 403: FAIL, 422: FAIL},
        tags=["progress"],
    )
    async def progress_put(
        item: Annotated[ProgressItem, Depends(progress_item)], sess: WriteSession, conn: WriteConn
    ) -> Response:
        written = await upsert_progress(conn, sess.user_id, [item])
        row = written.get(item.vodId) or await progress_row(conn, sess.user_id, item.vodId)  # stale or trimmed
        return JSONResponse(_progress_json(row)) if row else Response(status_code=204)

    @app.post(
        "/v1/progress/merge",
        response_model=ProgressList,
        responses={401: FAIL, 403: FAIL, 422: FAIL},
        tags=["progress"],
    )
    async def progress_merge(
        body: Annotated[ProgressMerge, Depends(merge_body)], sess: WriteSession, conn: WriteConn
    ) -> Response:
        """Many entries at once, newest winning each: a browser's local progress on its first sign-in."""
        await upsert_progress(conn, sess.user_id, body.items)
        return JSONResponse({"items": await progress_list(conn, sess.user_id, PROGRESS_MAX)})

    @app.delete("/v2/progress", status_code=204, responses={401: PROBLEM, 403: PROBLEM}, tags=["progress"])
    @app.delete("/v1/progress", status_code=204, responses={401: FAIL, 403: FAIL}, tags=["progress"])
    async def progress_clear(sess: WriteSession, conn: WriteConn) -> Response:
        await conn.execute(delete(progress).where(progress.c.user_id == sess.user_id))
        return Response(status_code=204)

    @app.delete("/v2/progress/{vod_id}", status_code=204, responses={401: PROBLEM, 403: PROBLEM}, tags=["progress"])
    @app.delete("/v1/progress/{vod_id}", status_code=204, responses={401: FAIL, 403: FAIL}, tags=["progress"])
    async def progress_delete(vod_id: str, sess: WriteSession, conn: WriteConn) -> Response:
        await conn.execute(delete(progress).where(progress.c.user_id == sess.user_id, progress.c.vod_id == vod_id))
        return Response(status_code=204)

    # /v2 progress: the same entries, paged newest first by (updated_at, vod_id).

    async def progress_page(conn: AsyncConnection, user_id: str, limit: int, cursor: str | None) -> dict[str, Any]:
        query = select(progress).where(progress.c.user_id == user_id)
        if after := _decode_cursor(cursor):
            query = query.where(
                or_(
                    progress.c.updated_at < after[0],
                    and_(progress.c.updated_at == after[0], progress.c.vod_id > after[1]),
                )
            )
        found = (
            await conn.execute(query.order_by(progress.c.updated_at.desc(), progress.c.vod_id).limit(limit + 1))
        ).all()
        rows, next_cursor = _page(found, limit, lambda r: [r.updated_at, r.vod_id])
        return {"items": [_progress_v2(r) for r in rows], "next_cursor": next_cursor}

    @app.get(
        "/v2/progress",
        response_model=ProgressPage,
        responses={400: PROBLEM, 401: PROBLEM, 422: PROBLEM},
        tags=["progress"],
    )
    async def progress_index_v2(
        sess: ReadSession,
        conn: ReadConn,
        limit: Annotated[
            int, Query(ge=1, le=PAGE_MAX, description=f"Entries per page (max {PAGE_MAX})")
        ] = PAGE_DEFAULT,
        cursor: str | None = None,
    ) -> Response:
        return JSONResponse(await progress_page(conn, sess.user_id, limit, cursor))

    @app.get(
        "/v2/progress/{vod_id}", response_model=ProgressV2Out, responses={401: PROBLEM, 404: PROBLEM}, tags=["progress"]
    )
    async def progress_get_v2(vod_id: str, request: Request, sess: ReadSession, conn: ReadConn) -> Response:
        row = await progress_row(conn, sess.user_id, vod_id)
        return JSONResponse(_progress_v2(row)) if row else fail(request, 404, "not_found")

    @app.put(
        "/v2/progress/{vod_id}",
        response_model=ProgressV2Out,
        responses={401: PROBLEM, 403: PROBLEM, 422: PROBLEM},
        tags=["progress"],
    )
    async def progress_put_v2(
        item: Annotated[ProgressV2Item, Depends(progress_v2_item)], sess: WriteSession, conn: WriteConn
    ) -> Response:
        written = await upsert_progress(conn, sess.user_id, [_v1_item(item)])
        row = written.get(item.vod_id) or await progress_row(conn, sess.user_id, item.vod_id)  # stale or trimmed
        return JSONResponse(_progress_v2(row)) if row else Response(status_code=204)

    @app.post(
        "/v2/progress/merge", status_code=204, responses={401: PROBLEM, 403: PROBLEM, 422: PROBLEM}, tags=["progress"]
    )
    async def progress_merge_v2(
        body: Annotated[ProgressV2Merge, Depends(merge_v2_body)], sess: WriteSession, conn: WriteConn
    ) -> Response:
        """Many entries at once, newest winning each. Read the result back with GET /v2/progress."""
        await upsert_progress(conn, sess.user_id, [_v1_item(i) for i in body.items])
        return Response(status_code=204)

    # ── presets ────────────────────────────────────────────────────────────────
    # /v2 only. Named sets of settings per `kind`; what a value means is the site's business.

    @app.get("/v2/presets/{kind}", response_model=PresetPage, responses={401: PROBLEM, 422: PROBLEM}, tags=["presets"])
    async def presets_index(kind: PresetKind, sess: ReadSession, conn: ReadConn) -> Response:
        rows = await conn.execute(
            select(presets).where(presets.c.user_id == sess.user_id, presets.c.kind == kind).order_by(presets.c.name)
        )
        return JSONResponse({"items": [_preset(r) for r in rows], "next_cursor": None})

    @app.put(
        "/v2/presets/{kind}/{name}",
        response_model=PresetOut,
        responses={401: PROBLEM, 403: PROBLEM, 422: PROBLEM},
        tags=["presets"],
    )
    async def presets_put(
        kind: PresetKind,
        name: Annotated[str, Depends(preset_name)],
        body: Annotated[PresetIn, Depends(preset_body)],
        sess: WriteSession,
        conn: WriteConn,
    ) -> Response:
        """Creates the preset or replaces its value."""
        # The user's row is locked so two writes at once can't both slip under the cap.
        await conn.execute(select(users.c.id).where(users.c.id == sess.user_id).with_for_update(key_share=True))
        others = await conn.scalar(
            select(func.count())
            .select_from(presets)
            .where(presets.c.user_id == sess.user_id, presets.c.kind == kind, presets.c.name != name)
        )
        if (others or 0) >= PRESETS_MAX:
            msg = f"at most {PRESETS_MAX} presets per kind"
            raise _invalid(["path", "name"], msg, "too_many")
        stmt = pg_insert(presets).values(
            user_id=sess.user_id,
            kind=kind,
            name=name,
            value=body.value,
            updated_at=clock(),
            public_id=secrets.token_urlsafe(16),  # a replace keeps the old one: the OBS link stays the same
        )
        row = (
            await conn.execute(
                stmt.on_conflict_do_update(
                    index_elements=[presets.c.user_id, presets.c.kind, presets.c.name],
                    set_={"value": stmt.excluded.value, "updated_at": stmt.excluded.updated_at},
                ).returning(presets)
            )
        ).one()
        return JSONResponse(_preset(row))

    @app.delete(
        "/v2/presets/{kind}/{name}",
        status_code=204,
        responses={401: PROBLEM, 403: PROBLEM, 422: PROBLEM},
        tags=["presets"],
    )
    async def presets_delete(
        kind: PresetKind, name: Annotated[str, Depends(preset_name)], sess: WriteSession, conn: WriteConn
    ) -> Response:
        await conn.execute(
            delete(presets).where(presets.c.user_id == sess.user_id, presets.c.kind == kind, presets.c.name == name)
        )
        return Response(status_code=204)

    # ── files ──────────────────────────────────────────────────────────────────
    # /v2 only. Sounds and images for overlays. Stored in Postgres, so they go with the account and with
    # the database's backups. Only the owner lists or deletes them; anyone with the id reads one.

    file_meta = [c for c in files.c if c.name != "data"]

    @app.get("/v2/files", response_model=FilePage, responses={401: PROBLEM}, tags=["files"])
    async def files_index(sess: ReadSession, conn: ReadConn) -> Response:
        rows = (
            await conn.execute(
                select(*file_meta)
                .where(files.c.user_id == sess.user_id)
                .order_by(files.c.created_at.desc(), files.c.id)
            )
        ).all()
        return JSONResponse(
            {
                "items": [_file(r) for r in rows],
                "next_cursor": None,
                "used_bytes": sum(r.size_bytes for r in rows),
                "max_bytes": FILES_TOTAL_MAX,
            }
        )

    @app.post(
        "/v2/files",
        status_code=201,
        response_model=FileOut,
        responses={401: PROBLEM, 403: PROBLEM, 413: PROBLEM, 422: PROBLEM, 429: PROBLEM},
        tags=["files"],
    )
    async def files_upload(
        request: Request,
        sess: WriteSession,
        conn: WriteConn,
        name: Annotated[str, Query(max_length=FILE_NAME_MAX)] = "",
    ) -> Response:
        """The request body is the file's bytes, `?name=` its label. Its kind is read from the bytes (PNG,
        JPEG, GIF, WebP, MP3, Ogg, WAV, FLAC, M4A); anything else is refused, whatever Content-Type says."""
        if not upload_limit.allow(sess.user_id):
            raise Refused(429, "rate_limited")
        too_large = Refused(413, "too_large", message=f"A file may be at most {FILE_MAX} bytes.")
        declared = request.headers.get("content-length", "")
        if declared.isdigit() and int(declared) > FILE_MAX:
            raise too_large
        data = bytearray()
        async for chunk in request.stream():
            data += chunk
            if len(data) > FILE_MAX:
                raise too_large
        if not data:
            raise _invalid(["body"], "the file is empty", "missing")
        content_type = sniff(bytes(data))
        if content_type is None:
            raise _invalid(["body"], "only PNG, JPEG, GIF, WebP, MP3, Ogg, WAV, FLAC or M4A", "file_type")
        label = "".join(ch for ch in name.strip() if ch.isprintable()) or "file"
        # The user's row is locked so two uploads at once can't both slip under the caps.
        await conn.execute(select(users.c.id).where(users.c.id == sess.user_id).with_for_update(key_share=True))
        held_count, held_bytes = (
            await conn.execute(
                select(func.count(), func.coalesce(func.sum(files.c.size_bytes), 0)).where(
                    files.c.user_id == sess.user_id
                )
            )
        ).one()
        if held_count >= FILES_MAX:
            raise _invalid(["body"], f"at most {FILES_MAX} files", "too_many")
        if held_bytes + len(data) > FILES_TOTAL_MAX:
            raise _invalid(["body"], f"your files may take at most {FILES_TOTAL_MAX} bytes together", "too_big")
        row = (
            await conn.execute(
                insert(files)
                .values(
                    id=secrets.token_urlsafe(16),
                    user_id=sess.user_id,
                    name=label,
                    content_type=content_type,
                    size_bytes=len(data),
                    data=bytes(data),
                    created_at=clock(),
                )
                .returning(*file_meta)
            )
        ).one()
        return JSONResponse(_file(row), status_code=201)

    @app.delete("/v2/files/{file_id}", status_code=204, responses={401: PROBLEM, 403: PROBLEM}, tags=["files"])
    async def files_delete(file_id: str, sess: WriteSession, conn: WriteConn) -> Response:
        """Gone at once from every overlay that uses it. 204 also when there was none."""
        await conn.execute(delete(files).where(files.c.user_id == sess.user_id, files.c.id == file_id))
        return Response(status_code=204)

    # ── public reads ───────────────────────────────────────────────────────────
    # No sign-in: an OBS browser source has only its link, and the id in it is the secret. CORS stays the
    # site origins: the overlays are pages on vexoul.net, and <img>/<audio> need no CORS at all.

    async def public_guard(request: Request) -> None:
        if not public_limit.allow(ip_of(request)):
            raise Refused(429, "rate_limited")

    Public = Annotated[None, Depends(public_guard)]  # noqa: N806
    PublicId = Annotated[str, Path(pattern=PUBLIC_ID_PATTERN)]  # noqa: N806

    @app.get(
        "/v2/public/presets/{public_id}",
        response_model=PublicPresetOut,
        responses={404: PROBLEM, 422: PROBLEM, 429: PROBLEM},
        tags=["public"],
    )
    async def public_preset(public_id: PublicId, _: Public, conn: ReadConn) -> Response:
        row = (await conn.execute(select(presets).where(presets.c.public_id == public_id))).first()
        if row is None:
            raise Refused(404, "not_found")
        return JSONResponse(
            {"kind": row.kind, "value": row.value, "updated_at": _utc(row.updated_at)},
            headers={"Cache-Control": "no-cache"},  # an edit reaches the source on its next load
        )

    @app.get(
        "/v2/public/files/{file_id}",
        response_class=Response,
        responses={404: PROBLEM, 422: PROBLEM, 429: PROBLEM},
        tags=["public"],
    )
    async def public_file(file_id: PublicId, _: Public, conn: ReadConn) -> Response:
        row = (await conn.execute(select(files.c.data, files.c.content_type).where(files.c.id == file_id))).first()
        if row is None:
            raise Refused(404, "not_found")
        return Response(
            row.data,
            media_type=row.content_type,  # one of sniff()'s, set at upload: only images and audio
            headers={
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": "inline",
                "Content-Security-Policy": "default-src 'none'; sandbox",
                "Cross-Origin-Resource-Policy": "cross-origin",
                "Cache-Control": "public, max-age=31536000, immutable",  # a file never changes under its id
            },
        )

    # ── likes and comments ─────────────────────────────────────────────────────
    # /v2 only. A site names its items; only a site some registered client has as its `social_site` has any.
    # Anyone reads. Liking needs no account (the browser gets an id in a cookie); commenting does.

    async def social_site(site: str) -> str:
        if site not in settings.social_sites:
            raise Refused(404, "not_found")
        return site

    Site = Annotated[str, Depends(social_site)]  # noqa: N806
    Item = Annotated[str, Path(pattern=ITEM_PATTERN)]  # noqa: N806
    CommentId = Annotated[int, Path(ge=1, le=BIGINT_MAX)]  # noqa: N806
    TwitchId = Annotated[str, Path(pattern=r"^[0-9]{1,20}$")]  # noqa: N806
    Limit = Annotated[int, Query(ge=1, le=PAGE_MAX, description=f"Entries per page (max {PAGE_MAX})")]  # noqa: N806

    def visitor_of(request: Request) -> bytes | None:
        """The hash stored for this browser's visitor cookie; None without one this service issued."""
        try:
            return hashlib.sha256(fernet.decrypt(request.cookies.get(visitor_cookie, ""))).digest()
        except InvalidToken:
            return None

    async def reading_liker(request: Request, conn: ReadConn) -> Liker:
        sess = await current_session(conn, request)
        return Liker(user_id=sess.user_id) if sess else Liker(visitor=visitor_of(request))

    async def writing_liker(request: Request, conn: WriteConn) -> Liker:
        """Who a like is from: the signed-in user, with their CSRF token, or this browser. A browser has no
        token to show, so its request must come from a page of one of the sites."""
        if request.headers.get("origin") not in settings.origins:
            raise Refused(403, "origin_not_allowed")
        sess = await current_session(conn, request)
        if sess is not None:
            check_write(request, sess)
            return Liker(user_id=sess.user_id)
        if not visitor_like_limit.allow(ip_of(request)):
            raise Refused(429, "rate_limited")
        return Liker(visitor=visitor_of(request))

    ReadLiker = Annotated[Liker, Depends(reading_liker)]  # noqa: N806
    WriteLiker = Annotated[Liker, Depends(writing_liker)]  # noqa: N806

    def new_visitor(request: Request) -> tuple[Liker, str]:
        """A browser's first like: an id for it, and the cookie that carries it."""
        if not new_visitor_limit.allow(ip_of(request)):
            raise Refused(429, "rate_limited")
        value = secrets.token_bytes(16)
        return Liker(visitor=hashlib.sha256(value).digest()), fernet.encrypt(value).decode()

    def like_state(body: dict[str, Any], cookie: str | None) -> Response:
        resp = JSONResponse(body)
        if cookie:
            resp.set_cookie(
                visitor_cookie,
                cookie,
                max_age=int(VISITOR_TTL.total_seconds()),
                path="/",
                httponly=True,
                secure=secure,
                samesite="lax",
            )
        return resp

    async def claim_likes(conn: AsyncConnection, request: Request, user_id: str) -> None:
        """Signing in: what this browser liked without an account becomes the user's, counted once."""
        visitor = visitor_of(request)
        if visitor is None:
            return
        for table, target in ((likes, [likes.c.site, likes.c.item]), (comment_likes, [comment_likes.c.comment_id])):
            mine = select(*target, literal(user_id, Text), table.c.created_at).where(table.c.visitor == visitor)
            await conn.execute(
                pg_insert(table)
                .from_select([*(c.name for c in target), "user_id", "created_at"], mine)
                .on_conflict_do_nothing()
            )
            await conn.execute(delete(table).where(table.c.visitor == visitor))

    async def like_counts(
        conn: AsyncConnection, table: Table, who: Liker, *where: ColumnElement[bool]
    ) -> dict[str, Any]:
        liked = func.coalesce(func.bool_or(who.matches(table)), False)
        row = (await conn.execute(select(func.count(), liked).where(*where))).one()
        return {"likes": row[0], "liked": row[1]}

    async def item_likes(conn: AsyncConnection, site: str, item: str, who: Liker) -> dict[str, Any]:
        return await like_counts(conn, likes, who, likes.c.site == site, likes.c.item == item)

    async def comment_like_state(conn: AsyncConnection, comment_id: int, who: Liker) -> dict[str, Any]:
        return await like_counts(conn, comment_likes, who, comment_likes.c.comment_id == comment_id)

    def own_site(client: Client, site: str) -> None:
        # Called in the body, not a dependency: a bad path value answers 422 before a wrong site answers 403.
        if client.social_site != site:
            raise Refused(403, "site_not_allowed")

    @app.get("/v2/social/{site}", response_model=CountsPage, responses={401: PROBLEM, 403: PROBLEM}, tags=["backend"])
    async def social_counts(
        site: str, client: Backend, conn: ReadConn, limit: Limit = PAGE_DEFAULT, cursor: str | None = None
    ) -> Response:
        """The counts of every item that has any, by item, for the site's own backend to sort by."""
        own_site(client, site)
        after = _decode_cursor(cursor)
        rows_of = [
            select(
                table.c.item,
                literal(int(table is likes)).label("likes"),
                literal(int(table is comments)).label("comments"),
            ).where(table.c.site == site, *([table.c.item > after[1]] if after else []))
            for table in (likes, comments)
        ]
        both = union_all(*rows_of).subquery()
        rows = (
            await conn.execute(
                select(both.c.item, func.sum(both.c.likes), func.sum(both.c.comments))
                .group_by(both.c.item)
                .order_by(both.c.item)
                .limit(limit + 1)
            )
        ).all()
        page, next_cursor = _page(rows, limit, lambda r: [0, r[0]])
        return JSONResponse(
            {
                "items": [{"item": r[0], "likes": int(r[1]), "comments": int(r[2])} for r in page],
                "next_cursor": next_cursor,
            }
        )

    @app.delete("/v2/social/{site}/{item}", status_code=204, responses={401: PROBLEM, 403: PROBLEM}, tags=["backend"])
    async def social_clear(site: str, item: Item, client: Backend, conn: WriteConn) -> Response:
        """The site's backend deleted the item: its likes and comments go too."""
        own_site(client, site)
        for table in (likes, comments):
            await conn.execute(delete(table).where(table.c.site == site, table.c.item == item))
        return Response(status_code=204)

    BACKEND_FAILS: dict[int | str, dict[str, Any]] = {401: PROBLEM, 403: PROBLEM, 422: PROBLEM}  # noqa: N806

    @app.delete(
        "/v2/social/{site}/comments/{comment_id}",
        response_model=RemovedOut,
        responses={**BACKEND_FAILS, 404: PROBLEM},
        tags=["backend"],
    )
    async def social_comment_delete(site: str, comment_id: CommentId, client: Backend, conn: WriteConn) -> Response:
        """Removed by one of the site's own moderators, whom the site's backend knows and keeps the log of."""
        own_site(client, site)
        gone = delete(comments).where(comments.c.id == comment_id, comments.c.site == site).returning(comments.c.item)
        item = await conn.scalar(gone)
        if item is None:
            raise Refused(404, "not_found")
        return JSONResponse({"item": item})

    @app.get(
        "/v2/social/{site}/{item}",
        response_model=SocialOut,
        responses={404: PROBLEM, 422: PROBLEM, 429: PROBLEM},
        tags=["social"],
    )
    async def social_item(site: Site, item: Item, _: Public, who: ReadLiker, conn: ReadConn) -> Response:
        state = await item_likes(conn, site, item, who)
        written = await conn.scalar(
            select(func.count()).select_from(comments).where(comments.c.site == site, comments.c.item == item)
        )
        return JSONResponse({**state, "comments": written or 0})

    @app.get("/v2/likes/{site}", response_model=MyLikesPage, responses={404: PROBLEM, 429: PROBLEM}, tags=["social"])
    async def my_likes(
        site: Site,
        _: Public,
        who: ReadLiker,
        conn: ReadConn,
        limit: Limit = PAGE_DEFAULT,
        cursor: str | None = None,
    ) -> Response:
        """What the user, or this browser without an account, liked there; newest first."""
        before = _decode_cursor(cursor)
        stmt = select(likes).where(likes.c.site == site, who.matches(likes))
        if before:
            stmt = stmt.where(likes.c.id < before[0])
        rows = (await conn.execute(stmt.order_by(likes.c.id.desc()).limit(limit + 1))).all()
        page, next_cursor = _page(rows, limit, lambda r: [r.id, ""])
        return JSONResponse(
            {"items": [{"item": r.item, "created_at": _utc(r.created_at)} for r in page], "next_cursor": next_cursor}
        )

    LIKE_FAILS: dict[int | str, dict[str, Any]] = {  # noqa: N806
        403: PROBLEM,
        404: PROBLEM,
        422: PROBLEM,
        429: PROBLEM,
    }

    @app.put("/v2/likes/{site}/{item}", response_model=LikeOut, responses=LIKE_FAILS, tags=["social"])
    async def like(site: Site, item: Item, request: Request, who: WriteLiker, conn: WriteConn) -> Response:
        """Likes the item; liking it again changes nothing."""
        cookie = None
        if not who:
            who, cookie = new_visitor(request)
        await conn.execute(
            pg_insert(likes).values(site=site, item=item, created_at=clock(), **who.values()).on_conflict_do_nothing()
        )
        return like_state(await item_likes(conn, site, item, who), cookie)

    @app.delete("/v2/likes/{site}/{item}", response_model=LikeOut, responses=LIKE_FAILS, tags=["social"])
    async def unlike(site: Site, item: Item, who: WriteLiker, conn: WriteConn) -> Response:
        await conn.execute(delete(likes).where(likes.c.site == site, likes.c.item == item, who.matches(likes)))
        return like_state(await item_likes(conn, site, item, who), None)

    def comment_json(row: Any, who_id: str | None) -> dict[str, Any]:
        return {
            "id": row.comment_id,
            "item": row.item,
            "user": _user_v2(row),
            "body": row.body,
            "created_at": _utc(row.commented_at),
            "likes": row.like_count,
            "liked": row.liked,
            "can_delete": who_id is not None and (who_id == row.id or who_id in settings.moderators),
        }

    def comment_rows(who: Liker) -> Select[Any]:
        """Comments with their author and likes; `id` is the author's."""
        of_comment = comment_likes.c.comment_id == comments.c.id
        return select(
            users,
            comments.c.id.label("comment_id"),
            comments.c.item,
            comments.c.body,
            comments.c.created_at.label("commented_at"),
            select(func.count()).select_from(comment_likes).where(of_comment).scalar_subquery().label("like_count"),
            exists().where(of_comment, who.matches(comment_likes)).label("liked"),
        ).join(users, users.c.id == comments.c.user_id)

    async def comments_page(
        conn: AsyncConnection, who: Liker, limit: int, cursor: str | None, *where: ColumnElement[bool]
    ) -> Response:
        before = _decode_cursor(cursor)
        stmt = comment_rows(who).where(*where)
        if before:
            stmt = stmt.where(comments.c.id < before[0])
        rows = (await conn.execute(stmt.order_by(comments.c.id.desc()).limit(limit + 1))).all()
        page, next_cursor = _page(rows, limit, lambda r: [r.comment_id, ""])
        return JSONResponse({"items": [comment_json(r, who.user_id) for r in page], "next_cursor": next_cursor})

    @app.get("/v2/comments/{site}", response_model=CommentPage, responses={404: PROBLEM, 429: PROBLEM}, tags=["social"])
    async def comments_of_site(
        site: Site,
        _: Public,
        who: ReadLiker,
        conn: ReadConn,
        limit: Limit = PAGE_DEFAULT,
        cursor: str | None = None,
    ) -> Response:
        """Every comment on the site, newest first."""
        return await comments_page(conn, who, limit, cursor, comments.c.site == site)

    @app.get(
        "/v2/comments/{site}/{item}",
        response_model=CommentPage,
        responses={404: PROBLEM, 422: PROBLEM, 429: PROBLEM},
        tags=["social"],
    )
    async def comments_index(
        site: Site,
        item: Item,
        _: Public,
        who: ReadLiker,
        conn: ReadConn,
        limit: Limit = PAGE_DEFAULT,
        cursor: str | None = None,
    ) -> Response:
        """Newest first."""
        return await comments_page(conn, who, limit, cursor, comments.c.site == site, comments.c.item == item)

    @app.post(
        "/v2/comments/{site}/{item}",
        status_code=201,
        response_model=CommentOut,
        responses={401: PROBLEM, 403: PROBLEM, 404: PROBLEM, 422: PROBLEM, 429: PROBLEM},
        tags=["social"],
    )
    async def comments_post(
        site: Site,
        item: Item,
        body: Annotated[CommentIn, Depends(comment_body)],
        sess: WriteSession,
        conn: WriteConn,
    ) -> Response:
        if not comment_limit.allow(sess.user_id):
            raise Refused(429, "rate_limited")
        blocked = select(comment_blocks).where(comment_blocks.c.site == site, comment_blocks.c.user_id == sess.user_id)
        if (await conn.execute(blocked)).first():
            raise Refused(403, "comments_blocked")
        new_id = await conn.scalar(
            insert(comments)
            .values(site=site, item=item, user_id=sess.user_id, body=body.body, created_at=clock())
            .returning(comments.c.id)
        )
        row = (await conn.execute(comment_rows(Liker(user_id=sess.user_id)).where(comments.c.id == new_id))).one()
        return JSONResponse(comment_json(row, sess.user_id), status_code=201)

    @app.delete(
        "/v2/comments/{comment_id}",
        status_code=204,
        responses={401: PROBLEM, 403: PROBLEM, 404: PROBLEM, 422: PROBLEM},
        tags=["social"],
    )
    async def comments_delete(comment_id: CommentId, request: Request, sess: WriteSession, conn: WriteConn) -> Response:
        """The author's own, or any for a moderator (AUTH_MODERATOR_IDS)."""
        author = await conn.scalar(select(comments.c.user_id).where(comments.c.id == comment_id))
        if author is None:
            raise Refused(404, "not_found")
        if author != sess.user_id:
            if sess.user_id not in settings.moderators:
                raise Refused(403, "forbidden")
            # No author here: "forget me" couldn't find it in the detail.
            await record(conn, "comment.deleted", request, user_id=sess.user_id, comment_id=comment_id)
        await conn.execute(delete(comments).where(comments.c.id == comment_id))
        return Response(status_code=204)

    @app.put("/v2/comments/{comment_id}/like", response_model=LikeOut, responses=LIKE_FAILS, tags=["social"])
    async def comment_like(comment_id: CommentId, request: Request, who: WriteLiker, conn: WriteConn) -> Response:
        # Locked against a delete until the like is in.
        found = await conn.scalar(
            select(comments.c.id).where(comments.c.id == comment_id).with_for_update(read=True, key_share=True)
        )
        if found is None:
            raise Refused(404, "not_found")
        cookie = None
        if not who:
            who, cookie = new_visitor(request)
        await conn.execute(
            pg_insert(comment_likes)
            .values(comment_id=comment_id, created_at=clock(), **who.values())
            .on_conflict_do_nothing()
        )
        return like_state(await comment_like_state(conn, comment_id, who), cookie)

    @app.delete("/v2/comments/{comment_id}/like", response_model=LikeOut, responses=LIKE_FAILS, tags=["social"])
    async def comment_unlike(comment_id: CommentId, who: WriteLiker, conn: WriteConn) -> Response:
        await conn.execute(
            delete(comment_likes).where(comment_likes.c.comment_id == comment_id, who.matches(comment_likes))
        )
        return like_state(await comment_like_state(conn, comment_id, who), None)

    # ── permissions ────────────────────────────────────────────────────────────
    # Kept here for every service, by Twitch id. A service's admins come from its own settings: it reports them, and
    # nothing here changes them.

    async def require_admin(request: Request, sess: ReadSession) -> Session:
        """One of AUTH_ADMIN_IDS on home_url's own page: the other sites can't reach this, whatever runs on them."""
        if sess.user_id not in settings.admins:
            raise Refused(403, "forbidden")
        if request.headers.get("origin") != origin_of(settings.home_url):
            raise Refused(403, "origin_not_allowed")
        return sess

    Admin = Annotated[Session, Depends(require_admin)]  # noqa: N806

    async def names_of(conn: AsyncConnection, ids: Iterable[str]) -> dict[str, Any]:
        found = await conn.execute(select(users.c.id, users.c.login, users.c.display_name).where(users.c.id.in_(ids)))
        return {row.id: row for row in found}

    def named(names: dict[str, Any], user_id: str, fallback: str | None = None) -> dict[str, Any]:
        row = names.get(user_id)
        return {
            "id": user_id,
            "login": row.login if row else fallback or None,
            "display_name": row.display_name if row else None,
        }

    def site_of(service_id: str) -> str | None:
        client = clients.get(service_id)
        return client.social_site if client else None

    async def people_of(conn: AsyncConnection, service: Row[Any]) -> list[dict[str, Any]]:
        """Everyone with a permission on the service, and everyone kept from commenting there."""
        site = site_of(service.id)
        known = {p["id"] for p in service.permissions}
        rows = await conn.execute(select(service_people).where(service_people.c.service == service.id))
        held = {row.user_id: row for row in rows}
        blocked = set(await conn.scalars(select(comment_blocks.c.user_id).where(comment_blocks.c.site == site)))
        names = await names_of(conn, held.keys() | blocked)
        people = [
            {
                **named(names, user_id, held[user_id].login if user_id in held else None),
                # one the service no longer has is as good as not given
                "permissions": sorted(known & set(held[user_id].permissions)) if user_id in held else [],
                "comment": user_id not in blocked,
            }
            for user_id in held.keys() | blocked
        ]
        return sorted(people, key=lambda p: (p["login"] or "", p["id"]))

    async def set_person(
        conn: AsyncConnection,
        request: Request,
        service_id: str,
        user_id: str,
        *,
        login: str,
        permissions: list[str] | None,
        comment: bool,
        by: str | None,
    ) -> None:
        # Locked, so two changes to a service can't each write over the other's.
        service = (await conn.execute(select(services).where(services.c.id == service_id).with_for_update())).first()
        if service is None:
            raise Refused(404, "not_found")
        if user_id in service.admins:
            raise Refused(403, "is_admin")
        if set(permissions or ()) - {p["id"] for p in service.permissions}:
            raise Refused(422, "unknown_permission")
        site = site_of(service_id)
        if not (comment or site):
            raise Refused(422, "no_comments_here")
        theirs = (service_people.c.service == service_id, service_people.c.user_id == user_id)
        block = (comment_blocks.c.site == site, comment_blocks.c.user_id == user_id)
        held = await conn.scalar(select(service_people.c.permissions).where(*theirs))
        blocked = (await conn.execute(select(comment_blocks).where(*block))).first() is not None
        before = {"permissions": sorted(held or ()), "comment": not blocked}
        after = {
            "permissions": before["permissions"] if permissions is None else sorted(set(permissions)),
            "comment": comment,
        }
        if after == before:
            return
        if after["permissions"] or not comment:
            values = {"login": login.lower(), "permissions": after["permissions"]}
            await conn.execute(
                pg_insert(service_people)
                .values(service=service_id, user_id=user_id, **values)
                .on_conflict_do_update(index_elements=["service", "user_id"], set_=values)
            )
        else:
            await conn.execute(delete(service_people).where(*theirs))
        if blocked and comment:
            await conn.execute(delete(comment_blocks).where(*block))
        elif not (blocked or comment):
            await conn.execute(insert(comment_blocks).values(site=site, user_id=user_id))
        await record(
            conn,
            "permission.changed",
            request,
            user_id=by,
            client_id=service_id,
            person=user_id,
            login=login.lower(),
            before=before,
            after=after,
        )

    @app.put("/v2/service", status_code=204, responses={401: PROBLEM, 422: PROBLEM, 429: PROBLEM}, tags=["backend"])
    async def service_put(
        body: Annotated[ServiceIn, Depends(service_body)], client: Backend, conn: WriteConn
    ) -> Response:
        """A backend starting: the permissions it has and its admins. `people` is what it kept itself before this did,
        and counts the first time only."""
        values = body.model_dump(include={"permissions", "admins"})
        new = await conn.scalar(
            pg_insert(services).values(id=client.id, **values).on_conflict_do_nothing().returning(services.c.id)
        )
        if new is None:
            await conn.execute(update(services).where(services.c.id == client.id).values(**values))
        elif body.people:
            seeds = {p.id: p for p in body.people}
            await conn.execute(
                insert(service_people),
                [
                    {"service": client.id, "user_id": p.id, "login": p.login.lower(), "permissions": p.permissions}
                    for p in seeds.values()
                ],
            )
        return Response(status_code=204)

    @app.get(
        "/v2/service/people",
        response_model=PeopleOut,
        responses={401: PROBLEM, 404: PROBLEM, 429: PROBLEM},
        tags=["backend"],
    )
    async def service_people_get(client: Backend, conn: ReadConn) -> Response:
        """Who may do what on this backend, besides its admins. Asked for often, so it is the whole list at once."""
        service = (await conn.execute(select(services).where(services.c.id == client.id))).first()
        if service is None:  # not an empty list: that would say everyone lost what they had
            raise Refused(404, "not_found")
        return JSONResponse({"items": await people_of(conn, service)})

    PERSON_FAILS: dict[int | str, dict[str, Any]] = {  # noqa: N806
        401: PROBLEM,
        403: PROBLEM,
        404: PROBLEM,
        422: PROBLEM,
        429: PROBLEM,
    }

    @app.put("/v2/service/people/{user_id}", status_code=204, responses=PERSON_FAILS, tags=["backend"])
    async def service_person_put(
        request: Request,
        user_id: TwitchId,
        body: Annotated[PersonByIn, Depends(person_by_body)],
        client: Backend,
        conn: WriteConn,
    ) -> Response:
        """A change made on the service itself, which has checked that `by` may make it."""
        await set_person(conn, request, client.id, user_id, **body.model_dump())
        return Response(status_code=204)

    @app.get("/v2/permissions", response_model=PermissionsOut, responses={401: PROBLEM, 403: PROBLEM}, tags=["admin"])
    async def permissions_get(_: Admin, conn: ReadConn) -> Response:
        rows = (await conn.execute(select(services).order_by(services.c.id))).all()
        config = settings.admins | settings.moderators
        names = await names_of(conn, config.union(*(row.admins for row in rows)))
        return JSONResponse(
            {
                "page_admins": [named(names, i) for i in sorted(settings.admins)],
                "comment_moderators": [named(names, i) for i in sorted(settings.moderators)],
                "services": [
                    {
                        "id": row.id,
                        "permissions": row.permissions,
                        "comments": bool(site_of(row.id)),
                        "admins": [named(names, i) for i in row.admins],
                        "people": await people_of(conn, row),
                    }
                    for row in rows
                ],
            }
        )

    @app.get(
        "/v2/permissions/log",
        response_model=PermissionLog,
        responses={400: PROBLEM, 401: PROBLEM, 403: PROBLEM, 422: PROBLEM},
        tags=["admin"],
    )
    async def permissions_log(_: Admin, conn: ReadConn, cursor: str | None = None, limit: Limit = 50) -> Response:
        after = _decode_cursor(cursor)
        rows = (
            await conn.execute(
                select(audit)
                .where(audit.c.event == "permission.changed", *([audit.c.id < after[0]] if after else []))
                .order_by(audit.c.id.desc())
                .limit(limit + 1)
            )
        ).all()
        page, next_cursor = _page(rows, limit, lambda r: [r.id, ""])
        names = await names_of(
            conn, {row.user_id for row in page if row.user_id} | {row.detail["person"] for row in page}
        )
        return JSONResponse(
            {
                "items": [
                    {
                        "id": row.id,
                        "at": _utc(row.at),
                        "by": named(names, row.user_id) if row.user_id else None,
                        "person": named(names, row.detail["person"], row.detail.get("login")),
                        "service": row.client_id,
                        "before": row.detail["before"],
                        "after": row.detail["after"],
                    }
                    for row in page
                ],
                "next_cursor": next_cursor,
            }
        )

    @app.put("/v2/permissions/{service}/{user_id}", status_code=204, responses=PERSON_FAILS, tags=["admin"])
    async def permissions_put(
        request: Request,
        service: str,
        user_id: TwitchId,
        body: Annotated[PersonIn, Depends(person_body)],
        admin: Admin,
        _: WriteSession,
        conn: WriteConn,
    ) -> Response:
        await set_person(conn, request, service, user_id, by=admin.user_id, **body.model_dump())
        return Response(status_code=204)

    # ── backends ───────────────────────────────────────────────────────────────

    @app.post(
        "/v2/token", response_model=TokenV2Out, responses={400: PROBLEM, 401: PROBLEM, 422: PROBLEM}, tags=["backend"]
    )
    @app.post("/v1/token", response_model=TokenOut, responses={400: FAIL, 401: FAIL}, tags=["backend"])
    async def token(request: Request, client: Backend, body: Annotated[TokenIn, Depends(token_body)]) -> Response:
        async with db.begin() as conn:
            now = clock()
            row = (
                await conn.execute(
                    update(codes)
                    .where(codes.c.code_hash == _hash(body.code), codes.c.used_at.is_(None))
                    .values(used_at=now)
                    .returning(codes)
                )
            ).first()
            if (
                row is None
                or row.client_id != client.id
                or row.redirect_uri != body.redirect_uri
                or row.expires_at <= now
            ):
                return fail(request, 400, "invalid_grant")  # returned, not raised: the code stays used
            found = await live_session_user(conn, row.session_id, now)
            if found is None:
                return fail(request, 400, "invalid_grant")
            await conn.execute(
                pg_insert(session_clients)
                .values(session_id=row.session_id, user_id=row.user_id, client_id=client.id)
                .on_conflict_do_nothing()
            )
            await record(conn, "code.redeemed", request, user_id=row.user_id, client_id=client.id)
        if _v2(request):
            return JSONResponse({"user": _user_v2(found), "sid": row.session_id, "expires_at": _utc(found.expires_at)})
        return JSONResponse(
            {"user": _user_json(found), "sid": row.session_id, "expiresAt": found.expires_at.isoformat()}
        )

    @app.get("/v2/sessions/{sid}", response_model=SessionStatusV2, responses={401: PROBLEM}, tags=["backend"])
    @app.get("/v1/sessions/{sid}", response_model=SessionStatus, responses={401: FAIL}, tags=["backend"])
    async def session_status(sid: str, request: Request, client: Backend) -> Response:
        async with db.connect() as conn:
            if not await has_signed_into(conn, client, sid=sid):
                return JSONResponse({"active": False})
            found = await live_session_user(conn, sid, clock())
        if found is None:
            return JSONResponse({"active": False})
        if _v2(request):
            return JSONResponse({"active": True, "user": _user_v2(found), "expires_at": _utc(found.expires_at)})
        return JSONResponse({"active": True, "user": _user_json(found), "expiresAt": found.expires_at.isoformat()})

    @app.get(
        "/v2/users/{user_id}/moderated-channels",
        response_model=ChannelsPage,
        responses={401: PROBLEM, 403: PROBLEM, 404: PROBLEM, 409: PROBLEM, 410: PROBLEM, 502: PROBLEM},
        tags=["backend"],
    )
    @app.get(
        "/v1/users/{user_id}/moderated-channels",
        response_model=ModeratedChannels,
        responses={403: FAIL, 404: FAIL, 409: FAIL, 410: FAIL},
        tags=["backend"],
    )
    async def moderated_channels(user_id: str, request: Request, client: Backend) -> Response:
        if MODERATED_SCOPE not in client.scopes:
            return fail(request, 403, "scope_not_allowed")
        async with db.connect() as conn:
            if not await has_signed_into(conn, client, user_id=user_id):
                return fail(request, 404, "unknown_user")
            row = (await conn.execute(select(twitch_tokens).where(twitch_tokens.c.user_id == user_id))).first()
        if row is None or MODERATED_SCOPE not in row.scopes:
            return fail(request, 409, "scope_missing")
        try:
            access = fernet.decrypt(row.access_enc).decode()
            refresh = fernet.decrypt(row.refresh_enc).decode() if row.refresh_enc else None
        except InvalidToken:
            log.error("token.undecryptable", user=user_id)  # AUTH_TOKEN_KEY changed: sign in again
            return await forget_token(user_id, request, client, row.access_enc)
        used = row.access_enc  # the token whose failure may drop the row
        try:
            try:
                channels = await tw.moderated_channels(access, user_id)
            except TokenRevoked:
                if not refresh:
                    raise
                # Twitch refresh tokens are single-use: refresh one call at a time per user, and a call that
                # waited takes the token the one before it stored instead of spending the old one again.
                async with db.begin() as conn:
                    now = (
                        await conn.execute(
                            select(twitch_tokens).where(twitch_tokens.c.user_id == user_id).with_for_update()
                        )
                    ).first()
                    if now is None:
                        raise
                    if now.access_enc != row.access_enc:
                        used = now.access_enc
                        try:
                            access = fernet.decrypt(now.access_enc).decode()
                        except InvalidToken:
                            log.error("token.undecryptable", user=user_id)
                            raise TokenRevoked("undecryptable") from None
                    else:
                        fresh = await tw.refresh(refresh)  # an expired access token, most likely
                        access = fresh.access
                        used = fernet.encrypt(access.encode())
                        await conn.execute(
                            update(twitch_tokens)
                            .where(twitch_tokens.c.user_id == user_id)
                            .values(
                                access_enc=used,
                                refresh_enc=fernet.encrypt((fresh.refresh or refresh).encode()),
                                updated_at=clock(),
                            )
                        )
                channels = await tw.moderated_channels(access, user_id)
        except TokenRevoked:
            return await forget_token(user_id, request, client, used)
        except TwitchError as exc:
            log.warning("twitch.moderated_failed", user=user_id, error=str(exc))
            return fail(request, 502, "twitch")
        return JSONResponse({"items": channels, "next_cursor": None} if _v2(request) else {"channels": channels})

    async def forget_token(user_id: str, request: Request, client: Client, access_enc: bytes) -> Response:
        """Twitch took the grant back. Drop the token, so the next /authorize goes through Twitch again
        instead of handing out a code that can't answer anything. Only the token that failed
        (`access_enc`): one a refresh or sign-in stored meanwhile stays."""
        async with db.begin() as conn:
            gone = await conn.execute(
                delete(twitch_tokens).where(
                    twitch_tokens.c.user_id == user_id, twitch_tokens.c.access_enc == access_enc
                )
            )
            if gone.rowcount:
                await record(conn, "token.revoked", request, user_id=user_id, client_id=client.id)
        return fail(request, 410, "revoked")

    return app


__all__ = ["CSRF_HEADER", "EXTRA_SCOPES", "Limiter", "create_app", "with_query"]
