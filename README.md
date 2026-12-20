# vex-auth

<!-- conventions:begin: synced from vexouLuna/conventions; edit it there, then run `conventions sync` -->
[![CI](https://github.com/vexouLuna/vex-auth/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/vexouLuna/vex-auth/actions/workflows/ci.yml?query=branch%3Amain)
[![version](https://img.shields.io/github/v/tag/vexouLuna/vex-auth?sort=semver&label=version)](https://github.com/vexouLuna/vex-auth/tags)
[![conventions v4.3.0](https://img.shields.io/badge/conventions-v4.3.0-blue)](https://github.com/vexouLuna/conventions/tree/v4.3.0)
[![api_auth-api](https://status.vexoul.net/api/v1/endpoints/api_auth-api/health/badge.svg)](https://status.vexoul.net)
[![api_auth-api uptime 7d](https://status.vexoul.net/api/v1/endpoints/api_auth-api/uptimes/7d/badge.svg)](https://status.vexoul.net)
[![deployed](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fauth.vexoul.net%2Freadyz&query=%24.version&label=deployed)](https://auth.vexoul.net)
<!-- conventions:end -->

One Twitch sign-in for every vexoul.net site. Sign in on any of them and the others know you too. It also
keeps the few things that belong to a person rather than a browser, starting with VOD watch progress.

It is a small FastAPI service over Postgres. The sites talk to it from the browser; the backends that
have their own admin (the bot's web admin, the VOD archive's admin) sign people in through it with a
one-time code, like any OAuth provider.

## How it works

- **The session** is an HttpOnly cookie on the service's own host (`__Host-` prefixed in production). The
  sites are on sibling hosts of the same site, so a credentialed `fetch` from them carries it, and CORS
  lets only the configured site origins read the answers.
- **Signing in** (`GET /login?return=<site URL>`) goes to Twitch with no extra scope, then back to the
  page. The return address must be on one of the configured sites. `&force=1` is "Reconnect Twitch":
  Twitch asks the person again (`force_verify`) for every scope their stored token has, and the fresh
  token replaces it.
- **Backends** redirect to `GET /authorize?client_id&redirect_uri&state[&scope]`. Already signed in with
  the scopes asked for, the browser comes straight back with a code; otherwise it goes through Twitch
  first. The backend trades the code (`POST /v1/token`, HTTP Basic with its id and secret) for the user
  and a session id, and checks the session is still alive with `GET /v1/sessions/{sid}`, which is how
  "sign out everywhere" reaches it. A client registered for `user:read:moderated_channels` can ask
  `GET /v1/users/{id}/moderated-channels`.
- **Codes without a redirect:** a site whose backend needs to know who is signed in, from a `fetch`
  with no page redirect, asks `POST /v1/codes {client_id}` (credentialed, with `X-Vex-CSRF`) and
  hands the code to its backend, which redeems it with `POST /v1/token` as usual. It is the same
  one-time code `/authorize` mints (same TTL, one use, bound to the client), and a redeemed one counts
  for `GET /v1/sessions/{sid}` the same way. Such a code carries the client's **first registered
  redirect URI**, so the backend sends that URI to `/v1/token`. It shares `/authorize`'s rate limit. If
  the client is registered for scopes the user's stored Twitch token lacks, the answer is 409
  `scope_missing`, and the browser has to go through `/authorize` once.
  Any script running on a configured site origin can mint a code for any registered client. That gives
  it nothing new: such a script can already call that site's backend same-origin with the user's
  cookies.
- **Twitch tokens** are stored encrypted (`AUTH_TOKEN_KEY`). A plain sign-in never replaces a stored
  token that carries more scopes. A token that is replaced (a reconnect, or a sign-in asking for more
  scopes) is revoked at Twitch; a failure there is logged and never stops the sign-in.
- **Errors** come back to the site as `?auth_error=denied|expired|twitch`, and to a backend's redirect
  address as `?error=...&state=...`.

| Endpoint | For | What |
|---|---|---|
| `GET /v1/me` | sites | `{id, login, displayName, avatar, color, createdAt, csrf, expiresAt}`, or 401 |
| `DELETE /v1/me` | sites | forget me: `{confirm: <login>}` (any case), else 400 `confirm_mismatch`; 204 and signed out. See below |
| `POST /v1/logout[?everywhere=1]` | sites | ends this session or all of the user's; needs `X-Vex-CSRF` |
| `POST /v1/codes` | sites | `{client_id}` → `{code}` for that backend; 401 `signed_out`, 403 `csrf`, 409 `scope_missing`, 400 `unknown_client`, 429 `rate_limited` |
| `GET /v1/progress[?limit=]` | sites | the user's progress, newest first |
| `GET/PUT/DELETE /v1/progress/{vodId}` | sites | one entry; `PUT {t, duration, updatedAt}`, newest wins |
| `POST /v1/progress/merge` | sites | `{items: [...]}`, newest wins per entry (a browser's local progress) |
| `DELETE /v1/progress` | sites | clears all of the user's progress |
| `GET /healthz` | ops | the process answers (liveness; the container's `HEALTHCHECK`), no dependency checks |
| `GET /readyz` | ops | the database answers too, else 503 naming it. Point uptime monitors here |

Writes need the `X-Vex-CSRF` header with the `csrf` from `/v1/me`.

### `/v2`: the same routes in the wire conventions

`/v1` is **legacy**: it keeps the shapes above and below (camelCase, `{error}` bodies, `X-Vex-CSRF`,
epoch-ms `updatedAt`) until every site and backend has moved, and new routes never copy it. Every `/v1`
route has a `/v2` twin that follows [`.conventions/API.md`](.conventions/API.md):

- **Fields** are snake_case and timestamps are ISO 8601 UTC ending in `Z`: `/v2/me` is
  `{id, login, display_name, avatar, color, created_at, csrf, expires_at}`.
- **Progress** is `{vod_id, position_seconds, duration_seconds, updated_at}`. `PUT /v2/progress/{vod_id}`
  takes `{position_seconds, duration_seconds, updated_at}`, where `updated_at` must carry its zone.
  `GET /v2/progress?limit=&cursor=` is `{items, next_cursor}` (50 a page, at most 500), newest first.
  `POST /v2/progress/merge` takes `{items: [...]}` and answers 204; read the result back with `GET`.
- **Presets** (`/v2` only) are named sets of settings a user saves per `kind`, e.g. one OBS overlay's form.
  `GET /v2/presets/{kind}` is `{items: [{name, value, updated_at, public_id}], next_cursor: null}`, sorted by name.
  `PUT /v2/presets/{kind}/{name}` takes `{value: {...}}`, creates or replaces, and answers the item;
  `DELETE /v2/presets/{kind}/{name}` answers 204, also when there was none. Limits, each a 422 `invalid`:
  `kind` matches `^[a-z0-9._-]{1,64}$`, `name` is 1 to 64 characters after stripping, `value` is a JSON
  object of at most 16384 bytes encoded compactly, and a user keeps at most 50 presets per kind. Forget
  me deletes them. `public_id` is unguessable and stays the same when the value is replaced.
- **Files** (`/v2` only) are sounds and images a user uploads for their OBS overlays, stored in Postgres.
  `POST /v2/files?name=<label>` takes the file's bytes as the body and answers 201 with
  `{id, name, content_type, size_bytes, created_at}`. The type is read from the bytes, never the header:
  PNG, JPEG, GIF, WebP, MP3, Ogg, WAV, FLAC or M4A (no SVG); anything else is 422 `invalid`. A file is at
  most 4 MiB (413 `too_large`); a user keeps at most 200 files and 50 MiB together (422, `too_many` /
  `too_big`), and uploads 30 a minute. `GET /v2/files` lists only the caller's own, newest first, with
  `used_bytes` and `max_bytes`; `DELETE /v2/files/{id}` answers 204. Forget me deletes them.
- **Public reads** need no sign-in, because an OBS browser source has only its link: the id in it is the
  secret. `GET /v2/public/presets/{public_id}` → `{kind, value, updated_at}` (`Cache-Control: no-cache`)
  and `GET /v2/public/files/{id}` → the bytes with the stored type, `X-Content-Type-Options: nosniff`,
  `Content-Disposition: inline`, `Content-Security-Policy: default-src 'none'; sandbox` and
  `Cross-Origin-Resource-Policy: cross-origin`, cached as immutable. 300 a minute per address (429
  `rate_limited`), 404 `not_found` for an unknown id. CORS is unchanged (the site origins): the overlays
  are pages on vexoul.net, and `<img>`/`<audio>` need no CORS.
- **Likes and comments** (`/v2` only) belong to a `site` and an `item`, both named by the site (`cats`, `42`); this
  service doesn't know which items exist. Only a site that some client in `auth_clients` has as its
  `social_site` has any; another is 404. An item matches `^[A-Za-z0-9_.:-]{1,100}$`.

  | Endpoint | For | What |
  |---|---|---|
  | `GET /v2/social/{site}/{item}` | anyone | `{likes, liked, comments}` |
  | `GET /v2/likes/{site}[?limit=&cursor=]` | anyone | what the caller liked there: `{items: [{item, created_at}], next_cursor}` |
  | `PUT` / `DELETE /v2/likes/{site}/{item}` | anyone | like, unlike; answers `{likes, liked}` |
  | `GET /v2/comments/{site}/{item}[?limit=&cursor=]` | anyone | newest first: `{id, item, user, body, created_at, likes, liked, can_delete}` |
  | `GET /v2/comments/{site}[?limit=&cursor=]` | anyone | the same, for the whole site |
  | `POST /v2/comments/{site}/{item}` | signed in, 403 `comments_blocked` for someone the site blocked | `{body}`, plain text, 1 to 500 characters, 5 a minute |
  | `DELETE /v2/comments/{id}` | signed in | the author's own, or any for a moderator (`AUTH_MODERATOR_IDS`) |
  | `PUT` / `DELETE /v2/comments/{id}/like` | anyone | like, unlike a comment; answers `{likes, liked}` |
  | `GET /v2/social/{site}[?limit=&cursor=]` | the site's backend | `{items: [{item, likes, comments}], next_cursor}` for every item with any |
  | `DELETE /v2/social/{site}/{item}` | the site's backend | the item is gone: drops its likes and comments |
  | `DELETE /v2/social/{site}/comments/{id}` | the site's backend | removed by a moderator of the site; answers `{item}` |

  **Likes need no account.** The first one gives the browser a random id in an HttpOnly cookie, of which only a
  hash is stored. Signing in moves that browser's likes to the user, counted once, and removes the cookie.
  Clearing cookies allows another like, so the number isn't exact; an address may make 30 likes a minute without
  an account, and start 30 new browsers an hour. With no session there is no CSRF token, so a like must come
  from a page on one of the site origins (403 `origin_not_allowed` otherwise).
- **Permissions** (`/v2` only): who may do what on every backend, by Twitch id, kept here so one page can show and
  change all of it. A backend still decides for itself what each permission allows. Its admins come from its own
  settings: it reports them, and nothing here changes them.

  | Endpoint | For | What |
  |---|---|---|
  | `PUT /v2/service` | a backend, at every start | `{permissions: [{id, label}], admins: [twitch id], people?}`. `people`, `[{id, login, permissions}]`, is what it kept itself before; it counts the first time only |
  | `GET /v2/service/people` | a backend | `{items: [{id, login, display_name, permissions, comment}]}`: everyone who may do more than others there, or may not comment. 404 before its first `PUT /v2/service` |
  | `PUT /v2/service/people/{twitch id}` | a backend | `{login, permissions?, comment, by}`, a change made there by `by`. Without `permissions` those stay as they are |
  | `GET /v2/permissions` | `AUTH_ADMIN_IDS`, from `AUTH_HOME_URL`'s origin only | every service with its permissions, admins and people |
  | `PUT /v2/permissions/{service}/{twitch id}` | the same | `{login, permissions, comment}`; all of it is set at once. 403 `is_admin` for one of the service's admins |
  | `GET /v2/permissions/log[?limit=&cursor=]` | the same | every change, newest first: `{id, at, by, person, service, before, after}` |

  `/v2/me` has `admin`, for showing the link to the page.
- **Writes** send the session's `csrf` as `X-CSRF-Token`.
- **Errors** are `application/problem+json`: `{type, title, status, code, detail?, request_id}`. `code`
  is the same stable code `/v1` sends as `error` (`signed_out`, `csrf`, `scope_missing`, ...). A body
  or query that doesn't validate is 422 `invalid` with `errors: [{loc, msg, type}]`. A cursor this
  service didn't issue is 400 `bad_cursor`.
- **Backends:** `POST /v2/token` → `{user, sid, expires_at}`, `GET /v2/sessions/{sid}` →
  `{active, user?, expires_at?}`, and `GET /v2/users/{id}/moderated-channels` → `{items, next_cursor}`.
- Every response, on either version, carries `X-Request-ID` (kept from the request when it is sane).

`/login`, `/authorize`, `/callback`, `/healthz` and `/readyz` have no version and stay as they are.

Interactive docs are at `/docs` and the OpenAPI spec at `/openapi.json`. Errors are
`{"error": "<code>"}`; a refused input (`invalid_request`, `invalid_progress`) also carries
`"field"` (which input) and `"message"` (why), never its value. A failure a person sees in the browser
(bad return address, an expired sign-in) is a small page with a link back to the site that started it (`AUTH_HOME_URL`, default https://vexoul.net, when it can't tell which).

### Which endpoint do I call?

| I want to… | Call | Signed in | Signed out |
|---|---|---|---|
| Sign a person in (a site) | navigate to `GET /login?return=<site URL>` | back at `return`, cookie set | Twitch, then back at `return`; failure: `?auth_error=denied\|expired\|twitch` on `return` |
| Sign a person in (a backend) | navigate to `GET /authorize?client_id&redirect_uri&state` | 302 to `redirect_uri?code&state` | Twitch first, then the same; failure: `?error&state` |
| Get a code without a redirect | `POST /v1/codes {client_id}` + CSRF | `200 {code}` | `401 signed_out` |
| Check the session (a site) | `GET /v1/me` | `200` user + `csrf` + `expiresAt` | `401 {"error":"signed_out"}` |
| Check the session (a backend) | `GET /v1/sessions/{sid}` (Basic) | `200 {active: true, user, expiresAt}` | `200 {active: false}` |
| Sign out | `POST /v1/logout[?everywhere=1]` + CSRF | `204` | `204` |
| Read progress | `GET /v1/progress`, `GET /v1/progress/{vodId}` | `200 {items}` / the entry (`404 not_found`) | `401 signed_out` |
| Write progress | `PUT /v1/progress/{vodId}`, `POST /v1/progress/merge` + CSRF | `200` the saved entry / `{items}` | `401 signed_out` |

### Forget me: what goes and what stays

`DELETE /v1/me` (the "Forget me" button on vexoul.net/account) does this, in order:

1. Asks Twitch to revoke the stored access and refresh tokens. If Twitch fails, or the tokens can't be
   decrypted, the rest still happens; the outcome is in the audit row (`revoke: ok | none | failed |
   undecryptable`) and the logs.
2. Rewrites the user's audit rows: their Twitch id becomes one random `anon-<hex>` code (so the rows still
   read as one actor), the IP address is removed, and so is the login from the details.
3. Deletes the user. That takes their Twitch tokens, every session (on every device), one-time codes,
   watch progress, presets, files, likes and comments with it.

The backends find out through `GET /v1/sessions/{sid}`, which now answers `200 {"active": false}`: the VOD archive's admin
drops its session at its next check (at most a minute later); the bot's admin checks the same way.

**Not deleted**, because nothing ties it to the user: likes a browser made while signed out and never claimed by
signing in. Nor is a site's block on their commenting, a Twitch id and the site's name: deleting it would lift the block.

**Not deleted**, because it isn't this service's data:

- anything doomtp-bot keeps: chat logs, its channel and command data, and its own Twitch tokens (the
  bot's account, not the user's);
- the VOD archive's and the bot's own audit logs, which name admins by Twitch id;
- the service's stdout logs, which keep sign-in lines (login and Twitch id) for as long as the host's
  log retention does.

Signing in again afterwards makes a new, empty account.

## Running it

Copy `.env.example` to `.env` and `secrets.example/` to `secrets/`, and fill both in (a Twitch application
whose redirect URL is `<AUTH_PUBLIC_URL>/callback`). With compose, the secrets reach the containers as files
in `/run/secrets`; `secrets.example/README.md` lists them and the owner each needs. Without compose, set them
as variables in `.env` instead (`AUTH_TOKEN_KEY` and so on), or point `AUTH_SECRETS_DIR` at the directory:

```sh
uv sync --extra dev
uv run vex-auth db upgrade   # before every start: migrations are their own step
uv run vex-auth serve
```

`serve` refuses to start on a database behind the code. The container image (`ghcr.io/vexouluna/vex-auth`)
has the same entry point: run `db upgrade` as a one-shot before the service.

## Developing

Tests run against a real Postgres (`TEST_DATABASE_URL`, default `postgresql://postgres:postgres@127.0.0.1:55432/postgres`);
they create and drop their own database, and check that every migration downgrades.

```sh
docker run -d --name vex-auth-pg -e POSTGRES_PASSWORD=postgres -p 55432:5432 postgres:17-alpine
uv run pytest
uv run ruff check . && uv run ruff format --check . && uv run mypy
```

A new migration: there is no alembic.ini (the URL comes from the environment), so copy the newest revision in
`src/vex_auth/migrations/versions/`, give it the next number, and write both `upgrade` and `downgrade`.

Branches follow [CONTRIBUTING.md](CONTRIBUTING.md): `main` is merge-only.
