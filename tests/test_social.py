"""Likes (with and without an account) and comments."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncEngine

from tests.conftest import ALICE, BOB, MODERATOR, SITE, Harness
from vex_auth.app import COMMENT_MAX, CSRF_HEADER_V2
from vex_auth.db import comment_likes, comments, likes
from vex_auth.twitch import Profile

GALLERY = httpx.BasicAuth("gallery", "gallery-secret")
ORIGIN = {"Origin": SITE}
LIKE = "/v2/likes/cats/1"
ITEM = "/v2/social/cats/1"
COMMENTS = "/v2/comments/cats/1"


async def signed_in(h: Harness, profile: Profile = ALICE) -> dict[str, str]:
    await h.sign_in(profile)
    return {**ORIGIN, CSRF_HEADER_V2: (await h.http.get("/v2/me")).json()["csrf"]}


def code(resp: httpx.Response) -> tuple[int, str]:
    return resp.status_code, resp.json()["code"]


async def rows(engine: AsyncEngine, table: Any) -> int:
    async with engine.connect() as conn:
        return int(await conn.scalar(select(func.count()).select_from(table)) or 0)


async def test_like_without_an_account(h: Harness) -> None:
    assert (await h.http.get(ITEM)).json() == {"likes": 0, "liked": False, "comments": 0}
    first = await h.http.put(LIKE, headers=ORIGIN)
    assert (first.status_code, first.json()) == (200, {"likes": 1, "liked": True})
    cookie = first.headers["set-cookie"]
    assert "HttpOnly" in cookie and "samesite=lax" in cookie.lower()
    again = await h.http.put(LIKE, headers=ORIGIN)
    assert again.json() == {"likes": 1, "liked": True}
    assert "set-cookie" not in again.headers

    other = h.another_browser()
    assert (await other.http.get(ITEM)).json() == {"likes": 1, "liked": False, "comments": 0}
    assert (await other.http.delete(LIKE, headers=ORIGIN)).json() == {"likes": 1, "liked": False}  # not theirs
    assert (await other.http.put(LIKE, headers=ORIGIN)).json()["likes"] == 2
    assert [i["item"] for i in (await h.http.get("/v2/likes/cats")).json()["items"]] == ["1"]
    assert (await h.http.delete(LIKE, headers=ORIGIN)).json() == {"likes": 1, "liked": False}


async def test_signing_in_claims_the_browsers_likes_once(h: Harness, engine: AsyncEngine) -> None:
    hd = await signed_in(h)
    comment = (await h.http.post(COMMENTS, headers=hd, json={"body": "hi"})).json()["id"]
    await h.http.put(LIKE, headers=hd)  # item 1: liked with the account and, below, without it
    other = h.another_browser()
    for path in (LIKE, "/v2/likes/cats/2", f"/v2/comments/{comment}/like"):
        assert (await other.http.put(path, headers=ORIGIN)).json()["liked"] is True
    assert (await h.http.get(ITEM)).json()["likes"] == 2

    back = await other.sign_in()
    assert "vxa_visitor" not in other.http.cookies, back.headers
    assert (await other.http.get(ITEM)).json() == {"likes": 1, "liked": True, "comments": 1}
    assert {i["item"] for i in (await h.http.get("/v2/likes/cats")).json()["items"]} == {"1", "2"}
    seen = (await h.http.get(COMMENTS)).json()["items"][0]
    assert (seen["likes"], seen["liked"]) == (1, True)
    assert (await rows(engine, likes), await rows(engine, comment_likes)) == (2, 1)


async def test_a_made_up_visitor_cookie_is_not_believed(h: Harness) -> None:
    h.http.cookies.set("vxa_visitor", "someone-else")
    for i in range(30):  # each would be a free like if the value were taken as it came
        h.http.cookies.clear()
        h.http.cookies.set("vxa_visitor", f"made-up-{i}")
        assert (await h.http.put(LIKE, headers=ORIGIN)).status_code == 200
    h.http.cookies.clear()
    assert code(await h.http.put(LIKE, headers=ORIGIN)) == (429, "rate_limited")


async def test_like_guards(h: Harness) -> None:
    assert code(await h.http.put(LIKE)) == (403, "origin_not_allowed")
    assert code(await h.http.put(LIKE, headers={"Origin": "http://evil.test"})) == (403, "origin_not_allowed")
    assert code(await h.http.put("/v2/likes/dogs/1", headers=ORIGIN)) == (404, "not_found")
    assert code(await h.http.put("/v2/likes/cats/a b", headers=ORIGIN)) == (422, "invalid")
    assert code(await h.http.put("/v2/comments/99/like", headers=ORIGIN)) == (404, "not_found")
    await signed_in(h)
    assert code(await h.http.put(LIKE, headers=ORIGIN)) == (403, "csrf")  # a session needs its token


async def test_comments(h: Harness) -> None:
    hd = await signed_in(h)
    made = await h.http.post(
        COMMENTS, headers=hd, json={"body": "  good cat \r\n\n\n\n\u202e\u0007\U0001f408\u200d\u2b1b "}
    )
    assert made.status_code == 201
    assert made.json() == {
        "id": made.json()["id"],
        "item": "1",
        "user": {
            "id": ALICE.id,
            "login": "alice",
            "display_name": "Alice",
            "avatar": ALICE.avatar,
            "color": ALICE.color,
        },
        "body": "good cat \n\n\U0001f408\u200d\u2b1b",  # the black cat keeps its joiner
        "created_at": "2026-09-29T12:00:00Z",
        "likes": 0,
        "liked": False,
        "can_delete": True,
    }
    await h.http.post(COMMENTS, headers=hd, json={"body": "second"})
    await h.http.post("/v2/comments/cats/2", headers=hd, json={"body": "elsewhere"})

    other = h.another_browser()  # signed out
    page = (await other.http.get(COMMENTS, params={"limit": 1})).json()
    assert [c["body"] for c in page["items"]] == ["second"]
    assert page["items"][0]["can_delete"] is False
    page = (await other.http.get(COMMENTS, params={"limit": 1, "cursor": page["next_cursor"]})).json()
    assert [c["id"] for c in page["items"]] == [made.json()["id"]]
    assert page["next_cursor"] is None
    assert code(await other.http.post(COMMENTS, headers=ORIGIN, json={"body": "x"})) == (401, "signed_out")


@pytest.mark.parametrize("body", ["", " \n ", "\u200b\u200d", "x" * (COMMENT_MAX + 1)])
async def test_comment_refused(h: Harness, body: str) -> None:
    hd = await signed_in(h)
    assert code(await h.http.post(COMMENTS, headers=hd, json={"body": body})) == (422, "invalid")


async def test_comment_with_a_lone_surrogate_is_refused(h: Harness) -> None:
    hd = {**await signed_in(h), "Content-Type": "application/json"}
    assert code(await h.http.post(COMMENTS, headers=hd, content=b'{"body": "\\ud800"}')) == (422, "invalid")


async def test_comment_limit(h: Harness) -> None:
    hd = await signed_in(h)
    got = [(await h.http.post(COMMENTS, headers=hd, json={"body": "x"})).status_code for _ in range(6)]
    assert got == [201] * 5 + [429]


async def test_deleting_comments(h: Harness, engine: AsyncEngine) -> None:
    hd = await signed_in(h)
    ids = [(await h.http.post(COMMENTS, headers=hd, json={"body": b})).json()["id"] for b in "ab"]
    await h.http.put(f"/v2/comments/{ids[0]}/like", headers=hd)
    bob, mod = h.another_browser(), h.another_browser()
    bob_hd, mod_hd = await signed_in(bob, BOB), await signed_in(mod, MODERATOR)
    assert code(await bob.http.delete(f"/v2/comments/{ids[0]}", headers=bob_hd)) == (403, "forbidden")
    assert (await mod.http.get(COMMENTS)).json()["items"][0]["can_delete"] is True
    assert (await mod.http.delete(f"/v2/comments/{ids[0]}", headers=mod_hd)).status_code == 204
    assert (await h.http.delete(f"/v2/comments/{ids[1]}", headers=hd)).status_code == 204
    assert code(await h.http.delete(f"/v2/comments/{ids[1]}", headers=hd)) == (404, "not_found")
    assert await rows(engine, comment_likes) == 0


async def test_forget_me_takes_likes_and_comments(h: Harness, engine: AsyncEngine) -> None:
    hd = await signed_in(h)
    mine = (await h.http.post(COMMENTS, headers=hd, json={"body": "mine"})).json()["id"]
    await h.http.put(LIKE, headers=hd)
    bob = h.another_browser()
    bob_hd = await signed_in(bob, BOB)
    theirs = (await bob.http.post(COMMENTS, headers=bob_hd, json={"body": "theirs"})).json()["id"]
    await bob.http.put(f"/v2/comments/{mine}/like", headers=bob_hd)
    await h.http.put(f"/v2/comments/{theirs}/like", headers=hd)
    assert (await h.http.request("DELETE", "/v2/me", headers=hd, json={"confirm": "alice"})).status_code == 204
    assert [c["body"] for c in (await bob.http.get(COMMENTS)).json()["items"]] == ["theirs"]
    assert (await rows(engine, likes), await rows(engine, comment_likes), await rows(engine, comments)) == (0, 0, 1)


async def test_the_sites_backend_reads_counts_and_clears(h: Harness) -> None:
    hd = await signed_in(h)
    for path in (LIKE, "/v2/likes/cats/2"):
        await h.http.put(path, headers=hd)
    await h.http.post(COMMENTS, headers=hd, json={"body": "x"})
    await h.http.post("/v2/comments/cats/3", headers=hd, json={"body": "x"})
    items, cursor = [], None
    while True:
        params = {"limit": "2", **({"cursor": cursor} if cursor else {})}
        page = (await h.http.get("/v2/social/cats", auth=GALLERY, params=params)).json()
        items += page["items"]
        if not (cursor := page["next_cursor"]):
            break
    assert items == [
        {"item": "1", "likes": 1, "comments": 1},
        {"item": "2", "likes": 1, "comments": 0},
        {"item": "3", "likes": 0, "comments": 1},
    ]
    assert (await h.http.delete(ITEM, auth=GALLERY)).status_code == 204
    assert (await h.http.get(ITEM)).json() == {"likes": 0, "liked": False, "comments": 0}
    assert code(await h.http.get("/v2/social/cats")) == (401, "invalid_client")
    for method in ("GET", "DELETE"):
        path = "/v2/social/cats" if method == "GET" else ITEM
        assert code(await h.http.request(method, path, auth=("dtp", "dtp-secret"))) == (403, "site_not_allowed")


async def test_bad_cursor(h: Harness) -> None:
    assert code(await h.http.get(COMMENTS, params={"cursor": "nonsense"})) == (400, "bad_cursor")
    huge = "WzEwMDAwMDAwMDAwMDAwMDAwMDAwMDAsIiJd"  # [10^22, ""]: past what the column holds
    assert code(await h.http.get(COMMENTS, params={"cursor": huge})) == (400, "bad_cursor")


async def test_the_site_moderates(h: Harness) -> None:
    hd = await signed_in(h)
    first = (await h.http.post(COMMENTS, headers=hd, json={"body": "one"})).json()["id"]
    await h.http.post("/v2/comments/cats/2", headers=hd, json={"body": "two"})
    seen = (await h.http.get("/v2/comments/cats")).json()["items"]
    assert [(c["item"], c["body"]) for c in seen] == [("2", "two"), ("1", "one")]

    block, comment = f"/v2/social/cats/blocks/{ALICE.id}", f"/v2/social/cats/comments/{first}"
    for method, path in (("PUT", block), ("DELETE", block), ("DELETE", comment)):
        assert code(await h.http.request(method, path, headers=hd)) == (401, "invalid_client")  # only the backend
        other_site = path.replace("cats", "dogs")
        assert code(await h.http.request(method, other_site, auth=GALLERY)) == (403, "site_not_allowed")

    gone = await h.http.delete(comment, auth=GALLERY)
    assert (gone.status_code, gone.json()) == (200, {"item": "1"})
    assert code(await h.http.delete(comment, auth=GALLERY)) == (404, "not_found")

    for _ in range(2):
        assert (await h.http.put(block, auth=GALLERY)).status_code == 204
    assert code(await h.http.post(COMMENTS, headers=hd, json={"body": "x"})) == (403, "comments_blocked")
    assert (await h.http.delete(block, auth=GALLERY)).status_code == 204
    assert (await h.http.post(COMMENTS, headers=hd, json={"body": "x"})).status_code == 201
