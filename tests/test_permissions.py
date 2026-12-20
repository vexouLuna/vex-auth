"""Who may do what on each service: what a backend reports and reads, and the page that changes it."""

from __future__ import annotations

from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncEngine

from tests.conftest import ALICE, BOB, MODERATOR, SITE, Harness
from vex_auth.app import CSRF_HEADER_V2
from vex_auth.db import audit

GALLERY, DTP = ("gallery", "gallery-secret"), ("dtp", "dtp-secret")
ORIGIN = {"Origin": SITE}
UPLOAD, MODERATE = {"id": "upload", "label": "Add pictures"}, {"id": "moderate", "label": "Moderate comments"}
REPORT: dict[str, Any] = {"permissions": [UPLOAD, MODERATE], "admins": [MODERATOR.id]}
BOB_PAGE = f"/v2/permissions/gallery/{BOB.id}"
BOB_SERVICE = f"/v2/service/people/{BOB.id}"


def code(resp: Any) -> tuple[int, str]:
    return resp.status_code, resp.json()["code"]


async def signed_in(h: Harness, who: Any = MODERATOR) -> dict[str, str]:
    await h.sign_in(who)
    return {**ORIGIN, CSRF_HEADER_V2: (await h.http.get("/v2/me")).json()["csrf"]}


async def people(h: Harness) -> list[dict[str, Any]]:
    got = await h.http.get("/v2/service/people", auth=GALLERY)
    assert got.status_code == 200, got.text
    return list(got.json()["items"])


async def test_a_service_reports_itself(h: Harness) -> None:
    assert code(await h.http.get("/v2/service/people", auth=GALLERY)) == (404, "not_found")  # not reported yet
    seed = {"id": BOB.id, "login": "Bob", "permissions": ["upload"]}
    assert (await h.http.put("/v2/service", auth=GALLERY, json={**REPORT, "people": [seed]})).status_code == 204
    bob = {"id": BOB.id, "login": "bob", "display_name": None, "permissions": ["upload"], "comment": True}
    assert await people(h) == [bob]
    # Again, as at every start: what it kept before no longer counts, and a permission it dropped is gone.
    again = {"permissions": [MODERATE], "admins": [], "people": [{**seed, "id": "9"}]}
    assert (await h.http.put("/v2/service", auth=GALLERY, json=again)).status_code == 204
    assert await people(h) == [{**bob, "permissions": []}]
    assert code(await h.http.put("/v2/service", json=REPORT)) == (401, "invalid_client")


async def test_the_page(h: Harness) -> None:
    await h.http.put("/v2/service", auth=GALLERY, json=REPORT)
    await h.http.put("/v2/service", auth=DTP, json={"permissions": [], "admins": ["7"]})
    hd = await signed_in(h)
    assert (await h.http.get("/v2/me")).json()["admin"] is True
    body = {"login": "bob", "permissions": ["upload"], "comment": False}
    assert (await h.http.put(BOB_PAGE, headers=hd, json=body)).status_code == 204
    assert (await h.http.put(BOB_PAGE, headers=hd, json=body)).status_code == 204  # changes nothing

    luna = {"id": "300", "login": "luna", "display_name": "Luna"}
    bob = {"id": BOB.id, "login": "bob", "display_name": None, "permissions": ["upload"], "comment": False}
    assert (await h.http.get("/v2/permissions", headers=ORIGIN)).json() == {
        "page_admins": [luna],
        "comment_moderators": [luna],
        "services": [
            {
                "id": "dtp",
                "permissions": [],
                "comments": False,
                "admins": [{"id": "7", "login": None, "display_name": None}],
                "people": [],
            },
            {"id": "gallery", "permissions": [UPLOAD, MODERATE], "comments": True, "admins": [luna], "people": [bob]},
        ],
    }
    assert await people(h) == [bob]

    other = h.another_browser()
    theirs = await signed_in(other, BOB)
    said = await other.http.post("/v2/comments/cats/1", headers=theirs, json={"body": "x"})
    assert code(said) == (403, "comments_blocked")
    # As anyone: off the list, and they can comment again.
    assert (await h.http.put(BOB_PAGE, headers=hd, json={"login": "bob", "permissions": []})).status_code == 204
    assert await people(h) == []
    said = await other.http.post("/v2/comments/cats/1", headers=theirs, json={"body": "x"})
    assert said.status_code == 201

    first = (await h.http.get("/v2/permissions/log?limit=1", headers=ORIGIN)).json()
    second = (await h.http.get(f"/v2/permissions/log?cursor={first['next_cursor']}", headers=ORIGIN)).json()
    anyone, given = {"permissions": [], "comment": True}, {"permissions": ["upload"], "comment": False}
    assert [(c["before"], c["after"]) for c in first["items"] + second["items"]] == [(given, anyone), (anyone, given)]
    change = first["items"][0]
    assert (change["by"]["login"], change["person"]["display_name"], change["service"]) == ("luna", "Bob", "gallery")
    assert second["next_cursor"] is None


async def test_who_gets_in(h: Harness) -> None:
    await h.http.put("/v2/service", auth=GALLERY, json=REPORT)
    body = {"login": "bob", "permissions": ["upload"]}
    pages = [("GET", "/v2/permissions"), ("GET", "/v2/permissions/log"), ("PUT", BOB_PAGE)]
    for method, path in pages:
        assert code(await h.http.request(method, path, headers=ORIGIN, json=body)) == (401, "signed_out")
    other = h.another_browser()
    theirs = await signed_in(other, ALICE)
    assert (await other.http.get("/v2/me")).json()["admin"] is False
    hd = await signed_in(h)
    for method, path in pages:
        assert code(await other.http.request(method, path, headers=theirs, json=body)) == (403, "forbidden")
        for origin in ({"Origin": "http://other-site.test"}, {"Origin": ""}):  # another of our sites, or none
            refused = await h.http.request(method, path, headers={**hd, **origin}, json=body)
            assert code(refused) == (403, "origin_not_allowed")
    assert code(await h.http.put(BOB_PAGE, headers=ORIGIN, json=body)) == (403, "csrf")
    assert await people(h) == []


async def test_what_cannot_be_changed(h: Harness) -> None:
    await h.http.put("/v2/service", auth=GALLERY, json=REPORT)
    await h.http.put("/v2/service", auth=DTP, json=REPORT)
    hd = await signed_in(h)
    body = {"login": "x", "permissions": ["upload"]}
    for path, sent, want in (
        ("/v2/permissions/gallery/300", body, (403, "is_admin")),
        ("/v2/permissions/vods-admin/5", body, (404, "not_found")),
        ("/v2/permissions/gallery/5", {**body, "permissions": ["owner"]}, (422, "unknown_permission")),
        ("/v2/permissions/gallery/abc", body, (422, "invalid")),
        ("/v2/permissions/dtp/5", {**body, "comment": False}, (422, "no_comments_here")),
    ):
        assert code(await h.http.put(path, headers=hd, json=sent)) == want
    own = await h.http.put("/v2/service/people/300", auth=GALLERY, json={"login": "x", "comment": False, "by": "1"})
    assert code(own) == (403, "is_admin")


async def test_a_service_changes_its_own(h: Harness) -> None:
    await h.http.put("/v2/service", auth=GALLERY, json=REPORT)
    await h.http.put("/v2/service", auth=DTP, json=REPORT)
    body = {"login": "bob", "permissions": ["upload"], "by": "300"}
    assert (await h.http.put(BOB_SERVICE, auth=GALLERY, json=body)).status_code == 204
    # A moderator's change says nothing about the permissions, so they stay as they are.
    blocked = {"login": "bob", "comment": False, "by": None}
    assert (await h.http.put(BOB_SERVICE, auth=GALLERY, json=blocked)).status_code == 204
    assert [(p["permissions"], p["comment"]) for p in await people(h)] == [(["upload"], False)]
    assert (await h.http.get("/v2/service/people", auth=DTP)).json() == {"items": []}  # only on its own service
    assert code(await h.http.put(BOB_SERVICE, json=body)) == (401, "invalid_client")


async def test_forget_me(h: Harness, engine: AsyncEngine) -> None:
    """Their permissions go and the log loses who they were; a block stays."""
    await h.http.put("/v2/service", auth=GALLERY, json=REPORT)
    body = {"login": "bob", "permissions": ["upload"], "comment": False, "by": "300"}
    await h.http.put(BOB_SERVICE, auth=GALLERY, json=body)
    hd = await signed_in(h, BOB)
    assert (await h.http.request("DELETE", "/v2/me", headers=hd, json={"confirm": "bob"})).status_code == 204
    assert await people(h) == [{"id": BOB.id, "login": None, "display_name": None, "permissions": [], "comment": False}]
    async with engine.connect() as conn:
        detail = await conn.scalar(select(audit.c.detail).where(audit.c.event == "permission.changed"))
    assert detail is not None
    assert detail["person"].startswith("anon-") and "login" not in detail
