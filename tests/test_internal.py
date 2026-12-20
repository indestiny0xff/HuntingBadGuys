"""Public and Internal: one page each, with a scans view and a files view."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app.config import settings

_INVITE = "test-invite-code"
SCRIPT = b"var u = 'http://gate.example.test/collect.php';\n"


@pytest.fixture
async def client(monkeypatch):
    from app.main import app

    monkeypatch.setattr(settings, "invite_code", _INVITE)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _login(client, username):
    client.cookies.clear()
    await client.post(
        "/auth/register",
        json={"username": username, "password": "password123", "invite_code": _INVITE},
    )
    r = await client.post("/auth/login", json={"username": username, "password": "password123"})
    assert r.status_code == 200


async def _upload(client, name, **form):
    r = await client.post("/files/upload", files={"file": (name, SCRIPT)}, data=form)
    assert r.status_code == 200, r.text
    return r.json()


async def _names(client, url="/feed/files/list") -> dict[str, dict]:
    r = await client.get(url)
    assert r.status_code == 200, r.text
    return {f["name"]: f for f in r.json()["files"]}


async def test_public_is_one_page_with_two_views(client):
    scans = await client.get("/public")
    files = await client.get("/public?view=files")
    assert scans.status_code == files.status_code == 200
    assert 'id="vswitch"' in scans.text and 'id="vswitch"' in files.text
    assert "/public/query" in scans.text and "const API=INTERNAL?" in files.text
    assert (await client.get("/?view=files")).text == files.text
    # The former address of the files view still leads there.
    r = await client.get("/public/files", follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == "/public?view=files"
    # One menu entry per page, on every page.
    for path in ("/public", "/public?view=files", "/blog", "/features"):
        text = (await client.get(path)).text
        assert 'href="/internal"' in text and 'href="/public"' in text, path
        assert "Team scan" not in text and "Public scan<" not in text, path


async def test_internal_needs_a_session(client):
    for path in (
        "/internal",
        "/internal?view=files",
        "/internal/files/view?result_id=a&path=%2Fb",
        "/feed/r/abc",
    ):
        r = await client.get(path, follow_redirects=False)
        assert r.status_code == 303, path
        assert r.headers["location"].startswith("/login?next=%2F"), path
        assert "<html" not in r.text.lower()
    assert (await client.get("/feed/files/list")).status_code == 401
    assert (await client.post("/feed/files/query", json={"query": "size > 0"})).status_code == 401
    r = await client.get("/feed/files/entry", params={"result_id": "a", "path": "/b"})
    assert r.status_code == 401
    r = await client.get("/intel", follow_redirects=False)
    assert r.status_code == 308 and r.headers["location"] == "/internal"

    await _login(client, "in_page")
    scans = await client.get("/internal")
    files = await client.get("/internal?view=files")
    assert scans.status_code == files.status_code == 200
    assert "/feed/query" in scans.text and 'href="/internal?view=files"' in scans.text
    assert "const INTERNAL=location.pathname.startsWith('/internal')" in files.text
    assert (await client.get("/internal/files/view?result_id=a&path=%2Fb")).status_code == 200


async def test_internal_files_lists_private_files_of_their_owner_only(client):
    await _login(client, "in_owner")
    private = await _upload(client, "in-private.js")
    await _upload(client, "in-shared.js", public="1")
    mine = await _names(client)
    assert mine["in-private.js"]["visibility"] == "private"
    assert mine["in-shared.js"]["visibility"] == "public"
    assert mine["in-private.js"]["import_id"] == private["import_id"]
    assert mine["in-private.js"]["source"] == "import"

    q = {"result_id": private["_id"], "path": "/in-private.js"}
    full = await client.get("/feed/files/entry", params=q)
    assert full.status_code == 200 and full.json()["visibility"] == "private"
    r = await client.post("/feed/files/query", json={"query": 'visibility == "private"'})
    hit = {f["name"] for f in r.json()}
    assert "in-private.js" in hit and "in-shared.js" not in hit
    assert (await client.post("/feed/files/query", json={"query": "(("})).status_code == 400

    # Imported files are in the files view, not among the scans.
    r = await client.get("/feed/results?fields=list")
    assert all(x.get("kind") != "file" for x in r.json()["results"])
    assert r.json()["total"] == len(r.json()["results"])

    # The public page still says nothing of the private one, and no visibility.
    client.cookies.clear()
    public = await _names(client, "/public/files/list")
    assert "in-private.js" not in public and "in-shared.js" in public
    assert "visibility" not in public["in-shared.js"] and "import_id" not in public["in-shared.js"]

    # Someone else: the shared file only (an instance without teams).
    await _login(client, "in_other")
    theirs = await _names(client)
    assert "in-private.js" not in theirs and "in-shared.js" in theirs
    assert (await client.get("/feed/files/entry", params=q)).status_code == 404
    r = await client.post("/feed/files/query", json={"query": 'name == "in-private.js"'})
    assert r.json() == []


async def test_read_only_key_may_query_internal_files(client):
    await _login(client, "in_key")
    await _upload(client, "in-key.js")
    r = await client.post("/auth/api-keys", json={"name": "ro", "scope": "read"})
    assert r.status_code in (200, 201), r.text
    token = r.json().get("token") or r.json().get("key")
    client.cookies.clear()
    head = {"Authorization": f"Bearer {token}"}
    r = await client.post("/api/v1/feed/files/query", json={"query": "size > 0"}, headers=head)
    assert r.status_code == 200 and any(f["name"] == "in-key.js" for f in r.json())
    r = await client.get("/api/v1/feed/files/list", headers=head)
    assert r.status_code == 200
