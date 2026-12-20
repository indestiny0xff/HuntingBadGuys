"""Public files: files of public scans and shared imports, and nothing else."""

from __future__ import annotations

import pytest
from httpx import ASGITransport, AsyncClient

from app import state
from app.config import settings
from app.query.engine import filter_results

_INVITE = "test-invite-code"
SCRIPT = b"var u = 'http://gate.example.test/collect.php';\n"


@pytest.fixture
async def client(monkeypatch):
    from app.main import app

    monkeypatch.setattr(settings, "invite_code", _INVITE)
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _login(client, username):
    await client.post(
        "/auth/register",
        json={"username": username, "password": "password123", "invite_code": _INVITE},
    )
    r = await client.post("/auth/login", json={"username": username, "password": "password123"})
    assert r.status_code == 200


async def _upload(client, name, data=SCRIPT, **form):
    r = await client.post("/files/upload", files={"file": (name, data)}, data=form)
    assert r.status_code == 200, r.text
    return r.json()


async def _public(client) -> list[str]:
    client.cookies.clear()
    return sorted(f["name"] for f in (await client.get("/public/files/list")).json()["files"])


async def test_an_import_is_private_until_shared(client):
    await _login(client, "pf_owner")
    j = await _upload(client, "pf-private.js")
    cookies = dict(client.cookies)
    assert "pf-private.js" not in await _public(client)
    q = {"result_id": j["_id"], "path": "/pf-private.js"}
    assert (await client.get("/public/files/entry", params=q)).status_code == 404
    assert (await client.get(f"/public/results/{j['_id']}")).status_code == 404
    # Sharing needs the owner.
    r = await client.post(f"/files/{j['import_id']}/share", json={"public": True})
    assert r.status_code == 401
    client.cookies.update(cookies)
    r = await client.post(f"/files/{j['import_id']}/share", json={"public": True})
    assert r.status_code == 200 and r.json()["public"] is True
    mine = (await client.get("/files/list")).json()
    assert next(i for i in mine if i["import_id"] == j["import_id"])["public"] is True
    assert "pf-private.js" in await _public(client)
    full = (await client.get("/public/files/entry", params=q)).json()
    assert full["name"] == "pf-private.js" and full["source"] == "import"
    assert "gate.example.test" in (full.get("content") or "")
    # Nothing internal, and never the file itself.
    assert not {"_raw", "uploaded", "shared", "import_id"} & set(full)
    client.cookies.update(cookies)
    r = await client.post(f"/files/{j['import_id']}/share", json={"public": False})
    assert r.json()["public"] is False
    assert "pf-private.js" not in await _public(client)
    assert (await client.get("/public/files/entry", params=q)).status_code == 404


async def test_shared_at_import_and_kept_off_the_scan_page(client):
    await _login(client, "pf_owner2")
    j = await _upload(client, "pf-shared.js", public="true")
    assert "pf-shared.js" in await _public(client)
    scans = (await client.get("/public/results", params={"fields": "list"})).json()["results"]
    assert j["_id"] not in {r["_id"] for r in scans}
    hits = (await client.post("/public/query", json={"query": "efa exists"})).json()
    assert j["_id"] not in {r["_id"] for r in hits}


async def test_a_private_import_inside_a_public_scan_stays_hidden(client):
    await _login(client, "pf_owner3")
    me = (await client.get("/auth/me")).json()
    rid = "pf-scan-1"
    state._stores.setdefault(me["id"], {})[rid] = {
        "_id": rid,
        "kind": "domain",
        "target": "pf-example.test",
        "scanned_at": "2026-12-01T00:00:00+00:00",
        "is_private": False,
        "efa": [{"path": "/site.js", "file_type": "text", "sha256": "c" * 64, "_lean": True}],
    }
    j = await _upload(client, "pf-attached.js", domain="pf-example.test")
    assert j["attached"] is True and j["_id"] == rid
    cookies = dict(client.cookies)
    names = await _public(client)
    assert "site.js" in names and "pf-attached.js" not in names
    seen = (await client.get(f"/public/results/{rid}")).json()
    assert [e["path"] for e in seen["efa"]] == ["/site.js"]
    client.cookies.update(cookies)
    await client.post(f"/files/{j['import_id']}/share", json={"public": True})
    assert "pf-attached.js" in await _public(client)
    seen = (await client.get(f"/public/results/{rid}")).json()
    assert len(seen["efa"]) == 2
    # A private scan hides everything it holds, shared or not.
    state._stores[me["id"]][rid]["is_private"] = True
    names = await _public(client)
    assert "site.js" not in names and "pf-attached.js" not in names
    state._stores[me["id"]].pop(rid, None)


async def test_public_file_query_and_card(client):
    await _login(client, "pf_owner4")
    await _upload(client, "pf-query.js", public="true")
    client.cookies.clear()

    async def q(query):
        r = await client.post("/public/files/query", json={"query": query})
        assert r.status_code == 200, r.text
        return [f["name"] for f in r.json()]

    assert "pf-query.js" in await q('name == "pf-query.js" AND source == "import"')
    assert "pf-query.js" in await q('tags == "Script" AND size < 1000')
    assert "pf-query.js" not in await q('name == "pf-query.js" AND size > 1000')
    assert "pf-query.js" in await q('file_type in ["pe", "text"] AND name startswith "pf-q"')
    assert (await client.post("/public/files/query", json={"query": "size >"})).status_code == 400
    card = next(
        f
        for f in (await client.get("/public/files/list")).json()["files"]
        if f["name"] == "pf-query.js"
    )
    assert card["source"] == "import" and card["sha256"] and "content" not in card


async def test_files_through_the_api_with_a_key(client):
    await _login(client, "pf_api")
    full = (await client.post("/auth/api-keys", json={"name": "ci"})).json()["key"]
    read = (await client.post("/auth/api-keys", json={"name": "ro", "scope": "read"})).json()["key"]
    client.cookies.clear()
    files = {"file": ("pf-api.js", SCRIPT)}
    r = await client.post("/api/v1/files/upload", files=files)
    assert r.status_code == 401
    r = await client.post("/api/v1/files/upload", files=files, headers={"X-API-Key": read})
    assert r.status_code == 403  # a read-only key imports nothing
    r = await client.post("/api/v1/files/upload", files=files, headers={"X-API-Key": full})
    assert r.status_code == 200, r.text
    import_id = r.json()["import_id"]
    mine = (await client.get("/api/v1/files/list", headers={"X-API-Key": read})).json()
    assert any(i["import_id"] == import_id for i in mine)
    share = f"/api/v1/files/{import_id}/share"
    r = await client.post(share, json={"public": True}, headers={"X-API-Key": read})
    assert r.status_code == 403
    r = await client.post(share, json={"public": True}, headers={"X-API-Key": full})
    assert r.status_code == 200 and r.json()["public"] is True
    query = {"query": 'name == "pf-api.js"'}
    assert len((await client.post("/api/v1/public/files/query", json=query)).json()) == 1
    r = await client.post("/api/v1/public/files/query", json=query, headers={"X-API-Key": read})
    assert r.status_code == 200 and len(r.json()) == 1


def test_card_summary_reads_both_shapes_of_the_die_report():
    from app.routes import public

    value = {"name": "UPX", "string": "Packer: UPX(4.24)"}
    assert public._file_summary({"die": {"values": [value]}}) == ["Packer: UPX(4.24)"]
    # Run again from the file view, the report is stored as a list.
    assert public._file_summary({"die": [{"values": [value]}]}) == ["Packer: UPX(4.24)"]
    assert public._file_summary({"die": [], "go": None}) == []
    assert public._file_summary({"die": "broken"}) == []


async def test_a_file_result_cannot_be_published_through_the_result_patch(client):
    await _login(client, "pf_owner5")
    j = await _upload(client, "pf-patch.js")
    r = await client.patch(f"/store/{j['_id']}", json={"is_private": False})
    assert r.status_code == 400


def test_query_language_numbers_flags_and_lists():
    docs = [
        {"name": "a", "size": 10, "entropy": 7.5, "is_go": True, "file_type": "elf"},
        {"name": "b", "size": 2000, "entropy": 3, "is_go": False, "file_type": "pdf"},
        {"name": "c", "size": "big", "efa": [{"size": 5000}]},
    ]

    def names(query):
        return [d["name"] for d in filter_results(query, docs)]

    assert names("size > 100") == ["b"]
    assert names("size <= 10 AND entropy >= 7.5") == ["a"]
    assert names("efa.size > 4000") == ["c"]
    assert names("is_go == true") == ["a"] and names("is_go == false") == ["b"]
    assert names('file_type in ["elf", "pe"]') == ["a"]
    assert names('file_type in "xpdfx"') == ["b"]  # the old meaning: part of a text
    assert names('name == "a" OR size < 5') == ["a"]
