"""File import: upload, password-protected archives, Java detection."""

from __future__ import annotations

import io
import zipfile

import pytest
import pyzipper
from httpx import ASGITransport, AsyncClient

from app.config import settings
from app.routes import files
from app.services import efa_svc

_INVITE = "test-invite-code"
SCRIPT = b"#!/bin/sh\necho hello from a harmless sample\n"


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


def _aes_zip(members: dict[str, bytes], password: bytes) -> bytes:
    buf = io.BytesIO()
    with pyzipper.AESZipFile(buf, "w", encryption=pyzipper.WZ_AES) as zf:
        zf.setpassword(password)
        for name, content in members.items():
            zf.writestr(name, content)
    return buf.getvalue()


def _jar() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nMain-Class: demo.Main\n")
        zf.writestr("demo/Main.class", b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\0" * 40)
    return buf.getvalue()


async def _upload(client, name, content, **form):
    return await client.post("/files/upload", files={"file": (name, content)}, data=form)


async def test_page_and_sign_in_required(client):
    page = await client.get("/files")
    assert page.status_code == 200 and "{{" not in page.text
    assert (await _upload(client, "a.sh", SCRIPT)).status_code == 401
    assert (await client.get("/files/list")).status_code == 401


async def test_plain_file_becomes_a_private_file_result(client):
    await _login(client, "importer1")
    r = await _upload(client, "../../etc/run me.sh", SCRIPT)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["files"] == 1 and not body["archive"]
    assert body["target"] == "run me.sh"  # no path kept from the upload name

    listed = (await client.get("/files/list")).json()
    assert [i["import_id"] for i in listed] == [body["import_id"]]
    assert listed[0]["result_id"] == body["_id"] and not listed[0]["attached"]
    assert listed[0]["files"][0]["path"] == "/run me.sh"
    assert len(listed[0]["files"][0]["sha256"]) == 64

    result = (await client.get(f"/feed/results/{body['_id']}")).json()
    assert result["kind"] == "file" and result["is_private"] is True
    entry = (
        await client.get(f"/results/{body['_id']}/efa-entry", params={"path": "/run me.sh"})
    ).json()
    assert "harmless sample" in entry["content"]
    # Imported samples never reach the public feed.
    public = (await client.get("/public/results")).json()
    items = public if isinstance(public, list) else public.get("items", [])
    assert all(i.get("_id") != body["_id"] for i in items)
    # Another account cannot read it.
    await client.post("/auth/logout")
    await _login(client, "importer2")
    assert (await client.get(f"/feed/results/{body['_id']}")).status_code in (403, 404)
    assert (await client.get("/files/list")).json() == []


async def test_password_protected_archive(client):
    await _login(client, "importer3")
    archive = _aes_zip({"a/one.sh": SCRIPT, "two.sh": SCRIPT + b"# two\n"}, b"infected")
    ok = await _upload(client, "samples.zip", archive)  # default password
    assert ok.status_code == 200 and ok.json()["files"] == 2 and ok.json()["archive"]
    listed = (await client.get("/files/list")).json()[0]
    assert sorted(f["path"] for f in listed["files"]) == ["/one.sh", "/two.sh"]

    wrong = await _upload(client, "samples.zip", archive, password="nope")
    assert wrong.status_code == 400 and "password" in wrong.json()["detail"].lower()
    other = _aes_zip({"x.sh": SCRIPT}, b"s3cret")
    assert (await _upload(client, "x.zip", other)).status_code == 400
    assert (await _upload(client, "x.zip", other, password="s3cret")).status_code == 200


async def test_refusals(client, monkeypatch):
    await _login(client, "importer4")
    assert (await _upload(client, "empty.bin", b"")).status_code == 400
    # A 7z is kept as one file, for the Unpack view; RAR is still refused.
    assert (await _upload(client, "a.7z", b"7z\xbc\xaf\x27\x1c" + b"\0" * 40)).status_code == 200
    assert (await _upload(client, "a.rar", b"Rar!\x1a\x07\x00" + b"\0" * 40)).status_code == 400
    monkeypatch.setattr(efa_svc, "binary_cap", lambda: 64)
    assert (await _upload(client, "big.bin", b"A" * 200)).status_code == 413
    monkeypatch.setattr(files, "_MAX_FILES", 1)
    many = _aes_zip({"a.sh": b"a", "b.sh": b"b"}, b"infected")
    monkeypatch.setattr(efa_svc, "binary_cap", lambda: 10_000_000)
    assert (await _upload(client, "many.zip", many)).status_code == 400


async def test_a_jar_is_analysed_as_java_not_unpacked(client, monkeypatch):
    from app.services import apk_svc

    await _login(client, "importer5")
    r = await _upload(client, "tool.jar", _jar())
    assert r.status_code == 200 and r.json()["files"] == 1 and not r.json()["archive"]
    rid = r.json()["_id"]
    listed = (await client.get("/files/list")).json()[0]
    assert listed["files"][0]["file_type"] == "jar" and listed["files"][0]["tags"] == ["Java"]

    seen = {}

    async def fake_decompile(data, kind="jar"):
        seen["kind"], seen["size"] = kind, len(data)
        return {
            "status": "ok",
            "total_classes": 1,
            "classes": [{"path": "demo/Main.java", "source": "class Main {}"}],
        }

    monkeypatch.setattr(apk_svc, "decompile_java", fake_decompile)
    out = await client.post(f"/results/{rid}/efa/java", params={"path": "/tool.jar"})
    assert out.status_code == 200 and out.json()["total_classes"] == 1
    assert seen == {"kind": "jar", "size": len(_jar())}
    entry = (await client.get(f"/results/{rid}/efa-entry", params={"path": "/tool.jar"})).json()
    assert entry["jadx"]["classes"][0]["source"] == "class Main {}"


def test_java_kinds():
    assert efa_svc._java_kind(_jar(), ".jar") == "jar"
    assert efa_svc._java_kind(_jar(), "") == "jar"  # recognised without its extension
    assert efa_svc._java_kind(_jar(), ".war") == "war"
    assert efa_svc._java_kind(b"dex\n035\0" + b"\0" * 40, ".dex") == "dex"
    assert efa_svc._java_kind(b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + b"\0" * 20, "") == "class"
    # A fat Mach-O shares the class magic: not Java.
    assert efa_svc._java_kind(b"\xca\xfe\xba\xbe\x00\x00\x00\x02" + b"\0" * 20, "") == ""
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as zf:
        zf.writestr("readme.txt", "x")
    assert efa_svc._java_kind(plain.getvalue(), ".zip") == ""


def test_names_and_containers():
    assert files._clean_name("C:\\Users\\x\\evil<>.exe") == "evil__.exe"
    assert files._clean_name("") == "sample.bin"
    assert files._clean_name("...") == "sample.bin"
    assert not files._is_container("tool.jar", _jar())
    assert not files._is_container("app.apk", _jar())
    plain = io.BytesIO()
    with zipfile.ZipFile(plain, "w") as zf:
        zf.writestr("readme.txt", "x")
    assert files._is_container("s.zip", plain.getvalue())
    assert files._is_container("sample.bin", _aes_zip({"a": b"x"}, b"infected"))


async def test_import_linked_to_a_folder_case_and_domain(client):
    from app.routes.graph import build_case_graph

    await _login(client, "importer6")
    folder = (await client.post("/folders", json={"name": "Campaign X"})).json()
    r = await _upload(
        client,
        "drop.sh",
        SCRIPT,
        new_case="Loader",
        folder_id=folder["id"],
        domain="https://Evil.Example.com/payload/drop.sh",
    )
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["related_domain"] == "evil.example.com" and body["case_id"]
    case = next(c for c in (await client.get("/cases")).json() if c["id"] == body["case_id"])
    assert case["name"] == "Loader" and case["folder_id"] == folder["id"]
    listed = (await client.get("/files/list")).json()[0]
    assert listed["case_id"] == body["case_id"] and listed["domain"] == "evil.example.com"

    # A second import into the same case, by id.
    again = await _upload(client, "two.sh", SCRIPT, case_id=body["case_id"])
    assert again.status_code == 200 and again.json()["case_id"] == body["case_id"]

    result = (await client.get(f"/feed/results/{body['_id']}")).json()
    graph = build_case_graph([result])
    groups = {n["id"]: n["group"] for n in graph["nodes"]}
    assert groups == {f"import_{body['_id']}": "file", "linked_evil.example.com": "domain"}
    assert graph["edges"][0]["from"] == "linked_evil.example.com"
    # With the domain scanned in the same case, the sample hangs off that result.
    scan = {"_id": "scan-1", "kind": "domain", "target": "evil.example.com"}
    graph = build_case_graph([result, scan])
    assert any(e["from"] == "scan-1" and e["to"] == f"import_{body['_id']}" for e in graph["edges"])

    assert (await _upload(client, "a.sh", SCRIPT, domain="not a domain")).status_code == 400
    assert (
        await _upload(client, "a.sh", SCRIPT, folder_id="nope", new_case="x")
    ).status_code == 404
    assert (await _upload(client, "a.sh", SCRIPT, case_id="missing")).status_code in (403, 404)


async def test_import_linked_to_a_scanned_domain_joins_its_file_analysis(client):
    from app.main import _stores

    await _login(client, "importer7")
    # Find the caller's store through an import, then plant a scanned domain in it.
    first = (await _upload(client, "seed.sh", SCRIPT)).json()
    uid = next(u for u, st in _stores.items() if first["_id"] in st)
    _stores[uid]["scan-9"] = {
        "_id": "scan-9",
        "kind": "domain",
        "target": "kit.example.com",
        "efa": [{"path": "/index.html", "file_type": "text", "_lean": True}],
    }
    r = await _upload(client, "panel.sh", SCRIPT, domain="kit.example.com")
    body = r.json()
    assert r.status_code == 200 and body["attached"] and body["_id"] == "scan-9"
    efa = _stores[uid]["scan-9"]["efa"]
    assert [e["path"] for e in efa] == ["/index.html", "/imported/panel.sh"]
    assert efa[1]["uploaded"] and efa[1]["import_id"] == body["import_id"]
    # The same name again gets its own path.
    again = (await _upload(client, "panel.sh", SCRIPT, domain="kit.example.com")).json()
    assert _stores[uid]["scan-9"]["efa"][2]["path"] == "/imported/2-panel.sh"

    listed = {i["import_id"]: i for i in (await client.get("/files/list")).json()}
    item = listed[body["import_id"]]
    assert (
        item["attached"] and item["domain"] == "kit.example.com" and item["result_id"] == "scan-9"
    )
    assert [f["path"] for f in item["files"]] == ["/imported/panel.sh"]
    entry = await client.get("/results/scan-9/efa-entry", params={"path": "/imported/panel.sh"})
    assert "harmless sample" in entry.json()["content"]

    # Deleting one import removes its files only; the scan and the rest stay.
    assert (await client.delete(f"/files/{body['import_id']}")).status_code == 200
    assert [e["path"] for e in _stores[uid]["scan-9"]["efa"]] == [
        "/index.html",
        "/imported/2-panel.sh",
    ]
    assert (await client.delete(f"/files/{again['import_id']}")).status_code == 200
    assert (await client.delete(f"/files/{first['import_id']}")).status_code == 200
    assert first["_id"] not in _stores[uid] and "scan-9" in _stores[uid]
    assert (await client.get("/files/list")).json() == []


async def test_import_can_be_filed_later_but_never_made_public(client):
    await _login(client, "importer8")
    rid = (await _upload(client, "late.sh", SCRIPT)).json()["_id"]
    case = (await client.post("/cases", json={"name": "Later"})).json()
    moved = await client.patch(f"/store/{rid}", json={"case_id": case["id"]})
    assert moved.status_code == 200
    assert (await client.get("/files/list")).json()[0]["case_id"] == case["id"]
    assert (await client.patch(f"/store/{rid}", json={"case_id": None})).status_code == 200
    assert (await client.get("/files/list")).json()[0]["case_id"] is None
    assert (await client.patch(f"/store/{rid}", json={"is_private": False})).status_code == 400
