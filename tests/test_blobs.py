"""File analysis is kept out of the result: a lean summary stays with the
result, the heavy data is fetched on demand."""

from __future__ import annotations

import copy

import pytest
from httpx import ASGITransport, AsyncClient

from app import auth as auth_module
from app import blobs, state
from app.config import settings
from app.main import app
from app.routes import extraction

_INVITE = settings.invite_code
_HEX = "00000000  4d 5a 90 00\n" * 2000
_STRINGS = [f"string-{i}" for i in range(500)] + ["https://c2.example/gate.php"]


def _heavy(path: str = "/update.exe") -> dict:
    return {
        "path": path,
        "url": f"https://evil.example{path}",
        "file_type": "pe",
        "magic": "MZ",
        "entropy": 7.6,
        "entropy_label": "packed",
        "size_fetched": 48128,
        "pe": {"arch": "x86", "sections": 3},
        "artifacts": {"urls": ["https://c2.example/gate.php"]},
        "strings_ascii": list(_STRINGS),
        "strings_utf16": ["wide"],
        "hex_dump": _HEX,
        "hex_size": 48128,
        "nt": {"fetch_calls": [{"url": "https://c2.example/x", "method": "POST"}]},
    }


@pytest.fixture(autouse=True)
def clean():
    stores = (
        auth_module._users,
        auth_module._username_index,
        state._stores,
        state._target_indexes,
        state._user_cases,
    )
    for s in stores:
        s.clear()
    yield
    for s in stores:
        s.clear()


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _login(client, name="ana") -> str:
    await client.post(
        "/auth/register", json={"username": name, "password": "password123", "invite_code": _INVITE}
    )
    await client.post("/auth/login", json={"username": name, "password": "password123"})
    return (await client.get("/auth/me")).json()["id"]


@pytest.fixture
def fake_analysis(monkeypatch):
    """No network: the file analysis and the disassembler are stubbed."""

    async def analyse(url, path, content_type=None, size=None, proxy=None):
        entry = _heavy(path)
        return {k: v for k, v in entry.items() if k not in ("path", "url")}

    async def safe(url):
        return True

    async def disasm(hex_dump, file_type="binary"):
        assert hex_dump == _HEX  # the disassembler received the full bytes
        return {
            "arch": "x86",
            "bits": 32,
            "entry": "0x401000",
            "functions": [{"name": "entry0", "addr": "0x401000", "size": 9, "ops": [], "pseudo": "void entry0(){}"}],
        }  # fmt: skip

    monkeypatch.setattr(extraction.efa_svc, "analyse", analyse)
    monkeypatch.setattr(extraction, "is_safe_url", safe)
    from app.services import disasm_svc

    monkeypatch.setattr(disasm_svc, "analyse", disasm)


def _seed(uid: str, domain_result: dict, case_id: str | None = None) -> None:
    r = copy.deepcopy(domain_result)
    r.update({"_id": "r1", "target": "evil.example", "case_id": case_id})
    r["root_files"] = [
        {"path": "/update.exe", "url": "https://evil.example/update.exe", "status_code": 200, "size": 48128},
        {"path": "/gate.php", "url": "https://evil.example/gate.php", "status_code": 200, "size": 12},
    ]  # fmt: skip
    r["crawled_files"] = []
    state._store_for(uid)["r1"] = r


# ── Lean entries ──────────────────────────────────────────────────────────────


def test_lean_entry_keeps_what_lists_need_and_drops_the_weight():
    full = _heavy()
    full["disasm"] = {"arch": "x86", "bits": 32, "entry": "0x1", "functions": [{"name": "f", "pseudo": "x", "ops": []}]}  # fmt: skip
    full["apk"] = {"so_files": [{"path": "lib/a.so", "hex_dump": "aa", "disasm": {"functions": []}}],
                   "jadx": {"total_classes": 1, "classes": [{"path": "a/B.java", "source": "class B {}"}]}}  # fmt: skip
    lean = blobs.lean_entry(full)
    assert lean["_lean"] and lean["file_type"] == "pe" and lean["entropy"] == 7.6
    assert (
        lean["artifacts"] == full["artifacts"]
        and lean["nt"] == full["nt"]
        and lean["pe"] == full["pe"]
    )
    for heavy in ("hex_dump", "strings_ascii", "strings_utf16", "disasm"):
        assert heavy not in lean
    assert lean["has_hex"] and lean["string_count"] == len(_STRINGS) + 1
    assert lean["disasm_summary"] == {"arch": "x86", "bits": 32, "entry": "0x1", "function_count": 1, "decompiled_count": 1, "error": None}  # fmt: skip
    so = lean["apk"]["so_files"][0]
    assert so == {"path": "lib/a.so", "has_hex": True, "has_disasm": True}
    assert lean["apk"]["jadx"]["classes"] == [{"path": "a/B.java"}]
    assert len(str(lean)) < len(str(full)) / 20
    assert blobs.lean_entry(lean) is lean  # idempotent
    assert "hex_dump" in full  # the original is untouched


async def test_hydrate_and_split_round_trip():
    result = {"_id": "rx", "efa": [_heavy("/a.bin"), _heavy("/b.bin")]}
    assert await blobs.split(result) is True
    assert all(e["_lean"] for e in result["efa"]) and await blobs.split(result) is False
    full = await blobs.hydrate(result)
    assert [e["hex_dump"] for e in full["efa"]] == [_HEX, _HEX]
    assert all(e["_lean"] for e in result["efa"])  # the stored result stays lean
    await blobs.delete("rx", "/a.bin")
    assert await blobs.get("rx", "/a.bin") is None and await blobs.get("rx", "/b.bin")
    await blobs.delete("rx")
    assert await blobs.get_all("rx") == {}


# ── Through the API ───────────────────────────────────────────────────────────


async def test_analysis_is_stored_lean_and_served_in_full_on_demand(
    client, domain_result, fake_analysis
):
    uid = await _login(client)
    case = (await client.post("/cases", json={"name": "c"})).json()
    _seed(uid, domain_result, case["id"])

    r = await client.post("/results/r1/efa")
    assert r.status_code == 200
    fresh = {e["path"]: e for e in r.json()}
    assert fresh["/update.exe"]["hex_dump"] == _HEX  # what was just analysed comes back in full

    stored = state._store_for(uid)["r1"]["efa"]
    assert all(e["_lean"] and "hex_dump" not in e and "strings_ascii" not in e for e in stored)
    # Listings and queries carry the summaries only: small, and still queryable.
    hits = (
        await client.post("/query", json={"query": 'kind == "domain"', "case_id": case["id"]})
    ).json()
    assert len(r.text) > 20 * len(str(hits[0]["efa"]))
    assert hits[0]["efa"][0]["_lean"] and "hex_dump" not in str(hits[0]["efa"])
    hits = (
        await client.post("/query", json={"query": 'efa.file_type == "pe"', "case_id": case["id"]})
    ).json()
    assert len(hits) == 1

    # Opening a file fetches it in full.
    full = (await client.get("/results/r1/efa-entry", params={"path": "/update.exe"})).json()
    assert full["hex_dump"] == _HEX and len(full["strings_ascii"]) == len(_STRINGS)
    assert (await client.get("/results/r1/efa-entry", params={"path": "/nope"})).status_code == 404
    # Report generation asks for everything, bounded to the case.
    hits = (
        await client.post(
            "/query", json={"query": 'kind == "domain"', "case_id": case["id"], "full": True}
        )
    ).json()
    assert hits[0]["efa"][0]["hex_dump"] == _HEX
    everything = (
        await client.post("/query", json={"query": 'kind == "domain"', "full": True})
    ).json()
    assert "hex_dump" not in str(everything[0]["efa"])  # not without a case or ids
    report = (await client.get(f"/cases/{case['id']}/report-results")).json()
    assert report[0]["efa"][0]["hex_dump"] == _HEX
    assert (await client.get("/feed/results/r1")).json()["efa"][0]["hex_dump"] == _HEX


async def test_disassembly_reads_and_updates_the_full_entry(client, domain_result, fake_analysis):
    uid = await _login(client)
    _seed(uid, domain_result)
    await client.post("/results/r1/efa")
    r = await client.post("/results/r1/efa/disasm", params={"path": "/update.exe"})
    assert r.status_code == 200 and r.json()["functions"][0]["name"] == "entry0"
    lean = next(e for e in state._store_for(uid)["r1"]["efa"] if e["path"] == "/update.exe")
    assert lean["disasm_summary"]["function_count"] == 1 and "disasm" not in lean
    full = (await client.get("/results/r1/efa-entry", params={"path": "/update.exe"})).json()
    assert (
        full["disasm"]["functions"][0]["pseudo"] == "void entry0(){}" and full["hex_dump"] == _HEX
    )
    # Re-running the analysis of one file replaces it, keeping the others.
    r = await client.post("/results/r1/efa", params={"path": "/gate.php"})
    # (the main page "/" is analysed along with the files found)
    assert sorted(e["path"] for e in r.json()) == ["/", "/gate.php", "/update.exe"]
    assert len(state._store_for(uid)["r1"]["efa"]) == 3


async def test_deleting_removes_the_stored_analysis(client, domain_result, fake_analysis):
    uid = await _login(client)
    _seed(uid, domain_result)
    await client.post("/results/r1/efa")
    assert (await client.delete("/results/r1/efa", params={"path": "/gate.php"})).status_code == 200
    assert await blobs.get("r1", "/gate.php") is None and await blobs.get("r1", "/update.exe")
    assert (await client.delete("/store/r1")).status_code == 200
    assert await blobs.get_all("r1") == {}


async def test_file_analysis_follows_result_access(client, domain_result, fake_analysis):
    uid = await _login(client)
    _seed(uid, domain_result)
    await client.post("/results/r1/efa")
    await client.post("/auth/logout")
    await _login(client, "mallory")
    assert (
        await client.get("/results/r1/efa-entry", params={"path": "/update.exe"})
    ).status_code == 404


async def test_agent_tools_load_the_full_file(domain_result, fake_analysis):
    from app.llm.tools import ALL_TOOLS, Toolbox

    result = copy.deepcopy(domain_result)
    result["_id"] = "r1"
    full = _heavy()
    full["disasm"] = {"functions": [{"name": "beacon", "addr": "0x1", "size": 4, "ops": [], "pseudo": "InternetOpenUrlA();"}]}  # fmt: skip
    result["efa"] = [await blobs.put("r1", full)]
    box = Toolbox([result], list(ALL_TOOLS))
    out, err = await box.call(
        "search_strings", {"result_id": "r1", "path": "/update.exe", "contains": "gate"}
    )
    assert not err and "c2.example/gate.php" in out
    out, err = await box.call(
        "get_function", {"result_id": "r1", "path": "/update.exe", "function": "beacon"}
    )
    assert not err and "InternetOpenUrlA" in out
    out, err = await box.call(
        "get_result_section", {"result_id": "r1", "section": "analysed_files"}
    )
    assert not err and "hex_dump" not in out and '"function_count":1' in out
