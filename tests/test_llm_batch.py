"""AI on every file of a case: a queue of ordinary file runs, one at a time."""

from __future__ import annotations

import asyncio
import copy

import pytest
from httpx import ASGITransport, AsyncClient

from app import state
from app.config import settings
from app.llm import runner
from tests.test_llm import FakeClient, _binary_entry, _login, _text

_KEY = {"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}


@pytest.fixture
async def client():
    from app.main import app

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c
    for task in list(runner._batch_tasks.values()):
        task.cancel()
    runner._batches.clear()


async def _case_with_files(client, uid, domain_result, names=("a.exe", "b.dll", "c.js")) -> str:
    case = (await client.post("/cases", json={"name": "Op Batch"})).json()
    site = copy.deepcopy(domain_result)
    site.update({"_id": f"bs-{uid}", "target": "evil-site.com", "case_id": case["id"]})
    site["efa"] = [
        {**_binary_entry(), "path": "/" + names[0]},
        {"path": "/gone.bin", "file_type": "fetch_error"},  # nothing to analyse
    ]
    imported = {"_id": f"bi-{uid}", "kind": "file", "target": "kit.zip", "case_id": case["id"]}
    imported["efa"] = [{**_binary_entry(), "path": "/" + n, "uploaded": True} for n in names[1:]]
    other = copy.deepcopy(domain_result)
    other.update({"_id": f"bo-{uid}", "target": "elsewhere.com", "case_id": None})
    other["efa"] = [{**_binary_entry(), "path": "/not-in-the-case.exe"}]
    for r in (site, imported, other):
        state._store_for(uid)[r["_id"]] = r
    return case["id"]


async def _finished(client) -> dict:
    for _ in range(200):
        batch = (await client.get("/llm/batches/current")).json()
        if batch and batch["status"] != "running":
            return batch
        await asyncio.sleep(0.02)
    raise AssertionError("the batch did not finish")


async def test_batch_analyses_every_file_of_the_case_once(client, domain_result, monkeypatch):
    uid = await _login(client, "batch1")
    case_id = await _case_with_files(client, uid, domain_result)
    assert (await client.get("/llm/batches/current")).json() is None
    r = await client.post("/llm/batches", json={"case_id": case_id})
    assert r.status_code == 409  # no provider yet: nothing starts
    await client.put("/llm/settings", json=_KEY)
    plan = (await client.get("/llm/batches/plan", params={"case_id": case_id})).json()
    assert (plan["total"], plan["already"], plan["to_run"]) == (3, 0, 3)
    fake = FakeClient([_text(f"Answer {i}.") for i in range(3)])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: fake)
    r = await client.post("/llm/batches", json={"case_id": case_id})
    assert r.status_code == 202 and r.json()["total"] == 3
    batch = await _finished(client)
    assert (batch["status"], batch["done"], batch["failed"]) == ("done", 3, 0)
    assert [f["name"] for f in batch["files"]] == ["a.exe", "b.dll", "c.js"]
    assert not any(k.startswith("_") for k in batch)
    # Each is an ordinary file run of the reverse agent, kept like any other.
    runs = (await client.get("/llm/runs")).json()
    runs = runs if isinstance(runs, list) else runs["runs"]
    assert len(runs) == 3 and {x["agent"] for x in runs} == {"binary-reverser"}
    assert all(f["run_id"] for f in batch["files"])
    assert "not-in-the-case.exe" not in str(fake.calls) and "gone.bin" not in str(batch)
    # One at a time: never two requests in flight.
    assert len(fake.calls) == 3
    # A second click has nothing left to do.
    plan = (await client.get("/llm/batches/plan", params={"case_id": case_id})).json()
    assert (plan["already"], plan["to_run"]) == (3, 0)
    r = await client.post("/llm/batches", json={"case_id": case_id})
    assert r.status_code == 400 and "already analysed" in r.json()["detail"]
    r = await client.post("/llm/batches", json={"case_id": case_id, "skip_done": False})
    assert r.status_code == 202
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: FakeClient([_text("x")] * 3))
    await _finished(client)


async def test_batch_is_capped_and_can_be_stopped(client, domain_result, monkeypatch):
    uid = await _login(client, "batch2")
    case_id = await _case_with_files(client, uid, domain_result, ("a", "b", "c", "d", "e"))
    await client.put("/llm/settings", json=_KEY)
    monkeypatch.setattr(settings, "llm_batch_max_files", 3)
    plan = (await client.get("/llm/batches/plan", params={"case_id": case_id})).json()
    assert (plan["total"], plan["to_run"], plan["left_out"]) == (5, 3, 2)

    gate = asyncio.Event()

    class Slow(FakeClient):
        async def turn(self, *a, **k):
            await gate.wait()
            return await super().turn(*a, **k)

    monkeypatch.setattr(runner, "build_client", lambda *a, **k: Slow([_text("ok")]))
    assert (await client.post("/llm/batches", json={"case_id": case_id})).status_code == 202
    r = await client.post("/llm/batches", json={"case_id": case_id})
    assert r.status_code == 409  # one batch per account
    assert (await client.delete("/llm/batches/current")).json()["stopping"] is True
    gate.set()
    batch = await _finished(client)
    # The file in progress finishes; the others are not started.
    assert batch["status"] == "stopped" and batch["done"] == 1
    assert [f["status"] for f in batch["files"]] == ["done", "not run", "not run"]


async def test_batch_stops_on_repeated_errors_and_needs_the_case(
    client, domain_result, monkeypatch
):
    uid = await _login(client, "batch3")
    case_id = await _case_with_files(client, uid, domain_result, ("a", "b", "c", "d", "e"))
    await client.put("/llm/settings", json=_KEY)

    class Broken(FakeClient):
        async def turn(self, *a, **k):
            raise runner.LLMError("401 invalid key")

    monkeypatch.setattr(runner, "build_client", lambda *a, **k: Broken([]))
    assert (await client.post("/llm/batches", json={"case_id": case_id})).status_code == 202
    batch = await _finished(client)
    assert batch["status"] == "stopped" and batch["failed"] == 3 and batch["done"] == 0
    assert "repeated errors" in batch["note"]
    assert [f["status"] for f in batch["files"]][3:] == ["not run", "not run"]

    # Somebody else's case: refused, and nothing is revealed.
    await client.post("/auth/logout")
    await _login(client, "batch4")
    await client.put("/llm/settings", json=_KEY)
    r = await client.get("/llm/batches/plan", params={"case_id": case_id})
    assert r.status_code in (403, 404)
    r = await client.post("/llm/batches", json={"case_id": case_id})
    assert r.status_code in (403, 404)
    assert (await client.get("/llm/batches/current")).json() is None
    r = await client.post("/llm/batches", json={"case_id": case_id, "agent": "graph-analyst"})
    assert r.status_code in (400, 403, 404)


async def test_case_run_is_told_what_the_file_runs_concluded(client, domain_result, monkeypatch):
    uid = await _login(client, "batch5")
    case_id = await _case_with_files(client, uid, domain_result, ("a.exe", "b.dll"))
    await client.put("/llm/settings", json=_KEY)
    answer = "## Verdict\n\nA downloader for gate.example.\n\n```c\nint secret_code;\n```\n"
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: FakeClient([_text(answer)]))
    await client.post("/llm/batches", json={"case_id": case_id})
    assert (await _finished(client))["done"] == 2
    fake = FakeClient([_text("Case answer.")])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: fake)
    r = await client.post(
        "/llm/runs",
        json={"agent": "case-investigator", "scope": {"type": "case", "case_id": case_id}},
    )
    assert r.status_code == 202
    for _ in range(200):
        if fake.calls:
            break
        await asyncio.sleep(0.02)
    sent = fake.calls[0]["messages"][0]["content"]
    block = sent.split("<earlier_file_analysis>")[1].split("</earlier_file_analysis>")[0]
    assert "A downloader for gate.example." in block and "/a.exe" in block and "/b.dll" in block
    assert "not evidence" in block and "secret_code" not in block  # no code carried over
    # Outside the evidence, which stays what the tools produced.
    assert "A downloader for gate.example." not in sent.split("</evidence>")[0]
    # A run on one file gets no such note.
    one = FakeClient([_text("x")])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: one)
    scope = {"type": "file", "result_id": f"bs-{uid}", "path": "/a.exe"}
    await client.post("/llm/runs", json={"agent": "binary-reverser", "scope": scope})
    for _ in range(200):
        if one.calls:
            break
        await asyncio.sleep(0.02)
    assert "<earlier_file_analysis>" not in one.calls[0]["messages"][0]["content"]
