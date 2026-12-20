"""AI assistant: agent profiles, settings, evidence digests, tools, runs and routes.

No test talks to a real provider: runs use a scripted fake client.
"""

from __future__ import annotations

import asyncio
import copy
import json

import httpx
import pytest
from httpx import ASGITransport, AsyncClient

from app import auth as auth_module
from app import state
from app.config import settings
from app.llm import agents as agents_mod
from app.llm import config as llm_config
from app.llm import context as ctx
from app.llm import runner
from app.llm.base import LLMReply, ToolCall, ToolResult
from app.llm.openai_client import OpenAIClient
from app.llm.tools import ALL_TOOLS, Toolbox
from app.main import app

_INVITE = settings.invite_code


@pytest.fixture(autouse=True)
def clean(monkeypatch, tmp_path):
    monkeypatch.setattr(llm_config, "_save_file", lambda: None)
    monkeypatch.setattr(settings, "data_dir", str(tmp_path))
    monkeypatch.setattr(settings, "llm_enabled", True)
    monkeypatch.setattr(settings, "llm_api_key", "")
    monkeypatch.setattr(settings, "llm_provider", "anthropic")
    monkeypatch.setattr(settings, "llm_base_url", "")
    monkeypatch.setattr(settings, "llm_allow_user_keys", True)
    for store in (
        auth_module._users,
        auth_module._username_index,
        auth_module._attempt_counts,
        auth_module._lockout_until,
        auth_module._lockout_level,
        llm_config._configs,
        state._stores,
        state._user_cases,
        state._user_llm_runs,
    ):
        store.clear()
    agents_mod._cache = None
    yield
    for store in (auth_module._users, auth_module._username_index, llm_config._configs):
        store.clear()
    state._stores.clear()
    state._user_cases.clear()
    state._user_llm_runs.clear()
    agents_mod._cache = None


@pytest.fixture
async def client():
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as c:
        yield c


async def _login(client, username="analyst", password="password123") -> str:
    await client.post(
        "/auth/register", json={"username": username, "password": password, "invite_code": _INVITE}
    )
    r = await client.post("/auth/login", json={"username": username, "password": password})
    assert r.status_code == 200
    return (await client.get("/auth/me")).json()["id"]


def _binary_entry() -> dict:
    return {
        "path": "/update.exe",
        "file_type": "pe",
        "magic": "MZ",
        "entropy": 7.6,
        "hex_dump": "00000000  4d 5a",
        "strings_ascii": ["InternetOpenUrlA", "https://c2.example/gate.php", "cmd.exe /c del"],
        "artifacts": {"urls": ["https://c2.example/gate.php"]},
        "disasm": {
            "arch": "x86",
            "bits": 32,
            "entry": "0x00401000",
            "functions": [
                {"name": "entry0", "addr": "0x00401000", "size": 40, "ops": [], "pseudo": "void entry0(){ beacon(); }"},
                {"name": "fcn.beacon", "addr": "0x00401200", "size": 900, "ops": [], "pseudo": "void beacon(){ InternetOpenUrlA(); }"},
            ],
        },
    }  # fmt: skip


async def _seed_case(client, uid: str, domain_result: dict) -> str:
    case = (await client.post("/cases", json={"name": "Op Test"})).json()
    for i, target in enumerate(("evil-one.com", "evil-two.com")):
        r = copy.deepcopy(domain_result)
        r.update({"_id": f"r{i}", "target": target, "case_id": case["id"]})
        r["efa"] = [_binary_entry()] if i == 0 else []
        state._store_for(uid)[r["_id"]] = r
    return case["id"]


class FakeClient:
    """Scripted provider: replies are consumed in order."""

    provider = "fake"
    model = "fake-1"

    def __init__(self, replies: list[LLMReply]) -> None:
        self.replies = list(replies)
        self.calls: list[dict] = []
        self.closed = False

    def user_message(self, text):
        return {"role": "user", "content": text}

    def tool_result_messages(self, results):
        return [{"role": "tool", "content": r.content, "is_error": r.is_error} for r in results]

    async def turn(self, system, messages, tools, max_tokens=16000):
        self.calls.append({"system": system, "messages": list(messages), "tools": tools})
        return self.replies.pop(0)

    async def close(self):
        self.closed = True


def _text(text: str, stop: str = "end") -> LLMReply:
    return LLMReply(text=text, stop=stop, raw={"role": "assistant", "content": text}, input_tokens=10, output_tokens=5, model="fake-1")  # fmt: skip


def _tool(name: str, args: dict) -> LLMReply:
    return LLMReply(
        text="",
        stop="tool_use",
        raw={"role": "assistant", "content": ""},
        tool_calls=[ToolCall(id="c1", name=name, input=args)],
        input_tokens=10,
        output_tokens=5,
    )


async def _wait(client, run_id: str) -> dict:
    for _ in range(200):
        run = (await client.get(f"/llm/runs/{run_id}")).json()
        if run["status"] != "running":
            return run
        await asyncio.sleep(0.01)
    raise AssertionError("run did not finish")


# ── Agent profiles ────────────────────────────────────────────────────────────


def test_builtin_agents_load_and_cover_every_scope():
    agents = {a.name: a for a in agents_mod.all_agents()}
    assert {
        "case-investigator",
        "result-triage",
        "binary-reverser",
        "graph-analyst",
        "report-writer",
        "detection-engineer",
        "explainer",
    } <= set(agents)
    covered = {s for a in agents.values() for s in a.scopes}
    assert covered == set(agents_mod.SCOPES)
    assert agents["binary-reverser"].prepare == "disassemble"
    assert set(agents["case-investigator"].tools) == set(ALL_TOOLS)
    # The shared analyst profile is part of every system prompt.
    assert "untrusted" in agents_mod.system_prompt(agents["explainer"]).lower() or (
        "hostile" in agents_mod.system_prompt(agents["explainer"]).lower()
    )


@pytest.mark.parametrize(
    "text",
    [
        "no front matter at all",
        "---\nname: Bad Name\nscopes: case\n---\nprompt",
        "---\nname: ok-name\nscopes: nowhere\n---\nprompt",
        "---\nname: ok-name\nscopes: case\n---\n",
    ],
)
def test_malformed_profiles_are_rejected(text):
    with pytest.raises(ValueError):
        agents_mod.parse(text)


def test_custom_profile_overrides_builtin_and_unknown_tools_are_dropped(tmp_path):
    custom = tmp_path / "agents"
    custom.mkdir()
    (custom / "mine.md").write_text(
        "---\nname: result-triage\nlabel: House triage\nscopes: result\n"
        "tools: get_result_section, run_shell\n---\nOur own triage rules.",
        encoding="utf-8",
    )
    (custom / "broken.md").write_text("garbage", encoding="utf-8")
    agent = agents_mod.get("result-triage")
    assert agent.label == "House triage" and agent.builtin is False
    assert agent.tools == ("get_result_section",)
    assert agents_mod.get("case-investigator") is not None  # built-ins still load


# ── Settings ──────────────────────────────────────────────────────────────────


async def test_key_is_encrypted_and_never_exposed():
    await llm_config.save("u1", "anthropic", "", "", "high", "sk-ant-secret-value-1234", "now")
    stored = llm_config._configs["u1"]
    assert "sk-ant-secret-value-1234" not in json.dumps(stored)
    view = llm_config.public_view("u1")
    assert view["key_hint"] == "...1234" and view["usable"] is True
    assert "api_key_enc" not in view and "sk-ant" not in json.dumps(view)


async def test_key_saved_under_another_secret_is_unusable(monkeypatch):
    await llm_config.save("u1", "anthropic", "", "", "high", "sk-ant-secret-value-1234", "now")
    monkeypatch.setattr(settings, "jwt_secret", "a-completely-different-secret-value-000")
    assert llm_config.public_view("u1")["usable"] is False


async def test_resolution_prefers_user_key_then_instance_then_env(monkeypatch):
    user = auth_module.UserInDB(id="u1", username="a", created_at="now")
    assert llm_config.resolve(user) is None
    monkeypatch.setattr(settings, "llm_api_key", "env-key-000000000000")
    assert llm_config.resolve(user).source == "env"
    await llm_config.save(
        llm_config.INSTANCE, "openai", "gpt-x", "", "high", "inst-key-00000000", "now"
    )
    assert llm_config.resolve(user).source == "instance"
    await llm_config.save("u1", "anthropic", "", "", "low", "user-key-000000000", "now")
    resolved = llm_config.resolve(user)
    assert (resolved.source, resolved.api_key, resolved.model) == (
        "user",
        "user-key-000000000",
        "claude-opus-5-5",
    )
    monkeypatch.setattr(settings, "llm_allow_user_keys", False)
    assert llm_config.resolve(user).source == "instance"
    monkeypatch.setattr(settings, "llm_enabled", False)
    assert llm_config.resolve(user) is None


async def test_save_validates_provider_requirements():
    with pytest.raises(ValueError):
        await llm_config.save("u", "anthropic", "", "", "high", "", "now")  # key required
    with pytest.raises(ValueError):
        await llm_config.save("u", "openai", "", "", "high", "k" * 20, "now")  # model required
    with pytest.raises(ValueError):
        await llm_config.save("u", "openai_compatible", "llama", "", "high", None, "now")  # url
    cfg = await llm_config.save("u", "openai_compatible", "llama", "http://ollama:11434/v1/", "high", None, "now")  # fmt: skip
    assert cfg["base_url"] == "http://ollama:11434/v1" and llm_config.public_view("u")["usable"]


# ── Evidence digests ──────────────────────────────────────────────────────────


def test_compact_bounds_and_reports_what_it_dropped():
    out = ctx.compact(
        {"a": "x" * 1000, "b": list(range(100)), "hex_dump": "ff", "empty": []}, 50, 5
    )
    assert out["a"].endswith("[+950 chars]")
    assert out["b"][-1] == "... [+95 more]" and len(out["b"]) == 6
    assert "hex_dump" not in out and "empty" not in out


def test_pivots_report_only_shared_attributes(domain_result):
    a, b = copy.deepcopy(domain_result), copy.deepcopy(domain_result)
    a["target"], b["target"] = "one.com", "two.com"
    b["dns"]["NS"] = ["ns9.other.net"]
    b["whois"]["registrar"] = "Someone Else"
    shared = ctx.pivots([a, b])
    assert shared["ip"]["93.184.216.34"] == ["one.com", "two.com"]
    assert "registrar" not in shared and "nameserver" not in shared
    assert "da39a3ee5e6b4b0d3255bfef95601890afd80709" in shared["file_sha1"]


def test_case_digest_abridges_when_over_budget(domain_result):
    results = []
    for i in range(30):
        r = copy.deepcopy(domain_result)
        r.update({"_id": f"r{i}", "target": f"host{i}.example"})
        results.append(r)
    full = ctx.case_digest({"name": "c"}, results[:2], 500_000)
    assert "note" not in full and "response_headers" in full["results"][0]
    small = ctx.case_digest({"name": "c"}, results, 12_000)
    assert "note" in small and len(ctx.to_json(small)) < 20_000
    listed = len(small["results"]) + len(small.get("omitted_results", []))
    assert listed == 30  # every result is either digested or named as omitted


def test_file_digest_carries_functions_and_never_the_hex_dump():
    digest = ctx.file_digest(_binary_entry(), None, 60_000)
    blob = ctx.to_json(digest)
    assert "4d 5a" not in blob
    assert digest["disassembly"]["function_count"] == 2
    assert digest["decompiled_functions"][0]["name"] == "entry0"  # entry points first
    assert "https://c2.example/gate.php" in blob


def test_graph_digest_lists_hubs_and_edges(domain_result):
    from app.routes.graph import build_case_graph

    graph = build_case_graph([domain_result])
    digest = ctx.graph_digest(graph, 50_000)
    assert digest["node_count"] == len(graph["nodes"]) and digest["edges"]
    assert digest["most_connected"][0]["node"].startswith("domain:")


# ── Tools ─────────────────────────────────────────────────────────────────────


async def test_toolbox_is_scoped_to_its_results(domain_result):
    r = copy.deepcopy(domain_result)
    r["efa"] = [_binary_entry()]
    box = Toolbox([r], list(ALL_TOOLS))
    out, err = await box.call("get_result_section", {"result_id": "other-id", "section": "dns"})
    assert err and "Unknown result_id" in out
    out, err = await box.call("get_result_section", {"result_id": r["_id"], "section": "dns"})
    assert not err and "93.184.216.34" in out
    out, err = await box.call(
        "get_function", {"result_id": r["_id"], "path": "/update.exe", "function": "0x00401200"}
    )
    assert not err and "InternetOpenUrlA" in out
    out, err = await box.call(
        "search_strings", {"result_id": r["_id"], "path": "/update.exe", "contains": "GATE"}
    )
    assert json.loads(out)["match_count"] == 1
    out, err = await box.call("query_results", {"query": 'dns.A == "93.184.216.34"'})
    assert json.loads(out)["match_count"] == 1
    out, err = await box.call("query_results", {"query": "dns.A =="})
    assert err and "syntax" in out.lower()


async def test_toolbox_refuses_tools_the_agent_was_not_given(domain_result):
    box = Toolbox([domain_result], ["list_results"])
    assert [s["name"] for s in box.specs()] == ["list_results"]
    out, err = await box.call("get_function", {})
    assert err and "not available" in out


# ── Routes ────────────────────────────────────────────────────────────────────


async def test_status_and_settings_roundtrip(client):
    await _login(client)
    status = (await client.get("/llm/status")).json()
    assert status["enabled"] and not status["configured"] and len(status["agents"]) >= 7
    r = await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    assert r.status_code == 200 and "sk-ant" not in r.text
    status = (await client.get("/llm/status")).json()
    assert status["configured"] and status["source"] == "user"
    assert "sk-ant" not in (await client.get("/llm/settings")).text
    assert (await client.delete("/llm/settings")).status_code == 200
    assert not (await client.get("/llm/status")).json()["configured"]


async def test_non_admin_cannot_point_the_server_at_a_custom_endpoint(client):
    await _login(client)
    r = await client.put(
        "/llm/settings",
        json={
            "provider": "openai_compatible",
            "model": "m",
            "base_url": "http://169.254.169.254/v1",
        },
    )
    assert r.status_code == 403
    assert (await client.get("/admin/api/llm")).status_code == 403


async def test_admin_sets_the_instance_default(client, monkeypatch):
    uid = await _login(client, "boss")
    auth_module._users[uid].is_admin = True
    r = await client.put(
        "/admin/api/llm",
        json={
            "provider": "openai_compatible",
            "model": "llama3",
            "base_url": "http://ollama:11434/v1",
        },
    )
    assert r.status_code == 200
    status = (await client.get("/llm/status")).json()
    assert status["configured"] and status["source"] == "instance" and status["model"] == "llama3"
    assert (await client.put("/admin/api/llm", json={"provider": "nope"})).status_code == 400


async def test_run_needs_a_provider_and_a_valid_scope(client, domain_result, monkeypatch):
    uid = await _login(client)
    case_id = await _seed_case(client, uid, domain_result)
    body = {"agent": "case-investigator", "scope": {"type": "case", "case_id": case_id}}
    assert (await client.post("/llm/runs", json=body)).status_code == 409
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: FakeClient([_text("ok")]))
    assert (await client.post("/llm/runs", json={**body, "agent": "nope"})).status_code == 404
    wrong = {"agent": "binary-reverser", "scope": {"type": "case", "case_id": case_id}}
    assert (await client.post("/llm/runs", json=wrong)).status_code == 400
    missing = {"agent": "case-investigator", "scope": {"type": "case", "case_id": "nope"}}
    assert (await client.post("/llm/runs", json=missing)).status_code == 404
    unanalysed = {
        "agent": "binary-reverser",
        "scope": {"type": "file", "result_id": "r1", "path": "/x"},
    }
    assert (await client.post("/llm/runs", json=unanalysed)).status_code == 404


async def test_run_drives_the_tool_loop_and_keeps_the_answer(client, domain_result, monkeypatch):
    uid = await _login(client)
    case_id = await _seed_case(client, uid, domain_result)
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    fake = FakeClient(
        [
            _tool("get_result_section", {"result_id": "r0", "section": "whois"}),
            _tool("get_result_section", {"result_id": "not-mine", "section": "dns"}),
            _text("## Bottom line\nBoth domains share an IP."),
        ]
    )
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: fake)
    r = await client.post(
        "/llm/runs",
        json={
            "agent": "case-investigator",
            "scope": {"type": "case", "case_id": case_id},
            "question": "What ties these together?",
        },
    )
    assert r.status_code == 202 and r.json()["status"] == "running"
    run = await _wait(client, r.json()["id"])
    assert run["status"] == "done" and run["output_md"].startswith("## Bottom line")
    assert [s["ok"] for s in run["steps"]] == [True, False]
    assert run["input_tokens"] == 30 and fake.closed
    # The evidence and the question reached the model; the provider key did not.
    first = fake.calls[0]["messages"][0]["content"]
    assert (
        "<evidence>" in first and "evil-one.com" in first and "What ties these together?" in first
    )
    assert "sk-ant" not in json.dumps(fake.calls, default=str)
    assert "senior cyber threat intelligence analyst" in fake.calls[0]["system"]
    # Saved: listed for the case, readable again, and counted by the checklist.
    listed = (await client.get("/llm/runs", params={"case_id": case_id})).json()
    assert len(listed) == 1 and "output_md" not in listed[0] and listed[0]["step_count"] == 2
    steps = {s["id"]: s["done"] for s in (await client.get("/onboarding")).json()["steps"]}
    assert steps["llm_run"] and steps["case"] and steps["scan"] and not steps["api_key"]
    assert (await client.delete(f"/llm/runs/{run['id']}")).status_code == 200
    assert (await client.get(f"/llm/runs/{run['id']}")).status_code == 404


async def test_file_run_gets_the_file_digest(client, domain_result, monkeypatch):
    uid = await _login(client)
    await _seed_case(client, uid, domain_result)
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    fake = FakeClient([_text("It is a downloader.")])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: fake)
    r = await client.post(
        "/llm/runs",
        json={
            "agent": "binary-reverser",
            "scope": {"type": "file", "result_id": "r0", "path": "/update.exe"},
        },
    )
    run = await _wait(client, r.json()["id"])
    assert run["status"] == "done" and run["title"] == "evil-one.com /update.exe"
    evidence = fake.calls[0]["messages"][0]["content"]
    assert "fcn.beacon" in evidence and "4d 5a" not in evidence
    assert {t["name"] for t in fake.calls[0]["tools"]} >= {"get_function", "list_functions"}


_ANSWER_WITH_CODE = """## What it is

A downloader.

```
not part of the cleaned source
```

## Cleaned source

### `fcn.beacon` (0x401000)

```c
int beacon(char *host) {
    return http_get(host);  // inferred from the imports
}
```

### config decoder

```python
key = 0x5a
```
"""


async def test_reverser_code_is_saved_under_the_file_and_the_report_is_kept(
    client, domain_result, monkeypatch
):
    uid = await _login(client)
    await _seed_case(client, uid, domain_result)
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    body = {
        "agent": "binary-reverser",
        "scope": {"type": "file", "result_id": "r0", "path": "/update.exe"},
    }
    monkeypatch.setattr(
        runner, "build_client", lambda *a, **k: FakeClient([_text(_ANSWER_WITH_CODE)])
    )
    run = await _wait(client, (await client.post("/llm/runs", json=body)).json()["id"])
    assert run["status"] == "done" and "## What it is" in run["output_md"]  # report untouched
    assert run["steps"][-1]["tool"] == "cleaned_source"

    full = (await client.get("/results/r0/efa-entry", params={"path": "/update.exe"})).json()
    (saved,) = full["ai_source"]
    assert saved["run_id"] == run["id"] and saved["model"] == "fake-1"
    assert [(b["title"], b["language"], b["lines"]) for b in saved["blocks"]] == [
        ("fcn.beacon (0x401000)", "c", 3),
        ("config decoder", "python", 1),
    ]
    assert "http_get(host)" in saved["blocks"][0]["source"]
    assert all("not part of" not in b["source"] for b in saved["blocks"])
    # The result keeps the titles only; the code stays with the file's full analysis.
    lean = next(e for e in state._stores[uid]["r0"]["efa"] if e["path"] == "/update.exe")
    assert lean["ai_source"][0]["blocks"][0]["title"] == "fcn.beacon (0x401000)"
    assert "source" not in lean["ai_source"][0]["blocks"][0]

    # A second run is added in front; an answer without the section saves nothing.
    monkeypatch.setattr(
        runner, "build_client", lambda *a, **k: FakeClient([_text(_ANSWER_WITH_CODE)])
    )
    again = await _wait(client, (await client.post("/llm/runs", json=body)).json()["id"])
    monkeypatch.setattr(
        runner, "build_client", lambda *a, **k: FakeClient([_text("Nothing to rebuild.")])
    )
    await _wait(client, (await client.post("/llm/runs", json=body)).json()["id"])
    full = (await client.get("/results/r0/efa-entry", params={"path": "/update.exe"})).json()
    assert [r["run_id"] for r in full["ai_source"]] == [again["id"], run["id"]]


def test_cleaned_source_reads_only_its_own_section():
    blocks = runner.cleaned_source(_ANSWER_WITH_CODE + "\n## Next steps\n\n```c\nlater();\n```\n")
    assert [b["title"] for b in blocks] == ["fcn.beacon (0x401000)", "config decoder"]
    assert runner.cleaned_source("No section here.\n\n```c\nx();\n```") == []
    assert runner.cleaned_source("## Cleaned source\n\nNothing recovered.") == []


async def test_refusal_and_provider_errors_are_recorded(client, domain_result, monkeypatch):
    from app.llm.base import LLMError

    uid = await _login(client)
    case_id = await _seed_case(client, uid, domain_result)
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    body = {"agent": "explainer", "scope": {"type": "case", "case_id": case_id}}

    monkeypatch.setattr(
        runner, "build_client", lambda *a, **k: FakeClient([_text("declined", "refusal")])
    )
    run = await _wait(client, (await client.post("/llm/runs", json=body)).json()["id"])
    assert run["status"] == "refused" and run["error"] == "declined"

    class Broken(FakeClient):
        async def turn(self, *a, **k):
            raise LLMError("The provider rejected the API key.")

    monkeypatch.setattr(runner, "build_client", lambda *a, **k: Broken([]))
    run = await _wait(client, (await client.post("/llm/runs", json=body)).json()["id"])
    assert run["status"] == "error" and "API key" in run["error"]


async def test_run_stops_at_the_step_limit(client, domain_result, monkeypatch):
    uid = await _login(client)
    case_id = await _seed_case(client, uid, domain_result)
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    monkeypatch.setattr(settings, "llm_max_steps", 2)
    fake = FakeClient([_tool("list_results", {}), _tool("list_results", {}), _text("Final.")])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: fake)
    body = {"agent": "explainer", "scope": {"type": "case", "case_id": case_id}}
    run = await _wait(client, (await client.post("/llm/runs", json=body)).json()["id"])
    assert run["status"] == "done" and run["output_md"] == "Final." and len(run["steps"]) == 2
    assert "tool budget" in json.dumps(fake.calls[-1]["messages"], default=str)


async def test_runs_and_results_are_private_to_their_owner(client, domain_result, monkeypatch):
    uid = await _login(client, "alice")
    case_id = await _seed_case(client, uid, domain_result)
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    monkeypatch.setattr(
        runner, "build_client", lambda *a, **k: FakeClient([_text("secret finding")])
    )
    body = {"agent": "explainer", "scope": {"type": "case", "case_id": case_id}}
    run_id = (await client.post("/llm/runs", json=body)).json()["id"]
    await _wait(client, run_id)
    await client.post("/auth/logout")
    await _login(client, "mallory")
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-other-key-wxyz"}
    )
    assert (await client.get(f"/llm/runs/{run_id}")).status_code == 404
    assert (await client.delete(f"/llm/runs/{run_id}")).status_code == 404
    assert (await client.get("/llm/runs")).json() == []
    assert (await client.post("/llm/runs", json=body)).status_code == 404
    other = {"agent": "result-triage", "scope": {"type": "result", "result_id": "r0"}}
    assert (await client.post("/llm/runs", json=other)).status_code == 404


async def test_disabled_assistant_rejects_everything(client, monkeypatch):
    await _login(client)
    monkeypatch.setattr(settings, "llm_enabled", False)
    assert (await client.get("/llm/status")).json()["enabled"] is False
    assert (await client.get("/llm/settings")).status_code == 403
    body = {"agent": "explainer", "scope": {"type": "node", "node": {"label": "x"}}}
    assert (await client.post("/llm/runs", json=body)).status_code == 403


async def test_assistant_routes_require_authentication(client):
    for path in ("/llm/status", "/llm/runs", "/llm/settings", "/onboarding"):
        assert (await client.get(path)).status_code == 401


def test_interrupted_runs_are_closed_on_startup():
    state._llm_runs_for("u")["a"] = {"id": "a", "status": "running"}
    state._llm_runs_for("u")["b"] = {"id": "b", "status": "done"}
    assert runner.mark_interrupted() == 1
    assert state._llm_runs_for("u")["a"]["status"] == "error"


# ── OpenAI-compatible client ──────────────────────────────────────────────────


async def test_openai_client_maps_tool_calls_and_errors():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        body = json.loads(request.content)
        seen["body"] = body
        if body["model"] == "bad":
            return httpx.Response(401, json={"error": {"message": "bad key"}})
        return httpx.Response(
            200,
            json={
                "model": "m-1",
                "usage": {"prompt_tokens": 7, "completion_tokens": 3},
                "choices": [
                    {
                        "finish_reason": "tool_calls",
                        "message": {
                            "content": None,
                            "tool_calls": [
                                {
                                    "id": "t1",
                                    "function": {"name": "list_results", "arguments": "{}"},
                                },
                                {"id": "t2", "function": {"name": "x", "arguments": "{not json"}},
                            ],
                        },
                    }
                ],
            },
        )

    c = OpenAIClient("key-1", "m", "http://llm.internal/v1/")
    await c._client.aclose()
    c._client = httpx.AsyncClient(transport=httpx.MockTransport(handler), headers={"Authorization": "Bearer key-1"})  # fmt: skip
    tools = [{"name": "list_results", "description": "d", "parameters": {"type": "object"}}]
    reply = await c.turn("sys", [c.user_message("hi")], tools)
    assert (
        seen["url"] == "http://llm.internal/v1/chat/completions" and seen["auth"] == "Bearer key-1"
    )
    assert seen["body"]["messages"][0] == {"role": "system", "content": "sys"}
    assert seen["body"]["tools"][0]["function"]["name"] == "list_results"
    assert reply.stop == "tool_use" and [t.name for t in reply.tool_calls] == ["list_results", "x"]
    assert reply.tool_calls[1].input == {} and reply.input_tokens == 7
    c.model = "bad"
    from app.llm.base import LLMError

    with pytest.raises(LLMError, match="API key"):
        await c.turn("sys", [c.user_message("hi")], [])
    await c.close()


# ── Static assets ─────────────────────────────────────────────────────────────


async def test_static_route_serves_only_first_party_scripts_and_styles(client):
    r = await client.get("/static/assistant.js")
    assert r.status_code == 200 and "javascript" in r.headers["content-type"]
    assert (await client.get("/static/assistant.css")).status_code == 200
    for name in ("index.html", "admin.html", "..%2Fapp%2Fconfig.py", "favicon.svg", "nope.js"):
        assert (await client.get(f"/static/{name}")).status_code == 404


async def test_app_page_loads_the_assistant(client):
    page = (await client.get("/app")).text
    assert "/static/assistant.js" in page and 'id="btn-assistant"' in page
    assert "HBGAI.openCase" in page and "HBGAI.openFile" in page


# ── Live model listing ────────────────────────────────────────────────────────


def _mock_models(monkeypatch, handler):
    from app.llm import providers

    real = httpx.AsyncClient

    def factory(**kwargs):
        kwargs.pop("transport", None)
        return real(transport=httpx.MockTransport(handler), **kwargs)

    monkeypatch.setattr(providers.httpx, "AsyncClient", factory)


async def test_openai_models_are_listed_without_non_chat_families(monkeypatch):
    from app.llm.base import LLMError
    from app.llm.providers import list_models

    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"], seen["auth"] = str(request.url), request.headers.get("authorization")
        if request.headers.get("authorization") == "Bearer bad":
            return httpx.Response(401, json={"error": "nope"})
        ids = ["gpt-b", "gpt-a", "text-embedding-3-large", "whisper-1", "gpt-image-1", "tts-1"]
        return httpx.Response(200, json={"data": [{"id": i} for i in ids]})

    _mock_models(monkeypatch, handler)
    assert await list_models("openai", "k1", "") == ["gpt-b", "gpt-a"]
    assert seen == {"url": "https://api.openai.com/v1/models", "auth": "Bearer k1"}
    # A self-hosted server keeps every model it reports and needs no key.
    assert "whisper-1" in await list_models("openai_compatible", "", "http://ollama:11434/v1/")
    assert seen["url"] == "http://ollama:11434/v1/models" and seen["auth"] is None
    with pytest.raises(LLMError, match="API key"):
        await list_models("openai", "bad", "")
    with pytest.raises(LLMError, match="key first"):
        await list_models("openai", "", "")


async def test_models_route_uses_the_stored_key_and_guards_custom_endpoints(client, monkeypatch):
    from app.routes import llm as llm_routes

    calls = []

    async def fake_list(provider, key, url):
        calls.append((provider, key, url))
        return ["m-2", "m-1"]

    monkeypatch.setattr(llm_routes, "list_models", fake_list)
    uid = await _login(client)
    # Typed key, not saved yet.
    r = await client.post("/llm/models", json={"provider": "openai", "api_key": "typed-key"})
    assert r.json() == {"ok": True, "models": ["m-2", "m-1"], "default": ""}
    assert calls[-1] == ("openai", "typed-key", "")
    # No key in the request: the caller's stored key is used and never echoed.
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    r = await client.post("/llm/models", json={"provider": "anthropic"})
    assert calls[-1] == ("anthropic", "sk-ant-test-key-abcd", "") and "sk-ant" not in r.text
    # A stored key is only ever sent to the provider it was saved for.
    await client.post("/llm/models", json={"provider": "openai"})
    assert calls[-1] == ("openai", "", "")
    # A non-admin cannot aim the lookup at an arbitrary host, nor use the instance key.
    body = {"provider": "openai_compatible", "base_url": "http://169.254.169.254/v1"}
    assert (await client.post("/llm/models", json=body)).status_code == 403
    assert (
        await client.post("/llm/models", json={"provider": "openai", "instance": True})
    ).status_code == 403
    r = await client.post("/llm/models", json={"provider": "openai", "base_url": "http://evil.example/v1", "api_key": "k"})  # fmt: skip
    assert calls[-1] == ("openai", "k", "")  # base URL ignored for a preset provider
    auth_module._users[uid].is_admin = True
    r = await client.post("/llm/models", json={**body, "base_url": "http://ollama:11434/v1"})
    assert r.status_code == 200 and calls[-1] == ("openai_compatible", "", "http://ollama:11434/v1")


async def test_models_route_reports_provider_errors(client, monkeypatch):
    from app.llm.base import LLMError
    from app.routes import llm as llm_routes

    async def broken(provider, key, url):
        raise LLMError("The provider rejected the API key.")

    monkeypatch.setattr(llm_routes, "list_models", broken)
    await _login(client)
    r = await client.post("/llm/models", json={"provider": "openai", "api_key": "k"})
    assert r.status_code == 200 and r.json()["ok"] is False and "API key" in r.json()["detail"]


# ── Follow-up runs ────────────────────────────────────────────────────────────


async def test_follow_up_carries_the_earlier_answer(client, domain_result, monkeypatch):
    uid = await _login(client)
    case_id = await _seed_case(client, uid, domain_result)
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    first = FakeClient([_text("The two domains share one server.")])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: first)
    body = {"agent": "case-investigator", "scope": {"type": "case", "case_id": case_id}}
    run1 = await _wait(client, (await client.post("/llm/runs", json=body)).json()["id"])

    second = FakeClient([_text("Because the certificate is self-signed.")])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: second)
    follow = {**body, "question": "Why are you sure?", "follow_up_of": run1["id"]}
    run2 = await _wait(client, (await client.post("/llm/runs", json=follow)).json()["id"])
    assert run2["status"] == "done" and run2["follow_up_of"] == run1["id"]
    sent = second.calls[0]["messages"][0]["content"]
    assert "<previous_analysis>" in sent and "The two domains share one server." in sent
    assert "Why are you sure?" in sent and "<evidence>" in sent

    # A follow-up needs a question and a finished run of the same account.
    assert (await client.post("/llm/runs", json={**follow, "question": " "})).status_code == 400
    assert (
        await client.post("/llm/runs", json={**follow, "follow_up_of": "nope"})
    ).status_code == 404
    await client.post("/auth/logout")
    await _login(client, "mallory")
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-other-key-wxyz"}
    )
    node = {"agent": "explainer", "scope": {"type": "node", "node": {"label": "x"}}}
    r = await client.post("/llm/runs", json={**node, "question": "q", "follow_up_of": run1["id"]})
    assert r.status_code == 404


async def test_node_run_keeps_its_node_for_follow_ups(client, monkeypatch):
    await _login(client)
    await client.put(
        "/llm/settings", json={"provider": "anthropic", "api_key": "sk-ant-test-key-abcd"}
    )
    fake = FakeClient([_text("A name server.")])
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: fake)
    scope = {
        "type": "node",
        "node": {"label": "ns1.example.net", "type": "ns"},
        "selection": "x" * 50,
    }
    run = await _wait(client, (await client.post("/llm/runs", json={"agent": "explainer", "scope": scope})).json()["id"])  # fmt: skip
    assert run["scope"]["node"]["label"] == "ns1.example.net" and "selection" not in run["scope"]
    assert "ns1.example.net" in fake.calls[0]["messages"][0]["content"]
    assert fake.calls[0]["tools"] == []  # nothing to look up without results


# ── Hosted OpenAI-compatible services (OpenRouter, DeepSeek, Kimi) ────────────


def test_hosted_presets_have_fixed_addresses_any_account_can_use():
    from app.llm.providers import PROVIDERS

    for name in ("openrouter", "deepseek", "moonshot"):
        meta = PROVIDERS[name]
        assert meta["base_url"].startswith("https://") and not meta["custom_url"]
        assert meta["needs_key"]


async def test_preset_provider_is_usable_with_a_personal_key(client):
    await _login(client)
    r = await client.put(
        "/llm/settings",
        json={
            "provider": "openrouter",
            "model": "deepseek/some-model",
            "api_key": "sk-or-test-0000",
        },
    )
    assert r.status_code == 200
    status = (await client.get("/llm/status")).json()
    assert status["configured"] and status["provider"] == "openrouter"
    # A model is required: there is no default for an aggregator.
    r = await client.put(
        "/llm/settings", json={"provider": "moonshot", "api_key": "sk-test-000000"}
    )
    assert r.status_code == 400


async def test_openrouter_listing_keeps_only_models_that_can_call_tools(monkeypatch):
    from app.llm.providers import list_models

    def handler(request: httpx.Request) -> httpx.Response:
        rows = [
            {"id": "moonshotai/kimi-x", "supported_parameters": ["tools", "temperature"]},
            {"id": "deepseek/deepseek-y", "supported_parameters": ["tools"]},
            {"id": "vendor/no-tools", "supported_parameters": ["temperature"]},
        ]
        return httpx.Response(200, json={"data": rows})

    _mock_models(monkeypatch, handler)
    assert await list_models("openrouter", "k", "") == ["deepseek/deepseek-y", "moonshotai/kimi-x"]


def _openai_with(handler) -> OpenAIClient:
    c = OpenAIClient("key-1", "m", "https://api.deepseek.com/v1", provider="deepseek")
    c._client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    return c


async def test_reasoning_content_survives_the_tool_loop():
    """Thinking models reject the next turn when their reasoning is dropped."""
    bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        bodies.append(json.loads(request.content))
        if len(bodies) == 1:
            message = {
                "role": "assistant",
                "content": "",
                "reasoning_content": "I should list the results first.",
                "refusal": None,
                "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "list_results", "arguments": "{}"}}],
            }  # fmt: skip
            return httpx.Response(
                200, json={"choices": [{"finish_reason": "tool_calls", "message": message}]}
            )
        return httpx.Response(
            200, json={"choices": [{"finish_reason": "stop", "message": {"content": "done"}}]}
        )

    c = _openai_with(handler)
    tools = [{"name": "list_results", "description": "d", "parameters": {"type": "object"}}]
    messages = [c.user_message("hi")]
    reply = await c.turn("sys", messages, tools)
    messages.append(reply.raw)
    messages.extend(c.tool_result_messages([ToolResult(reply.tool_calls[0], "[]")]))
    final = await c.turn("sys", messages, tools)
    assert final.text == "done"
    replayed = bodies[1]["messages"][2]
    assert replayed["reasoning_content"] == "I should list the results first."
    assert replayed["tool_calls"][0]["id"] == "t1" and "refusal" not in replayed
    assert bodies[1]["messages"][3] == {"role": "tool", "tool_call_id": "t1", "content": "[]"}
    await c.close()


async def test_model_without_tool_support_answers_from_the_digest(
    client, domain_result, monkeypatch
):
    bodies = []

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content)
        bodies.append(body)
        if "tools" in body:
            err = {"message": "No endpoints found that support tool use."}
            return httpx.Response(404, json={"error": err})
        return httpx.Response(200, json={"choices": [{"finish_reason": "stop", "message": {"content": "From the digest."}}]})  # fmt: skip

    uid = await _login(client)
    case_id = await _seed_case(client, uid, domain_result)
    await client.put(
        "/llm/settings",
        json={"provider": "openrouter", "model": "x/y", "api_key": "sk-or-test-0000"},
    )
    monkeypatch.setattr(runner, "build_client", lambda *a, **k: _openai_with(handler))
    body = {"agent": "case-investigator", "scope": {"type": "case", "case_id": case_id}}
    run = await _wait(client, (await client.post("/llm/runs", json=body)).json()["id"])
    assert run["status"] == "done" and run["output_md"] == "From the digest."
    assert [("tools" in b) for b in bodies] == [True, False]
    assert run["steps"][0]["tool"] == "notice" and "cannot call tools" in run["steps"][0]["detail"]


async def test_a_real_404_is_still_reported():
    from app.llm.base import LLMError

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(404, json={"error": {"message": "model not found"}})

    c = _openai_with(handler)
    with pytest.raises(LLMError, match="not found"):
        await c.turn(
            "sys", [c.user_message("hi")], [{"name": "t", "description": "d", "parameters": {}}]
        )
    assert c.tools_unsupported is False
    await c.close()
