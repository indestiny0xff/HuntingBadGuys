"""The reverse agent may start a file tool, only in a run a person started on
a file they could analyse themselves."""

from __future__ import annotations

import pytest

from app import blobs, state
from app.llm import agents as agents_mod
from app.llm.tools import ALL_TOOLS, Toolbox
from app.services import go_svc
from tests.test_go import _RAW, _elf


@pytest.fixture
async def go_result():
    """A stored result holding one Go program whose symbols were not recovered."""
    uid, rid = "u-tools", "r-tools"
    entry = {"path": "/agent.bin", "file_type": "elf", "is_go": True, "_raw": _elf()}
    lean = await blobs.put(rid, entry)
    result = {"_id": rid, "target": "sample", "kind": "file", "efa": [lean]}
    state._stores.setdefault(uid, {})[rid] = result
    yield uid, result
    state._stores.pop(uid, None)
    await blobs.delete(rid)


def _fake_goresym(monkeypatch):
    calls = []

    async def analyse(data):
        calls.append(len(data))
        return go_svc._shape(_RAW, len(data))

    monkeypatch.setattr(go_svc, "analyse", analyse)
    return calls


def test_the_reverser_has_the_tool():
    assert "run_file_tool" in agents_mod.get("binary-reverser").tools


async def test_runner_hands_it_over_only_for_a_run_on_one_file():
    """A case, result or graph run never gets it, whatever the agent lists."""
    import inspect

    from app.llm import runner

    source = inspect.getsource(runner._execute)
    assert "scope.owner if scope.entry is not None and scope.may_analyse else None" in source
    assert "Toolbox(scope.results, list(agent.tools), owner=analyse_as)" in source


def test_tool_is_withheld_without_the_right_to_analyse(go_result):
    _, result = go_result
    names = lambda box: {spec["name"] for spec in box.specs()}  # noqa: E731
    assert "run_file_tool" not in names(Toolbox([result], list(ALL_TOOLS)))
    assert "run_file_tool" in names(Toolbox([result], list(ALL_TOOLS), owner="u-tools"))


async def test_agent_recovers_go_symbols_when_it_asks(go_result, monkeypatch):
    uid, result = go_result
    calls = _fake_goresym(monkeypatch)
    box = Toolbox([result], list(ALL_TOOLS), owner=uid)
    args = {"result_id": "r-tools", "path": "/agent.bin"}

    out, err = await box.call("search_go_symbols", {**args, "query": "grab"})
    assert err and "No Go symbols" in out  # nothing yet

    out, err = await box.call("run_file_tool", {**args, "tool": "go"})
    assert not err and "example.test/stealer" in out and len(calls) == 1
    # Kept with the file, exactly as the button does: the result has the summary.
    assert result["efa"][0]["go"]["module"] == "example.test/stealer"
    assert "go_symbols" not in result["efa"][0]["go"]

    out, err = await box.call("search_go_symbols", {**args, "query": "grab"})
    assert not err and "grab.Cookies" in out

    out, err = await box.call("run_file_tool", {**args, "tool": "go"})
    assert err and "already ran" in out and len(calls) == 1  # not run twice


async def test_a_tool_that_does_not_apply_is_refused_and_runs_are_limited(go_result, monkeypatch):
    uid, result = go_result
    box = Toolbox([result], list(ALL_TOOLS), owner=uid)
    args = {"result_id": "r-tools", "path": "/agent.bin"}
    out, err = await box.call("run_file_tool", {**args, "tool": "java"})
    assert err and "Not a Java archive" in out
    out, err = await box.call("run_file_tool", {**args, "tool": "shell"})
    assert err and "Unknown tool" in out
    for _ in range(3):
        await box.call("run_file_tool", {**args, "tool": "javascript"})
    out, err = await box.call("run_file_tool", {**args, "tool": "javascript"})
    assert err and "already started" in out


async def test_no_owner_means_no_analysis(go_result, monkeypatch):
    _, result = go_result
    calls = _fake_goresym(monkeypatch)
    box = Toolbox([result], list(ALL_TOOLS))
    out, err = await box.call(
        "run_file_tool", {"result_id": "r-tools", "path": "/agent.bin", "tool": "go"}
    )
    assert err and calls == []
