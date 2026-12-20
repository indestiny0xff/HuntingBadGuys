"""Agent run lifecycle: resolve the scope, build the evidence, drive the tool
loop in the background and keep the answer.

A run is a plain dict stored in ``state._user_llm_runs`` and mirrored to the
``llm_runs`` table, so an analysis is read back later instead of being paid
for again.
"""

from __future__ import annotations

import asyncio
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from .. import blobs, iam, repo, state
from .. import db as _db
from ..config import settings
from ..models import LLMScope, UserInDB
from ..security import sanitize_for_log
from . import agents as agents_mod
from . import context as ctx
from .base import LLMError, ToolResult
from .config import Resolved
from .providers import build_client
from .tools import Toolbox

log = logging.getLogger(__name__)

_tasks: dict[str, asyncio.Task] = {}
_FINISH_NOTE = (
    "You have used the tool budget for this run. Do not call any more tools: "
    "write your final answer now from what you have gathered, and say what you "
    "could not check."
)


class ScopeError(Exception):
    """The requested scope cannot be analysed. ``status`` is the HTTP status."""

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Scope resolution ──────────────────────────────────────────────────────────


class _Scope:
    """Resolved scope: the results a run may read and how to describe them."""

    def __init__(self, user: UserInDB, scope: LLMScope) -> None:
        """Resolve and authorise the scope. Raises ScopeError, or the 403/404 of
        ``app.iam`` when the caller may not run agents on it."""
        self.uid = user.id
        self.owner = user.id  # account holding the result (for stored patches)
        self.scope = scope
        self.case: dict | None = None
        self.results: list[dict] = []
        self.result: dict | None = None
        self.entry: dict | None = None
        self.title = ""
        self.previous: dict | None = None  # finished run this one follows up on
        self.may_analyse = False  # the person may start file tools on the result
        kind = scope.type

        if kind in ("result", "file"):
            self.owner, self.result = iam.authorize_result(
                user, None, scope.result_id or "", "llm.run"
            )
            self.results = [self.result]
            try:
                iam.authorize_result(user, None, scope.result_id or "", "scan.run")
                self.may_analyse = True
            except Exception:
                self.may_analyse = False
            self.title = str(self.result.get("target", ""))
            case = repo.find_case(self.result.get("case_id"))[1]
            self.case = case.model_dump() if case else None
            if kind == "file":
                self.entry = next(
                    (e for e in self.result.get("efa") or [] if e.get("path") == scope.path), None
                )
                if not self.entry:
                    raise ScopeError(
                        "This file has not been analysed yet. Run EFA on the result first.", 404
                    )
                self.title = f"{self.title} {scope.sub_path or scope.path}"
            return

        if not scope.case_id:
            if kind == "node":
                iam.require_any(user, None, "llm.run")
                self.title = str((scope.node or {}).get("label", "node"))[:120]
                return
            raise ScopeError("Select a case first")
        if kind == "report" and settings.iam_shared_reports:
            # Reports are shared instance-wide in this mode (see routes/store.py).
            iam.require_any(user, None, "llm.run")
            case = repo.find_case(scope.case_id)[1]
            if case is None:
                raise ScopeError("Case not found", 404)
        else:
            _, case = iam.authorize_case(user, None, scope.case_id, "llm.run")
        self.case = case.model_dump()
        self.results = [r for _, r in repo.case_results(scope.case_id)]
        if not self.results and kind != "node":
            raise ScopeError("This case has no results yet. Scan a target into it first.")
        name = self.case.get("name", "")
        self.title = {
            "graph": f"Graph: {name}",
            "report": f"Report: {name}",
            "node": str((scope.node or {}).get("label", name))[:120],
        }.get(kind, name)

    def evidence(self, budget: int) -> dict[str, Any]:
        kind = self.scope.type
        if kind == "result":
            return {"result": ctx.result_digest(self.result or {})}
        if kind == "file":
            result = self.result or {}
            return {
                "served_from": {
                    "target": result.get("target"),
                    "final_url": result.get("final_url"),
                    "result_id": result.get("_id"),
                    "path": self.scope.path,
                    "sub_path": self.scope.sub_path,
                },
                "file": ctx.file_digest(self.entry or {}, self.scope.sub_path, budget),
            }
        if kind in ("graph", "node"):
            from ..routes.graph import build_case_graph

            out: dict[str, Any] = {}
            if kind == "node" and self.scope.node:
                out["selected_node"] = ctx.compact(self.scope.node, 400, 60)
            if self.results:
                out["case"] = {"name": (self.case or {}).get("name")}
                out["shared_attributes"] = ctx.pivots(self.results)
                out["graph"] = ctx.graph_digest(build_case_graph(self.results), budget // 2)
            return out
        return ctx.case_digest(self.case, self.results, budget)


# ── Run records ───────────────────────────────────────────────────────────────


# ── Code the agent reconstructed, kept under the file ───────────────────────

_CLEANED_HEADING = re.compile(r"^(#{1,6})[ \t]*cleaned[ \t]+source\b.*$", re.I | re.M)
_FENCE = re.compile(r"^```[ \t]*([A-Za-z0-9_+#.-]*)[^\n]*\n(.*?)^```[ \t]*$", re.S | re.M)
_ANY_HEADING = re.compile(r"^(#{1,6})[ \t]+(.+?)[ \t#]*$", re.M)
_MAX_AI_BLOCKS = 40
_MAX_AI_BLOCK = 60_000
_MAX_AI_RUNS = 5


def cleaned_source(text: str) -> list[dict[str, Any]]:
    """The code blocks of an answer's "Cleaned source" section, each with the
    heading above it as title."""
    start = _CLEANED_HEADING.search(text or "")
    if not start:
        return []
    level = len(start.group(1))
    body = text[start.end() :]
    for heading in _ANY_HEADING.finditer(body):
        if len(heading.group(1)) <= level:  # the next section of the report
            body = body[: heading.start()]
            break
    blocks: list[dict[str, Any]] = []
    for index, fence in enumerate(_FENCE.finditer(body)):
        source = fence.group(2).rstrip()
        if not source.strip():
            continue
        above = body[: fence.start()]
        titles = [h for h in _ANY_HEADING.finditer(above)]
        previous = body.rfind("```", 0, fence.start())
        title = (
            re.sub(r"[`*]", "", titles[-1].group(2)).strip()
            if titles and titles[-1].start() > previous
            else ""
        )
        blocks.append(
            {
                "title": (title or f"Block {index + 1}")[:200],
                "language": fence.group(1).lower()[:30],
                "lines": source.count("\n") + 1,
                "source": source[:_MAX_AI_BLOCK],
            }
        )
        if len(blocks) >= _MAX_AI_BLOCKS:
            break
    return blocks


async def _keep_cleaned_source(run: dict, agent: agents_mod.Agent, scope: _Scope) -> None:
    """Save the code a file-scoped run reconstructed under that file, so the
    file view shows it. It is the model's writing, stored and labelled as such."""
    if scope.entry is None or not scope.result:
        return
    blocks = cleaned_source(run.get("output_md") or "")
    if not blocks:
        return
    rid = str(scope.result.get("_id"))
    entry = await blobs.full_entry(rid, scope.entry)
    kept = [r for r in entry.get("ai_source") or [] if r.get("run_id") != run["id"]]
    entry["ai_source"] = [
        {
            "run_id": run["id"],
            "agent": agent.label or agent.name,
            "model": run.get("model") or "",
            "created_at": _now(),
            "blocks": blocks,
        },
        *kept,
    ][:_MAX_AI_RUNS]
    lean = await blobs.put(rid, entry)
    scope.result["efa"] = [
        lean if e.get("path") == entry.get("path") else e for e in scope.result.get("efa") or []
    ]
    await _db.get_db().patch_result(scope.owner, rid, {"efa": scope.result["efa"]})
    run["steps"].append(
        {
            "tool": "cleaned_source",
            "detail": f"{len(blocks)} block(s) saved under the file (AI cleaned source)",
            "ok": True,
        }
    )


def summary(run: dict) -> dict:
    """List view of a run: everything except the full answer."""
    out = {k: v for k, v in run.items() if k not in ("output_md", "steps")}
    out["step_count"] = len(run.get("steps") or [])
    # Plain-text teaser: markdown marks would show up raw in the list.
    out["excerpt"] = " ".join(re.sub(r"[*#`|>_]+", " ", run.get("output_md") or "").split())[:220]
    return out


def running_count(uid: str) -> int:
    return sum(1 for r in state._llm_runs_for(uid).values() if r.get("status") == "running")


def mark_interrupted() -> int:
    """Called after hydration: a run still 'running' was cut off by a restart."""
    count = 0
    for runs in state._user_llm_runs.values():
        for run in runs.values():
            if run.get("status") == "running":
                run["status"] = "error"
                run["error"] = "Interrupted by a server restart. Run it again."
                run["finished_at"] = _now()
                count += 1
    return count


async def delete_run(uid: str, run_id: str) -> bool:
    task = _tasks.pop(run_id, None)
    if task and not task.done():
        task.cancel()
    existed = state._llm_runs_for(uid).pop(run_id, None) is not None
    if existed:
        await _db.get_db().delete_llm_run(uid, run_id)
    return existed


async def drop_user(uid: str) -> None:
    """Forget every run of a deleted account (the database cascades on its own)."""
    for run_id in list(state._llm_runs_for(uid)):
        task = _tasks.pop(run_id, None)
        if task and not task.done():
            task.cancel()
    state._user_llm_runs.pop(uid, None)


# ── Execution ─────────────────────────────────────────────────────────────────


async def _prepare(run: dict, agent: agents_mod.Agent, scope: _Scope) -> None:
    """Deterministic work done before the model is involved."""
    if agent.prepare != "disassemble" or scope.entry is None:
        return
    binary = ctx.find_binary(scope.entry, scope.scope.sub_path)
    if not binary or not binary.get("hex_dump"):
        return
    # A disassembly made before functions were ranked and indexed is redone once.
    old = binary.get("disasm")
    if old and (old.get("error") or "index" in old):
        return
    file_type = scope.entry.get("file_type")
    if file_type not in ("pe", "elf", "binary", "apk", "ipa"):
        return
    from ..services import disasm_svc

    step = {"tool": "disassemble", "detail": "radare2 disassembly and decompilation", "ok": True}
    run["steps"].append(step)
    rid = str((scope.result or {}).get("_id"))
    # The whole file when it is larger than its hex dump (top-level binaries only).
    raw = (
        await blobs.get_raw(rid, str(scope.entry.get("path", "")))
        if binary is scope.entry
        else None
    )
    result = await disasm_svc.analyse(
        binary["hex_dump"],
        {"apk": "elf", "ipa": "binary"}.get(str(file_type), str(file_type)),
        **({"data": raw} if raw else {}),
    )
    if old and result.get("error"):
        step["ok"] = False
        step["detail"] = f"radare2: {result['error']} (kept the earlier disassembly)"
        return
    binary["disasm"] = result
    step["ok"] = not result.get("error")
    if result.get("error"):
        step["detail"] = f"radare2: {result['error']}"
    # Keep the disassembly like the DDV button does, so it is not recomputed.
    stored = scope.result or {}
    rid = str(stored.get("_id"))
    lean = await blobs.put(rid, scope.entry)
    stored["efa"] = [
        lean if e.get("path") == scope.entry.get("path") else e for e in stored.get("efa") or []
    ]
    await _db.get_db().patch_result(scope.owner, rid, {"efa": stored["efa"]})


def _request_text(agent: agents_mod.Agent, scope: _Scope, question: str, evidence: dict) -> str:
    parts = [f"<evidence>\n{ctx.to_json(evidence)}\n</evidence>"]
    if scope.scope.selection:
        parts.append(
            "<selected_text>\n"
            + ctx.clip_text(scope.scope.selection, 20_000)
            + "\n</selected_text>"
        )
    if scope.previous:
        # The agent is stateless between runs: a follow-up carries the earlier
        # exchange so the analyst can drill into an answer without restating it.
        earlier = scope.previous
        parts.append(
            "<previous_analysis>\n<question>"
            + (earlier.get("question") or f"Standard {earlier.get('agent_label', '')} analysis")
            + "</question>\n<answer>\n"
            + ctx.clip_text(earlier.get("output_md") or "", 30_000)
            + "\n</answer>\n</previous_analysis>"
        )
    request = question.strip() or f"Run your {agent.label.lower()} analysis on this evidence."
    parts.append(f"<request>\n{request}\n</request>")
    return "\n\n".join(parts)


async def _execute(run: dict, agent: agents_mod.Agent, scope: _Scope, cfg: Resolved) -> None:
    uid = scope.uid
    client = None
    try:
        client = build_client(cfg.provider, cfg.model, cfg.api_key, cfg.base_url, cfg.effort)
        if scope.entry is not None:
            # The result holds a summary of the file; the agent works on all of it.
            scope.entry = await blobs.full_entry(str((scope.result or {}).get("_id")), scope.entry)
        await _prepare(run, agent, scope)
        evidence = scope.evidence(settings.llm_max_context_chars)
        # Tools that start an analysis are only handed over for a run on one
        # file whose results the person could analyse with the buttons.
        analyse_as = scope.owner if scope.entry is not None and scope.may_analyse else None
        toolbox = Toolbox(scope.results, list(agent.tools), owner=analyse_as)
        tools = toolbox.specs() if scope.results else []
        system = agents_mod.system_prompt(agent)
        prompt = _request_text(agent, scope, run.get("question", ""), evidence)
        run["context_chars"] = len(prompt)
        messages: list[dict[str, Any]] = [client.user_message(prompt)]
        max_steps = max(1, settings.llm_max_steps, agent.max_steps)

        for step in range(max_steps + 1):
            reply = await client.turn(system, messages, tools)
            run["input_tokens"] += reply.input_tokens
            run["output_tokens"] += reply.output_tokens
            run["model"] = reply.model or run["model"]
            if tools and getattr(client, "tools_unsupported", False):
                tools = []
                run["steps"].append(
                    {
                        "tool": "notice",
                        "detail": "This model cannot call tools: answered from the evidence digest only",
                        "ok": False,
                    }
                )
            if reply.stop == "refusal":
                run["status"] = "refused"
                run["error"] = reply.text or "The provider's safety system declined this request."
                return
            if reply.stop == "tool_use" and reply.tool_calls and step < max_steps:
                messages.append(reply.raw)
                results: list[ToolResult] = []
                for call in reply.tool_calls:
                    content, is_error = await toolbox.call(call.name, call.input)
                    results.append(ToolResult(call=call, content=content, is_error=is_error))
                    run["steps"].append(
                        {
                            "tool": call.name,
                            "detail": toolbox.describe(call.name, call.input),
                            "ok": not is_error,
                        }
                    )
                messages.extend(client.tool_result_messages(results))
                if step == max_steps - 1:
                    messages.append(client.user_message(_FINISH_NOTE))
                continue
            text = (reply.text or "").strip()
            if not text:
                raise LLMError("The model returned no answer. Run it again.")
            if reply.stop == "max_tokens":
                text += "\n\n_The answer was cut off at the output limit._"
            run["output_md"] = text
            run["status"] = "done"
            try:
                await _keep_cleaned_source(run, agent, scope)
            except Exception as exc:  # the answer matters more than this copy
                log.warning("Could not save the cleaned source of run %s: %r", run["id"], exc)
            return
        raise LLMError("The run ended without an answer.")
    except asyncio.CancelledError:
        run["status"] = "cancelled"
        run["error"] = "Cancelled."
        raise
    except LLMError as exc:
        run["status"] = "error"
        run["error"] = str(exc)
    except Exception as exc:
        log.error("Assistant run %s failed: %s", run["id"], exc, exc_info=True)
        run["status"] = "error"
        run["error"] = "The run failed unexpectedly. Check the server log."
    finally:
        run["finished_at"] = _now()
        _tasks.pop(run["id"], None)
        if client is not None:
            try:
                await client.close()
            except Exception:
                pass
        if run["id"] in state._llm_runs_for(uid):
            await asyncio.shield(_db.get_db().save_llm_run(uid, run))
        log.info(
            "[%s] assistant run %s %s: %s (%d in / %d out tokens, %d steps)",
            run.get("username", uid),
            agent.name,
            sanitize_for_log(run.get("title", "")),
            run["status"],
            run["input_tokens"],
            run["output_tokens"],
            len(run["steps"]),
        )


def _stored_scope(scope: LLMScope) -> dict:
    """Scope kept with the run: enough to show it and to run a follow-up."""
    out = scope.model_dump(exclude={"selection", "node"}, exclude_none=True)
    if scope.node:
        out["node"] = ctx.compact(scope.node, 300, 40)
    return out


async def start(
    user: UserInDB,
    agent: agents_mod.Agent,
    scope: LLMScope,
    question: str,
    cfg: Resolved,
    previous: dict | None = None,
) -> dict:
    """Validate the scope, record the run and launch it in the background."""
    if scope.type not in agent.scopes:
        raise ScopeError(f"The '{agent.label}' agent does not work on a {scope.type}.")
    resolved = _Scope(user, scope)
    resolved.previous = previous
    run: dict[str, Any] = {
        "id": str(uuid.uuid4()),
        "agent": agent.name,
        "agent_label": agent.label,
        "scope": _stored_scope(scope),
        "title": resolved.title,
        "question": question.strip(),
        "follow_up_of": previous["id"] if previous else None,
        "status": "running",
        "created_at": _now(),
        "finished_at": None,
        "provider": cfg.provider,
        "model": cfg.model,
        "key_source": cfg.source,
        "username": user.username,
        "output_md": "",
        "error": "",
        "steps": [],
        "input_tokens": 0,
        "output_tokens": 0,
        "context_chars": 0,
    }
    state._llm_runs_for(user.id)[run["id"]] = run
    await _db.get_db().save_llm_run(user.id, run)
    _tasks[run["id"]] = asyncio.create_task(_execute(run, agent, resolved, cfg))
    return run
