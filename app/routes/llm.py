"""AI assistant API: settings, agent catalogue, runs and the first-run checklist."""

from __future__ import annotations

import logging
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from fastapi import Query as QParam
from fastapi.responses import JSONResponse

from .. import apikeys, audit, iam, state
from ..auth import (
    get_current_user,
    initial_password_pending,
    is_admin,
    is_weak_admin_password,
    require_admin,
)
from ..config import settings
from ..llm import agents as agents_mod
from ..llm import config as llm_config
from ..llm import runner
from ..llm.base import LLMError
from ..llm.providers import PROVIDERS, build_client, catalogue, list_models
from ..models import (
    LLMBatchCreate,
    LLMModelsRequest,
    LLMRunCreate,
    LLMSettingsUpdate,
    UserInDB,
)

log = logging.getLogger(__name__)
router = APIRouter()


def _require_enabled() -> None:
    if not settings.llm_enabled:
        raise HTTPException(status_code=403, detail="The assistant is disabled on this instance")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Status and catalogue ──────────────────────────────────────────────────────


@router.get("/llm/status")
async def llm_status(current_user: UserInDB = Depends(get_current_user)) -> JSONResponse:
    """What the assistant can do for this account right now."""
    cfg = llm_config.resolve(current_user)
    instance = llm_config.instance_config()
    return JSONResponse(
        {
            "enabled": settings.llm_enabled,
            "configured": cfg is not None,
            "source": cfg.source if cfg else None,
            "provider": cfg.provider if cfg else None,
            "provider_label": PROVIDERS[cfg.provider]["label"] if cfg else None,
            "model": cfg.model if cfg else None,
            "instance_configured": instance is not None,
            "user_keys_allowed": settings.llm_allow_user_keys,
            "is_admin": is_admin(current_user),
            "providers": catalogue(),
            "agents": [a.public() for a in agents_mod.all_agents()],
            "running": runner.running_count(current_user.id),
        }
    )


@router.get("/llm/agents")
async def llm_agents(_: UserInDB = Depends(get_current_user)) -> JSONResponse:
    return JSONResponse([a.public() for a in agents_mod.all_agents()])


# ── Settings ──────────────────────────────────────────────────────────────────


async def _save_settings(owner: str, body: LLMSettingsUpdate, allow_base_url: bool) -> dict:
    meta = PROVIDERS.get(body.provider)
    if not meta:
        raise HTTPException(status_code=400, detail="Unknown provider")
    if meta["custom_url"] and not allow_base_url:
        # A caller-chosen endpoint would let any account make the server send
        # requests to an arbitrary host.
        raise HTTPException(
            status_code=403, detail="Only an administrator can configure a custom endpoint"
        )
    if body.base_url and not body.base_url.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=400, detail="The base URL must start with http:// or https://"
        )
    try:
        await llm_config.save(
            owner,
            provider=body.provider,
            model=body.model,
            base_url=body.base_url,
            effort=body.effort,
            api_key=body.api_key,
            updated_at=_now(),
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    return llm_config.public_view(owner) or {}


@router.get("/llm/settings")
async def get_llm_settings(current_user: UserInDB = Depends(get_current_user)) -> JSONResponse:
    _require_enabled()
    return JSONResponse({"settings": llm_config.public_view(current_user.id)})


@router.put("/llm/settings")
async def put_llm_settings(
    body: LLMSettingsUpdate, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Save the caller's own provider key. It overrides the instance default."""
    _require_enabled()
    if not settings.llm_allow_user_keys:
        raise HTTPException(status_code=403, detail="Personal provider keys are disabled")
    view = await _save_settings(current_user.id, body, allow_base_url=is_admin(current_user))
    log.info("[%s] saved assistant settings (%s)", current_user.username, body.provider)
    return JSONResponse({"settings": view})


@router.delete("/llm/settings")
async def delete_llm_settings(current_user: UserInDB = Depends(get_current_user)) -> dict:
    _require_enabled()
    await llm_config.delete(current_user.id)
    return {"status": "ok"}


@router.post("/llm/settings/test")
async def test_llm_settings(current_user: UserInDB = Depends(get_current_user)) -> JSONResponse:
    """Send a one-line request with the configuration this account would use."""
    _require_enabled()
    cfg = llm_config.resolve(current_user)
    if not cfg:
        raise HTTPException(status_code=400, detail="No provider is configured")
    client = None
    try:
        client = build_client(cfg.provider, cfg.model, cfg.api_key, cfg.base_url, "low")
        reply = await client.turn(
            "You are a connectivity check.",
            [client.user_message("Reply with the single word: ready")],
            [],
            max_tokens=2000,
        )
    except LLMError as exc:
        return JSONResponse({"ok": False, "detail": str(exc)})
    finally:
        if client is not None:
            await client.close()
    return JSONResponse(
        {
            "ok": True,
            "model": reply.model or cfg.model,
            "provider": cfg.provider,
            "source": cfg.source,
        }
    )


@router.post("/llm/models")
async def llm_models(
    body: LLMModelsRequest, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Models the given key can use, fetched live from the provider, so the
    settings forms offer a real list instead of a free-text field.

    The key comes from the request, or from what is already stored. Only an
    administrator can aim the lookup at a custom endpoint."""
    _require_enabled()
    meta = PROVIDERS.get(body.provider)
    if not meta:
        raise HTTPException(status_code=400, detail="Unknown provider")
    admin = is_admin(current_user)
    if (body.instance or meta["custom_url"]) and not admin:
        raise HTTPException(status_code=403, detail="Administrator only")
    url = body.base_url.strip() if admin and meta["custom_url"] else ""
    if url and not url.startswith(("http://", "https://")):
        raise HTTPException(
            status_code=400, detail="The base URL must start with http:// or https://"
        )
    key = (body.api_key or "").strip()
    if not key:
        owner = llm_config.INSTANCE if body.instance else current_user.id
        stored = llm_config.stored_key(owner, body.provider)
        fallback = (
            llm_config.instance_config() if body.instance else llm_config.resolve(current_user)
        )
        if stored:
            key, url = stored[0], url or stored[1]
        elif fallback and fallback.provider == body.provider:
            key, url = fallback.api_key, url or fallback.base_url
    try:
        models = await list_models(body.provider, key, url)
    except LLMError as exc:
        return JSONResponse({"ok": False, "detail": str(exc), "models": []})
    return JSONResponse({"ok": True, "models": models, "default": meta["default_model"]})


@router.get("/admin/api/llm")
async def admin_get_llm(_: UserInDB = Depends(require_admin)) -> JSONResponse:
    """Instance default: the saved configuration and what the environment provides."""
    env = llm_config._env_config()
    return JSONResponse(
        {
            "enabled": settings.llm_enabled,
            "settings": llm_config.public_view(llm_config.INSTANCE),
            "environment": (
                {"provider": env.provider, "model": env.model, "base_url": env.base_url}
                if env
                else None
            ),
            "user_keys_allowed": settings.llm_allow_user_keys,
            "providers": catalogue(),
            "agents": [a.public() for a in agents_mod.all_agents()],
        }
    )


@router.put("/admin/api/llm")
async def admin_put_llm(
    body: LLMSettingsUpdate, current_admin: UserInDB = Depends(require_admin)
) -> JSONResponse:
    _require_enabled()
    view = await _save_settings(llm_config.INSTANCE, body, allow_base_url=True)
    log.info(
        "[admin:%s] saved the instance assistant settings (%s)",
        current_admin.username,
        body.provider,
    )
    return JSONResponse({"settings": view})


@router.delete("/admin/api/llm")
async def admin_delete_llm(current_admin: UserInDB = Depends(require_admin)) -> dict:
    await llm_config.delete(llm_config.INSTANCE)
    log.info("[admin:%s] removed the instance assistant settings", current_admin.username)
    return {"status": "ok"}


# ── Runs ──────────────────────────────────────────────────────────────────────


@router.post("/llm/runs", status_code=202)
async def create_run(
    body: LLMRunCreate, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Start an agent run in the background. Poll ``GET /llm/runs/{id}`` until
    its status leaves ``running``; the answer is stored and can be read again."""
    _require_enabled()
    agent = agents_mod.get(body.agent)
    if not agent:
        raise HTTPException(status_code=404, detail="Unknown agent")
    # Role first: an account that may not run agents anywhere learns nothing
    # about how the instance is configured. The scope itself is authorised
    # when the run is created.
    iam.require_any(current_user, None, "llm.run")
    cfg = llm_config.resolve(current_user)
    if not cfg:
        raise HTTPException(
            status_code=409,
            detail="No AI provider is configured. Add a key in Assistant, Settings.",
        )
    if runner.running_count(current_user.id) >= settings.llm_max_concurrent_runs:
        raise HTTPException(
            status_code=429, detail="Too many runs in progress. Wait for one to finish."
        )
    previous = None
    if body.follow_up_of:
        previous = state._llm_runs_for(current_user.id).get(body.follow_up_of)
        if not previous or previous.get("status") != "done":
            raise HTTPException(status_code=404, detail="The run to follow up on was not found")
        if not body.question.strip():
            raise HTTPException(status_code=400, detail="A follow-up needs a question")
    try:
        run = await runner.start(current_user, agent, body.scope, body.question, cfg, previous)
    except runner.ScopeError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc))
    if body.scope.case_id:
        audit.record(current_user, "agent.run", body.scope.case_id, run["title"], agent.label)
    return JSONResponse(run, status_code=202)


# ── Every file of a case in one go ────────────────────────────────────────────


def _batch_agent(name: str):
    agent = agents_mod.get(name)
    if not agent:
        raise HTTPException(status_code=404, detail="Unknown agent")
    return agent


@router.get("/llm/batches/plan")
async def plan_batch(
    case_id: str = QParam(..., max_length=64),
    agent: str = QParam("binary-reverser", max_length=50),
    skip_done: bool = True,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """How many files a batch on this case would analyse. Starts nothing."""
    _require_enabled()
    iam.require_any(current_user, None, "llm.run")
    plan = runner.batch_plan(current_user, _batch_agent(agent), case_id, skip_done)
    plan.pop("files", None)
    return JSONResponse(plan)


@router.post("/llm/batches", status_code=202)
async def create_batch(
    body: LLMBatchCreate, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Analyse every file of a case, one after the other: each is an ordinary
    file run (the same as the AI button of that file). Poll
    ``GET /llm/batches/current`` for progress."""
    _require_enabled()
    agent = _batch_agent(body.agent)
    iam.require_any(current_user, None, "llm.run")
    cfg = llm_config.resolve(current_user)
    if not cfg:
        raise HTTPException(
            status_code=409,
            detail="No AI provider is configured. Add a key in Assistant, Settings.",
        )
    try:
        batch = await runner.start_batch(current_user, agent, body.case_id, cfg, body.skip_done)
    except runner.ScopeError as exc:
        raise HTTPException(status_code=exc.status, detail=str(exc))
    audit.record(
        current_user,
        "agent.batch",
        body.case_id,
        batch["case_name"],
        f"{agent.label}: {batch['total']} files",
    )
    return JSONResponse(batch, status_code=202)


@router.get("/llm/batches/current")
async def current_batch(current_user: UserInDB = Depends(get_current_user)) -> JSONResponse:
    """The batch in progress, or the last one of this session; null when none."""
    return JSONResponse(runner.batch_view(current_user.id))


@router.delete("/llm/batches/current")
async def stop_batch(current_user: UserInDB = Depends(get_current_user)) -> dict:
    """Stop after the file being analysed."""
    return {"stopping": runner.cancel_batch(current_user.id)}


@router.get("/llm/runs")
async def list_runs(
    case_id: str | None = QParam(default=None),
    result_id: str | None = QParam(default=None),
    agent: str | None = QParam(default=None),
    limit: int = QParam(default=100, ge=1, le=500),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Saved runs of the caller, newest first, without the full answers."""
    runs = list(state._llm_runs_for(current_user.id).values())
    if case_id:
        runs = [r for r in runs if (r.get("scope") or {}).get("case_id") == case_id]
    if result_id:
        runs = [r for r in runs if (r.get("scope") or {}).get("result_id") == result_id]
    if agent:
        runs = [r for r in runs if r.get("agent") == agent]
    runs.sort(key=lambda r: r.get("created_at") or "", reverse=True)
    return JSONResponse([runner.summary(r) for r in runs[:limit]])


@router.get("/llm/runs/{run_id}")
async def get_run(run_id: str, current_user: UserInDB = Depends(get_current_user)) -> JSONResponse:
    run = state._llm_runs_for(current_user.id).get(run_id)
    if not run:
        raise HTTPException(status_code=404, detail="Run not found")
    return JSONResponse(run)


@router.delete("/llm/runs/{run_id}")
async def delete_run(run_id: str, current_user: UserInDB = Depends(get_current_user)) -> dict:
    """Delete a saved run, cancelling it first when it is still in progress."""
    if not await runner.delete_run(current_user.id, run_id):
        raise HTTPException(status_code=404, detail="Run not found")
    return {"status": "ok"}


# ── First-run checklist ───────────────────────────────────────────────────────


@router.get("/onboarding")
async def onboarding(current_user: UserInDB = Depends(get_current_user)) -> JSONResponse:
    """Setup steps and whether each is done, computed from the real state so the
    guide never claims something the instance has not actually got."""
    admin = is_admin(current_user)
    uid = current_user.id
    results = state._store_for(uid)
    cases = state._cases_for(uid)
    steps = []
    if admin:
        steps += [
            {
                "id": "admin_password",
                "label": "Replace the initial admin password",
                "hint": "Admin console, Accounts, edit your account. The generated password stays on the data volume until you do.",
                "done": not (initial_password_pending() or is_weak_admin_password()),
                "admin": True,
            },
            {
                "id": "llm_instance",
                "label": "Connect an AI provider for the team",
                "hint": "Admin console, Assistant: one key that every account can use. Skip it to let each analyst bring their own.",
                "done": llm_config.instance_config() is not None,
                "admin": True,
                "optional": True,
            },
        ]
    steps += [
        {
            "id": "case",
            "label": "Create a case",
            "hint": "A case groups the scans of one investigation and unlocks the dashboard, the graph and the report.",
            "done": bool(cases),
        },
        {
            "id": "scan",
            "label": "Scan a first target",
            "hint": "Paste a domain or an IP in Targets and press Analyse.",
            "done": bool(results),
        },
        {
            "id": "files",
            "label": "Extract indicators and analyse files",
            "hint": "EFI and EFA on a result card pull indicators out of the pages and analyse the files found.",
            "done": any(r.get("efi") or r.get("efa") for r in results.values()),
        },
        {
            "id": "llm",
            "label": "Set up the assistant",
            "hint": "Assistant, Settings: paste a provider key, or use the one your administrator configured.",
            "done": llm_config.resolve(current_user) is not None,
        },
        {
            "id": "llm_run",
            "label": "Let an agent investigate a case",
            "hint": "Select a case and press Assistant, or use the AI button on a case, a result, a file or the graph.",
            "done": bool(state._llm_runs_for(uid)),
        },
        {
            "id": "api_key",
            "label": "Create an API key for integrations",
            "hint": "API in the header. Keys authenticate /api/v1 for a SOAR, a SIEM or a script.",
            "done": bool(apikeys.keys_for_user(uid)),
            "optional": True,
        },
    ]
    return JSONResponse(
        {
            "is_admin": admin,
            "fresh": not results and not cases,
            "llm_enabled": settings.llm_enabled,
            "steps": steps,
        }
    )
