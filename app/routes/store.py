"""Result store, query endpoint, folders, cases and CTI reports.

Access is decided by ``app.iam``: a case belongs to its owner or to a team,
and results, the report and everything derived from them follow the case.
"""

from __future__ import annotations

import asyncio
import logging
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import Query as QParam
from fastapi.responses import JSONResponse

from .. import audit, blobs, iam, locks, repo, reviews
from .. import db as _db_module
from ..auth import get_current_user
from ..config import settings
from ..models import (
    Case,
    CaseCreate,
    CasePatch,
    Folder,
    FolderCreate,
    QueryRequest,
    ReportUpdate,
    ResultPatch,
    UserInDB,
)
from ..query.engine import filter_results
from ..query.engine import validate as query_validate
from ..security import sanitize_for_log
from ..state import (
    _cases_for,
    _folders_for,
    _index_for,
    _store_for,
    _target_indexes,
)

log = logging.getLogger(__name__)
router = APIRouter()


_FULL_QUERY_CAP = 500


def _pool_for(user: UserInDB, request: Request, case_id: str | None) -> list[dict[str, Any]]:
    """Results a listing or a query runs over.

    With a case the caller can see: every result filed under it, whoever
    scanned it. Otherwise: the caller's own results (optionally those carrying
    that case id, which keeps ids of deleted cases working)."""
    owner, case = repo.find_case(case_id)
    if case is not None:
        iam.authorize_case(user, request, case_id or "", "case.view")
        return [r for _, r in repo.case_results(case.id)]
    return repo.own_results(user.id, case_id)


@router.post("/query")
async def query_store(
    req: QueryRequest,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    try:
        query_validate(req.query)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Query syntax error: {exc}")
    log.info("[%s] query: %s", current_user.username, sanitize_for_log(req.query))
    pool = _pool_for(current_user, request, req.case_id)
    if req.ids:
        wanted = set(req.ids)
        pool = [r for r in pool if r.get("_id") in wanted]
    hits = filter_results(req.query, pool)
    if req.full and (req.case_id or req.ids):
        # Report generation needs the analysed files in full; bounded to a
        # case or an explicit id list so one request cannot pull everything.
        hits = [await blobs.hydrate(r) for r in hits[:_FULL_QUERY_CAP]]
    return JSONResponse(hits)


# ── Store management ──────────────────────────────────────────────────────────


@router.get("/store")
async def list_store(
    request: Request,
    case_id: str | None = QParam(default=None),
    saved_only: bool = QParam(default=False),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    items = _pool_for(current_user, request, case_id)
    if saved_only:
        items = [v for v in items if not v.get("is_private", False)]
    summary = [
        {
            "_id": v.get("_id"),
            "target": v.get("target"),
            "kind": v.get("kind"),
            "final_status": v.get("final_status"),
            "case_id": v.get("case_id"),
            "is_private": v.get("is_private", False),
            "scanned_at": v.get("scanned_at"),
        }
        for v in items
    ]
    return JSONResponse(summary)


@router.patch("/store/{item_id}")
async def patch_item(
    item_id: str,
    body: ResultPatch,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Partially update a result (is_private, case_id)."""
    owner, entry = iam.authorize_result(current_user, request, item_id, "case.write")
    updates = body.model_dump(exclude_unset=True)
    if entry.get("kind") == "file" and updates.get("is_private") is False:
        raise HTTPException(
            status_code=400, detail="Share an imported file from the Files page instead"
        )
    if updates.get("case_id"):
        # Filing a result into a case needs write access to that case too.
        iam.authorize_scope(current_user, request, updates["case_id"], "case.write")
    entry.update(updates)
    audit.record(
        current_user,
        "result.update",
        entry.get("case_id"),
        str(entry.get("target", "")),
        ", ".join(f"{k}={v}" for k, v in updates.items()),
    )
    asyncio.create_task(_db_module.get_db().patch_result(owner, item_id, updates))
    return JSONResponse({"status": "ok", **updates})


@router.delete("/store/{item_id}")
async def delete_item(
    item_id: str,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> dict[str, str]:
    if repo.find_result(item_id)[1] is None:
        return {"status": "ok"}  # already gone
    owner, entry = iam.authorize_result(current_user, request, item_id, "case.write")
    _store_for(owner).pop(item_id, None)
    _target_indexes.get(owner, {}).pop(entry.get("target", ""), None)
    log.info("[%s] deleted item: %s", current_user.username, entry.get("target", item_id))
    await blobs.delete(item_id)
    audit.record(current_user, "result.delete", entry.get("case_id"), str(entry.get("target", "")))
    asyncio.create_task(_db_module.get_db().delete_result(owner, item_id))
    return {"status": "ok"}


@router.delete("/store")
async def clear_store(
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> dict[str, str]:
    """Delete every result the caller holds (its own scans, in any case)."""
    iam.require_personal(current_user, request, "case.write")
    for rid in list(_store_for(current_user.id)):
        await blobs.delete(rid)
    _store_for(current_user.id).clear()
    _index_for(current_user.id).clear()
    asyncio.create_task(_db_module.get_db().clear_results(current_user.id))
    return {"status": "ok"}


# ── Folders (personal: they only organise the caller's own case list) ─────────


@router.get("/folders")
async def list_folders(
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    return JSONResponse([f.model_dump() for f in _folders_for(current_user.id).values()])


@router.post("/folders", status_code=201)
async def create_folder(
    req: FolderCreate,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    iam.require_personal(current_user, request, "case.write")
    folder = Folder(
        id=str(uuid.uuid4()),
        name=req.name,
        created_at=datetime.now(timezone.utc).isoformat(),
    )
    _folders_for(current_user.id)[folder.id] = folder
    await _db_module.get_db().save_folder(current_user.id, folder.model_dump())
    return JSONResponse(folder.model_dump(), status_code=201)


@router.delete("/folders/{folder_id}")
async def delete_folder(
    folder_id: str,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> dict[str, str]:
    iam.require_personal(current_user, request, "case.write")
    _folders_for(current_user.id).pop(folder_id, None)
    # Unlink cases that belonged to this folder
    for case in _cases_for(current_user.id).values():
        if case.folder_id == folder_id:
            case.folder_id = None
            await _db_module.get_db().save_case(current_user.id, case.model_dump())
    await _db_module.get_db().delete_folder(current_user.id, folder_id)
    return {"status": "ok"}


# ── Cases ─────────────────────────────────────────────────────────────────────


def _case_view(user: UserInDB, request: Request, owner: str, case: Case) -> dict[str, Any]:
    """A case as the app shows it: the stored fields plus who it belongs to
    and what the caller may do with it."""
    team = iam.get_team(case.team_id)
    out = case.model_dump(exclude={"review"})
    out["review_status"] = (case.review or {}).get("status")
    out["team_id"] = team.id if team else None
    out["team_name"] = team.name if team else None
    out["mine"] = owner == user.id
    out["permissions"] = sorted(iam.case_permissions(user, owner, case, request))
    if owner != user.id:
        out["folder_id"] = None  # folders are personal to the case's creator
    return out


@router.get("/cases")
async def list_cases(
    request: Request,
    folder_id: str | None = QParam(default=None),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """The caller's own cases and the cases of its teams."""
    cases = [
        _case_view(current_user, request, o, c) for o, c in iam.visible_cases(current_user, request)
    ]
    if folder_id:
        cases = [c for c in cases if c["folder_id"] == folder_id]
    return JSONResponse(cases)


def _check_team_target(user: UserInDB, request: Request, team_id: str) -> None:
    if not iam.get_team(team_id):
        raise HTTPException(status_code=404, detail="Team not found")
    if "case.write" not in iam.team_permissions(user, team_id, request):
        raise HTTPException(
            status_code=403, detail="Your role in that team does not allow creating cases"
        )


@router.post("/cases", status_code=201)
async def create_case(
    req: CaseCreate,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    if req.team_id:
        _check_team_target(current_user, request, req.team_id)
    else:
        iam.require_personal(current_user, request, "case.write")
    case = Case(
        id=str(uuid.uuid4()),
        name=req.name,
        description=req.description,
        folder_id=req.folder_id,
        created_at=datetime.now(timezone.utc).isoformat(),
        team_id=req.team_id or None,
    )
    _cases_for(current_user.id)[case.id] = case
    await _db_module.get_db().save_case(current_user.id, case.model_dump())
    audit.record(current_user, "case.create", case.id, case.name, team_id=case.team_id)
    return JSONResponse(_case_view(current_user, request, current_user.id, case), status_code=201)


@router.patch("/cases/{case_id}")
async def patch_case(
    case_id: str,
    patch: CasePatch,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Update a case: rename it, move it to a folder or a team, edit its report."""
    owner, case = iam.authorize_case(current_user, request, case_id, "case.view")
    perms = iam.case_permissions(current_user, owner, case, request)
    body = patch.model_dump(exclude_unset=True)

    def need(perm: str) -> None:
        if perm not in perms:
            raise iam._forbidden(perm)

    if {"name", "description", "folder_id", "team_id"} & set(body):
        need("case.write")
    if {"notes_md", "report_title"} & set(body):
        need("report.write")
    if set(body) - {"folder_id"}:
        locks.check(case_id, current_user)  # someone else is editing this case
    if "team_id" in body and (body["team_id"] or None) != case.team_id:
        if body["team_id"]:
            _check_team_target(current_user, request, body["team_id"])
        elif owner != current_user.id and not iam._is_admin(current_user):
            # Making a team case personal hands it to its creator alone.
            raise HTTPException(
                status_code=403, detail="Only the case creator can take it out of the team"
            )
        case.team_id = body["team_id"] or None
    if "folder_id" in body and owner == current_user.id:
        case.folder_id = body["folder_id"]
    if "name" in body:
        case.name = body["name"]
    if "description" in body:
        case.description = body["description"]
    if "notes_md" in body:
        case.notes_md = body["notes_md"] or ""
        case.report_updated_at = datetime.now(timezone.utc).isoformat()
    if "report_title" in body:
        case.report_title = body["report_title"] or ""
    reviews.touch(case)
    await _db_module.get_db().save_case(owner, case.model_dump())
    changed = sorted(set(body) - {"folder_id"})
    if changed:
        audit.record(
            current_user,
            "case.update",
            case.id,
            case.name,
            ", ".join(changed),
            team_id=case.team_id,
        )
    return JSONResponse(_case_view(current_user, request, owner, case))


@router.delete("/cases/{case_id}")
async def delete_case(
    case_id: str,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> dict[str, str]:
    if repo.find_case(case_id)[1] is None:
        return {"status": "ok"}  # already gone
    owner, case = iam.authorize_case(current_user, request, case_id, "case.write")
    locks.check(case_id, current_user)
    _cases_for(owner).pop(case_id, None)
    await _db_module.get_db().delete_case(owner, case_id)
    audit.record(current_user, "case.delete", case_id, case.name, team_id=case.team_id)
    return {"status": "ok"}


# ── CTI report ────────────────────────────────────────────────────────────────
#
# Two modes (HUNTER_IAM_SHARED_REPORTS):
#   true   any signed-in user whose role allows it can open and edit any
#          report (the historical "one team" behaviour);
#   false  a report follows its case: owner and team members only.


def _report_case(user: UserInDB, request: Request, case_id: str, perm: str) -> tuple[str, Case]:
    if settings.iam_shared_reports:
        owner, case = repo.find_case(case_id)
        if case is None or owner is None:
            raise HTTPException(status_code=404, detail="Case not found")
        iam.require_any(user, request, perm)
        return owner, case
    return iam.authorize_case(user, request, case_id, perm)


@router.get("/cases/{case_id}/report")
async def get_case_report(
    case_id: str,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    _, case = _report_case(current_user, request, case_id, "case.view")
    return JSONResponse(
        {
            "case_id": case_id,
            "case_name": case.name,
            "report_title": case.report_title or case.name,
            "notes_md": case.notes_md or "",
            "report_updated_at": case.report_updated_at,
        }
    )


@router.put("/cases/{case_id}/report")
async def save_case_report(
    case_id: str,
    update: ReportUpdate,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Edit a case's report. Saved against the case owner."""
    owner, case = _report_case(current_user, request, case_id, "report.write")
    locks.check(case_id, current_user)  # someone else is editing this case
    body = update.model_dump(exclude_unset=True)
    before = reviews.digest(case)
    if "notes_md" in body:
        case.notes_md = body["notes_md"] or ""
        case.report_updated_at = datetime.now(timezone.utc).isoformat()
    if "report_title" in body:
        case.report_title = body["report_title"] or ""
    dismissed = reviews.touch(case)
    await _db_module.get_db().save_case(owner, case.model_dump())
    if reviews.digest(case) != before:  # autosaves of an unchanged text are not news
        audit.record(
            current_user,
            "report.save",
            case.id,
            case.report_title or case.name,
            f"{len(case.notes_md)} characters" + (", approvals dismissed" if dismissed else ""),
            team_id=case.team_id,
        )
    return JSONResponse(
        {
            "status": "ok",
            "report_updated_at": case.report_updated_at,
            "review_dismissed": dismissed,
        }
    )


@router.get("/cases/{case_id}/report-results")
async def case_report_results(
    case_id: str,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Full results of a case, whoever scanned them: powers the report's
    entity tables and @-autocomplete (incl. EFA file content)."""
    if settings.iam_shared_reports:
        iam.require_any(current_user, request, "case.view")
    else:
        iam.authorize_case(current_user, request, case_id, "case.view")
    out = []
    for _, item in repo.case_results(case_id):
        full = await blobs.hydrate(item)
        out.append({k: v for k, v in full.items() if k != "screenshot"})
    return JSONResponse(out)


@router.get("/reports")
async def list_all_reports(
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Every case with a report started that the caller may open, newest-edited
    first."""
    from ..auth import _users as _auth_users

    published: set[str] = set()
    try:
        for p in await _db_module.get_db().list_published_posts(limit=1000):
            if p.get("case_id"):
                published.add(p["case_id"])
    except Exception:
        pass
    if settings.iam_shared_reports:
        iam.require_any(current_user, request, "case.view")
        cases = repo.all_cases()
    else:
        cases = iam.visible_cases(current_user, request)
    out: list[dict[str, Any]] = []
    for uid, case in cases:
        if not (case.notes_md or "").strip():
            continue
        owner = _auth_users.get(uid)
        out.append(
            {
                "case_id": case.id,
                "title": case.report_title or case.name,
                "owner": owner.username if owner else "-",
                "mine": uid == current_user.id,
                "updated_at": case.report_updated_at,
                "published": case.id in published,
                "review": (case.review or {}).get("status"),
                "my_review": any(
                    r["user_id"] == current_user.id and r["state"] == "pending"
                    for r in (case.review or {}).get("reviewers", [])
                ),
            }
        )
    out.sort(key=lambda x: x.get("updated_at") or "", reverse=True)
    return JSONResponse({"reports": out})


# ── Edit lock: one person changes a case at a time ────────────────────────────


@router.get("/cases/{case_id}/lock")
async def get_case_lock(
    case_id: str, request: Request, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    _report_case(current_user, request, case_id, "case.view")
    holder = locks.holder(case_id)
    return JSONResponse(
        {
            "locked": holder is not None,
            "mine": bool(holder and holder["user_id"] == current_user.id),
            "holder": holder["username"] if holder else None,
            "since": holder["since"] if holder else None,
            "message": locks.message(holder)
            if holder and holder["user_id"] != current_user.id
            else None,
        }
    )


@router.post("/cases/{case_id}/lock")
async def take_case_lock(
    case_id: str, request: Request, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Take the case for editing, or renew a lock already held. Answers 423
    with the name of the person editing when someone else holds it."""
    _report_case(current_user, request, case_id, "report.write")
    fresh = locks.holder(case_id) is None
    holder = locks.acquire(case_id, current_user)
    if fresh:
        case = repo.find_case(case_id)[1]
        audit.record(
            current_user,
            "case.edit.start",
            case_id,
            case.name if case else "",
            team_id=case.team_id if case else None,
        )
    return JSONResponse(
        {"locked": True, "mine": True, "holder": holder["username"], "since": holder["since"]}
    )


@router.delete("/cases/{case_id}/lock")
async def release_case_lock(
    case_id: str,
    request: Request,
    force: bool = QParam(default=False),
    current_user: UserInDB = Depends(get_current_user),
) -> dict:
    """Release the lock. `force` takes it from someone else: for whoever
    manages the team (or an administrator) when an editor walked away."""
    owner, case = _report_case(current_user, request, case_id, "case.view")
    if force:
        perms = iam.case_permissions(current_user, owner, case, request)
        if "team.manage" not in perms:
            raise iam._forbidden("team.manage")
        held = locks.holder(case_id)
        if held and held["user_id"] != current_user.id:
            audit.record(
                current_user,
                "case.edit.unlock",
                case_id,
                case.name,
                f"took the lock from {held['username']}",
                team_id=case.team_id,
            )
    return {"status": "ok", "released": locks.release(case_id, current_user, force=force)}


# ── Activity and the team workspace ───────────────────────────────────────────


@router.get("/cases/{case_id}/activity")
async def case_activity(
    case_id: str,
    request: Request,
    limit: int = QParam(default=200, ge=1, le=1000),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Who changed what on this case, newest first."""
    _report_case(current_user, request, case_id, "case.view")
    return JSONResponse(audit.for_case(case_id, limit))


@router.get("/coworking")
async def coworking(
    request: Request, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """The team workspace: every case of the caller's teams, with its report,
    review and lock state. Personal cases are not listed here."""
    from ..auth import _users as _auth_users

    published: set[str] = set()
    try:
        for p in await _db_module.get_db().list_published_posts(limit=1000):
            if p.get("case_id"):
                published.add(p["case_id"])
    except Exception:
        pass
    rows: list[dict[str, Any]] = []
    for owner, case in iam.visible_cases(current_user, request):
        team = iam.get_team(case.team_id)
        if not team:
            continue
        creator = _auth_users.get(owner)
        holder = locks.holder(case.id)
        review = case.review or {}
        rows.append(
            {
                "case_id": case.id,
                "name": case.name,
                "title": case.report_title or case.name,
                "description": case.description,
                "team_id": team.id,
                "team_name": team.name,
                "owner": creator.username if creator else "-",
                "mine": owner == current_user.id,
                "has_report": bool((case.notes_md or "").strip()),
                "updated_at": case.report_updated_at or case.created_at,
                "published": case.id in published,
                "review": review.get("status"),
                "my_review": any(
                    r["user_id"] == current_user.id and r["state"] == "pending"
                    for r in review.get("reviewers", [])
                ),
                "result_count": len(repo.case_results(case.id)),
                "locked_by": holder["username"]
                if holder and holder["user_id"] != current_user.id
                else None,
                "permissions": sorted(iam.case_permissions(current_user, owner, case, request)),
            }
        )
    rows.sort(key=lambda x: x.get("updated_at") or "", reverse=True)
    return JSONResponse(
        {"cases": rows, "teams": [t["name"] for t in iam.profile(current_user)["teams"]]}
    )
