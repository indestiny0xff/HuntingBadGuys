"""Teams, roles and members.

``/admin/api/iam/*`` is the administrator's view over every account, team and
role. ``/teams/*`` is what a member sees of its own teams; a member whose role
carries ``team.manage`` can add, remove and re-role members there.
"""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from .. import audit, auth, iam, repo, state
from .. import db as _db_module
from ..auth import get_current_user, is_admin, require_admin
from ..config import settings
from ..models import MemberUpdate, RoleUpdate, TeamUpdate, UserInDB, UserRoleUpdate

log = logging.getLogger(__name__)
router = APIRouter()


def _team_view(team: iam.Team, with_members: bool = True) -> dict[str, Any]:
    out: dict[str, Any] = {
        "id": team.id,
        "name": team.name,
        "description": team.description,
        "created_at": team.created_at,
        "member_count": len(team.members),
        "case_count": sum(1 for _, c in repo.all_cases() if c.team_id == team.id),
    }
    if with_members:
        out["members"] = sorted(
            (
                {
                    "user_id": uid,
                    "username": auth._users[uid].username,
                    "role_id": role_id,
                }
                for uid, role_id in team.members.items()
                if uid in auth._users
            ),
            key=lambda m: m["username"].lower(),
        )
    return out


def _bad(exc: Exception) -> HTTPException:
    if isinstance(exc, KeyError):
        return HTTPException(status_code=404, detail="Not found")
    return HTTPException(status_code=400, detail=str(exc))


# ── Member view ───────────────────────────────────────────────────────────────


@router.get("/teams")
async def my_teams(
    request: Request, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Teams of the caller with their members, the caller's permissions in
    each, and the role catalogue needed to read them."""
    teams = iam.all_teams() if is_admin(current_user) else iam.teams_of(current_user)
    out = []
    for team in teams:
        view = _team_view(team)
        view["role_id"] = team.members.get(current_user.id)
        view["permissions"] = sorted(iam.team_permissions(current_user, team.id, request))
        out.append(view)
    return JSONResponse({"teams": out, "roles": iam.roles_public()})


def _manageable(user: UserInDB, request: Request, team_id: str) -> iam.Team:
    team = iam.get_team(team_id)
    if not team or (not is_admin(user) and user.id not in team.members):
        raise HTTPException(status_code=404, detail="Team not found")
    if "team.manage" not in iam.team_permissions(user, team_id, request):
        raise iam._forbidden("team.manage")
    return team


@router.get("/teams/{team_id}/candidates")
async def team_candidates(
    team_id: str, request: Request, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Accounts that can be added to the team (for whoever manages it)."""
    team = _manageable(current_user, request, team_id)
    return JSONResponse(
        sorted(
            (
                {"user_id": u.id, "username": u.username}
                for u in auth._users.values()
                if u.id not in team.members
            ),
            key=lambda u: u["username"].lower(),
        )
    )


@router.put("/teams/{team_id}/members/{user_id}")
async def set_team_member(
    team_id: str,
    user_id: str,
    body: MemberUpdate,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Add an account to the team or change its role there."""
    _manageable(current_user, request, team_id)
    # Nobody can hand out more than they hold in that team.
    mine = iam.team_permissions(current_user, team_id, request)
    if not iam.role_permissions(body.role_id) <= mine:
        raise HTTPException(
            status_code=403, detail="You cannot grant a role with more rights than your own"
        )
    try:
        team = await iam.set_member(team_id, user_id, body.role_id)
    except (KeyError, ValueError) as exc:
        raise _bad(exc)
    audit.record(
        current_user,
        "team.member.set",
        None,
        auth._users[user_id].username,
        f"{team.name}: {body.role_id}",
        team_id=team.id,
    )
    log.info(
        "[%s] team %s: %s is now %s",
        current_user.username,
        team.name,
        auth._users[user_id].username,
        body.role_id,
    )
    return JSONResponse(_team_view(team))


@router.delete("/teams/{team_id}/members/{user_id}")
async def remove_team_member(
    team_id: str,
    user_id: str,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    _manageable(current_user, request, team_id)
    team = await iam.remove_member(team_id, user_id)
    removed = auth._users.get(user_id)
    audit.record(
        current_user,
        "team.member.remove",
        None,
        removed.username if removed else user_id,
        team.name,
        team_id=team.id,
    )
    log.info("[%s] team %s: removed member %s", current_user.username, team.name, user_id)
    return JSONResponse(_team_view(team))


# ── Administration ────────────────────────────────────────────────────────────


@router.get("/admin/api/iam")
async def admin_iam(_: UserInDB = Depends(require_admin)) -> JSONResponse:
    """Everything the access dashboard shows: the permission catalogue, roles,
    teams with members, and each account with its personal role and teams."""
    teams = iam.all_teams()
    users = []
    for u in sorted(auth._users.values(), key=lambda x: x.username.lower()):
        admin = is_admin(u)
        users.append(
            {
                "id": u.id,
                "username": u.username,
                "is_admin": admin,
                "role_id": u.role_id if iam.role_exists(u.role_id) else None,
                "effective_role": iam.personal_role(u),
                "permissions": sorted(iam.personal_permissions(u)),
                "teams": [
                    {"id": t.id, "name": t.name, "role_id": t.members[u.id]}
                    for t in teams
                    if u.id in t.members
                ],
                "case_count": len(state._cases_for(u.id)),
            }
        )
    return JSONResponse(
        {
            "permissions": [
                {"id": pid, "group": group, "description": desc}
                for pid, (group, desc) in iam.PERMISSIONS.items()
            ],
            "roles": iam.roles_public(),
            "teams": [_team_view(t) for t in teams],
            "users": users,
            "default_role": settings.iam_default_role,
            "shared_reports": settings.iam_shared_reports,
        }
    )


@router.post("/admin/api/iam/teams", status_code=201)
async def admin_create_team(
    body: TeamUpdate, current_admin: UserInDB = Depends(require_admin)
) -> JSONResponse:
    try:
        team = await iam.save_team(None, body.name, body.description)
    except (KeyError, ValueError) as exc:
        raise _bad(exc)
    audit.record(current_admin, "team.create", None, team.name, team_id=team.id)
    log.info("[admin:%s] created team %s", current_admin.username, team.name)
    return JSONResponse(_team_view(team), status_code=201)


@router.patch("/admin/api/iam/teams/{team_id}")
async def admin_update_team(
    team_id: str, body: TeamUpdate, current_admin: UserInDB = Depends(require_admin)
) -> JSONResponse:
    try:
        team = await iam.save_team(team_id, body.name, body.description)
    except (KeyError, ValueError) as exc:
        raise _bad(exc)
    return JSONResponse(_team_view(team))


@router.delete("/admin/api/iam/teams/{team_id}")
async def admin_delete_team(team_id: str, current_admin: UserInDB = Depends(require_admin)) -> dict:
    """Delete a team. Its cases go back to being personal cases of their creators."""
    try:
        detached = await iam.delete_team(team_id)
    except (KeyError, ValueError) as exc:
        raise _bad(exc)
    audit.record(current_admin, "team.delete", None, team_id, f"{detached} case(s) detached")
    log.info(
        "[admin:%s] deleted team %s (%d cases detached)", current_admin.username, team_id, detached
    )
    return {"status": "ok", "detached_cases": detached}


@router.post("/admin/api/iam/roles", status_code=201)
async def admin_create_role(
    body: RoleUpdate, current_admin: UserInDB = Depends(require_admin)
) -> JSONResponse:
    try:
        role = await iam.save_role(None, body.name, body.description, body.permissions)
    except (KeyError, ValueError) as exc:
        raise _bad(exc)
    audit.record(current_admin, "role.create", None, role.name, ", ".join(role.permissions))
    log.info("[admin:%s] created role %s", current_admin.username, role.name)
    return JSONResponse({**role.model_dump(), "builtin": False}, status_code=201)


@router.patch("/admin/api/iam/roles/{role_id}")
async def admin_update_role(
    role_id: str, body: RoleUpdate, current_admin: UserInDB = Depends(require_admin)
) -> JSONResponse:
    try:
        role = await iam.save_role(role_id, body.name, body.description, body.permissions)
    except (KeyError, ValueError) as exc:
        raise _bad(exc)
    audit.record(current_admin, "role.update", None, role.name, ", ".join(role.permissions))
    log.info("[admin:%s] updated role %s", current_admin.username, role.name)
    return JSONResponse({**role.model_dump(), "builtin": False})


@router.delete("/admin/api/iam/roles/{role_id}")
async def admin_delete_role(role_id: str, current_admin: UserInDB = Depends(require_admin)) -> dict:
    try:
        await iam.delete_role(role_id)
    except (KeyError, ValueError) as exc:
        raise _bad(exc)
    audit.record(current_admin, "role.delete", None, role_id)
    log.info("[admin:%s] deleted role %s", current_admin.username, role_id)
    return {"status": "ok"}


@router.patch("/admin/api/iam/users/{user_id}")
async def admin_set_user_role(
    user_id: str, body: UserRoleUpdate, current_admin: UserInDB = Depends(require_admin)
) -> JSONResponse:
    """Set an account's personal role: what it may do with its own cases."""
    user = auth._users.get(user_id)
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    if body.role_id is not None and not iam.role_exists(body.role_id):
        raise HTTPException(status_code=400, detail="Unknown role")
    user.role_id = body.role_id
    auth._save_users()
    await _db_module.get_db().save_user(user.model_dump())
    audit.record(current_admin, "user.role.set", None, user.username, body.role_id or "default")
    log.info(
        "[admin:%s] personal role of %s set to %s",
        current_admin.username,
        user.username,
        body.role_id or "default",
    )
    return JSONResponse(
        {"id": user.id, "role_id": user.role_id, "effective_role": iam.personal_role(user)}
    )


@router.get("/admin/api/audit")
async def admin_audit(
    limit: int = 300,
    user_id: str | None = None,
    team_id: str | None = None,
    _: UserInDB = Depends(require_admin),
) -> JSONResponse:
    """Activity log across the instance, newest first."""
    return JSONResponse(audit.recent(max(1, min(limit, 2000)), user_id, team_id))
