"""Teams, roles and permissions.

Model
-----
- A **permission** is one capability (``scan.run``, ``report.publish``, ...).
- A **role** is a named set of permissions. Three are built in (viewer,
  analyst, lead); administrators can define more.
- A **team** has members, each with one role in that team.
- Every account also has a **personal role**: what it may do with its own,
  non-team cases and results.
- A **case** belongs to a team (``case.team_id``) or is personal. Results,
  the graph, the report and agent runs follow the case.
- Instance administrators hold every permission everywhere.

What a caller may do with a case is therefore:

- administrator: everything;
- team case: the permissions of the caller's role in that team (nothing when
  not a member);
- personal case: the owner's personal role (nothing for anyone else).

Every route asks this module; nothing else decides access.
"""

from __future__ import annotations

import json
import logging
import pathlib
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException, Request
from pydantic import BaseModel

from . import repo
from .config import settings
from .models import Case, UserInDB

log = logging.getLogger(__name__)

# ── Catalogue ─────────────────────────────────────────────────────────────────

# permission -> (group, what it covers). Order is the order shown in the UI.
PERMISSIONS: dict[str, tuple[str, str]] = {
    "case.view": ("View", "Read cases, results, files, the graph and the dashboard"),
    "export": ("View", "Export indicators (JSON, CSV, STIX, MISP) and download reports"),
    "case.write": ("Write", "Create, rename, move and delete cases, folders and results"),
    "report.write": ("Write", "Edit the case publication"),
    "report.review": ("Write", "Review a report and approve it for publication"),
    "report.publish": ("Write", "Publish or unpublish a report on the public blog"),
    "alert.manage": ("Write", "Create and delete alert rules"),
    "scan.run": (
        "Execute",
        "Scan targets, extract indicators, analyse and disassemble files, browse a site live",
    ),
    "probe.run": ("Execute", "Run host probes (active port and service scanning)"),
    "llm.run": ("Execute", "Start AI agent runs"),
    "team.manage": ("Manage", "Add or remove team members and assign their roles"),
}
ALL: frozenset[str] = frozenset(PERMISSIONS)
# What a read-only API key can ever exercise.
READ_ONLY: frozenset[str] = frozenset({"case.view", "export"})

_VIEWER = frozenset({"case.view", "export"})
_ANALYST = _VIEWER | {
    "case.write",
    "report.write",
    "report.review",
    "alert.manage",
    "scan.run",
    "probe.run",
    "llm.run",
}
BUILTIN_ROLES: dict[str, dict[str, Any]] = {
    "viewer": {
        "name": "Viewer",
        "description": "Reads and exports. Cannot scan, edit or run agents.",
        "permissions": _VIEWER,
    },
    "analyst": {
        "name": "Analyst",
        "description": "Investigates: scans, analyses files, edits cases and reports, runs agents.",
        "permissions": _ANALYST,
    },
    "lead": {
        "name": "Lead",
        "description": "Everything an analyst does, plus publishing and managing the team.",
        "permissions": ALL,
    },
}

_NAME_RE = re.compile(r"^[^\x00-\x1f<>]{1,60}$")


class Role(BaseModel):
    id: str
    name: str
    description: str = ""
    permissions: list[str] = []


class Team(BaseModel):
    id: str
    name: str
    description: str = ""
    created_at: str
    members: dict[str, str] = {}  # user id -> role id


_roles: dict[str, Role] = {}  # custom roles only
_teams: dict[str, Team] = {}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


# ── Persistence (memory + iam.json + PostgreSQL, like the API keys) ───────────


def _file() -> pathlib.Path:
    return pathlib.Path(settings.data_dir) / "iam.json"


def _save_file() -> None:
    try:
        path = _file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                {
                    "roles": {k: v.model_dump() for k, v in _roles.items()},
                    "teams": {k: v.model_dump() for k, v in _teams.items()},
                },
                indent=2,
            )
        )
        path.chmod(0o600)
    except Exception as exc:
        log.error("Failed to save teams and roles to disk: %s", exc)


def load_file() -> None:
    try:
        path = _file()
        if not path.exists():
            return
        data = json.loads(path.read_text())
        for raw in (data.get("roles") or {}).values():
            register_role(raw)
        for raw in (data.get("teams") or {}).values():
            register_team(raw)
    except Exception as exc:
        log.error("Failed to load teams and roles from disk: %s", exc)


def register_role(raw: dict) -> None:
    try:
        role = Role(**raw)
        role.permissions = [p for p in role.permissions if p in PERMISSIONS]
        if role.id not in BUILTIN_ROLES:
            _roles[role.id] = role
    except Exception as exc:
        log.warning("Could not restore role: %s", exc)


def register_team(raw: dict) -> None:
    try:
        team = Team(**raw)
        _teams[team.id] = team
    except Exception as exc:
        log.warning("Could not restore team: %s", exc)


async def _persist_role(role: Role) -> None:
    from . import db

    _save_file()
    await db.get_db().save_iam_role(role.model_dump())


async def _persist_team(team: Team) -> None:
    from . import db

    _save_file()
    await db.get_db().save_iam_team(team.model_dump())


# ── Roles ─────────────────────────────────────────────────────────────────────


def role_exists(role_id: str | None) -> bool:
    return bool(role_id) and (role_id in BUILTIN_ROLES or role_id in _roles)


def role_permissions(role_id: str | None) -> frozenset[str]:
    if role_id in BUILTIN_ROLES:
        return frozenset(BUILTIN_ROLES[role_id]["permissions"])
    role = _roles.get(role_id or "")
    return frozenset(role.permissions) if role else frozenset()


def roles_public() -> list[dict[str, Any]]:
    out = [
        {
            "id": rid,
            "name": meta["name"],
            "description": meta["description"],
            "permissions": [p for p in PERMISSIONS if p in meta["permissions"]],
            "builtin": True,
        }
        for rid, meta in BUILTIN_ROLES.items()
    ]
    for role in sorted(_roles.values(), key=lambda r: r.name.lower()):
        out.append({**role.model_dump(), "builtin": False})
    return out


def _check_name(name: str) -> str:
    name = (name or "").strip()
    if not _NAME_RE.match(name):
        raise ValueError("Name must be 1-60 printable characters")
    return name


def _check_permissions(permissions: list[str]) -> list[str]:
    unknown = [p for p in permissions if p not in PERMISSIONS]
    if unknown:
        raise ValueError(f"Unknown permission: {unknown[0]}")
    return [p for p in PERMISSIONS if p in set(permissions)]


async def save_role(
    role_id: str | None, name: str, description: str, permissions: list[str]
) -> Role:
    """Create (``role_id=None``) or update a custom role."""
    if role_id in BUILTIN_ROLES:
        raise ValueError("Built-in roles cannot be changed")
    if role_id and role_id not in _roles:
        raise KeyError(role_id)
    name = _check_name(name)
    taken = {r.name.lower() for r in _roles.values() if r.id != role_id}
    taken |= {m["name"].lower() for m in BUILTIN_ROLES.values()}
    if name.lower() in taken:
        raise ValueError("A role with this name already exists")
    role = Role(
        id=role_id or str(uuid.uuid4()),
        name=name,
        description=(description or "").strip()[:300],
        permissions=_check_permissions(permissions),
    )
    _roles[role.id] = role
    await _persist_role(role)
    return role


async def delete_role(role_id: str) -> None:
    """Delete a custom role. Refused while an account or a membership uses it."""
    from . import auth, db

    if role_id in BUILTIN_ROLES:
        raise ValueError("Built-in roles cannot be deleted")
    if role_id not in _roles:
        raise KeyError(role_id)
    in_use = any(role_id in t.members.values() for t in _teams.values()) or any(
        u.role_id == role_id for u in auth._users.values()
    )
    if in_use:
        raise ValueError("This role is still assigned. Reassign its users first.")
    del _roles[role_id]
    _save_file()
    await db.get_db().delete_iam_role(role_id)


# ── Teams ─────────────────────────────────────────────────────────────────────


def get_team(team_id: str | None) -> Team | None:
    return _teams.get(team_id or "")


def all_teams() -> list[Team]:
    return sorted(_teams.values(), key=lambda t: t.name.lower())


def teams_of(user: UserInDB) -> list[Team]:
    return [t for t in all_teams() if user.id in t.members]


async def save_team(team_id: str | None, name: str, description: str) -> Team:
    name = _check_name(name)
    if team_id and team_id not in _teams:
        raise KeyError(team_id)
    if any(t.name.lower() == name.lower() and t.id != team_id for t in _teams.values()):
        raise ValueError("A team with this name already exists")
    if team_id:
        team = _teams[team_id]
        team.name, team.description = name, (description or "").strip()[:300]
    else:
        team = Team(
            id=str(uuid.uuid4()),
            name=name,
            description=(description or "").strip()[:300],
            created_at=_now(),
        )
        _teams[team.id] = team
    await _persist_team(team)
    return team


async def delete_team(team_id: str) -> int:
    """Delete a team. Its cases become personal cases of their owners again.
    Returns how many cases were detached."""
    from . import db

    if team_id not in _teams:
        raise KeyError(team_id)
    detached = 0
    for uid, case in repo.all_cases():
        if case.team_id == team_id:
            case.team_id = None
            detached += 1
            await db.get_db().save_case(uid, case.model_dump())
    del _teams[team_id]
    _save_file()
    await db.get_db().delete_iam_team(team_id)
    return detached


async def set_member(team_id: str, user_id: str, role_id: str) -> Team:
    from . import auth

    team = _teams.get(team_id)
    if not team:
        raise KeyError(team_id)
    if user_id not in auth._users:
        raise ValueError("Unknown user")
    if not role_exists(role_id):
        raise ValueError("Unknown role")
    team.members[user_id] = role_id
    await _persist_team(team)
    return team


async def remove_member(team_id: str, user_id: str) -> Team:
    team = _teams.get(team_id)
    if not team:
        raise KeyError(team_id)
    team.members.pop(user_id, None)
    await _persist_team(team)
    return team


async def forget_user(user_id: str) -> None:
    """Drop a deleted account from every team."""
    for team in list(_teams.values()):
        if user_id in team.members:
            team.members.pop(user_id, None)
            await _persist_team(team)


# ── Permission resolution ─────────────────────────────────────────────────────


def _is_admin(user: UserInDB) -> bool:
    from .auth import is_admin

    return is_admin(user)


def _limit(request: Request | None, perms: frozenset[str]) -> frozenset[str]:
    """A read-only API key never exceeds the view permissions."""
    if request is not None and getattr(request.state, "api_scope", "full") == "read":
        return perms & READ_ONLY
    return perms


def personal_role(user: UserInDB) -> str:
    return user.role_id if role_exists(user.role_id) else settings.iam_default_role


def personal_permissions(user: UserInDB, request: Request | None = None) -> frozenset[str]:
    """What the account may do with its own, non-team cases and results."""
    perms = ALL if _is_admin(user) else role_permissions(personal_role(user))
    return _limit(request, perms)


def team_permissions(
    user: UserInDB, team_id: str | None, request: Request | None = None
) -> frozenset[str]:
    team = _teams.get(team_id or "")
    if not team:
        return frozenset()
    perms = ALL if _is_admin(user) else role_permissions(team.members.get(user.id))
    return _limit(request, perms)


def any_permissions(user: UserInDB, request: Request | None = None) -> frozenset[str]:
    """Union of everything the account holds anywhere."""
    perms = set(personal_permissions(user))
    for team in teams_of(user):
        perms |= role_permissions(team.members.get(user.id))
    return _limit(request, frozenset(perms))


def case_permissions(
    user: UserInDB, owner_uid: str | None, case: Case | None, request: Request | None = None
) -> frozenset[str]:
    if case is not None and case.team_id and case.team_id in _teams:
        return team_permissions(user, case.team_id, request)
    if _is_admin(user):
        return _limit(request, ALL)
    if owner_uid == user.id:
        return personal_permissions(user, request)
    return frozenset()


def result_permissions(
    user: UserInDB, owner_uid: str, result: dict[str, Any], request: Request | None = None
) -> frozenset[str]:
    """A result follows its case; outside any case it belongs to its owner."""
    case_owner, case = repo.find_case(result.get("case_id"))
    if case is not None and case.team_id and case.team_id in _teams:
        return team_permissions(user, case.team_id, request)
    if _is_admin(user):
        return _limit(request, ALL)
    if owner_uid == user.id:
        return personal_permissions(user, request)
    return frozenset()


# ── Enforcement helpers used by the routes ────────────────────────────────────


def _forbidden(perm: str) -> HTTPException:
    return HTTPException(
        status_code=403,
        detail=f"Your role does not allow this ({perm}: {PERMISSIONS[perm][1].lower()})",
    )


def require_personal(user: UserInDB, request: Request | None, perm: str) -> None:
    """Action on the caller's own space (no team case involved)."""
    if perm not in personal_permissions(user, request):
        raise _forbidden(perm)


def require_any(user: UserInDB, request: Request | None, perm: str) -> None:
    """The caller must hold the permission somewhere (instance-wide actions)."""
    if perm not in any_permissions(user, request):
        raise _forbidden(perm)


def authorize_case(
    user: UserInDB, request: Request | None, case_id: str, perm: str
) -> tuple[str, Case]:
    """Return (owner, case) when the caller holds `perm` on it.

    404 when the case does not exist or the caller cannot even see it (its
    existence is not revealed); 403 when it is visible but the role is short.
    """
    owner, case = repo.find_case(case_id)
    if case is None or owner is None:
        raise HTTPException(status_code=404, detail="Case not found")
    perms = case_permissions(user, owner, case, request)
    if "case.view" not in perms:
        raise HTTPException(status_code=404, detail="Case not found")
    if perm not in perms:
        raise _forbidden(perm)
    return owner, case


def authorize_result(
    user: UserInDB, request: Request | None, result_id: str, perm: str
) -> tuple[str, dict[str, Any]]:
    """Return (owner, result) when the caller holds `perm` on it. Same 404/403
    rule as `authorize_case`."""
    owner, result = repo.find_result(result_id)
    if result is None or owner is None:
        raise HTTPException(status_code=404, detail="Result not found")
    perms = result_permissions(user, owner, result, request)
    if "case.view" not in perms:
        raise HTTPException(status_code=404, detail="Result not found")
    if perm not in perms:
        raise _forbidden(perm)
    return owner, result


def authorize_scope(
    user: UserInDB, request: Request | None, case_id: str | None, perm: str
) -> None:
    """Action that targets a case when one is given and exists (a scan filed
    into it, an alert on it), and the caller's own space otherwise."""
    owner, case = repo.find_case(case_id)
    if case is None:
        require_personal(user, request, perm)
    else:
        authorize_case(user, request, case_id or "", perm)


def visible_cases(user: UserInDB, request: Request | None = None) -> list[tuple[str, Case]]:
    """Cases the caller can see: its own and those of its teams (all team
    cases for an administrator)."""
    out = []
    for owner, case in repo.all_cases():
        in_team = bool(case.team_id and case.team_id in _teams)
        if owner != user.id and not in_team:
            continue  # someone else's personal case, even for an administrator's list
        if "case.view" in case_permissions(user, owner, case, request):
            out.append((owner, case))
    return out


# ── Team scan feed ────────────────────────────────────────────────────────────────


def feed_scope(user: UserInDB) -> tuple[bool, bool, set[str]]:
    """How the Team scan feed is filtered for `user`: (sees everything, legacy
    instance-wide mode, ids of the team cases it may view).

    The Team scan page is the team feed: a member sees its own scans and every scan
    filed in a case of one of its teams, private ones included. Administrators
    see everything. Non-private scans of other teams are not here, they are on
    the public feed.

    Until the first team is created the instance behaves as one team, as it
    always did: every non-private scan is in everyone's Team scan feed."""
    if _is_admin(user):
        return True, False, set()
    if not _teams:
        return False, True, set()
    cases = {
        case.id
        for owner, case in repo.all_cases()
        if case.team_id in _teams and "case.view" in team_permissions(user, case.team_id)
    }
    return False, False, cases


def feed_visible(user: UserInDB, owner_uid: str, result: dict[str, Any], scope=None) -> bool:
    see_all, legacy, cases = scope or feed_scope(user)
    if see_all or owner_uid == user.id:
        return True
    if legacy:
        return not result.get("is_private", False)
    return result.get("case_id") in cases


def profile(user: UserInDB, request: Request | None = None) -> dict[str, Any]:
    """What the app needs to adapt its interface to the caller."""
    return {
        "role_id": personal_role(user),
        "permissions": sorted(personal_permissions(user, request)),
        "teams": [
            {
                "id": t.id,
                "name": t.name,
                "role_id": t.members.get(user.id),
                "permissions": sorted(team_permissions(user, t.id, request)),
            }
            for t in (all_teams() if _is_admin(user) else teams_of(user))
        ],
    }
