"""Activity log: who changed what, on which case.

Once several people can act on the same case, "who did this" has to have an
answer. Routes call ``record`` for every change that matters; entries are kept
in memory (most recent first, bounded) and mirrored to the ``audit_log`` table.
"""

from __future__ import annotations

import asyncio
import uuid
from collections import deque
from datetime import datetime, timezone
from typing import Any

from .models import UserInDB
from .security import sanitize_for_log

MAX_ENTRIES = 5000
_entries: deque[dict[str, Any]] = deque(maxlen=MAX_ENTRIES)  # newest last


def register(entry: dict[str, Any]) -> None:
    """Restore one stored entry (database hydration, oldest first)."""
    _entries.append(entry)


def record(
    user: UserInDB,
    action: str,
    case_id: str | None = None,
    target: str = "",
    detail: str = "",
    team_id: str | None = None,
) -> dict[str, Any]:
    """Log one action. `action` is a short dotted verb (``report.save``),
    `target` what it applied to, `detail` a human-readable precision."""
    from . import db

    entry = {
        "id": str(uuid.uuid4()),
        "at": datetime.now(timezone.utc).isoformat(),
        "user_id": user.id,
        "username": user.username,
        "action": action,
        "case_id": case_id,
        "team_id": team_id,
        "target": sanitize_for_log(target, 200),
        "detail": sanitize_for_log(detail, 300),
    }
    _entries.append(entry)
    try:
        asyncio.get_running_loop().create_task(db.get_db().save_audit(entry))
    except RuntimeError:
        pass  # no event loop (called from sync test code): memory only
    return entry


def for_case(case_id: str, limit: int = 200) -> list[dict[str, Any]]:
    out = [e for e in reversed(_entries) if e.get("case_id") == case_id]
    return out[:limit]


def recent(limit: int = 300, user_id: str | None = None, team_id: str | None = None) -> list[dict]:
    out = []
    for e in reversed(_entries):
        if user_id and e.get("user_id") != user_id:
            continue
        if team_id and e.get("team_id") != team_id:
            continue
        out.append(e)
        if len(out) >= limit:
            break
    return out
