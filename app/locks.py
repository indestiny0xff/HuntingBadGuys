"""Edit locks: one person edits a case at a time.

Opening a case report for editing takes the lock; it is renewed while the
editor stays open and expires on its own shortly after the editor is closed
or the browser disappears. Anyone else who tries to edit in the meantime is
told who holds the case and since when, and can only read.

Locks live in process memory: they are short-lived coordination state, not
data, and the application runs as a single process.
"""

from __future__ import annotations

import time
from datetime import datetime, timezone
from typing import Any

from fastapi import HTTPException

from .models import UserInDB

TTL_SECONDS = 90  # the editor renews every 30 s; three missed beats free the case
_locks: dict[str, dict[str, Any]] = {}


def _alive(case_id: str) -> dict[str, Any] | None:
    lock = _locks.get(case_id)
    if lock and lock["expires"] < time.monotonic():
        _locks.pop(case_id, None)
        return None
    return lock


def holder(case_id: str) -> dict[str, Any] | None:
    """Public view of the current lock, or None when the case is free."""
    lock = _alive(case_id)
    if not lock:
        return None
    return {"user_id": lock["user_id"], "username": lock["username"], "since": lock["since"]}


def message(lock: dict[str, Any]) -> str:
    since = str(lock.get("since", ""))[11:16]
    return (
        f"{lock['username']} is editing this case (since {since} UTC). Only one person can "
        "change a case at a time, so it is read-only for you until they close it."
    )


def acquire(case_id: str, user: UserInDB) -> dict[str, Any]:
    """Take or renew the lock. Raises 423 with the holder's name when someone
    else has it."""
    lock = _alive(case_id)
    if lock and lock["user_id"] != user.id:
        raise HTTPException(status_code=423, detail=message(lock))
    if not lock:
        lock = {
            "user_id": user.id,
            "username": user.username,
            "since": datetime.now(timezone.utc).isoformat(),
        }
        _locks[case_id] = lock
    lock["expires"] = time.monotonic() + TTL_SECONDS
    return holder(case_id) or {}


def release(case_id: str, user: UserInDB, force: bool = False) -> bool:
    lock = _alive(case_id)
    if not lock:
        return False
    if lock["user_id"] != user.id and not force:
        return False
    _locks.pop(case_id, None)
    return True


def check(case_id: str, user: UserInDB) -> None:
    """Refuse a change while another person holds the case."""
    lock = _alive(case_id)
    if lock and lock["user_id"] != user.id:
        raise HTTPException(status_code=423, detail=message(lock))
