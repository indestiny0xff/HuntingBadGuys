"""Lookups that cross the per-user stores.

Results and cases are stored under the account that created them. Once a case
can belong to a team, a member has to reach results another member scanned, so
routes no longer read ``state._stores[current_user.id]`` directly: they ask
this module "which case / result is this, and who owns it" and let
``app.iam`` decide whether the caller may touch it.

This is the single place that knows how results are laid out. It is backed by
the in-memory stores today; moving results to on-demand loading from
PostgreSQL changes this file, not the routes.
"""

from __future__ import annotations

from typing import Any

from . import state
from .models import Case


def find_case(case_id: str | None) -> tuple[str | None, Case | None]:
    """(owner user id, case) for a case id, wherever it lives."""
    if not case_id:
        return None, None
    for uid, cases in state._user_cases.items():
        case = cases.get(case_id)
        if case is not None:
            return uid, case
    return None, None


def all_cases() -> list[tuple[str, Case]]:
    return [(uid, c) for uid, cases in state._user_cases.items() for c in cases.values()]


def find_result(result_id: str | None) -> tuple[str | None, dict[str, Any] | None]:
    """(owner user id, result) for a result id, wherever it lives."""
    if not result_id:
        return None, None
    for uid, store in state._stores.items():
        result = store.get(result_id)
        if result is not None:
            return uid, result
    return None, None


def case_results(case_id: str) -> list[tuple[str, dict[str, Any]]]:
    """Every result filed under a case, with the account that holds it."""
    return [
        (uid, r)
        for uid, store in state._stores.items()
        for r in store.values()
        if r.get("case_id") == case_id
    ]


def own_results(uid: str, case_id: str | None = None) -> list[dict[str, Any]]:
    """Results held by one account, optionally limited to a case id."""
    results = state._store_for(uid).values()
    if case_id:
        return [r for r in results if r.get("case_id") == case_id]
    return list(results)
