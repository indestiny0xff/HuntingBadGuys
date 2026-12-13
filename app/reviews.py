"""Report review: reviewers approve a report before it is published.

Works like a pull request. The author requests a review from chosen
reviewers; each approves or asks for changes, with a comment. The report can
be published once every reviewer has approved the text as it stands. Editing
the report afterwards dismisses the approvals, so what gets published is
always what was reviewed.

The review lives on the case (``case.review``):

    {"status": "pending" | "approved" | "changes_requested",
     "requested_by": user id, "requested_at": iso, "message": str,
     "digest": hash of the reviewed text,
     "reviewers": [{"user_id", "state": "pending" | "approved" |
                    "changes_requested", "comment", "at"}]}
"""

from __future__ import annotations

import hashlib
from datetime import datetime, timezone
from typing import Any

from . import auth, iam
from .config import settings
from .models import Case, UserInDB

MAX_REVIEWERS = 10


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def digest(case: Case) -> str:
    text = f"{case.report_title or ''}\x00{case.notes_md or ''}"
    return hashlib.sha256(text.encode("utf-8", "replace")).hexdigest()


def _can_review(user: UserInDB, owner: str, case: Case) -> bool:
    if settings.iam_shared_reports:
        return "report.review" in iam.any_permissions(user)
    return "report.review" in iam.case_permissions(user, owner, case)


def candidates(owner: str, case: Case, requester: UserInDB) -> list[dict[str, str]]:
    """Accounts that may review this report: anyone whose role allows it,
    except the person asking (nobody approves their own report)."""
    return sorted(
        (
            {"user_id": u.id, "username": u.username}
            for u in auth._users.values()
            if u.id != requester.id and _can_review(u, owner, case)
        ),
        key=lambda u: u["username"].lower(),
    )


def _overall(reviewers: list[dict[str, Any]]) -> str:
    states = {r["state"] for r in reviewers}
    if "changes_requested" in states:
        return "changes_requested"
    return "approved" if states == {"approved"} else "pending"


def request(
    case: Case, owner: str, requester: UserInDB, reviewer_ids: list[str], message: str
) -> dict:
    ids = list(dict.fromkeys(reviewer_ids))
    if not ids:
        raise ValueError("Choose at least one reviewer")
    if len(ids) > MAX_REVIEWERS:
        raise ValueError(f"At most {MAX_REVIEWERS} reviewers")
    if not (case.notes_md or "").strip():
        raise ValueError("The report is empty: write it before asking for a review")
    allowed = {c["user_id"] for c in candidates(owner, case, requester)}
    unknown = [i for i in ids if i not in allowed]
    if unknown:
        raise ValueError("A chosen reviewer cannot review this report")
    case.review = {
        "status": "pending",
        "requested_by": requester.id,
        "requested_at": _now(),
        "message": (message or "").strip()[:1000],
        "digest": digest(case),
        "reviewers": [{"user_id": i, "state": "pending", "comment": "", "at": None} for i in ids],
    }
    return case.review


def decide(case: Case, reviewer: UserInDB, decision: str, comment: str) -> dict:
    review = case.review
    if not review:
        raise LookupError("No review is open on this report")
    entry = next((r for r in review["reviewers"] if r["user_id"] == reviewer.id), None)
    if not entry:
        raise PermissionError("You are not a reviewer of this report")
    if decision not in ("approved", "changes_requested"):
        raise ValueError("Decision must be approved or changes_requested")
    if decision == "changes_requested" and not (comment or "").strip():
        raise ValueError("Say what should change")
    touch(case)  # a decision always applies to the text as it is now
    entry.update(
        {
            "state": decision,
            "comment": (comment or "").strip()[:2000],
            "at": _now(),
            "dismissed": False,
        }
    )
    review["status"] = _overall(review["reviewers"])
    return review


def touch(case: Case) -> bool:
    """Call after the report text changed. Approvals given on an earlier text
    are dismissed (the reviewers' comments are kept for reference). Returns
    True when the review was reset."""
    review = case.review
    if not review or review.get("digest") == digest(case):
        return False
    review["digest"] = digest(case)
    review["status"] = "pending"
    for r in review["reviewers"]:
        if r["state"] == "approved":
            r["state"] = "pending"
            r["dismissed"] = True
    return True


def blocking_reason(case: Case | None, publisher: UserInDB) -> str | None:
    """Why this report cannot be published yet, or None when it can."""
    review = case.review if case else None
    if review:
        if review.get("digest") != (digest(case) if case else None):
            return "The report changed since it was reviewed. Save it and ask the reviewers again."
        if review["status"] == "changes_requested":
            return "A reviewer asked for changes. Address them and request the review again."
        if review["status"] != "approved":
            waiting = [
                auth._users[r["user_id"]].username
                for r in review["reviewers"]
                if r["state"] != "approved" and r["user_id"] in auth._users
            ]
            return "Waiting for the review of: " + ", ".join(waiting or ["a reviewer"])
        return None
    if settings.review_required:
        return "This instance requires a review before publishing. Request one first."
    return None


def public(case: Case, viewer: UserInDB) -> dict[str, Any] | None:
    """The review as the app shows it."""
    review = case.review
    if not review:
        return None

    def name(uid: str | None) -> str:
        user = auth._users.get(uid or "")
        return user.username if user else "deleted account"

    return {
        "status": review["status"],
        "requested_by": name(review.get("requested_by")),
        "requested_by_me": review.get("requested_by") == viewer.id,
        "requested_at": review.get("requested_at"),
        "message": review.get("message", ""),
        "stale": review.get("digest") != digest(case),
        "reviewers": [
            {
                "user_id": r["user_id"],
                "username": name(r["user_id"]),
                "state": r["state"],
                "comment": r.get("comment", ""),
                "at": r.get("at"),
                "dismissed": bool(r.get("dismissed")) and r["state"] == "pending",
                "me": r["user_id"] == viewer.id,
            }
            for r in review["reviewers"]
        ],
        "my_turn": any(
            r["user_id"] == viewer.id and r["state"] == "pending" for r in review["reviewers"]
        ),
    }
