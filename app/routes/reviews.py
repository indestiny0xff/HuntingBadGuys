"""Report review endpoints (request, decide, cancel, my queue)."""

from __future__ import annotations

import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import JSONResponse

from .. import audit, repo, reviews
from .. import db as _db_module
from ..auth import get_current_user
from ..models import ReviewDecision, ReviewRequest, UserInDB
from .store import _report_case

log = logging.getLogger(__name__)
router = APIRouter()


@router.get("/cases/{case_id}/review")
async def get_review(
    case_id: str, request: Request, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Review state of a case report, who can be asked to review it, and
    whether it can be published as it stands."""
    owner, case = _report_case(current_user, request, case_id, "case.view")
    return JSONResponse(
        {
            "review": reviews.public(case, current_user),
            "candidates": reviews.candidates(owner, case, current_user),
            "blocking": reviews.blocking_reason(case, current_user),
        }
    )


@router.post("/cases/{case_id}/review")
async def request_review(
    case_id: str,
    body: ReviewRequest,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Ask the chosen reviewers to approve the report. Replaces any earlier
    review of this report."""
    owner, case = _report_case(current_user, request, case_id, "report.write")
    try:
        reviews.request(case, owner, current_user, body.reviewers, body.message)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await _db_module.get_db().save_case(owner, case.model_dump())
    audit.record(
        current_user,
        "review.request",
        case.id,
        case.report_title or case.name,
        f"{len(body.reviewers)} reviewer(s)",
        team_id=case.team_id,
    )
    log.info(
        "[%s] requested a review of '%s' from %d reviewer(s)",
        current_user.username,
        case.name,
        len(body.reviewers),
    )
    return JSONResponse({"review": reviews.public(case, current_user)})


@router.post("/cases/{case_id}/review/decision")
async def decide_review(
    case_id: str,
    body: ReviewDecision,
    request: Request,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Approve the report or ask for changes. Only a named reviewer can."""
    owner, case = _report_case(current_user, request, case_id, "report.review")
    try:
        reviews.decide(case, current_user, body.decision, body.comment)
    except LookupError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    await _db_module.get_db().save_case(owner, case.model_dump())
    audit.record(
        current_user,
        "review." + body.decision,
        case.id,
        case.report_title or case.name,
        body.comment,
        team_id=case.team_id,
    )
    log.info("[%s] review of '%s': %s", current_user.username, case.name, body.decision)
    return JSONResponse({"review": reviews.public(case, current_user)})


@router.delete("/cases/{case_id}/review")
async def cancel_review(
    case_id: str, request: Request, current_user: UserInDB = Depends(get_current_user)
) -> dict:
    """Withdraw the review request."""
    owner, case = _report_case(current_user, request, case_id, "report.write")
    case.review = None
    await _db_module.get_db().save_case(owner, case.model_dump())
    return {"status": "ok"}


@router.get("/reviews")
async def my_reviews(current_user: UserInDB = Depends(get_current_user)) -> JSONResponse:
    """Reports waiting for the caller's review, and the caller's own requests."""
    waiting, mine = [], []
    for _, case in repo.all_cases():
        review = case.review
        if not review:
            continue
        row = {
            "case_id": case.id,
            "title": case.report_title or case.name,
            "status": review["status"],
            "requested_at": review.get("requested_at"),
        }
        if any(
            r["user_id"] == current_user.id and r["state"] == "pending" for r in review["reviewers"]
        ):
            waiting.append(row)
        if review.get("requested_by") == current_user.id:
            mine.append(row)
    return JSONResponse({"waiting": waiting, "requested": mine})
