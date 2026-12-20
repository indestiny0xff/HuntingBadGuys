"""Live browsing of a scanned site: start, picture, input, end.

The viewer page (`static/browse.html`) polls for pictures and posts input
events. The visited site only ever runs in the server's headless browser.
"""

from __future__ import annotations

import asyncio
import base64
import logging
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Body, Depends, HTTPException
from fastapi import Query as QParam
from fastapi.responses import JSONResponse

from .. import audit, iam
from .. import db as _db_module
from ..auth import get_current_user
from ..browser import ensure_browser
from ..config import settings
from ..models import UserInDB
from ..security import is_safe_url
from ..services import browse_svc, screenshot_svc
from ..state import _store_for
from .pages import page_response

log = logging.getLogger(__name__)
router = APIRouter()

_MAX_EVENTS = 40  # input events accepted in one request
_KEPT_CLIP_CHARS = 8000  # characters of one clipboard capture kept on the result


def _proxy_for(result: dict) -> str | None:
    target = str(result.get("target", "")).lower()
    if target.endswith(".onion") or result.get("via_tor"):
        return settings.tor_proxy
    return None


def _start_url(result: dict) -> str | None:
    target = str(result.get("target") or "").strip()
    if result.get("kind") == "file":  # an imported sample has no site to open
        return None
    if result.get("kind") == "ip":
        if not target:
            return None
        return f"http://[{target}]" if ":" in target else f"http://{target}"
    return result.get("final_url") or (f"https://{target}" if target else None)


async def _keep_summary(sess: browse_svc.Session, summary: dict[str, Any]) -> None:
    """Keep what the last session saw on the result: pages visited, hosts
    contacted and the text the pages tried to copy to the clipboard. No
    other page content and nothing that was typed."""
    result = _store_for(sess.owner).get(sess.result_id)
    if result is None:
        return
    entry = {
        "at": datetime.now(timezone.utc).isoformat(),
        "by": sess.username,
        "seconds": summary["seconds"],
        "pages": summary["pages"],
        "hosts": summary["hosts"][:60],
        "blocked": summary["blocked"],
    }
    if summary.get("clipboard"):
        entry["clipboard"] = [
            {**c, "text": c["text"][:_KEPT_CLIP_CHARS]} for c in summary["clipboard"]
        ]
    result["browse"] = entry
    await _db_module.get_db().patch_result(sess.owner, sess.result_id, {"browse": entry})


browse_svc.on_close(_keep_summary)


def _session(session_id: str, user: UserInDB) -> browse_svc.Session:
    sess = browse_svc.get(session_id, user.id)
    if sess is None:
        raise HTTPException(status_code=404, detail="This browsing session has ended")
    return sess


@router.get("/browse", include_in_schema=False)
async def browse_page():
    # The page JS gates on /auth/me and redirects to /login when unauthenticated.
    return page_response("browse.html")


@router.post("/results/{result_id}/browse")
async def start_browse(
    result_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Open a live browsing session on a result's site."""
    if not settings.browse_enabled:
        raise HTTPException(status_code=404, detail="Live browsing is disabled on this instance")
    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    url = _start_url(r)
    if not url:
        raise HTTPException(status_code=400, detail="This result has no address to open")
    if not await is_safe_url(url):
        raise HTTPException(status_code=400, detail="URL points to a private/internal address")
    browser = await ensure_browser()
    if not browser:
        raise HTTPException(status_code=503, detail="Browser not available")
    try:
        sess = await browse_svc.start(
            browser,
            current_user.id,
            owner,
            result_id,
            url,
            proxy=_proxy_for(r),
            username=current_user.username,
        )
    except browse_svc.BrowseError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except Exception as exc:
        log.warning("browse: could not start on %s: %r", r.get("target", result_id), exc)
        raise HTTPException(status_code=503, detail="The browser could not open a page") from exc
    audit.record(current_user, "browse.start", r.get("case_id"), str(r.get("target", "")), url)
    log.info("[%s] live browse: %s", current_user.username, r.get("target", result_id))
    return JSONResponse(
        {
            "session": sess.id,
            "target": r.get("target", ""),
            "url": url,
            "width": sess.width,
            "height": sess.height,
            "max_seconds": settings.browse_max_minutes * 60,
            "idle_seconds": settings.browse_idle_seconds,
            "via_tor": bool(_proxy_for(r)),
        }
    )


@router.get("/browse/{session_id}/frame")
async def browse_frame(
    session_id: str,
    h: str = QParam("", max_length=32),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Current picture (base64 JPEG, omitted when unchanged) and page state."""
    sess = _session(session_id, current_user)
    return JSONResponse(await browse_svc.frame(sess, h), headers={"Cache-Control": "no-store"})


@router.get("/browse/{session_id}/clipboard")
async def browse_clipboard(
    session_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Text the pages of this session tried to copy to the clipboard (a
    ClickFix lure copies a command for the visitor to paste). Text only:
    it is page content, to read, never to run."""
    sess = _session(session_id, current_user)
    return JSONResponse(browse_svc.clipboard(sess), headers={"Cache-Control": "no-store"})


@router.post("/browse/{session_id}/screenshot")
async def browse_keep_screenshot(
    session_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Make what the session shows now the screenshot of its result, in
    place of the one taken by the scan (for a page that only shows its
    content after a click). The server takes the picture itself."""
    sess = _session(session_id, current_user)
    owner, r = iam.authorize_result(current_user, None, sess.result_id, "scan.run")
    try:
        png, url = await browse_svc.snapshot(sess)
    except Exception as exc:
        raise HTTPException(status_code=503, detail="The picture could not be taken") from exc
    stored = _store_for(owner).get(sess.result_id)
    if stored is None or not png:
        raise HTTPException(status_code=404, detail="Result not found")
    stored["screenshot"] = base64.b64encode(png).decode()
    stored["screenshot_phash"] = screenshot_svc._phash_png(png)
    stored["has_screenshot"] = True
    stored["screenshot_source"] = {
        "from": "browse",
        "at": datetime.now(timezone.utc).isoformat(),
        "by": current_user.username,
        "url": url,
    }
    if isinstance(stored.get("errors"), dict):
        stored["errors"].pop("screenshot", None)
    await _db_module.get_db().save_result(owner, stored)
    audit.record(current_user, "browse.screenshot", r.get("case_id"), str(r.get("target", "")), url)
    return JSONResponse({"ok": True, "phash": stored["screenshot_phash"], "url": url})


@router.post("/browse/{session_id}/input")
async def browse_input(
    session_id: str,
    body: dict = Body(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Apply mouse, keyboard and navigation events, in order."""
    sess = _session(session_id, current_user)
    events = body.get("events")
    if not isinstance(events, list) or not events or len(events) > _MAX_EVENTS:
        raise HTTPException(status_code=400, detail="Invalid events")
    for event in events:
        if sess.closed:
            break
        try:
            await browse_svc.act(sess, event)
        except (ValueError, TypeError) as exc:
            raise HTTPException(status_code=400, detail="Invalid event") from exc
    return JSONResponse({"ok": True})


@router.post("/browse/{session_id}/close")
async def browse_close(
    session_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """End a session. Also called when the viewer window closes."""
    sess = browse_svc.get(session_id, current_user.id)
    if sess is None:
        return JSONResponse({"ok": True})
    summary = await asyncio.shield(browse_svc.close(sess))
    return JSONResponse({"ok": True, "summary": summary})
