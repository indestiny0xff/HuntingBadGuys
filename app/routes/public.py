"""Public (unauthenticated) results feed and the authenticated team feed."""

from __future__ import annotations

import logging
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi import Query as QParam
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse

from .. import blobs, iam, repo
from .. import db as _db_module
from ..auth import get_current_user
from ..config import settings
from ..models import QueryRequest, UserInDB
from ..query.engine import filter_results
from ..query.engine import validate as query_validate
from ..state import (
    _stores,
    _user_cases,
    _user_folders,
)
from .pages import render_page

log = logging.getLogger(__name__)
router = APIRouter()

_SLIM_STRIP = frozenset({"screenshot"})


def _slim_result(item: dict[str, Any]) -> dict[str, Any]:
    """Strip heavy fields (screenshot bytes, raw whois, HE.net tables, per-hop
    headers) from a result dict for list-view payloads."""
    d = {k: v for k, v in item.items() if k not in _SLIM_STRIP}
    d["has_screenshot"] = bool(item.get("screenshot") or item.get("has_screenshot"))
    if isinstance(d.get("whois"), dict):
        d["whois"] = {k: v for k, v in d["whois"].items() if k != "raw"}
    if isinstance(d.get("bgp"), dict):
        d["bgp"] = {
            k: v for k, v in d["bgp"].items() if k not in ("he_dns_records", "he_search_results")
        }
    if isinstance(d.get("chain"), list):
        d["chain"] = [
            {k: v for k, v in hop.items() if k != "response_headers"} for hop in d["chain"]
        ]
    return d


def _list_result(item: dict[str, Any]) -> dict[str, Any]:
    """Minimal card/list-view projection of a result (~10x smaller than
    _slim_result). The full detail is fetched per item when a card is
    expanded, so the list payload only carries what the cards, client-side
    filters, text search and stats actually read."""
    chain = item.get("chain") or []
    d: dict[str, Any] = {
        "_id": item.get("_id"),
        "target": item.get("target"),
        "kind": item.get("kind"),
        "final_status": item.get("final_status"),
        "final_url": item.get("final_url"),
        "scanned_at": item.get("scanned_at"),
        "is_private": item.get("is_private", False),
        "has_screenshot": bool(item.get("screenshot") or item.get("has_screenshot")),
        "screenshot_phash": item.get("screenshot_phash"),
        "cf": bool(
            (item.get("final_headers") or {}).get("cf-ray")
            or any(
                (h.get("response_headers") or {}).get("cf-ray")
                for h in chain
                if isinstance(h, dict)
            )
        ),
        "certs_count": len(item.get("certs") or []),
    }
    whois = item.get("whois")
    if isinstance(whois, dict) and whois:
        d["whois"] = {"registrar": whois.get("registrar")}
    dns = item.get("dns")
    if isinstance(dns, dict) and dns.get("A"):
        d["dns"] = {"A": dns["A"]}
    bgp = item.get("bgp")
    if isinstance(bgp, dict):
        asn = bgp.get("asn") or {}
        if isinstance(asn, dict) and (asn.get("asn") or asn.get("asn_description")):
            d["bgp"] = {
                "asn": {"asn": asn.get("asn"), "asn_description": asn.get("asn_description")}
            }
    geo = item.get("geo")
    if isinstance(geo, dict) and (geo.get("country_iso") or geo.get("country_name")):
        d["geo"] = {"country_iso": geo.get("country_iso"), "country_name": geo.get("country_name")}
    seen_iso: dict[str, dict] = {}
    for g in item.get("geo_ips") or []:
        if isinstance(g, dict) and g.get("country_iso") and g["country_iso"] not in seen_iso:
            seen_iso[g["country_iso"]] = {
                "country_iso": g["country_iso"],
                "country_name": g.get("country_name"),
            }
    if seen_iso:
        d["geo_ips"] = list(seen_iso.values())
    # Names attached by the DB page query + pHash search metadata
    for k in ("_case_name", "_folder_name", "case_name", "folder_name", "_phash_distance"):
        if item.get(k) is not None:
            d[k] = item[k]
    return d


def _entry_public(entry: dict[str, Any]) -> bool:
    """A file found on a scanned site is as public as its scan. An imported
    file is public only when the person shared it."""
    return not entry.get("uploaded") or bool(entry.get("shared"))


def _public_copy(item: dict[str, Any]) -> dict[str, Any]:
    """The result as an anonymous visitor may see it: without the imported
    files that were not shared."""
    efa = item.get("efa")
    if isinstance(efa, list) and any(not _entry_public(e) for e in efa):
        return {**item, "efa": [e for e in efa if _entry_public(e)]}
    return item


def _case_names() -> dict[str, dict[str, Any]]:
    """case id -> names shown as tags on a result card."""
    out: dict[str, dict[str, Any]] = {}
    for uid, cases in _user_cases.items():
        folders = _user_folders.get(uid, {})
        for cid, case in cases.items():
            folder = folders.get(case.folder_id) if case.folder_id else None
            out[cid] = {"case_name": case.name, "folder_name": folder.name if folder else None}
    return out


def _build_public_results(
    slim: bool = True, viewer: UserInDB | None = None, exclude: set[str] | None = None
) -> list[dict[str, Any]]:
    """Results across all users, newest first.

    Without a viewer: the public feed, every non-private result. With a
    viewer: the Internal feed, filtered by ``iam.feed_visible``."""
    scope = iam.feed_scope(viewer) if viewer else None
    names = _case_names()
    out: list[dict[str, Any]] = []
    for uid, store in _stores.items():
        if exclude and uid in exclude:
            continue
        for item in store.values():
            if viewer is None:
                # Shared imports have their own view (the files of the Public page).
                if item.get("is_private", False) or item.get("kind") == "file":
                    continue
                item = _public_copy(item)
            elif not iam.feed_visible(viewer, uid, item, scope):
                continue
            d: dict[str, Any] = _slim_result(item) if slim else dict(item)
            meta = names.get(item.get("case_id") or "")
            if meta:
                d["_case_name"] = meta["case_name"]
                d["_folder_name"] = meta["folder_name"]
            out.append(d)
    out.sort(key=lambda x: x.get("scanned_at") or "", reverse=True)
    return out


# Only the compact card projection may be requested in bulk; full documents
# are capped so an anonymous client cannot pull every multi-MB result at once.
_FULL_PAGE_CAP = 500


def _cap_limit(limit: int, fields: str | None) -> int:
    return limit if fields == "list" else min(limit, _FULL_PAGE_CAP)


# ── Public API (unauthenticated) ──────────────────────────────────────────────


@router.get("/public/results")
async def public_results(
    page: int = QParam(default=1, ge=1),
    limit: int = QParam(default=50000, le=50000),
    kind: str | None = QParam(default=None),
    slim: bool = QParam(default=True),
    fields: str | None = QParam(default=None),
) -> JSONResponse:
    limit = _cap_limit(limit, fields)
    offset = (page - 1) * limit
    # fields=list → compact card-view projection (~10x smaller payload),
    # built in SQL on the DB path so Python never parses the full jsonb.
    compact = fields == "list"
    proj = None if compact else (_slim_result if slim else None)
    # DB is the source of truth: the in-memory store can be empty or only
    # partially hydrated after a restart, which would otherwise blank the page.
    total, rows = await _db_module.get_db().get_public_results_page(
        limit=limit, offset=offset, kind=kind, compact=compact
    )
    if total or rows:
        rows = [_public_copy(r) for r in rows]
        results = [proj(r) for r in rows] if proj else rows
        return JSONResponse({"total": total, "page": page, "limit": limit, "results": results})
    # Fallback: no DB (local/dev NullDB) — serve from the in-memory store.
    items = _build_public_results(slim=slim)
    if kind:
        items = [r for r in items if r.get("kind") == kind]
    total = len(items)
    page_items = items[offset : offset + limit]
    if fields == "list":
        page_items = [_list_result(r) for r in page_items]
    return JSONResponse({"total": total, "page": page, "limit": limit, "results": page_items})


# ── Authenticated team feed (Internal page) ──────────────────────────────────────


def _feed_excluded_uids() -> list[str]:
    """User-ids whose results are hidden from the Internal feed (bulk ingest account)."""
    from ..auth import _username_index as _idx

    names = [u.strip() for u in settings.feed_exclude_usernames.split(",") if u.strip()]
    return [uid for n in names if (uid := _idx.get(n))]


@router.get("/feed/results")
async def feed_results(
    page: int = QParam(default=1, ge=1),
    limit: int = QParam(default=50000, le=50000),
    kind: str | None = QParam(default=None),
    slim: bool = QParam(default=True),
    fields: str | None = QParam(default=None),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Team feed for the Internal page: the viewer's own scans and those filed
    in the cases of its teams, private ones included; everything for an
    administrator (see ``iam.feed_scope``). Minus the bulk ingest account.
    Keeps EFA/EFI/NT, the value-add over the public feed."""
    limit = _cap_limit(limit, fields)
    offset = (page - 1) * limit
    compact = fields == "list"
    proj = None if compact else (_slim_result if slim else None)
    excluded = _feed_excluded_uids()
    see_all, legacy, team_cases = iam.feed_scope(current_user)
    total, rows = await _db_module.get_db().get_feed_results_page(
        viewer_id=current_user.id,
        limit=limit,
        offset=offset,
        kind=kind,
        skip_files=not kind,
        exclude_uids=excluded,
        compact=compact,
        see_all=see_all,
        include_public=legacy,
        case_ids=sorted(team_cases),
    )
    if total or rows:
        results = [proj(r) for r in rows] if proj else rows
        return JSONResponse({"total": total, "page": page, "limit": limit, "results": results})
    # Fallback: no DB (local/dev NullDB): build from the in-memory stores.
    items = _build_public_results(slim=slim, viewer=current_user, exclude=set(excluded))
    if kind:
        items = [r for r in items if r.get("kind") == kind]
    else:  # imported files have their own view (/feed/files/list)
        items = [r for r in items if r.get("kind") != "file"]
    total = len(items)
    page_items = items[offset : offset + limit]
    if fields == "list":
        page_items = [_list_result(r) for r in page_items]
    return JSONResponse({"total": total, "page": page, "limit": limit, "results": page_items})


@router.get("/public/r/{item_id}")
async def public_result_page(item_id: str):
    return HTMLResponse(
        render_page("public_result.html"),
        headers={
            "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet",
            "Cache-Control": "no-store",
        },
    )


@router.get("/feed/r/{item_id}")
async def feed_result_page(item_id: str, request: Request):
    """Authed Internal viewer for a single result. Serves the same viewer as
    /public/r/ — the page detects the /feed/ path and loads the authed detail
    endpoint (/feed/results/{id}), so private-but-owned results are viewable."""
    from .pages import login_redirect, signed_in

    if not await signed_in(request):
        return login_redirect(request)
    return HTMLResponse(
        render_page("public_result.html"),
        headers={
            "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet",
            "Cache-Control": "no-store",
        },
    )


@router.get("/public/results/{item_id}")
async def public_result_detail(item_id: str) -> JSONResponse:
    """Return a single public result with full data (screenshot included)."""
    for store in _stores.values():
        item = store.get(item_id)
        if item and not item.get("is_private", False):
            # In-memory items have screenshot bytes stripped — fetch from DB if needed
            if item.get("has_screenshot") and not item.get("screenshot"):
                result = await _db_module.get_db().get_result(item_id)
                if result:
                    return JSONResponse(await blobs.hydrate(_public_copy(result)))
            return JSONResponse(await blobs.hydrate(_public_copy(item)))
    # Not in memory at all: fetch full data including screenshot from DB
    result = await _db_module.get_db().get_result(item_id)
    if result and not result.get("is_private", False):
        return JSONResponse(await blobs.hydrate(_public_copy(result)))
    raise HTTPException(status_code=404, detail="Not found or private")


@router.get("/feed/results/{item_id}")
async def feed_result_detail(
    item_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Authed detail for the Internal page: full data (incl. screenshot) of a
    result the viewer has in its team feed."""
    owner, item = repo.find_result(item_id)
    if item is not None and owner is not None:
        if not iam.feed_visible(current_user, owner, item):
            raise HTTPException(status_code=404, detail="Not found or private")
        if item.get("has_screenshot") and not item.get("screenshot"):
            result = await _db_module.get_db().get_result(item_id)
            if result:
                return JSONResponse(await blobs.hydrate(result))
        return JSONResponse(await blobs.hydrate(item))
    # Not in memory (e.g. after a restart): the database only knows the owner
    # and the private flag, so it can answer for the instance-wide mode only.
    if iam.feed_scope(current_user)[1]:
        result = await _db_module.get_db().get_result_for_viewer(item_id, current_user.id)
        if result:
            return JSONResponse(await blobs.hydrate(result))
    raise HTTPException(status_code=404, detail="Not found or private")


# ── Public files ──────────────────────────────────────────────────────────────

_FILE_HIDDEN = frozenset({"_lean", "uploaded", "shared", "import_id", "raw_stored"})
_FILE_QUERY_CAP = 5000
_NOT_A_FILE = frozenset({"fetch_error", "skipped", "empty"})  # nothing was analysed


def _file_doc(
    result: dict[str, Any], entry: dict[str, Any], names: dict, internal: bool = False
) -> dict[str, Any]:
    """One file as the query language sees it: its stored summary (type,
    hashes, tool results) plus where it comes from. The Internal page also
    gets `visibility` (private or public) and the import it belongs to."""
    from .files import file_tags

    path = str(entry.get("path") or "")
    imported = bool(entry.get("uploaded"))
    scanned = result.get("kind") != "file"
    doc = {k: v for k, v in entry.items() if k not in _FILE_HIDDEN}
    doc.update(
        result_id=result.get("_id"),
        name=path.rsplit("!", 1)[-1].rsplit("/", 1)[-1] or path,
        source="import" if imported else "scan",
        target=(entry.get("import_name") if imported else None) or result.get("target"),
        domain=result.get("target") if scanned else result.get("related_domain"),
        scanned_at=(entry.get("imported_at") if imported else None) or result.get("scanned_at"),
        tags=file_tags(entry),
    )
    if internal:
        public = not result.get("is_private", False) and _entry_public(entry)
        doc["visibility"] = "public" if public else "private"
        if imported and entry.get("import_id"):
            doc["import_id"] = entry["import_id"]
    meta = names.get(result.get("case_id") or "")
    if meta:
        doc["case_name"], doc["folder_name"] = meta["case_name"], meta["folder_name"]
    return doc


def _is_file(entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and bool(entry.get("path"))
        and entry.get("file_type") not in _NOT_A_FILE
    )


def _public_file_docs() -> list[dict[str, Any]]:
    """Every analysed file an anonymous visitor may see, newest first."""
    names = _case_names()
    out: list[dict[str, Any]] = []
    for store in _stores.values():
        for item in store.values():
            if item.get("is_private", False):
                continue
            out.extend(
                _file_doc(item, e, names)
                for e in item.get("efa") or []
                if _is_file(e) and _entry_public(e)
            )
    out.sort(key=lambda d: str(d.get("scanned_at") or ""), reverse=True)
    return out


def _feed_entry_visible(
    viewer: UserInDB, owner: str, item: dict[str, Any], entry: dict[str, Any], scope
) -> bool:
    """May `viewer` see this file of a result that is in its Internal feed?
    Its own files and those of its team cases, private ones included. A
    result that is only there because it is not private (instance without
    teams) shows what an anonymous visitor would see of it."""
    see_all, _legacy, cases = scope
    if see_all or owner == viewer.id or item.get("case_id") in cases:
        return True
    return _entry_public(entry)


def _feed_file_docs(viewer: UserInDB) -> list[dict[str, Any]]:
    """Every analysed file of the Internal feed of `viewer`, newest first:
    private imports and files of private scans included."""
    scope = iam.feed_scope(viewer)
    excluded = set(_feed_excluded_uids())
    names = _case_names()
    out: list[dict[str, Any]] = []
    for uid, store in _stores.items():
        if uid in excluded:
            continue
        for item in store.values():
            if not iam.feed_visible(viewer, uid, item, scope):
                continue
            out.extend(
                _file_doc(item, e, names, internal=True)
                for e in item.get("efa") or []
                if _is_file(e) and _feed_entry_visible(viewer, uid, item, e, scope)
            )
    out.sort(key=lambda d: str(d.get("scanned_at") or ""), reverse=True)
    return out


def _die_values(doc: dict[str, Any]) -> list[Any]:
    """Detect-It-Easy detections. The analysis at import stores one report
    (`{"values": [...]}`); running it from the file view stores a list of them."""
    die = doc.get("die")
    reports = die if isinstance(die, list) else [die]
    out: list[Any] = []
    for report in reports:
        if isinstance(report, dict) and isinstance(report.get("values"), list):
            out.extend(report["values"])
    return out


def _file_summary(doc: dict[str, Any]) -> list[str]:
    """The headline of each tool that ran, for the card."""
    out: list[str] = []
    for value in _die_values(doc)[:4]:
        if isinstance(value, dict) and value.get("string"):
            out.append(str(value["string"]))
    go = doc.get("go") or {}
    if go.get("status") == "ok":
        out.append(f"Go {go.get('go_version') or '?'} {go.get('module') or ''}".strip())
    dotnet = doc.get("dotnet") or {}
    if dotnet.get("status") == "ok":
        found = dotnet.get("obfuscator") or dotnet.get("detected")
        out.append(f".NET: {found}" if found else ".NET decompiled")
    python = doc.get("python") or {}
    if python.get("status") == "ok":
        out.append(f"Python {python.get('python_version') or ''}".strip())
    office = doc.get("office") or {}
    if office.get("status") == "ok":
        macros = len(office.get("macros") or [])
        auto = ", ".join(str(a.get("keyword")) for a in (office.get("auto_exec") or [])[:3])
        if macros:
            out.append(
                f"{macros} macro{'s' if macros != 1 else ''}" + (f": {auto}" if auto else "")
            )
    for key in ("unpacked", "packed"):
        if isinstance(doc.get(key), dict):
            packer = doc[key].get("packer") or "packer"
            out.append(f"{packer} {'unpacked' if key == 'unpacked' else 'not restored'}")
    return out[:8]


def _file_card(doc: dict[str, Any]) -> dict[str, Any]:
    """What the Public files list needs for one card and its quick filters."""
    keys = (
        "result_id",
        "path",
        "name",
        "file_type",
        "magic",
        "size",
        "sha256",
        "md5",
        "entropy",
        "entropy_label",
        "source",
        "target",
        "domain",
        "url",
        "scanned_at",
        "tags",
        "embedded_in",
        "case_name",
        "folder_name",
        "visibility",
        "import_id",
    )
    card = {k: doc[k] for k in keys if doc.get(k) not in (None, "", [])}
    card["summary"] = _file_summary(doc)
    return card


@router.get("/public/files", include_in_schema=False)
async def public_files_page():
    """The former address of the files view of the Public page."""
    return RedirectResponse("/public?view=files", status_code=308)


@router.get("/internal/files/view", include_in_schema=False)
async def internal_file_page(request: Request):
    """One file of the Internal feed on its own page, everything expanded."""
    from .pages import login_redirect, signed_in

    if not await signed_in(request):
        return login_redirect(request)
    return HTMLResponse(
        render_page("public_files.html"),
        headers={
            "X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet",
            "Cache-Control": "no-store",
        },
    )


@router.get("/public/files/view", include_in_schema=False)
async def public_file_page():
    """One public file on its own page, everything expanded."""
    return HTMLResponse(
        render_page("public_files.html"),
        headers={"X-Robots-Tag": "noindex, nofollow, noarchive, nosnippet"},
    )


@router.get("/public/files/list")
async def public_files(
    page: int = QParam(default=1, ge=1), limit: int = QParam(default=1000, ge=1, le=2000)
) -> JSONResponse:
    """Analysed files of every public scan, and the imports people shared."""
    return _files_page(_public_file_docs(), page, limit)


@router.post("/public/files/query")
async def public_files_query(req: QueryRequest) -> JSONResponse:
    """Run the query language against the public files. A field is a key of
    the file's stored summary: ``file_type``, ``sha256``, ``tags``,
    ``go.module``, ``office.auto_exec.keyword``, ``die.values.name``..."""
    try:
        query_validate(req.query)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Query syntax error: {exc}")
    hits = filter_results(req.query, _public_file_docs())
    return JSONResponse([_file_card(d) for d in hits[:_FILE_QUERY_CAP]])


@router.get("/public/files/entry")
async def public_file_entry(
    result_id: str = QParam(..., max_length=80), path: str = QParam(..., max_length=1000)
) -> JSONResponse:
    """The whole stored analysis of one public file. Reading only: the file
    itself is not served here and no tool can be started."""
    for store in _stores.values():
        item = store.get(result_id)
        if item is None:
            continue
        if item.get("is_private", False):
            break
        entry = next((e for e in item.get("efa") or [] if e.get("path") == path), None)
        if entry is None or not _entry_public(entry):
            break
        full = await blobs.full_entry(result_id, entry)
        doc = _file_doc(item, {k: v for k, v in full.items() if k != "_raw"}, _case_names())
        return JSONResponse(doc)
    raise HTTPException(status_code=404, detail="Not found or private")


def _files_page(docs: list[dict[str, Any]], page: int, limit: int) -> JSONResponse:
    start = (page - 1) * limit
    return JSONResponse(
        {
            "total": len(docs),
            "page": page,
            "limit": limit,
            "files": [_file_card(d) for d in docs[start : start + limit]],
        }
    )


@router.get("/feed/files/list")
async def feed_files(
    page: int = QParam(default=1, ge=1),
    limit: int = QParam(default=1000, ge=1, le=2000),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Analysed files of the Internal feed: those of the caller's scans and
    imports and of its team cases, private ones included (everything for
    an administrator). Each carries `visibility`: private or public."""
    return _files_page(_feed_file_docs(current_user), page, limit)


@router.post("/feed/files/query")
async def feed_files_query(
    req: QueryRequest, current_user: UserInDB = Depends(get_current_user)
) -> JSONResponse:
    """Run the query language against the files of the Internal feed. Same
    fields as `/public/files/query`, plus `visibility`."""
    try:
        query_validate(req.query)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Query syntax error: {exc}")
    hits = filter_results(req.query, _feed_file_docs(current_user))
    return JSONResponse([_file_card(d) for d in hits[:_FILE_QUERY_CAP]])


@router.get("/feed/files/entry")
async def feed_file_entry(
    result_id: str = QParam(..., max_length=80),
    path: str = QParam(..., max_length=1000),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """The whole stored analysis of one file of the Internal feed. Reading
    only: the file itself is not served here and no tool can be started."""
    owner, item = repo.find_result(result_id)
    if item is not None and owner is not None:
        scope = iam.feed_scope(current_user)
        entry = next((e for e in item.get("efa") or [] if e.get("path") == path), None)
        if (
            entry is not None
            and iam.feed_visible(current_user, owner, item, scope)
            and _feed_entry_visible(current_user, owner, item, entry, scope)
        ):
            full = await blobs.full_entry(result_id, entry)
            clean = {k: v for k, v in full.items() if k != "_raw"}
            return JSONResponse(_file_doc(item, clean, _case_names(), internal=True))
    raise HTTPException(status_code=404, detail="Not found or private")


@router.post("/public/query")
async def public_query(req: QueryRequest) -> JSONResponse:
    """Run the query language against all public results. No auth required."""
    try:
        query_validate(req.query)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Query syntax error: {exc}")
    items = _build_public_results(slim=False)
    if req.ids:
        id_set = set(req.ids)
        items = [r for r in items if r.get("_id") in id_set]
    return JSONResponse(filter_results(req.query, items))


@router.get("/public/phash-search")
async def public_phash_search(
    phash: str = QParam(...),
    threshold: int = QParam(default=15, ge=0, le=40),
) -> JSONResponse:
    """Find public results whose screenshot pHash is within `threshold` Hamming bits."""
    phash = phash.lower().strip()
    if len(phash) != 16 or not all(c in "0123456789abcdef" for c in phash):
        raise HTTPException(status_code=400, detail="phash must be exactly 16 hex characters")

    def hamming(a: str, b: str) -> int:
        return bin(int(a, 16) ^ int(b, 16)).count("1")

    matches: list[dict] = []
    for store in _stores.values():
        for item in store.values():
            if item.get("is_private", False):
                continue
            stored = (item.get("screenshot_phash") or "").lower()
            if len(stored) != 16:
                continue
            dist = hamming(phash, stored)
            if dist <= threshold:
                d = {k: v for k, v in item.items() if k != "screenshot"}
                d["_phash_distance"] = dist
                matches.append(d)

    matches.sort(key=lambda x: x["_phash_distance"])
    return JSONResponse(matches[:100])


@router.post("/feed/query")
async def feed_query(
    req: QueryRequest,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Query language over the authenticated team feed (non-private + viewer's own)."""
    try:
        query_validate(req.query)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Query syntax error: {exc}")
    items = _build_public_results(slim=False, viewer=current_user)
    if req.ids:
        id_set = set(req.ids)
        items = [r for r in items if r.get("_id") in id_set]
    return JSONResponse(filter_results(req.query, items))


@router.get("/feed/phash-search")
async def feed_phash_search(
    phash: str = QParam(...),
    threshold: int = QParam(default=15, ge=0, le=40),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """pHash similarity over the team feed (non-private + viewer's own)."""
    phash = phash.lower().strip()
    if len(phash) != 16 or not all(c in "0123456789abcdef" for c in phash):
        raise HTTPException(status_code=400, detail="phash must be exactly 16 hex characters")

    def hamming(a: str, b: str) -> int:
        return bin(int(a, 16) ^ int(b, 16)).count("1")

    matches: list[dict] = []
    scope = iam.feed_scope(current_user)
    for uid, store in _stores.items():
        for item in store.values():
            if not iam.feed_visible(current_user, uid, item, scope):
                continue
            stored = (item.get("screenshot_phash") or "").lower()
            if len(stored) != 16:
                continue
            dist = hamming(phash, stored)
            if dist <= threshold:
                d = {k: v for k, v in item.items() if k != "screenshot"}
                d["_phash_distance"] = dist
                matches.append(d)

    matches.sort(key=lambda x: x["_phash_distance"])
    return JSONResponse(matches[:100])
