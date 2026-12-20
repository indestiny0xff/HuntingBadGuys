"""EFI (IOC extraction), EFA (file analysis), disassembly and NT capture."""

from __future__ import annotations

import asyncio
import logging
import re

from fastapi import APIRouter, Depends, HTTPException, Response
from fastapi import Query as QParam
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field

from .. import blobs, iam, repo
from .. import db as _db_module
from ..auth import get_current_user
from ..browser import ensure_browser
from ..config import settings
from ..models import UserInDB
from ..security import is_safe_url, ssrf_request_hook
from ..services import efa_svc, efi_svc, nt_svc
from ..state import (
    _store_for,
)

log = logging.getLogger(__name__)
router = APIRouter()


def _case_pairs(user: UserInDB, case_id: str) -> list[tuple[str, str]]:
    """(owner, result id) of every result a case-wide run covers: the whole
    case when it exists and the caller may run analyses on it, else the
    caller's own results carrying that case id."""
    if repo.find_case(case_id)[1] is not None:
        iam.authorize_case(user, None, case_id, "scan.run")
        return [(uid, str(r.get("_id"))) for uid, r in repo.case_results(case_id)]
    iam.require_personal(user, None, "scan.run")
    return [(user.id, str(r.get("_id"))) for r in repo.own_results(user.id, case_id)]


def _proxy_for(result: dict) -> str | None:
    """Tor proxy for re-fetching a result's URLs: .onion targets and results
    that were scanned through Tor (random exit IP) must never be fetched directly."""
    target = str(result.get("target", "")).lower()
    if target.endswith(".onion") or result.get("via_tor"):
        return settings.tor_proxy
    return None


def _efi_texts_for_result(r: dict) -> list[str]:
    """Collect all text content from a result for EFI extraction."""
    texts: list[str] = []
    # DNS TXT records
    dns = r.get("dns") or {}
    texts.extend(dns.get("TXT") or [])
    # WHOIS
    w = r.get("whois") or {}
    if w.get("raw"):
        texts.append(w["raw"])
    texts.extend(w.get("emails") or [])
    # Final headers values
    for v in (r.get("final_headers") or {}).values():
        texts.append(v)
    # HTTP chain headers
    for hop in r.get("chain") or []:
        for v in (hop.get("response_headers") or {}).values():
            texts.append(v)
        texts.append(hop.get("url") or "")
    # Cert SANs / CNs
    for cert in r.get("certs") or []:
        texts.append(cert.get("common_name") or "")
        texts.extend(cert.get("san") or [])
    return [t for t in texts if t]


def _efi_texts_for_files(files: list[dict]) -> list[str]:
    """Return URL strings from file entries (path + url contain useful IOCs)."""
    texts = []
    for f in files:
        texts.append(f.get("path") or "")
        texts.append(f.get("url") or "")
        texts.append(f.get("content_type") or "")
    return [t for t in texts if t]


async def _run_efi_on_result(uid: str, result_id: str, path_filter: str | None = None) -> dict:
    """Extract EFI from all files in a result (or one file if path_filter is set).
    Returns the updated efi dict.
    """
    store = _store_for(uid)
    r = store.get(result_id)
    if not r:
        return {}

    existing = r.get("efi") or {}
    texts = _efi_texts_for_result(r)

    all_files = list(r.get("root_files") or []) + list(r.get("crawled_files") or [])
    if path_filter:
        all_files = [
            f for f in all_files if f.get("path") == path_filter or f.get("url") == path_filter
        ]

    fetch_proxy = _proxy_for(r)

    # Fetch text content from each file URL
    async def _fetch_text(f: dict) -> str:
        url = f.get("url") or ""
        if not url:
            return ""
        sz = f.get("size") or 0
        if sz > 100 * 1024 * 1024:
            return ""
        if not await is_safe_url(url):
            return ""
        try:
            import httpx as _httpx

            client_kwargs: dict = dict(
                verify=False, follow_redirects=True, timeout=settings.timeout
            )
            if fetch_proxy:
                client_kwargs["proxy"] = fetch_proxy
            else:
                client_kwargs["event_hooks"] = {"request": [ssrf_request_hook]}
            async with _httpx.AsyncClient(**client_kwargs) as client:
                resp = await client.get(url)
                if resp.status_code == 200:
                    return resp.text[: 5 * 1024 * 1024]
        except Exception:
            pass
        return ""

    # When scanning the whole result (no path filter), also fetch the main page HTML
    # so inline <script> content is included (where hardcoded keys/IOCs often live).
    fetch_targets = list(all_files)
    if not path_filter:
        main_url = r.get("final_url") or (
            f"https://{r['target']}" if r.get("target") and r.get("kind") == "domain" else None
        )
        if main_url:
            fetch_targets.append({"url": main_url, "size": 0})

    fetched = await asyncio.gather(*[_fetch_text(f) for f in fetch_targets], return_exceptions=True)
    for t in fetched:
        if isinstance(t, str) and t:
            texts.append(t)

    # Also include file path strings
    texts.extend(_efi_texts_for_files(all_files))

    new_iocs = efi_svc.extract(texts)
    merged = efi_svc.merge(existing, new_iocs)

    r["efi"] = merged
    asyncio.create_task(_db_module.get_db().patch_result(uid, result_id, {"efi": merged}))
    log.info(
        "[%s] EFI extracted for %s — %d categories", uid, r.get("target", result_id), len(merged)
    )
    return merged


# ── EFI endpoints ──────────────────────────────────────────────────────────────


@router.post("/results/{result_id}/efi")
async def run_efi(
    result_id: str,
    path: str | None = QParam(default=None),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Extract IOCs from a result's files. Optional `path` param limits to one file."""
    owner, _ = iam.authorize_result(current_user, None, result_id, "scan.run")
    return JSONResponse(await _run_efi_on_result(owner, result_id, path))


@router.post("/cases/{case_id}/efi")
async def run_case_efi(
    case_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Run EFI extraction for every result in a case."""
    pairs = _case_pairs(current_user, case_id)
    if not pairs:
        raise HTTPException(status_code=404, detail="No results found for this case")
    await asyncio.gather(*[_run_efi_on_result(uid, rid) for uid, rid in pairs])
    return JSONResponse({"status": "ok", "processed": len(pairs)})


@router.delete("/results/{result_id}/efi/{category}")
async def delete_efi_item(
    result_id: str,
    category: str,
    value: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Remove a single value from an EFI category."""
    owner, r = iam.authorize_result(current_user, None, result_id, "case.write")
    efi = efi_svc.delete_item(r.get("efi") or {}, category, value)
    r["efi"] = efi
    asyncio.create_task(_db_module.get_db().patch_result(owner, result_id, {"efi": efi}))
    return JSONResponse(efi)


@router.get("/results/{result_id}/file-content")
async def get_file_content(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> Response:
    """Return raw text content of a scanned file, re-fetched on demand.
    Use path='/' to fetch the domain's main page HTML."""
    import httpx as _httpx

    owner, r = iam.authorize_result(current_user, None, result_id, "case.view")
    if path == "/":
        url = r.get("final_url") or (f"https://{r['target']}" if r.get("target") else None)
    else:
        all_files = list(r.get("root_files") or []) + list(r.get("crawled_files") or [])
        f = next((x for x in all_files if x.get("path") == path), None)
        if not f:
            raise HTTPException(status_code=404, detail="File not found in result")
        url = f.get("url") or ""
    if not url:
        raise HTTPException(status_code=404, detail="No URL available")
    if not await is_safe_url(url):
        raise HTTPException(status_code=400, detail="URL points to a private/internal address")
    proxy = _proxy_for(r)
    try:
        kwargs: dict = dict(verify=False, follow_redirects=True, timeout=settings.timeout)
        if proxy:
            kwargs["proxy"] = proxy
        else:
            kwargs["event_hooks"] = {"request": [ssrf_request_hook]}
        async with _httpx.AsyncClient(**kwargs) as client:
            resp = await client.get(url)
            if resp.status_code != 200:
                raise HTTPException(status_code=502, detail=f"Remote returned {resp.status_code}")
            return Response(resp.text[: 500 * 1024], media_type="text/plain; charset=utf-8")
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc))


# ── EFA helpers ───────────────────────────────────────────────────────────────


async def _run_efa_on_result(uid: str, result_id: str, path_filter: str | None = None) -> list:
    """Analyse files in a result. Returns updated efa list."""
    store = _store_for(uid)
    r = store.get(result_id)
    if not r:
        return []

    existing_efa: list[dict] = list(r.get("efa") or [])
    existing_paths = {e["path"] for e in existing_efa}

    all_files = list(r.get("root_files") or []) + list(r.get("crawled_files") or [])
    if path_filter:
        all_files = [f for f in all_files if f.get("path") == path_filter]

    to_analyse = [
        f
        for f in all_files
        if f.get("url")
        and f.get("status_code") == 200
        and (path_filter or f.get("path") not in existing_paths)
    ]

    # When scanning the whole result, also analyse the main page HTML
    # (same as EFI — inline JS/content is not in root_files/crawled_files).
    # Skip when final_url itself is a binary/download file (e.g. the target was
    # a direct APK/IPA/ZIP link) — fetching it as "the main page" with the small
    # text fetch cap would just produce a BadZipFile / truncation error.
    _BINARY_EXTS = frozenset(
        {
            ".apk",
            ".ipa",
            ".exe",
            ".dll",
            ".zip",
            ".jar",
            ".so",
            ".bin",
            ".pdf",
            ".rar",
            ".7z",
            ".gz",
            ".tar",
            ".dmg",
            ".pkg",
            ".deb",
            ".rpm",
        }
    )
    if not path_filter and r.get("kind") == "domain":
        main_url = r.get("final_url") or (f"https://{r['target']}" if r.get("target") else None)
        if main_url and "/" not in existing_paths:
            import os.path as _osp

            _mu_ext = _osp.splitext(main_url.split("?")[0].lower())[1]
            if _mu_ext not in _BINARY_EXTS:
                to_analyse.append(
                    {
                        "url": main_url,
                        "path": "/",
                        "status_code": 200,
                        "content_type": "text/html",
                        "size": None,
                    }
                )

    tor_proxy = _proxy_for(r)

    async def _do(f: dict) -> dict | None:
        try:
            if not await is_safe_url(f["url"]):
                return None
            result = await efa_svc.analyse(
                url=f["url"],
                path=f.get("path", ""),
                content_type=f.get("content_type"),
                size=f.get("size"),
                proxy=tor_proxy,
            )
            return {"path": f.get("path", f["url"]), "url": f["url"], **result}
        except Exception as exc:
            log.warning("EFA analyse failed for %s: %s", f.get("url"), exc)
            return None

    results = await asyncio.gather(*[_do(f) for f in to_analyse])
    new_entries = [res for res in results if res is not None]

    # Full entries (hex dump, strings, content, ...) go to the blob store; the
    # result keeps a lean summary of each file so it stays small in memory.
    keep = (
        [e for e in existing_efa if e.get("path") != path_filter] if path_filter else existing_efa
    )
    lean_new = [await blobs.put(result_id, entry) for entry in new_entries]
    r["efa"] = keep + lean_new
    asyncio.create_task(_db_module.get_db().patch_result(uid, result_id, {"efa": r["efa"]}))
    log.info(
        "[%s] EFA done for %s: %d files analysed",
        uid,
        r.get("target", result_id),
        len(new_entries),
    )
    # The caller gets the files just analysed in full; earlier ones as summaries.
    return keep + new_entries


async def _full_entry(r: dict, result_id: str, path: str) -> dict:
    """Full analysis of one file of a result (404 when it was never analysed)."""
    lean = next((x for x in r.get("efa") or [] if x.get("path") == path), None)
    if not lean:
        raise HTTPException(status_code=404, detail="EFA entry not found for that path")
    return await blobs.full_entry(result_id, lean)


async def _store_entry(owner: str, r: dict, result_id: str, entry: dict) -> None:
    """Save a changed full entry and refresh its summary inside the result."""
    lean = await blobs.put(result_id, entry)
    r["efa"] = [lean if x.get("path") == entry.get("path") else x for x in r.get("efa") or []]
    asyncio.create_task(_db_module.get_db().patch_result(owner, result_id, {"efa": r["efa"]}))


# ── EFA endpoints ─────────────────────────────────────────────────────────────


@router.post("/results/{result_id}/efa")
async def run_efa(
    result_id: str,
    path: str | None = QParam(default=None),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Run static file analysis on a result's crawled files."""
    owner, _ = iam.authorize_result(current_user, None, result_id, "scan.run")
    return JSONResponse(await _run_efa_on_result(owner, result_id, path))


@router.get("/results/{result_id}/efa-entry")
async def get_efa_entry(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Full analysis of one file: content, strings, hex dump, disassembly. A
    result only carries a summary of each analysed file; the app calls this
    when a file is opened."""
    owner, r = iam.authorize_result(current_user, None, result_id, "case.view")
    return JSONResponse(await _full_entry(r, result_id, path))


@router.get("/results/{result_id}/efa/packed")
async def get_efa_packed(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> Response:
    """The packed original of a file that was unpacked (UPX) before analysis,
    as a download. The analysis itself is of the restored program."""
    owner, r = iam.authorize_result(current_user, None, result_id, "case.view")
    entry = next((e for e in r.get("efa") or [] if e.get("path") == path), None)
    if not entry or not (entry.get("unpacked") or {}).get("packed_stored"):
        raise HTTPException(status_code=404, detail="No packed original kept for this file")
    data = await blobs.get_packed(result_id, path)
    if not data:
        raise HTTPException(status_code=404, detail="No packed original kept for this file")
    name = re.sub(r"[^A-Za-z0-9._-]", "_", path.rsplit("/", 1)[-1])[:80] or "file"
    return Response(
        data,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{name}.packed"',
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/cases/{case_id}/efa")
async def run_case_efa(
    case_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Run EFA for every result in a case."""
    pairs = _case_pairs(current_user, case_id)
    if not pairs:
        raise HTTPException(status_code=404, detail="No results found for this case")
    await asyncio.gather(*[_run_efa_on_result(uid, rid) for uid, rid in pairs])
    return JSONResponse({"status": "ok", "processed": len(pairs)})


@router.delete("/results/{result_id}/efa")
async def delete_efa_entry(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Remove EFA analysis for a specific file path."""
    owner, r = iam.authorize_result(current_user, None, result_id, "case.write")
    efa = [e for e in (r.get("efa") or []) if e.get("path") != path]
    r["efa"] = efa
    await blobs.delete(result_id, path)
    asyncio.create_task(_db_module.get_db().patch_result(owner, result_id, {"efa": efa}))
    return JSONResponse({"status": "ok"})


@router.post("/results/{result_id}/efa/disasm")
async def run_efa_disasm(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Run radare2 disassembly + decompilation on a binary EFA entry."""
    from ..services import disasm_svc

    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    entry = await _full_entry(r, result_id, path)
    hex_dump = entry.get("hex_dump", "")
    if not hex_dump:
        raise HTTPException(status_code=400, detail="No binary hex data available for disassembly")
    raw = await blobs.get_raw(result_id, path)  # the whole file, when larger than the dump
    extra = {"data": raw} if raw else {}
    result = await disasm_svc.analyse(hex_dump, entry.get("file_type", "binary"), **extra)
    entry["disasm"] = result
    await _store_entry(owner, r, result_id, entry)
    return JSONResponse(result)


@router.post("/results/{result_id}/efa/die")
async def run_efa_die(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Run diec binary identification on an EFA entry."""
    from ..services import disasm_svc

    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    entry = await _full_entry(r, result_id, path)
    hex_dump = entry.get("hex_dump", "")
    if not hex_dump:
        raise HTTPException(status_code=400, detail="No binary data available")
    raw = await blobs.get_raw(result_id, path)
    result = await disasm_svc.analyse_die(hex_dump, **({"data": raw} if raw else {}))
    entry["die"] = result
    await _store_entry(owner, r, result_id, entry)
    return JSONResponse(result)


# ── File tools: one place that runs them, for the buttons and for the agent ──

FILE_TOOLS = ("go", "java", "dotnet", "python", "office", "javascript", "extract")


async def _binary_bytes(result_id: str, path: str, entry: dict) -> bytes:
    """The whole executable behind an entry, or what its hex dump holds."""
    from ..services import disasm_svc

    data = await blobs.get_raw(result_id, path)  # the whole file, when larger than the dump
    if not data:
        if entry.get("hex_size") and entry.get("size") and entry["hex_size"] < entry["size"]:
            raise HTTPException(
                status_code=400, detail="Only the beginning of this file was kept: scan it again"
            )
        data = disasm_svc._hex_dump_to_bytes(entry.get("hex_dump", ""))
    if not data:
        raise HTTPException(status_code=400, detail="No binary data available for this file")
    return data


async def _add_children(
    r: dict, result_id: str, path: str, entry: dict, items: list[tuple[str, bytes]]
) -> list[dict]:
    """Analyse files found inside another one (objects of a document, members
    of an installer) and add them to the result as entries of their own."""
    import hashlib

    added: list[dict] = []
    for child, content in items:
        analysis = await efa_svc.analyse_bytes(content, child)
        analysis.setdefault("_raw", content)
        full = {
            "path": child,
            "url": "",
            "embedded_in": path,
            "size": len(content),
            "sha256": hashlib.sha256(content).hexdigest(),
            **analysis,
        }
        for key in ("uploaded", "import_id", "imported_at", "import_name", "shared"):
            if entry.get(key) is not None:
                full[key] = entry[key]
        added.append(await blobs.put(result_id, full))
    if added:
        fresh = {e["path"] for e in added}
        r["efa"] = [x for x in r.get("efa") or [] if x.get("path") not in fresh] + added
    return added


async def run_file_tool(
    tool: str, owner: str, r: dict, result_id: str, path: str, password: str = ""
) -> dict:
    """Run one static tool on an analysed file and keep its result with the
    file. Used by the buttons of the file view and, during a run a person
    started, by the reverse agent. The file is read by the tool, never run.
    Raises HTTPException(400/404) when the tool does not apply."""
    entry = await _full_entry(r, result_id, path)

    if tool == "go":
        from ..services import go_svc

        result = await go_svc.analyse(await _entry_bytes(result_id, path, entry))
        if result.get("status") == "ok":
            entry["go"] = result
            entry["is_go"] = True
            await _store_entry(owner, r, result_id, entry)
        return result

    if tool == "dotnet":
        from ..services import dotnet_svc

        result = await dotnet_svc.analyse(await _binary_bytes(result_id, path, entry))
        if result.get("status") == "ok":
            entry["dotnet"] = result
            entry["is_dotnet"] = True
            await _store_entry(owner, r, result_id, entry)
        return result

    if tool == "java":
        from ..services import apk_svc

        if entry.get("file_type") != "jar":
            raise HTTPException(status_code=400, detail="Not a Java archive or class file")
        data = await _entry_bytes(result_id, path, entry)
        result = await apk_svc.decompile_java(data, str(entry.get("java_kind") or "jar"))
        if result.get("status") == "ok":
            entry["jadx"] = result
            await _store_entry(owner, r, result_id, entry)
        return result

    if tool == "python":
        from ..services import pyinst_svc

        result = await pyinst_svc.analyse(await _binary_bytes(result_id, path, entry), None)
        if result.get("status") == "ok":
            entry["python"] = result
            await _store_entry(owner, r, result_id, entry)
        return result

    if tool == "javascript":
        from ..services import jsdeobf_svc

        if not entry.get("script_kind"):
            raise HTTPException(status_code=400, detail="Not a script")
        raw = await blobs.get_raw(result_id, path)
        text = raw.decode("utf-8", "replace") if raw else str(entry.get("content") or "")
        if not text.strip():
            raise HTTPException(status_code=400, detail="The text of this file was not kept")
        result = await jsdeobf_svc.deobfuscate(text, str(entry["script_kind"]))
        if result.get("status") == "ok":
            entry["jsdeobf"] = result
            await _store_entry(owner, r, result_id, entry)
        return result

    if tool == "office":
        import os.path as _osp

        from ..services import office_svc

        data = await _entry_bytes(result_id, path, entry)
        ext = _osp.splitext(path.lower())[1]
        result = await office_svc.analyse(data, password, ext)
        payloads = result.pop("_payloads", [])
        if result.get("status") != "ok":
            return result
        objects = result.get("objects") or []
        items = []
        for index, content in payloads[:12]:
            obj = objects[index]
            label = re.sub(r"[^A-Za-z0-9._ ()-]", "_", str(obj.get("name") or "")).strip(". ")[:80]
            child = f"{path}!{index + 1}-{label or 'object.bin'}"
            obj["entry_path"] = child
            items.append((child, content))
        added = await _add_children(r, result_id, path, entry, items)
        entry["office"] = result
        await _store_entry(owner, r, result_id, entry)
        return {**result, "efa": r.get("efa") if added else None}

    if tool == "extract":
        from ..services import unpack_svc

        data = await _entry_bytes(result_id, path, entry)
        result = await unpack_svc.extract(
            data, path, password, str(entry.get("is_installer") or "")
        )
        payloads = result.pop("_payloads", [])
        if result.get("status") != "ok":
            return result
        items = []
        for index, content in payloads:
            item = result["files"][index]
            item["entry_path"] = f"{path}!{item['name']}"
            items.append((item["entry_path"], content))
        added = await _add_children(r, result_id, path, entry, items)
        entry["installer"] = result
        entry["is_installer"] = result["kind"]
        await _store_entry(owner, r, result_id, entry)
        return {**result, "efa": r.get("efa") if added else None}

    raise HTTPException(status_code=400, detail="Unknown file tool")


@router.post("/results/{result_id}/efa/dotnet")
async def run_efa_dotnet(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Deobfuscate (when an obfuscator is detected) and decompile a .NET file
    to C#. The sample is read by the tools, never executed."""
    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    return JSONResponse(await run_file_tool("dotnet", owner, r, result_id, path))


@router.post("/results/{result_id}/efa/go")
async def run_efa_go(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Recover the symbols of a Go program with GoReSym: Go version, module,
    dependencies, build settings, functions, types and strings. The sample is
    parsed, never executed."""
    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    return JSONResponse(await run_file_tool("go", owner, r, result_id, path))


async def _entry_bytes(result_id: str, path: str, entry: dict) -> bytes:
    """The whole file behind an analysed entry (400 when it was not kept)."""
    from ..services import disasm_svc

    data = await blobs.get_raw(result_id, path)
    if not data:
        if entry.get("hex_size") and entry.get("size") and entry["hex_size"] < entry["size"]:
            raise HTTPException(
                status_code=400, detail="Only the beginning of this file was kept: scan it again"
            )
        data = disasm_svc._hex_dump_to_bytes(entry.get("hex_dump", ""))
    if not data:
        raise HTTPException(status_code=400, detail="No binary data available for this file")
    return data


@router.post("/results/{result_id}/efa/java")
async def run_efa_java(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Decompile a JAR, WAR, AAR, DEX or class file to Java with JADX."""
    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    return JSONResponse(await run_file_tool("java", owner, r, result_id, path))


class _OfficeRequest(BaseModel):
    password: str = Field(default="", max_length=128)


@router.post("/results/{result_id}/efa/office")
async def run_efa_office(
    result_id: str,
    path: str = QParam(...),
    req: _OfficeRequest | None = None,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Macros, indicators, links and embedded objects of an Office or RTF
    document (oletools). The document is parsed, never opened or run. Each
    embedded object becomes a file of the result, analysed like the others."""
    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    return JSONResponse(
        await run_file_tool("office", owner, r, result_id, path, req.password if req else "")
    )


@router.post("/results/{result_id}/efa/extract")
async def run_efa_extract(
    result_id: str,
    path: str = QParam(...),
    req: _OfficeRequest | None = None,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Unpack an installer or an archive (NSIS, Inno Setup, MSI, CAB,
    self-extracting, 7z, zip, tar) with 7-Zip, innoextract or msiextract. The
    file is read, never run. The files worth analysing become files of the
    result; all of them are listed with their size and hash."""
    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    return JSONResponse(
        await run_file_tool("extract", owner, r, result_id, path, req.password if req else "")
    )


@router.post("/results/{result_id}/efa/js")
async def run_efa_js(
    result_id: str,
    path: str = QParam(...),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Deobfuscate a script, or the inline scripts of a page. The script is
    rewritten as a syntax tree, never run as a program (see jsdeobf_svc for
    what the optional sandbox evaluates)."""
    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    return JSONResponse(await run_file_tool("javascript", owner, r, result_id, path))


@router.post("/results/{result_id}/efa/python")
async def run_efa_python(
    result_id: str,
    path: str = QParam(...),
    module: str | None = QParam(None, max_length=300),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Unpack a PyInstaller program (or read a .pyc file) and decompile its
    Python bytecode. With `module`, decompile one more module of the program.
    The sample is read by the tools, never executed."""
    from ..services import pyinst_svc

    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    if module is None:
        return JSONResponse(await run_file_tool("python", owner, r, result_id, path))
    entry = await _full_entry(r, result_id, path)
    result = await pyinst_svc.analyse(await _binary_bytes(result_id, path, entry), module)
    if result.get("status") != "ok":
        return JSONResponse(result)
    if isinstance(entry.get("python"), dict):
        kept = [m for m in entry["python"].get("modules", []) if m.get("path") != module]
        entry["python"]["modules"] = [*kept, result["module"]]
    await _store_entry(owner, r, result_id, entry)
    return JSONResponse(result)
    if module is None:
        entry["python"] = result
    elif isinstance(entry.get("python"), dict):
        kept = [m for m in entry["python"].get("modules", []) if m.get("path") != module]
        entry["python"]["modules"] = [*kept, result["module"]]
    await _store_entry(owner, r, result_id, entry)
    return JSONResponse(result)


# ── APK .so DDV — disassemble a native lib inside an APK EFA entry ────────────


@router.post("/results/{result_id}/efa/apk-disasm")
async def run_apk_so_disasm(
    result_id: str,
    path: str = QParam(..., description="EFA entry path (the .apk file)"),
    so_path: str = QParam(..., description="Path of the .so inside the APK"),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Run radare2 + r2ghidra on a .so extracted from an APK EFA entry."""
    from ..services import disasm_svc

    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    entry = await _full_entry(r, result_id, path)
    so_files: list = (entry.get("apk") or {}).get("so_files") or []
    so_entry = next((s for s in so_files if s.get("path") == so_path), None)
    if not so_entry:
        raise HTTPException(status_code=404, detail=".so file not found in APK entry")
    hex_dump = so_entry.get("hex_dump", "")
    if not hex_dump:
        raise HTTPException(status_code=400, detail="No hex data available for this .so")
    result = await disasm_svc.analyse(hex_dump, "elf")
    so_entry["disasm"] = result
    await _store_entry(owner, r, result_id, entry)
    log.info(
        "[%s] APK so-disasm: %s → %s (%d fn)",
        current_user.username,
        path,
        so_path,
        len(result.get("functions", [])),
    )
    return JSONResponse(result)


# ── IPA main binary DDV ────────────────────────────────────────────────────────


@router.post("/results/{result_id}/efa/ipa-disasm")
async def run_ipa_disasm(
    result_id: str,
    path: str = QParam(..., description="EFA entry path (the .ipa file)"),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Run radare2 + r2ghidra on the main binary extracted from an IPA EFA entry."""
    from ..services import disasm_svc

    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    entry = await _full_entry(r, result_id, path)
    main_bin = (entry.get("ipa") or {}).get("main_binary") or {}
    hex_dump = main_bin.get("hex_dump", "")
    if not hex_dump:
        raise HTTPException(status_code=400, detail="No main binary hex data available")
    result = await disasm_svc.analyse(hex_dump, "binary")
    main_bin["disasm"] = result
    await _store_entry(owner, r, result_id, entry)
    log.info(
        "[%s] IPA disasm: %s (%d fn)", current_user.username, path, len(result.get("functions", []))
    )
    return JSONResponse(result)


# ── NT endpoints ──────────────────────────────────────────────────────────────


@router.post("/results/{result_id}/nt")
async def run_nt(
    result_id: str,
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Run dynamic network traffic capture for a domain result."""
    owner, r = iam.authorize_result(current_user, None, result_id, "scan.run")
    if r.get("kind") != "domain":
        raise HTTPException(
            status_code=400, detail="NT capture is only available for domain results"
        )
    url = r.get("final_url") or (f"https://{r['target']}" if r.get("target") else None)
    if not url:
        raise HTTPException(status_code=400, detail="No URL available for NT capture")
    if not await is_safe_url(url):
        raise HTTPException(status_code=400, detail="URL points to a private/internal address")
    browser = await ensure_browser()
    if not browser:
        raise HTTPException(status_code=503, detail="Browser not available")
    tor_proxy = _proxy_for(r)
    nt_data = await nt_svc.capture(browser, url, proxy=tor_proxy)
    r["nt"] = nt_data or {}
    asyncio.create_task(_db_module.get_db().patch_result(owner, result_id, {"nt": r["nt"]}))
    log.info("[%s] NT capture: %s", current_user.username, r.get("target", result_id))
    return JSONResponse(r["nt"])
