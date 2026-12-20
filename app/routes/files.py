"""Import a file and analyse it statically.

An uploaded sample is stored as ``efa`` entries, so every reversing tool, the
file view and the agents work on it exactly as on a file found on a scanned
site. Linked to a domain that was scanned, the entries join that result's
file analysis (marked ``uploaded``); otherwise they form a private result of
kind ``file``, filed in a case when one is given. Either way the entries carry
an ``import_id`` so the Files page can list and reopen each import. Nothing
uploaded is ever executed.

Samples usually arrive in a password-protected zip (password "infected"):
the archive is opened here and each file inside is analysed.
"""

from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import re
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import APIRouter, Depends, File, Form, HTTPException, UploadFile
from fastapi.responses import JSONResponse
from pydantic import BaseModel

from .. import audit, blobs, iam, repo
from .. import db as _db_module
from ..auth import get_current_user
from ..models import Case, UserInDB
from ..services import efa_svc
from ..state import _cases_for, _folders_for, _store_for, _target_indexes
from .pages import page_response

log = logging.getLogger(__name__)
router = APIRouter()

_MAX_FILES = 25  # files analysed from one archive
_CHUNK = 1024 * 1024
_NAME_BAD = re.compile(r"[^A-Za-z0-9._ ()\[\]+@=-]")
_JAVA_OR_OFFICE = [
    ".jar",
    ".war",
    ".ear",
    ".aar",
    ".apk",
    ".ipa",
    ".docx",
    ".docm",
    ".xlsx",
    ".xlsm",
    ".pptx",
    ".pptm",
    ".odt",
    ".ods",
    ".xpi",
    ".whl",
]


class UploadError(Exception):
    """A refusal shown to the person as it is."""


_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")


def _clean_domain(value: str) -> str:
    """A bare host name from what the person typed (a URL is accepted);
    raises UploadError when it is not one."""
    text = (value or "").strip().lower()
    if not text:
        return ""
    text = re.sub(r"^[a-z][a-z0-9+.-]*://", "", text).split("/")[0].split("?")[0]
    text = text.rsplit("@", 1)[-1].split(":")[0].strip(".")
    if not _DOMAIN.match(text):
        raise UploadError("The domain is not a valid host name")
    return text


def _clean_name(name: str) -> str:
    """A display name with no path and no surprising characters."""
    base = (name or "").replace("\\", "/").rsplit("/", 1)[-1].strip()
    base = _NAME_BAD.sub("_", base)[:120].strip(". ")
    return base or "sample.bin"


def _is_container(name: str, data: bytes) -> bool:
    """True for a zip that only carries samples (not a JAR, APK or document,
    which are zip files too and must be analysed as what they are)."""
    if data[:4] != b"PK\x03\x04":
        return False
    lower = name.lower()
    if any(lower.endswith(ext) for ext in _JAVA_OR_OFFICE):
        return False
    return lower.endswith(".zip") or _has_encrypted_entry(data)


def _has_encrypted_entry(data: bytes) -> bool:
    import zipfile

    try:
        return any(i.flag_bits & 0x1 for i in zipfile.ZipFile(io.BytesIO(data)).infolist())
    except Exception:
        return False


def _unpack(data: bytes, password: str, cap: int) -> list[tuple[str, bytes]]:
    """Files of a (possibly encrypted) zip, in memory. Raises UploadError."""
    import pyzipper

    try:
        archive = pyzipper.AESZipFile(io.BytesIO(data))
    except Exception as exc:
        raise UploadError("This zip archive could not be opened") from exc
    infos = [i for i in archive.infolist() if not i.is_dir()]
    if not infos:
        raise UploadError("The archive is empty")
    if len(infos) > _MAX_FILES:
        raise UploadError(f"The archive holds {len(infos)} files; the limit is {_MAX_FILES}")
    if sum(i.file_size for i in infos) > 2 * cap:
        raise UploadError("The files in the archive are too large once unpacked")
    encrypted = any(i.flag_bits & 0x1 for i in infos)
    if encrypted:
        archive.setpassword(password.encode("utf-8"))
    out: list[tuple[str, bytes]] = []
    for info in infos:
        if info.file_size > cap:
            raise UploadError(f"{_clean_name(info.filename)} is larger than the size limit")
        try:
            with archive.open(info) as fh:
                content = fh.read(cap + 1)
        except RuntimeError as exc:  # wrong or missing password
            raise UploadError(
                "Wrong archive password" if encrypted else "The archive could not be read"
            ) from exc
        except Exception as exc:
            raise UploadError(f"{_clean_name(info.filename)} could not be unpacked") from exc
        if len(content) > cap:
            raise UploadError(f"{_clean_name(info.filename)} is larger than the size limit")
        out.append((info.filename, content))
    return out


async def _entry(name: str, data: bytes, taken: set[str], prefix: str = "/") -> dict[str, Any]:
    clean = _clean_name(name)
    path = prefix + clean
    count = 1
    while path in taken:  # two files with the same name, or one imported before
        count += 1
        path = f"{prefix}{count}-{clean}"
    taken.add(path)
    analysis = await efa_svc.analyse_bytes(data, path)
    analysis.setdefault("_raw", data)  # an upload is always kept whole for the tools
    return {
        "path": path,
        "url": "",
        "uploaded": True,
        "size": len(data),
        "sha256": hashlib.sha256(data).hexdigest(),
        "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
        **analysis,
    }


def _domain_result(user: UserInDB, domain: str, case_id: str) -> tuple[str, dict] | None:
    """(owner, result) of the scan of `domain` the import should join: the one
    in the given case, else the caller's own. None when it was never scanned."""
    if case_id:
        candidates = repo.case_results(case_id)
    else:
        candidates = [(user.id, r) for r in _store_for(user.id).values()]
    for owner, r in candidates:
        if r.get("kind") == "domain" and str(r.get("target", "")).lower() == domain:
            return owner, r
    return None


def file_tags(e: dict) -> list[str]:
    """Short labels of what one analysed file is and what was found in it:
    shown on the file rows, and what the files view of the Public page filters on."""
    office = e.get("office") if isinstance(e.get("office"), dict) else {}
    jadx = (e.get("apk") or {}).get("jadx") or e.get("jadx") or {}
    entropy = e.get("entropy")
    return [
        tag
        for tag, on in (
            ("UPX unpacked", e.get("unpacked")),
            ("Still packed", e.get("packed")),
            ("Go", e.get("is_go")),
            (".NET", e.get("is_dotnet")),
            ("PyInstaller", e.get("is_pyinstaller")),
            ("Python bytecode", e.get("is_pyc")),
            ("Java", e.get("file_type") == "jar"),
            ("Android", e.get("file_type") == "apk"),
            ("Office", e.get("is_office")),
            ("Installer", e.get("is_installer") in ("nsis", "inno", "msi", "sfx")),
            (
                "Archive",
                e.get("is_installer") in ("cab", "7z", "zip", "tar", "gzip", "xz", "bzip2"),
            ),
            ("Unpacked", (e.get("installer") or {}).get("status") == "ok"),
            ("Script", e.get("script_kind")),
            ("Macros", office.get("macros")),
            ("Auto-run macro", office.get("auto_exec")),
            ("External link", office.get("external_links") or office.get("dde")),
            ("Embedded object", office.get("objects")),
            ("Deobfuscated", (e.get("jsdeobf") or {}).get("changed")),
            (
                "Decompiled",
                jadx.get("classes")
                or (e.get("dotnet") or {}).get("classes")
                or (e.get("python") or {}).get("modules"),
            ),
            ("AI cleaned source", e.get("ai_source")),
            ("High entropy", isinstance(entropy, int | float) and entropy >= 7.2),
        )
        if on
    ]


def _imports(owner: str, r: dict) -> dict[str, dict[str, Any]]:
    """Imports held by one result, keyed by import id."""
    out: dict[str, dict[str, Any]] = {}
    for e in r.get("efa") or []:
        if not e.get("uploaded"):
            continue
        iid = str(e.get("import_id") or r.get("_id"))
        item = out.setdefault(
            iid,
            {
                "import_id": iid,
                "result_id": r.get("_id"),
                "target": e.get("import_name") or r.get("target"),
                "scanned_at": e.get("imported_at") or r.get("scanned_at"),
                "case_id": r.get("case_id"),
                "attached": r.get("kind") != "file",
                "domain": r.get("target") if r.get("kind") != "file" else r.get("related_domain"),
                # On the files view of the Public page: shared, and not inside a private scan.
                "shared": bool(e.get("shared")),
                "public": bool(e.get("shared")) and not r.get("is_private", False),
                "files": [],
            },
        )
        item["files"].append(
            {
                "path": e.get("path"),
                "file_type": e.get("file_type"),
                "size": e.get("size"),
                "sha256": e.get("sha256"),
                "embedded": bool(e.get("embedded_in")),
                "tags": file_tags(e),
            }
        )
    return out


@router.get("/files", include_in_schema=False)
async def files_page():
    # The app page in its Files layout (the page JS gates on /auth/me).
    return page_response("index.html")


@router.get("/files/list")
async def list_files(current_user: UserInDB = Depends(get_current_user)) -> JSONResponse:
    """Every import of the caller, newest first: the previous runs."""
    items: list[dict[str, Any]] = []
    for r in _store_for(current_user.id).values():
        if r.get("efa"):
            items.extend(_imports(current_user.id, r).values())
    items.sort(key=lambda i: str(i.get("scanned_at") or ""), reverse=True)
    return JSONResponse(items)


@router.delete("/files/{import_id}")
async def delete_import(
    import_id: str, current_user: UserInDB = Depends(get_current_user)
) -> dict[str, str]:
    """Remove one import: the whole result when it stands alone, only its
    files when it was attached to a scanned domain."""
    store = _store_for(current_user.id)
    for rid, r in list(store.items()):
        found = _imports(current_user.id, r).get(import_id)
        if not found:
            continue
        iam.authorize_result(current_user, None, rid, "case.write")
        if r.get("kind") == "file":
            store.pop(rid, None)
            _target_indexes.get(current_user.id, {}).pop(r.get("target", ""), None)
            await blobs.delete(rid)
            asyncio.create_task(_db_module.get_db().delete_result(current_user.id, rid))
        else:
            gone = {f["path"] for f in found["files"]}
            r["efa"] = [e for e in r.get("efa") or [] if e.get("path") not in gone]
            for path in gone:
                await blobs.delete(rid, path)
            asyncio.create_task(
                _db_module.get_db().patch_result(current_user.id, rid, {"efa": r["efa"]})
            )
        audit.record(current_user, "file.delete", r.get("case_id"), str(found["target"]))
        return {"status": "ok"}
    return {"status": "ok"}  # already gone


class ShareRequest(BaseModel):
    public: bool


@router.post("/files/{import_id}/share")
async def share_import(
    import_id: str, req: ShareRequest, current_user: UserInDB = Depends(get_current_user)
) -> dict[str, Any]:
    """List one import on the files view of the Public page, or take it off. Files that
    joined a scanned domain follow that scan too: a private scan stays private."""
    for rid, r in list(_store_for(current_user.id).items()):
        found = _imports(current_user.id, r).get(import_id)
        if not found:
            continue
        iam.authorize_result(current_user, None, rid, "case.write")
        for lean in list(r.get("efa") or []):
            if not lean.get("uploaded") or str(lean.get("import_id") or rid) != import_id:
                continue
            full = await blobs.full_entry(rid, lean)
            if req.public:
                full["shared"] = True
            else:
                full.pop("shared", None)
            fresh = await blobs.put(rid, full)
            r["efa"] = [fresh if x.get("path") == fresh.get("path") else x for x in r["efa"]]
        updates: dict[str, Any] = {"efa": r["efa"]}
        if r.get("kind") == "file":
            r["is_private"] = updates["is_private"] = not req.public
        await _db_module.get_db().patch_result(current_user.id, rid, updates)
        audit.record(
            current_user,
            "file.share" if req.public else "file.unshare",
            r.get("case_id"),
            str(found["target"]),
        )
        return {
            "status": "ok",
            "shared": req.public,
            "public": req.public and not r.get("is_private", False),
        }
    raise HTTPException(status_code=404, detail="Import not found")


@router.post("/files/upload")
async def upload_file(
    file: UploadFile = File(...),
    password: str = Form("infected", max_length=200),
    case_id: str = Form("", max_length=80),
    new_case: str = Form("", max_length=120),
    folder_id: str = Form("", max_length=80),
    domain: str = Form("", max_length=300),
    public: bool = Form(False),
    current_user: UserInDB = Depends(get_current_user),
) -> JSONResponse:
    """Import a sample (or a zip of samples) and analyse it statically.

    With a domain that was scanned (in the given case, else in the caller's
    own results) the files join that result's file analysis. Otherwise they
    form a result of their own, filed in the given case: an existing one, or
    a new one created in the given folder.

    An import is private unless ``public`` is set: it is then listed on the
    files view of the Public page, with its analysis, for anyone."""
    new_case = new_case.strip()
    if case_id:
        iam.authorize_case(current_user, None, case_id, "scan.run")
    else:
        iam.require_personal(current_user, None, "scan.run")
        if new_case:
            iam.require_personal(current_user, None, "case.write")
    if folder_id and folder_id not in _folders_for(current_user.id):
        raise HTTPException(status_code=404, detail="Folder not found")
    try:
        related = _clean_domain(domain)
    except UploadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    cap = efa_svc.binary_cap()
    chunks: list[bytes] = []
    size = 0
    while chunk := await file.read(_CHUNK):
        size += len(chunk)
        if size > cap:
            raise HTTPException(
                status_code=413,
                detail=f"File larger than {cap // 1024 // 1024} MB (HUNTER_MAX_BINARY_MB)",
            )
        chunks.append(chunk)
    data = b"".join(chunks)
    if not data:
        raise HTTPException(status_code=400, detail="The file is empty")
    name = _clean_name(file.filename or "")

    archive = False
    if data[:6] == b"Rar!\x1a\x07":
        raise HTTPException(
            status_code=400,
            detail="RAR archives are not supported: repack the sample as a zip or a 7z",
        )
    try:
        if _is_container(name, data):
            members = await asyncio.to_thread(_unpack, data, password, cap)
            archive = True
        else:
            members = [(name, data)]
    except UploadError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    host = _domain_result(current_user, related, case_id) if related else None
    if host:
        iam.authorize_result(current_user, None, str(host[1].get("_id")), "scan.run")
    now = datetime.now(timezone.utc).isoformat()
    import_id = str(uuid.uuid4())
    taken: set[str] = {str(e.get("path")) for e in host[1].get("efa") or []} if host else set()
    prefix = "/imported/" if host else "/"
    entries = [await _entry(member, content, taken, prefix) for member, content in members]
    target = name if archive or len(entries) != 1 else entries[0]["path"].rsplit("/", 1)[-1]
    for entry in entries:
        entry.update(import_id=import_id, imported_at=now, import_name=target)
        if public:
            entry["shared"] = True

    if host:  # an extension of that domain's file analysis
        owner, result = host
        rid = str(result["_id"])
        lean = [await blobs.put(rid, entry) for entry in entries]
        result["efa"] = list(result.get("efa") or []) + lean
        await _db_module.get_db().patch_result(owner, rid, {"efa": result["efa"]})
        case_id = str(result.get("case_id") or "")
    else:
        if new_case and not case_id:  # only once the file is known to be usable
            case = Case(
                id=str(uuid.uuid4()),
                name=new_case,
                folder_id=folder_id or None,
                created_at=now,
            )
            _cases_for(current_user.id)[case.id] = case
            await _db_module.get_db().save_case(current_user.id, case.model_dump())
            audit.record(current_user, "case.create", case.id, case.name)
            case_id = case.id
        rid = import_id
        result = {
            "_id": rid,
            "kind": "file",
            "target": target,
            "scanned_at": now,
            "is_private": not public,  # private unless the person shares it
            "uploaded": True,
            "archive": name if archive else None,
            "size": len(data),
            "sha256": hashlib.sha256(data).hexdigest(),
            "efa": [],
        }
        if case_id:
            result["case_id"] = case_id
        if related:
            result["related_domain"] = related
        result["efa"] = [await blobs.put(rid, entry) for entry in entries]
        _store_for(current_user.id)[rid] = result
        await _db_module.get_db().save_result(current_user.id, result)
    audit.record(
        current_user,
        "file.import",
        case_id or None,
        target,
        f"{len(entries)} file(s) analysed"
        + (f", attached to {related}" if host else "")
        + (", shared on Public" if public else ""),
    )
    log.info("[%s] file import: %s (%d files)", current_user.username, target, len(entries))
    return JSONResponse(
        {
            "_id": rid,
            "import_id": import_id,
            "target": target,
            "files": len(entries),
            "archive": archive,
            "case_id": case_id or None,
            "related_domain": related or None,
            "attached": bool(host),
        }
    )
