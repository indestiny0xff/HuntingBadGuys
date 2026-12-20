"""Heavy file-analysis data, kept out of memory.

A scan result is small: DNS, WHOIS, headers, certificates. What makes results
reach tens of megabytes is the analysis of the files found on a target: hex
dumps, extracted strings, disassembly, decompiled Java, file content. That data
is read rarely (when someone opens a file, disassembles it or runs an agent on
it) but used to be loaded into the process for every result of every user at
startup.

So an analysed file is stored twice, on purpose:

- a **lean entry** inside the result (type, entropy, headers, artifacts,
  detections, counts and a summary of what exists) that stays in memory and is
  enough for lists, queries, graphs and digests;
- the **full entry** in the ``result_blobs`` table, fetched on demand through
  this module, with a small cache for the files currently being worked on.

Without a database (development, tests) full entries live in a dict here, so
behaviour is identical and only the memory saving is absent.

A binary larger than its hex dump preview is also kept whole, as a file under
``<data_dir>/binaries`` (``put_raw`` / ``get_raw``), so it can be disassembled.
"""

from __future__ import annotations

import asyncio
import copy
import hashlib
import logging
import shutil
from collections import OrderedDict
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

# Keys dropped (at any depth) to make a lean entry.
HEAVY = frozenset(
    {
        "hex_dump",
        "hidden",
        "disasm",
        "strings_ascii",
        "strings_utf16",
        "strings",
        "content",
        "text_preview",
        "source",
        "go_symbols",
    }
)
PACKED_SUFFIX = "\x00packed"  # raw-store key of a packed original, beside its path
_CACHE_SIZE = 24  # full entries kept in memory (each can be several MB)

_mem: dict[str, dict[str, dict[str, Any]]] = {}  # no-database store: rid -> path -> entry
_mem_raw: dict[str, dict[str, bytes]] = {}  # no-database store of whole binaries
_cache: OrderedDict[tuple[str, str], dict[str, Any]] = OrderedDict()


def _db():
    from . import db

    return db.get_db()


def _persistent() -> bool:
    from . import db

    return not isinstance(db.get_db(), db._NullDB)


def _strip(obj: Any) -> Any:
    if isinstance(obj, list):
        return [_strip(x) for x in obj]
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            if k in HEAVY:
                if k == "hex_dump" and v:
                    out["has_hex"] = True
                elif k == "disasm" and v:
                    out["has_disasm"] = True
                continue
            out[k] = _strip(v)
        return out
    return obj


def is_lean(entry: dict[str, Any]) -> bool:
    return bool(entry.get("_lean"))


def lean_entry(entry: dict[str, Any]) -> dict[str, Any]:
    """The in-memory summary of an analysed file."""
    if is_lean(entry):
        return entry
    out = _strip(entry)
    out["_lean"] = True
    out["string_count"] = len(entry.get("strings_ascii") or []) + len(
        entry.get("strings_utf16") or []
    )
    if entry.get("content") is not None:
        out["content_chars"] = len(str(entry["content"]))
    if entry.get("text_preview"):
        out["has_preview"] = True
    disasm = entry.get("disasm")
    if isinstance(disasm, dict):
        fns = disasm.get("functions") or []
        out["disasm_summary"] = {
            "arch": disasm.get("arch"),
            "bits": disasm.get("bits"),
            "entry": disasm.get("entry"),
            "function_count": len(fns),
            "decompiled_count": sum(1 for f in fns if f.get("pseudo")),
            "error": disasm.get("error"),
        }
    return out


def _remember(rid: str, path: str, entry: dict[str, Any]) -> None:
    _cache[(rid, path)] = entry
    _cache.move_to_end((rid, path))
    while len(_cache) > _CACHE_SIZE:
        _cache.popitem(last=False)


def _name(value: str) -> str:
    """File-system safe name for a result id or a file path."""
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:40]


def _raw_dir(rid: str) -> Path:
    from .config import settings

    return Path(settings.data_dir) / "binaries" / _name(rid)


async def put_raw(rid: str, path: str, data: bytes) -> bool:
    """Keep the whole binary of one analysed file. False when it could not be
    written (the hex dump preview is then all the disassembler gets)."""
    if not _persistent():
        _mem_raw.setdefault(rid, {})[path] = data
        return True

    def write() -> None:
        folder = _raw_dir(rid)
        folder.mkdir(parents=True, exist_ok=True)
        (folder / _name(path)).write_bytes(data)

    try:
        await asyncio.to_thread(write)
        return True
    except OSError as exc:
        log.warning("Could not store binary for %s: %s", rid, exc)
        return False


async def get_packed(rid: str, path: str) -> bytes | None:
    """The packed original of a file that was unpacked before analysis."""
    return await get_raw(rid, path + PACKED_SUFFIX)


async def get_raw(rid: str, path: str) -> bytes | None:
    """The whole binary of one analysed file, or None when only the hex dump exists."""
    if not _persistent():
        return _mem_raw.get(rid, {}).get(path)
    target = _raw_dir(rid) / _name(path)
    try:
        return await asyncio.to_thread(target.read_bytes)
    except OSError:
        return None


def _delete_raw(rid: str, path: str | None) -> None:
    if path is None:
        _mem_raw.pop(rid, None)
        shutil.rmtree(_raw_dir(rid), ignore_errors=True)
    else:
        _mem_raw.get(rid, {}).pop(path, None)
        (_raw_dir(rid) / _name(path)).unlink(missing_ok=True)


async def put(rid: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Store the full entry of one analysed file. Returns its lean form, which
    is what belongs in the result. A whole binary handed over under ``_raw`` is
    stored apart and never becomes part of the entry."""
    path = str(entry.get("path", ""))
    raw = entry.pop("_raw", None)
    if isinstance(raw, bytes | bytearray):
        entry["raw_stored"] = await put_raw(rid, path, bytes(raw))
    elif not entry.get("raw_stored"):
        _delete_raw(rid, path)  # a fresh analysis without one: drop any older copy
    # The packed original of a file that was unpacked before analysis (UPX).
    packed = entry.pop("_packed_raw", None)
    unpacked = entry.get("unpacked") if isinstance(entry.get("unpacked"), dict) else None
    if isinstance(packed, bytes | bytearray) and unpacked is not None:
        unpacked["packed_stored"] = await put_raw(rid, path + PACKED_SUFFIX, bytes(packed))
    elif not (unpacked or {}).get("packed_stored"):
        _delete_raw(rid, path + PACKED_SUFFIX)
    full = {k: v for k, v in entry.items() if k != "_lean"}
    if _persistent():
        await _db().save_blob(rid, path, full)
        _remember(rid, path, full)
    else:
        _mem.setdefault(rid, {})[path] = full
    return lean_entry(full)


async def get(rid: str, path: str) -> dict[str, Any] | None:
    """Full entry of one analysed file, or None when it was never stored."""
    if not _persistent():
        return _mem.get(rid, {}).get(path)
    cached = _cache.get((rid, path))
    if cached is not None:
        _cache.move_to_end((rid, path))
        return cached
    entry = await _db().get_blob(rid, path)
    if entry is not None:
        _remember(rid, path, entry)
    return entry


async def get_all(rid: str) -> dict[str, dict[str, Any]]:
    """Every full entry of a result, by path."""
    if not _persistent():
        return dict(_mem.get(rid, {}))
    return await _db().get_blobs(rid)


async def delete(rid: str, path: str | None = None) -> None:
    """Forget one file of a result, or all of them."""
    for key in [k for k in _cache if k[0] == rid and (path is None or k[1] == path)]:
        _cache.pop(key, None)
    try:
        await asyncio.to_thread(_delete_raw, rid, path)
        if path is not None:
            await asyncio.to_thread(_delete_raw, rid, path + PACKED_SUFFIX)
    except OSError as exc:
        log.warning("Could not remove stored binary for %s: %s", rid, exc)
    if _persistent():
        await _db().delete_blobs(rid, path)
    elif path is None:
        _mem.pop(rid, None)
    else:
        _mem.get(rid, {}).pop(path, None)


async def full_entry(rid: str, entry: dict[str, Any]) -> dict[str, Any]:
    """The full form of an entry taken from a result (which may already be
    full: a fresh analysis, or data saved before the split existed)."""
    if not is_lean(entry):
        return entry
    return await get(rid, str(entry.get("path", ""))) or entry


async def hydrate(result: dict[str, Any]) -> dict[str, Any]:
    """Copy of a result with the full entries of its analysed files, for the
    few places that show or export everything (file viewer, report, detail
    pages). The stored result is left untouched."""
    efa = result.get("efa")
    if not efa or not any(is_lean(e) for e in efa if isinstance(e, dict)):
        return result
    full = await get_all(str(result.get("_id", "")))
    out = dict(result)
    out["efa"] = [
        full.get(str(e.get("path", "")), e) if isinstance(e, dict) and is_lean(e) else e
        for e in efa
    ]
    return out


async def split(result: dict[str, Any]) -> bool:
    """Move any full entry still inside a result to the blob store, in place.
    Returns True when something moved (results saved before the split)."""
    efa = result.get("efa")
    if not isinstance(efa, list):
        return False
    rid = str(result.get("_id", ""))
    moved = False
    for i, entry in enumerate(efa):
        if isinstance(entry, dict) and not is_lean(entry):
            efa[i] = await put(rid, copy.copy(entry))
            moved = True
    return moved


def reset_memory() -> None:
    """Test helper: drop everything held in process."""
    _mem.clear()
    _mem_raw.clear()
    _cache.clear()
