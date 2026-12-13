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
"""

from __future__ import annotations

import copy
from collections import OrderedDict
from typing import Any

# Keys dropped (at any depth) to make a lean entry.
HEAVY = frozenset(
    {
        "hex_dump",
        "disasm",
        "strings_ascii",
        "strings_utf16",
        "strings",
        "content",
        "text_preview",
        "source",
    }
)
_CACHE_SIZE = 24  # full entries kept in memory (each can be several MB)

_mem: dict[str, dict[str, dict[str, Any]]] = {}  # no-database store: rid -> path -> entry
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


async def put(rid: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Store the full entry of one analysed file. Returns its lean form, which
    is what belongs in the result."""
    path = str(entry.get("path", ""))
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
    _cache.clear()
