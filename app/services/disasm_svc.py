"""DDV — Disassembly + Decompilation View: radare2-backed binary analysis."""

from __future__ import annotations

import asyncio
import bisect
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any

from ..config import settings
from . import deobf_svc

log = logging.getLogger(__name__)

_MAX_FUNCTIONS = 40  # functions decompiled up front, the most relevant first
_MAX_OPS = 300  # instructions per function cap
_MAX_INDEX = 4000  # functions kept in the index (name, size, calls, strings)
_REFS_PER_FUNCTION = 16  # calls and strings remembered per function
_REF_STR_LEN = 120
_BIG_FUNCTION = 6000  # bytes; larger functions are decompiled after the others
_ONE_TIMEOUT = 60  # seconds for one function decompiled on demand

# /tmp is Docker tmpfs; r2pipe.open() (os.path.exists) sees files as missing.
# /app/tmp is the container overlay layer — always visible to all processes.
_TMP_DIR = "/app/tmp"

# ─────────────────────────────────────────────────────────────────────────────
# Batch-mode approach: use r2 -q -c 'cmds' file, which is proven to work
# (no interactive protocol, no r2pipe, no null-byte issues).
# ─────────────────────────────────────────────────────────────────────────────

_MARKER = "===DDV_FUNC_"  # prefix for per-function pdg separator
_MARKER_END = "==="  # suffix


def _hex_dump_to_bytes(hex_dump: str) -> bytes:
    """Reconstruct raw bytes from the _build_hex_dump() format."""
    out = bytearray()
    for line in hex_dump.split("\n"):
        if len(line) < 12:
            continue
        pipe = line.find("|")
        if pipe < 10:
            continue
        hex_part = line[10:pipe].rstrip()
        for tok in hex_part.split():
            if len(tok) == 2:
                try:
                    out.append(int(tok, 16))
                except ValueError:
                    pass
    return bytes(out)


def r2_available() -> bool:
    return shutil.which("r2") is not None


def _run_diec(tmp: str) -> list[dict]:
    """Run diec (Detect-It-Easy) and return its detects list."""
    if not shutil.which("diec"):
        return []
    try:
        result = subprocess.run(
            ["diec", "-j", tmp],
            capture_output=True,
            text=True,
            timeout=30,
        )
        stdout = result.stdout
        # diec may print "[!] ..." warning lines before the JSON — skip them
        json_start = stdout.find("{")
        if json_start < 0:
            return []
        data = json.loads(stdout[json_start:])
        return data.get("detects", [])
    except Exception:
        return []


def _r2_batch(cmds: str, tmp: str, timeout: int, partial: bool = False) -> str:
    """Run r2 -A -q -c cmds file and return stdout. -A triggers analysis at startup.
    With `partial`, a run that hits the timeout returns what it printed so far."""
    try:
        result = subprocess.run(
            ["r2", "-A", "-q", "-c", cmds, tmp],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        if not partial:
            raise
        out = exc.stdout or ""
        return out.decode("utf-8", "replace") if isinstance(out, bytes) else out
    return result.stdout


def _parse_line_jsons(text: str) -> list[Any]:
    """Parse a block of text that may contain one or more JSON values per line."""
    objects: list[Any] = []
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            objects.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return objects


def _write_tmp(data: bytes) -> str:
    os.makedirs(_TMP_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(suffix=".bin", dir=_TMP_DIR)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o644)
    except Exception:
        _unlink(tmp)
        raise
    return tmp


def _unlink(tmp: str) -> None:
    try:
        os.unlink(tmp)
    except OSError:
        pass


def _addr(value: Any) -> int | None:
    return value if isinstance(value, int) else None


def _fn_addr(fn: dict) -> int:
    return _addr(fn.get("addr")) or _addr(fn.get("offset")) or 0


def _parse_functions(out: str) -> tuple[dict[int, dict], dict[int, str]]:
    """Split batch output into pdfj objects and pdg text, both by function address."""
    pdf_by_addr: dict[int, dict] = {}
    pdg_by_addr: dict[int, str] = {}
    cur: int | None = None
    lines: list[str] = []

    def flush() -> None:
        nonlocal cur, lines
        if cur is not None and lines:
            text = "\n".join(lines).strip()
            if len(text) > 10:
                pdg_by_addr[cur] = text
        cur, lines = None, []

    for raw_line in out.splitlines():
        stripped = raw_line.strip()
        # DDV marker: ===DDV_FUNC_<decimal_addr>===
        if stripped.startswith(_MARKER) and stripped.endswith(_MARKER_END):
            flush()
            try:
                cur = int(stripped[len(_MARKER) : -len(_MARKER_END)])
            except ValueError:
                cur = None
        # pdfj output (compact JSON line with "ops" key)
        elif stripped.startswith("{") and '"ops"' in stripped:
            flush()
            try:
                pdf = json.loads(stripped)
                addr = _fn_addr(pdf)
                if addr:
                    pdf_by_addr[addr] = pdf
            except (json.JSONDecodeError, TypeError, ValueError):
                pass
        # pdg content (Ghidra decompiler output)
        elif cur is not None:
            lines.append(raw_line)
    flush()
    return pdf_by_addr, pdg_by_addr


def _function_record(name: str, addr: int, size: int, pdf: dict, pseudo: str | None) -> dict:
    ops: list[dict] = []
    for op in (pdf.get("ops") or [])[:_MAX_OPS]:
        at = _addr(op.get("addr"))
        if at is None:
            at = _addr(op.get("offset")) or 0
        ops.append(
            {
                "addr": f"0x{at:08x}",
                "bytes": op.get("bytes", ""),
                "op": op.get("disasm") or op.get("opcode", ""),
                "type": op.get("type", ""),
                "size": op.get("size", 0),
            }
        )
    return {"name": name, "addr": f"0x{addr:08x}", "size": size, "ops": ops, "pseudo": pseudo}


# ── Which functions are worth reading ────────────────────────────────────────
# A function matters when it is an entry point, calls an API that decides what
# the sample does, or uses a string that looks like configuration.

_ENTRY_NAMES = ("main", "entry", "winmain", "dllmain", "dllentry", "jni_onload", "start")
_API_HINTS = (
    "socket", "connect", "send", "recv", "wsa", "internet", "winhttp", "http", "url",
    "getaddrinfo", "gethostby", "curl", "ssl_", "tls",
    "createprocess", "shellexec", "winexec", "system", "exec", "popen", "fork",
    "virtualalloc", "virtualprotect", "writeprocessmemory", "createremotethread",
    "ntunmap", "queueuserapc", "loadlibrary", "getprocaddress", "mmap", "mprotect",
    "ptrace", "dlopen", "dlsym",
    "crypt", "aes", "rc4", "md5", "sha1", "sha256", "evp_", "base64",
    "regset", "regcreate", "regopen", "createservice", "startservice",
    "createfile", "writefile", "deletefile", "movefile", "findfirstfile", "fopen",
    "unlink", "rename", "chmod",
    "isdebuggerpresent", "checkremotedebugger", "ntqueryinformationprocess",
    "gettickcount", "queryperformance", "sleep", "createmutex", "createtoolhelp",
    "getasynckeystate", "setwindowshook", "getclipboard",
)  # fmt: skip
_STRING_HINT = re.compile(
    r"https?://|ftp://|\.onion|\b\d{1,3}(?:\.\d{1,3}){3}\b|HKEY_|\\Software\\|\\Run\b|"
    r"cmd(?:\.exe)?\b|powershell|/bin/(?:ba)?sh|\.exe\b|\.dll\b|\.bat\b|\.ps1\b|"
    r"User-Agent|Mozilla/|Content-Type|POST |GET |password|passwd|token|cookie|wallet|"
    r"schtasks|\\AppData\\|/etc/|/tmp/|%s.*%s",
    re.IGNORECASE,
)


def _clean_ref(name: str) -> str:
    for prefix in ("sym.imp.", "reloc.", "sym.", "imp."):
        if name.startswith(prefix):
            return name[len(prefix) :]
    return name


def _is_decoder_shape(
    size: int, callers: int, complexity: int, calls: list[str], strings: list[str]
) -> bool:
    """Small, looping, called from many places, and doing its work on bytes
    rather than through APIs or messages: how a string decoder looks."""
    return (
        callers >= 6 and 16 <= size <= 800 and complexity >= 2 and not strings and len(calls) <= 2
    )


def _score(
    name: str,
    size: int,
    is_entry: bool,
    calls: list[str],
    strings: list[str],
    callers: int = 0,
    complexity: int = 1,
) -> int:
    low = name.lower()
    if low.startswith(("sym.imp.", "imp.", "reloc.")):
        return -1  # an import stub, nothing to read
    score = min(size, 2000) // 400
    if is_entry or any(low == n or low.endswith("." + n) or low == n + "0" for n in _ENTRY_NAMES):
        score += 100
    apis = {c for c in calls if any(h in c.lower() for h in _API_HINTS)}
    score += min(len(apis) * 6, 36)
    score += min(sum(5 for s in strings if _STRING_HINT.search(s)), 30)
    score += min(len(strings), 5)
    if _is_decoder_shape(size, callers, complexity, calls, strings):
        score += 30
    return score


def _build_index(
    funcs: list[dict], xrefs: list[dict], strings: list[dict], entry: int | None
) -> list[dict]:
    """Every function with what it calls and which strings it uses, best first."""
    spans = sorted(
        (
            (_addr(f.get("minaddr")) or _fn_addr(f), _addr(f.get("maxaddr")) or 0, _fn_addr(f))
            for f in funcs
        ),
    )
    starts = [s[0] for s in spans]
    text_at = {
        s["vaddr"]: str(s.get("string", "")) for s in strings if isinstance(s.get("vaddr"), int)
    }
    calls: dict[int, list[str]] = {}
    used: dict[int, list[str]] = {}

    for ref in xrefs:
        src, dst = _addr(ref.get("from")), _addr(ref.get("addr"))
        if src is None or dst is None:
            continue
        pos = bisect.bisect_right(starts, src) - 1
        if pos < 0:
            continue
        low, high, owner = spans[pos]
        if high and src >= high:
            continue
        kind = ref.get("type")
        if dst in text_at:
            bucket, value = used.setdefault(owner, []), text_at[dst][:_REF_STR_LEN]
        elif kind == "CALL":
            bucket, value = calls.setdefault(owner, []), _clean_ref(str(ref.get("refname") or ""))
        else:
            continue
        if value and value not in bucket and len(bucket) < _REFS_PER_FUNCTION:
            bucket.append(value)

    index = []
    for f in funcs:
        addr = _fn_addr(f)
        name = f.get("name") or f"fcn.{addr:08x}"
        size = f.get("size") or 0
        fn_calls, fn_strings = calls.get(addr, []), used.get(addr, [])
        callers = f.get("indegree") if isinstance(f.get("indegree"), int) else 0
        complexity = f.get("cc") if isinstance(f.get("cc"), int) else 1
        record = {
            "name": name,
            "addr": f"0x{addr:08x}",
            "size": size,
            "calls": fn_calls,
            "strings": fn_strings,
            "callers": callers,
            "score": _score(name, size, addr == entry, fn_calls, fn_strings, callers, complexity),
        }
        if record["score"] >= 0 and _is_decoder_shape(
            size, callers, complexity, fn_calls, fn_strings
        ):
            record["decoder"] = True
        index.append(record)
    index.sort(key=lambda f: f["score"], reverse=True)
    return index[:_MAX_INDEX]


def _pass_timeouts() -> tuple[int, int]:
    total = max(60, int(settings.disasm_timeout))
    return max(30, int(total * 0.42)), max(30, int(total * 0.5))


def _run_r2_sync(data: bytes) -> dict[str, Any]:
    """Two-pass batch radare2 analysis — asyncio.to_thread target."""
    try:
        tmp = _write_tmp(data)
    except Exception as exc:
        return {"error": f"Failed to write analysis file: {exc}"}

    first, second = _pass_timeouts()
    try:
        # ── Pass 1: arch info, every function, cross-references, strings ───
        # Quick; no per-function work.
        out1 = _r2_batch("ij; aflj; axlj; izj", tmp, timeout=first)

        info: dict = {}
        funcs_raw: list = []
        xrefs: list = []
        strings: list = []
        for obj in _parse_line_jsons(out1):
            if isinstance(obj, dict) and "bin" in obj and "core" in obj:
                info = obj
            elif isinstance(obj, list) and obj and isinstance(obj[0], dict):
                head = obj[0]
                if "from" in head:
                    xrefs = obj
                elif "string" in head:
                    strings = obj
                elif "name" in head and "size" in head:
                    funcs_raw = obj

        b_info = info.get("bin") or {}
        arch = b_info.get("arch", "unknown")
        bits = b_info.get("bits", 64)
        entry = (info.get("core") or {}).get("entry")
        if not isinstance(entry, int):
            entry = next((_fn_addr(f) for f in funcs_raw if f.get("name") == "entry0"), None)
        entry_str = f"0x{entry:08x}" if isinstance(entry, int) else ""

        if not funcs_raw:
            return {"arch": arch, "bits": bits, "entry": entry_str, "functions": [], "index": []}

        # The functions that decide what the sample is, not the first ones listed.
        index = _build_index(funcs_raw, xrefs, strings, entry)
        chosen = [f for f in index if f["score"] >= 0][:_MAX_FUNCTIONS]

        # ── Pass 2: per-function disassembly + decompilation ──────────────
        # Build one big -c command string.  For each function:
        #   s addr; pdfj          → JSON disassembly line
        #   s addr; ?e MARKER_addr; pdg  → Ghidra decompile block preceded by marker
        # Very large functions go last: one of them can take the decompiler longer
        # than all the others together, and whatever is not reached in time stays
        # available on request (see analyse_function).
        parts = ["e scr.color=0"]
        for fn in sorted(chosen, key=lambda f: f["size"] > _BIG_FUNCTION):
            addr = int(fn["addr"], 16)
            parts.append(f"s {addr}; pdfj")
            parts.append(f"s {addr}; ?e {_MARKER}{addr}{_MARKER_END}; pdg")

        out2 = _r2_batch("; ".join(parts), tmp, timeout=second, partial=True)
        pdf_by_addr, pdg_by_addr = _parse_functions(out2)

        functions = [
            _function_record(
                fn["name"],
                int(fn["addr"], 16),
                fn["size"],
                pdf_by_addr.get(int(fn["addr"], 16)) or {},
                pdg_by_addr.get(int(fn["addr"], 16)),
            )
            for fn in chosen
            if int(fn["addr"], 16) in pdf_by_addr or int(fn["addr"], 16) in pdg_by_addr
        ]

        return {
            "arch": arch,
            "bits": bits,
            "entry": entry_str,
            "functions": functions,
            "index": index,
            "function_total": len(funcs_raw),
            "die": _run_diec(tmp),
        }

    except subprocess.TimeoutExpired:
        return {"error": "radare2 timed out during analysis"}
    except Exception as exc:
        log.exception("r2 analysis failed: %s", exc)
        return {"error": str(exc)}
    finally:
        _unlink(tmp)


def _run_one_sync(data: bytes, addr: int, name: str, size: int) -> dict[str, Any]:
    """Disassemble and decompile one function, without analysing the whole file."""
    try:
        tmp = _write_tmp(data)
    except Exception as exc:
        return {"error": f"Failed to write analysis file: {exc}"}
    try:
        cmds = f"e scr.color=0; s {addr}; af; pdfj; ?e {_MARKER}{addr}{_MARKER_END}; pdg"
        result = subprocess.run(
            ["r2", "-q", "-c", cmds, tmp], capture_output=True, text=True, timeout=_ONE_TIMEOUT
        )
        pdf_by_addr, pdg_by_addr = _parse_functions(result.stdout)
        pdf = pdf_by_addr.get(addr) or {}
        if not pdf and addr not in pdg_by_addr:
            return {"error": "radare2 could not read a function at that address"}
        return _function_record(
            name, addr, size or pdf.get("size") or 0, pdf, pdg_by_addr.get(addr)
        )
    except subprocess.TimeoutExpired:
        return {"error": "radare2 timed out on that function"}
    except Exception as exc:
        log.exception("r2 function analysis failed: %s", exc)
        return {"error": str(exc)}
    finally:
        _unlink(tmp)


def _read_bytes_sync(data: bytes, addr: int, length: int) -> bytes:
    tmp = _write_tmp(data)
    try:
        result = subprocess.run(
            ["r2", "-q", "-c", f"p8 {length} @ {addr}", tmp],
            capture_output=True,
            text=True,
            timeout=30,
        )
        lines = [x.strip() for x in result.stdout.splitlines() if x.strip()]
        return bytes.fromhex(lines[-1]) if lines else b""
    except (subprocess.TimeoutExpired, ValueError):
        return b""
    finally:
        _unlink(tmp)


async def read_bytes(data: bytes, addr: int, length: int) -> bytes:
    """Bytes of a binary at a virtual address, as the loader would map them."""
    if not r2_available() or len(data) < 16:
        return b""
    return await asyncio.to_thread(_read_bytes_sync, data, addr, max(1, min(length, 262144)))


async def analyse_function(
    hex_dump: str, addr: int, name: str = "", size: int = 0, data: bytes | None = None
) -> dict[str, Any]:
    """One function of a binary, decompiled on demand (see `analyse` for `data`)."""
    if not r2_available():
        return {"error": "radare2 not found in PATH"}
    data = data or _hex_dump_to_bytes(hex_dump)
    if len(data) < 16:
        return {"error": "Binary data too small to analyse"}
    return await asyncio.to_thread(_run_one_sync, data, addr, name or f"fcn.{addr:08x}", size)


def _run_die_sync(data: bytes) -> list[dict]:
    """Run diec on raw bytes — asyncio.to_thread target."""
    os.makedirs(_TMP_DIR, exist_ok=True)
    fd, tmp = tempfile.mkstemp(suffix=".bin", dir=_TMP_DIR)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        return _run_diec(tmp)
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


async def analyse_die(hex_dump: str, data: bytes | None = None) -> list[dict]:
    """Run diec on a binary: `data` when the whole file was kept, else the bytes
    of its hex dump. Returns diec detects list."""
    if not shutil.which("diec"):
        return []
    data = data or _hex_dump_to_bytes(hex_dump)
    if len(data) < 4:
        return []
    return await asyncio.to_thread(_run_die_sync, data)


async def analyse(
    hex_dump: str, file_type: str = "binary", data: bytes | None = None
) -> dict[str, Any]:
    """Disassemble and decompile a binary: `data` when the whole file was kept,
    else the bytes of its hex_dump string (EFA format)."""
    if not r2_available():
        return {"error": "radare2 not found in PATH"}

    data = data or _hex_dump_to_bytes(hex_dump)
    if len(data) < 16:
        return {"error": "Binary data too small to analyse"}

    # A UPX-packed file is restored first, so the code analysed is the program
    # and not the unpacking stub.
    packed_size = len(data)
    unpacked = await asyncio.to_thread(deobf_svc.unpack_upx, data, _TMP_DIR)
    if unpacked:
        data = unpacked

    limit = max(60, int(settings.disasm_timeout)) + 30  # both passes, plus Detect-It-Easy
    try:
        result = await asyncio.wait_for(asyncio.to_thread(_run_r2_sync, data), timeout=limit)
        if unpacked and not result.get("error"):
            result["unpacked"] = {"packer": "UPX", "packed_size": packed_size, "size": len(data)}
        return result
    except TimeoutError:
        return {"error": f"radare2 timed out after {limit}s (HUNTER_DISASM_TIMEOUT)"}
