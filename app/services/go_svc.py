"""Go reversing: recover the symbols of a Go program with GoReSym.

A Go binary keeps a table of its functions (the pclntab), the description of
its types and, usually, its build information, even when it was stripped.
GoReSym (Mandiant FLARE) reads them from the file: Go version, module, the
dependencies with their versions, the build settings, function names with
their addresses, source file paths, types, interfaces and embedded strings.

The sample is only parsed. GoReSym is started on a copy in a temporary folder
with a bare environment and limits, and never runs the file.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
from typing import Any

from ..config import settings

log = logging.getLogger(__name__)

GORESYM = "GoReSym"

_MAX_OUTPUT = 600 * 1024 * 1024  # the JSON of a very large program
_MAX_CPU = 600  # CPU seconds, on top of the wall-clock timeout
_MEMORY = "2GiB"  # soft limit of the Go runtime (GOMEMLIMIT)
_MAX_FUNCTIONS = 6000
_MAX_TYPES = 1500
_MAX_TYPE_DEF = 1500
_MAX_FILES = 1500
_MAX_STRINGS = 4000
_MAX_STRING = 300
_MAX_PACKAGES = 400
_MAX_DEPS = 400
_MARKERS = (
    b"\xff Go buildinf:",
    b'Go build ID: "',
    b".gopclntab",
    b"runtime.goexit",
    b"runtime.gopanic",
    b"go:buildid",
)
# Top-level names of the Go standard library. GoReSym's own list lags behind
# new Go releases, so what it calls a user function is checked against this.
_STD_ROOTS_TEXT = (
    "archive bufio builtin bytes cmp compress container context crypto database debug "
    "embed encoding errors expvar flag fmt go hash html image index internal io iter log "
    "maps math mime net os path plugin reflect regexp runtime slices sort strconv strings "
    "structs sync syscall testing text time type unicode unique unsafe vendor weak"
)
_STD_ROOTS = frozenset(_STD_ROOTS_TEXT.split())
# Last path element of standard-library packages: a type is named by it
# ("fs.PathError"), and a package that only brings types shows no function.
_STD_LEAVES_TEXT = (
    "abi adler32 aes ascii85 asn1 ast atomic base32 base64 bidi big bigmod binary bisect "
    "bits boring bufio build bytealg bzip2 cgi cgo chacha20 chacha20poly1305 chacha8rand "
    "cipher cmplx color concurrent cookiejar coverage cpu crc32 crc64 cryptobyte csv "
    "curve25519 des dnsmessage doc draw drbg driver dsa dwarf ecdh ecdsa ed25519 "
    "edwards25519 elf elliptic exec exithook fcgi filepath filepathlite fips140 flate "
    "fmtsort fnv format fs fstest gif goarch gob godebug godebugs goos gosym gzip heap "
    "hex hkdf hmac hpack hpke http httpguts httpproxy httptest httptrace httputil idna "
    "importer intern iotest ioutil itoa jpeg json jsonrpc lazyregexp list lzw macho macOS "
    "mail maphash md5 metrics mlkem multipart netip nettest nettrace netutil nistec norm "
    "oserror parse parser pbkdf2 pe pem pkix plan9obj platform png poll poly1305 pprof "
    "printer profilerecord quick quotedprintable race rand rc4 reflectlite registry ring "
    "route rpc rsa safefilepath saferio scanner sha1 sha256 sha3 sha512 signal "
    "singleflight slog smtp sql stringslite subtle suffixarray synctest syntax sys "
    "syscall sysdll syslog tabwriter tar template testlog textproto tls token trace types "
    "tzdata unix unsafeheader url user utf16 utf8 windows x509 xcoff xml zip zlib zstd"
)
_STD_LEAVES = frozenset(_STD_LEAVES_TEXT.split())
_VERSION_DIR = re.compile(r"^v\d+$")
_NAMED_TYPE = re.compile(r"^\**([A-Za-z_]\w*)\.[A-Za-z_]\w*$")
_EXEC_MAGIC = (
    b"MZ",
    b"\x7fELF",
    b"\xfe\xed\xfa\xce",
    b"\xfe\xed\xfa\xcf",
    b"\xce\xfa\xed\xfe",
    b"\xcf\xfa\xed\xfe",
    b"\xca\xfe\xba\xbe",
)


def available() -> bool:
    return shutil.which(GORESYM) is not None


def is_go(data: bytes) -> bool:
    """True for an executable (PE, ELF, Mach-O) that carries Go runtime marks.
    A stripped or obfuscated program may show none and still be Go: the view
    can then be started by hand."""
    if len(data) < 4096 or not data.startswith(_EXEC_MAGIC):
        return False
    return any(marker in data for marker in _MARKERS)


# ── Running the tool ─────────────────────────────────────────────────────────


def _limits() -> None:  # pragma: no cover - runs in the child process, POSIX only
    """No huge output, no core dump, bounded CPU time. (The address space is
    not capped: the Go runtime reserves far more than it uses.)"""
    try:
        import resource

        resource.setrlimit(resource.RLIMIT_FSIZE, (_MAX_OUTPUT, _MAX_OUTPUT))
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        resource.setrlimit(resource.RLIMIT_CPU, (_MAX_CPU, _MAX_CPU))
    except Exception:
        pass


def _env(home: str) -> dict[str, str]:
    """A small environment for the tool: no proxy or secret of the server."""
    return {
        "PATH": os.environ.get("PATH", ""),
        "HOME": home,
        "TMPDIR": home,
        "GOMEMLIMIT": _MEMORY,
        "GOMAXPROCS": "2",
        "TERM": "dumb",
    }


def _run(sample: str, out_path: str, cwd: str, timeout: int) -> tuple[int, str]:
    """Run GoReSym on the sample, JSON written to out_path. Returns
    (exit code, error text); -1 on a timeout."""
    try:
        with open(out_path, "wb") as out:
            proc = subprocess.run(
                [GORESYM, "-t", "-d", "-p", "-strings", sample],
                cwd=cwd,
                env=_env(cwd),
                stdin=subprocess.DEVNULL,
                stdout=out,
                stderr=subprocess.PIPE,
                timeout=timeout,
                preexec_fn=_limits if os.name == "posix" else None,
            )
    except subprocess.TimeoutExpired:
        return -1, f"timed out after {timeout}s (HUNTER_GO_TIMEOUT)"
    except OSError as exc:
        return -2, str(exc)
    return proc.returncode, proc.stderr.decode("utf-8", "replace")[-600:]


# ── Shaping the result ───────────────────────────────────────────────────────


def _text(value: Any, limit: int) -> str:
    return str(value if value is not None else "")[:limit]


def _hex(value: Any) -> str:
    try:
        return hex(int(value))
    except (TypeError, ValueError):
        return ""


def _group(package: str, module: str, deps: list[str]) -> str:
    """'main' for the program's own code, 'dependency' for a third-party
    module, 'std' for the standard library, 'other' for what cannot be placed
    (often names an obfuscator replaced)."""
    if package == "main" or package.startswith("main."):
        return "main"
    if module and (package == module or package.startswith(module + "/")):
        return "main"
    if any(package == dep or package.startswith(dep + "/") for dep in deps):
        return "dependency"
    root = package.split("/", 1)[0].split(".", 1)[0]
    if "." in package.split("/", 1)[0]:  # a host name: github.com/..., golang.org/x/...
        return "dependency"
    if root in _STD_ROOTS:
        return "std"
    return "other"


def _shape(raw: dict[str, Any], size: int) -> dict[str, Any]:
    info = raw.get("BuildInfo") or {}
    main = info.get("Main") or {}
    module = _text(info.get("Path") or main.get("Path"), 300)
    deps_raw = [d for d in (info.get("Deps") or []) if isinstance(d, dict)]
    dep_paths = [str(d.get("Path") or "") for d in deps_raw if d.get("Path")]
    deps = []
    for dep in deps_raw[:_MAX_DEPS]:
        replace = dep.get("Replace") if isinstance(dep.get("Replace"), dict) else None
        deps.append(
            {
                "path": _text(dep.get("Path"), 300),
                "version": _text(dep.get("Version"), 80),
                "sum": _text(dep.get("Sum"), 80),
                "replaced_by": _text(replace.get("Path"), 300) if replace else "",
            }
        )
    build_settings = [
        {"key": _text(s.get("Key"), 80), "value": _text(s.get("Value"), 400)}
        for s in (info.get("Settings") or [])[:60]
        if isinstance(s, dict) and s.get("Key")
    ]

    # Functions: the program's own and its dependencies' are kept by name; the
    # standard library is only counted per package (which ones a program uses
    # says a lot: net/http, crypto/aes, os/exec).
    packages: dict[str, dict[str, Any]] = {}
    kept: list[dict[str, Any]] = []
    std_packages: dict[str, int] = {}
    user = []
    std = [f for f in (raw.get("StdFunctions") or []) if isinstance(f, dict)]
    for fn in raw.get("UserFunctions") or []:
        if not isinstance(fn, dict):
            continue
        package = _text(fn.get("PackageName"), 200)
        group = _group(package, module, dep_paths)
        if group == "std":
            std.append(fn)
            continue
        user.append(fn)
        slot = packages.setdefault(package, {"name": package, "group": group, "functions": 0})
        slot["functions"] += 1
        kept.append(
            {
                "name": _text(fn.get("FullName"), 300),
                "package": package,
                "group": group,
                "start": _hex(fn.get("Start")),
                "end": _hex(fn.get("End")),
            }
        )
    order = {"main": 0, "dependency": 1, "other": 2}
    kept.sort(key=lambda f: (order[f["group"]], f["name"]))
    for fn in std:
        package = _text(fn.get("PackageName"), 200) or "(runtime, no package)"
        std_packages[package] = std_packages.get(package, 0) + 1

    # A type is named by the last element of its package ("beacon.Config"), so
    # it is placed by elimination: standard library, then a dependency, and
    # what is left belongs to the program.
    def short(package: str) -> str:
        parts = [x for x in package.split("/") if x]
        if len(parts) > 1 and _VERSION_DIR.match(parts[-1]):
            parts.pop()
        return parts[-1].split(".", 1)[0] if parts else ""

    std_short = {short(name) for name in std_packages} | _STD_ROOTS | _STD_LEAVES
    dep_short = {short(path) for path in dep_paths}
    dep_short |= {short(p["name"]) for p in packages.values() if p["group"] == "dependency"}

    def type_group(name: str) -> str:
        match = _NAMED_TYPE.match(name)
        if not match:
            return "other"  # composed or built-in: []uint8, map[string]int, func()
        package = match.group(1)
        if package in std_short or package.startswith("interface_"):  # GoReSym's naming
            return "other"
        return "dependency" if package in dep_short else "main"

    def types(items: Any) -> list[dict[str, Any]]:
        out = []
        for item in items or []:
            if not isinstance(item, dict):
                continue
            name = _text(item.get("Str"), 300)
            out.append(
                {
                    "name": name,
                    "kind": _text(item.get("Kind"), 40),
                    "group": type_group(name),
                    "va": _hex(item.get("VA")),
                    "definition": _text(item.get("Reconstructed"), _MAX_TYPE_DEF),
                }
            )
        out.sort(key=lambda t: (order[t["group"]], t["name"]))
        return out

    all_types = types(raw.get("Types"))
    all_ifaces = types(raw.get("Interfaces"))
    files = [_text(f, 400) for f in (raw.get("Files") or []) if isinstance(f, str)]
    strings = [
        {"text": _text(s.get("Str"), _MAX_STRING), "va": _hex(s.get("Start"))}
        for s in (raw.get("Strings") or [])
        if isinstance(s, dict) and s.get("Str")
    ]
    tab = raw.get("TabMeta") or {}
    main_count = sum(1 for f in kept if f["group"] == "main")
    package_list = sorted(packages.values(), key=lambda p: (order[p["group"]], p["name"]))
    return {
        "status": "ok",
        "tool": "GoReSym",
        "go_version": _text(raw.get("Version") or info.get("GoVersion"), 40),
        "build_id": _text(raw.get("BuildId"), 200),
        "arch": _text(raw.get("Arch"), 20),
        "os": _text(raw.get("OS"), 20),
        "pclntab_version": _text(tab.get("Version"), 20),
        "module": module,
        "main_version": _text(main.get("Version"), 120),
        "dependencies": deps,
        "dependency_count": len(deps_raw),
        "build_settings": build_settings,
        "packages": package_list[:_MAX_PACKAGES],
        "std_packages": [
            {"name": name, "functions": count} for name, count in sorted(std_packages.items())
        ][:_MAX_PACKAGES],
        "function_count": len(user),
        "main_function_count": main_count,
        "std_function_count": len(std),
        "type_count": len(all_types),
        "interface_count": len(all_ifaces),
        "file_count": len(files),
        "string_count": len(strings),
        "names_look_obfuscated": bool(user) and main_count == 0 and not module,
        "size": size,
        # Long lists: kept with the file's full analysis, never in the result.
        "go_symbols": {
            "functions": kept[:_MAX_FUNCTIONS],
            "types": all_types[:_MAX_TYPES],
            "interfaces": all_ifaces[:_MAX_TYPES],
            "files": files[:_MAX_FILES],
            "strings": strings[:_MAX_STRINGS],
        },
        "truncated": len(kept) > _MAX_FUNCTIONS
        or len(all_types) > _MAX_TYPES
        or len(all_ifaces) > _MAX_TYPES
        or len(files) > _MAX_FILES
        or len(strings) > _MAX_STRINGS,
    }


def _analyse_sync(data: bytes, timeout: int) -> dict[str, Any]:
    work = tempfile.mkdtemp(prefix="hbg_go_")
    try:
        sample = os.path.join(work, "sample.bin")
        with open(sample, "wb") as fh:
            fh.write(data)
        os.chmod(sample, 0o400)  # read only, never executable
        out_path = os.path.join(work, "out.json")
        code, err = _run(sample, out_path, work, timeout)
        if code == -1:
            return {"status": "timeout", "error": err}
        try:
            with open(out_path, "rb") as fh:
                raw = json.loads(fh.read().decode("utf-8", "replace") or "{}")
        except (OSError, ValueError):
            raw = {}
        if not isinstance(raw, dict):
            raw = {}
        if code != 0 or raw.get("error") or not (raw.get("Version") or raw.get("TabMeta")):
            reason = _text(raw.get("error") or err.strip() or "GoReSym found no Go symbols", 300)
            if "pclntab" in reason:
                reason = "Not a Go program, or its function table could not be found"
            return {"status": "error", "error": reason}
        return _shape(raw, len(data))
    finally:
        shutil.rmtree(work, ignore_errors=True)


async def analyse(data: bytes) -> dict[str, Any]:
    """Recover the Go symbols of an executable."""
    if not settings.go_enabled:
        return {"status": "disabled", "error": "Go analysis is disabled on this instance"}
    if not data.startswith(_EXEC_MAGIC):
        return {"status": "error", "error": "Not an executable file"}
    if not available():
        return {"status": "not_available", "error": "GoReSym not found in PATH"}
    timeout = max(30, int(settings.go_timeout))
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_analyse_sync, data, timeout), timeout=timeout + 30
        )
    except TimeoutError:
        return {"status": "timeout", "error": f"timed out after {timeout}s (HUNTER_GO_TIMEOUT)"}
    except Exception as exc:
        log.warning("Go analysis failed: %r", exc)
        return {"status": "error", "error": str(exc)[:300]}


def search(go: dict[str, Any], query: str, limit: int = 60) -> dict[str, Any]:
    """Functions, types, files and strings whose name contains the query."""
    needle = query.lower().strip()
    symbols = go.get("go_symbols") or {}

    def pick(items: list, key: str | None) -> list:
        out = []
        for item in items or []:
            text = item if key is None else str(item.get(key, ""))
            if needle in text.lower():
                out.append(item)
                if len(out) >= limit:
                    break
        return out

    return {
        "functions": pick(symbols.get("functions"), "name"),
        "types": pick(symbols.get("types"), "name") + pick(symbols.get("interfaces"), "name"),
        "files": pick(symbols.get("files"), None),
        "strings": pick(symbols.get("strings"), "text"),
    }
