"""JavaScript deobfuscation.

Steps, each reported with whether it changed anything:

1. packers undone by js-beautify (p,a,c,k,e,r and friends: pure text rewriting);
2. webcrack (obfuscator.io, bundles, minified code), through
   ``docker/jsdeobf.mjs`` in its own Node process;
3. folding of constant expressions left over (String.fromCharCode, atob,
   string concatenation, escapes);
4. formatting.

The script is never run as a program. With ``HUNTER_JSDEOBF_SANDBOX`` on,
webcrack may evaluate the obfuscator's own string table and decoder functions
inside a V8 isolate that has no access to Node, files, network or the process
(see the runner for its limits); with it off the work is purely static and
protected string tables stay encoded. The Node process itself runs with a
bare environment, the Node permission model (no file write, no child process,
no worker) and CPU, file-size and time limits.
"""

from __future__ import annotations

import asyncio
import base64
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

NODE = "node"
RUNNER_DIR = "/opt/jstools"
RUNNER = f"{RUNNER_DIR}/jsdeobf.mjs"

_MAX_INPUT = 3 * 1024 * 1024  # characters handed to the tools
_MAX_SOURCE = 600_000  # characters of cleaned source kept
_MAX_MODULES = 300
_JS_EXT = frozenset({".js", ".mjs", ".cjs", ".jsx", ".jse", ".wsf", ".hta"})
_HTML_EXT = frozenset({".html", ".htm", ".hta", ".wsf", ".xhtml", ".svg", ".php", ""})
_SCRIPT_TAG = re.compile(r"<script\b([^>]*)>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)
_NOT_JS_TYPE = re.compile(
    r"type\s*=\s*[\"']?(?!text/javascript|module|application/javascript)"
    r"(application/(ld\+)?json|text/template|text/x-|text/html|importmap)",
    re.IGNORECASE,
)


def kind(text_head: str, ext: str = "", lang: str = "") -> str:
    """'js' for a script, 'html' for a page with inline scripts, '' otherwise."""
    if ext in _JS_EXT - {".hta", ".wsf"} or (lang == "javascript" and ext not in _HTML_EXT - {""}):
        return "js"
    if ext in _HTML_EXT or lang in ("html", "xml"):
        for attrs, body in _SCRIPT_TAG.findall(text_head):
            if body.strip() and not _NOT_JS_TYPE.search(attrs):
                return "html"
    return ""


def tools() -> dict[str, bool]:
    try:
        import jsbeautifier  # noqa: F401

        beautify = True
    except Exception:
        beautify = False
    return {
        "js-beautify": beautify,
        "webcrack": bool(shutil.which(NODE)) and os.path.isfile(RUNNER),
    }


def inline_scripts(html: str) -> str:
    """The inline scripts of a page, one after the other, each under a comment."""
    parts = []
    for index, (attrs, body) in enumerate(_SCRIPT_TAG.findall(html), 1):
        if not body.strip() or _NOT_JS_TYPE.search(attrs) or "vbscript" in attrs.lower():
            continue
        parts.append(f"// ---- inline script {index} ----\n{body.strip()}\n")
    return "\n".join(parts)


# ── Step 1 and 4: js-beautify (text rewriting only) ──────────────────────────


def _unpack(code: str) -> tuple[str, list[str]]:
    """Undo the packers js-beautify knows. They rebuild the source from the
    packer's own word list: nothing is evaluated."""
    names: list[str] = []
    try:
        from jsbeautifier.unpackers import javascriptobfuscator, myobfuscate, packer, urlencode
    except Exception:
        return code, names
    for _ in range(6):  # packers are often stacked
        for label, mod in (
            ("p,a,c,k,e,r", packer),
            ("urlencode", urlencode),
            ("JavaScript Obfuscator (classic)", javascriptobfuscator),
            ("MyObfuscate", myobfuscate),
        ):
            try:
                if mod.detect(code):
                    unpacked = mod.unpack(code)
                    if unpacked and unpacked != code:
                        code = unpacked
                        names.append(label)
                        break
            except Exception:
                continue
        else:
            break
    return code, names


def _beautify(code: str) -> str:
    try:
        import jsbeautifier

        opts = jsbeautifier.default_options()
        opts.indent_size = 2
        opts.unescape_strings = True
        opts.eval_code = False
        opts.max_preserve_newlines = 2
        return jsbeautifier.beautify(code, opts)
    except Exception:
        return code


# ── Step 3: constant folding on the text ─────────────────────────────────────

_STR = r"\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*'"
_FROM_CHAR = re.compile(r"String\.fromCharCode\(\s*((?:(?:0x[0-9a-fA-F]+|\d+)\s*,?\s*){1,4000})\)")
_ATOB = re.compile(rf"(?<![\w.$])(?:window\.)?atob\(\s*({_STR})\s*\)")
_CONCAT = re.compile(rf"({_STR})\s*\+\s*({_STR})")
_UNESCAPE = re.compile(rf"(?<![\w.$])(?:unescape|decodeURIComponent)\(\s*({_STR})\s*\)")
_ESCAPES = {"n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f", "v": "\v", "0": "\0"}


def _unquote(literal: str) -> str | None:
    """Value of a JavaScript string literal, or None when unsure."""
    body = literal[1:-1]
    out, i = [], 0
    while i < len(body):
        ch = body[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        nxt = body[i + 1 : i + 2]
        try:
            if nxt == "x":
                out.append(chr(int(body[i + 2 : i + 4], 16)))
                i += 4
            elif nxt == "u" and body[i + 2 : i + 3] == "{":
                end = body.index("}", i)
                out.append(chr(int(body[i + 3 : end], 16)))
                i = end + 1
            elif nxt == "u":
                out.append(chr(int(body[i + 2 : i + 6], 16)))
                i += 6
            elif nxt in _ESCAPES:
                out.append(_ESCAPES[nxt])
                i += 2
            elif nxt == "\n" or not nxt:
                return None
            else:
                out.append(nxt)
                i += 2
        except (ValueError, IndexError):
            return None
    return "".join(out)


def _quote(value: str) -> str:
    return (
        json.dumps(value, ensure_ascii=False)
        .replace("\u2028", "\\u2028")
        .replace("\u2029", "\\u2029")
    )


def _printable(value: str) -> bool:
    return bool(value) and all(ch in "\n\r\t" or 32 <= ord(ch) < 0xFFFE for ch in value)


def _fold(code: str) -> tuple[str, dict[str, int]]:
    """Replace constant expressions by their value. Only literals are touched:
    an expression with a variable in it is left alone."""
    counts = {"fromCharCode": 0, "atob": 0, "unescape": 0, "concat": 0}

    def from_char(match: re.Match) -> str:
        try:
            values = [int(v, 0) for v in re.findall(r"0x[0-9a-fA-F]+|\d+", match.group(1))]
            text = "".join(chr(v) for v in values if v < 0x110000)
        except ValueError:
            return match.group(0)
        if len(text) != len(values) or not _printable(text):
            return match.group(0)
        counts["fromCharCode"] += 1
        return _quote(text)

    def atob(match: re.Match) -> str:
        raw = _unquote(match.group(1))
        if raw is None or not re.fullmatch(r"[A-Za-z0-9+/=\s]{4,}", raw):
            return match.group(0)
        try:
            text = base64.b64decode(raw + "=" * (-len(raw) % 4), validate=False).decode("latin-1")
        except Exception:
            return match.group(0)
        if not _printable(text) or any(ord(ch) > 126 for ch in text):
            return match.group(0)
        counts["atob"] += 1
        return _quote(text)

    def unescape(match: re.Match) -> str:
        from urllib.parse import unquote

        raw = _unquote(match.group(1))
        if raw is None or "%" not in raw:
            return match.group(0)
        text = unquote(re.sub(r"%u([0-9a-fA-F]{4})", lambda m: chr(int(m.group(1), 16)), raw))
        if not _printable(text):
            return match.group(0)
        counts["unescape"] += 1
        return _quote(text)

    def concat(match: re.Match) -> str:
        # Leave it when a stronger operator binds one of the two strings.
        before = match.string[max(0, match.start() - 12) : match.start()].rstrip()[-1:]
        after = match.string[match.end() : match.end() + 12].lstrip()[:1]
        if before in tuple("*/%-.") or after in tuple("*/%.[("):
            return match.group(0)
        left, right = _unquote(match.group(1)), _unquote(match.group(2))
        if left is None or right is None:
            return match.group(0)
        counts["concat"] += 1
        return _quote(left + right)

    for _ in range(8):
        before = code
        code = _FROM_CHAR.sub(from_char, code)
        code = _ATOB.sub(atob, code)
        code = _UNESCAPE.sub(unescape, code)
        for _ in range(40):
            folded = _CONCAT.sub(concat, code)
            if folded == code:
                break
            code = folded
        if code == before:
            break
    return code, {k: v for k, v in counts.items() if v}


# ── Step 2: webcrack ─────────────────────────────────────────────────────────


def _limits() -> None:  # pragma: no cover - runs in the child process, POSIX only
    import resource

    # No address-space limit: V8 reserves far more than it uses. Memory is
    # capped by --max-old-space-size and by the isolate's own limit.
    cpu = settings.jsdeobf_timeout
    resource.setrlimit(resource.RLIMIT_CPU, (cpu, cpu + 5))
    resource.setrlimit(resource.RLIMIT_FSIZE, (0, 0))  # the runner writes no file
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    os.setsid()


def _run(args: list[str], cwd: str, timeout: int) -> tuple[int, str, str]:
    env = {"PATH": os.environ.get("PATH", ""), "HOME": cwd, "TMPDIR": cwd, "NODE_ENV": "production"}
    try:
        proc = subprocess.run(
            args,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            timeout=timeout,
            preexec_fn=_limits if os.name == "posix" else None,
        )
    except subprocess.TimeoutExpired:
        return -1, "", f"timed out after {timeout}s"
    except OSError as exc:
        return -2, "", str(exc)
    return (
        proc.returncode,
        proc.stdout.decode("utf-8", "replace"),
        proc.stderr[-2000:].decode("utf-8", "replace"),
    )


def _webcrack(code: str, sandbox: bool, timeout: int) -> dict[str, Any]:
    work = tempfile.mkdtemp(prefix="jsdeobf_")
    try:
        sample = os.path.join(work, "sample.js")
        with open(sample, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(code)
        args = [
            NODE,
            "--permission",  # no file write, no child process, no worker
            f"--allow-fs-read={sample}",
            f"--allow-fs-read={RUNNER_DIR}/*",
            "--allow-fs-read=/etc/alpine-release",  # probed by the native module loader
            "--allow-addons",  # the isolate module is a native add-on
            "--no-warnings",
            f"--max-old-space-size={settings.jsdeobf_memory_mb}",
            RUNNER,
            sample,
            "sandbox" if sandbox else "static",
        ]
        status, out, err = _run(args, work, timeout)
        if status == -1:
            return {"ok": False, "error": err}
        try:
            data = json.loads(out)
        except ValueError:
            log.warning("webcrack runner failed (%s): %s", status, err[-300:])
            return {"ok": False, "error": f"the deobfuscator stopped (exit code {status})"}
        return data if isinstance(data, dict) else {"ok": False, "error": "unexpected output"}
    finally:
        shutil.rmtree(work, ignore_errors=True)


# ── Indicators that only show once the script is readable ────────────────────

_URL = re.compile(r"\b(?:https?|wss?|ftp)://[^\s\"'`<>\\)]{4,300}", re.IGNORECASE)
_IP = re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b")


def _indicators(text: str) -> dict[str, set[str]]:
    urls = {u.rstrip(".,;") for u in _URL.findall(text)}
    hosts = {re.sub(r"^[a-z]+://", "", u, flags=re.I).split("/")[0].split(":")[0] for u in urls}
    return {
        "urls": urls,
        "hosts": {h.lower() for h in hosts if "." in h},
        "ips": set(_IP.findall(text)),
    }


def _deobfuscate_sync(text: str, source_kind: str) -> dict[str, Any]:
    original = inline_scripts(text) if source_kind == "html" else text
    if not original.strip():
        return {"status": "error", "error": "No script found in this file"}
    truncated_input = len(original) > _MAX_INPUT
    code = original[:_MAX_INPUT]
    available = tools()
    steps: list[dict[str, Any]] = []
    result: dict[str, Any] = {"status": "ok", "kind": source_kind, "original_chars": len(original)}

    code, packers = _unpack(code)
    steps.append(
        {"name": "Packers (js-beautify)", "changed": bool(packers), "note": ", ".join(packers)}
    )

    sandbox = bool(settings.jsdeobf_sandbox)
    result["sandbox"] = False
    if available["webcrack"]:
        run = _webcrack(code, sandbox, settings.jsdeobf_timeout)
        note = ""
        if not run.get("ok") and sandbox:  # a failing decoder must not cost the rest
            note = f"with the sandbox: {run.get('error', 'failed')}; done again without it"
            run = _webcrack(code, False, settings.jsdeobf_timeout)
        if run.get("ok") and isinstance(run.get("code"), str):
            changed = run["code"].strip() != code.strip()
            code = run["code"]
            result["sandbox"] = bool(run.get("sandbox"))
            result["sandbox_calls"] = int(run.get("calls") or 0)
            if run.get("refused"):
                note = (note + "; " if note else "") + "evaluation limit reached"
            if run.get("bundle"):
                result["bundle"] = str(run["bundle"])[:40]
                result["module_count"] = int(run.get("module_count") or 0)
                result["modules"] = [
                    {
                        "path": str(m.get("path", ""))[:300],
                        "entry": bool(m.get("entry")),
                        "truncated": bool(m.get("truncated")),
                        "lines": str(m.get("source", "")).count("\n") + 1,
                        "source": str(m.get("source", "")),
                    }
                    for m in (run.get("modules") or [])[:_MAX_MODULES]
                    if isinstance(m, dict)
                ]
            steps.append({"name": "webcrack", "changed": changed, "note": note})
        else:
            steps.append(
                {
                    "name": "webcrack",
                    "changed": False,
                    "note": str(run.get("error", "failed"))[:300],
                }
            )
    else:
        steps.append({"name": "webcrack", "changed": False, "note": "not installed on this server"})

    code, folds = _fold(code)
    steps.append(
        {
            "name": "Constant folding",
            "changed": bool(folds),
            "note": ", ".join(f"{name} x{count}" for name, count in folds.items()),
        }
    )
    pretty = _beautify(code)
    steps.append({"name": "Formatting (js-beautify)", "changed": pretty != code, "note": ""})

    before, after = _indicators(original), _indicators(pretty)
    for module in result.get("modules") or []:
        for key, values in _indicators(module["source"]).items():
            after[key] |= values
    result["new_indicators"] = {
        key: sorted(after[key] - before[key])[:200] for key in ("urls", "hosts", "ips")
    }
    result["steps"] = steps
    result["changed"] = any(s["changed"] for s in steps[:3])
    result["lines"] = pretty.count("\n") + 1
    result["truncated"] = truncated_input or len(pretty) > _MAX_SOURCE
    result["source"] = pretty[:_MAX_SOURCE]
    return result


async def deobfuscate(text: str, source_kind: str = "js") -> dict[str, Any]:
    """Cleaned source of a script (or of the inline scripts of a page).

    Returns status 'ok', 'disabled', 'not_available', 'timeout' or 'error'.
    """
    if not settings.jsdeobf_enabled:
        return {
            "status": "disabled",
            "error": "JavaScript deobfuscation is turned off on this server",
        }
    available = tools()
    if not any(available.values()):
        return {
            "status": "not_available",
            "error": "No JavaScript tool is installed on this server",
        }
    if source_kind not in ("js", "html"):
        return {"status": "error", "error": "Not a script"}
    timeout = settings.jsdeobf_timeout * 2 + 30
    try:
        return await asyncio.wait_for(
            asyncio.to_thread(_deobfuscate_sync, text, source_kind), timeout=timeout
        )
    except TimeoutError:
        return {"status": "timeout", "error": f"timed out after {timeout}s"}
