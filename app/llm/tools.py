"""Read-only tools an agent may call during a run.

A toolbox is bound to the results the run is allowed to see; a tool can never
reach another result, the network or the filesystem. Tool output is evidence
collected from hostile infrastructure and is always treated as data.
"""

from __future__ import annotations

import inspect
from typing import Any

from .. import blobs
from ..query.engine import filter_results
from ..query.engine import validate as query_validate
from . import context as ctx

_MAX_OUT = 40_000

_SECTIONS: dict[str, tuple[str, ...]] = {
    "dns": ("dns",),
    "whois": ("whois",),
    "http_chain": ("chain",),
    "headers": ("final_headers",),
    "root_files": ("root_files",),
    "crawled_files": ("crawled_files",),
    "certificates": ("certs",),
    "geo": ("geo_ips", "geo"),
    "bgp": ("bgp",),
    "host_probe": ("hig",),
    "indicators": ("efi",),
    "analysed_files": ("efa",),
    "network_capture": ("nt",),
    "errors": ("errors",),
}

_RID = {"type": "string", "description": "Result id, as listed in the evidence or by list_results."}
_PATH = {"type": "string", "description": "Path of the analysed file inside the result."}
_SUB = {
    "type": "string",
    "description": "For an APK: path of the native library inside it. Omit otherwise.",
}


def _schema(props: dict[str, Any], required: list[str]) -> dict[str, Any]:
    return {
        "type": "object",
        "properties": props,
        "required": required,
        "additionalProperties": False,
    }


_SPECS: dict[str, dict[str, Any]] = {
    "list_results": {
        "description": "List every result in scope with its id, target, kind, HTTP status and "
        "which evidence sections hold data. Call it when the evidence was abridged.",
        "parameters": _schema({}, []),
    },
    "get_result_section": {
        "description": "Return one evidence section of one result in more detail than the "
        "digest gives. Sections: " + ", ".join(_SECTIONS) + ".",
        "parameters": _schema(
            {"result_id": _RID, "section": {"type": "string", "enum": list(_SECTIONS)}},
            ["result_id", "section"],
        ),
    },
    "query_results": {
        "description": "Filter the results in scope with the platform query language and return "
        "the matching targets. Fields are dotted paths into a result (dns.A, dns.NS, "
        "dns.MX.exchange, whois.registrar, final_status, final_headers.server, certs.san, "
        "certs.issuer, files.sha1, bgp.asn.asn, geo.country_iso, hig.ports.port). Operators: "
        "==, !=, contains, startswith, endswith, ~= (regex), exists. Combine with AND, OR, NOT. "
        'Example: dns.A == "1.2.3.4" AND final_headers.server contains "nginx".',
        "parameters": _schema({"query": {"type": "string"}}, ["query"]),
    },
    "get_file_analysis": {
        "description": "Static analysis of one analysed file: type, entropy, PE or ELF header, "
        "artifacts, packer and compiler detections, a strings sample, text content, the "
        "function index and the decompiled entry points.",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "sub_path": _SUB}, ["result_id", "path"]
        ),
    },
    "list_functions": {
        "description": "List disassembled functions of a binary (address, name, size), "
        "optionally filtered by a substring of the name.",
        "parameters": _schema(
            {
                "result_id": _RID,
                "path": _PATH,
                "sub_path": _SUB,
                "contains": {"type": "string", "description": "Case-insensitive name filter."},
            },
            ["result_id", "path"],
        ),
    },
    "get_function": {
        "description": "Decompiled pseudo-code and the first instructions of one function, by "
        "name or address as shown in the function index.",
        "parameters": _schema(
            {
                "result_id": _RID,
                "path": _PATH,
                "sub_path": _SUB,
                "function": {"type": "string", "description": "Function name or 0x address."},
            },
            ["result_id", "path", "function"],
        ),
    },
    "search_strings": {
        "description": "Search the strings extracted from a file for a case-insensitive "
        "substring. Returns up to 200 matches.",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "sub_path": _SUB, "contains": {"type": "string"}},
            ["result_id", "path", "contains"],
        ),
    },
    "get_java_class": {
        "description": "Decompiled Java source of one class of an APK, by the class path shown "
        "in java_classes.",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "class_path": {"type": "string"}},
            ["result_id", "path", "class_path"],
        ),
    },
}

ALL_TOOLS = tuple(_SPECS)


class ToolFailure(Exception):
    """The call was invalid; the message goes back to the model as an error result."""


class Toolbox:
    def __init__(self, results: list[dict], names: list[str]) -> None:
        self._results = {str(r.get("_id")): r for r in results if r.get("_id")}
        self._names = [n for n in names if n in _SPECS]

    def specs(self) -> list[dict[str, Any]]:
        return [{"name": n, **_SPECS[n]} for n in self._names]

    def describe(self, name: str, args: dict[str, Any]) -> str:
        """Short human-readable trace line for the run log."""
        result = self._results.get(str(args.get("result_id", "")))
        target = (result or {}).get("target", "")
        detail = (
            args.get("section")
            or args.get("function")
            or args.get("class_path")
            or args.get("contains")
            or args.get("query")
            or args.get("path")
            or ""
        )
        return " ".join(str(x) for x in (name, target, detail) if x)[:160]

    # -- helpers ------------------------------------------------------------------

    def _result(self, args: dict) -> dict:
        result = self._results.get(str(args.get("result_id", "")))
        if not result:
            raise ToolFailure("Unknown result_id. Call list_results to see the valid ids.")
        return result

    async def _entry(self, args: dict) -> dict:
        """Full analysis of the file a tool call names. The result only holds a
        summary of each file, so the heavy part is loaded here, when asked."""
        result = self._result(args)
        path = args.get("path")
        entry = next((e for e in result.get("efa") or [] if e.get("path") == path), None)
        if not entry:
            known = [e.get("path") for e in result.get("efa") or []][:40]
            raise ToolFailure(f"No analysed file at that path. Analysed files: {known}")
        return await blobs.full_entry(str(result.get("_id", "")), entry)

    async def _functions(self, args: dict) -> list[dict]:
        binary = ctx.find_binary(await self._entry(args), args.get("sub_path"))
        disasm = (binary or {}).get("disasm")
        if not disasm or disasm.get("error"):
            raise ToolFailure("This file has no disassembly.")
        return disasm.get("functions") or []

    # -- tools --------------------------------------------------------------------

    def _list_results(self, args: dict) -> Any:
        return [
            {
                "id": rid,
                "target": r.get("target"),
                "kind": r.get("kind"),
                "status": r.get("final_status"),
                "sections": ctx.sections_present(r),
            }
            for rid, r in self._results.items()
        ]

    def _get_result_section(self, args: dict) -> Any:
        result = self._result(args)
        keys = _SECTIONS.get(str(args.get("section")))
        if not keys:
            raise ToolFailure("Unknown section. Valid sections: " + ", ".join(_SECTIONS))
        if keys == ("efa",):
            return [ctx.file_brief(e) for e in result.get("efa") or []]
        data = {k: result.get(k) for k in keys if result.get(k)}
        if not data:
            return "No data in this section for this result."
        return ctx.compact(data, 1500, 150)

    def _query_results(self, args: dict) -> Any:
        query = str(args.get("query", ""))[:2000]
        try:
            query_validate(query)
        except Exception as exc:
            raise ToolFailure(f"Query syntax error: {exc}") from exc
        hits = filter_results(query, list(self._results.values()))
        return {
            "match_count": len(hits),
            "matches": [{"id": r.get("_id"), "target": r.get("target")} for r in hits[:200]],
        }

    async def _get_file_analysis(self, args: dict) -> Any:
        return ctx.file_digest(await self._entry(args), args.get("sub_path"), _MAX_OUT)

    async def _list_functions(self, args: dict) -> Any:
        needle = str(args.get("contains") or "").lower()
        functions = await self._functions(args)
        fns = [f for f in functions if needle in (f.get("name") or "").lower()]
        return {
            "count": len(fns),
            "functions": [
                f"{f.get('addr')} {f.get('name')} ({f.get('size')}b"
                f"{', decompiled' if f.get('pseudo') else ''})"
                for f in fns[:800]
            ],
        }

    async def _get_function(self, args: dict) -> Any:
        wanted = str(args.get("function", "")).strip().lower()
        functions = await self._functions(args)
        fn = next(
            (
                f
                for f in functions
                if wanted in ((f.get("name") or "").lower(), (f.get("addr") or "").lower())
            ),
            None,
        )
        if not fn:
            raise ToolFailure("No such function. Use list_functions to find the exact name.")
        ops = fn.get("ops") or []
        return {
            "name": fn.get("name"),
            "addr": fn.get("addr"),
            "size": fn.get("size"),
            "pseudo": ctx.clip_text(fn.get("pseudo") or "(not decompiled)", 20_000),
            "disassembly": [f"{o.get('addr')}  {o.get('op')}" for o in ops[:250]],
            "instruction_count": len(ops),
        }

    async def _search_strings(self, args: dict) -> Any:
        entry = await self._entry(args)
        binary = ctx.find_binary(entry, args.get("sub_path")) or entry
        strings = (
            list(entry.get("strings_ascii") or [])
            + list(entry.get("strings_utf16") or [])
            + list(binary.get("strings") or [])
        )
        if entry.get("content"):
            strings += str(entry["content"]).splitlines()
        needle = str(args.get("contains", "")).lower()
        hits = [s for s in strings if needle in str(s).lower()]
        return {"match_count": len(hits), "matches": ctx.compact(hits, 400, 200)}

    async def _get_java_class(self, args: dict) -> Any:
        entry = await self._entry(args)
        classes = ((entry.get("apk") or {}).get("jadx") or {}).get("classes") or []
        wanted = str(args.get("class_path", ""))
        cls = next((c for c in classes if c.get("path") == wanted), None)
        if not cls:
            raise ToolFailure("No such class. Use the paths listed in java_classes.")
        return ctx.clip_text(cls.get("source") or "", 30_000)

    async def call(self, name: str, args: dict[str, Any]) -> tuple[str, bool]:
        """Run one tool. Returns (content, is_error)."""
        if name not in self._names:
            return f"Tool '{name}' is not available in this run.", True
        try:
            out = getattr(self, "_" + name)(args)
            if inspect.isawaitable(out):
                out = await out
        except ToolFailure as exc:
            return str(exc), True
        except Exception as exc:  # a malformed stored result must not kill the run
            return f"Tool failed: {type(exc).__name__}", True
        text = out if isinstance(out, str) else ctx.to_json(out)
        return ctx.clip_text(text, _MAX_OUT), False
