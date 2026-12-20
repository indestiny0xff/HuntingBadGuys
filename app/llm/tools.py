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
_MAX_ON_DEMAND = 40  # functions one run may have decompiled on request
_MAX_TOOL_RUNS = 4  # file tools (decompilers, unpackers) one run may start
# What each file tool adds to the evidence, by key of the file digest.
_TOOL_KEYS = {
    "go": ("go",),
    "java": ("java_classes",),
    "dotnet": ("dotnet", "dotnet_classes"),
    "python": ("python", "python_modules"),
    "office": ("office",),
    "javascript": ("javascript",),
    "extract": ("installer",),
}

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
        "description": "List the functions of a binary, most relevant first, each with its "
        "address, name, size, the functions and APIs it calls and the strings it uses. "
        "Filter by a substring of the name, or find the code behind an API or a string with "
        '`references` (for example references="connect" or references="http://").',
        "parameters": _schema(
            {
                "result_id": _RID,
                "path": _PATH,
                "sub_path": _SUB,
                "contains": {"type": "string", "description": "Case-insensitive name filter."},
                "references": {
                    "type": "string",
                    "description": "Case-insensitive substring of a called function, an "
                    "imported API or a string the function uses.",
                },
            },
            ["result_id", "path"],
        ),
    },
    "get_function": {
        "description": "Decompiled pseudo-code and the first instructions of one function, by "
        "name or address as shown in the function index, with what it calls, what calls it "
        "and the strings it uses. Any function of the index can be asked for: one that was "
        "not decompiled yet is decompiled on request.",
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
    "find_hidden_strings": {
        "description": "Look for what the binary hides: strings under a one-byte XOR key "
        "(with the key and file offset), repeating XOR keys of up to 32 bytes recovered from "
        "expected plaintext, Base64 strings that decode to text or to a file, strings built "
        "byte by byte on the stack, functions that XOR in a loop (decoding routines), and the "
        "cryptographic algorithms present (AES, ChaCha20, TEA, RC4-style tables, hashes, custom "
        "Base64 alphabets) with the functions that use them. Run it early on anything that "
        "looks obfuscated. With `known_text` (text the decoded data must contain, such as a "
        'domain you expect or "http://"), it only searches for the repeating XOR key that '
        "produces it.",
        "parameters": _schema(
            {
                "result_id": _RID,
                "path": _PATH,
                "sub_path": _SUB,
                "known_text": {"type": "string", "description": "Expected plaintext, 5+ chars."},
            },
            ["result_id", "path"],
        ),
    },
    "read_bytes": {
        "description": "Raw bytes of the binary, as hex with the strings they contain: at a "
        "virtual `address` (as used in the decompiled code, for example a data blob or a key "
        "a function references) or at a file `offset`. Up to 4096 bytes.",
        "parameters": _schema(
            {
                "result_id": _RID,
                "path": _PATH,
                "sub_path": _SUB,
                "address": {"type": "string", "description": "Virtual address, 0x hex."},
                "offset": {"type": "string", "description": "File offset, 0x hex or decimal."},
                "length": {"type": "integer", "description": "Bytes to read (default 256)."},
            },
            ["result_id", "path"],
        ),
    },
    "decode_bytes": {
        "description": "Decode data the way the sample does, without running it: take bytes "
        "of the binary (at `address` or `offset`, `length` bytes) or a literal `text`, apply "
        "`steps` in order and return the result as strings, hex, entropy and detected file "
        "type. Ops: xor, add, sub (repeating key given as key, key_hex or value), rol, ror "
        "(value = bit count), not, reverse, rc4 (key or key_hex), aes (key_hex, mode ecb, cbc or ctr, iv_hex), chacha20 and salsa20 (key_hex, nonce_hex, value = initial "
        "counter), tea and xtea (16-byte key_hex, value = rounds, mode be for big-endian), "
        "base64 (optional custom 64-character alphabet), base32, hex, zlib, gzip, utf16, skip, "
        "take (value = byte count), and expr for a custom arithmetic loop: a per-byte formula "
        "over b (input byte), i (index), k (key byte at i), p (previous input byte), o "
        "(previous output byte), n (length), with + - * // % ^ & | ~ << >> rol(x, n) "
        'ror(x, n), for example {"op":"expr","expr":"(b - i) ^ k","key_hex":"13374242"}. '
        'Example chain: [{"op":"base64"},{"op":"xor","key_hex":"5a"}]. Use it to recover '
        "configuration, URLs and embedded payloads once you have read the decoding routine.",
        "parameters": _schema(
            {
                "result_id": _RID,
                "path": _PATH,
                "sub_path": _SUB,
                "address": {"type": "string", "description": "Virtual address, 0x hex."},
                "offset": {"type": "string", "description": "File offset, 0x hex or decimal."},
                "length": {"type": "integer", "description": "Bytes to take (default 256)."},
                "text": {"type": "string", "description": "Literal input instead of file bytes."},
                "steps": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "op": {"type": "string"},
                            "key": {"type": "string"},
                            "key_hex": {"type": "string"},
                            "value": {"type": "integer"},
                            "iv_hex": {"type": "string"},
                            "nonce_hex": {"type": "string"},
                            "mode": {"type": "string"},
                            "alphabet": {"type": "string"},
                            "expr": {"type": "string"},
                        },
                        "required": ["op"],
                        "additionalProperties": False,
                    },
                },
            },
            ["result_id", "path", "steps"],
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
        "description": "Decompiled Java source of one class of an APK or JAR, by the class path shown "
        "in java_classes.",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "class_path": {"type": "string"}},
            ["result_id", "path", "class_path"],
        ),
    },
    "get_dotnet_class": {
        "description": "Decompiled C# source of one file of a .NET assembly, by the path shown "
        "in dotnet_classes. The source comes from the deobfuscated file when one was produced.",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "class_path": {"type": "string"}},
            ["result_id", "path", "class_path"],
        ),
    },
    "run_file_tool": {
        "description": "Start one static analysis tool on the file when the evidence says its "
        "result is missing (a note such as 'not recovered yet', 'not decompiled yet', 'not "
        "deobfuscated yet'): 'go' (GoReSym symbols of a Go program), 'java' (JADX on a JAR, DEX "
        "or class file), 'dotnet' (deobfuscation and C# decompilation), 'python' (PyInstaller "
        "unpacking and bytecode decompilation), 'office' (macros, links and embedded objects of "
        "a document), 'javascript' (deobfuscation of a script), 'extract' (unpack an installer or an archive: "
        "NSIS, Inno Setup, MSI, CAB, self-extracting, 7z, zip, tar; the files inside become files "
        "of the result you can then read with get_file_analysis). The tool reads the file and "
        "never runs it; its result is kept with the file and returned as a summary. It can take "
        "a minute, and a run may start only a few: use it when you need what it gives.",
        "parameters": _schema(
            {
                "result_id": _RID,
                "path": _PATH,
                "tool": {"type": "string", "enum": list(_TOOL_KEYS)},
            },
            ["result_id", "path", "tool"],
        ),
    },
    "search_go_symbols": {
        "description": "Search what GoReSym recovered from a Go program: function names with "
        "their addresses, types and interfaces with their definition, source file paths and "
        "embedded strings whose text contains the query (a package, a function, a word). "
        "Start from the packages listed in go.packages.",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "query": {"type": "string"}},
            ["result_id", "path", "query"],
        ),
    },
    "get_office_macro": {
        "description": "Source of one VBA or Excel 4 macro module of an Office document, by the "
        "name shown in office.macros.",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "macro_name": {"type": "string"}},
            ["result_id", "path", "macro_name"],
        ),
    },
    "get_deobfuscated_js": {
        "description": "Cleaned source of a script after deobfuscation. With module_path, one "
        "module of an unpacked bundle (paths in javascript.modules).",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "module_path": {"type": "string"}},
            ["result_id", "path"],
        ),
    },
    "get_python_module": {
        "description": "Recovered Python source (or bytecode listing) of one module of a "
        "PyInstaller program or .pyc file, by the path shown in python_modules.",
        "parameters": _schema(
            {"result_id": _RID, "path": _PATH, "module_path": {"type": "string"}},
            ["result_id", "path", "module_path"],
        ),
    },
}

ALL_TOOLS = tuple(_SPECS)


class ToolFailure(Exception):
    """The call was invalid; the message goes back to the model as an error result."""


class Toolbox:
    def __init__(self, results: list[dict], names: list[str], owner: str | None = None) -> None:
        """``owner`` is the account holding the results, given only when the
        person who started the run may analyse them: without it the tools
        that start an analysis are left out."""
        self._results = {str(r.get("_id")): r for r in results if r.get("_id")}
        self._owner = owner
        self._tool_runs = 0
        self._names = [
            n for n in names if n in _SPECS and (n != "run_file_tool" or owner is not None)
        ]
        self._decompiled = 0  # functions decompiled on request during this run
        self._unpacked: dict[tuple[str, str, str], bytes] = {}  # restored UPX files

    def specs(self) -> list[dict[str, Any]]:
        return [{"name": n, **_SPECS[n]} for n in self._names]

    def describe(self, name: str, args: dict[str, Any]) -> str:
        """Short human-readable trace line for the run log."""
        result = self._results.get(str(args.get("result_id", "")))
        target = (result or {}).get("target", "")
        detail = (
            args.get("section")
            or args.get("tool")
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

    async def _disasm(self, args: dict) -> tuple[dict, dict, dict]:
        """(full entry, the binary inside it, its disassembly) for a tool call."""
        entry = await self._entry(args)
        binary = ctx.find_binary(entry, args.get("sub_path"))
        disasm = (binary or {}).get("disasm")
        if not binary or not disasm or disasm.get("error"):
            raise ToolFailure("This file has no disassembly.")
        return entry, binary, disasm

    async def _decompile(self, args: dict, entry: dict, binary: dict, disasm: dict, known: dict):
        """Decompile one indexed function on request and keep it with the file's
        analysis, as the disassembly view does, so it is computed once."""
        if self._decompiled >= _MAX_ON_DEMAND:
            raise ToolFailure(
                f"{_MAX_ON_DEMAND} functions were already decompiled on request in this run. "
                "Work from the ones you have."
            )
        from ..services import disasm_svc

        rid = str(self._result(args).get("_id", ""))
        data = await self._bytes(args, entry, binary)
        self._decompiled += 1
        fn = await disasm_svc.analyse_function(
            "",
            int(str(known.get("addr")), 16),
            str(known.get("name") or ""),
            int(known.get("size") or 0),
            data=data,
        )
        if fn.get("error"):
            raise ToolFailure(f"Could not decompile that function: {fn['error']}")
        disasm.setdefault("functions", []).append(fn)
        await blobs.put(rid, entry)
        return fn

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
        refs = str(args.get("references") or "").lower()
        _, _, disasm = await self._disasm(args)
        done = {f.get("addr") for f in disasm.get("functions") or [] if f.get("pseudo")}
        fns = [f for f in ctx.function_index(disasm) if needle in (f.get("name") or "").lower()]
        if refs:
            fns = [
                f
                for f in fns
                if any(refs in str(x).lower() for x in (f.get("calls") or []))
                or any(refs in str(x).lower() for x in (f.get("strings") or []))
            ]
        return {
            "count": len(fns),
            "functions": [
                ctx.function_line(f, f.get("addr") in done, refs=i < 150)
                for i, f in enumerate(fns[:800])
            ],
        }

    async def _get_function(self, args: dict) -> Any:
        wanted = str(args.get("function", "")).strip().lower()
        if wanted.startswith("0x"):
            try:
                wanted = f"0x{int(wanted, 16):08x}"
            except ValueError:
                pass
        entry, binary, disasm = await self._disasm(args)

        def find(fns: list[dict]) -> dict | None:
            return next(
                (
                    f
                    for f in fns
                    if wanted in ((f.get("name") or "").lower(), (f.get("addr") or "").lower())
                ),
                None,
            )

        index = ctx.function_index(disasm)
        known = find(index)
        fn = find(disasm.get("functions") or [])
        if not fn and known:
            fn = await self._decompile(args, entry, binary, disasm, known)
        if not fn:
            raise ToolFailure("No such function. Use list_functions to find the exact name.")
        ops = fn.get("ops") or []
        out = {
            "name": fn.get("name"),
            "addr": fn.get("addr"),
            "size": fn.get("size"),
            "pseudo": ctx.clip_text(fn.get("pseudo") or "(not decompiled)", 20_000),
            "disassembly": [f"{o.get('addr')}  {o.get('op')}" for o in ops[:250]],
            "instruction_count": len(ops),
        }
        if known and "calls" in known:
            name = str(known.get("name") or "")
            short = name.split(".", 1)[-1] if name.startswith("sym.") else name
            out["calls"] = known.get("calls") or []
            out["called_by"] = [
                f"{f.get('addr')} {f.get('name')}"
                for f in index
                if f is not known and (name in (f.get("calls") or []) or short in f["calls"])
            ][:40]
            out["strings"] = known.get("strings") or []
        return out

    async def _bytes(self, args: dict, entry: dict, binary: dict) -> bytes:
        """The binary a tool call names: the whole file when it was kept, else
        what its hex dump holds. When the disassembly was made from the restored
        form of a UPX-packed file, that restored form is what the tools read, so
        addresses and offsets match the code the agent is looking at."""
        import asyncio

        from ..services import deobf_svc, disasm_svc

        rid = str(self._result(args).get("_id", ""))
        where = (rid, str(entry.get("path", "")), str(args.get("sub_path") or ""))
        if where in self._unpacked:
            return self._unpacked[where]
        data = (await blobs.get_raw(rid, where[1]) if binary is entry else None) or b""
        data = data or disasm_svc._hex_dump_to_bytes(binary.get("hex_dump") or "")
        if not data:
            raise ToolFailure("The bytes of this file were not kept.")
        if (binary.get("disasm") or {}).get("unpacked"):
            restored = await asyncio.to_thread(deobf_svc.unpack_upx, data, disasm_svc._TMP_DIR)
            if restored:
                self._unpacked[where] = data = restored
        return data

    async def _slice(self, args: dict, default: int = 256, most: int = 4096) -> bytes:
        from ..services import disasm_svc

        entry = await self._entry(args)
        binary = ctx.find_binary(entry, args.get("sub_path")) or entry
        data = await self._bytes(args, entry, binary)
        try:
            length = max(1, min(int(args.get("length") or default), most))
            if args.get("address"):
                out = await disasm_svc.read_bytes(data, int(str(args["address"]), 16), length)
                if not out:
                    raise ToolFailure("Nothing is mapped at that address.")
                return out
            start = int(str(args.get("offset") or "0"), 0)
        except ValueError as exc:
            raise ToolFailure("address and offset must be numbers such as 0x4010a0.") from exc
        if not 0 <= start < len(data):
            raise ToolFailure(f"offset is outside the file ({len(data)} bytes).")
        return data[start : start + length]

    async def _find_hidden_strings(self, args: dict) -> Any:
        import asyncio

        from ..services import deobf_svc

        entry = await self._entry(args)
        binary = ctx.find_binary(entry, args.get("sub_path")) or entry
        if binary.get("hidden") and not args.get("known_text"):
            return binary["hidden"]
        data = await self._bytes(args, entry, binary)
        strings = (
            list(entry.get("strings_ascii") or [])
            + list(entry.get("strings_utf16") or [])
            + list(binary.get("strings") or [])
        )
        functions = (binary.get("disasm") or {}).get("functions") or []
        if (binary.get("disasm") or {}).get("unpacked"):
            strings = deobf_svc.plain_strings(data)  # the packed file's strings are noise
        known = str(args.get("known_text") or "").encode("latin-1", errors="replace")
        if known:
            if len(known) < 5:
                raise ToolFailure("known_text must be at least 5 characters.")
            keys = await asyncio.to_thread(deobf_svc.find_xor_key, data, known)
            return {"known_text": args["known_text"], "xor_keys": keys}
        found = await asyncio.to_thread(deobf_svc.find_hidden, data, strings, functions)
        binary["hidden"] = found  # kept with the file's analysis, computed once
        await blobs.put(str(self._result(args).get("_id", "")), entry)
        return found

    async def _read_bytes(self, args: dict) -> Any:
        from ..services import deobf_svc

        return deobf_svc.describe(await self._slice(args))

    async def _decode_bytes(self, args: dict) -> Any:
        from ..services import deobf_svc

        steps = args.get("steps")
        if not isinstance(steps, list) or not steps:
            raise ToolFailure("steps must be a non-empty list of operations.")
        if args.get("text") is not None:
            data = str(args["text"]).encode("latin-1", errors="replace")
        else:
            data = await self._slice(args, most=262144)
        try:
            return deobf_svc.decode(data, steps)
        except (ValueError, TypeError) as exc:
            raise ToolFailure(str(exc)) from exc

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
        if (binary.get("disasm") or {}).get("unpacked"):
            from ..services import deobf_svc

            strings += deobf_svc.plain_strings(await self._bytes(args, entry, binary))
        needle = str(args.get("contains", "")).lower()
        hits = [s for s in strings if needle in str(s).lower()]
        return {"match_count": len(hits), "matches": ctx.compact(hits, 400, 200)}

    async def _get_java_class(self, args: dict) -> Any:
        entry = await self._entry(args)
        jadx = (entry.get("apk") or {}).get("jadx") or entry.get("jadx") or {}
        classes = jadx.get("classes") or []
        wanted = str(args.get("class_path", ""))
        cls = next((c for c in classes if c.get("path") == wanted), None)
        if not cls:
            raise ToolFailure("No such class. Use the paths listed in java_classes.")
        return ctx.clip_text(cls.get("source") or "", 30_000)

    async def _get_office_macro(self, args: dict) -> Any:
        entry = await self._entry(args)
        macros = (entry.get("office") or {}).get("macros") or []
        wanted = str(args.get("macro_name", ""))
        macro = next((m for m in macros if m.get("name") == wanted), None)
        if not macro:
            raise ToolFailure("No such macro. Use the names listed in office.macros.")
        return ctx.clip_text(macro.get("source") or "", 30_000)

    async def _get_deobfuscated_js(self, args: dict) -> Any:
        entry = await self._entry(args)
        js = entry.get("jsdeobf") or {}
        if js.get("status") != "ok":
            raise ToolFailure("This script was not deobfuscated (the JS view of the file does it).")
        wanted = str(args.get("module_path") or "")
        if wanted:
            mod = next((m for m in js.get("modules") or [] if m.get("path") == wanted), None)
            if not mod:
                raise ToolFailure("No such module. Use the paths listed in javascript.modules.")
            return ctx.clip_text(mod.get("source") or "", 30_000)
        return ctx.clip_text(js.get("source") or "", 30_000)

    async def _get_python_module(self, args: dict) -> Any:
        entry = await self._entry(args)
        modules = (entry.get("python") or {}).get("modules") or []
        wanted = str(args.get("module_path", ""))
        mod = next((m for m in modules if m.get("path") == wanted), None)
        if not mod:
            raise ToolFailure("No such module. Use the paths listed in python_modules.")
        note = ""
        if mod.get("bytecode"):
            note = "# bytecode listing: this module could not be decompiled\n"
        elif mod.get("partial"):
            note = "# decompilation is incomplete: some blocks are missing or wrong\n"
        return note + ctx.clip_text(mod.get("source") or "", 30_000)

    async def _run_file_tool(self, args: dict) -> Any:
        from fastapi import HTTPException

        from ..routes import extraction

        tool = str(args.get("tool") or "")
        if tool not in _TOOL_KEYS:
            raise ToolFailure(f"Unknown tool. Choose one of: {', '.join(_TOOL_KEYS)}.")
        if self._owner is None:
            raise ToolFailure("Starting an analysis is not allowed in this run.")
        result = self._result(args)
        entry = await self._entry(args)
        stored = {"go": "go", "java": "jadx", "dotnet": "dotnet", "python": "python"}
        stored.update({"office": "office", "javascript": "jsdeobf", "extract": "installer"})
        if (entry.get(stored[tool]) or {}).get("status") == "ok":
            raise ToolFailure("This tool already ran on the file: its result is in the evidence.")
        if self._tool_runs >= _MAX_TOOL_RUNS:
            raise ToolFailure(
                f"{_MAX_TOOL_RUNS} tools were already started in this run. Work from their results."
            )
        self._tool_runs += 1
        rid, path = str(result.get("_id", "")), str(entry.get("path", ""))
        try:
            out = await extraction.run_file_tool(tool, self._owner, result, rid, path)
        except HTTPException as exc:
            raise ToolFailure(f"{tool}: {exc.detail}") from exc
        if out.get("status") != "ok":
            raise ToolFailure(f"{tool}: {out.get('error') or out.get('status') or 'no result'}")
        digest = ctx.file_digest(await self._entry(args), None, 24_000)
        summary = {key: digest[key] for key in _TOOL_KEYS[tool] if key in digest}
        added = [e.get("path") for e in out.get("efa") or [] if e.get("embedded_in") == path]
        if added:
            summary["embedded_files_added"] = added[:20]
        return {"tool": tool, "status": "ok", **summary}

    async def _search_go_symbols(self, args: dict) -> Any:
        from ..services import go_svc

        entry = await self._entry(args)
        go = entry.get("go") or {}
        if go.get("status") != "ok":
            raise ToolFailure(
                "No Go symbols for this file (the GO view of the file recovers them)."
            )
        query = str(args.get("query") or "").strip()
        if len(query) < 2:
            raise ToolFailure("Give at least two characters to search for.")
        found = go_svc.search(go, query[:120], 60)
        for item in found["types"]:
            item["definition"] = ctx.clip_text(item.get("definition") or "", 800)
        return found

    async def _get_dotnet_class(self, args: dict) -> Any:
        entry = await self._entry(args)
        classes = (entry.get("dotnet") or {}).get("classes") or []
        wanted = str(args.get("class_path", ""))
        cls = next((c for c in classes if c.get("path") == wanted), None)
        if not cls:
            raise ToolFailure("No such file. Use the paths listed in dotnet_classes.")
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
