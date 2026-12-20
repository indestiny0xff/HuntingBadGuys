"""Deterministic evidence digests.

Stored results can weigh tens of megabytes (hex dumps, disassembly, CT logs),
so an agent never receives a raw result. These helpers reduce what the platform
collected to a compact, bounded summary, say what was left out, and compute the
cross-result pivots (shared IPs, name servers, certificates, file hashes, ...)
with plain program logic so the model starts from facts rather than guesses.
Anything trimmed here stays reachable through the read-only tools in
``tools.py``.
"""

from __future__ import annotations

import json
from collections import defaultdict
from typing import Any

# Keys that are never useful as prose and are large enough to drown the rest.
_HEAVY = frozenset(
    {"hex_dump", "screenshot", "raw", "minhash", "minhash_bands", "ops", "source", "bytes"}
)
_ENTRY_NAMES = ("main", "entry", "start", "winmain", "dllmain", "jni_onload")


def compact(obj: Any, max_str: int = 400, max_list: int = 25) -> Any:
    """Recursively bound an object: clip long strings and lists (saying how much
    was dropped), drop heavy keys and empty values."""
    if isinstance(obj, str):
        if len(obj) > max_str:
            return f"{obj[:max_str]}... [+{len(obj) - max_str} chars]"
        return obj
    if isinstance(obj, list):
        out = [compact(x, max_str, max_list) for x in obj[:max_list]]
        if len(obj) > max_list:
            out.append(f"... [+{len(obj) - max_list} more]")
        return out
    if isinstance(obj, dict):
        out_d: dict[str, Any] = {}
        for k, v in obj.items():
            if k in _HEAVY or v is None or v == "" or v == [] or v == {}:
                continue
            out_d[k] = compact(v, max_str, max_list)
        return out_d
    return obj


def to_json(obj: Any) -> str:
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), default=str)


def clip_text(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return f"{text[:limit]}\n... [truncated, {len(text) - limit} more characters]"


# ── Files ─────────────────────────────────────────────────────────────────────


def find_binary(entry: dict, sub_path: str | None = None) -> dict | None:
    """The dict that carries ``hex_dump`` / ``disasm`` for an analysed file: the
    entry itself, a native library inside an APK, or the main binary of an IPA."""
    if entry.get("file_type") == "apk":
        libs = (entry.get("apk") or {}).get("so_files") or []
        if sub_path:
            return next((s for s in libs if s.get("path") == sub_path), None)
        return None
    if entry.get("file_type") == "ipa":
        return (entry.get("ipa") or {}).get("main_binary")
    return entry


def _die_detections(entry: dict) -> list[str]:
    out = []
    for block in entry.get("die") or []:
        for v in block.get("values") or []:
            if v.get("name"):
                out.append(
                    " ".join(str(x) for x in (v.get("type"), v.get("name"), v.get("version")) if x)
                )
    return out


def _python_quality(module: dict) -> str:
    if module.get("bytecode"):
        return "bytecode only"
    return "partial source" if module.get("partial") else "source"


def _office_summary(office: dict | None) -> dict | None:
    """What the document tools found, without the macro sources."""
    if not office or office.get("status") != "ok":
        return None
    risky = [
        f"{i.get('name')}: {i.get('value')}"
        for i in office.get("indicators") or []
        if str(i.get("risk", "")).lower() in ("high", "medium", "warning")
    ]
    return {
        "risk_indicators": risky or None,
        "macros": [m.get("name") for m in office.get("macros") or []][:60] or None,
        "auto_run": [a.get("keyword") for a in office.get("auto_exec") or []][:20] or None,
        "suspicious_keywords": compact(
            [f"{s.get('keyword')}: {s.get('description')}" for s in office.get("suspicious") or []],
            40,
            200,
        )
        or None,
        "macro_iocs": compact([i.get("keyword") for i in office.get("iocs") or []], 40, 300)
        or None,
        "decoded_strings": compact(
            [d.get("keyword") for d in office.get("decoded_strings") or []], 30, 300
        )
        or None,
        "external_links": compact(office.get("external_links") or [], 20, 300) or None,
        "dde": compact(office.get("dde") or [], 10, 300) or None,
        "embedded_objects": [
            o.get("entry_path") or o.get("name") or o.get("kind")
            for o in office.get("objects") or []
        ][:20]
        or None,
        "vba_stomping": office.get("vba_stomping") or None,
    }


def _installer_summary(installer: dict | None) -> dict | None:
    """What unpacking an installer or an archive found."""
    if not installer or installer.get("status") != "ok":
        return None
    files = installer.get("files") or []
    return {
        "kind": installer.get("label") or installer.get("kind"),
        "unpacked_with": installer.get("tool"),
        "total_files": installer.get("total_files"),
        "analysed_files": compact([f["entry_path"] for f in files if f.get("entry_path")], 40, 300),
        "other_files": compact(
            [f"{f.get('name')} ({f.get('size')} bytes)" for f in files if not f.get("entry_path")],
            80,
            200,
        ),
        "note": "each analysed file is a file of the result: read it with get_file_analysis "
        "and its path",
    }


def _js_summary(js: dict | None) -> dict | None:
    if not js or js.get("status") != "ok":
        return None
    return {
        "deobfuscated": bool(js.get("changed")),
        "steps": [s.get("name") for s in js.get("steps") or [] if s.get("changed")],
        "bundle": js.get("bundle"),
        "modules": compact([m.get("path") for m in js.get("modules") or []], 80, 200) or None,
        "indicators_found_after_cleaning": js.get("new_indicators") or None,
        "lines": js.get("lines"),
    }


def _python_summary(python: dict | None) -> dict | None:
    """What unpacking a PyInstaller program found, without the sources."""
    if not python or python.get("status") != "ok":
        return None
    return {
        "kind": python.get("kind"),
        "python_version": python.get("python_version"),
        "entry_points": python.get("entry_points"),
        "protections": python.get("protections") or None,
        "encrypted_archive": python.get("encrypted") or None,
        "decompiled_modules": len(python.get("modules") or []),
        "bundled_libraries": compact(
            sorted(
                {str(n).split("/")[0].removesuffix(".pyc") for n in python.get("libraries") or []}
            ),
            80,
            60,
        ),
        "other_files": compact([f.get("path") for f in python.get("files") or []], 60, 120),
    }


def _go_summary(go: dict | None) -> dict | None:
    """What GoReSym recovered from a Go program, without the long lists."""
    if not go or go.get("status") != "ok":
        return None
    symbols = go.get("go_symbols") or {}
    own = [f.get("name") for f in symbols.get("functions") or [] if f.get("group") == "main"]
    return {
        "go_version": go.get("go_version"),
        "os_arch": f"{go.get('os') or '?'}/{go.get('arch') or '?'}",
        "module": go.get("module") or None,
        "main_version": go.get("main_version") or None,
        "build_settings": compact(
            [f"{s.get('key')}={s.get('value')}" for s in go.get("build_settings") or []], 30, 200
        ),
        "dependencies": compact(
            [f"{d.get('path')} {d.get('version')}".strip() for d in go.get("dependencies") or []],
            120,
            160,
        ),
        "packages": compact(
            [
                f"{p.get('name')} [{p.get('group')}, {p.get('functions')} functions]"
                for p in go.get("packages") or []
            ],
            120,
            200,
        ),
        "standard_library_used": compact(
            [p.get("name") for p in go.get("std_packages") or []], 150, 80
        ),
        "own_functions": compact(own, 150, 200) if own else None,
        "counts": {
            "functions": go.get("function_count"),
            "own_functions": go.get("main_function_count"),
            "types": go.get("type_count"),
            "strings": go.get("string_count"),
        },
        "names_look_obfuscated": bool(go.get("names_look_obfuscated")) or None,
    }


def _dotnet_summary(dotnet: dict | None) -> dict | None:
    """What the .NET tools reported, without the sources."""
    if not dotnet or dotnet.get("status") != "ok":
        return None
    return {
        "assembly": dotnet.get("assembly"),
        "target_framework": dotnet.get("target_framework"),
        "obfuscator": dotnet.get("obfuscator") or None,
        "deobfuscated_with": dotnet.get("deobfuscator") or None,
        "deobfuscation_notes": compact(dotnet.get("deobfuscation_notes") or [], 20, 200),
        "static_only": "strings only the sample's own code can decrypt stay encrypted",
        "decompiled_files": dotnet.get("total_classes"),
        "references": compact(dotnet.get("references") or [], 60, 120),
        "resources": compact(dotnet.get("resources") or [], 40, 160),
    }


def _disasm_summary(disasm: dict | None) -> dict | None:
    if not disasm:
        return None
    if disasm.get("error"):
        return {"error": disasm["error"]}
    fns = disasm.get("functions") or []
    return {
        "arch": disasm.get("arch"),
        "bits": disasm.get("bits"),
        "entry": disasm.get("entry"),
        "unpacked": disasm.get("unpacked"),
        "function_count": disasm.get("function_total") or len(fns),
        "decompiled_count": sum(1 for f in fns if f.get("pseudo")),
    }


def file_brief(entry: dict) -> dict:
    """One analysed file in a few lines (used inside result and case digests)."""
    out: dict[str, Any] = {
        "path": entry.get("path"),
        "file_type": entry.get("file_type"),
        "magic": entry.get("magic"),
        "entropy": entry.get("entropy"),
        "entropy_label": entry.get("entropy_label"),
        "size": entry.get("size_fetched"),
        "error": entry.get("error"),
        "language": entry.get("language"),
        "pe": entry.get("pe"),
        "elf": entry.get("elf"),
        "artifacts": compact(entry.get("artifacts") or {}, 160, 10),
        "detections": _die_detections(entry),
        # A result carries a summary of each file (see app/blobs.py); the full
        # entry, when given, is summarised here.
        "disassembly": _disasm_summary(entry.get("disasm")) or entry.get("disasm_summary"),
        "string_count": entry.get("string_count")
        or len(entry.get("strings_ascii") or []) + len(entry.get("strings_utf16") or []),
    }
    if entry.get("apk"):
        apk = entry["apk"]
        out["apk"] = {
            "manifest": compact(apk.get("manifest") or {}, 200, 40),
            "native_libs": [s.get("path") for s in apk.get("so_files") or []],
            "decompiled_classes": (apk.get("jadx") or {}).get("total_classes"),
        }
    if entry.get("is_office"):
        out["office"] = _office_summary(entry.get("office") or {}) or {
            "note": "Office or RTF document, not analysed yet (run_file_tool 'office', or the DOC view of the file, does it)"
        }
    if entry.get("script_kind"):
        out["javascript"] = _js_summary(entry.get("jsdeobf") or {}) or {
            "note": "script, not deobfuscated yet (run_file_tool 'javascript', or the JS view of the file, does it)"
        }
    if entry.get("is_pyinstaller") or entry.get("is_pyc") or entry.get("python"):
        out["python"] = _python_summary(entry.get("python") or {}) or {
            "note": "Python bytecode (PyInstaller program or .pyc), not unpacked yet "
            "(run_file_tool 'python', or the Python view of the file, does it)"
        }
    if entry.get("unpacked"):
        unpacked = entry["unpacked"]
        out["unpacked"] = (
            f"{unpacked.get('packer')} packed file, restored before analysis: everything here "
            f"is the unpacked program (packed original sha256 {unpacked.get('packed_sha256')})"
        )
    elif entry.get("packed"):
        out["packed"] = entry["packed"].get("note")
    if entry.get("is_installer") or entry.get("installer"):
        out["installer"] = _installer_summary(entry.get("installer") or {}) or {
            "note": f"{entry.get('is_installer')} package, not unpacked yet "
            "(run_file_tool 'extract', or the Unpack view of the file, does it)"
        }
    if entry.get("file_type") == "jar" and not (entry.get("jadx") or {}).get("classes"):
        out["java"] = {
            "note": "Java archive or class file, not decompiled yet "
            "(run_file_tool 'java', or the JADX view of the file, does it)"
        }
    if entry.get("is_go") or entry.get("go"):
        out["go"] = _go_summary(entry.get("go") or {}) or {
            "note": "Go program, symbols not recovered yet (run_file_tool 'go', or the GO view of the file, does it)"
        }
    if entry.get("is_dotnet"):
        out["dotnet"] = _dotnet_summary(entry.get("dotnet") or {}) or {
            "note": "managed .NET file, not decompiled yet (run_file_tool 'dotnet', or the .NET view of the file, does it)"
        }
    if entry.get("ipa"):
        ipa = entry["ipa"]
        out["ipa"] = compact({k: v for k, v in ipa.items() if k != "main_binary"}, 200, 30)
        if ipa.get("main_binary"):
            out["ipa"]["main_binary"] = compact(
                {k: v for k, v in ipa["main_binary"].items() if k != "disasm"}, 200, 30
            )
    return compact(out, 400, 40)


def function_line(f: dict, decompiled: bool, refs: bool = True) -> str:
    """One function of the index: address, name, size, and when known what it
    calls and which strings it uses."""
    line = (
        f"{f.get('addr')} {f.get('name')} ({f.get('size')}b{', decompiled' if decompiled else ''})"
    )
    if f.get("decoder"):
        line += f" [called from {f.get('callers')} places, looping: possible decoder]"
    if refs and f.get("calls"):
        line += " calls: " + ", ".join(str(c) for c in f["calls"][:8])
    if refs and f.get("strings"):
        line += " strings: " + " | ".join(repr(str(s)[:60]) for s in f["strings"][:4])
    return line


def function_index(disasm: dict) -> list[dict]:
    """Every known function of a disassembly, most relevant first. Older stored
    disassemblies have no index: their analysed functions stand in for it."""
    return disasm.get("index") or disasm.get("functions") or []


def _pick_functions(fns: list[dict], budget: int, ranked: bool = False) -> list[dict]:
    """Decompiled functions worth reading first: entry points, then the most
    relevant (the stored order, when the disassembler ranked them) or the largest."""
    with_code = [f for f in fns if f.get("pseudo")]
    entry = [f for f in with_code if any(n in (f.get("name") or "").lower() for n in _ENTRY_NAMES)]
    rest = [f for f in with_code if f not in entry]
    if not ranked:
        rest.sort(key=lambda f: f.get("size") or 0, reverse=True)
    picked, used = [], 0
    for f in entry + rest:
        code = clip_text(f["pseudo"], 6000)
        if used + len(code) > budget:
            break
        picked.append(
            {"name": f.get("name"), "addr": f.get("addr"), "size": f.get("size"), "pseudo": code}
        )
        used += len(code)
    return picked


def file_digest(entry: dict, sub_path: str | None, budget: int) -> dict:
    """Everything the reverser gets up front for one file."""
    out = file_brief(entry)
    strings = list(entry.get("strings_ascii") or []) + list(entry.get("strings_utf16") or [])
    binary = find_binary(entry, sub_path)
    if binary is not None and binary is not entry:
        out["selected_binary"] = compact(
            {k: v for k, v in binary.items() if k not in ("disasm", "strings")}, 200, 30
        )
        strings = list(binary.get("strings") or strings)
    if entry.get("content") is not None:
        out["content"] = clip_text(str(entry["content"]), min(60_000, budget // 2))
    elif entry.get("text_preview"):
        out["text_preview"] = clip_text(str(entry["text_preview"]), 20_000)
    if strings:
        out["strings_sample"] = compact(strings, 200, 250)
    disasm = (binary or {}).get("disasm") if binary else None
    if disasm and not disasm.get("error"):
        fns = disasm.get("functions") or []
        index = function_index(disasm)
        done = {f.get("addr") for f in fns if f.get("pseudo")}
        out["disassembly"] = _disasm_summary(disasm)
        # Most relevant first; the first ones carry their calls and strings.
        out["function_index"] = [
            function_line(f, f.get("addr") in done, refs=i < 120) for i, f in enumerate(index[:400])
        ]
        total = disasm.get("function_total") or len(index)
        if total > 400:
            out["function_index"].append(f"... [+{total - 400} more, use list_functions]")
        out["decompiled_functions"] = _pick_functions(
            fns, max(8_000, budget // 3), ranked="index" in disasm
        )
        from ..services import deobf_svc

        hidden = {
            "xor_loop_functions": deobf_svc.xor_loops(fns),
            "possible_decoders": [
                f"{f.get('addr')} {f.get('name')}" for f in index if f.get("decoder")
            ][:20],
            "stack_strings": deobf_svc.stack_strings(fns)[:40],
        }
        if any(hidden.values()):
            out["obfuscation_hints"] = hidden
    jadx = (entry.get("apk") or {}).get("jadx") or entry.get("jadx") or {}
    if jadx.get("classes"):
        out["java_classes"] = compact([c.get("path") for c in jadx["classes"]], 200, 300)
    python = entry.get("python") or {}
    if python.get("modules"):
        out["python"] = _python_summary(python)
        out["python_modules"] = compact(
            [
                f"{m.get('path')} [{m.get('group')}, {_python_quality(m)}]"
                for m in python["modules"]
            ],
            120,
            200,
        )
    if (entry.get("go") or {}).get("status") == "ok":
        out["go"] = _go_summary(entry["go"])
    dotnet = entry.get("dotnet") or {}
    if dotnet.get("classes"):
        out["dotnet"] = _dotnet_summary(dotnet)
        out["dotnet_classes"] = compact([c.get("path") for c in dotnet["classes"]], 200, 300)
    return out


# ── Results ───────────────────────────────────────────────────────────────────


def _chain(chain: list[dict]) -> list[dict]:
    out = []
    for hop in chain or []:
        headers = {k.lower(): v for k, v in (hop.get("response_headers") or {}).items()}
        tls = hop.get("tls") or {}
        out.append(
            compact(
                {
                    "url": hop.get("url"),
                    "status": hop.get("status_code"),
                    "server": headers.get("server"),
                    "location": headers.get("location"),
                    "tls_subject": (tls.get("subject") or {}).get("commonName"),
                    "tls_issuer": (tls.get("issuer") or {}).get("organizationName"),
                    "tls_not_before": tls.get("not_before"),
                    "tls_not_after": tls.get("not_after"),
                },
                300,
            )
        )
    return out


def _files(result: dict) -> dict:
    files = list(result.get("root_files") or []) + list(result.get("crawled_files") or [])
    found = [f for f in files if f.get("status_code") == 200]
    return {
        "found": [
            compact(
                {
                    "path": f.get("path"),
                    "type": f.get("content_type"),
                    "size": f.get("size"),
                    "sha1": f.get("sha1"),
                },
                200,
            )
            for f in found[:40]
        ],
        "found_count": len(found),
        "probed_count": len(files),
    }


def _certs(certs: list[dict]) -> dict:
    issuers: dict[str, int] = defaultdict(int)
    names: set[str] = set()
    dates = []
    for c in certs or []:
        if c.get("issuer"):
            issuers[str(c["issuer"])[:120]] += 1
        if c.get("common_name"):
            names.add(str(c["common_name"]))
        names.update(str(s) for s in (c.get("san") or [])[:20])
        if c.get("not_before"):
            dates.append(str(c["not_before"]))
    return {
        "count": len(certs or []),
        "issuers": dict(sorted(issuers.items(), key=lambda kv: -kv[1])[:8]),
        "names": compact(sorted(names), 120, 40),
        "first_seen": min(dates) if dates else None,
        "last_seen": max(dates) if dates else None,
    }


def _hig(hig: dict) -> dict:
    return compact(
        {
            "state": hig.get("state"),
            "hostnames": hig.get("hostnames"),
            "os": [m.get("name") for m in (hig.get("os_matches") or [])[:3]],
            "ports": [
                {
                    "port": p.get("port"),
                    "state": p.get("state"),
                    "service": p.get("service"),
                    "product": " ".join(str(x) for x in (p.get("product"), p.get("version")) if x),
                    "scripts": {s.get("id"): s.get("output") for s in (p.get("scripts") or [])[:6]},
                }
                for p in hig.get("ports") or []
            ],
            "error": hig.get("error"),
        },
        300,
        60,
    )


def result_digest(result: dict, brief: bool = False) -> dict:
    """One scan result. ``brief`` keeps only what is needed to compare results
    inside a large case."""
    out: dict[str, Any] = {
        "id": result.get("_id"),
        "target": result.get("target"),
        "kind": result.get("kind"),
        "scanned_at": result.get("scanned_at"),
        "scanned_through_tor": result.get("via_tor") or None,
        "errors": result.get("errors"),
    }
    if result.get("kind") == "ip":
        bgp = result.get("bgp") or {}
        out.update(
            {
                "resolved_from": result.get("resolved_from"),
                "geo": result.get("geo"),
                "asn": bgp.get("asn"),
                "prefix": {k: v for k, v in (bgp.get("prefix") or {}).items() if k != "asns"},
                "reverse_dns": compact(bgp.get("he_dns_records") or [], 120, 6 if brief else 20),
                "host_probe": _hig(result["hig"]) if result.get("hig") else None,
            }
        )
        return compact(out, 400, 60)

    dns = result.get("dns") or {}
    whois = {k: v for k, v in (result.get("whois") or {}).items() if k != "raw"}
    headers = {k.lower(): v for k, v in (result.get("final_headers") or {}).items()}
    out.update(
        {
            "final_status": result.get("final_status"),
            "final_url": result.get("final_url"),
            "headers_hash": result.get("headers_hash"),
            "screenshot_phash": result.get("screenshot_phash"),
            "dns": compact(dns, 200, 8 if brief else 20),
            "whois": compact(whois, 200, 6),
            "geo": [
                {"ip": g.get("ip"), "country": g.get("country_iso"), "city": g.get("city")}
                for g in (result.get("geo_ips") or [])[:10]
            ],
            "certificates": _certs(result.get("certs") or []),
            "files": _files(result),
        }
    )
    if brief:
        out["server"] = headers.get("server")
        out["redirects"] = [h.get("url") for h in (result.get("chain") or [])][:6]
        out["ioc_categories"] = {k: len(v) for k, v in (result.get("efi") or {}).items()}
        out["analysed_files"] = [
            {"path": e.get("path"), "file_type": e.get("file_type"), "entropy": e.get("entropy")}
            for e in (result.get("efa") or [])[:15]
        ]
        out["files"]["found"] = out["files"]["found"][:12]
        return compact(out, 200, 15)
    out.update(
        {
            "response_headers": compact(headers, 300, 40),
            "http_chain": _chain(result.get("chain") or []),
            "extracted_indicators": compact(result.get("efi") or {}, 200, 25),
            "analysed_files": [file_brief(e) for e in (result.get("efa") or [])[:25]],
            "network_capture": compact(result.get("nt") or {}, 300, 20),
        }
    )
    return compact(out, 600, 60)


def sections_present(result: dict) -> list[str]:
    names = (
        "dns", "whois", "chain", "final_headers", "root_files", "crawled_files", "certs",
        "geo_ips", "geo", "bgp", "hig", "efi", "efa", "nt", "errors",
    )  # fmt: skip
    return [n for n in names if result.get(n)]


# ── Cross-result pivots ───────────────────────────────────────────────────────


def pivots(results: list[dict]) -> dict[str, dict[str, list[str]]]:
    """Attributes shared by two or more results of a case, computed without the
    model: this is the backbone of any infrastructure clustering."""
    buckets: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))

    def add(kind: str, value: Any, target: str) -> None:
        if value:
            buckets[kind][str(value).strip().lower()[:200]].add(target)

    for r in results:
        t = r.get("target") or ""
        dns = r.get("dns") or {}
        for ip in dns.get("A") or []:
            add("ip", ip, t)
        for ns in dns.get("NS") or []:
            add("nameserver", ns, t)
        for mx in dns.get("MX") or []:
            add("mail_exchanger", mx.get("exchange") if isinstance(mx, dict) else mx, t)
        whois = r.get("whois") or {}
        add("registrar", whois.get("registrar"), t)
        for email in whois.get("emails") or []:
            add("whois_email", email, t)
        add("headers_hash", r.get("headers_hash"), t)
        add("screenshot_phash", r.get("screenshot_phash"), t)
        add("server_header", (r.get("final_headers") or {}).get("server"), t)
        for f in list(r.get("root_files") or []) + list(r.get("crawled_files") or []):
            if f.get("status_code") == 200 and (f.get("size") or 0) > 0:
                add("file_sha1", f.get("sha1"), t)
        for c in (r.get("certs") or [])[:200]:
            add("cert_issuer", c.get("issuer"), t)
        asn = ((r.get("bgp") or {}).get("asn") or {}).get("asn")
        add("asn", asn, t)
        add("prefix", ((r.get("bgp") or {}).get("prefix") or {}).get("prefix"), t)
        for g in r.get("geo_ips") or []:
            add("country", g.get("country_iso"), t)
        add("country", (r.get("geo") or {}).get("country_iso"), t)
        for cat, values in (r.get("efi") or {}).items():
            for v in (values or [])[:50]:
                add(f"indicator:{cat}", v, t)

    out: dict[str, dict[str, list[str]]] = {}
    for kind, values in buckets.items():
        shared = {v: sorted(ts) for v, ts in values.items() if len(ts) > 1}
        if shared:
            top = sorted(shared.items(), key=lambda kv: -len(kv[1]))[:20]
            out[kind] = {v: compact(ts, 120, 15) for v, ts in top}
    return out


def case_digest(case: dict | None, results: list[dict], budget: int) -> dict:
    """A whole case: metadata, analyst notes, computed pivots and every result,
    switching to brief result digests when the full ones would not fit."""
    results = sorted(results, key=lambda r: r.get("scanned_at") or "")
    out: dict[str, Any] = {
        "case": compact(
            {
                "name": (case or {}).get("name"),
                "description": (case or {}).get("description"),
                "created_at": (case or {}).get("created_at"),
            }
        ),
        "result_count": len(results),
        "shared_attributes": pivots(results),
    }
    notes = ((case or {}).get("notes_md") or "").strip()
    if notes:
        out["analyst_notes_markdown"] = clip_text(notes, 12_000)
    used = len(to_json(out))
    full = [result_digest(r) for r in results]
    if used + len(to_json(full)) <= budget:
        out["results"] = full
        return out
    brief = [result_digest(r, brief=True) for r in results]
    kept: list[dict] = []
    for item in brief:
        size = len(to_json(item))
        if used + size > budget:
            break
        kept.append(item)
        used += size
    out["results"] = kept
    out["note"] = (
        "Results are abridged to fit. Use get_result_section for the full detail of any result."
    )
    if len(kept) < len(brief):
        out["omitted_results"] = [
            {"id": r.get("_id"), "target": r.get("target"), "kind": r.get("kind")}
            for r in results[len(kept) :]
        ][:300]
    return out


def graph_digest(graph: dict, budget: int) -> dict:
    """The case relationship graph as text: node counts, hubs and the edge list."""
    nodes = {n["id"]: n for n in graph.get("nodes") or []}
    edges = graph.get("edges") or []
    degree: dict[str, int] = defaultdict(int)
    by_group: dict[str, int] = defaultdict(int)
    for n in nodes.values():
        by_group[n.get("group", "?")] += 1
    for e in edges:
        degree[e["from"]] += 1
        degree[e["to"]] += 1

    def label(nid: str) -> str:
        n = nodes.get(nid) or {}
        return f"{n.get('group', '?')}:{n.get('label', nid)}"

    hubs = sorted(degree.items(), key=lambda kv: -kv[1])[:25]
    lines, used = [], 0
    # Edges between two non-leaf nodes carry the structure: list those first.
    ordered = sorted(edges, key=lambda e: -(min(degree[e["from"]], degree[e["to"]])))
    for e in ordered:
        line = f"{label(e['from'])} -[{e.get('label', '')}]-> {label(e['to'])}"
        if used + len(line) > budget:
            break
        lines.append(line)
        used += len(line) + 1
    out: dict[str, Any] = {
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes_by_type": dict(by_group),
        "most_connected": [{"node": label(nid), "links": d} for nid, d in hubs],
        "edges": lines,
    }
    if len(lines) < len(edges):
        out["note"] = f"{len(edges) - len(lines)} lower-degree edges omitted to fit."
    return out
