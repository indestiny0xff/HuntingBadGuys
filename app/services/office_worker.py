"""Office document parsing, run as its own short-lived process.

``python -I office_worker.py <document> <out-dir> [password]`` prints one JSON
object. It imports nothing from the application: only oletools, which reads
the file's structures. No macro is run, no link is followed. Embedded objects
are written to <out-dir> as obj_<n>.bin for the caller to analyse.
"""

from __future__ import annotations

import json
import logging
import os
import sys

MAX_MACROS = 60
MAX_SOURCE = 200_000  # characters kept per macro module
MAX_OBJECTS = 12
MAX_OBJECT_BYTES = 30 * 1024 * 1024
MAX_ITEMS = 200


def _text(value, limit=400) -> str:
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    return str(value if value is not None else "")[:limit]


def _indicators(path: str) -> list[dict]:
    from oletools import oleid

    out = []
    for ind in oleid.OleID(filename=path).check():
        if ind.hide_if_false and not ind.value:
            continue
        risk = getattr(ind.risk, "value", ind.risk)
        out.append(
            {
                "id": _text(ind.id, 60),
                "name": _text(ind.name, 80),
                "value": _text(ind.value, 200),
                "risk": _text(risk, 20),
                "description": _text(ind.description, 400),
            }
        )
    return out


def _macros(path: str, result: dict) -> None:
    from oletools import olevba

    parser = olevba.VBA_Parser(path, relaxed=True)
    try:
        result["container"] = _text(parser.type, 40)
        if not parser.detect_macros():
            return
        modules = []
        for _file, stream, name, code in parser.extract_all_macros():
            code = _text(code, MAX_SOURCE + 1)
            if not code.strip():
                continue
            modules.append(
                {
                    "name": _text(os.path.basename(str(name or stream).replace("\\", "/")), 200),
                    "stream": _text(stream, 300),
                    "lines": code.count("\n") + 1,
                    "truncated": len(code) > MAX_SOURCE,
                    "source": code[:MAX_SOURCE],
                    "xlm": "xlm_macro" in _text(name).lower() or "xlm" in _text(stream).lower(),
                }
            )
            if len(modules) >= MAX_MACROS:
                result["macros_truncated"] = True
                break
        result["macros"] = modules
        findings = {"AutoExec": [], "Suspicious": [], "IOC": [], "decoded": []}
        for kind, keyword, description in parser.analyze_macros(show_decoded_strings=True) or []:
            item = {"keyword": _text(keyword, 300), "description": _text(description, 300)}
            if kind in ("AutoExec", "Suspicious", "IOC"):
                bucket = findings[kind]
            else:  # "Hex String", "Base64 String", "Dridex string", "VBA string"
                item["encoding"] = _text(kind, 40)
                bucket = findings["decoded"]
            if len(bucket) < MAX_ITEMS:
                bucket.append(item)
        result["auto_exec"] = findings["AutoExec"]
        result["suspicious"] = findings["Suspicious"]
        result["iocs"] = findings["IOC"]
        result["decoded_strings"] = findings["decoded"]
        try:
            result["vba_stomping"] = bool(parser.detect_vba_stomping())
        except Exception:
            pass
        try:
            forms = []
            for _file, stream, text in parser.extract_form_strings():
                if text and str(text).strip() and len(forms) < 60:
                    forms.append({"stream": _text(stream, 200), "text": _text(text, 1000)})
            result["form_strings"] = forms
        except Exception:
            pass
    finally:
        parser.close()


def _save(out_dir: str, objects: list, data: bytes, **info) -> None:
    if not data or len(objects) >= MAX_OBJECTS or len(data) > MAX_OBJECT_BYTES:
        if data and len(objects) < MAX_ITEMS:
            info["skipped"] = "too large or too many objects"
            info["size"] = len(data)
            objects.append({**info, "file": None})
        return
    name = f"obj_{len(objects)}.bin"
    with open(os.path.join(out_dir, name), "wb") as fh:
        fh.write(data)
    objects.append({**info, "file": name, "size": len(data)})


def _rtf(path: str, out_dir: str, result: dict) -> None:
    from oletools import rtfobj

    with open(path, "rb") as fh:
        data = fh.read()
    parser = rtfobj.RtfObjParser(data)
    parser.parse()
    objects = result.setdefault("objects", [])
    for obj in parser.objects:
        info = {
            "kind": "OLE package" if obj.is_package else "OLE object" if obj.is_ole else "raw",
            "class": _text(obj.class_name, 80),
            "name": _text(obj.filename, 200),
            "source_path": _text(obj.src_path, 300),
            "clsid": _text(obj.clsid, 60),
            "clsid_description": _text(obj.clsid_desc, 300),
        }
        payload = obj.olepkgdata if obj.is_package else obj.oledata if obj.is_ole else obj.rawdata
        _save(out_dir, objects, payload or b"", **info)


def _embedded(path: str, out_dir: str, result: dict) -> None:
    from oletools import oleobj

    objects = result.setdefault("objects", [])
    xml_parser = None
    if oleobj.is_zipfile(path):
        xml_parser = oleobj.XmlParser(path)
        links = []
        for rel_type, target in oleobj.find_external_relationships(xml_parser):
            if len(links) < MAX_ITEMS:
                links.append({"type": _text(rel_type, 60), "target": _text(target, 600)})
        result["external_links"] = links
    for ole in oleobj.find_ole(path, None, xml_parser):
        if ole is None:
            continue
        try:
            for entry in ole.listdir():
                if entry[-1] != "\x01Ole10Native":
                    continue
                try:
                    stream = ole.openstream(entry)
                    native = oleobj.OleNativeStream(stream)
                    if native.is_link:
                        continue
                    _save(
                        out_dir,
                        objects,
                        native.data or b"",
                        kind="embedded file",
                        name=_text(native.filename, 200),
                        source_path=_text(native.src_path, 300),
                    )
                except Exception:
                    continue
        finally:
            try:
                ole.close()
            except Exception:
                pass


def _dde(path: str, result: dict) -> None:
    from oletools import msodde

    text = msodde.process_file(path, msodde.FIELD_FILTER_BLACKLIST)
    links = [line.strip()[:600] for line in str(text or "").splitlines() if line.strip()]
    result["dde"] = links[:MAX_ITEMS]


def main() -> int:
    path, out_dir = sys.argv[1], sys.argv[2]
    password = sys.argv[3] if len(sys.argv) > 3 else ""
    logging.disable(logging.CRITICAL)
    result: dict = {"status": "ok", "errors": []}

    from oletools import crypto, rtfobj

    try:
        if crypto.is_encrypted(path):
            result["encrypted"] = True
            passwords = list(crypto.DEFAULT_PASSWORDS) + ([password] if password else [])
            try:
                decrypted = crypto.decrypt(path, passwords, dir=out_dir)
            except Exception as exc:
                decrypted = None
                result["errors"].append(f"decrypt: {_text(exc, 200)}")
            if not decrypted:
                result["status"] = "encrypted"
                print(json.dumps(result))
                return 0
            result["decrypted"] = True
            path = decrypted
    except Exception as exc:
        result["errors"].append(f"encryption check: {_text(exc, 200)}")

    with open(path, "rb") as fh:
        is_rtf = rtfobj.is_rtf(fh.read(16))
    result["is_rtf"] = bool(is_rtf)

    steps = [("indicators", lambda: result.__setitem__("indicators", _indicators(path)))]
    if is_rtf:
        steps.append(("rtf objects", lambda: _rtf(path, out_dir, result)))
    else:
        steps.append(("macros", lambda: _macros(path, result)))
        steps.append(("embedded objects", lambda: _embedded(path, out_dir, result)))
        steps.append(("dde", lambda: _dde(path, result)))
    for label, step in steps:
        try:
            step()
        except BaseException as exc:  # oletools calls sys.exit on some malformed files
            if isinstance(exc, KeyboardInterrupt | MemoryError):
                raise
            result["errors"].append(f"{label}: {type(exc).__name__}: {_text(exc, 200)}")
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    sys.exit(main())
