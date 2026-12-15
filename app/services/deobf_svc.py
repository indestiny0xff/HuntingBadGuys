"""Deobfuscation helpers for static analysis.

Samples hide their configuration behind simple, reversible encodings far more
often than behind real cryptography: a one-byte XOR, a short repeating key,
Base64, strings assembled byte by byte on the stack. Everything here is a pure
transformation of bytes already collected: nothing is executed and nothing
touches the network. The reverser agent uses these through its read-only tools
to recover what the sample hides, then says which key and method produced it.
"""

from __future__ import annotations

import ast
import base64
import binascii
import math
import re
import zlib
from typing import Any

_SCAN_BYTES = 8 * 1024 * 1024  # part of a file searched for encoded strings
_MAX_HITS = 120
_MAX_DECODE = 256 * 1024  # bytes one decode call works on
_MAX_STREAM = 64 * 1024  # bytes for the ciphers written in Python
_MAX_EXPR = 64 * 1024  # bytes for a per-byte formula

# Plaintext worth finding under a one-byte XOR.
_MARKERS = (
    b"http://",
    b"https://",
    b"This program",
    b"cmd.exe",
    b"powershell",
    b"User-Agent",
    b"\\Software\\",
    b"kernel32",
    b".onion",
    b"/bin/sh",
)
_PRINTABLE = re.compile(rb"[\x20-\x7e]{6,}")
_B64 = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
_MAGIC = (
    (b"MZ", "Windows executable (MZ)"),
    (b"\x7fELF", "ELF executable"),
    (b"PK\x03\x04", "ZIP archive"),
    (b"\x1f\x8b", "gzip data"),
    (b"%PDF", "PDF document"),
    (b"\xfe\xed\xfa", "Mach-O executable"),
    (b"\xcf\xfa\xed\xfe", "Mach-O executable"),
)


def entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    total = len(data)
    return round(-sum(c / total * math.log2(c / total) for c in counts if c), 3)


def describe(data: bytes) -> dict[str, Any]:
    """What a buffer looks like once decoded: text, known file type, or noise."""
    sample = data[:65536]
    printable = sum(1 for b in sample if 0x20 <= b < 0x7F or b in (9, 10, 13))
    out: dict[str, Any] = {
        "length": len(data),
        "entropy": entropy(sample),
        "printable_ratio": round(printable / len(sample), 2) if sample else 0.0,
    }
    for magic, label in _MAGIC:
        if data.startswith(magic):
            out["looks_like"] = label
            break
    strings = [m.group(0).decode("ascii") for m in _PRINTABLE.finditer(data[:_MAX_DECODE])]
    if strings:
        out["strings"] = [s[:300] for s in strings[:60]]
    wide = data[:_MAX_DECODE].decode("utf-16-le", errors="ignore")
    wide_hits = re.findall(r"[\x20-\x7e]{6,}", wide)
    if wide_hits and len(wide_hits) >= len(strings):
        out["utf16_strings"] = [s[:300] for s in wide_hits[:60]]
    out["hex"] = data[:256].hex()
    return out


# ── Decoding steps ───────────────────────────────────────────────────────────


def _key_bytes(step: dict) -> bytes:
    """A key given as hex (``key_hex``), text (``key``) or a number (``value``)."""
    if step.get("key_hex"):
        try:
            return binascii.unhexlify(re.sub(r"[^0-9a-fA-F]", "", str(step["key_hex"])))
        except binascii.Error as exc:
            raise ValueError("key_hex is not valid hexadecimal") from exc
    if step.get("key") is not None:
        return str(step["key"]).encode("latin-1", errors="replace")
    if step.get("value") is not None:
        return bytes([int(step["value"]) & 0xFF])
    return b""


def _rc4(key: bytes, data: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for n, byte in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[n] = byte ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def _rol(value: int, count: int) -> int:
    count %= 8
    return ((value << count) | (value >> (8 - count))) & 0xFF


# ── Ciphers and arithmetic ───────────────────────────────────────────────────


def _hex_arg(step: dict, name: str) -> bytes:
    value = step.get(name)
    if not value:
        return b""
    try:
        return binascii.unhexlify(re.sub(r"[^0-9a-fA-F]", "", str(value)))
    except binascii.Error as exc:
        raise ValueError(f"{name} is not valid hexadecimal") from exc


def _aes(data: bytes, key: bytes, step: dict) -> bytes:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    if len(key) not in (16, 24, 32):
        raise ValueError("aes needs a 16, 24 or 32 byte key (key_hex)")
    mode = str(step.get("mode") or "cbc").lower()
    iv = _hex_arg(step, "iv_hex")
    if mode == "ecb":
        chosen: Any = modes.ECB()
    elif mode in ("cbc", "ctr"):
        if len(iv) != 16:
            raise ValueError(f"aes {mode} needs a 16 byte iv_hex")
        chosen = (modes.CBC if mode == "cbc" else modes.CTR)(iv)
    else:
        raise ValueError("aes mode is one of ecb, cbc, ctr")
    if mode in ("ecb", "cbc"):
        data = data[: len(data) - len(data) % 16]  # whole blocks; padding is left visible
    dec = Cipher(algorithms.AES(key), chosen).decryptor()
    return dec.update(data) + dec.finalize()


def _rotl32(v: int, c: int) -> int:
    return ((v << c) & 0xFFFFFFFF) | (v >> (32 - c))


def _stream_state(key: bytes, nonce: bytes, counter: int, salsa: bool) -> list[int]:
    import struct

    if len(key) == 16:
        key, const = key + key, b"expand 16-byte k"
    elif len(key) == 32:
        const = b"expand 32-byte k"
    else:
        raise ValueError("the key must be 16 or 32 bytes (key_hex)")
    c = struct.unpack("<4I", const)
    k = struct.unpack("<8I", key)
    if salsa:
        if len(nonce) != 8:
            raise ValueError("salsa20 needs an 8 byte nonce_hex")
        n = struct.unpack("<2I", nonce)
        return [c[0], *k[:4], c[1], *n, counter & 0xFFFFFFFF, counter >> 32, c[2], *k[4:], c[3]]
    if len(nonce) == 12:
        return [*c, *k, counter & 0xFFFFFFFF, *struct.unpack("<3I", nonce)]
    if len(nonce) == 8:
        return [*c, *k, counter & 0xFFFFFFFF, counter >> 32, *struct.unpack("<2I", nonce)]
    raise ValueError("chacha20 needs an 8 or 12 byte nonce_hex")


_CHACHA_ROUNDS = ((0, 4, 8, 12), (1, 5, 9, 13), (2, 6, 10, 14), (3, 7, 11, 15),
                  (0, 5, 10, 15), (1, 6, 11, 12), (2, 7, 8, 13), (3, 4, 9, 14))  # fmt: skip
_SALSA_ROUNDS = ((4, 0, 12, 8), (9, 5, 1, 13), (14, 10, 6, 2), (3, 15, 11, 7),
                 (1, 0, 3, 2), (6, 5, 4, 7), (11, 10, 9, 8), (12, 15, 14, 13))  # fmt: skip


def _stream_block(state: list[int], salsa: bool) -> bytes:
    import struct

    x = list(state)
    for _ in range(10):
        if salsa:
            for b, a, d, c in _SALSA_ROUNDS:
                x[b] ^= _rotl32((x[a] + x[d]) & 0xFFFFFFFF, 7)
                x[c] ^= _rotl32((x[b] + x[a]) & 0xFFFFFFFF, 9)
                x[d] ^= _rotl32((x[c] + x[b]) & 0xFFFFFFFF, 13)
                x[a] ^= _rotl32((x[d] + x[c]) & 0xFFFFFFFF, 18)
        else:
            for a, b, c, d in _CHACHA_ROUNDS:
                x[a] = (x[a] + x[b]) & 0xFFFFFFFF
                x[d] = _rotl32(x[d] ^ x[a], 16)
                x[c] = (x[c] + x[d]) & 0xFFFFFFFF
                x[b] = _rotl32(x[b] ^ x[c], 12)
                x[a] = (x[a] + x[b]) & 0xFFFFFFFF
                x[d] = _rotl32(x[d] ^ x[a], 8)
                x[c] = (x[c] + x[d]) & 0xFFFFFFFF
                x[b] = _rotl32(x[b] ^ x[c], 7)
    return struct.pack("<16I", *((a + b) & 0xFFFFFFFF for a, b in zip(x, state, strict=True)))


def _stream(data: bytes, key: bytes, step: dict, salsa: bool) -> bytes:
    data = data[:_MAX_STREAM]
    counter = int(step.get("value") or 0)
    state = _stream_state(key, _hex_arg(step, "nonce_hex"), counter, salsa)
    low = 8 if salsa else 12
    out = bytearray()
    for start in range(0, len(data), 64):
        block = _stream_block(state, salsa)
        out += bytes(a ^ b for a, b in zip(data[start : start + 64], block, strict=False))
        state[low] = (state[low] + 1) & 0xFFFFFFFF
        if state[low] == 0 and (salsa or len(_hex_arg(step, "nonce_hex")) == 8):
            state[low + 1] = (state[low + 1] + 1) & 0xFFFFFFFF
    return bytes(out)


def _tea(data: bytes, key: bytes, step: dict, extended: bool) -> bytes:
    import struct

    if len(key) != 16:
        raise ValueError("tea and xtea need a 16 byte key (key_hex)")
    order = ">" if str(step.get("mode") or "").lower() in ("be", "big") else "<"
    k = struct.unpack(order + "4I", key)
    rounds = int(step.get("value") or 32)
    if not 1 <= rounds <= 128:
        raise ValueError("value is the number of rounds, 1 to 128 (default 32)")
    delta, mask = 0x9E3779B9, 0xFFFFFFFF
    data = data[: min(len(data), _MAX_STREAM) // 8 * 8]
    out = bytearray()
    for start in range(0, len(data), 8):
        v0, v1 = struct.unpack(order + "2I", data[start : start + 8])
        total = (delta * rounds) & mask
        for _ in range(rounds):
            if extended:
                v1 = (v1 - ((((v0 << 4) ^ (v0 >> 5)) + v0) ^ (total + k[(total >> 11) & 3]))) & mask
                total = (total - delta) & mask
                v0 = (v0 - ((((v1 << 4) ^ (v1 >> 5)) + v1) ^ (total + k[total & 3]))) & mask
            else:
                v1 = (v1 - (((v0 << 4) + k[2]) ^ (v0 + total) ^ ((v0 >> 5) + k[3]))) & mask
                v0 = (v0 - (((v1 << 4) + k[0]) ^ (v1 + total) ^ ((v1 >> 5) + k[1]))) & mask
                total = (total - delta) & mask
        out += struct.pack(order + "2I", v0, v1)
    return bytes(out)


def _custom_base64(data: bytes, alphabet: str) -> bytes:
    standard = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
    if len(alphabet) != 64 or len(set(alphabet)) != 64:
        raise ValueError("alphabet must be the 64 distinct characters the sample uses")
    table = str.maketrans(alphabet, standard)
    text = "".join(ch for ch in data.decode("latin-1") if ch in alphabet).translate(table)
    return base64.b64decode(text + "=" * (-len(text) % 4))


# A per-byte formula, for decoding loops that are plain arithmetic. Only numbers,
# the names below and arithmetic or bitwise operators are accepted: the formula
# is checked node by node before it is compiled, so it cannot reach anything else.
_EXPR_NAMES = ("b", "i", "k", "p", "o", "n")
_EXPR_NODES = (
    ast.Expression, ast.BinOp, ast.UnaryOp, ast.Constant, ast.Name, ast.Load, ast.Call,
    ast.Add, ast.Sub, ast.Mult, ast.FloorDiv, ast.Mod, ast.BitXor, ast.BitAnd, ast.BitOr,
    ast.LShift, ast.RShift, ast.Invert, ast.USub, ast.UAdd,
)  # fmt: skip


def _expr(data: bytes, key: bytes, step: dict) -> bytes:
    source = str(step.get("expr") or "")
    if not source or len(source) > 300:
        raise ValueError("expr is a formula of at most 300 characters, e.g. (b - i) ^ k")
    try:
        tree = ast.parse(source, mode="eval")
    except SyntaxError as exc:
        raise ValueError(f"expr is not a valid formula: {exc.msg}") from exc
    for node in ast.walk(tree):
        if not isinstance(node, _EXPR_NODES):
            raise ValueError(
                "expr may only use numbers, + - * // % ^ & | ~ << >>, rol(x, n), ror(x, n) "
                "and b (input byte), i (index), k (key byte), p (previous input byte), "
                "o (previous output byte), n (length)"
            )
        if isinstance(node, ast.Name) and node.id not in (*_EXPR_NAMES, "rol", "ror"):
            raise ValueError(f"expr: unknown name {node.id}")
        if isinstance(node, ast.Call) and not (
            isinstance(node.func, ast.Name) and node.func.id in ("rol", "ror") and not node.keywords
        ):
            raise ValueError("expr: only rol(x, n) and ror(x, n) can be called")
        if isinstance(node, ast.Constant) and not (
            isinstance(node.value, int)
            and not isinstance(node.value, bool)
            and abs(node.value) < 2**32
        ):
            raise ValueError("expr: only integers below 2**32")
    scope = {
        "__builtins__": {},
        "rol": lambda x, c: _rol(x & 0xFF, c & 7),
        "ror": lambda x, c: _rol(x & 0xFF, (8 - (c & 7)) & 7),
    }
    # Every node was checked against the allow-list above; shift counts are
    # bounded so a formula cannot build an enormous number.
    body = _BoundShifts().visit(tree.body)
    code = ast.fix_missing_locations(ast.Expression(ast.Lambda(_EXPR_ARGS, body)))
    formula = eval(compile(code, "<expr>", "eval"), scope)
    data = data[:_MAX_EXPR]
    out = bytearray(len(data))
    previous = produced = 0
    size = len(data)
    try:
        for index, byte in enumerate(data):
            key_byte = key[index % len(key)] if key else 0
            produced = formula(byte, index, key_byte, previous, produced, size) & 0xFF
            out[index] = produced
            previous = byte
    except (ZeroDivisionError, OverflowError, ValueError, MemoryError) as exc:
        raise ValueError(f"expr failed: {type(exc).__name__}") from exc
    return bytes(out)


class _BoundShifts(ast.NodeTransformer):
    def visit_BinOp(self, node: ast.BinOp) -> ast.AST:
        self.generic_visit(node)
        if isinstance(node.op, ast.LShift | ast.RShift):
            node.right = ast.BinOp(node.right, ast.BitAnd(), ast.Constant(63))
        return node


_EXPR_ARGS = ast.arguments(
    posonlyargs=[],
    args=[ast.arg(arg=name) for name in _EXPR_NAMES],
    kwonlyargs=[],
    kw_defaults=[],
    defaults=[],
)
_EXTRA = {
    "aes": _aes,
    "chacha20": lambda d, k, s: _stream(d, k, s, salsa=False),
    "salsa20": lambda d, k, s: _stream(d, k, s, salsa=True),
    "tea": lambda d, k, s: _tea(d, k, s, extended=False),
    "xtea": lambda d, k, s: _tea(d, k, s, extended=True),
    "expr": _expr,
}

OPERATIONS = (
    "xor",
    "add",
    "sub",
    "rol",
    "ror",
    "not",
    "reverse",
    "rc4",
    "base64",
    "base32",
    "hex",
    "zlib",
    "gzip",
    "utf16",
    "skip",
    "take",
    "aes",
    "chacha20",
    "salsa20",
    "tea",
    "xtea",
    "expr",
)


def apply_step(data: bytes, step: dict) -> bytes:
    """One transformation. Raises ValueError with a message the model can act on."""
    op = str(step.get("op", "")).lower()
    key = _key_bytes(step)
    try:
        if op == "xor":
            if not key:
                raise ValueError("xor needs key, key_hex or value")
            return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
        if op in ("add", "sub"):
            if not key:
                raise ValueError(f"{op} needs key, key_hex or value")
            sign = 1 if op == "add" else -1
            return bytes((b + sign * key[i % len(key)]) & 0xFF for i, b in enumerate(data))
        if op in ("rol", "ror"):
            count = int(step.get("value") or 0)
            return bytes(_rol(b, count if op == "rol" else 8 - count % 8) for b in data)
        if op == "not":
            return bytes(~b & 0xFF for b in data)
        if op == "reverse":
            return data[::-1]
        if op == "rc4":
            if not key:
                raise ValueError("rc4 needs key or key_hex")
            return _rc4(key, data)
        if op in _EXTRA:
            return _EXTRA[op](data, key, step)
        if op == "base64" and step.get("alphabet"):
            return _custom_base64(data, str(step["alphabet"]))
        if op == "base64":
            text = re.sub(rb"[^A-Za-z0-9+/=_-]", b"", data)
            text = text.replace(b"-", b"+").replace(b"_", b"/")
            return base64.b64decode(text + b"=" * (-len(text) % 4))
        if op == "base32":
            text = re.sub(rb"[^A-Z2-7=]", b"", data.upper())
            return base64.b32decode(text + b"=" * (-len(text) % 8))
        if op == "hex":
            return binascii.unhexlify(re.sub(rb"[^0-9a-fA-F]", b"", data))
        if op == "zlib":
            return zlib.decompressobj().decompress(data, _MAX_DECODE)
        if op == "gzip":
            return zlib.decompressobj(31).decompress(data, _MAX_DECODE)
        if op == "utf16":
            return data.decode("utf-16-le", errors="replace").encode("utf-8")
        if op == "skip":
            return data[max(0, int(step.get("value") or 0)) :]
        if op == "take":
            return data[: max(0, int(step.get("value") or 0))]
    except (binascii.Error, zlib.error) as exc:
        raise ValueError(f"{op} failed: {exc}") from exc
    raise ValueError("Unknown op. Valid ops: " + ", ".join(OPERATIONS))


def decode(data: bytes, steps: list[dict]) -> dict[str, Any]:
    """Apply `steps` in order to `data` and describe the outcome."""
    data = data[:_MAX_DECODE]
    for step in steps[:12]:
        if not isinstance(step, dict):
            raise ValueError("Each step is an object such as {'op': 'xor', 'key_hex': '5a'}")
        data = apply_step(data, step)[:_MAX_DECODE]
    return describe(data)


# ── Finding what is hidden ───────────────────────────────────────────────────


def _run_around(data: bytes, at: int, key: int) -> str:
    """The printable text a one-byte XOR reveals around offset `at`."""
    start = at
    while start > 0 and at - start < 200 and 0x20 <= data[start - 1] ^ key < 0x7F:
        start -= 1
    end = at
    while end < len(data) and end - at < 400 and 0x20 <= data[end] ^ key < 0x7F:
        end += 1
    return bytes(b ^ key for b in data[start:end]).decode("ascii", errors="replace")


def xor_scan(data: bytes) -> list[dict]:
    """Strings hidden under a one-byte XOR key: instead of decoding the file 255
    times, each marker is encoded with each key and searched for."""
    data = data[:_SCAN_BYTES]
    hits: list[dict] = []
    seen: set[tuple[int, int]] = set()
    for key in range(1, 256):
        for marker in _MARKERS:
            needle = bytes(b ^ key for b in marker)
            at = data.find(needle)
            while at >= 0 and len(hits) < _MAX_HITS:
                if (key, at // 64) not in seen:
                    seen.add((key, at // 64))
                    hits.append(
                        {
                            "method": "xor",
                            "key_hex": f"{key:02x}",
                            "offset": f"0x{at:x}",
                            "text": _run_around(data, at, key)[:300],
                        }
                    )
                at = data.find(needle, at + len(needle))
        if len(hits) >= _MAX_HITS:
            break
    return hits


def base64_strings(strings: list[str]) -> list[dict]:
    """Extracted strings that are Base64 of readable text or of a known file type."""
    hits: list[dict] = []
    for s in strings:
        s = s.strip()
        if not _B64.match(s) or len(s) % 4 == 1:
            continue
        try:
            raw = base64.b64decode(s + "=" * (-len(s) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        info = describe(raw)
        if info.get("looks_like") or (info["printable_ratio"] >= 0.9 and len(raw) >= 8):
            hits.append(
                {
                    "method": "base64",
                    "encoded": s[:80],
                    "text": raw[:300].decode("latin-1") if not info.get("looks_like") else "",
                    "looks_like": info.get("looks_like", ""),
                }
            )
        if len(hits) >= _MAX_HITS:
            break
    return hits


_IMM = re.compile(
    r"^mov\w*\s+(?:byte|word|dword|qword)?\s*(?:ptr\s*)?\[[^\]]+\],\s*(0x[0-9a-f]+|\d+)$"
)


def _imm_strings(ops: list[dict]) -> list[str]:
    found: list[str] = []
    run = bytearray()
    for op in [*ops, {}]:  # the empty op ends the last run
        match = _IMM.match(str(op.get("op", "")).strip().lower())
        if match:
            value = int(match.group(1), 0)
            run += value.to_bytes(max(1, min(8, (value.bit_length() + 7) // 8)), "little")
            continue
        found += re.findall(r"[\x20-\x7e]{5,}", bytes(run).decode("latin-1"))
        run.clear()
    return found


def stack_strings(functions: list[dict]) -> list[dict]:
    """Strings built one immediate at a time (``mov byte [rbp-x], 0x68`` ...),
    a common way to keep them out of the strings table."""
    hits: list[dict] = []
    for fn in functions:
        for text in _imm_strings(fn.get("ops") or []):
            hits.append({"method": "stack string", "function": fn.get("name"), "text": text[:300]})
        if len(hits) >= _MAX_HITS:
            break
    return hits[:_MAX_HITS]


def xor_loops(functions: list[dict]) -> list[str]:
    """Names of functions that XOR with a non-trivial operand inside a loop:
    the usual shape of a decoding routine."""
    out = []
    for fn in functions:
        ops = fn.get("ops") or []
        xors = False
        loops = False
        for op in ops:
            text = str(op.get("op", "")).lower()
            if text.startswith("xor"):
                operands = [p.strip() for p in text[3:].split(",")]
                if len(operands) == 2 and operands[0] != operands[1]:
                    xors = True
            elif text.startswith(("j", "loop", "b.", "bne", "cbnz")):
                target = re.search(r"0x[0-9a-f]+", text)
                try:
                    if target and int(target.group(0), 16) < int(str(op.get("addr")), 16):
                        loops = True
                except ValueError:
                    pass
        if xors and loops:
            out.append(str(fn.get("name")))
    return out


def plain_strings(data: bytes, limit: int = 4000) -> list[str]:
    """Readable ASCII strings of a buffer (used on a file restored from a packer)."""
    import itertools

    found = itertools.islice(_PRINTABLE.finditer(data[: 4 * _SCAN_BYTES]), limit)
    return [m.group(0).decode("ascii")[:400] for m in found]


def find_hidden(data: bytes, strings: list[str], functions: list[dict]) -> dict[str, Any]:
    """Everything the cheap methods recover from one binary."""
    return {
        "xor_strings": xor_scan(data),
        "base64_strings": base64_strings(strings),
        "stack_strings": stack_strings(functions),
        "decoder_candidates": xor_loops(functions),
        "xor_keys": find_xor_key(data),
        "crypto": crypto_constants(data, strings, functions),
        "scanned_bytes": min(len(data), _SCAN_BYTES),
    }


# ── Recovering keys and recognising algorithms ───────────────────────────────

_CRIBS = (b"http://", b"https://", b"This program cannot be run in DOS mode", b"User-Agent: ")


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    size = min(len(a), len(b))
    return (int.from_bytes(a[:size], "big") ^ int.from_bytes(b[:size], "big")).to_bytes(size, "big")


def find_xor_key(data: bytes, crib: bytes | None = None, max_key_len: int = 32) -> list[dict]:
    """Repeating XOR keys of 1 to `max_key_len` bytes, found from text the
    plaintext is expected to contain (`crib`, or common strings).

    Under a key of length L, a byte XORed with the one L positions before it no
    longer depends on the key. So the same is done to the crib and the result
    is searched for, which finds where the crib sits whatever the key is.
    """
    data = data[:_SCAN_BYTES]
    found: dict[bytes, dict] = {}
    for known in [crib] if crib else _CRIBS:
        if not known or len(known) < 5:
            continue
        for size in range(1, min(max_key_len, len(known) - 4) + 1):
            if len(data) <= size:
                break
            folded = _xor_bytes(data[size:], data[:-size])
            needle = _xor_bytes(known[size:], known[:-size])
            at = folded.find(needle)
            tries = 0
            while at >= 0 and tries < 200 and len(found) < 20:
                tries += 1
                stream = _xor_bytes(data[at : at + size], known[:size])
                key = bytes(stream[(i - at) % size] for i in range(size))
                if any(key) and key not in found and not _repeats(key):
                    start = max(0, at - 64) // size * size
                    window = data[start : start + 320]
                    plain = bytes(b ^ key[i % size] for i, b in enumerate(window))
                    good = sum(1 for b in plain if 0x20 <= b < 0x7F or b in (0, 9, 10, 13))
                    if good / len(plain) >= 0.7:
                        text = b" ".join(_PRINTABLE.findall(plain)).decode("ascii")
                        found[key] = {
                            "key_hex": key.hex(),
                            "key_length": size,
                            "offset": f"0x{at:x}",
                            "text": text[:300],
                        }
                at = folded.find(needle, at + 1)
    return list(found.values())


def _repeats(key: bytes) -> bool:
    """True when the key is a shorter key written several times."""
    return any(
        len(key) % size == 0 and key == key[:size] * (len(key) // size)
        for size in range(1, len(key) // 2 + 1)
    )


def _le(value: int) -> bytes:
    return value.to_bytes(4, "little")


_TABLES = (
    ("AES S-box", bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")),
    ("AES inverse S-box", bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")),
    ("AES T-table", bytes.fromhex("a56363c6847c7cf8")),
    ("AES T-table", bytes.fromhex("c66363a5f87c7c84")),
    ("SHA-256 constants", _le(0x428A2F98) + _le(0x71374491)),
    ("SHA-256 constants", bytes.fromhex("428a2f9871374491")),
    ("SHA-1 / MD5 initial state", _le(0x67452301) + _le(0xEFCDAB89)),
    ("MD5 constants", _le(0xD76AA478) + _le(0xE8C7B756)),
    ("CRC32 table", _le(0x77073096) + _le(0xEE0E612C)),
    ("Blowfish P-array", bytes.fromhex("243f6a8885a308d3")),
    ("Blowfish P-array", _le(0x243F6A88) + _le(0x85A308D3)),
    ("ChaCha20 / Salsa20 constant", b"expand 32-byte k"),
    ("ChaCha20 / Salsa20 constant", b"expand 16-byte k"),
    ("DES S-box", bytes.fromhex("0e040d01020f0b08030a060c05090007")),
    ("zlib / deflate table", bytes.fromhex("0300040005000600070008000900")),
    ("Base64 alphabet", b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"),
)
# Constants that show up as immediates in the code of a function.
_IMMEDIATES = {
    0x9E3779B9: "TEA / XTEA delta",
    0x61C88647: "TEA / XTEA delta (negated)",
    0x67452301: "MD5 / SHA-1 initial state",
    0x6A09E667: "SHA-256 initial state",
    0x428A2F98: "SHA-256 constants",
    0xD76AA478: "MD5 constants",
    0x61707865: "ChaCha20 / Salsa20 constant",
    0x3320646E: "ChaCha20 / Salsa20 constant",
    0xEDB88320: "CRC32 polynomial",
    0x04C11DB7: "CRC32 polynomial",
    0x811C9DC5: "FNV-1 hash",
    0x01000193: "FNV-1 hash",
    0xCBF29CE484222325: "FNV-1 64-bit hash",
    0x5BD1E995: "MurmurHash2",
    0xCC9E2D51: "MurmurHash3",
    0x1B873593: "MurmurHash3",
    0x343FD: "MSVC rand() generator",
    0x41C64E6D: "libc rand() generator",
    0x6C078965: "Mersenne Twister",
}
_HEX_NUMBER = re.compile(r"0x[0-9a-fA-F]{5,16}")
_ALPHABET = re.compile(r"^[A-Za-z0-9+/=_.\-!@#$%^&*()]{64,65}$")


def crypto_constants(data: bytes, strings: list[str], functions: list[dict]) -> dict[str, Any]:
    """Which algorithms the binary carries, and which functions use them."""
    data = data[: 4 * _SCAN_BYTES]
    tables = []
    for label, needle in _TABLES:
        at = data.find(needle)
        if at >= 0 and not any(t["algorithm"] == label for t in tables):
            tables.append({"algorithm": label, "offset": f"0x{at:x}"})
    in_functions = []
    for fn in functions:
        code = str(fn.get("pseudo") or "") + " ".join(
            str(o.get("op", "")) for o in fn.get("ops") or []
        )
        labels = sorted(
            {
                _IMMEDIATES[v]
                for v in (int(m, 16) for m in _HEX_NUMBER.findall(code))
                if v in _IMMEDIATES
            }
        )
        if labels:
            in_functions.append(
                {"function": fn.get("name"), "addr": fn.get("addr"), "uses": labels}
            )
    alphabets = [
        s
        for s in strings
        if _ALPHABET.match(s) and len(set(s[:64])) == 64 and not s.startswith("ABCDEFGHIJKLMNOP")
    ]
    out: dict[str, Any] = {}
    if tables:
        out["tables"] = tables
    if in_functions:
        out["functions"] = in_functions[:40]
    if alphabets:
        out["custom_base64_alphabets"] = alphabets[:5]
    return out


# ── Known packers ────────────────────────────────────────────────────────────


def looks_upx(data: bytes) -> bool:
    return b"UPX!" in data[:4096] or b"UPX!" in data[-4096:] or b"UPX0" in data[:4096]


def unpack_upx(data: bytes, tmp_dir: str, timeout: int = 60) -> bytes | None:
    """The original program of a UPX-packed binary, restored by `upx -d`. UPX
    reverses its own compression: the packed program is read, never run."""
    import os
    import shutil
    import subprocess
    import tempfile

    if not looks_upx(data) or not shutil.which("upx"):
        return None
    os.makedirs(tmp_dir, exist_ok=True)
    folder = tempfile.mkdtemp(dir=tmp_dir)
    packed, restored = os.path.join(folder, "packed.bin"), os.path.join(folder, "unpacked.bin")
    try:
        with open(packed, "wb") as fh:
            fh.write(data)
        done = subprocess.run(
            ["upx", "-d", "-q", "-o", restored, packed], capture_output=True, timeout=timeout
        )
        if done.returncode != 0 or not os.path.exists(restored):
            return None
        if os.path.getsize(restored) > 512 * 1024 * 1024:
            return None
        with open(restored, "rb") as fh:
            return fh.read()
    except (OSError, subprocess.TimeoutExpired):
        return None
    finally:
        shutil.rmtree(folder, ignore_errors=True)
