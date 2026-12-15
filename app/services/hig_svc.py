"""
Host Intelligence Gathering (HIG).

Runs an aggressive service/OS probe against a single IP and routes the traffic
through Tor (via torsocks) so the origin host is not exposed. The underlying
tool is an implementation detail — nothing here is surfaced to the UI by name;
callers only ever see the parsed :class:`HIGInfo`.

Tor note: Tor's default circuit rotation (``MaxCircuitDirtiness`` 10 min) already
gives a fresh exit IP well within a day, and each scan opens new streams, so no
torrc change is required to satisfy "rotate at least once per day".
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import os
import re
import shutil
import signal
import subprocess
import time
import xml.etree.ElementTree as ET
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Any

from ..models import HIGInfo, HIGPort, HIGScript

log = logging.getLogger(__name__)

_BIN = "nmap"
_TORSOCKS = "torsocks"

# Per-host budget handed to the scanner, plus a small outer margin for the
# subprocess wrapper. The full (-p-) sweep over Tor is much slower, so it gets a
# far larger budget.
_HOST_TIMEOUT_DEFAULT = 300  # seconds
_HOST_TIMEOUT_ALL_PORTS = 1500  # seconds
_OUTER_MARGIN = 60

# Port discovery (see _discover): connections in flight, seconds to wait for
# each, and the time allowed overall for the default set and for all ports.
_DIRECT_PROFILE = {"concurrency": 250, "timeout": 2.0, "circuits": 1}
_TOR_PROFILE = {"concurrency": 300, "timeout": 5.0, "circuits": 16}
_DISCOVERY_BUDGET = {False: 180, True: 1500}
_FINGERPRINT_TIMEOUT = 420  # seconds for the scanner on the open ports
_MAX_OPEN = 100  # a host answering on every port is a tarpit, not 65535 services

Progress = Callable[[int, int, int], None]


def _build_argv(
    ip: str, *, via_tor: bool, all_ports: bool = False, ports: list[int] | None = None
) -> list[str]:
    host_timeout = _HOST_TIMEOUT_ALL_PORTS if all_ports else _HOST_TIMEOUT_DEFAULT
    # The container has no CAP_NET_RAW, so raw-packet scan types fail with
    # "Couldn't open a raw socket". And over Tor only TCP connect scans traverse
    # the SOCKS proxy. So BOTH paths use a TCP connect scan with version +
    # default-script detection (skip ping, no DNS); -A's OS detection /
    # traceroute are dropped (they need raw sockets and can't work here anyway).
    # The only difference between the paths is whether we wrap in torsocks.
    # --reason records why each port is reported in its state (e.g. syn-ack),
    # which helps separate real services from proxy/CDN artefacts.
    base = [
        _BIN,
        "-sT",
        "-Pn",
        "-n",
        "-sV",
        "-sC",
        "-T4",
        "--reason",
        "--host-timeout",
        f"{host_timeout}s",
        "-oX",
        "-",
    ]
    args = ([_TORSOCKS] + base) if via_tor else base
    if ports:
        # The normal path: fingerprint only the ports found open (see _discover).
        args += ["-p", ",".join(str(p) for p in ports)]
    elif all_ports:
        args.append("-p-")
    args.append(ip)
    return args


# ── Port discovery ───────────────────────────────────────────────────────────
# The scanner is good at identifying a service and very bad at finding ports
# through Tor: torsocks turns each of its connection attempts into a blocking
# call, so ports are tried one at a time, and a port behind a firewall holds the
# line for as long as Tor waits (tens of seconds). A firewalled host therefore
# never finished: the scan ran into its time limit and returned nothing.
# Discovery is done here instead, with many connections in flight, and the
# scanner is then pointed only at the ports that answered.

_SOCKS = ("127.0.0.1", 9050)
_FALLBACK_PORTS = (21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 465, 587, 993,
                   995, 1433, 1521, 1723, 2049, 2082, 2083, 2086, 2087, 2222, 3000, 3306, 3389,
                   4443, 4444, 5000, 5432, 5900, 5985, 6379, 7001, 7443, 8000, 8008, 8080, 8081,
                   8088, 8443, 8888, 9000, 9001, 9090, 9200, 9443, 10000, 27017, 50050)  # fmt: skip
_top_cache: list[int] = []


def _top_ports() -> list[int]:
    """The scanner's own list of the 1000 most common TCP ports."""
    if _top_cache:
        return _top_cache
    ports: list[int] = []
    try:
        out = subprocess.run(
            [_BIN, "-sT", "-oG", "-", "-v", "--top-ports", "1000"],
            capture_output=True,
            text=True,
            timeout=20,
        ).stdout
        match = re.search(r"TCP\(\d+;([0-9,\-]+)\)", out)
        for part in (match.group(1) if match else "").split(","):
            low, _, high = part.partition("-")
            if low.isdigit():
                ports.extend(range(int(low), int(high or low) + 1))
    except (OSError, subprocess.TimeoutExpired):
        pass
    if len(ports) < 100:
        ports = sorted({*range(1, 1025), *_FALLBACK_PORTS})
    _top_cache.extend(ports)
    return _top_cache


def _port_order(all_ports: bool) -> list[int]:
    """Ports to try, the most likely first, so a scan cut short by its time
    limit has still covered the ports that matter."""
    top = _top_ports()
    if not all_ports:
        return list(top)
    seen = set(top)
    return [*top, *(p for p in range(1, 65536) if p not in seen)]


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    try:
        await asyncio.wait_for(writer.wait_closed(), 1)
    except Exception:
        pass


async def _probe_direct(ip: str, port: int, timeout: float) -> str:
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
    except ConnectionRefusedError:
        return "closed"
    except (TimeoutError, OSError):
        return "filtered"
    await _close(writer)
    return "open"


async def _probe_tor(ip: str, port: int, timeout: float, circuit: int) -> str:
    """One connection through Tor's SOCKS5 port. The user name only selects a
    circuit (Tor isolates streams by SOCKS credentials), which spreads the
    connections over several exits."""

    async def attempt() -> str:
        reader, writer = await asyncio.open_connection(*_SOCKS)
        try:
            user = f"hig{circuit}".encode()
            writer.write(b"\x05\x01\x02")
            await writer.drain()
            if await reader.readexactly(2) != b"\x05\x02":
                return "error"
            writer.write(bytes([1, len(user)]) + user + b"\x01x")
            await writer.drain()
            if (await reader.readexactly(2))[1] != 0:
                return "error"
            address = ipaddress.ip_address(ip)
            kind = b"\x01" if address.version == 4 else b"\x04"
            writer.write(b"\x05\x01\x00" + kind + address.packed + port.to_bytes(2, "big"))
            await writer.drain()
            reply = (await reader.readexactly(2))[1]
            # 0 connected, 5 refused by the target; anything else (unreachable,
            # timed out, refused by the exit's policy) says nothing about the port.
            return {0: "open", 5: "closed"}.get(
                reply, "filtered" if reply in (3, 4, 6) else "error"
            )
        finally:
            await _close(writer)

    try:
        return await asyncio.wait_for(attempt(), timeout)
    except TimeoutError:
        return "filtered"
    except (OSError, asyncio.IncompleteReadError):
        return "error"


async def _discover(
    ip: str, *, via_tor: bool, all_ports: bool, progress: Progress | None = None
) -> tuple[list[int], dict[str, Any]]:
    """Find the open ports of `ip`. Returns them with what was covered."""
    ports = _port_order(all_ports)
    profile = _TOR_PROFILE if via_tor else _DIRECT_PROFILE
    budget = _DISCOVERY_BUDGET[all_ports]
    started = time.monotonic()
    queue: asyncio.Queue[int] = asyncio.Queue()
    for port in ports:
        queue.put_nowait(port)
    open_ports: list[int] = []
    counts = {"open": 0, "closed": 0, "filtered": 0, "error": 0}
    retry: list[int] = []
    done = 0

    async def probe(port: int, worker: int) -> str:
        if via_tor:
            return await _probe_tor(ip, port, profile["timeout"], worker % profile["circuits"])
        return await _probe_direct(ip, port, profile["timeout"])

    async def worker(number: int) -> None:
        nonlocal done
        while time.monotonic() - started < budget and len(open_ports) < _MAX_OPEN:
            try:
                port = queue.get_nowait()
            except asyncio.QueueEmpty:
                return
            state = await probe(port, number)
            if state == "error" and port not in retry:
                retry.append(port)  # a proxy hiccup, not an answer: tried once more
                queue.put_nowait(port)
                continue
            counts[state] += 1
            done += 1
            if state == "open":
                open_ports.append(port)
            if progress and done % 250 == 0:
                progress(done, len(ports), len(open_ports))

    await asyncio.gather(*(worker(n) for n in range(profile["concurrency"])))

    # A port counts only when it connects a second time, a few at a time: a
    # saturated NAT table or proxy can make one connection look accepted.
    gate = asyncio.Semaphore(16)

    async def confirm(port: int) -> bool:
        async with gate:
            return await probe(port, port) == "open"

    tarpit = len(open_ports) >= _MAX_OPEN
    kept = await asyncio.gather(*(confirm(p) for p in open_ports))
    unconfirmed = len(open_ports) - sum(kept)
    open_ports = [p for p, ok in zip(open_ports, kept, strict=True) if ok]
    stats = {
        "scanned_ports": done,
        "total_ports": len(ports),
        "closed": counts["closed"],
        "no_answer": counts["filtered"] + counts["error"],
        "discovery_seconds": round(time.monotonic() - started, 1),
        "tarpit": tarpit and len(open_ports) >= _MAX_OPEN // 2,
        "unconfirmed": unconfirmed,
    }
    return sorted(open_ports), stats


def _text(el: ET.Element | None) -> str | None:
    if el is None:
        return None
    return (el.get("output") or "").strip() or None


def _parse_scripts(parent: ET.Element) -> list[HIGScript]:
    out: list[HIGScript] = []
    for s in parent.findall("script"):
        sid = s.get("id")
        output = (s.get("output") or "").strip()
        if sid and output:
            out.append(HIGScript(id=sid, output=output))
    return out


def _parse_xml(xml: str, *, via_tor: bool, all_ports: bool) -> HIGInfo:
    info = HIGInfo(
        via_tor=via_tor, all_ports=all_ports, scanned_at=datetime.now(timezone.utc).isoformat()
    )
    root = ET.fromstring(xml)
    host = root.find("host")
    if host is None:
        info.state = "down"
        return info

    status = host.find("status")
    if status is not None:
        info.state = status.get("state")

    for addr in host.findall("address"):
        if addr.get("addrtype", "").startswith("ipv") and not info.ip:
            info.ip = addr.get("addr")

    hostnames_el = host.find("hostnames")
    if hostnames_el is not None:
        info.hostnames = [h.get("name") for h in hostnames_el.findall("hostname") if h.get("name")]

    ports_el = host.find("ports")
    if ports_el is not None:
        for p in ports_el.findall("port"):
            try:
                portid = int(p.get("portid", ""))
            except ValueError:
                continue
            state_el = p.find("state")
            state = state_el.get("state") if state_el is not None else None
            reason = state_el.get("reason") if state_el is not None else None
            # Only surface ports that are actually reachable.
            if state not in ("open", "open|filtered"):
                continue
            svc = p.find("service")
            cpe = [c.text for c in (svc.findall("cpe") if svc is not None else []) if c.text]
            info.ports.append(
                HIGPort(
                    port=portid,
                    protocol=p.get("protocol", "tcp"),
                    state=state,
                    reason=reason,
                    service=svc.get("name") if svc is not None else None,
                    product=svc.get("product") if svc is not None else None,
                    version=svc.get("version") if svc is not None else None,
                    extra_info=svc.get("extrainfo") if svc is not None else None,
                    cpe=cpe,
                    scripts=_parse_scripts(p),
                )
            )
    info.ports.sort(key=lambda x: x.port)

    os_el = host.find("os")
    if os_el is not None:
        for m in os_el.findall("osmatch"):
            name = m.get("name")
            if name:
                info.os_matches.append({"name": name, "accuracy": m.get("accuracy")})

    hostscript = host.find("hostscript")
    if hostscript is not None:
        info.scripts = _parse_scripts(hostscript)

    return info


def _kill_group(proc: asyncio.subprocess.Process) -> None:
    """Kill the scanner and anything it spawned (process group), best effort."""
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass


def _reported_ports(xml: str) -> set[int]:
    """Ports the scanner gave a state for, whatever the state."""
    try:
        return {
            int(p.get("portid", "0"))
            for p in ET.fromstring(xml).iter("port")
            if p.find("state") is not None
        }
    except (ET.ParseError, ValueError):
        return set()


def _note(stats: dict[str, Any], via_tor: bool) -> str | None:
    parts = []
    if stats["scanned_ports"] < stats["total_ports"] and not stats["tarpit"]:
        parts.append(
            f"time limit reached: {stats['scanned_ports']} of {stats['total_ports']} ports "
            "checked, the most common first"
        )
    if stats["tarpit"]:
        parts.append(
            f"the host answers on every port tried (tarpit or proxy): stopped at {_MAX_OPEN}"
        )
    if via_tor:
        parts.append("through Tor, ports the exit relay refuses (25, 445, ...) show as no answer")
    return "; ".join(parts) or None


async def _fingerprint(ip: str, ports: list[int], via_tor: bool) -> tuple[str, str | None]:
    """Run the scanner on the open ports. Returns (xml, error)."""
    argv = _build_argv(ip, via_tor=via_tor, ports=ports)
    limit = _FINGERPRINT_TIMEOUT
    argv[argv.index("--host-timeout") + 1] = f"{limit}s"
    # Two independent guards: `timeout` kills the scanner from outside the
    # event loop (cancelling asyncio's communicate() can hang when a child
    # keeps the pipes open), and the asyncio guard kills the whole process
    # group if even that fails. nmap's own --host-timeout is the third layer.
    if shutil.which("timeout"):
        argv = ["timeout", "-k", "10", str(limit + 30), *argv]
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            start_new_session=True,
        )
        try:
            stdout, stderr = await asyncio.wait_for(proc.communicate(), limit + _OUTER_MARGIN)
        except TimeoutError:
            _kill_group(proc)
            return "", "service identification timed out"
    except Exception as exc:
        log.warning("HIG scan failed to launch for %s: %s", ip, exc)
        return "", str(exc)
    xml = (stdout or b"").decode("utf-8", "replace").strip()
    if not xml:
        return "", (stderr or b"").decode("utf-8", "replace").strip()[:300] or "No scan output"
    return xml, None


async def scan(
    ip: str, *, via_tor: bool = True, all_ports: bool = False, progress: Progress | None = None
) -> HIGInfo:
    """
    Probe `ip` and return a populated :class:`HIGInfo`. Always returns an object
    (never raises): transport / tooling problems are reported via `.error` so the
    UI can show the section with a diagnostic instead of vanishing.

    Two steps: find the open ports with many connections in flight (`_discover`),
    then let the scanner identify the services on those ports only.
    """
    if shutil.which(_BIN) is None:
        return HIGInfo(
            ip=ip, via_tor=via_tor, all_ports=all_ports, error="Scanner not available on host"
        )
    if via_tor and shutil.which(_TORSOCKS) is None:
        return HIGInfo(
            ip=ip, via_tor=via_tor, all_ports=all_ports, error="Tor routing unavailable on host"
        )

    log.info("HIG scan ip=%s all_ports=%s via_tor=%s", ip, all_ports, via_tor)
    started = time.monotonic()
    try:
        open_ports, stats = await _discover(
            ip, via_tor=via_tor, all_ports=all_ports, progress=progress
        )
    except Exception as exc:
        log.warning("HIG discovery failed for %s: %s", ip, exc)
        return HIGInfo(ip=ip, via_tor=via_tor, all_ports=all_ports, error=str(exc))

    def finish(info: HIGInfo) -> HIGInfo:
        info.ip = info.ip or ip
        info.scanned_ports = stats["scanned_ports"]
        info.total_ports = stats["total_ports"]
        info.duration_seconds = round(time.monotonic() - started, 1)
        info.note = _note(stats, via_tor)
        log.info(
            "HIG done ip=%s open=%d scanned=%d/%d in %.0fs",
            ip, len(info.ports), stats["scanned_ports"], stats["total_ports"], info.duration_seconds,
        )  # fmt: skip
        return info

    now = datetime.now(timezone.utc).isoformat()
    if not open_ports:
        # Nothing to identify. "up" when something answered, even to refuse.
        state = "up" if stats["closed"] else "no answer"
        return finish(
            HIGInfo(ip=ip, via_tor=via_tor, all_ports=all_ports, state=state, scanned_at=now)
        )

    found = [HIGPort(port=p, state="open", reason="connected") for p in open_ports]
    xml, error = await _fingerprint(ip, open_ports, via_tor)
    if not xml:
        # The ports are known even when the services could not be identified.
        return finish(
            HIGInfo(
                ip=ip,
                via_tor=via_tor,
                all_ports=all_ports,
                state="up",
                scanned_at=now,
                ports=found,
                error=f"Open ports found, services not identified: {error}",
            )
        )
    try:
        info = _parse_xml(xml, via_tor=via_tor, all_ports=all_ports)
    except ET.ParseError as exc:
        log.warning("HIG parse failed for %s: %s", ip, exc)
        return finish(
            HIGInfo(
                ip=ip,
                via_tor=via_tor,
                all_ports=all_ports,
                state="up",
                scanned_at=now,
                ports=found,
                error="Could not parse scan output",
            )
        )
    # The scanner's verdict wins for every port it reported on; a port that
    # connected twice and that it did not mention at all is kept as found.
    seen = {p.port for p in info.ports} | _reported_ports(xml)
    info.ports = sorted(
        [*info.ports, *(p for p in found if p.port not in seen)], key=lambda x: x.port
    )
    return finish(info)
