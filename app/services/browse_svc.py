"""Live browsing of a scanned site through the shared headless browser.

The page runs only on the server, in its own browser context. The analyst
receives JPEG frames and sends back mouse and keyboard events, so nothing from
the visited site executes in the analyst's own browser.

Rules enforced here:

- every request the page makes is checked against the SSRF policy;
- downloads are cancelled, permissions denied, service workers blocked;
- text the page tries to copy to the clipboard is recorded, never written
  to a real clipboard, and shown to the analyst as text;
- a few sessions at most, one per user, each with a hard and an idle limit.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import logging
import re
import time
import uuid
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import urlsplit

from ..config import settings
from ..security import is_safe_host

log = logging.getLogger(__name__)

_USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/124.0.0.0 Safari/537.36"
)
_MAX_PAGES = 30  # visited addresses kept in the summary
_MAX_HOSTS = 200  # contacted hosts kept in the summary
_MAX_TABS = 4  # pop-ups a session may hold open
_MAX_TEXT = 200  # characters accepted by one "text" event
_STEP_TIMEOUT = 10  # seconds for one browser action

# Runs in every frame before the page's own scripts. It records the text a
# page tries to put in the clipboard (the "ClickFix" lure: a fake check that
# copies a command and asks the visitor to paste it into a terminal) and
# hands it to the server through the `__hbgClip` binding. Nothing is written
# to the browser's real clipboard by these calls, so one session can never
# read what another one copied. The page stays untrusted: what arrives is
# text, capped in `_on_clip`, and it is only ever shown as text.
_CLIP_BINDING = "__hbgClip"
_CLIP_HOOK = """
(() => {
  const send = window.__hbgClip;
  try { delete window.__hbgClip; } catch (e) {}
  if (typeof send !== 'function') return;
  const emit = (how, text) => {
    try {
      if (typeof text === 'string' && text.trim()) { sent++; send({ how: how, text: text.slice(0, 20000) }); }
    } catch (e) {}
  };
  let sent = 0, copying = 0;
  const selected = () => {
    try {
      const el = document.activeElement;
      if (el && typeof el.value === 'string' && typeof el.selectionStart === 'number' && el.selectionEnd > el.selectionStart) {
        return el.value.substring(el.selectionStart, el.selectionEnd);
      }
      return String(window.getSelection() || '');
    } catch (e) { return ''; }
  };
  try {
    const proto = Object.getPrototypeOf(navigator.clipboard);
    proto.writeText = function (text) { emit('writeText', String(text)); return Promise.resolve(); };
    proto.write = function (items) {
      try {
        for (const item of items || []) {
          for (const type of item.types || []) {
            if (type.indexOf('text/') === 0) {
              item.getType(type).then((b) => b.text()).then((t) => emit('write ' + type, t)).catch(() => {});
            }
          }
        }
      } catch (e) {}
      return Promise.resolve();
    };
  } catch (e) {}
  try {
    const setData = DataTransfer.prototype.setData;
    DataTransfer.prototype.setData = function (type, data) {
      if (copying && /^text/i.test(String(type))) {
        emit('copy event ' + String(type).toLowerCase(), String(data));
        return undefined;
      }
      return setData.apply(this, arguments);
    };
    for (const name of ['copy', 'cut']) {
      window.addEventListener(name, (ev) => {
        if (!ev.isTrusted) return;
        const before = sent;
        copying++;
        setTimeout(() => { copying--; if (sent === before) emit('selection', selected()); }, 0);
      }, true);
    }
    const exec = Document.prototype.execCommand;
    Document.prototype.execCommand = function (command) {
      const name = String(command).toLowerCase();
      if (name !== 'copy' && name !== 'cut') return exec.apply(this, arguments);
      const before = sent;
      copying++;
      try {
        const ev = new ClipboardEvent(name, { bubbles: true, cancelable: true, clipboardData: new DataTransfer() });
        (document.activeElement || document.body || document).dispatchEvent(ev);
      } catch (e) {}
      copying--;
      if (sent === before) emit('execCommand ' + name, selected());
      return true;
    };
  } catch (e) {}
})();
"""
_MAX_CLIPS = 20  # captures kept for one session
_MAX_CLIP_CHARS = 20_000  # characters kept of one capture

_NAMED_KEYS = {
    "Enter",
    "Tab",
    "Backspace",
    "Delete",
    "Escape",
    "ArrowUp",
    "ArrowDown",
    "ArrowLeft",
    "ArrowRight",
    "Home",
    "End",
    "PageUp",
    "PageDown",
    "Space",
}
_KEY_RE = re.compile(
    r"^(?:(?:Control|Shift|Alt)\+){0,2}([A-Za-z0-9]|F[1-9]|F1[0-2]|[A-Z][A-Za-z]+)$"
)
_BUTTONS = {"left", "middle", "right"}


class BrowseError(Exception):
    """A refusal the caller can show to the person (limit reached, disabled)."""


@dataclass
class Session:
    id: str
    user_id: str
    owner: str
    result_id: str
    start_url: str
    ctx: Any
    page: Any
    width: int
    height: int
    username: str = ""
    started: float = field(default_factory=time.monotonic)
    last_seen: float = field(default_factory=time.monotonic)
    hosts: dict[str, int] = field(default_factory=dict)
    pages: list[str] = field(default_factory=list)
    blocked: int = 0
    clipboard: list[dict[str, Any]] = field(default_factory=list)
    clip_dropped: int = 0
    closed: bool = False
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)
    watchdog: asyncio.Task | None = None

    def remaining(self) -> int:
        return max(0, int(settings.browse_max_minutes * 60 - (time.monotonic() - self.started)))

    def expired(self) -> bool:
        idle = time.monotonic() - self.last_seen
        return self.remaining() <= 0 or idle > settings.browse_idle_seconds

    def summary(self) -> dict[str, Any]:
        hosts = sorted(self.hosts.items(), key=lambda kv: -kv[1])
        return {
            "seconds": int(time.monotonic() - self.started),
            "pages": list(self.pages),
            "hosts": [{"host": h, "requests": n} for h, n in hosts],
            "blocked": self.blocked,
            "clipboard": [dict(c) for c in self.clipboard],
        }


_sessions: dict[str, Session] = {}
_start_lock = asyncio.Lock()


def active() -> int:
    return len(_sessions)


def get(session_id: str, user_id: str) -> Session | None:
    """The live session with this id, when it belongs to this user."""
    sess = _sessions.get(session_id)
    if sess is None or sess.closed or sess.user_id != user_id:
        return None
    return sess


def _host_of(url: str) -> str:
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


async def _guard(sess: Session, route: Any) -> None:
    """Let a request through only when its host passes the SSRF policy."""
    url = route.request.url
    try:
        if url.startswith(("data:", "blob:", "about:")):
            await route.continue_()
            return
        host = _host_of(url)
        if not url.startswith(("http://", "https://")) or not host:
            sess.blocked += 1
            await route.abort("blockedbyclient")
            return
        if not await is_safe_host(host):
            sess.blocked += 1
            await route.abort("blockedbyclient")
            return
        if host in sess.hosts or len(sess.hosts) < _MAX_HOSTS:
            sess.hosts[host] = sess.hosts.get(host, 0) + 1
        await route.continue_()
    except Exception:
        # The page or context went away while the request was pending.
        pass


async def _guard_ws(sess: Session, ws: Any) -> None:
    host = _host_of(ws.url.replace("wss://", "https://", 1).replace("ws://", "http://", 1))
    try:
        if host and await is_safe_host(host):
            if host in sess.hosts or len(sess.hosts) < _MAX_HOSTS:
                sess.hosts[host] = sess.hosts.get(host, 0) + 1
            ws.connect_to_server()
        else:
            sess.blocked += 1
            await ws.close()
    except Exception:
        pass


def _on_clip(sess: Session, source: Any, payload: Any) -> None:
    """The page tried to copy text. `payload` comes from the page: keep text
    only, capped, and a bounded number of captures."""
    if sess.closed or not isinstance(payload, dict):
        return
    text = payload.get("text")
    if not isinstance(text, str) or not text.strip():
        return
    text = text[:_MAX_CLIP_CHARS].replace("\x00", "")
    how = str(payload.get("how") or "")[:40]
    if sess.clipboard and sess.clipboard[-1]["text"] == text:
        return
    if len(sess.clipboard) >= _MAX_CLIPS:
        sess.clip_dropped += 1
        return
    url = ""
    try:
        url = str(source["frame"].url)[:500]
    except Exception:
        pass
    sess.clipboard.append(
        {
            "at": int(time.monotonic() - sess.started),
            "how": how,
            "host": _host_of(url),
            "url": url,
            "text": text,
        }
    )


def clipboard(sess: Session) -> dict[str, Any]:
    """What the pages of this session tried to copy, oldest first."""
    return {"items": [dict(c) for c in sess.clipboard], "dropped": sess.clip_dropped}


def _note_page(sess: Session, url: str) -> None:
    if not url.startswith(("http://", "https://")):
        return
    if sess.pages and sess.pages[-1] == url:
        return
    if len(sess.pages) < _MAX_PAGES:
        sess.pages.append(url[:500])


def _wire_page(sess: Session, page: Any) -> None:
    def _on_nav(frame: Any) -> None:
        try:
            if frame == page.main_frame:
                _note_page(sess, frame.url)
        except Exception:
            pass

    async def _cancel(download: Any) -> None:
        sess.blocked += 1
        try:
            await download.cancel()
        except Exception:
            pass

    page.on("framenavigated", _on_nav)
    page.on("download", lambda d: asyncio.ensure_future(_cancel(d)))


async def _on_popup(sess: Session, page: Any) -> None:
    """A link opened a new tab: follow it, the newest tab is the one shown."""
    if sess.closed or page is sess.page:
        return
    try:
        if len(sess.ctx.pages) > _MAX_TABS:
            await page.close()
            return
        _wire_page(sess, page)
        page.on("close", lambda _p: _tab_closed(sess))
        sess.page = page
    except Exception:
        pass


def _tab_closed(sess: Session) -> None:
    if sess.closed:
        return
    try:
        pages = [p for p in sess.ctx.pages if not p.is_closed()]
    except Exception:
        pages = []
    if pages:
        sess.page = pages[-1]


async def start(
    browser: Any,
    user_id: str,
    owner: str,
    result_id: str,
    url: str,
    proxy: str | None = None,
    username: str = "",
) -> Session:
    """Open a session on `url`. The caller has already authorised the person
    and checked the address. An older session of the same person is closed."""
    if not settings.browse_enabled:
        raise BrowseError("Live browsing is disabled on this instance")
    async with _start_lock:
        for old in [s for s in _sessions.values() if s.user_id == user_id]:
            await close(old)
        for old in [s for s in _sessions.values() if s.expired()]:
            await close(old)
        if len(_sessions) >= settings.browse_max_sessions:
            raise BrowseError("Too many live browsing sessions are open, try again in a minute")

        width, height = settings.screenshot_width, settings.screenshot_height
        kwargs: dict[str, Any] = dict(
            viewport={"width": width, "height": height},
            user_agent=_USER_AGENT,
            locale="en-US",
            timezone_id="America/New_York",
            accept_downloads=False,
            permissions=[],
            service_workers="block",
        )
        if proxy:
            kwargs["proxy"] = {"server": proxy}
        ctx = await asyncio.wait_for(browser.new_context(**kwargs), 20)
        try:
            page = await asyncio.wait_for(ctx.new_page(), 15)
            sess = Session(
                id=uuid.uuid4().hex,
                user_id=user_id,
                owner=owner,
                result_id=result_id,
                start_url=url,
                ctx=ctx,
                page=page,
                width=width,
                height=height,
                username=username,
            )
            await ctx.add_init_script(
                "Object.defineProperty(navigator,'webdriver',{get:()=>undefined})"
            )
            await ctx.expose_binding(
                _CLIP_BINDING, lambda source, payload=None: _on_clip(sess, source, payload)
            )
            await ctx.add_init_script(_CLIP_HOOK)
            await ctx.route("**/*", lambda route: _guard(sess, route))
            await ctx.route_web_socket("**/*", lambda ws: _guard_ws(sess, ws))
            _wire_page(sess, page)
            ctx.on("page", lambda p: asyncio.ensure_future(_on_popup(sess, p)))
        except Exception:
            try:
                await asyncio.wait_for(ctx.close(), 10)
            except Exception:
                pass
            raise
        _sessions[sess.id] = sess
        sess.watchdog = asyncio.create_task(_watch(sess))

    # The first page load runs in the background so the viewer opens at once.
    asyncio.create_task(_goto(sess, url))
    return sess


async def _goto(sess: Session, url: str) -> None:
    try:
        await sess.page.goto(url, timeout=settings.timeout * 1_000, wait_until="domcontentloaded")
    except Exception as exc:
        log.debug("browse: first load of %s failed: %s", url, exc)


async def _watch(sess: Session) -> None:
    try:
        while not sess.closed:
            await asyncio.sleep(5)
            if sess.expired():
                await close(sess)
                return
    except asyncio.CancelledError:
        pass


_on_close: list[Any] = []


def on_close(callback: Any) -> None:
    """Register `async callback(session, summary)`, called once per session."""
    if callback not in _on_close:
        _on_close.append(callback)


async def close(sess: Session) -> dict[str, Any]:
    """End a session and return its summary. Safe to call twice."""
    if sess.closed:
        return sess.summary()
    sess.closed = True
    _sessions.pop(sess.id, None)
    task = sess.watchdog
    if task is not None and task is not asyncio.current_task():
        task.cancel()
    try:
        await asyncio.wait_for(sess.ctx.close(), 10)
    except Exception:
        pass
    summary = sess.summary()
    for callback in list(_on_close):
        try:
            await callback(sess, summary)
        except Exception as exc:
            log.warning("browse: close callback failed: %s", exc)
    return summary


async def close_all() -> None:
    for sess in list(_sessions.values()):
        await close(sess)


async def frame(sess: Session, known: str = "") -> dict[str, Any]:
    """Current picture and state of the session. The picture is left out when
    its hash equals `known`, so an unchanged page costs almost nothing."""
    sess.last_seen = time.monotonic()
    page = sess.page
    out: dict[str, Any] = {
        "url": "",
        "host": "",
        "title": "",
        "remaining": sess.remaining(),
        "blocked": sess.blocked,
        "hosts": len(sess.hosts),
        "clips": len(sess.clipboard),
        "changed": False,
    }
    try:
        out["url"] = page.url[:500]
        out["host"] = _host_of(page.url)
        out["title"] = (await asyncio.wait_for(page.title(), 5))[:200]
    except Exception:
        pass
    try:
        data = await asyncio.wait_for(
            page.screenshot(type="jpeg", quality=settings.browse_jpeg_quality), _STEP_TIMEOUT
        )
    except Exception:
        return out
    digest = hashlib.blake2b(data, digest_size=8).hexdigest()
    out["hash"] = digest
    if digest != known:
        out["changed"] = True
        out["frame"] = base64.b64encode(data).decode()
    return out


async def snapshot(sess: Session) -> tuple[bytes, str]:
    """A PNG of what the session shows now, and its address. Taken by the
    server: a picture is never accepted from the viewer."""
    sess.last_seen = time.monotonic()
    async with sess.lock:
        page = sess.page
        data = await asyncio.wait_for(page.screenshot(type="png"), _STEP_TIMEOUT)
        return data, str(page.url)[:500]


def _coord(value: Any, limit: int) -> float:
    number = float(value)
    if number != number:  # NaN
        raise ValueError("bad coordinate")
    return min(max(number, 0.0), float(limit))


async def act(sess: Session, event: dict[str, Any]) -> None:
    """Apply one input event. Unknown or malformed events raise ValueError."""
    if not isinstance(event, dict):
        raise ValueError("bad event")
    kind = event.get("t")
    page = sess.page
    sess.last_seen = time.monotonic()

    async def _run(coro: Any) -> None:
        try:
            await asyncio.wait_for(coro, _STEP_TIMEOUT)
        except TimeoutError:
            pass
        except ValueError:
            raise
        except Exception as exc:
            log.debug("browse: %s failed: %s", kind, exc)

    async with sess.lock:
        if kind in ("click", "move", "wheel", "dblclick"):
            x = _coord(event.get("x"), sess.width)
            y = _coord(event.get("y"), sess.height)
            if kind == "move":
                await _run(page.mouse.move(x, y))
            elif kind == "wheel":
                dx = min(max(float(event.get("dx", 0)), -2000.0), 2000.0)
                dy = min(max(float(event.get("dy", 0)), -2000.0), 2000.0)
                await _run(page.mouse.move(x, y))
                await _run(page.mouse.wheel(dx, dy))
            else:
                button = event.get("b", "left")
                if button not in _BUTTONS:
                    raise ValueError("bad button")
                count = 2 if kind == "dblclick" else 1
                await _run(page.mouse.click(x, y, button=button, click_count=count))
        elif kind == "text":
            text = str(event.get("s", ""))
            if not text or len(text) > _MAX_TEXT:
                raise ValueError("bad text")
            await _run(page.keyboard.insert_text(text))
        elif kind == "key":
            key = str(event.get("k", ""))
            match = _KEY_RE.match(key)
            name = match.group(1) if match else ""
            if not (len(name) == 1 or re.fullmatch(r"F\d{1,2}", name) or name in _NAMED_KEYS):
                raise ValueError("bad key")
            await _run(page.keyboard.press(key))
        elif kind == "back":
            await _run(page.go_back(wait_until="commit"))
        elif kind == "forward":
            await _run(page.go_forward(wait_until="commit"))
        elif kind == "reload":
            await _run(page.reload(wait_until="commit"))
        elif kind == "home":
            await _run(page.goto(sess.start_url, wait_until="commit"))
        else:
            raise ValueError("unknown event")
