"""Agent profiles.

An agent is a markdown file: a small ``key: value`` front matter block followed
by the system prompt. Built-in profiles live next to this module in
``agents/``; an operator can add or override profiles by dropping files in
``<data_dir>/agents/``. ``AGENTS.md`` holds the analyst profile and ground
rules shared by every agent and is prepended to each system prompt.

Front matter keys:

- ``name``         unique id (lowercase letters, digits, hyphens)
- ``label``        name shown in the app
- ``description``  one line shown under the label
- ``scopes``       comma-separated: case, result, file, graph, report, node
- ``tools``        comma-separated tool names, ``all`` or ``none``
- ``prepare``      optional deterministic step run before the model
                   (``disassemble``: run radare2 on the file when missing)
- ``max_steps``    optional number of tool rounds, when the agent needs more
                   than ``HUNTER_LLM_MAX_STEPS`` (never lowers it)
- ``order``        sort position in the app
"""

from __future__ import annotations

import logging
import pathlib
import re
from dataclasses import dataclass, field

from ..config import settings
from .tools import ALL_TOOLS

log = logging.getLogger(__name__)

BUILTIN_DIR = pathlib.Path(__file__).resolve().parent / "agents"
SCOPES = ("case", "result", "file", "graph", "report", "node")
_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,48}$")
_FRONT_RE = re.compile(r"\A---\s*\n(.*?)\n---\s*\n(.*)\Z", re.DOTALL)
_MAX_PROFILE_BYTES = 64 * 1024

_cache: tuple[tuple, str, dict[str, Agent]] | None = None


@dataclass(frozen=True)
class Agent:
    name: str
    label: str
    description: str
    prompt: str
    scopes: tuple[str, ...]
    tools: tuple[str, ...]
    prepare: str = ""
    max_steps: int = 0  # tool rounds for this agent, when above the instance setting
    order: int = 100
    builtin: bool = True
    extra: dict[str, str] = field(default_factory=dict)

    def public(self) -> dict:
        return {
            "id": self.name,
            "label": self.label,
            "description": self.description,
            "scopes": list(self.scopes),
            "tools": list(self.tools),
            "builtin": self.builtin,
        }


def _csv(value: str) -> list[str]:
    return [v.strip() for v in value.split(",") if v.strip()]


def parse(text: str, builtin: bool = True) -> Agent:
    """Parse one profile. Raises ValueError when it is malformed."""
    match = _FRONT_RE.match(text.replace("\r\n", "\n"))
    if not match:
        raise ValueError("missing front matter")
    meta: dict[str, str] = {}
    for line in match.group(1).splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, sep, value = line.partition(":")
        if not sep:
            raise ValueError(f"bad front matter line: {line!r}")
        meta[key.strip().lower()] = value.strip()
    name = meta.get("name", "")
    if not _NAME_RE.match(name):
        raise ValueError("name must be lowercase letters, digits and hyphens")
    prompt = match.group(2).strip()
    if not prompt:
        raise ValueError("empty prompt")
    scopes = tuple(s for s in _csv(meta.get("scopes", "")) if s in SCOPES)
    if not scopes:
        raise ValueError("no valid scope")
    raw_tools = meta.get("tools", "all").lower()
    if raw_tools == "all":
        tools: tuple[str, ...] = ALL_TOOLS
    elif raw_tools == "none":
        tools = ()
    else:
        tools = tuple(t for t in _csv(raw_tools) if t in ALL_TOOLS)
    try:
        order = int(meta.get("order", "100"))
    except ValueError:
        order = 100
    return Agent(
        name=name,
        label=meta.get("label") or name,
        description=meta.get("description", ""),
        prompt=prompt,
        scopes=scopes,
        tools=tools,
        prepare=meta.get("prepare", ""),
        max_steps=int(meta["max_steps"]) if str(meta.get("max_steps", "")).isdigit() else 0,
        order=order,
        builtin=builtin,
    )


def _custom_dir() -> pathlib.Path:
    return pathlib.Path(settings.data_dir) / "agents"


def _profile_files() -> list[tuple[pathlib.Path, bool]]:
    files: list[tuple[pathlib.Path, bool]] = []
    for directory, builtin in ((BUILTIN_DIR, True), (_custom_dir(), False)):
        try:
            if directory.is_dir():
                files += [(p, builtin) for p in sorted(directory.glob("*.md"))]
        except OSError:
            pass
    return files


def _load() -> tuple[str, dict[str, Agent]]:
    """(shared profile, agents by name). Reloaded when a file changes."""
    global _cache
    files = _profile_files()
    stamp = tuple((str(p), p.stat().st_mtime_ns) for p, _ in files)
    if _cache and _cache[0] == stamp:
        return _cache[1], _cache[2]
    shared = ""
    agents: dict[str, Agent] = {}
    for path, builtin in files:
        try:
            if path.stat().st_size > _MAX_PROFILE_BYTES:
                raise ValueError("profile larger than 64 KiB")
            text = path.read_text(encoding="utf-8")
            if path.name == "AGENTS.md":
                # A custom AGENTS.md replaces the built-in analyst profile.
                shared = text.strip()
                continue
            agent = parse(text, builtin=builtin)
            agents[agent.name] = agent  # custom files load last and override
        except Exception as exc:
            log.warning("Skipping agent profile %s: %s", path.name, exc)
    _cache = (stamp, shared, agents)
    return shared, agents


def all_agents() -> list[Agent]:
    return sorted(_load()[1].values(), key=lambda a: (a.order, a.label))


def get(name: str) -> Agent | None:
    return _load()[1].get(name)


def system_prompt(agent: Agent) -> str:
    shared = _load()[0]
    return f"{shared}\n\n# Your role in this run: {agent.label}\n\n{agent.prompt}".strip()
