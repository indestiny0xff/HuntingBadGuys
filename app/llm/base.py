"""Provider-neutral types shared by every LLM client."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Protocol


class LLMError(Exception):
    """A provider call failed. ``str(exc)`` is safe to show to the user."""


@dataclass
class ToolCall:
    id: str
    name: str
    input: dict[str, Any]


@dataclass
class ToolResult:
    call: ToolCall
    content: str
    is_error: bool = False


@dataclass
class LLMReply:
    """One model turn.

    ``stop`` is one of ``end``, ``tool_use``, ``max_tokens`` or ``refusal``.
    ``raw`` is the provider-native assistant message, appended verbatim to the
    conversation so thinking blocks and tool-call ids survive the round trip.
    """

    text: str
    stop: str
    raw: dict[str, Any]
    tool_calls: list[ToolCall] = field(default_factory=list)
    input_tokens: int = 0
    output_tokens: int = 0
    model: str = ""


class LLMClient(Protocol):
    provider: str
    model: str

    def user_message(self, text: str) -> dict[str, Any]:
        """Provider-native user message."""

    def tool_result_messages(self, results: list[ToolResult]) -> list[dict[str, Any]]:
        """Provider-native messages carrying the results of one round of tool calls."""

    async def turn(
        self,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        max_tokens: int = 16000,
    ) -> LLMReply:
        """Run one model turn. ``tools`` use the neutral shape
        ``{"name", "description", "parameters"}`` (JSON Schema)."""

    async def close(self) -> None: ...
