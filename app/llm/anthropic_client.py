"""Claude through the official Anthropic SDK."""

from __future__ import annotations

import logging
from typing import Any

import anthropic

from .base import LLMError, LLMReply, ToolCall, ToolResult

log = logging.getLogger(__name__)

_EFFORTS = ("low", "medium", "high", "xhigh", "max")
# Models that take neither adaptive thinking nor output_config.effort.
_LEGACY_PREFIXES = (
    "claude-3",
    "claude-haiku-4",
    "claude-sonnet-4-5",
    "claude-opus-4-1",
    "claude-opus-4-0",
)
# Models on which a safety classifier may decline a request and the API can
# re-run it on a fallback model inside the same call. Reverse engineering and
# malware triage are exactly the kind of content that trips those classifiers,
# so the fallback is on by default.
_FALLBACK_MODELS = (
    "claude-fable-5-2",
    "claude-fable-5-1",
    "claude-opus-5-5",
    "claude-opus-5",
    "claude-sonnet-5-5",
)
_FALLBACK_BETA = "server-side-fallback-2026-07-01"


def _is_legacy(model: str) -> bool:
    return model.startswith(_LEGACY_PREFIXES)


class AnthropicClient:
    provider = "anthropic"

    def __init__(
        self, api_key: str, model: str, base_url: str | None = None, effort: str = "high"
    ) -> None:
        self.model = model
        self.effort = effort if effort in _EFFORTS else "high"
        self._use_fallback = model in _FALLBACK_MODELS and not base_url
        kwargs: dict[str, Any] = {"api_key": api_key, "max_retries": 2, "timeout": 900.0}
        if base_url:
            kwargs["base_url"] = base_url
        self._client = anthropic.AsyncAnthropic(**kwargs)

    def user_message(self, text: str) -> dict[str, Any]:
        return {"role": "user", "content": text}

    def tool_result_messages(self, results: list[ToolResult]) -> list[dict[str, Any]]:
        # Every result of one round goes back in a single user message.
        return [
            {
                "role": "user",
                "content": [
                    {
                        "type": "tool_result",
                        "tool_use_id": r.call.id,
                        "content": r.content,
                        "is_error": r.is_error,
                    }
                    for r in results
                ],
            }
        ]

    def _params(
        self, system: str, messages: list[dict], tools: list[dict], max_tokens: int
    ) -> dict[str, Any]:
        params: dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": messages,
            # Caches the stable prefix (tools, system, earlier turns) so each
            # round of a tool loop only pays for what is new.
            "cache_control": {"type": "ephemeral"},
        }
        if tools:
            params["tools"] = [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "input_schema": t["parameters"],
                }
                for t in tools
            ]
        if not _is_legacy(self.model):
            params["thinking"] = {"type": "adaptive"}
            params["output_config"] = {"effort": self.effort}
        return params

    async def _stream(self, params: dict[str, Any]):
        if self._use_fallback:
            async with self._client.beta.messages.stream(
                **params, betas=[_FALLBACK_BETA], fallbacks="default"
            ) as stream:
                return await stream.get_final_message()
        async with self._client.messages.stream(**params) as stream:
            return await stream.get_final_message()

    async def turn(
        self,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        max_tokens: int = 16000,
    ) -> LLMReply:
        params = self._params(system, messages, tools, max_tokens)
        try:
            try:
                msg = await self._stream(params)
            except anthropic.BadRequestError as exc:
                # A workspace without the fallback beta rejects the parameter:
                # retry once on the plain endpoint instead of failing the run.
                if self._use_fallback and "fallback" in str(exc).lower():
                    self._use_fallback = False
                    msg = await self._stream(params)
                else:
                    raise
        except anthropic.AuthenticationError as exc:
            raise LLMError("The provider rejected the API key.") from exc
        except anthropic.PermissionDeniedError as exc:
            raise LLMError("This API key is not allowed to use the selected model.") from exc
        except anthropic.NotFoundError as exc:
            raise LLMError(f"Model '{self.model}' was not found at the provider.") from exc
        except anthropic.RateLimitError as exc:
            raise LLMError("The provider rate limit was reached. Retry in a minute.") from exc
        except anthropic.BadRequestError as exc:
            raise LLMError(f"The provider rejected the request: {exc.message}") from exc
        except anthropic.APITimeoutError as exc:
            raise LLMError("The provider did not answer in time.") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError("Could not reach the provider.") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Provider error (HTTP {exc.status_code}).") from exc

        text = "".join(b.text for b in msg.content if b.type == "text")
        calls = [
            ToolCall(id=b.id, name=b.name, input=b.input if isinstance(b.input, dict) else {})
            for b in msg.content
            if b.type == "tool_use"
        ]
        stop = {"tool_use": "tool_use", "max_tokens": "max_tokens", "refusal": "refusal"}.get(
            msg.stop_reason or "", "end"
        )
        if stop == "refusal":
            details = getattr(msg, "stop_details", None)
            text = (getattr(details, "explanation", None) or "").strip() or text
        usage = msg.usage
        return LLMReply(
            text=text,
            stop=stop,
            # Content blocks go back unchanged: thinking blocks must be replayed
            # exactly as they were returned.
            raw={"role": "assistant", "content": msg.content},
            tool_calls=calls,
            input_tokens=(usage.input_tokens or 0)
            + (getattr(usage, "cache_read_input_tokens", 0) or 0)
            + (getattr(usage, "cache_creation_input_tokens", 0) or 0),
            output_tokens=usage.output_tokens or 0,
            model=msg.model,
        )

    async def close(self) -> None:
        await self._client.close()
