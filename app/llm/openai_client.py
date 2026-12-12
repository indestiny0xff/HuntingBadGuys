"""OpenAI and OpenAI-compatible chat completions (Ollama, vLLM, LM Studio,
OpenRouter, Mistral, ...). Plain HTTP: these servers share the wire format, not
an SDK."""

from __future__ import annotations

import json
import logging
from typing import Any

import httpx

from .base import LLMError, LLMReply, ToolCall, ToolResult

log = logging.getLogger(__name__)


class OpenAIClient:
    provider = "openai"

    def __init__(self, api_key: str, model: str, base_url: str, provider: str = "openai") -> None:
        self.provider = provider
        self.model = model
        self._url = base_url.rstrip("/") + "/chat/completions"
        headers = {"Content-Type": "application/json"}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        # The base URL is either a built-in preset or one an administrator
        # configured, so it is deliberately not run through the SSRF guard:
        # a local model server on a private address is a supported setup.
        self._client = httpx.AsyncClient(
            headers=headers,
            timeout=httpx.Timeout(900.0, connect=15.0),
            follow_redirects=False,
        )

    def user_message(self, text: str) -> dict[str, Any]:
        return {"role": "user", "content": text}

    def tool_result_messages(self, results: list[ToolResult]) -> list[dict[str, Any]]:
        return [{"role": "tool", "tool_call_id": r.call.id, "content": r.content} for r in results]

    async def turn(
        self,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        max_tokens: int = 16000,
    ) -> LLMReply:
        body: dict[str, Any] = {
            "model": self.model,
            "messages": [{"role": "system", "content": system}, *messages],
        }
        if tools:
            body["tools"] = [
                {
                    "type": "function",
                    "function": {
                        "name": t["name"],
                        "description": t["description"],
                        "parameters": t["parameters"],
                    },
                }
                for t in tools
            ]
        try:
            resp = await self._client.post(self._url, json=body)
        except httpx.TimeoutException as exc:
            raise LLMError("The provider did not answer in time.") from exc
        except httpx.HTTPError as exc:
            raise LLMError("Could not reach the provider.") from exc

        if resp.status_code >= 400:
            detail = ""
            try:
                err = resp.json().get("error")
                detail = err.get("message", "") if isinstance(err, dict) else str(err or "")
            except Exception:
                pass
            detail = detail[:300]
            if resp.status_code in (401, 403):
                raise LLMError("The provider rejected the API key.")
            if resp.status_code == 404:
                raise LLMError(f"Model '{self.model}' or the endpoint was not found. {detail}")
            if resp.status_code == 429:
                raise LLMError("The provider rate limit was reached. Retry in a minute.")
            raise LLMError(f"Provider error (HTTP {resp.status_code}). {detail}".strip())

        try:
            data = resp.json()
            choice = data["choices"][0]
            message = choice["message"]
        except Exception as exc:
            raise LLMError("The provider returned an unexpected response.") from exc

        calls: list[ToolCall] = []
        for tc in message.get("tool_calls") or []:
            fn = tc.get("function") or {}
            try:
                args = json.loads(fn.get("arguments") or "{}")
            except json.JSONDecodeError:
                args = {}
            calls.append(
                ToolCall(
                    id=tc.get("id") or fn.get("name", "call"),
                    name=fn.get("name", ""),
                    input=args if isinstance(args, dict) else {},
                )
            )
        finish = choice.get("finish_reason")
        stop = "tool_use" if calls else {"length": "max_tokens"}.get(finish, "end")
        if finish == "content_filter":
            stop = "refusal"
        raw: dict[str, Any] = {"role": "assistant", "content": message.get("content") or ""}
        if message.get("tool_calls"):
            raw["tool_calls"] = message["tool_calls"]
        usage = data.get("usage") or {}
        return LLMReply(
            text=message.get("content") or "",
            stop=stop,
            raw=raw,
            tool_calls=calls,
            input_tokens=int(usage.get("prompt_tokens") or 0),
            output_tokens=int(usage.get("completion_tokens") or 0),
            model=data.get("model") or self.model,
        )

    async def close(self) -> None:
        await self._client.aclose()
