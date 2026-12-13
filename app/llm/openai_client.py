"""OpenAI and OpenAI-compatible chat completions (Ollama, vLLM, LM Studio,
OpenRouter, Mistral, ...). Plain HTTP: these servers share the wire format, not
an SDK."""

from __future__ import annotations

import json
import logging
import re
from typing import Any

import httpx

from .base import LLMError, LLMReply, ToolCall, ToolResult

log = logging.getLogger(__name__)

# How servers say "this model cannot take tools" (OpenRouter, Ollama, vLLM, ...).
_NO_TOOLS = re.compile(
    r"support tool use|does not support tools|tools? (is|are) not supported"
    r"|function call(ing)? is not supported|tool choice .* not supported",
    re.IGNORECASE,
)


class OpenAIClient:
    provider = "openai"

    def __init__(self, api_key: str, model: str, base_url: str, provider: str = "openai") -> None:
        self.provider = provider
        self.model = model
        # Set when the model turned out not to accept tools: later turns stop
        # sending them and the runner tells the analyst.
        self.tools_unsupported = False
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
        if tools and not self.tools_unsupported:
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
        resp = await self._post(body)
        detail = self._error_detail(resp)
        if resp.status_code in (400, 404, 422) and "tools" in body and _NO_TOOLS.search(detail):
            # The model exists but cannot call tools: answer from the evidence
            # digest alone rather than failing the run.
            self.tools_unsupported = True
            body.pop("tools")
            resp = await self._post(body)
            detail = self._error_detail(resp)

        if resp.status_code >= 400:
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
        # The assistant message goes back exactly as the server wrote it.
        # Thinking models (DeepSeek, Kimi) reject the next turn of a tool loop
        # when their `reasoning_content` is missing, and other servers add
        # fields of their own; only empty optional fields are dropped.
        raw: dict[str, Any] = {k: v for k, v in message.items() if v is not None}
        raw["role"] = "assistant"
        raw.setdefault("content", "")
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

    async def _post(self, body: dict[str, Any]) -> httpx.Response:
        try:
            return await self._client.post(self._url, json=body)
        except httpx.TimeoutException as exc:
            raise LLMError("The provider did not answer in time.") from exc
        except httpx.HTTPError as exc:
            raise LLMError("Could not reach the provider.") from exc

    @staticmethod
    def _error_detail(resp: httpx.Response) -> str:
        if resp.status_code < 400:
            return ""
        try:
            err = resp.json().get("error")
            detail = err.get("message", "") if isinstance(err, dict) else str(err or "")
        except Exception:
            detail = ""
        return detail[:300]

    async def close(self) -> None:
        await self._client.aclose()
