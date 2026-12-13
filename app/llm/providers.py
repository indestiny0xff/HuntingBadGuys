"""Provider catalogue and client factory."""

from __future__ import annotations

import re
from typing import Any

import httpx

from .base import LLMClient, LLMError

PROVIDERS: dict[str, dict[str, Any]] = {
    "anthropic": {
        "label": "Anthropic Claude",
        "base_url": "",
        "default_model": "claude-opus-5-5",
        "models": [
            "claude-opus-5-5",
            "claude-sonnet-5-5",
            "claude-haiku-5-5",
            "claude-fable-5-2",
        ],
        "needs_key": True,
        "custom_url": False,
        "effort": True,
        "key_hint": "sk-ant-...",
    },
    "openai": {
        "label": "OpenAI",
        "base_url": "https://api.openai.com/v1",
        "default_model": "",
        "models": [],
        "needs_key": True,
        "custom_url": False,
        "effort": False,
        "key_hint": "sk-...",
    },
    # Hosted services that speak the OpenAI chat completions format. They are
    # presets with a fixed address, so any account can use its own key without
    # the custom-endpoint restriction that protects against server-side
    # requests to arbitrary hosts.
    "openrouter": {
        "label": "OpenRouter (any model)",
        "base_url": "https://openrouter.ai/api/v1",
        "default_model": "",
        "models": [],
        "needs_key": True,
        "custom_url": False,
        "effort": False,
        "key_hint": "sk-or-...",
    },
    "deepseek": {
        "label": "DeepSeek",
        "base_url": "https://api.deepseek.com/v1",
        "default_model": "",
        "models": [],
        "needs_key": True,
        "custom_url": False,
        "effort": False,
        "key_hint": "sk-...",
    },
    "moonshot": {
        "label": "Kimi (Moonshot AI)",
        "base_url": "https://api.moonshot.ai/v1",
        "default_model": "",
        "models": [],
        "needs_key": True,
        "custom_url": False,
        "effort": False,
        "key_hint": "sk-...",
    },
    "openai_compatible": {
        "label": "OpenAI-compatible server",
        "base_url": "",
        "default_model": "",
        "models": [],
        "needs_key": False,
        "custom_url": True,
        "effort": False,
        "key_hint": "optional",
    },
}


def catalogue() -> list[dict[str, Any]]:
    return [{"id": pid, **meta} for pid, meta in PROVIDERS.items()]


def build_client(provider: str, model: str, api_key: str, base_url: str, effort: str) -> LLMClient:
    meta = PROVIDERS.get(provider)
    if not meta:
        raise LLMError(f"Unknown provider '{provider}'.")
    model = model or meta["default_model"]
    if not model:
        raise LLMError("No model is configured for this provider.")
    if provider == "anthropic":
        from .anthropic_client import AnthropicClient

        return AnthropicClient(
            api_key=api_key, model=model, base_url=base_url or None, effort=effort
        )
    url = base_url or meta["base_url"]
    if not url:
        raise LLMError("This provider needs a base URL.")
    from .openai_client import OpenAIClient

    return OpenAIClient(api_key=api_key, model=model, base_url=url, provider=provider)


# Model families of an OpenAI-style catalogue that cannot hold a tool-using
# chat: listing them would only offer choices that fail on the first run.
_NOT_CHAT = re.compile(
    r"embed|whisper|tts|audio|dall-e|image|moderation|realtime|transcribe|rerank|speech|sora|search",
    re.IGNORECASE,
)


_MAX_LISTED = 2000


async def list_models(provider: str, api_key: str, base_url: str) -> list[str]:
    """Ask the provider which models this key can use, best first.

    Used by the settings forms so a model is picked from what the account
    really has instead of typed from memory."""
    meta = PROVIDERS.get(provider)
    if not meta:
        raise LLMError(f"Unknown provider '{provider}'.")
    if meta["needs_key"] and not api_key:
        raise LLMError("Enter an API key first.")

    if provider == "anthropic":
        import anthropic

        client = anthropic.AsyncAnthropic(
            api_key=api_key, base_url=base_url or None, max_retries=1, timeout=20.0
        )
        try:
            ids = []
            async for model in client.models.list(limit=100):
                ids.append(model.id)
                if len(ids) >= 200:
                    break
        except anthropic.AuthenticationError as exc:
            raise LLMError("The provider rejected the API key.") from exc
        except anthropic.APIConnectionError as exc:
            raise LLMError("Could not reach the provider.") from exc
        except anthropic.APIStatusError as exc:
            raise LLMError(f"Provider error (HTTP {exc.status_code}).") from exc
        finally:
            await client.close()
        # The API lists newest first; keep the documented default on top.
        default = meta["default_model"]
        return ([default] if default in ids else []) + [i for i in ids if i != default]

    url = (base_url or meta["base_url"]).rstrip("/")
    if not url:
        raise LLMError("This provider needs a base URL.")
    headers = {"Authorization": f"Bearer {api_key}"} if api_key else {}
    try:
        async with httpx.AsyncClient(timeout=20.0, follow_redirects=False) as client:
            resp = await client.get(url + "/models", headers=headers)
    except httpx.HTTPError as exc:
        raise LLMError("Could not reach the provider.") from exc
    if resp.status_code in (401, 403):
        raise LLMError("The provider rejected the API key.")
    if resp.status_code >= 400:
        raise LLMError(f"The provider could not list its models (HTTP {resp.status_code}).")
    try:
        payload = resp.json()
        rows = payload.get("data") if isinstance(payload, dict) else payload
        rows = [r for r in rows or [] if isinstance(r, dict) and r.get("id")]
    except Exception as exc:
        raise LLMError("The provider returned an unexpected model list.") from exc
    # OpenRouter says which request parameters each model accepts: agents rely
    # on tools, so models that cannot call them are left out of the picker.
    if any("supported_parameters" in r for r in rows):
        rows = [r for r in rows if "tools" in (r.get("supported_parameters") or [])]
    ids = [str(r["id"]) for r in rows]
    if provider == "openai":
        ids = [i for i in ids if not _NOT_CHAT.search(i)]
    return sorted(set(ids), reverse=provider == "openai")[:_MAX_LISTED]
