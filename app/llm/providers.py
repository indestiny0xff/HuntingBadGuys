"""Provider catalogue and client factory."""

from __future__ import annotations

from typing import Any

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
