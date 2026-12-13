"""Assistant settings: one instance default plus an optional key per account.

Provider keys are encrypted at rest (Fernet, key derived from
``HUNTER_JWT_SECRET``) and never returned by the API: only a short hint is.
Settings live in memory, mirrored to PostgreSQL and to ``llm_config.json`` in
the data directory so an instance without a database keeps them too.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import pathlib
from dataclasses import dataclass
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from ..config import settings
from ..models import UserInDB
from .providers import PROVIDERS

log = logging.getLogger(__name__)

INSTANCE = "__instance__"
EFFORTS = ("low", "medium", "high", "xhigh", "max")

_configs: dict[str, dict[str, Any]] = {}  # owner (user id or INSTANCE) -> stored config


@dataclass
class Resolved:
    provider: str
    model: str
    base_url: str
    effort: str
    api_key: str
    source: str  # "user", "instance" or "env"


# ── Encryption ────────────────────────────────────────────────────────────────


def _fernet() -> Fernet:
    digest = hashlib.sha256(b"hbg-llm-config:" + settings.jwt_secret.encode()).digest()
    return Fernet(base64.urlsafe_b64encode(digest))


def _encrypt(secret: str) -> str:
    return _fernet().encrypt(secret.encode()).decode()


def _decrypt(token: str) -> str | None:
    """None when the token cannot be read (the JWT secret changed since it was saved)."""
    if not token:
        return ""
    try:
        return _fernet().decrypt(token.encode()).decode()
    except (InvalidToken, ValueError):
        return None


# ── Persistence ───────────────────────────────────────────────────────────────


def _file() -> pathlib.Path:
    return pathlib.Path(settings.data_dir) / "llm_config.json"


def _save_file() -> None:
    try:
        path = _file()
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(_configs, indent=2))
        path.chmod(0o600)
    except Exception as exc:
        log.error("Failed to save assistant settings to disk: %s", exc)


def load_file() -> None:
    try:
        path = _file()
        if path.exists():
            for owner, data in json.loads(path.read_text()).items():
                if isinstance(data, dict):
                    _configs[owner] = data
    except Exception as exc:
        log.error("Failed to load assistant settings from disk: %s", exc)


def register(owner: str, data: dict[str, Any]) -> None:
    """Restore one stored config (database hydration)."""
    _configs[owner] = data


# ── Read / write ──────────────────────────────────────────────────────────────


def _usable(cfg: dict[str, Any]) -> bool:
    """A stored config that can actually reach a model."""
    meta = PROVIDERS.get(cfg.get("provider", ""))
    if not meta:
        return False
    key = _decrypt(cfg.get("api_key_enc", ""))
    if key is None:
        return False
    if meta["needs_key"] and not key:
        return False
    if meta["custom_url"] and not cfg.get("base_url"):
        return False
    return bool(cfg.get("model") or meta["default_model"])


def public_view(owner: str) -> dict[str, Any] | None:
    """Stored config without the key."""
    cfg = _configs.get(owner)
    if not cfg:
        return None
    return {
        "provider": cfg.get("provider", ""),
        "model": cfg.get("model", ""),
        "base_url": cfg.get("base_url", ""),
        "effort": cfg.get("effort", "high"),
        "key_hint": cfg.get("key_hint", ""),
        "has_key": bool(cfg.get("api_key_enc")),
        # False when the stored key can no longer be decrypted.
        "usable": _usable(cfg),
        "updated_at": cfg.get("updated_at"),
    }


async def save(
    owner: str,
    provider: str,
    model: str,
    base_url: str,
    effort: str,
    api_key: str | None,
    updated_at: str,
) -> dict[str, Any]:
    """Create or update a config. ``api_key=None`` keeps the stored key."""
    from .. import db as _db

    meta = PROVIDERS.get(provider)
    if not meta:
        raise ValueError("Unknown provider")
    if effort not in EFFORTS:
        effort = "high"
    previous = _configs.get(owner, {})
    cfg: dict[str, Any] = {
        "provider": provider,
        "model": model.strip(),
        "base_url": base_url.strip().rstrip("/") if meta["custom_url"] else "",
        "effort": effort,
        "updated_at": updated_at,
    }
    if api_key is None and previous.get("provider") == provider:
        cfg["api_key_enc"] = previous.get("api_key_enc", "")
        cfg["key_hint"] = previous.get("key_hint", "")
    else:
        key = (api_key or "").strip()
        cfg["api_key_enc"] = _encrypt(key) if key else ""
        cfg["key_hint"] = ("..." + key[-4:]) if len(key) >= 12 else ("set" if key else "")
    if meta["needs_key"] and not cfg["api_key_enc"]:
        raise ValueError("This provider needs an API key")
    if meta["custom_url"] and not cfg["base_url"]:
        raise ValueError("This provider needs a base URL")
    if not (cfg["model"] or meta["default_model"]):
        raise ValueError("A model name is required for this provider")
    _configs[owner] = cfg
    _save_file()
    await _db.get_db().save_llm_config(owner, cfg)
    return cfg


async def delete(owner: str) -> bool:
    from .. import db as _db

    existed = _configs.pop(owner, None) is not None
    if existed:
        _save_file()
        await _db.get_db().delete_llm_config(owner)
    return existed


def stored_key(owner: str, provider: str) -> tuple[str, str] | None:
    """(api key, base URL) saved by `owner` for `provider`, when readable."""
    cfg = _configs.get(owner)
    if not cfg or cfg.get("provider") != provider:
        return None
    key = _decrypt(cfg.get("api_key_enc", ""))
    if key is None:
        return None
    return key, cfg.get("base_url", "")


def _resolved(cfg: dict[str, Any], source: str) -> Resolved | None:
    if not _usable(cfg):
        return None
    meta = PROVIDERS[cfg["provider"]]
    return Resolved(
        provider=cfg["provider"],
        model=cfg.get("model") or meta["default_model"],
        base_url=cfg.get("base_url", ""),
        effort=cfg.get("effort", "high"),
        api_key=_decrypt(cfg.get("api_key_enc", "")) or "",
        source=source,
    )


def _env_config() -> Resolved | None:
    meta = PROVIDERS.get(settings.llm_provider)
    if not meta:
        return None
    if meta["needs_key"] and not settings.llm_api_key:
        return None
    if meta["custom_url"] and not settings.llm_base_url:
        return None
    model = settings.llm_model or meta["default_model"]
    if not model:
        return None
    return Resolved(
        provider=settings.llm_provider,
        model=model,
        base_url=settings.llm_base_url.rstrip("/"),
        effort=settings.llm_effort if settings.llm_effort in EFFORTS else "high",
        api_key=settings.llm_api_key,
        source="env",
    )


def instance_config() -> Resolved | None:
    """Instance default: the admin-saved config wins over the environment."""
    saved = _configs.get(INSTANCE)
    if saved:
        resolved = _resolved(saved, "instance")
        if resolved:
            return resolved
    return _env_config()


def resolve(user: UserInDB) -> Resolved | None:
    """Config a run for `user` would use: their own key first, then the instance."""
    if not settings.llm_enabled:
        return None
    if settings.llm_allow_user_keys:
        own = _configs.get(user.id)
        if own:
            resolved = _resolved(own, "user")
            if resolved:
                return resolved
    return instance_config()
