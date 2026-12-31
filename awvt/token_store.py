"""Credential storage for the Qwen advisor.

Tokens live outside the repository (~/.config/awvt/qwen_oauth.json, mode 0600)
and are never logged, reported, or sent to scan targets.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path


def default_store_path() -> Path:
    base = os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config")
    return Path(base) / "awvt" / "qwen_oauth.json"


AUTH_HEADER = "Authorization"


class TokenStore:
    def __init__(self, path: str | Path | None = None):
        self.path = Path(path) if path else default_store_path()

    def load(self) -> dict | None:
        try:
            return json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None

    def save(self, data: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        self.path.chmod(0o600)

    def clear(self) -> None:
        self.path.unlink(missing_ok=True)

    def save_tokens(self, tokens: dict) -> None:
        self.save({
            "access_token": tokens["access_token"],
            "refresh_token": tokens.get("refresh_token", ""),
            "expires_at": time.time() + float(tokens.get("expires_in", 3600)),
            "token_type": tokens.get("token_type", "Bearer"),
            "scope": tokens.get("scope", ""),
        })
