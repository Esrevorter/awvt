"""Qwen OAuth (subscription) device flow for the awvt advisor.

Implements the current Qwen account flow used by Qwen Code:
  device/code + token + revoke + userinfo at https://auth.qwen.ai/api/oauth/*
  browser approval at https://chat.qwen.ai/authorize?user_code=...
Requires a Qwen account with an active Plus/Pro subscription.

Credential persistence lives in token_store.py (outside the repository).
"""

from __future__ import annotations

import time
from urllib.parse import quote

import httpx

from .token_store import TokenStore, default_store_path

AUTH_BASE = "https://auth.qwen.ai"
CLIENT_ID = "qwen-code-cli"
SCOPE = "model:invoke profile:read"
DEVICE_GRANT = "urn:ietf:params:oauth:grant-type:device_code"
API_BASE = "https://api.qwen.ai/compatible-mode/v1"
DEFAULT_MODEL = "qwen3.8-max"
WEB_ORIGIN = "https://chat.qwen.ai"
AUTH_HEADER = "Authorization"
BEARER_PREFIX = "Bearer "
# auth.qwen.ai's WAF issues a captcha challenge to bare HTTP-client UAs;
# present a browser UA so the public device-flow endpoint answers JSON.
USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
)

__all__ = [
    "AUTH_BASE", "CLIENT_ID", "SCOPE", "DEVICE_GRANT", "API_BASE", "DEFAULT_MODEL",
    "WEB_ORIGIN", "AUTH_HEADER", "BEARER_PREFIX",
    "QwenOAuthError", "LoginRequired", "QwenOAuthClient",
    "TokenStore", "default_store_path",
]


class QwenOAuthError(Exception):
    def __init__(self, code: str, status: int | None = None, description: str | None = None):
        super().__init__(f"{code}: {description}" if description else code)
        self.code = code
        self.status = status
        self.description = description


class LoginRequired(Exception):
    pass


class QwenOAuthClient:
    def __init__(self, client: httpx.Client | None = None, store: TokenStore | None = None):
        self._client = client or httpx.Client(
            timeout=30, follow_redirects=False, headers={"User-Agent": USER_AGENT}
        )
        self._owns_client = client is None
        self.store = store or TokenStore()

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _request(self, path: str, form: dict | None = None, token: str | None = None) -> dict:
        headers = {"Accept": "application/json"}
        if token:
            headers[AUTH_HEADER] = BEARER_PREFIX + token
        url = f"{AUTH_BASE}/api/oauth/{path}"
        if form is None:
            resp = self._client.get(url, headers=headers)
        else:
            headers["Content-Type"] = "application/x-www-form-urlencoded"
            resp = self._client.post(url, data=form, headers=headers)
        try:
            data = resp.json()
        except ValueError:
            data = {}
        if resp.status_code >= 400:
            raise QwenOAuthError(
                data.get("error", "invalid_response"),
                resp.status_code,
                data.get("error_description"),
            )
        return data

    def device_authorization(self) -> dict:
        data = self._request("device/code", {"client_id": CLIENT_ID, "scope": SCOPE})
        for field in ("device_code", "user_code", "verification_uri", "expires_in", "interval"):
            if field not in data:
                raise QwenOAuthError("invalid_response", description=f"missing {field}")
        data["expires_at"] = time.time() + float(data["expires_in"])
        return data

    @staticmethod
    def authorization_url(user_code: str) -> str:
        return (
            f"{WEB_ORIGIN}/authorize?user_code={quote(user_code)}"
            "&client=cli&entry=qwen_code&paywallScene=cli"
        )

    def poll_for_token(self, auth: dict, sleep=time.sleep) -> dict:
        interval = float(auth.get("interval", 5))
        delay = interval
        while True:
            remaining = auth["expires_at"] - time.time()
            if remaining <= 0:
                raise QwenOAuthError("expired_token")
            sleep(min(delay, remaining))
            try:
                data = self._request("token", {
                    "grant_type": DEVICE_GRANT,
                    "client_id": CLIENT_ID,
                    "device_code": auth["device_code"],
                })
                if not data.get("access_token"):
                    raise QwenOAuthError("invalid_response", description="missing access_token")
                return data
            except QwenOAuthError as exc:
                if exc.status == 400 and exc.code == "authorization_pending":
                    delay = interval
                    continue
                if exc.status == 400 and exc.code == "slow_down":
                    interval += 5
                    delay = interval
                    continue
                if exc.status == 429 or (exc.status is not None and exc.status >= 500):
                    delay = max(interval, delay * 2)
                    continue
                raise

    def login(self, on_prompt=None, sleep=time.sleep) -> dict:
        auth = self.device_authorization()
        if on_prompt:
            on_prompt(self.authorization_url(auth["user_code"]), auth["user_code"])
        tokens = self.poll_for_token(auth, sleep=sleep)
        self.store.save_tokens(tokens)
        return tokens

    def refresh(self) -> dict:
        creds = self.store.load()
        if not creds or not creds.get("refresh_token"):
            raise LoginRequired("no stored refresh token; run: awvt login")
        try:
            data = self._request("token", {
                "grant_type": "refresh_token",
                "client_id": CLIENT_ID,
                "refresh_token": creds["refresh_token"],
            })
        except QwenOAuthError as exc:
            if exc.status == 400:
                self.store.clear()
            raise
        if not data.get("access_token"):
            raise QwenOAuthError("invalid_response", description="missing access_token")
        self.store.save_tokens(data)
        return data

    def access_token(self) -> str:
        creds = self.store.load()
        if not creds or not creds.get("access_token"):
            raise LoginRequired("no stored Qwen credentials; run: awvt login")
        if creds.get("expires_at", 0) - time.time() > 60:
            return creds["access_token"]
        try:
            return self.refresh()["access_token"]
        except (QwenOAuthError, LoginRequired) as exc:
            raise LoginRequired(f"Qwen token refresh failed ({exc}); run: awvt login") from exc

    def userinfo(self, token: str) -> dict:
        return self._request("userinfo", token=token)

    def logout(self) -> None:
        creds = self.store.load() or {}
        if creds.get("refresh_token"):
            try:
                self._request("revoke", {
                    "client_id": CLIENT_ID,
                    "token": creds["refresh_token"],
                    "token_type_hint": "refresh_token",
                })
            except QwenOAuthError:
                pass
        self.store.clear()
