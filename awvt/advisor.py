"""LLM-backed planning advisor for awvt.

QwenAdvisor implements the Planner's Advisor protocol against an
OpenAI-compatible Qwen endpoint:

- provider "qwen":     Qwen OAuth subscription (awvt login), api.qwen.ai
- provider "qwen-api": API key (DASHSCOPE_API_KEY by default), DashScope

Safety properties:
- Data minimization: only tech fingerprints, page paths (no query strings),
  and parameter names are sent. No response bodies, cookies, header values,
  or parameter values ever leave the machine.
- The advisor can only reorder, prune, or re-justify checks already in the
  deterministic plan; unknown check ids are dropped, and the agent
  re-validates the result against the registry and active profile.
- Fail-open: any auth/network/parse error falls back to the deterministic
  plan and records the reason in last_error (surfaced in the decision log).
"""

from __future__ import annotations

import json
import os
import re

import httpx

from .config import AdvisorCfg
from .oauth import API_BASE, AUTH_HEADER, BEARER_PREFIX, DEFAULT_MODEL, USER_AGENT, LoginRequired, QwenOAuthClient
from .planner import PlannedCheck
from .utils import base_url

DASHSCOPE_BASE = "https://dashscope.aliyuncs.com/compatible-mode/v1"
DASHSCOPE_MODEL = "qwen-plus"

SYSTEM_PROMPT = (
    "You are the planning advisor for an authorized, non-destructive web "
    "vulnerability scan. You receive observations (technology fingerprints, "
    "crawled page paths, parameter names) and a current check plan. Return "
    'ONLY a JSON object {"plan": [{"check_id": "...", "reason": "..."}]} '
    "that reorders, prunes, or re-justifies the given checks. Rules: use only "
    "check_id values present in current_plan; never invent checks; never "
    "request scope or profile changes; drop checks that are irrelevant to "
    "the observed stack; keep reasons under 200 characters. No prose outside "
    "the JSON object."
)


class AdvisorAuthError(Exception):
    pass


def sanitize_observations(observations: dict) -> dict:
    pages = sorted({base_url(u) for u in observations.get("pages", [])})
    params = [
        {"url": base_url(p["url"]), "name": p["name"]}
        for p in observations.get("params", [])
        if isinstance(p, dict) and p.get("name")
    ]
    return {
        "profile": observations.get("profile", ""),
        "tech": observations.get("tech", {}),
        "pages": pages,
        "params": params,
    }


class QwenAdvisor:
    def __init__(
        self,
        cfg: AdvisorCfg | None = None,
        *,
        oauth: QwenOAuthClient | None = None,
        http: httpx.Client | None = None,
    ):
        cfg = cfg or AdvisorCfg()
        self.provider = cfg.provider
        self.model = cfg.model or (DEFAULT_MODEL if self.provider == "qwen" else DASHSCOPE_MODEL)
        default_base = API_BASE if self.provider == "qwen" else DASHSCOPE_BASE
        self.base_url = (cfg.base_url or default_base).rstrip("/")
        self.api_key_env = cfg.api_key_env
        self._oauth = oauth or QwenOAuthClient()
        self._http = http or httpx.Client(
            timeout=cfg.timeout_seconds, follow_redirects=False, headers={"User-Agent": USER_AGENT}
        )
        self._owns_http = http is None
        self.last_error: str | None = None

    def close(self) -> None:
        if self._owns_http:
            self._http.close()
        self._oauth.close()

    def preflight(self) -> None:
        try:
            self._bearer()
        except (LoginRequired, AdvisorAuthError) as exc:
            raise AdvisorAuthError(str(exc)) from exc

    def _bearer(self) -> str:
        if self.provider == "qwen":
            try:
                return self._oauth.access_token()
            except LoginRequired as exc:
                raise AdvisorAuthError(f"{exc} (Qwen OAuth needs a Plus/Pro subscription)") from exc
        key = os.environ.get(self.api_key_env, "")
        if not key:
            raise AdvisorAuthError(
                f"environment variable {self.api_key_env} is not set; "
                "export an API key or use --advisor qwen with awvt login"
            )
        return key

    def review(self, observations: dict, plan: list[PlannedCheck]) -> list[PlannedCheck]:
        self.last_error = None
        try:
            payload = self._build_payload(observations, plan)
            resp = self._http.post(
                self.base_url + "/chat/completions",
                headers={
                    AUTH_HEADER: BEARER_PREFIX + self._bearer(),
                    "Content-Type": "application/json",
                },
                json=payload,
            )
            if resp.status_code != 200:
                raise RuntimeError(f"LLM endpoint returned HTTP {resp.status_code}")
            content = resp.json()["choices"][0]["message"]["content"]
            revised = self._parse(content, plan)
            return revised or plan
        except Exception as exc:
            self.last_error = f"{type(exc).__name__}: {exc}"
            return plan

    def _build_payload(self, observations: dict, plan: list[PlannedCheck]) -> dict:
        user = json.dumps(
            {
                "observations": sanitize_observations(observations),
                "current_plan": [{"check_id": p.check_id, "reason": p.reason} for p in plan],
            },
            indent=2,
        )
        return {
            "model": self.model,
            "temperature": 0,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user},
            ],
        }

    @staticmethod
    def _parse(content: str, plan: list[PlannedCheck]) -> list[PlannedCheck]:
        text = content.strip()
        fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, re.S)
        if fence:
            text = fence.group(1)
        else:
            start, end = text.find("{"), text.rfind("}")
            if start >= 0 and end > start:
                text = text[start : end + 1]
        data = json.loads(text)
        entries = data.get("plan")
        if not isinstance(entries, list):
            return []
        by_id = {p.check_id: p for p in plan}
        out: list[PlannedCheck] = []
        seen: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                continue
            check_id = entry.get("check_id")
            if check_id in by_id and check_id not in seen:
                seen.add(check_id)
                reason = str(entry.get("reason") or by_id[check_id].reason)[:500]
                out.append(PlannedCheck(check_id, reason, by_id[check_id].args))
        return out
