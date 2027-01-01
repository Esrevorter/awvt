from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from .checks.base import CHECKS
from .config import PROFILE_RANK, Config
from .models import Param

REDIRECT_PARAM_NAMES = {
    "url", "next", "redirect", "redirect_url", "redirect_uri", "return", "returnto",
    "return_url", "dest", "destination", "goto", "target", "rurl", "continue", "u",
}
FILE_PARAM_NAMES = {
    "file", "path", "page", "template", "doc", "document", "include", "load",
    "folder", "filename", "name", "view", "layout",
}


@dataclass
class PlannedCheck:
    check_id: str
    reason: str
    args: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {"check_id": self.check_id, "reason": self.reason, "args": _safe_args(self.args)}


def _safe_args(args: dict) -> dict:
    out = {}
    for key, value in args.items():
        if isinstance(value, list) and value and isinstance(value[0], Param):
            out[key] = [f"{p.url}?{p.name}" for p in value]
        else:
            out[key] = value
    return out


class Advisor(Protocol):
    """Optional hook for an LLM or human reviewer to adjust the plan.

    The default agent is fully deterministic and works offline. An advisor
    receives observations and the proposed plan, and returns a revised plan.
    The agent re-validates every returned entry against the check registry
    and the active profile, so an advisor cannot widen scope or profile.
    """

    def review(self, observations: dict, plan: list[PlannedCheck]) -> list[PlannedCheck]: ...


class Planner:
    def __init__(self, cfg: Config):
        self.cfg = cfg

    def enabled(self, check_id: str) -> bool:
        check = CHECKS[check_id]
        return PROFILE_RANK[self.cfg.profile] >= PROFILE_RANK[check.min_profile]

    def plan_passive(self, origins: list[str], page_count: int) -> list[PlannedCheck]:
        plan: list[PlannedCheck] = []
        https_origins = [o for o in origins if o.startswith("https://")]
        candidates = [
            ("headers", {"origins": origins}, f"{page_count} pages crawled across {len(origins)} origin(s) -> audit security headers per origin"),
            ("cookies", {"origins": origins}, "inspect Set-Cookie flags on crawled responses"),
            ("disclosure", {}, f"scan {page_count} crawled response bodies for error/debug signatures"),
        ]
        if https_origins:
            candidates.append(("tls", {"origins": https_origins}, f"{len(https_origins)} HTTPS origin(s) -> certificate and protocol review"))
        for check_id, args, reason in candidates:
            if self.enabled(check_id):
                plan.append(PlannedCheck(check_id, reason, args))
        return plan

    def plan_active(self, origins: list[str], params: list[Param]) -> list[PlannedCheck]:
        plan: list[PlannedCheck] = []
        redirect_params = [p for p in params if p.name.lower() in REDIRECT_PARAM_NAMES]
        file_params = [p for p in params if p.name.lower() in FILE_PARAM_NAMES]
        candidates = [
            ("cors", {"origins": origins}, f"probe CORS policy with a synthetic Origin on {len(origins)} origin(s)"),
            ("sensitive_files", {"origins": origins}, "read-only GET probes for commonly exposed files and directory listings"),
            ("methods", {"origins": origins}, "OPTIONS/TRACE method enumeration per origin"),
            ("reflection", {"params": params}, f"{len(params)} injectable parameter(s) discovered -> unescaped-reflection (XSS) canaries"),
            ("sqli", {"params": params}, f"{len(params)} parameter(s) -> quote-based SQL error probes"),
            ("sqli_boolean", {"params": params}, f"{len(params)} parameter(s) -> true/false condition differential (blind SQLi)"),
            ("ssti", {"params": params}, f"{len(params)} parameter(s) -> arithmetic template canaries"),
            ("crlf", {"params": params}, f"{len(params)} parameter(s) -> response-header injection canary"),
            ("redirect", {"params": redirect_params}, f"redirect-like parameters: {', '.join(sorted({p.name for p in redirect_params})) or 'none'}"),
            ("traversal", {"params": file_params}, f"file-like parameters: {', '.join(sorted({p.name for p in file_params})) or 'none'}"),
        ]
        if self.cfg.profile == "extended" and params:
            limit = self.cfg.active.max_time_probe_params
            candidates.append((
                "sqli_time",
                {"params": params[:limit]},
                f"time-based blind SQLi confirmation on up to {limit} parameter(s), {self.cfg.active.time_probe_seconds}s capped delays",
            ))
        for check_id, args, reason in candidates:
            if not self.enabled(check_id):
                continue
            if "params" in args and not args["params"]:
                continue
            plan.append(PlannedCheck(check_id, reason, args))
        return plan

    def validate_plan(self, plan: list[PlannedCheck]) -> list[PlannedCheck]:
        return [p for p in plan if p.check_id in CHECKS and self.enabled(p.check_id)]
