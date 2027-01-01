from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

import yaml

PROFILES = ("passive", "safe", "extended")
PROFILE_RANK = {name: i for i, name in enumerate(PROFILES)}


class ConfigError(Exception):
    pass


class AuthorizationError(Exception):
    pass


@dataclass
class Authorization:
    confirmed: bool = False
    owner: str = ""
    reference: str = ""


@dataclass
class ScopeCfg:
    targets: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    allow_subdomains: bool = False
    exclude_paths: list[str] = field(default_factory=list)
    max_pages: int = 50
    max_depth: int = 3
    max_params: int = 40
    request_budget: int = 500
    respect_robots: bool = True
    verify_tls: bool = True


@dataclass
class Limits:
    requests_per_second: float = 5.0
    concurrency: int = 4
    timeout_seconds: float = 15.0


@dataclass
class ActiveCfg:
    allow_form_post: bool = False
    time_probe_seconds: int = 3
    max_time_probe_params: int = 5


@dataclass
class ReportCfg:
    out_dir: str = "reports"
    formats: list[str] = field(default_factory=lambda: ["json", "markdown"])


@dataclass
class AdvisorCfg:
    provider: str = "none"  # none | qwen (OAuth subscription) | qwen-api (API key)
    model: str = ""
    base_url: str = ""
    api_key_env: str = "DASHSCOPE_API_KEY"
    timeout_seconds: float = 60.0


@dataclass
class Config:
    authorization: Authorization = field(default_factory=Authorization)
    scope: ScopeCfg = field(default_factory=ScopeCfg)
    limits: Limits = field(default_factory=Limits)
    active: ActiveCfg = field(default_factory=ActiveCfg)
    report: ReportCfg = field(default_factory=ReportCfg)
    advisor: AdvisorCfg = field(default_factory=AdvisorCfg)
    profile: str = "safe"


def _build(cls, data: dict, section: str):
    if data is None:
        return cls()
    if not isinstance(data, dict):
        raise ConfigError(f"section '{section}' must be a mapping")
    known = {f for f in cls.__dataclass_fields__}
    unknown = set(data) - known
    if unknown:
        raise ConfigError(f"unknown keys in '{section}': {sorted(unknown)}")
    return cls(**data)


def load_config(path: str | Path) -> Config:
    raw = yaml.safe_load(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict):
        raise ConfigError("config file must contain a YAML mapping")
    known = {"authorization", "scope", "limits", "active", "report", "advisor", "profile"}
    unknown = set(raw) - known
    if unknown:
        raise ConfigError(f"unknown top-level keys: {sorted(unknown)}")
    cfg = Config(
        authorization=_build(Authorization, raw.get("authorization"), "authorization"),
        scope=_build(ScopeCfg, raw.get("scope"), "scope"),
        limits=_build(Limits, raw.get("limits"), "limits"),
        active=_build(ActiveCfg, raw.get("active"), "active"),
        report=_build(ReportCfg, raw.get("report"), "report"),
        advisor=_build(AdvisorCfg, raw.get("advisor"), "advisor"),
        profile=raw.get("profile", "safe"),
    )
    validate(cfg)
    return cfg


def validate(cfg: Config) -> None:
    if cfg.profile not in PROFILES:
        raise ConfigError(f"profile must be one of {PROFILES}, got '{cfg.profile}'")
    if not cfg.scope.targets:
        raise ConfigError("scope.targets must list at least one target URL")
    for target in cfg.scope.targets:
        parts = urlsplit(target)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ConfigError(f"target must be an absolute http(s) URL: {target!r}")
    if not cfg.authorization.confirmed:
        raise ConfigError(
            "authorization.confirmed must be true: only scan systems you are "
            "explicitly authorized to test"
        )
    if not cfg.authorization.owner.strip():
        raise ConfigError("authorization.owner must name the authorizing party")
    if cfg.limits.requests_per_second <= 0:
        raise ConfigError("limits.requests_per_second must be > 0")
    if cfg.limits.concurrency < 1:
        raise ConfigError("limits.concurrency must be >= 1")
    if cfg.scope.request_budget < 1:
        raise ConfigError("scope.request_budget must be >= 1")
    if cfg.active.time_probe_seconds < 1 or cfg.active.time_probe_seconds > 5:
        raise ConfigError("active.time_probe_seconds must be between 1 and 5")
    if cfg.advisor.provider not in ("none", "qwen", "qwen-api"):
        raise ConfigError("advisor.provider must be one of: none, qwen, qwen-api")
    if cfg.advisor.timeout_seconds <= 0:
        raise ConfigError("advisor.timeout_seconds must be > 0")
