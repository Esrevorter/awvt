from __future__ import annotations

from dataclasses import dataclass, field

from ..config import Config
from ..http_client import HttpClient
from ..models import Finding, Page, Param
from ..scope import ScopeGuard

CHECKS: dict[str, "Check"] = {}


def register(cls):
    CHECKS[cls.id] = cls()
    return cls


@dataclass
class ScanContext:
    client: HttpClient
    scope: ScopeGuard
    cfg: Config
    profile: str
    pages: list[Page] = field(default_factory=list)
    params: list[Param] = field(default_factory=list)
    origins: list[str] = field(default_factory=list)
    tech: dict = field(default_factory=dict)


class Check:
    id: str = ""
    title: str = ""
    kind: str = "passive"
    min_profile: str = "passive"

    async def run(self, ctx: ScanContext, **args) -> list[Finding]:
        raise NotImplementedError
