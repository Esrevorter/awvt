from __future__ import annotations

import re

from ..models import Finding, Param, Severity
from ..utils import mutate_param, snippet
from .base import Check, ScanContext, register

CANARY = "https://awvt-redirect.invalid/probe"
CLIENT_REDIRECT_RE = re.compile(
    r"http-equiv=[\"']refresh|window\.location|location\.href|location\.replace", re.I
)
REDIRECT_CODES = {301, 302, 303, 307, 308}


@register
class RedirectCheck(Check):
    id = "redirect"
    title = "Open redirect probe"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        findings: list[Finding] = []
        for param in params:
            url = mutate_param(param.url, param.name, CANARY)
            resp = await ctx.client.get(url)
            if resp is None:
                continue
            location = resp.header("location")
            if resp.status in REDIRECT_CODES and CANARY in location:
                findings.append(Finding(
                    check_id=self.id, title="Open redirect",
                    severity=Severity.HIGH, url=url, param=param.name, cwe="CWE-601",
                    detail=f"Parameter '{param.name}' controls the redirect target; the server redirected to an arbitrary external URL (not followed).",
                    evidence=f"HTTP {resp.status} Location: {location}",
                    remediation="Allowlist redirect targets or use relative paths / indirect reference maps.",
                ))
                continue
            if CANARY in resp.body:
                match = CLIENT_REDIRECT_RE.search(resp.body)
                if match:
                    findings.append(Finding(
                        check_id=self.id, title="Client-side open redirect",
                        severity=Severity.MEDIUM, url=url, param=param.name, cwe="CWE-601",
                        detail=f"Parameter '{param.name}' is embedded in a client-side redirect mechanism.",
                        evidence=snippet(resp.body, CANARY),
                        remediation="Validate redirect destinations server-side; avoid user-controlled location assignments.",
                    ))
        return findings
