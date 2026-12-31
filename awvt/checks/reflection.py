from __future__ import annotations

import re

from ..models import Finding, Param, Severity
from ..utils import mutate_param, rand_token, snippet
from .base import Check, ScanContext, register

SCRIPT_BLOCK_RE = re.compile(r"<script[^>]*>(.*?)</script>", re.S | re.I)


def _in_script(body: str, needle: str) -> bool:
    idx = body.find(needle)
    if idx < 0:
        return False
    for match in SCRIPT_BLOCK_RE.finditer(body):
        if match.start(1) <= idx < match.end(1):
            return True
    return False


@register
class ReflectionCheck(Check):
    id = "reflection"
    title = "Reflected XSS canary"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        findings: list[Finding] = []
        for param in params:
            canary = f"<{rand_token(8)}>"
            url = mutate_param(param.url, param.name, canary)
            resp = await ctx.client.get(url)
            if resp is not None and resp.is_html and canary in resp.body:
                context = "script" if _in_script(resp.body, canary) else "HTML"
                findings.append(Finding(
                    check_id=self.id, title="Unescaped reflection of input (reflected XSS)",
                    severity=Severity.HIGH, url=url, param=param.name, cwe="CWE-79",
                    detail=f"A unique angle-bracket canary injected via '{param.name}' was reflected unescaped in a {context} context.",
                    evidence=snippet(resp.body, canary),
                    remediation="Apply context-aware output encoding; enforce a Content-Security-Policy.",
                ))
                continue
            token = rand_token(10)
            url2 = mutate_param(param.url, param.name, token)
            resp2 = await ctx.client.get(url2)
            if resp2 is not None and resp2.is_html and _in_script(resp2.body, token):
                findings.append(Finding(
                    check_id=self.id, title="Input reflected inside script context",
                    severity=Severity.MEDIUM, url=url2, param=param.name, cwe="CWE-79",
                    confidence="suspected",
                    detail=f"Alphanumeric canary via '{param.name}' appears inside a <script> block; JS string-breakout may be possible.",
                    evidence=snippet(resp2.body, token),
                    remediation="Never interpolate untrusted input into scripts; use JSON encoding and CSP.",
                ))
        return findings
