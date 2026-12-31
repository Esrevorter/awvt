from __future__ import annotations

from ..models import Finding, Param, Severity
from ..utils import mutate_param, snippet
from .base import Check, ScanContext, register

CANARIES = ("{{1337*1337}}", "${1337*1337}")
PRODUCT = "1787569"


@register
class SstiCheck(Check):
    id = "ssti"
    title = "Server-side template injection canary"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        findings: list[Finding] = []
        for param in params:
            baseline = await ctx.client.get(mutate_param(param.url, param.name, param.sample or "awvt"))
            if baseline is not None and PRODUCT in baseline.body:
                continue
            for canary in CANARIES:
                url = mutate_param(param.url, param.name, canary)
                resp = await ctx.client.get(url)
                if resp is not None and PRODUCT in resp.body:
                    findings.append(Finding(
                        check_id=self.id, title="Template expression evaluated server-side (SSTI)",
                        severity=Severity.HIGH, url=url, param=param.name, cwe="CWE-1336",
                        detail=f"An arithmetic canary injected via '{param.name}' was evaluated (1337*1337 -> {PRODUCT}), indicating template injection. Harmless arithmetic only.",
                        evidence=snippet(resp.body, PRODUCT),
                        remediation="Never render untrusted input as template source; use logic-less templates or sandboxed rendering.",
                    ))
                    break
        return findings
