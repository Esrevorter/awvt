from __future__ import annotations

from ..inject import send_param
from ..models import Finding, Param, Severity
from .base import Check, ScanContext, register

CANARY_HEADER = "x-awvt-canary"


@register
class CrlfCheck(Check):
    id = "crlf"
    title = "CRLF / response header injection"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        findings: list[Finding] = []
        for param in params:
            value = param.sample + "\r\nX-AWVT-Canary: 1"
            resp = await send_param(ctx.client, param, value)
            if resp is not None and resp.header(CANARY_HEADER):
                findings.append(Finding(
                    check_id=self.id, title="CRLF injection into response headers",
                    severity=Severity.HIGH, url=resp.url, param=param.name, cwe="CWE-113",
                    detail=f"CRLF sequences in '{param.name}' injected a harmless marker header into the response.",
                    evidence="X-AWVT-Canary: 1 present in response headers",
                    remediation="Strip or encode CR/LF in any value written to response headers.",
                ))
        return findings
