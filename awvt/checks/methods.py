from __future__ import annotations

from ..models import Finding, Severity
from ..utils import rand_token
from .base import Check, ScanContext, register

RISKY_METHODS = {"PUT", "DELETE", "TRACE", "CONNECT"}


@register
class MethodsCheck(Check):
    id = "methods"
    title = "HTTP method enumeration"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, origins: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for origin in origins:
            url = origin + "/"
            resp = await ctx.client.request("OPTIONS", url)
            if resp is not None:
                advertised = resp.header("allow") + "," + resp.header("access-control-allow-methods")
                methods = {m.strip().upper() for m in advertised.split(",") if m.strip()}
                risky = sorted(methods & (RISKY_METHODS - {"TRACE"}))
                if risky:
                    findings.append(Finding(
                        check_id=self.id, title="Potentially risky HTTP methods advertised",
                        severity=Severity.LOW, url=url,
                        detail=f"OPTIONS advertises: {', '.join(risky)}.",
                        evidence=f"Allow: {resp.header('allow')}", cwe="CWE-650",
                        remediation="Disable methods the application does not need.",
                    ))
            token = rand_token(10)
            trace = await ctx.client.request("TRACE", url, headers={"X-Awvt-Trace": token})
            if trace is not None and trace.status == 200 and token in trace.body:
                findings.append(Finding(
                    check_id=self.id, title="TRACE enabled and reflects requests (XST)",
                    severity=Severity.MEDIUM, url=url,
                    detail="TRACE echoes request headers, which can aid cross-site tracing attacks.",
                    evidence=f"X-Awvt-Trace: {token} reflected in response body", cwe="CWE-693",
                    remediation="Disable the TRACE method.",
                ))
        return findings
