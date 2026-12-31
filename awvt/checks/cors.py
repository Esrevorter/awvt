from __future__ import annotations

from ..models import Finding, Severity
from .base import Check, ScanContext, register

PROBE_ORIGIN = "https://awvt-cors-probe.invalid"


@register
class CorsCheck(Check):
    id = "cors"
    title = "CORS policy probe"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, origins: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for origin in origins:
            for probe in (PROBE_ORIGIN, "null"):
                resp = await ctx.client.get(origin + "/", headers={"Origin": probe})
                if resp is None:
                    continue
                acao = resp.header("access-control-allow-origin")
                credentialed = resp.header("access-control-allow-credentials").lower() == "true"
                if acao == probe and credentialed:
                    findings.append(Finding(
                        check_id=self.id, title="CORS reflects arbitrary origin with credentials",
                        severity=Severity.HIGH, url=origin + "/", cwe="CWE-942",
                        detail="The server reflects any Origin and allows credentials, letting any site read authenticated responses.",
                        evidence=f"Origin: {probe} -> Access-Control-Allow-Origin: {acao}, Access-Control-Allow-Credentials: true",
                        remediation="Validate Origin against a strict allowlist; never combine reflection with credentials.",
                    ))
                elif acao == probe:
                    findings.append(Finding(
                        check_id=self.id, title="CORS reflects arbitrary origin",
                        severity=Severity.MEDIUM, url=origin + "/", cwe="CWE-942",
                        detail="The server reflects any Origin, exposing responses to arbitrary sites (without credentials).",
                        evidence=f"Origin: {probe} -> Access-Control-Allow-Origin: {acao}",
                        remediation="Validate Origin against a strict allowlist.",
                    ))
                elif acao == "*" and credentialed:
                    findings.append(Finding(
                        check_id=self.id, title="CORS wildcard with credentials",
                        severity=Severity.MEDIUM, url=origin + "/", cwe="CWE-942",
                        detail="Wildcard Access-Control-Allow-Origin combined with Access-Control-Allow-Credentials is a misconfiguration.",
                        evidence="Access-Control-Allow-Origin: *, Access-Control-Allow-Credentials: true",
                        remediation="Remove the wildcard or the credentials flag.",
                    ))
        return findings
