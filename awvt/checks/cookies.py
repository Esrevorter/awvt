from __future__ import annotations

from ..models import Finding, Severity
from ..utils import url_origin
from .base import Check, ScanContext, register

SESSION_HINTS = ("sess", "sid", "token", "auth", "jwt")


@register
class CookiesCheck(Check):
    id = "cookies"
    title = "Cookie attribute audit"
    kind = "passive"
    min_profile = "passive"

    async def run(self, ctx: ScanContext, origins: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple] = set()
        for page in ctx.pages:
            origin = url_origin(page.url)
            for key, value in page.raw_headers:
                if key != "set-cookie":
                    continue
                parts = [p.strip() for p in value.split(";")]
                name = parts[0].split("=", 1)[0]
                attrs = {p.lower() for p in parts[1:]}
                attr_names = {a.split("=", 1)[0] for a in attrs}
                session_like = any(h in name.lower() for h in SESSION_HINTS)
                issues = []
                if session_like and "httponly" not in attr_names:
                    issues.append(("Session cookie missing HttpOnly", Severity.MEDIUM, "CWE-1004",
                                   "Set HttpOnly on session cookies."))
                if origin.startswith("https://") and "secure" not in attr_names:
                    issues.append(("Cookie missing Secure flag on HTTPS origin", Severity.MEDIUM, "CWE-614",
                                   "Set the Secure attribute."))
                if "samesite" not in attr_names:
                    issues.append(("Cookie missing SameSite attribute", Severity.LOW, "CWE-1275",
                                   "Set SameSite=Lax or Strict unless cross-site usage is required."))
                for title, severity, cwe, fix in issues:
                    dedupe = (origin, name, title)
                    if dedupe in seen:
                        continue
                    seen.add(dedupe)
                    findings.append(Finding(
                        check_id=self.id, title=title, severity=severity, url=page.url,
                        param=name, detail=f"Cookie '{name}' on {origin}: {title.lower()}.",
                        evidence=f"set-cookie: {parts[0]}=<redacted>; {', '.join(sorted(attrs)) or 'no attributes'}",
                        remediation=fix, cwe=cwe,
                    ))
        return findings
