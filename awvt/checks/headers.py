from __future__ import annotations

import re

from ..models import Finding, Severity
from ..utils import url_origin
from .base import Check, ScanContext, register


async def page_for_origin(ctx: ScanContext, origin: str):
    for page in ctx.pages:
        if url_origin(page.url) == origin:
            return page
    resp = await ctx.client.get(origin + "/")
    if resp is None:
        return None
    from ..models import Page

    return Page(resp.url, resp.status, resp.headers, resp.body, 0, raw_headers=resp.raw_headers)


def _page_header(page, name: str) -> str:
    for key, value in page.raw_headers:
        if key == name:
            return value
    return ""


@register
class HeadersCheck(Check):
    id = "headers"
    title = "Security header audit"
    kind = "passive"
    min_profile = "passive"

    async def run(self, ctx: ScanContext, origins: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for origin in origins:
            page = await page_for_origin(ctx, origin)
            if page is None:
                continue
            csp = _page_header(page, "content-security-policy")
            issues = []
            if not csp:
                issues.append(("Content-Security-Policy missing", Severity.MEDIUM, "CWE-693",
                               "Define a Content-Security-Policy appropriate for the application."))
            if origin.startswith("https://") and not _page_header(page, "strict-transport-security"):
                issues.append(("Strict-Transport-Security missing", Severity.MEDIUM, "CWE-319",
                               "Send Strict-Transport-Security with a suitable max-age on HTTPS responses."))
            if "nosniff" not in _page_header(page, "x-content-type-options").lower():
                issues.append(("X-Content-Type-Options nosniff missing", Severity.LOW, "CWE-16",
                               "Send X-Content-Type-Options: nosniff."))
            if not _page_header(page, "x-frame-options") and "frame-ancestors" not in csp.lower():
                issues.append(("Clickjacking protection missing", Severity.LOW, "CWE-1021",
                               "Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors."))
            if not _page_header(page, "referrer-policy"):
                issues.append(("Referrer-Policy missing", Severity.LOW, "CWE-200",
                               "Send a Referrer-Policy such as strict-origin-when-cross-origin."))
            for title, severity, cwe, fix in issues:
                findings.append(Finding(
                    check_id=self.id, title=title, severity=severity, url=page.url,
                    detail=f"{title} on responses from {origin}.",
                    evidence=f"status={page.status} server={_page_header(page, 'server')!r}",
                    remediation=fix, cwe=cwe,
                ))
            for header in ("server", "x-powered-by"):
                value = _page_header(page, header)
                if value and re.search(r"\d", value):
                    findings.append(Finding(
                        check_id=self.id, title=f"Version disclosure in {header}",
                        severity=Severity.LOW, url=page.url,
                        detail=f"The {header} header exposes software version information.",
                        evidence=f"{header}: {value}", cwe="CWE-200",
                        remediation="Suppress or genericize version banners.",
                    ))
        return findings
