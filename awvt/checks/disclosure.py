from __future__ import annotations

import re

from ..models import Finding, Severity
from ..utils import snippet
from .base import Check, ScanContext, register

SIGNATURES = [
    (r"Werkzeug Debugger", "Interactive Werkzeug debugger exposed", Severity.CRITICAL, "CWE-489"),
    (r"Traceback \(most recent call last\)", "Python stack trace disclosed", Severity.MEDIUM, "CWE-209"),
    (r"DEBUG\s*=\s*True", "Debug mode indicator disclosed", Severity.MEDIUM, "CWE-489"),
    (r"phpinfo\(\)", "phpinfo() output exposed", Severity.MEDIUM, "CWE-200"),
    (r"You have an error in your SQL syntax", "SQL error message disclosed", Severity.MEDIUM, "CWE-209"),
    (r"Warning: mysql_", "MySQL warning disclosed", Severity.MEDIUM, "CWE-209"),
    (r"java\.lang\.\w+Exception", "Java exception disclosed", Severity.MEDIUM, "CWE-209"),
    (r"System\.Web\.\w+Exception", "ASP.NET exception disclosed", Severity.MEDIUM, "CWE-209"),
    (r"Fatal error:.+on line \d+", "PHP fatal error disclosed", Severity.MEDIUM, "CWE-209"),
]


@register
class DisclosureCheck(Check):
    id = "disclosure"
    title = "Information disclosure in responses"
    kind = "passive"
    min_profile = "passive"

    async def run(self, ctx: ScanContext) -> list[Finding]:
        findings: list[Finding] = []
        seen: set[tuple] = set()
        for page in ctx.pages:
            for pattern, title, severity, cwe in SIGNATURES:
                match = re.search(pattern, page.body, re.I)
                if not match:
                    continue
                key = (page.url.split("?")[0], title)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(Finding(
                    check_id=self.id, title=title, severity=severity, url=page.url,
                    detail=f"{title} in a crawled response body.",
                    evidence=snippet(page.body, match.group(0)), cwe=cwe,
                    remediation="Disable debug output in production; return generic error pages and log details server-side.",
                ))
        return findings
