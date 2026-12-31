from __future__ import annotations

import re

from ..models import Finding, Severity
from ..utils import snippet
from .base import Check, ScanContext, register

PROBES = [
    ("/.git/HEAD", r"^ref: refs/", "Git repository metadata exposed", Severity.HIGH, "CWE-538"),
    ("/.git/config", r"\[core\]", "Git configuration exposed", Severity.HIGH, "CWE-538"),
    ("/.env", r"(?m)^[A-Z0-9_]+=", "Environment file exposed", Severity.HIGH, "CWE-538"),
    ("/.svn/entries", r"^\s*(\d+\s*)+$|^<\?xml", "SVN metadata exposed", Severity.MEDIUM, "CWE-538"),
    ("/server-status", r"Apache Server Status", "Server status page exposed", Severity.MEDIUM, "CWE-200"),
    ("/.DS_Store", r"^\x00\x00\x00\x01Bud1", "macOS .DS_Store exposed", Severity.LOW, "CWE-538"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "phpinfo page exposed", Severity.MEDIUM, "CWE-200"),
    ("/backup.sql", r"CREATE TABLE|INSERT INTO", "Database backup exposed", Severity.HIGH, "CWE-530"),
    ("/.htaccess", r"RewriteEngine|AuthType", "Apache .htaccess exposed", Severity.MEDIUM, "CWE-538"),
    ("/web.config", r"<configuration", "IIS web.config exposed", Severity.MEDIUM, "CWE-538"),
]
LISTING_DIRS = ("/uploads/", "/images/", "/assets/", "/backup/", "/files/")
LISTING_RE = re.compile(r"Index of /|<title>Directory listing", re.I)


@register
class SensitiveFilesCheck(Check):
    id = "sensitive_files"
    title = "Exposed files and directory listings"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, origins: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        for origin in origins:
            for path, pattern, title, severity, cwe in PROBES:
                url = origin + path
                resp = await ctx.client.get(url)
                if resp is None or resp.status != 200:
                    continue
                match = re.search(pattern, resp.body)
                if match:
                    findings.append(Finding(
                        check_id=self.id, title=title, severity=severity, url=url,
                        detail=f"{title}: {path} returned HTTP 200 with matching content.",
                        evidence=snippet(resp.body, match.group(0)), cwe=cwe,
                        remediation="Remove the file from the web root or deny access at the server.",
                    ))
            for path in LISTING_DIRS:
                url = origin + path
                resp = await ctx.client.get(url)
                if resp is None or resp.status != 200:
                    continue
                match = LISTING_RE.search(resp.body)
                if match:
                    findings.append(Finding(
                        check_id=self.id, title="Directory listing enabled",
                        severity=Severity.LOW, url=url,
                        detail=f"{path} renders a directory index.",
                        evidence=snippet(resp.body, match.group(0)), cwe="CWE-548",
                        remediation="Disable directory indexing for this path.",
                    ))
        return findings
