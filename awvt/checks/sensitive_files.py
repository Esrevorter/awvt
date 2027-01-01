from __future__ import annotations

import re
from urllib.parse import urlsplit

from ..models import Finding, Severity
from ..utils import snippet
from .base import Check, ScanContext, register

PROBES = [
    ("/.git/HEAD", r"^ref: refs/", "Git repository metadata exposed", Severity.HIGH, "CWE-538"),
    ("/.git/config", r"\[core\]", "Git configuration exposed", Severity.HIGH, "CWE-538"),
    ("/.git/index", r"^DIRC", "Git index exposed", Severity.HIGH, "CWE-538"),
    ("/.env", r"(?m)^[A-Z0-9_]+=", "Environment file exposed", Severity.HIGH, "CWE-538"),
    ("/.env.backup", r"(?m)^[A-Z0-9_]+=", "Environment backup exposed", Severity.HIGH, "CWE-538"),
    ("/.env.old", r"(?m)^[A-Z0-9_]+=", "Environment backup exposed", Severity.HIGH, "CWE-538"),
    ("/.svn/entries", r"^\s*(\d+\s*)+$|^<\?xml", "SVN metadata exposed", Severity.MEDIUM, "CWE-538"),
    ("/.svn/wc.db", r"^SQLite format 3", "SVN working-copy database exposed", Severity.HIGH, "CWE-538"),
    ("/CVS/Root", r":pserver:", "CVS metadata exposed", Severity.MEDIUM, "CWE-538"),
    ("/server-status", r"Apache Server Status", "Server status page exposed", Severity.MEDIUM, "CWE-200"),
    ("/server-info", r"Apache Server Information", "Server info page exposed", Severity.MEDIUM, "CWE-200"),
    ("/nginx_status", r"Active connections", "Nginx status page exposed", Severity.LOW, "CWE-200"),
    ("/.DS_Store", r"^\x00\x00\x00\x01Bud1", "macOS .DS_Store exposed", Severity.LOW, "CWE-538"),
    ("/phpinfo.php", r"phpinfo\(\)|PHP Version", "phpinfo page exposed", Severity.MEDIUM, "CWE-200"),
    ("/info.php", r"phpinfo\(\)|PHP Version", "phpinfo page exposed", Severity.MEDIUM, "CWE-200"),
    ("/backup.sql", r"CREATE TABLE|INSERT INTO", "Database backup exposed", Severity.HIGH, "CWE-530"),
    ("/db.sql", r"CREATE TABLE|INSERT INTO", "Database backup exposed", Severity.HIGH, "CWE-530"),
    ("/database.sql", r"CREATE TABLE|INSERT INTO", "Database backup exposed", Severity.HIGH, "CWE-530"),
    ("/dump.sql", r"CREATE TABLE|INSERT INTO", "Database backup exposed", Severity.HIGH, "CWE-530"),
    ("/dump.rdb", r"^REDIS", "Redis dump exposed", Severity.HIGH, "CWE-530"),
    ("/backup.zip", r"^PK\x03\x04", "Archive backup exposed", Severity.HIGH, "CWE-530"),
    ("/www.zip", r"^PK\x03\x04", "Archive backup exposed", Severity.HIGH, "CWE-530"),
    ("/site.zip", r"^PK\x03\x04", "Archive backup exposed", Severity.HIGH, "CWE-530"),
    ("/backup.tar.gz", r"^\x1f\x8b", "Archive backup exposed", Severity.HIGH, "CWE-530"),
    ("/.htaccess", r"RewriteEngine|AuthType", "Apache .htaccess exposed", Severity.MEDIUM, "CWE-538"),
    ("/web.config", r"<configuration", "IIS web.config exposed", Severity.MEDIUM, "CWE-538"),
    ("/WEB-INF/web.xml", r"<web-app", "Java web.xml exposed", Severity.HIGH, "CWE-538"),
    ("/crossdomain.xml", r"<cross-domain-policy", "Flash cross-domain policy exposed", Severity.LOW, "CWE-942"),
    ("/clientaccesspolicy.xml", r"<access-policy", "Silverlight access policy exposed", Severity.LOW, "CWE-942"),
    ("/.well-known/security.txt", r"(?m)^Contact:", "security.txt published", Severity.INFO, "CWE-200"),
    ("/composer.json", r'"require"\s*:', "Dependency manifest exposed", Severity.LOW, "CWE-200"),
    ("/package.json", r'"dependencies"\s*:', "Dependency manifest exposed", Severity.LOW, "CWE-200"),
    ("/config.json", r'"(password|secret|api_?key)"\s*:', "Configuration with secrets exposed", Severity.HIGH, "CWE-538"),
    ("/credentials.json", r'"(password|secret|private_key|api_?key)"\s*:', "Credentials file exposed", Severity.HIGH, "CWE-538"),
    ("/.vscode/sftp.json", r'"host"', "Editor deployment config exposed", Severity.MEDIUM, "CWE-538"),
    ("/.idea/workspace.xml", r"<project", "IDE workspace file exposed", Severity.LOW, "CWE-538"),
    ("/adminer.php", r"Adminer", "Adminer database tool exposed", Severity.MEDIUM, "CWE-200"),
    ("/phpmyadmin/", r"phpMyAdmin", "phpMyAdmin exposed", Severity.MEDIUM, "CWE-200"),
    ("/actuator", r'"_links"', "Spring actuator index exposed", Severity.MEDIUM, "CWE-200"),
    ("/actuator/health", r'"status"\s*:\s*"(UP|DOWN)"', "Spring actuator health exposed", Severity.LOW, "CWE-200"),
    ("/actuator/env", r"propertySources|activeProfiles", "Spring actuator env exposed", Severity.HIGH, "CWE-200"),
    ("/_profiler", r"Symfony Profiler|sf-toolbar", "Symfony profiler exposed", Severity.MEDIUM, "CWE-489"),
    ("/elmah.axd", r"ELMAH|Error Log", "ELMAH error log exposed", Severity.MEDIUM, "CWE-209"),
    ("/trace.axd", r"ASP\.NET Trace|Request Details", "ASP.NET trace exposed", Severity.MEDIUM, "CWE-209"),
    ("/admin/", r"(?i)<title>[^<]*(admin|dashboard)", "Admin interface reachable", Severity.LOW, "CWE-200"),
    ("/admin.php", r"(?i)<title>[^<]*admin", "Admin interface reachable", Severity.LOW, "CWE-200"),
    ("/install.php", r"(?i)<title>[^<]*(install|setup)", "Installer left reachable", Severity.LOW, "CWE-489"),
]
LISTING_DIRS = (
    "/uploads/", "/images/", "/assets/", "/backup/", "/files/",
    "/logs/", "/tmp/", "/data/", "/media/", "/static/",
)
LISTING_RE = re.compile(r"Index of /|<title>Directory listing", re.I)

BACKUP_SUFFIXES = (".bak", ".old", "~", ".swp")
DYNAMIC_EXTS = (".php", ".asp", ".aspx", ".jsp")
STATIC_EXTS = (".html", ".htm", ".js", ".css", ".xml", ".txt", ".png", ".jpg", ".svg", ".ico")
CODE_MARKERS = re.compile(r"<\?php|<\?=|<%[@=]|CREATE TABLE")
SWAP_MARKER = re.compile(r"b0VIM")
MAX_BACKUP_PAGES = 10


@register
class SensitiveFilesCheck(Check):
    id = "sensitive_files"
    title = "Exposed files, backups and directory listings"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, origins: list[str]) -> list[Finding]:
        findings: list[Finding] = []
        probed: set[str] = set()

        async def probe(url: str, pattern: str, title: str, severity: Severity, cwe: str, detail: str):
            if url in probed:
                return
            probed.add(url)
            resp = await ctx.client.get(url)
            if resp is None or resp.status != 200:
                return
            match = re.search(pattern, resp.body)
            if match:
                findings.append(Finding(
                    check_id=self.id, title=title, severity=severity, url=url,
                    detail=detail, evidence=snippet(resp.body, match.group(0)), cwe=cwe,
                    remediation="Remove the file from the web root or deny access at the server.",
                ))

        for origin in origins:
            for path, pattern, title, severity, cwe in PROBES:
                await probe(origin + path, pattern, title, severity, cwe,
                            f"{title}: {path} returned HTTP 200 with matching content.")
            for path in LISTING_DIRS:
                url = origin + path
                if url in probed:
                    continue
                probed.add(url)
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

        backup_pages = 0
        for page in ctx.pages:
            if backup_pages >= MAX_BACKUP_PAGES:
                break
            path = urlsplit(page.url).path
            if path in ("", "/") or path.endswith("/"):
                continue
            lower = path.lower()
            if lower.endswith(STATIC_EXTS):
                continue
            if not (lower.endswith(DYNAMIC_EXTS) or "." not in path.rsplit("/", 1)[-1]):
                continue
            backup_pages += 1
            origin = f"{urlsplit(page.url).scheme}://{urlsplit(page.url).netloc}"
            for suffix in BACKUP_SUFFIXES:
                pattern = SWAP_MARKER if suffix == ".swp" else CODE_MARKERS
                await probe(
                    origin + path + suffix, pattern.pattern,
                    "Backup/source file exposed", Severity.HIGH, "CWE-530",
                    f"{path + suffix} returned HTTP 200 with source-code markers.",
                )
        return findings
