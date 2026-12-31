from __future__ import annotations

import re

from ..models import Finding, Param, Severity
from ..utils import mutate_param, snippet
from .base import Check, ScanContext, register

SQL_ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",
    r"warning: mysql_",
    r"mysqli?_(fetch|query|num_rows)",
    r"unclosed quotation mark after the character string",
    r"quoted string not properly terminated",
    r"pg_query\(\)|pg_exec\(\)",
    r"PSQLException",
    r"ORA-\d{5}",
    r"SQLite3?::",
    r"sqlite3\.OperationalError",
    r"SQLSTATE\[",
    r"Microsoft OLE DB Provider for",
    r"ODBC SQL Server Driver",
]
ERROR_RE = re.compile("|".join(SQL_ERROR_SIGNATURES), re.I)


@register
class SqliErrorCheck(Check):
    id = "sqli"
    title = "SQL error-based injection probe"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        findings: list[Finding] = []
        for param in params:
            for quote in ("'", '"'):
                url = mutate_param(param.url, param.name, param.sample + quote)
                resp = await ctx.client.get(url)
                if resp is None:
                    continue
                match = ERROR_RE.search(resp.body)
                if match:
                    findings.append(Finding(
                        check_id=self.id, title="SQL error triggered by injected quote (SQLi)",
                        severity=Severity.HIGH, url=url, param=param.name, cwe="CWE-89",
                        detail=f"Appending {quote!r} to '{param.name}' produced a database error, indicating unsanitized input in a query.",
                        evidence=snippet(resp.body, match.group(0)),
                        remediation="Use parameterized queries / prepared statements; never concatenate input into SQL.",
                    ))
                    break
        return findings


@register
class SqliTimeCheck(Check):
    id = "sqli_time"
    title = "Time-based blind SQLi probe"
    kind = "active"
    min_profile = "extended"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        delay = ctx.cfg.active.time_probe_seconds
        findings: list[Finding] = []
        for param in params:
            baseline = await ctx.client.get(mutate_param(param.url, param.name, param.sample or "1"))
            if baseline is None or baseline.elapsed > delay * 0.5:
                continue
            payloads = [
                f"{param.sample}' AND SLEEP({delay})-- -",
                f"{param.sample}';SELECT PG_SLEEP({delay})-- -",
                f"{param.sample}' WAITFOR DELAY '0:0:{delay}'-- -",
            ]
            for payload in payloads:
                url = mutate_param(param.url, param.name, payload)
                first = await ctx.client.get(url)
                if first is None or first.elapsed < delay * 0.85:
                    continue
                confirm = await ctx.client.get(url)
                if confirm is not None and confirm.elapsed >= delay * 0.85:
                    findings.append(Finding(
                        check_id=self.id, title="Response delay correlates with SQL sleep payload",
                        severity=Severity.MEDIUM, url=url, param=param.name, cwe="CWE-89",
                        confidence="suspected",
                        detail=(
                            f"Baseline {baseline.elapsed:.2f}s; payload delayed responses "
                            f"{first.elapsed:.2f}s and {confirm.elapsed:.2f}s (requested {delay}s), twice."
                        ),
                        evidence=f"payload: {payload}",
                        remediation="Use parameterized queries. Verify manually in an authorized engagement before exploiting.",
                    ))
                    break
        return findings
