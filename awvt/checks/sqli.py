from __future__ import annotations

import re

from ..inject import body_similarity, send_param
from ..models import Finding, Param, Severity
from ..utils import snippet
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

DBMS_PATTERNS = [
    (re.compile(r"you have an error in your sql syntax|mysql|maria", re.I), "MySQL/MariaDB"),
    (re.compile(r"sqlite", re.I), "SQLite"),
    (re.compile(r"psql|pg_query|pg_exec|postgresql", re.I), "PostgreSQL"),
    (re.compile(r"ORA-\d{5}|oracle", re.I), "Oracle"),
    (re.compile(r"SQLSTATE\[|Microsoft OLE DB|ODBC SQL Server|unclosed quotation", re.I), "SQL Server"),
]

QUOTE_SUFFIXES = ("'", '"', "')", '")')


def fingerprint_dbms(body: str) -> str:
    for pattern, name in DBMS_PATTERNS:
        if pattern.search(body):
            return name
    return "unknown DBMS"


@register
class SqliErrorCheck(Check):
    id = "sqli"
    title = "SQL error-based injection probe"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        findings: list[Finding] = []
        for param in params:
            for suffix in QUOTE_SUFFIXES:
                resp = await send_param(ctx.client, param, param.sample + suffix)
                if resp is None:
                    continue
                match = ERROR_RE.search(resp.body)
                if match:
                    dbms = fingerprint_dbms(resp.body)
                    findings.append(Finding(
                        check_id=self.id, title="SQL error triggered by injected quote (SQLi)",
                        severity=Severity.HIGH, url=resp.url, param=param.name, cwe="CWE-89",
                        detail=(
                            f"Appending {suffix!r} to '{param.name}' ({param.method}) produced a "
                            f"database error ({dbms}), indicating unsanitized input in a query."
                        ),
                        evidence=snippet(resp.body, match.group(0)),
                        remediation="Use parameterized queries / prepared statements; never concatenate input into SQL.",
                    ))
                    break
        return findings


@register
class SqliBooleanCheck(Check):
    id = "sqli_boolean"
    title = "Boolean-based blind SQLi probe"
    kind = "active"
    min_profile = "extended"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        findings: list[Finding] = []
        for param in params:
            sample = param.sample or "1"
            baseline = await send_param(ctx.client, param, sample)
            if baseline is None or baseline.status >= 500 or len(baseline.body) < 40:
                continue
            if sample.strip().isdigit():
                true_value, false_value = f"{sample} AND 1=1", f"{sample} AND 1=2"
            else:
                true_value = f"{sample}' AND '1'='1"
                false_value = f"{sample}' AND '1'='2"
            true_resp = await send_param(ctx.client, param, true_value)
            false_resp = await send_param(ctx.client, param, false_value)
            if true_resp is None or false_resp is None:
                continue
            if true_resp.status != baseline.status or false_resp.status != baseline.status:
                continue
            sim_true = body_similarity(baseline.body, true_resp.body)
            sim_false = body_similarity(baseline.body, false_resp.body)
            if sim_true > 0.95 and sim_false < 0.90:
                findings.append(Finding(
                    check_id=self.id, title="Response differs between true/false SQL conditions",
                    severity=Severity.MEDIUM, url=true_resp.url, param=param.name, cwe="CWE-89",
                    confidence="suspected",
                    detail=(
                        f"True-condition payload matches the baseline (similarity {sim_true:.2f}) "
                        f"while false-condition diverges ({sim_false:.2f}), suggesting boolean-blind SQLi."
                    ),
                    evidence=f"true: {true_value} | false: {false_value}",
                    remediation="Use parameterized queries. Verify manually in an authorized engagement.",
                ))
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
            sample = param.sample or "1"
            baseline = await send_param(ctx.client, param, sample)
            if baseline is None or baseline.elapsed > delay * 0.5:
                continue
            payloads = [
                f"{sample}' AND SLEEP({delay})-- -",
                f"{sample}';SELECT PG_SLEEP({delay})-- -",
                f"{sample}' WAITFOR DELAY '0:0:{delay}'-- -",
            ]
            if sample.strip().isdigit():
                payloads.insert(0, f"{sample} AND SLEEP({delay})")
            for payload in payloads:
                first = await send_param(ctx.client, param, payload)
                if first is None or first.elapsed < delay * 0.85:
                    continue
                confirm = await send_param(ctx.client, param, payload)
                if confirm is not None and confirm.elapsed >= delay * 0.85:
                    findings.append(Finding(
                        check_id=self.id, title="Response delay correlates with SQL sleep payload",
                        severity=Severity.MEDIUM, url=first.url, param=param.name, cwe="CWE-89",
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
