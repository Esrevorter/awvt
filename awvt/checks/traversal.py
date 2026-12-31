from __future__ import annotations

import re

from ..models import Finding, Param, Severity
from ..utils import mutate_param, snippet
from .base import Check, ScanContext, register

PAYLOADS = [
    ("../../../../../../etc/passwd", re.compile(r"root:[x*]?:0:0:")),
    ("..\\..\\..\\..\\..\\windows\\win.ini", re.compile(r"\[(fonts|extensions|mci extensions)\]", re.I)),
]


@register
class TraversalCheck(Check):
    id = "traversal"
    title = "Path traversal probe (read-only)"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, params: list[Param]) -> list[Finding]:
        findings: list[Finding] = []
        for param in params:
            for payload, signature in PAYLOADS:
                url = mutate_param(param.url, param.name, payload)
                resp = await ctx.client.get(url)
                if resp is None:
                    continue
                match = signature.search(resp.body)
                if match:
                    findings.append(Finding(
                        check_id=self.id, title="Path traversal reads system file",
                        severity=Severity.HIGH, url=url, param=param.name, cwe="CWE-22",
                        detail=f"Parameter '{param.name}' accepts traversal sequences and returned content matching a well-known system file. Read-only probe; nothing was modified.",
                        evidence=snippet(resp.body, match.group(0)),
                        remediation="Resolve paths against a fixed base directory; reject traversal sequences and use indirect file references.",
                    ))
                    break
        return findings
