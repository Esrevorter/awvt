from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from . import __version__
from .config import Config
from .models import ScanResult

SEVERITY_ORDER = ("critical", "high", "medium", "low", "info")


def build_report(result: ScanResult, cfg: Config) -> dict:
    return {
        "meta": {
            "tool": "awvt",
            "version": __version__,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "profile": cfg.profile,
            "authorization": {
                "owner": cfg.authorization.owner,
                "reference": cfg.authorization.reference,
            },
            "scope": {
                "targets": cfg.scope.targets,
                "allowed_hosts": cfg.scope.allowed_hosts,
                "exclude_paths": cfg.scope.exclude_paths,
            },
            "limits": {
                "requests_per_second": cfg.limits.requests_per_second,
                "concurrency": cfg.limits.concurrency,
                "request_budget": cfg.scope.request_budget,
            },
        },
        "stats": result.stats,
        "tech": result.tech,
        "findings": [f.to_dict() for f in result.findings],
        "decisions": [d.to_dict() for d in result.decisions],
    }


def render_markdown(report: dict) -> str:
    meta = report["meta"]
    stats = report["stats"]
    lines = [
        "# awvt scan report",
        "",
        f"- **Generated:** {meta['generated_at']}",
        f"- **Tool:** awvt {meta['version']} (profile: `{meta['profile']}`)",
        f"- **Authorization:** {meta['authorization']['owner']} ({meta['authorization']['reference'] or 'no reference'})",
        f"- **Targets:** {', '.join(meta['scope']['targets'])}",
        f"- **Requests sent:** {stats.get('requests_sent')} / budget {stats.get('request_budget')}",
        f"- **Pages crawled:** {stats.get('pages_crawled')} | **Parameters tested:** {stats.get('params_tested')} | **Duration:** {stats.get('duration_seconds')}s",
        "",
        "## Summary",
        "",
        "| Severity | Count |",
        "|---|---|",
    ]
    counts = stats.get("findings_by_severity", {})
    for severity in SEVERITY_ORDER:
        lines.append(f"| {severity} | {counts.get(severity, 0)} |")
    findings = report["findings"]
    lines += ["", "## Findings", ""]
    if not findings:
        lines.append("No findings.")
    for i, finding in enumerate(findings, 1):
        lines += [
            f"### {i}. [{finding['severity'].upper()}] {finding['title']}",
            "",
            f"- **URL:** `{finding['url']}`",
            f"- **Check:** `{finding['check_id']}` | **Confidence:** {finding['confidence']}"
            + (f" | **CWE:** {finding['cwe']}" if finding.get("cwe") else ""),
        ]
        if finding.get("param"):
            lines.append(f"- **Parameter:** `{finding['param']}`")
        lines += ["", finding["detail"], ""]
        if finding.get("evidence"):
            lines += ["Evidence:", "", "```", finding["evidence"], "```", ""]
        if finding.get("remediation"):
            lines += [f"**Remediation:** {finding['remediation']}", ""]
    lines += ["## Agent decision log", "", "| Stage | Decision | Reason |", "|---|---|---|"]
    for decision in report["decisions"]:
        reason = decision["reason"].replace("|", "\\|")
        lines.append(f"| {decision['stage']} | {decision['decision']} | {reason} |")
    lines += [
        "",
        "---",
        "All probes were non-destructive: read-only requests, harmless canaries, no data modification.",
        "",
    ]
    return "\n".join(lines)


def write_reports(result: ScanResult, cfg: Config) -> list[Path]:
    report = build_report(result, cfg)
    out_dir = Path(cfg.report.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
    paths: list[Path] = []
    if "json" in cfg.report.formats:
        path = out_dir / f"scan-{stamp}.json"
        path.write_text(json.dumps(report, indent=2), encoding="utf-8")
        paths.append(path)
    if "markdown" in cfg.report.formats:
        path = out_dir / f"scan-{stamp}.md"
        path.write_text(render_markdown(report), encoding="utf-8")
        paths.append(path)
    return paths
