from __future__ import annotations

import asyncio
import json

import pytest

from awvt.agent import Agent
from awvt.config import AuthorizationError
from awvt.reporting import write_reports
from conftest import make_cfg


def run(coro):
    return asyncio.run(coro)


def test_authorization_gate(vuln_app):
    cfg = make_cfg(vuln_app.base_url)
    with pytest.raises(AuthorizationError):
        run(Agent(cfg, authorize=False).scan())


def test_extended_scan_detects_all_categories(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="extended")
    result = run(Agent(cfg, authorize=True).scan())
    found = {f.check_id for f in result.findings}
    expected = {
        "headers", "cookies", "cors", "disclosure", "sensitive_files", "methods",
        "reflection", "sqli", "sqli_time", "redirect", "traversal", "ssti", "crlf",
    }
    assert expected <= found, f"missing: {expected - found}"
    assert result.stats["requests_sent"] <= cfg.scope.request_budget
    assert result.stats["pages_crawled"] >= 5
    assert any(d.stage == "plan" for d in result.decisions)


def test_robots_and_scope_respected(vuln_app):
    cfg = make_cfg(vuln_app.base_url)
    run(Agent(cfg, authorize=True).scan())
    paths = [path for _, path, _ in vuln_app.requests]
    assert not any(p.startswith("/private") for p in paths)
    assert all("external-target" not in p for p in paths)


def test_post_forms_never_submitted(vuln_app):
    cfg = make_cfg(vuln_app.base_url)
    run(Agent(cfg, authorize=True).scan())
    assert all(method != "POST" for method, _, _ in vuln_app.requests)


def test_passive_profile_sends_no_payloads(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="passive")
    result = run(Agent(cfg, authorize=True).scan())
    passive_ids = {"headers", "cookies", "disclosure", "tls"}
    assert {f.check_id for f in result.findings} <= passive_ids
    for _, path, _ in vuln_app.requests:
        for marker in ("'", '"', "<", "{{", "SLEEP(", "..", "%0D", "%0A", "awvt-redirect"):
            assert marker not in path, f"payload marker {marker!r} in passive request {path}"


def test_request_budget_stops_scan_gracefully(vuln_app):
    cfg = make_cfg(vuln_app.base_url, request_budget=5)
    result = run(Agent(cfg, authorize=True).scan())
    assert result.stats["requests_sent"] <= 5
    assert any(d.stage == "budget" for d in result.decisions)


def test_reports_written(vuln_app, tmp_path):
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    cfg.report.out_dir = str(tmp_path)
    result = run(Agent(cfg, authorize=True).scan())
    paths = write_reports(result, cfg)
    assert len(paths) == 2
    json_path = next(p for p in paths if p.suffix == ".json")
    md_path = next(p for p in paths if p.suffix == ".md")
    report = json.loads(json_path.read_text())
    assert report["meta"]["authorization"]["owner"] == "awvt test suite"
    assert report["findings"]
    assert "## Findings" in md_path.read_text()


def test_time_based_finding_is_suspected(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="extended")
    result = run(Agent(cfg, authorize=True).scan())
    time_findings = [f for f in result.findings if f.check_id == "sqli_time"]
    assert time_findings
    assert all(f.confidence == "suspected" for f in time_findings)
