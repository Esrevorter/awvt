from __future__ import annotations

import asyncio

from awvt.agent import Agent
from conftest import make_cfg


def run(coro):
    return asyncio.run(coro)


def test_post_forms_tested_when_enabled(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="safe", allow_post=True)
    result = run(Agent(cfg, authorize=True).scan())
    posts = [(m, p) for m, p, _ in vuln_app.requests if m == "POST"]
    assert any(p == "/login" for _, p in posts)
    assert any("csrf=token123" in body for body in vuln_app.post_bodies)
    post_findings = [f for f in result.findings if f.param in ("username", "password")]
    assert any(f.check_id == "reflection" for f in post_findings)
    assert any(f.check_id == "sqli" for f in post_findings)


def test_post_forms_never_submitted_by_default(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    run(Agent(cfg, authorize=True).scan())
    assert all(m != "POST" for m, _, _ in vuln_app.requests)


def test_js_mining_discovers_endpoints_and_params(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    result = run(Agent(cfg, authorize=True).scan())
    paths = [p for _, p, _ in vuln_app.requests]
    assert any(p == "/hidden-page" for p in paths)
    assert any(p.startswith("/api/items?") and "filter=" in p for p in paths)
    assert any(f.check_id == "reflection" and f.param == "filter" for f in result.findings)


def test_sitemap_discovery(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    run(Agent(cfg, authorize=True).scan())
    paths = [p for _, p, _ in vuln_app.requests]
    assert any(p == "/sitemap.xml" for p in paths)
    assert any(p == "/sitemap-page" for p in paths)


def test_select_and_textarea_defaults(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    run(Agent(cfg, authorize=True).scan())
    paths = [p for _, p, _ in vuln_app.requests]
    assert any(p.startswith("/filter?") and "category=all" in p for p in paths)
    assert any("note=default" in p for p in paths)


def test_expanded_hidden_files_and_backups(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    result = run(Agent(cfg, authorize=True).scan())
    urls = {f.url for f in result.findings if f.check_id == "sensitive_files"}
    for expected in ("/db.sql", "/.svn/wc.db", "/actuator/health", "/admin/", "/search.bak"):
        assert any(u.endswith(expected) for u in urls), f"missing {expected}"


def test_boolean_blind_detected(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="extended")
    result = run(Agent(cfg, authorize=True).scan())
    boolean = [f for f in result.findings if f.check_id == "sqli_boolean"]
    assert any(f.param == "id" for f in boolean)
    assert all(f.confidence == "suspected" for f in boolean)


def test_dbms_fingerprint_in_sqli_detail(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    result = run(Agent(cfg, authorize=True).scan())
    sqli = [f for f in result.findings if f.check_id == "sqli"]
    assert sqli
    assert any("MySQL" in f.detail for f in sqli)


def test_numeric_time_based_variant(vuln_app):
    cfg = make_cfg(vuln_app.base_url, profile="extended")
    result = run(Agent(cfg, authorize=True).scan())
    time_findings = [f for f in result.findings if f.check_id == "sqli_time"]
    assert any(f.param == "id" for f in time_findings)
