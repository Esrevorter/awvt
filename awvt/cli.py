from __future__ import annotations

import argparse
import asyncio
import sys
from pathlib import Path

from . import __version__
from .agent import Agent
from .checks import CHECKS
from .config import AuthorizationError, ConfigError, PROFILES, load_config
from .models import Severity
from .planner import Planner
from .reporting import write_reports
from .scope import ScopeGuard

EXAMPLE_CONFIG = """\
# awvt scan configuration.
# ONLY scan systems you are explicitly authorized to test.
authorization:
  confirmed: false          # set true after you have written authorization
  owner: ""                 # who authorized this scan (name / team)
  reference: ""             # ticket, contract or engagement reference
scope:
  targets:
    - "http://127.0.0.1:8000/"
  allowed_hosts: []         # extra hosts, optionally "host:port"
  allow_subdomains: false
  exclude_paths: ["/logout"]
  max_pages: 50
  max_depth: 3
  max_params: 40
  request_budget: 500
  respect_robots: true
  verify_tls: true
limits:
  requests_per_second: 5
  concurrency: 4
  timeout_seconds: 15
profile: safe               # passive | safe | extended
active:
  allow_form_post: false    # POST forms are never submitted by default
  time_probe_seconds: 3     # extended profile only, capped at 5
  max_time_probe_params: 5
report:
  out_dir: reports
  formats: [json, markdown]
"""


def _cmd_init(args) -> int:
    path = Path(args.output)
    if path.exists() and not args.force:
        print(f"refusing to overwrite {path} (use --force)", file=sys.stderr)
        return 2
    path.write_text(EXAMPLE_CONFIG, encoding="utf-8")
    print(f"wrote {path} — fill in authorization and scope.targets before scanning")
    return 0


def _cmd_checks(_args) -> int:
    print(f"{'id':<16} {'kind':<8} {'min profile':<10} title")
    for check in CHECKS.values():
        print(f"{check.id:<16} {check.kind:<8} {check.min_profile:<10} {check.title}")
    return 0


def _cmd_scan(args) -> int:
    try:
        cfg = load_config(args.config)
    except (ConfigError, OSError) as exc:
        print(f"config error: {exc}", file=sys.stderr)
        return 2
    if args.profile:
        cfg.profile = args.profile
    if args.out:
        cfg.report.out_dir = args.out
    if args.dry_run:
        scope = ScopeGuard(cfg.scope)
        planner = Planner(cfg)
        print(f"profile: {cfg.profile} | targets: {', '.join(cfg.scope.targets)}")
        print(f"budget: {cfg.scope.request_budget} requests @ {cfg.limits.requests_per_second} rps")
        print("checks enabled by this profile:")
        for check in CHECKS.values():
            if planner.enabled(check.id):
                print(f"  - {check.id} ({check.kind})")
        print("parameter-dependent checks are planned after crawling; no requests were sent.")
        return 0
    if not args.authorize:
        print(
            "scan refused: pass --authorize to confirm you are authorized to test "
            "the configured targets (authorization.confirmed must also be true).",
            file=sys.stderr,
        )
        return 2
    try:
        result = asyncio.run(Agent(cfg, authorize=True).scan())
    except AuthorizationError as exc:
        print(f"authorization error: {exc}", file=sys.stderr)
        return 2
    paths = write_reports(result, cfg)
    stats = result.stats
    counts = stats.get("findings_by_severity", {})
    summary = ", ".join(f"{k}: {v}" for k, v in counts.items()) or "no findings"
    print(f"scan complete: {stats['requests_sent']} requests, {stats['pages_crawled']} pages, "
          f"{stats['duration_seconds']}s -> {summary}")
    for path in paths:
        print(f"report: {path}")
    if args.fail_on != "none":
        threshold = Severity(args.fail_on).rank
        if any(f.severity.rank >= threshold for f in result.findings):
            return 1
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="awvt",
        description="Agentic web vulnerability testing with authorization guardrails. "
                    "Only scan systems you are explicitly authorized to test.",
    )
    parser.add_argument("--version", action="version", version=f"awvt {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    p_init = sub.add_parser("init", help="write a config template")
    p_init.add_argument("-o", "--output", default="scope.yaml")
    p_init.add_argument("--force", action="store_true")
    p_init.set_defaults(func=_cmd_init)

    p_scan = sub.add_parser("scan", help="run a scan")
    p_scan.add_argument("-c", "--config", required=True)
    p_scan.add_argument("--authorize", action="store_true",
                        help="confirm you are authorized to test these targets")
    p_scan.add_argument("--profile", choices=PROFILES)
    p_scan.add_argument("--out", help="report output directory")
    p_scan.add_argument("--dry-run", action="store_true", help="show the plan without sending requests")
    p_scan.add_argument("--fail-on", choices=["none", *Severity._value2member_map_], default="high",
                        help="exit code 1 when a finding at or above this severity exists")
    p_scan.set_defaults(func=_cmd_scan)

    p_checks = sub.add_parser("checks", help="list available checks")
    p_checks.set_defaults(func=_cmd_checks)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
