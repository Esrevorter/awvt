from __future__ import annotations

import time

from .checks import CHECKS, ScanContext
from .config import AuthorizationError, Config
from .crawler import crawl
from .http_client import BudgetExceeded, HttpClient, OutOfScope
from .models import Decision, ScanResult
from .planner import Advisor, Planner
from .recon import fingerprint
from .scope import ScopeGuard
from .utils import base_url


class Agent:
    """Plan -> execute -> observe loop.

    Stages: authorize, crawl (with robots handling), fingerprint, plan passive
    checks, plan active checks from discovered parameters, execute, report.
    Every decision is logged with its reason. An optional Advisor (e.g. an
    LLM) may revise the plan, but cannot exceed the configured profile or
    scope: the guard and budget are enforced below the planner.
    """

    def __init__(
        self,
        cfg: Config,
        authorize: bool = False,
        advisor: Advisor | None = None,
        on_event=None,
    ):
        self.cfg = cfg
        self.authorize = authorize
        self.advisor = advisor
        self.on_event = on_event

    async def scan(self) -> ScanResult:
        if not self.authorize or not self.cfg.authorization.confirmed:
            raise AuthorizationError(
                "scan refused: pass authorize=True AND set authorization.confirmed "
                "with a named owner in the config"
            )
        cfg = self.cfg
        scope = ScopeGuard(cfg.scope)
        client = HttpClient(scope, cfg.limits, cfg.scope.request_budget, cfg.scope.verify_tls)
        result = ScanResult()
        pages: list = []
        params: list = []
        started = time.monotonic()

        def emit(stage: str, message: str) -> None:
            if self.on_event is not None:
                self.on_event(stage, message)

        def log(stage: str, decision: str, reason: str) -> None:
            result.decisions.append(Decision(stage, decision, reason))
            emit(stage, f"{decision} — {reason}")

        log("authorization", "granted",
            f"owner={cfg.authorization.owner!r} reference={cfg.authorization.reference!r}")
        log("scope", "enforced",
            f"hosts={sorted(scope.allowed)} exclude_paths={scope.exclude_paths} "
            f"budget={cfg.scope.request_budget} rps={cfg.limits.requests_per_second}")
        if cfg.active.allow_form_post:
            log("forms", "POST submission enabled",
                "active.allow_form_post=true; POST forms probed with harmless canaries")
        try:
            crawl_result = await crawl(
                client, scope, cfg.scope,
                on_page=lambda url, status, depth: emit("crawl", f"[{status}] {url}"),
                allow_post=cfg.active.allow_form_post,
            )
            pages, params = crawl_result.pages, crawl_result.params
            log("crawl", f"{len(pages)} page(s)",
                f"{len(params)} injectable parameter(s); robots respected={cfg.scope.respect_robots}")
            result.tech = fingerprint(pages)
            for origin, tech in result.tech.items():
                log("recon", origin, "tech: " + (", ".join(tech) or "no strong signals"))
            origins = scope.origins()
            ctx = ScanContext(client, scope, cfg, cfg.profile, pages, params, origins, result.tech)
            planner = Planner(cfg)
            plan = planner.plan_passive(origins, len(pages)) + planner.plan_active(origins, params)
            if self.advisor is not None:
                emit("advisor", f"consulting {getattr(self.advisor, 'model', 'LLM advisor')} (may take up to a minute)...")
                observations = {
                    "profile": cfg.profile,
                    "tech": result.tech,
                    "pages": sorted({base_url(p.url) for p in pages}),
                    "params": [{"url": p.url, "name": p.name} for p in params],
                }
                plan = planner.validate_plan(self.advisor.review(observations, plan))
                note = getattr(self.advisor, "last_error", None)
                if note:
                    log("advisor", "fallback to deterministic plan", note)
                else:
                    log("advisor", "plan revised", f"{len(plan)} check(s) after advisor review")
            for planned in plan:
                log("plan", planned.check_id, planned.reason)
            for planned in plan:
                check = CHECKS[planned.check_id]
                emit("execute", f"running {planned.check_id}...")
                try:
                    findings = await check.run(ctx, **planned.args)
                except BudgetExceeded:
                    raise
                except OutOfScope as exc:
                    log("guard", "blocked", str(exc))
                    continue
                except Exception as exc:
                    log("error", planned.check_id, f"{type(exc).__name__}: {exc}")
                    continue
                result.findings.extend(findings)
                log("execute", planned.check_id, f"{len(findings)} finding(s)")
        except BudgetExceeded as exc:
            log("budget", "stopped", str(exc))
        finally:
            await client.close()

        seen: set[tuple] = set()
        unique = []
        for finding in sorted(result.findings, key=lambda f: (-f.severity.rank, f.url)):
            key = finding.dedupe_key()
            if key not in seen:
                seen.add(key)
                unique.append(finding)
        result.findings = unique
        by_severity: dict[str, int] = {}
        for finding in unique:
            by_severity[finding.severity.value] = by_severity.get(finding.severity.value, 0) + 1
        result.stats = {
            "profile": cfg.profile,
            "requests_sent": client.requests_sent,
            "request_budget": cfg.scope.request_budget,
            "pages_crawled": len(pages),
            "params_tested": len(params),
            "duration_seconds": round(time.monotonic() - started, 2),
            "findings_by_severity": by_severity,
        }
        return result
