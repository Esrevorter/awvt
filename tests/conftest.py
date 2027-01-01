from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from examples.demo_app import VulnApp  # noqa: E402

from awvt.config import ActiveCfg, Authorization, Config, Limits, ReportCfg, ScopeCfg  # noqa: E402


@pytest.fixture()
def vuln_app():
    app = VulnApp()
    app.start()
    yield app
    app.stop()


def make_cfg(base_url: str, profile: str = "extended", allow_post: bool = False, **scope_overrides) -> Config:
    scope_kwargs = dict(
        targets=[base_url],
        max_pages=30,
        max_depth=2,
        request_budget=400,
        respect_robots=True,
    )
    scope_kwargs.update(scope_overrides)
    scope = ScopeCfg(**scope_kwargs)
    return Config(
        authorization=Authorization(confirmed=True, owner="awvt test suite", reference="local-demo"),
        scope=scope,
        limits=Limits(requests_per_second=100, concurrency=4, timeout_seconds=10),
        active=ActiveCfg(allow_form_post=allow_post, time_probe_seconds=1, max_time_probe_params=8),
        report=ReportCfg(out_dir="reports", formats=["json", "markdown"]),
        profile=profile,
    )
