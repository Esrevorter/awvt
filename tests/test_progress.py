from __future__ import annotations

import asyncio

from awvt.agent import Agent
from awvt.cli import main
from conftest import make_cfg


def test_agent_emits_progress(vuln_app):
    events: list[tuple[str, str]] = []
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    result = asyncio.run(
        Agent(cfg, authorize=True, on_event=lambda stage, msg: events.append((stage, msg))).scan()
    )
    stages = {stage for stage, _ in events}
    assert {"authorization", "scope", "crawl", "plan", "execute"} <= stages
    assert any(stage == "crawl" and "[200]" in msg for stage, msg in events)
    assert any(stage == "execute" and msg.startswith("running ") for stage, msg in events)
    assert result.decisions


def test_advisor_consultation_is_announced(vuln_app):
    class FakeAdvisor:
        model = "fake-model"
        last_error = None

        def review(self, observations, plan):
            return plan

    events: list[tuple[str, str]] = []
    cfg = make_cfg(vuln_app.base_url, profile="safe")
    asyncio.run(
        Agent(
            cfg, authorize=True, advisor=FakeAdvisor(),
            on_event=lambda stage, msg: events.append((stage, msg)),
        ).scan()
    )
    assert any(stage == "advisor" and "consulting fake-model" in msg for stage, msg in events)


def _write_cfg(tmp_path, base_url):
    cfg_file = tmp_path / "scope.yaml"
    cfg_file.write_text(
        "authorization:\n  confirmed: true\n  owner: progress-test\n"
        f"scope:\n  targets: ['{base_url}']\n"
        "limits:\n  requests_per_second: 100\n"
        "profile: passive\n"
    )
    return cfg_file


def test_cli_prints_progress_by_default(vuln_app, tmp_path, capsys):
    cfg_file = _write_cfg(tmp_path, vuln_app.base_url)
    assert main(["scan", "-c", str(cfg_file), "--authorize", "--fail-on", "none"]) == 0
    err = capsys.readouterr().err
    assert "crawl:" in err and "execute:" in err


def test_cli_quiet_suppresses_progress(vuln_app, tmp_path, capsys):
    cfg_file = _write_cfg(tmp_path, vuln_app.base_url)
    assert main(["scan", "-c", str(cfg_file), "--authorize", "--quiet", "--fail-on", "none"]) == 0
    captured = capsys.readouterr()
    assert "crawl:" not in captured.err
    assert "scan complete" in captured.out
