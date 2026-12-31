from __future__ import annotations

from awvt.cli import main


def test_checks_listing(capsys):
    assert main(["checks"]) == 0
    out = capsys.readouterr().out
    assert "reflection" in out and "sqli_time" in out


def test_scan_requires_authorize_flag(tmp_path, capsys):
    cfg_file = tmp_path / "scope.yaml"
    cfg_file.write_text(
        "authorization:\n  confirmed: true\n  owner: t\n"
        "scope:\n  targets: ['http://127.0.0.1:1/']\n"
    )
    assert main(["scan", "-c", str(cfg_file)]) == 2
    assert "refused" in capsys.readouterr().err


def test_dry_run_sends_nothing(tmp_path, capsys):
    cfg_file = tmp_path / "scope.yaml"
    cfg_file.write_text(
        "authorization:\n  confirmed: true\n  owner: t\n"
        "scope:\n  targets: ['http://127.0.0.1:1/']\nprofile: extended\n"
    )
    assert main(["scan", "-c", str(cfg_file), "--dry-run"]) == 0
    out = capsys.readouterr().out
    assert "no requests were sent" in out
    assert "sqli_time" in out


def test_init_refuses_overwrite(tmp_path):
    out = tmp_path / "scope.yaml"
    assert main(["init", "-o", str(out)]) == 0
    assert main(["init", "-o", str(out)]) == 2
    assert main(["init", "-o", str(out), "--force"]) == 0
