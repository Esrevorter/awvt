from __future__ import annotations

import pytest

from awvt.config import Authorization, Config, ConfigError, ScopeCfg, validate
from awvt.scope import ScopeGuard
from awvt.utils import mutate_param


def guard(targets=("http://127.0.0.1:8000/",), **kw) -> ScopeGuard:
    return ScopeGuard(ScopeCfg(targets=list(targets), **kw))


def test_target_in_scope():
    g = guard()
    assert g.in_scope("http://127.0.0.1:8000/search?q=x")


def test_off_host_rejected():
    g = guard()
    assert not g.in_scope("https://evil.example/")
    assert "allowlist" in g.rejection_reason("https://evil.example/")


def test_off_port_rejected():
    g = guard()
    assert not g.in_scope("http://127.0.0.1:9000/")


def test_non_http_scheme_rejected():
    g = guard()
    assert not g.in_scope("file:///etc/passwd")
    assert not g.in_scope("ftp://127.0.0.1:8000/")


def test_excluded_path():
    g = guard(exclude_paths=["/logout"])
    assert not g.in_scope("http://127.0.0.1:8000/logout?x=1")
    g.add_excludes(["/private"])
    assert not g.in_scope("http://127.0.0.1:8000/private/data")


def test_subdomains_opt_in():
    g = guard(targets=("https://example.com/",))
    assert not g.in_scope("https://sub.example.com/")
    g2 = guard(targets=("https://example.com/",), allow_subdomains=True)
    assert g2.in_scope("https://sub.example.com/")
    assert not g2.in_scope("https://notexample.com/")


def test_extra_allowed_host_with_port():
    g = guard(allowed_hosts=["api.example.com:8443"])
    assert g.in_scope("https://api.example.com:8443/v1")
    assert not g.in_scope("https://api.example.com:9999/v1")


def test_mutate_param_replaces_and_encodes():
    url = mutate_param("http://h/p?a=1&b=2", "a", "x\r\ny")
    assert "a=x%0D%0Ay" in url and "b=2" in url and url.count("a=") == 1


def test_config_requires_authorization():
    cfg = Config(scope=ScopeCfg(targets=["http://h/"]), authorization=Authorization(confirmed=False))
    with pytest.raises(ConfigError):
        validate(cfg)


def test_config_requires_targets():
    cfg = Config(authorization=Authorization(confirmed=True, owner="t"))
    with pytest.raises(ConfigError):
        validate(cfg)


def test_config_rejects_bad_profile():
    cfg = Config(
        authorization=Authorization(confirmed=True, owner="t"),
        scope=ScopeCfg(targets=["http://h/"]),
        profile="aggressive",
    )
    with pytest.raises(ConfigError):
        validate(cfg)
