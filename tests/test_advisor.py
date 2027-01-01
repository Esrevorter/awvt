from __future__ import annotations

import json
import stat
import time

import httpx
import pytest

from awvt.advisor import AdvisorAuthError, QwenAdvisor, sanitize_observations
from awvt.cli import main
from awvt.config import AdvisorCfg
from awvt.oauth import LoginRequired, QwenOAuthClient, QwenOAuthError, TokenStore
from awvt.planner import PlannedCheck


@pytest.fixture(autouse=True)
def _default_api_key(monkeypatch):
    monkeypatch.setenv("DASHSCOPE_API_KEY", "sk-test-default")


def mock_client(handler) -> httpx.Client:
    return httpx.Client(transport=httpx.MockTransport(handler))


def device_payload(interval=1, expires_in=600):
    return {
        "device_code": "dev-code-123",
        "user_code": "ABCD-1234",
        "verification_uri": "https://chat.qwen.ai/authorize",
        "verification_uri_complete": "https://chat.qwen.ai/authorize?user_code=ABCD-1234",
        "expires_in": expires_in,
        "interval": interval,
    }


def token_payload(access="access-xyz", refresh="refresh-xyz", expires_in=3600):
    return {
        "access_token": access,
        "refresh_token": refresh,
        "token_type": "Bearer",
        "expires_in": expires_in,
        "scope": "model:invoke profile:read",
    }


def test_device_login_polls_until_approved(tmp_path):
    calls = {"token": 0}
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/oauth/device/code":
            body = dict(httpx.QueryParams(request.content.decode()))
            assert body["client_id"] == "qwen-code-cli"
            assert body["scope"] == "model:invoke profile:read"
            return httpx.Response(200, json=device_payload())
        if request.url.path == "/api/oauth/token":
            calls["token"] += 1
            if calls["token"] == 1:
                return httpx.Response(400, json={"error": "authorization_pending"})
            return httpx.Response(200, json=token_payload())
        raise AssertionError(f"unexpected path {request.url.path}")

    store = TokenStore(tmp_path / "creds.json")
    client = QwenOAuthClient(client=mock_client(handler), store=store)
    prompted = {}
    tokens = client.login(
        on_prompt=lambda url, code: prompted.update(url=url, code=code),
        sleep=lambda s: sleeps.append(s),
    )
    assert tokens["access_token"] == "access-xyz"
    assert calls["token"] == 2
    assert sleeps and all(s >= 1 for s in sleeps)
    assert "user_code=ABCD-1234" in prompted["url"]
    assert prompted["code"] == "ABCD-1234"
    saved = store.load()
    assert saved["access_token"] == "access-xyz"
    assert saved["refresh_token"] == "refresh-xyz"
    assert stat.S_IMODE(store.path.stat().st_mode) == 0o600


def test_slow_down_increases_interval(tmp_path):
    calls = {"token": 0}
    sleeps: list[float] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/oauth/device/code":
            return httpx.Response(200, json=device_payload(interval=1))
        calls["token"] += 1
        if calls["token"] == 1:
            return httpx.Response(400, json={"error": "authorization_pending"})
        if calls["token"] == 2:
            return httpx.Response(400, json={"error": "slow_down"})
        return httpx.Response(200, json=token_payload())

    client = QwenOAuthClient(client=mock_client(handler), store=TokenStore(tmp_path / "c.json"))
    client.login(sleep=lambda s: sleeps.append(s))
    assert sleeps[-1] >= 6


def test_expired_device_code_fails(tmp_path):
    client = QwenOAuthClient(client=mock_client(lambda r: httpx.Response(500)), store=TokenStore(tmp_path / "c.json"))
    auth = device_payload()
    auth["expires_at"] = time.time() - 1
    with pytest.raises(QwenOAuthError) as exc:
        client.poll_for_token(auth, sleep=lambda s: None)
    assert exc.value.code == "expired_token"


def test_access_denied_raises(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/api/oauth/device/code":
            return httpx.Response(200, json=device_payload())
        return httpx.Response(400, json={"error": "access_denied"})

    client = QwenOAuthClient(client=mock_client(handler), store=TokenStore(tmp_path / "c.json"))
    with pytest.raises(QwenOAuthError) as exc:
        client.login(sleep=lambda s: None)
    assert exc.value.code == "access_denied"


def test_refresh_and_expiry(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        body = dict(httpx.QueryParams(request.content.decode()))
        assert body["grant_type"] == "refresh_token"
        assert body["refresh_token"] == "old-refresh"
        return httpx.Response(200, json=token_payload(access="new-access", refresh="new-refresh"))

    store = TokenStore(tmp_path / "c.json")
    store.save({"access_token": "old", "refresh_token": "old-refresh", "expires_at": time.time() - 10})
    client = QwenOAuthClient(client=mock_client(handler), store=store)
    assert client.access_token() == "new-access"
    assert store.load()["refresh_token"] == "new-refresh"


def test_refresh_rejection_clears_credentials(tmp_path):
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"error": "invalid_grant"})

    store = TokenStore(tmp_path / "c.json")
    store.save({"access_token": "old", "refresh_token": "old-refresh", "expires_at": time.time() - 10})
    client = QwenOAuthClient(client=mock_client(handler), store=store)
    with pytest.raises(LoginRequired):
        client.access_token()
    assert store.load() is None


def test_logout_revokes_and_clears(tmp_path):
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen.update(dict(httpx.QueryParams(request.content.decode())))
        return httpx.Response(200, json={})

    store = TokenStore(tmp_path / "c.json")
    store.save({"access_token": "a", "refresh_token": "r", "expires_at": time.time() + 999})
    client = QwenOAuthClient(client=mock_client(handler), store=store)
    client.logout()
    assert seen["token"] == "r" and seen["token_type_hint"] == "refresh_token"
    assert store.load() is None


def make_plan():
    return [
        PlannedCheck("headers", "audit headers", {"origins": ["http://h"]}),
        PlannedCheck("reflection", "xss canaries", {"params": ["p1"]}),
        PlannedCheck("sqli", "quote probes", {"params": ["p1"]}),
    ]


def llm_response(plan_entries):
    content = json.dumps({"plan": plan_entries})
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


def test_advisor_reorders_and_prunes():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["body"] = json.loads(request.content)
        captured["auth"] = request.headers.get("Authorization")
        return llm_response([
            {"check_id": "sqli", "reason": "dynamic stack"},
            {"check_id": "reflection", "reason": "reflected params"},
        ])

    advisor = QwenAdvisor(
        AdvisorCfg(provider="qwen-api"),
        http=mock_client(handler),
    )
    plan = make_plan()
    out = advisor.review({"profile": "safe", "tech": {}, "pages": [], "params": []}, plan)
    assert [p.check_id for p in out] == ["sqli", "reflection"]
    assert out[0].args == plan[2].args
    assert captured["auth"].startswith("Bearer ")
    assert advisor.last_error is None


def test_advisor_cannot_inject_checks():
    def handler(request: httpx.Request) -> httpx.Response:
        return llm_response([
            {"check_id": "sqli_time", "reason": "sneak extended check"},
            {"check_id": "totally_unknown", "reason": "invented"},
            {"check_id": "headers", "reason": "ok"},
        ])

    advisor = QwenAdvisor(AdvisorCfg(provider="qwen-api"), http=mock_client(handler))
    out = advisor.review({}, make_plan())
    assert [p.check_id for p in out] == ["headers"]


def test_advisor_fails_open_on_bad_json():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"choices": [{"message": {"content": "not json at all"}}]})

    advisor = QwenAdvisor(AdvisorCfg(provider="qwen-api"), http=mock_client(handler))
    plan = make_plan()
    assert advisor.review({}, plan) is plan
    assert advisor.last_error


def test_advisor_fails_open_on_http_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, text="boom")

    advisor = QwenAdvisor(AdvisorCfg(provider="qwen-api"), http=mock_client(handler))
    plan = make_plan()
    assert advisor.review({}, plan) is plan
    assert "500" in advisor.last_error


def test_advisor_parses_fenced_json():
    def handler(request: httpx.Request) -> httpx.Response:
        content = 'Sure!\n```json\n{"plan": [{"check_id": "sqli", "reason": "r"}]}\n```'
        return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})

    advisor = QwenAdvisor(AdvisorCfg(provider="qwen-api"), http=mock_client(handler))
    out = advisor.review({}, make_plan())
    assert [p.check_id for p in out] == ["sqli"]


def test_observations_sanitized_before_llm():
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["raw"] = request.content.decode()
        return llm_response([{"check_id": "headers", "reason": "r"}])

    advisor = QwenAdvisor(AdvisorCfg(provider="qwen-api"), http=mock_client(handler))
    observations = {
        "profile": "safe",
        "tech": {"http://h": ["nginx"]},
        "pages": ["http://h/search?q=SECRET-TOKEN-VALUE&session=abc"],
        "params": [{"url": "http://h/search", "name": "q"}],
    }
    advisor.review(observations, make_plan())
    assert "SECRET-TOKEN-VALUE" not in captured["raw"]
    assert "session=abc" not in captured["raw"]
    assert "http://h/search" in captured["raw"]
    sanitized = sanitize_observations(observations)
    assert sanitized["pages"] == ["http://h/search"]


def test_api_key_mode_uses_env(monkeypatch):
    monkeypatch.setenv("DASHSCOPE_API_KEY", "sk-test-123")
    captured = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured["url"] = str(request.url)
        captured["auth"] = request.headers["Authorization"]
        return llm_response([{"check_id": "headers", "reason": "r"}])

    advisor = QwenAdvisor(AdvisorCfg(provider="qwen-api"), http=mock_client(handler))
    advisor.preflight()
    advisor.review({}, make_plan())
    assert captured["auth"] == "Bearer sk-test-123"
    assert "dashscope.aliyuncs.com" in captured["url"]


def test_preflight_requires_login_or_key(tmp_path, monkeypatch):
    monkeypatch.setattr("awvt.token_store.default_store_path", lambda: tmp_path / "missing.json")
    monkeypatch.delenv("DASHSCOPE_API_KEY", raising=False)
    with pytest.raises(AdvisorAuthError):
        QwenAdvisor(AdvisorCfg(provider="qwen")).preflight()
    with pytest.raises(AdvisorAuthError):
        QwenAdvisor(AdvisorCfg(provider="qwen-api")).preflight()


def test_cli_scan_advisor_without_login_refuses(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr("awvt.token_store.default_store_path", lambda: tmp_path / "missing.json")
    cfg_file = tmp_path / "scope.yaml"
    cfg_file.write_text(
        "authorization:\n  confirmed: true\n  owner: t\n"
        "scope:\n  targets: ['http://127.0.0.1:1/']\n"
    )
    assert main(["scan", "-c", str(cfg_file), "--authorize", "--advisor", "qwen"]) == 2
    assert "awvt login" in capsys.readouterr().err
