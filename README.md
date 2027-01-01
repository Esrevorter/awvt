# awvt — Agentic Web Vulnerability Testing

A Python framework for **authorized** web application security testing. An autonomous
agent crawls an in-scope target, fingerprints it, plans checks from what it observes,
executes non-destructive probes, and produces JSON + Markdown reports with a full
decision log.

> **Authorization required.** Only scan systems you own or have explicit written
> permission to test. The framework refuses to run unless the config names an
> authorizing party (`authorization.confirmed` + `authorization.owner`) **and** the
> operator passes `--authorize`. Unauthorized scanning is illegal in most jurisdictions.

## How it works

```
                ┌────────────────────────────────────────────────────┐
                │                      Agent                         │
                │                                                    │
 authorize ──►  │  crawl ──► fingerprint ──► plan ──► execute ──► report
 (double gate)  │   │                        ▲          │            │
                │   │ robots.txt             │ advisor  │ findings   │
                │   │ links + forms          │ (opt.)   ▼            │
                │   └── params ──────────────┘   ┌─────────────┐     │
                └────────────────────────────────│ ScopeGuard  │─────┘
                                                 │ rate limit  │
                                                 │ req. budget │
                                                 └─────────────┘
```

- **Crawl**: same-scope BFS over links, GET forms, `sitemap.xml` and robots-listed
  sitemaps, plus URLs mined from same-scope JavaScript. Collects injectable
  parameters from query strings, GET forms (including select/textarea/hidden
  fields) and — only when `active.allow_form_post: true` — POST forms.
  `robots.txt` disallows are honored by default.
- **Fingerprint**: passive technology signals (Server, X-Powered-By, cookies, meta generator).
- **Plan**: a deterministic policy engine selects checks based on observations
  (e.g. redirect-like parameter names get open-redirect probes). Every decision is
  logged with its reason. An optional `Advisor` hook (LLM or human) can revise the
  plan but cannot exceed the configured profile or scope.
- **Execute**: all traffic passes one hardened HTTP client — host/port/path allowlist,
  token-bucket rate limit, concurrency cap, hard request budget, manual redirect
  following that never leaves scope, and a full exchange log.

## Checks

| Check | Kind | Min profile | Detects |
|---|---|---|---|
| `headers` | passive | passive | Missing CSP / HSTS / nosniff / frame / referrer protections; version banners |
| `cookies` | passive | passive | Missing HttpOnly / Secure / SameSite |
| `disclosure` | passive | passive | Stack traces, debug consoles, SQL/PHP errors in bodies |
| `tls` | passive | passive | Expired/untrusted certs, legacy TLS 1.0/1.1 (HTTPS targets) |
| `cors` | active | safe | Origin reflection, credentialed wildcard CORS |
| `sensitive_files` | active | safe | Exposed `.git`/`.env`/SQL dumps/archives, admin & debug endpoints, listings; backup files derived from crawled pages |
| `methods` | active | safe | Risky methods via OPTIONS; TRACE reflection (XST) |
| `reflection` | active | safe | Reflected XSS via unique angle-bracket canaries; script-context reflection |
| `sqli` | active | safe | Error-based SQLi across quote contexts (`'`, `"`, `')`, `")`) with DBMS fingerprinting |
| `sqli_boolean` | active | extended | Boolean-based blind SQLi via true/false condition differential, marked *suspected* |
| `ssti` | active | safe | Template injection via harmless arithmetic canary (`1337*1337`) |
| `crlf` | active | safe | Response header injection via CRLF canary |
| `redirect` | active | safe | Open redirect (server- and client-side) using a `.invalid` canary URL |
| `traversal` | active | safe | Path traversal via read-only probes for well-known system files |
| `sqli_time` | active | extended | Time-based blind SQLi (string + numeric contexts), capped delays, double-confirmed, marked *suspected* |

Profiles: `passive` (observe only, zero injected payloads) → `safe` (adds non-destructive
probes) → `extended` (adds time-based confirmation). Default: `safe`.

## Safety guarantees

- **Double authorization gate**: config attestation + explicit `--authorize` flag.
- **Hard scope boundary**: every request (including redirects and discovered links)
  must pass the host/port/path allowlist. Off-scope redirects are inspected, never followed.
- **Non-destructive by design**: read-only requests; harmless canaries; no OS
  command execution; no brute force. POST forms are **never submitted unless you
  explicitly set `active.allow_form_post: true`** — POST can change server state,
  so enable it only where that is acceptable; probes still use harmless canary
  values and preserve hidden/CSRF fields.
- **Bounded load**: requests/second, concurrency, total request budget, capped
  time-probe delays (≤ 5 s), page/depth/parameter caps.
- **Auditability**: every request and every agent decision is logged into the report.
- **Advisor data minimization**: the optional LLM advisor receives only fingerprints,
  page paths, and parameter names — never bodies, cookies, or parameter values.

## Install

```bash
pip install -e .            # from a checkout
# requires Python >= 3.10, httpx, PyYAML
```

## Quickstart (local demo)

```bash
# 1. run the intentionally vulnerable demo app (localhost only)
python examples/demo_app.py 8000

# 2. generate a config and fill in authorization + targets
awvt init -o scope.yaml
#    set authorization.confirmed: true, authorization.owner: "your name/team"
#    set scope.targets: ["http://127.0.0.1:8000/"]

# 3. preview the plan without sending anything
awvt scan -c scope.yaml --dry-run

# 4. run the scan
awvt scan -c scope.yaml --authorize --profile extended
```

See [docs/sample-report.md](docs/sample-report.md) for a real report produced against
the demo app (24 findings across 13 check categories).

## CLI

```
awvt init [-o scope.yaml] [--force]     write a config template
awvt checks                             list checks and their minimum profiles
awvt login                              Qwen OAuth sign-in (device flow, Plus/Pro)
awvt logout                             revoke and remove stored Qwen credentials
awvt scan -c scope.yaml [--authorize] [--profile passive|safe|extended]
          [--advisor none|qwen|qwen-api] [--dry-run] [--out DIR] [--quiet]
          [--fail-on none|info|low|medium|high|critical]
```

Live progress (crawled pages, advisor consultation, per-check status) is printed
to stderr with timestamps; pass `--quiet` to suppress it. Reports and the final
summary go to stdout, so piping stdout stays clean.

Exit codes: `0` success (or findings below `--fail-on`), `1` findings at/above
`--fail-on` (default `high`), `2` config/authorization error.

## Configuration

See [scope.example.yaml](scope.example.yaml). Key sections:

- `authorization`: `confirmed`, `owner`, `reference` (engagement/ticket).
- `scope`: `targets`, `allowed_hosts`, `allow_subdomains`, `exclude_paths`,
  `max_pages`, `max_depth`, `max_params`, `request_budget`, `respect_robots`, `verify_tls`.
- `limits`: `requests_per_second`, `concurrency`, `timeout_seconds`.
- `profile`: `passive` | `safe` | `extended`.
- `active`: `allow_form_post` (default false), `time_probe_seconds` (1–5),
  `max_time_probe_params`.
- `report`: `out_dir`, `formats` (`json`, `markdown`).
- `advisor`: `provider` (`none` | `qwen` | `qwen-api`), `model`, `base_url`,
  `api_key_env`, `timeout_seconds`.

## Extending

Add a check module in `awvt/checks/`:

```python
from .base import Check, ScanContext, register
from ..models import Finding, Severity

@register
class MyCheck(Check):
    id = "my_check"
    title = "My custom check"
    kind = "active"
    min_profile = "safe"

    async def run(self, ctx: ScanContext, **args) -> list[Finding]:
        resp = await ctx.client.get(ctx.origins[0] + "/whatever")
        ...
```

Import it in `awvt/checks/__init__.py`. The planner, CLI listing, and reports pick it
up automatically. All requests through `ctx.client` remain scope- and budget-enforced.

### LLM advisor (Qwen)

The deterministic plan can be revised by a Qwen model. The advisor may only
reorder, prune, or re-justify checks already in the plan — it cannot add checks,
change scope, or exceed the profile (the agent re-validates every entry).

**Option A — Qwen OAuth (subscription):** requires a Qwen account with an active
Plus/Pro plan from chat.qwen.ai. Uses the same device flow as Qwen Code
(`auth.qwen.ai`), then calls `https://api.qwen.ai/compatible-mode/v1`
(default model `qwen3.8-max`).

```bash
awvt login                              # browser sign-in, device code flow
awvt scan -c scope.yaml --authorize --advisor qwen
awvt logout                             # revoke + delete stored tokens
```

Tokens are stored at `~/.config/awvt/qwen_oauth.json` (mode 0600), refreshed
automatically, and never sent to scan targets or written to reports.

**Option B — API key (headless/CI):** any DashScope/QwenCloud OpenAI-compatible key:

```bash
export DASHSCOPE_API_KEY="<your-api-key>"
awvt scan -c scope.yaml --authorize --advisor qwen-api
```

Defaults to DashScope compatible-mode with `qwen-plus`; override via the
`advisor` config section (`model`, `base_url`, `api_key_env`, `timeout_seconds`).

**Privacy & robustness:** only tech fingerprints, page paths (query strings
stripped), and parameter names are sent to the model — never response bodies,
cookies, header values, or parameter values. Any auth/network/parse failure
falls back to the deterministic plan and is recorded in the decision log.

**Custom advisor:** implement `review(observations, plan) -> list[PlannedCheck]`
and pass it to `Agent(cfg, authorize=True, advisor=MyAdvisor())`. The core agent
remains fully deterministic and offline when no advisor is configured.

See [docs/sample-report-advisor.md](docs/sample-report-advisor.md) for a live
Qwen-advisor-guided scan: the model reordered checks by observed attack surface
and re-justified each one from the fingerprints and page paths.

## Development

```bash
pip install -e ".[dev]"
python -m pytest tests/ -q
```

The test suite runs the agent against a local intentionally vulnerable app
(`examples/demo_app.py`) and asserts detection of every check category, scope
enforcement, robots handling, the authorization gate, budget stops, and that the
passive profile injects zero payloads.

## Limitations

- Detection, not exploitation: findings are evidence-backed signals, not proofs of
  exploitability. Time-based findings are marked *suspected* and need manual verification.
- No authentication/session handling, no JavaScript rendering, no API schema fuzzing,
  no stored-XSS or second-order detection yet.
- Request-body injection covers form encodings (urlencoded/multipart); no JSON
  body fuzzing yet.
- `robots.txt` disallows are applied as path prefixes across origins (conservative).
- Single-node scanning; the request budget is per scan, not per time window.

## License

MIT — see [LICENSE](LICENSE). Use responsibly and only against authorized targets.
