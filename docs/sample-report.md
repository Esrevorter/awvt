# awvt scan report

- **Generated:** 2026-12-31T22:15:34.203548+00:00
- **Tool:** awvt 0.1.0 (profile: `extended`)
- **Authorization:** Local demo application (examples/demo_app.py) (awvt self-test)
- **Targets:** http://127.0.0.1:8765/
- **Requests sent:** 98 / budget 300
- **Pages crawled:** 7 | **Parameters tested:** 5 | **Duration:** 4.64s

## Summary

| Severity | Count |
|---|---|
| critical | 0 |
| high | 11 |
| medium | 5 |
| low | 8 |
| info | 0 |

## Findings

### 1. [HIGH] CORS reflects arbitrary origin with credentials

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `cors` | **Confidence:** confirmed | **CWE:** CWE-942

The server reflects any Origin and allows credentials, letting any site read authenticated responses.

Evidence:

```
Origin: https://awvt-cors-probe.invalid -> Access-Control-Allow-Origin: https://awvt-cors-probe.invalid, Access-Control-Allow-Credentials: true
```

**Remediation:** Validate Origin against a strict allowlist; never combine reflection with credentials.

### 2. [HIGH] Environment file exposed

- **URL:** `http://127.0.0.1:8765/.env`
- **Check:** `sensitive_files` | **Confidence:** confirmed | **CWE:** CWE-538

Environment file exposed: /.env returned HTTP 200 with matching content.

Evidence:

```
APP_MODE=demo DEMO_FLAG=awvt-self-test 
```

**Remediation:** Remove the file from the web root or deny access at the server.

### 3. [HIGH] Git repository metadata exposed

- **URL:** `http://127.0.0.1:8765/.git/HEAD`
- **Check:** `sensitive_files` | **Confidence:** confirmed | **CWE:** CWE-538

Git repository metadata exposed: /.git/HEAD returned HTTP 200 with matching content.

Evidence:

```
ref: refs/heads/main 
```

**Remediation:** Remove the file from the web root or deny access at the server.

### 4. [HIGH] Unescaped reflection of input (reflected XSS)

- **URL:** `http://127.0.0.1:8765/echo?msg=%3Czs5h23f3%3E`
- **Check:** `reflection` | **Confidence:** confirmed | **CWE:** CWE-79
- **Parameter:** `msg`

A unique angle-bracket canary injected via 'msg' was reflected unescaped in a HTML context.

Evidence:

```
<html><body><zs5h23f3></body></html>
```

**Remediation:** Apply context-aware output encoding; enforce a Content-Security-Policy.

### 5. [HIGH] CRLF injection into response headers

- **URL:** `http://127.0.0.1:8765/echo?msg=hi%0D%0AX-AWVT-Canary%3A+1`
- **Check:** `crlf` | **Confidence:** confirmed | **CWE:** CWE-113
- **Parameter:** `msg`

CRLF sequences in 'msg' injected a harmless marker header into the response.

Evidence:

```
X-AWVT-Canary: 1 present in response headers
```

**Remediation:** Strip or encode CR/LF in any value written to response headers.

### 6. [HIGH] Path traversal reads system file

- **URL:** `http://127.0.0.1:8765/file?name=..%2F..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd`
- **Check:** `traversal` | **Confidence:** confirmed | **CWE:** CWE-22
- **Parameter:** `name`

Parameter 'name' accepts traversal sequences and returned content matching a well-known system file. Read-only probe; nothing was modified.

Evidence:

```
root:x:0:0:root:/root:/bin/bash 
```

**Remediation:** Resolve paths against a fixed base directory; reject traversal sequences and use indirect file references.

### 7. [HIGH] Open redirect

- **URL:** `http://127.0.0.1:8765/redirect?next=https%3A%2F%2Fawvt-redirect.invalid%2Fprobe`
- **Check:** `redirect` | **Confidence:** confirmed | **CWE:** CWE-601
- **Parameter:** `next`

Parameter 'next' controls the redirect target; the server redirected to an arbitrary external URL (not followed).

Evidence:

```
HTTP 302 Location: https://awvt-redirect.invalid/probe
```

**Remediation:** Allowlist redirect targets or use relative paths / indirect reference maps.

### 8. [HIGH] SQL error triggered by injected quote (SQLi)

- **URL:** `http://127.0.0.1:8765/search?q=%27`
- **Check:** `sqli` | **Confidence:** confirmed | **CWE:** CWE-89
- **Parameter:** `q`

Appending "'" to 'q' produced a database error, indicating unsanitized input in a query.

Evidence:

```
<html><body>You have an error in your SQL syntax near ''</body></html>
```

**Remediation:** Use parameterized queries / prepared statements; never concatenate input into SQL.

### 9. [HIGH] Unescaped reflection of input (reflected XSS)

- **URL:** `http://127.0.0.1:8765/search?q=%3Cftkreu4s%3E`
- **Check:** `reflection` | **Confidence:** confirmed | **CWE:** CWE-79
- **Parameter:** `q`

A unique angle-bracket canary injected via 'q' was reflected unescaped in a HTML context.

Evidence:

```
<html><body>Results for <ftkreu4s></body></html>
```

**Remediation:** Apply context-aware output encoding; enforce a Content-Security-Policy.

### 10. [HIGH] Unescaped reflection of input (reflected XSS)

- **URL:** `http://127.0.0.1:8765/ssti?name=%3C1vbcfg12%3E`
- **Check:** `reflection` | **Confidence:** confirmed | **CWE:** CWE-79
- **Parameter:** `name`

A unique angle-bracket canary injected via 'name' was reflected unescaped in a HTML context.

Evidence:

```
<html><body>Hello <1vbcfg12></body></html>
```

**Remediation:** Apply context-aware output encoding; enforce a Content-Security-Policy.

### 11. [HIGH] Template expression evaluated server-side (SSTI)

- **URL:** `http://127.0.0.1:8765/ssti?name=%7B%7B1337%2A1337%7D%7D`
- **Check:** `ssti` | **Confidence:** confirmed | **CWE:** CWE-1336
- **Parameter:** `name`

An arithmetic canary injected via 'name' was evaluated (1337*1337 -> 1787569), indicating template injection. Harmless arithmetic only.

Evidence:

```
<html><body>Hello 1787569</body></html>
```

**Remediation:** Never render untrusted input as template source; use logic-less templates or sandboxed rendering.

### 12. [MEDIUM] Content-Security-Policy missing

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-693

Content-Security-Policy missing on responses from http://127.0.0.1:8765.

Evidence:

```
status=200 server='Werkzeug/2.0.1 Python/3.9.7'
```

**Remediation:** Define a Content-Security-Policy appropriate for the application.

### 13. [MEDIUM] Session cookie missing HttpOnly

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `cookies` | **Confidence:** confirmed | **CWE:** CWE-1004
- **Parameter:** `session`

Cookie 'session' on http://127.0.0.1:8765: session cookie missing httponly.

Evidence:

```
set-cookie: session=abc123=<redacted>; path=/
```

**Remediation:** Set HttpOnly on session cookies.

### 14. [MEDIUM] TRACE enabled and reflects requests (XST)

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `methods` | **Confidence:** confirmed | **CWE:** CWE-693

TRACE echoes request headers, which can aid cross-site tracing attacks.

Evidence:

```
X-Awvt-Trace: 0wtlfk82jv reflected in response body
```

**Remediation:** Disable the TRACE method.

### 15. [MEDIUM] Response delay correlates with SQL sleep payload

- **URL:** `http://127.0.0.1:8765/search?q=%27+AND+SLEEP%282%29--+-`
- **Check:** `sqli_time` | **Confidence:** suspected | **CWE:** CWE-89
- **Parameter:** `q`

Baseline 0.00s; payload delayed responses 2.04s and 2.00s (requested 2s), twice.

Evidence:

```
payload: ' AND SLEEP(2)-- -
```

**Remediation:** Use parameterized queries. Verify manually in an authorized engagement before exploiting.

### 16. [MEDIUM] Python stack trace disclosed

- **URL:** `http://127.0.0.1:8765/trace`
- **Check:** `disclosure` | **Confidence:** confirmed | **CWE:** CWE-209

Python stack trace disclosed in a crawled response body.

Evidence:

```
<html><body><pre>Traceback (most recent call last):   File app.py, line 1</pre></body></html>
```

**Remediation:** Disable debug output in production; return generic error pages and log details server-side.

### 17. [LOW] X-Content-Type-Options nosniff missing

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-16

X-Content-Type-Options nosniff missing on responses from http://127.0.0.1:8765.

Evidence:

```
status=200 server='Werkzeug/2.0.1 Python/3.9.7'
```

**Remediation:** Send X-Content-Type-Options: nosniff.

### 18. [LOW] Clickjacking protection missing

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-1021

Clickjacking protection missing on responses from http://127.0.0.1:8765.

Evidence:

```
status=200 server='Werkzeug/2.0.1 Python/3.9.7'
```

**Remediation:** Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.

### 19. [LOW] Referrer-Policy missing

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-200

Referrer-Policy missing on responses from http://127.0.0.1:8765.

Evidence:

```
status=200 server='Werkzeug/2.0.1 Python/3.9.7'
```

**Remediation:** Send a Referrer-Policy such as strict-origin-when-cross-origin.

### 20. [LOW] Version disclosure in server

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-200

The server header exposes software version information.

Evidence:

```
server: Werkzeug/2.0.1 Python/3.9.7
```

**Remediation:** Suppress or genericize version banners.

### 21. [LOW] Version disclosure in x-powered-by

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-200

The x-powered-by header exposes software version information.

Evidence:

```
x-powered-by: PHP/7.4.1
```

**Remediation:** Suppress or genericize version banners.

### 22. [LOW] Cookie missing SameSite attribute

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `cookies` | **Confidence:** confirmed | **CWE:** CWE-1275
- **Parameter:** `session`

Cookie 'session' on http://127.0.0.1:8765: cookie missing samesite attribute.

Evidence:

```
set-cookie: session=abc123=<redacted>; path=/
```

**Remediation:** Set SameSite=Lax or Strict unless cross-site usage is required.

### 23. [LOW] Potentially risky HTTP methods advertised

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `methods` | **Confidence:** confirmed | **CWE:** CWE-650

OPTIONS advertises: DELETE, PUT.

Evidence:

```
Allow: GET, POST, PUT, DELETE, TRACE, OPTIONS
```

**Remediation:** Disable methods the application does not need.

### 24. [LOW] Directory listing enabled

- **URL:** `http://127.0.0.1:8765/uploads/`
- **Check:** `sensitive_files` | **Confidence:** confirmed | **CWE:** CWE-548

/uploads/ renders a directory index.

Evidence:

```
<html><head><title>Index of /uploads</title></head><body><a href='a.txt'>a.txt<
```

**Remediation:** Disable directory indexing for this path.

## Agent decision log

| Stage | Decision | Reason |
|---|---|---|
| authorization | granted | owner='Local demo application (examples/demo_app.py)' reference='awvt self-test' |
| scope | enforced | hosts=['127.0.0.1'] exclude_paths=[] budget=300 rps=50 |
| crawl | 7 page(s) | 5 injectable parameter(s); robots respected=True |
| recon | http://127.0.0.1:8765 | tech: werkzeug/2.0.1 python/3.9.7, php/7.4.1 |
| plan | headers | 7 pages crawled across 1 origin(s) -> audit security headers per origin |
| plan | cookies | inspect Set-Cookie flags on crawled responses |
| plan | disclosure | scan 7 crawled response bodies for error/debug signatures |
| plan | cors | probe CORS policy with a synthetic Origin on 1 origin(s) |
| plan | sensitive_files | read-only GET probes for commonly exposed files and directory listings |
| plan | methods | OPTIONS/TRACE method enumeration per origin |
| plan | reflection | 5 injectable parameter(s) discovered -> unescaped-reflection (XSS) canaries |
| plan | sqli | 5 parameter(s) -> quote-based SQL error probes |
| plan | ssti | 5 parameter(s) -> arithmetic template canaries |
| plan | crlf | 5 parameter(s) -> response-header injection canary |
| plan | redirect | redirect-like parameters: next |
| plan | traversal | file-like parameters: name |
| plan | sqli_time | time-based blind SQLi confirmation on up to 5 parameter(s), 2s capped delays |
| execute | headers | 6 finding(s) |
| execute | cookies | 2 finding(s) |
| execute | disclosure | 1 finding(s) |
| execute | cors | 2 finding(s) |
| execute | sensitive_files | 3 finding(s) |
| execute | methods | 2 finding(s) |
| execute | reflection | 3 finding(s) |
| execute | sqli | 1 finding(s) |
| execute | ssti | 1 finding(s) |
| execute | crlf | 1 finding(s) |
| execute | redirect | 1 finding(s) |
| execute | traversal | 1 finding(s) |
| execute | sqli_time | 1 finding(s) |

---
All probes were non-destructive: read-only requests, harmless canaries, no data modification.
