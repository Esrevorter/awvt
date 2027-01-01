# awvt scan report

- **Generated:** 2027-01-01T04:43:20.900649+00:00
- **Tool:** awvt 0.2.0 (profile: `extended`)
- **Authorization:** Local demo application (examples/demo_app.py) (awvt self-test)
- **Targets:** http://127.0.0.1:8765/
- **Requests sent:** 98 / budget 300
- **Pages crawled:** 7 | **Parameters tested:** 5 | **Duration:** 83.69s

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

- **URL:** `http://127.0.0.1:8765/echo?msg=%3C5ojbr5u3%3E`
- **Check:** `reflection` | **Confidence:** confirmed | **CWE:** CWE-79
- **Parameter:** `msg`

A unique angle-bracket canary injected via 'msg' was reflected unescaped in a HTML context.

Evidence:

```
<html><body><5ojbr5u3></body></html>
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

- **URL:** `http://127.0.0.1:8765/search?q=%3Cbf6a0kcg%3E`
- **Check:** `reflection` | **Confidence:** confirmed | **CWE:** CWE-79
- **Parameter:** `q`

A unique angle-bracket canary injected via 'q' was reflected unescaped in a HTML context.

Evidence:

```
<html><body>Results for <bf6a0kcg></body></html>
```

**Remediation:** Apply context-aware output encoding; enforce a Content-Security-Policy.

### 10. [HIGH] Unescaped reflection of input (reflected XSS)

- **URL:** `http://127.0.0.1:8765/ssti?name=%3Cy3z6jrfv%3E`
- **Check:** `reflection` | **Confidence:** confirmed | **CWE:** CWE-79
- **Parameter:** `name`

A unique angle-bracket canary injected via 'name' was reflected unescaped in a HTML context.

Evidence:

```
<html><body>Hello <y3z6jrfv></body></html>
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

### 12. [MEDIUM] TRACE enabled and reflects requests (XST)

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `methods` | **Confidence:** confirmed | **CWE:** CWE-693

TRACE echoes request headers, which can aid cross-site tracing attacks.

Evidence:

```
X-Awvt-Trace: fxpve6tdch reflected in response body
```

**Remediation:** Disable the TRACE method.

### 13. [MEDIUM] Content-Security-Policy missing

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-693

Content-Security-Policy missing on responses from http://127.0.0.1:8765.

Evidence:

```
status=200 server='Werkzeug/2.0.1 Python/3.9.7'
```

**Remediation:** Define a Content-Security-Policy appropriate for the application.

### 14. [MEDIUM] Session cookie missing HttpOnly

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `cookies` | **Confidence:** confirmed | **CWE:** CWE-1004
- **Parameter:** `session`

Cookie 'session' on http://127.0.0.1:8765: session cookie missing httponly.

Evidence:

```
set-cookie: session=abc123=<redacted>; path=/
```

**Remediation:** Set HttpOnly on session cookies.

### 15. [MEDIUM] Response delay correlates with SQL sleep payload

- **URL:** `http://127.0.0.1:8765/search?q=%27+AND+SLEEP%282%29--+-`
- **Check:** `sqli_time` | **Confidence:** suspected | **CWE:** CWE-89
- **Parameter:** `q`

Baseline 0.00s; payload delayed responses 2.00s and 2.04s (requested 2s), twice.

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

### 17. [LOW] Potentially risky HTTP methods advertised

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `methods` | **Confidence:** confirmed | **CWE:** CWE-650

OPTIONS advertises: DELETE, PUT.

Evidence:

```
Allow: GET, POST, PUT, DELETE, TRACE, OPTIONS
```

**Remediation:** Disable methods the application does not need.

### 18. [LOW] X-Content-Type-Options nosniff missing

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-16

X-Content-Type-Options nosniff missing on responses from http://127.0.0.1:8765.

Evidence:

```
status=200 server='Werkzeug/2.0.1 Python/3.9.7'
```

**Remediation:** Send X-Content-Type-Options: nosniff.

### 19. [LOW] Clickjacking protection missing

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-1021

Clickjacking protection missing on responses from http://127.0.0.1:8765.

Evidence:

```
status=200 server='Werkzeug/2.0.1 Python/3.9.7'
```

**Remediation:** Send X-Frame-Options: DENY/SAMEORIGIN or CSP frame-ancestors.

### 20. [LOW] Referrer-Policy missing

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-200

Referrer-Policy missing on responses from http://127.0.0.1:8765.

Evidence:

```
status=200 server='Werkzeug/2.0.1 Python/3.9.7'
```

**Remediation:** Send a Referrer-Policy such as strict-origin-when-cross-origin.

### 21. [LOW] Version disclosure in server

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-200

The server header exposes software version information.

Evidence:

```
server: Werkzeug/2.0.1 Python/3.9.7
```

**Remediation:** Suppress or genericize version banners.

### 22. [LOW] Version disclosure in x-powered-by

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `headers` | **Confidence:** confirmed | **CWE:** CWE-200

The x-powered-by header exposes software version information.

Evidence:

```
x-powered-by: PHP/7.4.1
```

**Remediation:** Suppress or genericize version banners.

### 23. [LOW] Cookie missing SameSite attribute

- **URL:** `http://127.0.0.1:8765/`
- **Check:** `cookies` | **Confidence:** confirmed | **CWE:** CWE-1275
- **Parameter:** `session`

Cookie 'session' on http://127.0.0.1:8765: cookie missing samesite attribute.

Evidence:

```
set-cookie: session=abc123=<redacted>; path=/
```

**Remediation:** Set SameSite=Lax or Strict unless cross-site usage is required.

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
| advisor | plan revised | 13 check(s) after advisor review |
| plan | reflection | /echo msg and /search q are direct reflection candidates; test XSS canaries first |
| plan | ssti | /ssti name plus Werkzeug/Python stack makes template arithmetic canaries high priority |
| plan | traversal | /file name is file-like; test bounded path traversal and file disclosure probes |
| plan | redirect | /redirect next is redirect-like; test open redirect to external or unsafe schemes |
| plan | sqli | /search q and other input params may reach SQL; run quote-based error probes |
| plan | sqli_time | use capped 2s time-based confirmation only after inconclusive SQL error signals |
| plan | crlf | redirect/echo params may affect headers; test response splitting canary safely |
| plan | disclosure | scan crawled bodies for Werkzeug/PHP debug traces, errors, and stack disclosure |
| plan | methods | enumerate OPTIONS/TRACE; /trace path makes method behavior worth checking |
| plan | headers | audit baseline security headers across the single crawled origin |
| plan | sensitive_files | probe common Python/PHP artifacts and directory listings with read-only GETs |
| plan | cookies | inspect Set-Cookie flags if any session or auth cookies are emitted |
| plan | cors | probe CORS policy with synthetic Origin to catch overly permissive responses |
| execute | reflection | 3 finding(s) |
| execute | ssti | 1 finding(s) |
| execute | traversal | 1 finding(s) |
| execute | redirect | 1 finding(s) |
| execute | sqli | 1 finding(s) |
| execute | sqli_time | 1 finding(s) |
| execute | crlf | 1 finding(s) |
| execute | disclosure | 1 finding(s) |
| execute | methods | 2 finding(s) |
| execute | headers | 6 finding(s) |
| execute | sensitive_files | 3 finding(s) |
| execute | cookies | 2 finding(s) |
| execute | cors | 2 finding(s) |

---
All probes were non-destructive: read-only requests, harmless canaries, no data modification.
