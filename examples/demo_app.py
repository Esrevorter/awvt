"""Intentionally vulnerable demo app for trying awvt locally.

Run:  python examples/demo_app.py [port]
Then scan it with an authorized config pointing at http://127.0.0.1:<port>/
This app is for self-testing only; never deploy it anywhere reachable.
"""

from __future__ import annotations

import re
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

HOME = """<html><head><title>Demo App</title></head><body>
<a href="/search?q=hello">search</a>
<a href="/redirect?next=/home">redirect</a>
<a href="/file?name=readme.txt">file</a>
<a href="/ssti?name=world">greet</a>
<a href="/echo?msg=hi">echo</a>
<a href="/trace">debug</a>
<a href="/private">private</a>
<a href="https://external-target.invalid/x">external</a>
<a href="http://127.0.0.1:9/other">other port</a>
<form action="/search" method="get"><input name="q" value=""></form>
<form action="/submit" method="post"><input name="comment" value=""></form>
</body></html>"""


class VulnApp:
    def __init__(self, port: int = 0):
        self.requests: list[tuple[str, str, dict]] = []
        app = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "Werkzeug/2.0.1"
            sys_version = "Python/3.9.7"

            def log_message(self, *args):
                pass

            def _record(self):
                app.requests.append((self.command, self.path, dict(self.headers)))

            def _send(self, code, body, headers=None, ctype="text/html; charset=utf-8"):
                data = body.encode() if isinstance(body, str) else body
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-Powered-By", "PHP/7.4.1")
                origin = self.headers.get("Origin")
                if origin:
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                for key, value in (headers or {}).items():
                    self.send_header(key, value)
                self.end_headers()
                self.wfile.write(data)

            def do_GET(self):
                self._record()
                parts = urlsplit(self.path)
                path = parts.path
                qs = parse_qs(parts.query, keep_blank_values=True)

                def q(name, default=""):
                    return qs.get(name, [default])[0]

                if path == "/":
                    self._send(200, HOME, {"Set-Cookie": "session=abc123; Path=/"})
                elif path == "/search":
                    term = q("q")
                    if "SLEEP(" in term:
                        match = re.search(r"SLEEP\((\d+)\)", term)
                        time.sleep(min(int(match.group(1)), 3) if match else 0)
                        self._send(200, f"<html><body>Results for {term}</body></html>")
                    elif "'" in term or '"' in term:
                        self._send(500, "<html><body>You have an error in your SQL syntax near ''</body></html>")
                    else:
                        self._send(200, f"<html><body>Results for {term}</body></html>")
                elif path == "/redirect":
                    self._send(302, "", {"Location": q("next", "/")})
                elif path == "/file":
                    if ".." in q("name"):
                        self._send(200, "root:x:0:0:root:/root:/bin/bash\n", ctype="text/plain")
                    else:
                        self._send(200, "readme contents", ctype="text/plain")
                elif path == "/ssti":
                    name = q("name")
                    match = re.fullmatch(r"\{\{(\d+)\*(\d+)\}\}", name)
                    rendered = str(int(match.group(1)) * int(match.group(2))) if match else name
                    self._send(200, f"<html><body>Hello {rendered}</body></html>")
                elif path == "/echo":
                    msg = q("msg")
                    headers = {}
                    if "\r\n" in msg:
                        first, _, rest = msg.partition("\r\n")
                        if ":" in rest:
                            key, _, value = rest.partition(":")
                            headers[key.strip()] = value.strip()
                        msg = first
                    self._send(200, f"<html><body>{msg}</body></html>", headers)
                elif path == "/trace":
                    self._send(200, "<html><body><pre>Traceback (most recent call last):\n  File app.py, line 1</pre></body></html>")
                elif path == "/.git/HEAD":
                    self._send(200, "ref: refs/heads/main\n", ctype="text/plain")
                elif path == "/.env":
                    self._send(200, "APP_MODE=demo\nDEMO_FLAG=awvt-self-test\n", ctype="text/plain")
                elif path == "/robots.txt":
                    self._send(200, "User-agent: *\nDisallow: /private\n", ctype="text/plain")
                elif path == "/private":
                    self._send(200, "secret area")
                elif path == "/uploads/":
                    self._send(200, "<html><head><title>Index of /uploads</title></head><body><a href='a.txt'>a.txt</a></body></html>")
                else:
                    self._send(404, "<html><body>not found</body></html>")

            def do_OPTIONS(self):
                self._record()
                self._send(200, "", {"Allow": "GET, POST, PUT, DELETE, TRACE, OPTIONS"})

            def do_TRACE(self):
                self._record()
                token = self.headers.get("X-Awvt-Trace", "")
                self._send(200, f"TRACE / HTTP/1.1\nX-Awvt-Trace: {token}\n", ctype="message/http")

            def do_POST(self):
                self._record()
                self._send(200, "posted")

        self.server = ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/"

    def start(self):
        self.thread.start()

    def stop(self):
        self.server.shutdown()
        self.server.server_close()


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    app = VulnApp(port)
    app.start()
    print(f"vulnerable demo app listening on {app.base_url} (Ctrl+C to stop)")
    try:
        threading.Event().wait()
    except KeyboardInterrupt:
        app.stop()
