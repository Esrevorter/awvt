from __future__ import annotations

import re

from .models import Page
from .utils import url_origin

SERVER_SIGNATURES = ("nginx", "apache", "microsoft-iis", "werkzeug", "gunicorn", "jetty", "tomcat", "lighttpd", "openresty", "caddy")
POWERED_SIGNATURES = ("php", "asp.net", "express", "servlet", "jsp")
COOKIE_SIGNATURES = {
    "phpsessid": "PHP",
    "jsessionid": "Java",
    "asp.net_sessionid": "ASP.NET",
    ".aspxauth": "ASP.NET",
    "laravel_session": "Laravel",
    "connect.sid": "Express/Node.js",
    "csrftoken": "Django (likely)",
}
GENERATOR_RE = re.compile(r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)", re.I)


def fingerprint(pages: list[Page]) -> dict[str, list[str]]:
    """Passive technology fingerprinting, first page per origin."""
    seen: dict[str, list[str]] = {}
    for page in pages:
        origin = url_origin(page.url)
        if origin in seen:
            continue
        tech: list[str] = []
        server = _header(page, "server").lower()
        for sig in SERVER_SIGNATURES:
            if sig in server:
                tech.append(server.strip())
                break
        powered = _header(page, "x-powered-by").lower()
        for sig in POWERED_SIGNATURES:
            if sig in powered:
                tech.append(powered.strip())
                break
        for key, value in page.raw_headers:
            if key == "set-cookie":
                name = value.split("=", 1)[0].strip().lower()
                if name in COOKIE_SIGNATURES and COOKIE_SIGNATURES[name] not in tech:
                    tech.append(COOKIE_SIGNATURES[name])
        match = GENERATOR_RE.search(page.body)
        if match:
            tech.append(f"generator: {match.group(1)}")
        seen[origin] = tech
    return seen


def _header(page: Page, name: str) -> str:
    for key, value in page.raw_headers:
        if key == name:
            return value
    return ""
