from __future__ import annotations

from collections import deque
from dataclasses import dataclass
from html.parser import HTMLParser
from urllib.parse import parse_qsl, urldefrag, urljoin, urlsplit

from .config import ScopeCfg
from .http_client import HttpClient
from .models import Form, FormInput, Page, Param
from .scope import ScopeGuard
from .utils import base_url

SKIP_INPUT_TYPES = {"submit", "button", "image", "reset"}


class _HtmlParser(HTMLParser):
    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links: list[str] = []
        self.forms: list[Form] = []
        self._form: Form | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(urljoin(self.base, a["href"]))
        elif tag == "form":
            self._form = Form(
                action=urljoin(self.base, a.get("action") or self.base),
                method=(a.get("method") or "get").lower(),
            )
        elif tag in ("input", "select", "textarea") and self._form is not None:
            name = a.get("name")
            if name:
                self._form.inputs.append(
                    FormInput(name, a.get("value") or "", (a.get("type") or "text").lower())
                )

    def handle_endtag(self, tag):
        if tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


@dataclass
class CrawlResult:
    pages: list[Page]
    params: list[Param]


async def crawl(client: HttpClient, scope: ScopeGuard, cfg: ScopeCfg, on_page=None) -> CrawlResult:
    if cfg.respect_robots:
        await _load_robots(client, scope)
    pages: list[Page] = []
    params: dict[tuple, Param] = {}
    queue: deque = deque((t, 0) for t in cfg.targets)
    visited: set[str] = set()
    while queue and len(pages) < cfg.max_pages:
        url, depth = queue.popleft()
        url, _ = urldefrag(url)
        if url in visited or not scope.in_scope(url):
            continue
        visited.add(url)
        resp = await client.get(url)
        if resp is None:
            continue
        page = Page(
            url=url,
            status=resp.status,
            headers=resp.headers,
            body=resp.body,
            depth=depth,
            raw_headers=resp.raw_headers,
        )
        pages.append(page)
        if on_page is not None:
            on_page(url, resp.status, depth)
        for name, value in parse_qsl(urlsplit(url).query, keep_blank_values=True):
            key = (base_url(url), name)
            params.setdefault(key, Param(base_url(url), name, value, "query"))
        if resp.is_html and resp.status < 400:
            parser = _HtmlParser(url)
            parser.feed(resp.body)
            page.links = parser.links
            page.forms = parser.forms
            for form in parser.forms:
                if form.method != "get":
                    continue
                for inp in form.inputs:
                    if inp.type in SKIP_INPUT_TYPES or not inp.name:
                        continue
                    key = (base_url(form.action), inp.name)
                    params.setdefault(key, Param(base_url(form.action), inp.name, inp.value, "form"))
            if depth < cfg.max_depth:
                for link in parser.links:
                    link, _ = urldefrag(link)
                    if link not in visited and scope.in_scope(link):
                        queue.append((link, depth + 1))
    return CrawlResult(pages=pages, params=list(params.values())[: cfg.max_params])


async def _load_robots(client: HttpClient, scope: ScopeGuard) -> None:
    for origin in scope.origins():
        resp = await client.get(origin + "/robots.txt")
        if resp is None or resp.status != 200:
            continue
        applies = False
        disallowed: list[str] = []
        for line in resp.body.splitlines():
            line = line.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            field, _, value = line.partition(":")
            field, value = field.strip().lower(), value.strip()
            if field == "user-agent":
                applies = value == "*"
            elif field == "disallow" and applies and value:
                disallowed.append(value)
        scope.add_excludes(disallowed)
