from __future__ import annotations

import re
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
JS_URL_RE = re.compile(r"""["'`]((?:https?://|/|\.{1,2}/)[^"'`\s<>]+)["'`]""")
LOC_RE = re.compile(r"<loc>\s*(.*?)\s*</loc>", re.I | re.S)
MAX_JS_LINKS = 50
MAX_SITEMAP_URLS = 100
MAX_SITEMAPS = 2


class _HtmlParser(HTMLParser):
    def __init__(self, base: str):
        super().__init__(convert_charrefs=True)
        self.base = base
        self.links: list[str] = []
        self.forms: list[Form] = []
        self._form: Form | None = None
        self._select: FormInput | None = None
        self._option: FormInput | None = None
        self._textarea: FormInput | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.links.append(urljoin(self.base, a["href"]))
        elif tag == "form":
            self._form = Form(
                action=urljoin(self.base, a.get("action") or self.base),
                method=(a.get("method") or "get").lower(),
                enctype=(a.get("enctype") or "application/x-www-form-urlencoded").lower(),
            )
        elif self._form is not None:
            name = a.get("name")
            if tag == "input" and name:
                self._form.inputs.append(
                    FormInput(name, a.get("value") or "", (a.get("type") or "text").lower())
                )
            elif tag == "select" and name:
                self._select = FormInput(name, "", "select")
                self._form.inputs.append(self._select)
            elif tag == "option" and self._select is not None and not self._select.value:
                self._option = self._select
                if a.get("value"):
                    self._select.value = a["value"]
                    self._option = None
            elif tag == "textarea" and name:
                self._textarea = FormInput(name, "", "textarea")
                self._form.inputs.append(self._textarea)

    def handle_data(self, data):
        if self._option is not None and not self._option.value:
            self._option.value = data.strip()
        elif self._textarea is not None:
            self._textarea.value += data

    def handle_endtag(self, tag):
        if tag == "option":
            self._option = None
        elif tag == "select":
            self._select = None
        elif tag == "textarea":
            self._textarea = None
        elif tag == "form" and self._form is not None:
            self.forms.append(self._form)
            self._form = None


@dataclass
class CrawlResult:
    pages: list[Page]
    params: list[Param]


def _add_param(params: dict, param: Param) -> None:
    params.setdefault(param.key(), param)


def _form_defaults(form: Form) -> dict:
    return {
        inp.name: inp.value
        for inp in form.inputs
        if inp.name and inp.type not in SKIP_INPUT_TYPES
    }


async def crawl(
    client: HttpClient,
    scope: ScopeGuard,
    cfg: ScopeCfg,
    on_page=None,
    allow_post: bool = False,
) -> CrawlResult:
    sitemaps: list[str] = []
    if cfg.respect_robots:
        sitemaps = await _load_robots(client, scope)
    pages: list[Page] = []
    params: dict[tuple, Param] = {}
    queue: deque = deque((t, 0) for t in cfg.targets)
    visited: set[str] = set()

    def enqueue(url: str, depth: int) -> None:
        url, _ = urldefrag(url)
        if url not in visited and scope.in_scope(url):
            queue.append((url, depth))

    for origin in scope.origins():
        enqueue(origin + "/sitemap.xml", 1)
    for sitemap in sitemaps[:MAX_SITEMAPS]:
        enqueue(sitemap, 1)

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
            _add_param(params, Param(base_url(url), name, value, "query"))

        if urlsplit(url).path.endswith(".xml") and "<loc>" in resp.body.lower():
            for loc in LOC_RE.findall(resp.body)[:MAX_SITEMAP_URLS]:
                enqueue(loc.strip(), 1)
            continue

        is_js = "javascript" in resp.content_type or urlsplit(url).path.endswith(".js")
        if is_js and resp.status < 400:
            for match in JS_URL_RE.findall(resp.body)[:MAX_JS_LINKS]:
                linked = urljoin(url, match)
                if not scope.in_scope(linked):
                    continue
                for name, value in parse_qsl(urlsplit(linked).query, keep_blank_values=True):
                    _add_param(params, Param(base_url(linked), name, value, "js"))
                if depth < cfg.max_depth:
                    enqueue(linked, depth + 1)
            continue

        if resp.is_html and resp.status < 400:
            parser = _HtmlParser(url)
            parser.feed(resp.body)
            page.links = parser.links
            page.forms = parser.forms
            for form in parser.forms:
                defaults = _form_defaults(form)
                if form.method == "get":
                    for name, value in defaults.items():
                        _add_param(params, Param(base_url(form.action), name, value, "form"))
                elif form.method == "post" and allow_post:
                    for name, value in defaults.items():
                        _add_param(params, Param(
                            url=base_url(form.action), name=name, sample=value,
                            source="post_form", method="POST",
                            form_fields=dict(defaults), enctype=form.enctype,
                        ))
            if depth < cfg.max_depth:
                for link in parser.links:
                    enqueue(link, depth + 1)
    return CrawlResult(pages=pages, params=list(params.values())[: cfg.max_params])


async def _load_robots(client: HttpClient, scope: ScopeGuard) -> list[str]:
    sitemaps: list[str] = []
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
            elif field == "sitemap" and value:
                sitemaps.append(value)
        scope.add_excludes(disallowed)
    return sitemaps
