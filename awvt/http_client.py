from __future__ import annotations

import asyncio
import time
from urllib.parse import urljoin

import httpx

from . import __version__
from .config import Limits
from .models import Exchange, HttpResponse
from .rate_limit import TokenBucket
from .scope import ScopeGuard

USER_AGENT = f"awvt/{__version__} (authorized security testing; non-destructive)"
REDIRECT_CODES = {301, 302, 303, 307, 308}
MAX_BODY_BYTES = 512_000
MAX_REDIRECTS = 5


class BudgetExceeded(Exception):
    pass


class OutOfScope(Exception):
    pass


class HttpClient:
    """All traffic flows through here: scope enforcement, rate limiting,
    concurrency caps, a hard request budget, and an exchange log.

    Redirects are followed manually and only when the target stays in scope;
    off-scope redirects are returned unfollowed so checks can inspect them.
    """

    def __init__(self, scope: ScopeGuard, limits: Limits, budget: int, verify_tls: bool = True):
        self.scope = scope
        self.budget = budget
        self.requests_sent = 0
        self.exchanges: list[Exchange] = []
        self._bucket = TokenBucket(limits.requests_per_second)
        self._sem = asyncio.Semaphore(limits.concurrency)
        self._client = httpx.AsyncClient(
            verify=verify_tls,
            follow_redirects=False,
            timeout=httpx.Timeout(limits.timeout_seconds),
            headers={"User-Agent": USER_AGENT},
        )

    async def close(self) -> None:
        await self._client.aclose()

    async def get(self, url: str, *, headers: dict | None = None, follow: bool = True) -> HttpResponse | None:
        return await self.request("GET", url, headers=headers, follow=follow)

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict | None = None,
        content: bytes | None = None,
        data: dict | None = None,
        files: dict | None = None,
        follow: bool = True,
    ) -> HttpResponse | None:
        current = url
        hops = 0
        while True:
            reason = self.scope.rejection_reason(current)
            if reason:
                raise OutOfScope(f"{current}: {reason}")
            resp = await self._send(method, current, headers, content, data, files)
            if resp is None:
                return None
            if follow and resp.status in REDIRECT_CODES and hops < MAX_REDIRECTS:
                location = resp.header("location")
                if location:
                    nxt = urljoin(current, location)
                    if self.scope.in_scope(nxt):
                        current = nxt
                        hops += 1
                        method, content, data, files = "GET", None, None, None
                        continue
            return resp

    async def _send(
        self,
        method: str,
        url: str,
        headers: dict | None,
        content: bytes | None,
        data: dict | None = None,
        files: dict | None = None,
    ) -> HttpResponse | None:
        if self.requests_sent >= self.budget:
            raise BudgetExceeded(f"request budget of {self.budget} exhausted")
        await self._bucket.acquire()
        async with self._sem:
            for attempt in range(3):
                if self.requests_sent >= self.budget:
                    raise BudgetExceeded(f"request budget of {self.budget} exhausted")
                self.requests_sent += 1
                start = time.monotonic()
                try:
                    return await self._send_once(method, url, headers, content, start, data, files)
                except httpx.TransportError:
                    self.exchanges.append(Exchange(method, url, 0, time.monotonic() - start))
                    if attempt == 2:
                        return None
                    await asyncio.sleep(0.5 * (2**attempt))

    async def _send_once(
        self,
        method: str,
        url: str,
        headers: dict | None,
        content: bytes | None,
        start: float,
        data: dict | None = None,
        files: dict | None = None,
    ) -> HttpResponse:
        request = self._client.build_request(
            method, url, headers=headers, content=content, data=data, files=files
        )
        response = await self._client.send(request, stream=True)
        chunks: list[bytes] = []
        size = 0
        try:
            async for chunk in response.aiter_bytes():
                chunks.append(chunk)
                size += len(chunk)
                if size >= MAX_BODY_BYTES:
                    break
        finally:
            await response.aclose()
        elapsed = time.monotonic() - start
        raw = b"".join(chunks)
        encoding = response.encoding or "utf-8"
        try:
            body = raw.decode(encoding, errors="replace")
        except LookupError:
            body = raw.decode("utf-8", errors="replace")
        raw_headers = [(k.lower(), v) for k, v in response.headers.multi_items()]
        result = HttpResponse(
            url=str(response.url),
            status=response.status_code,
            headers={k: v for k, v in raw_headers},
            body=body,
            elapsed=elapsed,
            raw_headers=raw_headers,
        )
        self.exchanges.append(Exchange(method, url, response.status_code, elapsed))
        return result
