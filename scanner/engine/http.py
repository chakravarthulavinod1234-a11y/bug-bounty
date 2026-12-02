"""Bounded, rate-limited asynchronous HTTP engine shared by all phases.

Guarantees:
* one global concurrency semaphore and a token-bucket rate limiter,
* scope enforcement on every request (never leaves authorised hosts),
* response-size caps, timeouts, capped redirects,
* response caching so phases do not re-fetch the same URL,
* optional robots.txt awareness for crawlers,
* redacted evidence helpers.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Any

import httpx

from scanner.engine.config import Settings
from scanner.engine.scope import ScopeManager

SAFE_METHODS = {"GET", "HEAD", "OPTIONS"}


@dataclass
class HttpResponse:
    url: str
    status: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    text: str = ""
    content_type: str = ""
    elapsed_ms: float = 0.0
    error: str | None = None
    truncated: bool = False
    redirected_to: str | None = None
    method: str = "GET"
    from_cache: bool = False

    @property
    def ok(self) -> bool:
        return self.error is None and self.status is not None

    @property
    def reachable(self) -> bool:
        return self.status is not None and 200 <= self.status < 500

    def header(self, name: str) -> str:
        name = name.lower()
        for key, value in self.headers.items():
            if key.lower() == name:
                return value
        return ""

    def json(self) -> Any:
        import json

        try:
            return json.loads(self.text)
        except Exception:
            return None


class _RateLimiter:
    """Simple async token bucket."""

    def __init__(self, rate: int) -> None:
        self.rate = max(1, int(rate))
        self.capacity = self.rate
        self.tokens = float(self.rate)
        self.updated = time.monotonic()
        self._lock: asyncio.Lock | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    async def acquire(self) -> None:
        loop = asyncio.get_running_loop()

        if self._loop is not loop:
            self._loop = loop
            self._lock = asyncio.Lock()

        assert self._lock is not None

        async with self._lock:
            now = time.monotonic()
            self.tokens = min(
                self.capacity,
                self.tokens + (now - self.updated) * self.rate
            )
            self.updated = now

            if self.tokens < 1:
                wait = (1 - self.tokens) / self.rate
                await asyncio.sleep(wait)
                self.tokens = 0.0
                self.updated = time.monotonic()
            else:
                self.tokens -= 1


class HttpEngine:
    def __init__(self, settings: Settings, scope: ScopeManager) -> None:
        self.settings = settings
        self.scope = scope
        self._client: httpx.AsyncClient | None = None
        self._sem = asyncio.Semaphore(max(1, settings.concurrency))
        self._sem_loop: asyncio.AbstractEventLoop | None = None
        self._limiter = _RateLimiter(settings.rate_limit)
        self._cache: dict[str, HttpResponse] = {}
        self._robots: dict[str, list[str]] = {}
        self.request_count = 0
        self.bytes_read = 0
        self.errors = 0

    # ------------------------------------------------------------------ #
    async def __aenter__(self) -> "HttpEngine":
        await self.start()
        return self

    async def __aexit__(self, *exc: Any) -> None:
        await self.close()

    async def start(self) -> None:
        loop = asyncio.get_running_loop()
        if self._sem_loop is not loop:
            self._sem = asyncio.Semaphore(max(1, self.settings.concurrency))
            self._sem_loop = loop

        if self._client is None:
            limits = httpx.Limits(
                max_connections=max(4, self.settings.concurrency * 2),
                max_keepalive_connections=max(2, self.settings.concurrency),
            )
            self._client = httpx.AsyncClient(
                follow_redirects=True,
                max_redirects=5,
                verify=False,
                limits=limits,
                timeout=httpx.Timeout(
                    self.settings.request_timeout, connect=self.settings.connect_timeout
                ),
                headers={
                    "User-Agent": self.settings.user_agent,
                    "Accept": "text/html,application/xhtml+xml,application/json;q=0.9,*/*;q=0.8",
                    "Accept-Language": "en-US,en;q=0.9",
                },
            )

    async def close(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # ------------------------------------------------------------------ #
    async def fetch(
        self,
        url: str,
        *,
        method: str = "GET",
        headers: dict[str, str] | None = None,
        data: dict[str, Any] | str | None = None,
        allow_out_of_scope: bool = False,
        use_cache: bool = True,
        max_bytes: int | None = None,
        retries: int = 1,
    ) -> HttpResponse:
        method = (method or "GET").upper()
        if allow_out_of_scope:
            target = url
        else:
            normalized = self.scope.normalize_url(url)
            if normalized is None:
                return HttpResponse(url=url, error="out-of-scope or unsupported URL", method=method)
            target = normalized

        cache_key = f"{method} {target}"
        if use_cache and method in SAFE_METHODS and cache_key in self._cache:
            cached = self._cache[cache_key]
            cached.from_cache = True
            return cached

        if self._client is None:
            await self.start()
        assert self._client is not None
        max_bytes = max_bytes or self.settings.max_response_bytes

        last_error: str | None = None
        for attempt in range(retries + 1):
            try:
                async with self._sem:
                    await self._limiter.acquire()
                    started = time.monotonic()
                    async with self._client.stream(
                        method, target, headers=headers, data=data
                    ) as response:
                        chunks: list[bytes] = []
                        size = 0
                        truncated = False
                        async for chunk in response.aiter_bytes():
                            chunks.append(chunk)
                            size += len(chunk)
                            if size >= max_bytes:
                                truncated = True
                                break
                        body = b"".join(chunks)[:max_bytes]
                    elapsed = (time.monotonic() - started) * 1000
                    self.request_count += 1
                    self.bytes_read += len(body)
                    ctype = response.headers.get("content-type", "")
                    text = _decode(body, ctype)
                    result = HttpResponse(
                        url=str(response.url),
                        status=response.status_code,
                        headers={k.lower(): v for k, v in response.headers.items()},
                        text=text,
                        content_type=ctype,
                        elapsed_ms=round(elapsed, 1),
                        truncated=truncated,
                        redirected_to=str(response.url) if str(response.url) != target else None,
                        method=method,
                    )
                    if use_cache and method in SAFE_METHODS:
                        self._cache[cache_key] = result
                    return result
            except (httpx.HTTPError, OSError, asyncio.TimeoutError) as exc:
                last_error = f"{type(exc).__name__}: {exc}"
                if attempt < retries:
                    await asyncio.sleep(0.25 * (attempt + 1))
                    continue
        self.errors += 1
        return HttpResponse(url=target, error=last_error, method=method)

    async def fetch_many(
        self,
        urls: list[str],
        *,
        method: str = "GET",
        concurrency: int | None = None,
        use_cache: bool = True,
    ) -> list[HttpResponse]:
        if not urls:
            return []
        sem = asyncio.Semaphore(max(1, concurrency or self.settings.concurrency))

        async def _one(u: str) -> HttpResponse:
            async with sem:
                return await self.fetch(u, method=method, use_cache=use_cache)

        return await asyncio.gather(*(_one(u) for u in urls), return_exceptions=False)

    async def head(self, url: str, **kw: Any) -> HttpResponse:
        return await self.fetch(url, method="HEAD", **kw)

    # ------------------------------------------------------------------ #
    async def robots_rules(self, origin: str) -> list[str]:
        """Return robots.txt Disallow lines for an origin (cached)."""
        origin = origin.rstrip("/")
        if origin in self._robots:
            return self._robots[origin]
        rules: list[str] = []
        try:
            resp = await self.fetch(f"{origin}/robots.txt", max_bytes=200_000)
            if resp.status == 200 and resp.text:
                for line in resp.text.splitlines():
                    line = line.split("#", 1)[0].strip()
                    if line.lower().startswith("disallow:"):
                        path = line.split(":", 1)[1].strip()
                        if path and path != "/":
                            rules.append(path)
        except Exception:  # pragma: no cover - robots must never break a scan
            rules = []
        self._robots[origin] = rules
        return rules

    def is_disallowed(self, url: str, rules: list[str]) -> bool:
        if not rules:
            return False
        from urllib.parse import urlsplit

        path = urlsplit(url).path or "/"
        for rule in rules:
            clean = rule.replace("*", "").rstrip("$")
            if clean and path.startswith(clean):
                return True
        return False

    # ------------------------------------------------------------------ #
    def stats(self) -> dict[str, Any]:
        return {
            "requests": self.request_count,
            "bytes": self.bytes_read,
            "errors": self.errors,
            "cached": len(self._cache),
        }


def _decode(body: bytes, content_type: str) -> str:
    charset = "utf-8"
    if "charset=" in content_type:
        charset = content_type.split("charset=", 1)[1].split(";")[0].strip() or "utf-8"
    try:
        return body.decode(charset, errors="replace")
    except (LookupError, UnicodeDecodeError):
        return body.decode("utf-8", errors="replace")


# --------------------------------------------------------------------------- #
# Evidence helpers
# --------------------------------------------------------------------------- #

# Ordered, specific-first patterns.  Each replacement keeps the key name so the
# evidence stays readable while the secret value never reaches storage.
_SECRET_PATTERNS: list[tuple[str, str]] = [
    # database / service URLs with inline credentials: scheme://user:pass@host
    (r"(?i)\b([a-z][a-z0-9+.\-]*://[^:/@\s]+:)([^@/\s]+)(@)", r"\1***REDACTED***\3"),
    # PEM private key bodies
    (r"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----[\s\S]{0,4000}?-----END \1-----",
     r"-----BEGIN \1-----***REDACTED***-----END \1-----"),
    # well-known token shapes
    (r"\bAKIA[0-9A-Z]{16}\b", "AKIA***REDACTED***"),
    (r"\b(?:ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b", "ASIA***REDACTED***"),
    (r"\bAIza[0-9A-Za-z_\-]{35}\b", "AIza***REDACTED***"),
    (r"\b(?:sk|rk|pk)_(?:live|test)_[0-9a-zA-Z]{10,}\b", "sk_***REDACTED***"),
    (r"\bwhsec_[0-9A-Za-z]{10,}\b", "whsec_***REDACTED***"),
    (r"\bgh[pousr]_[0-9A-Za-z]{20,}\b", "ghp_***REDACTED***"),
    (r"\bgithub_pat_[0-9A-Za-z_]{20,}\b", "github_pat_***REDACTED***"),
    (r"\bglpat-[0-9A-Za-z_\-]{16,}\b", "glpat-***REDACTED***"),
    (r"\bxox[baprs]-[0-9A-Za-z\-]{8,}\b", "xoxb-***REDACTED***"),
    (r"\bSG\.[0-9A-Za-z_\-]{16,}\b", "SG.***REDACTED***"),
    (r"\bAC[0-9a-f]{32}\b", "AC***REDACTED***"),
    (r"\bnpm_[0-9A-Za-z]{20,}\b", "npm_***REDACTED***"),
    (r"\bpypi-[0-9A-Za-z_\-]{20,}\b", "pypi-***REDACTED***"),
    (r"\bdckr_pat_[0-9A-Za-z_\-]{20,}\b", "dckr_pat_***REDACTED***"),
    (r"\bhv[sb]\.[0-9A-Za-z_\-]{16,}\b", "hvs.***REDACTED***"),
    (r"\bshp(at|ca)_[0-9a-fA-F]{20,}\b", "shpat_***REDACTED***"),
    (r"\bdop_v1_[0-9a-f]{32,}\b", "dop_v1_***REDACTED***"),
    # JWT (three base64url segments)
    (r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{6,}\b", "***JWT-REDACTED***"),
    # JSON-style nested secret readers: {"PASSWORD": {"value": "..."}}
    (r"(?i)([\"']?(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|"
     r"private[_-]?key|secret|token|passw(?:or)?d|pwd|auth)[\"']?\s*[:=]\s*\{[^{}]{0,80}?"
     r"[\"']value[\"']\s*:\s*[\"'])([^\"']{4,})([\"'])",
     r"\1***REDACTED***\3"),
    # key/value assignments (generic but bounded)
    (r"(?i)([\"']?(?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|client[_-]?secret|"
     r"private[_-]?key|secret|token|passw(?:or)?d|pwd|auth)[\"']?\s*[:=]\s*[\"']?)"
     r"([^\s\"'&,;<>{}]{6,})",
     r"\1***REDACTED***"),
    (r"(?i)(authorization:\s*(?:bearer|basic|token)\s+)(\S+)", r"\1***REDACTED***"),
]

EMAIL_PATTERN = r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"

#: Values that are obviously placeholders and should not be treated as secrets.
PLACEHOLDER_HINTS = ("example", "xxxx", "your_", "your-", "changeme", "placeholder",
                     "redacted", "dummy", "fake", "sample", "0000")


def redact(text: str, limit: int = 1200, keep_emails: bool = True) -> str:
    """Mask common secret shapes and truncate for storage."""
    import re

    if not text:
        return ""
    out = text
    for pattern, repl in _SECRET_PATTERNS:
        try:
            out = re.sub(pattern, repl, out)
        except re.error:  # pragma: no cover - defensive
            continue
    if not keep_emails:
        out = re.sub(EMAIL_PATTERN, "***@***", out)
    if len(out) > limit:
        out = out[:limit] + f"... [truncated, {len(text)} chars]"
    return out


def redact_any(value: str | None, limit: int = 4000) -> str | None:
    """Redact a stored free-text field without truncating it aggressively."""
    if value is None:
        return None
    return redact(value, limit=limit)


def is_placeholder_secret(value: str) -> bool:
    lowered = (value or "").lower()
    return any(hint in lowered for hint in PLACEHOLDER_HINTS)


def mask_secret(value: str, keep: int = 4) -> str:
    """Mask a detected secret for display."""
    value = (value or "").strip()
    if len(value) <= keep * 2:
        return "*" * max(3, len(value))
    return f"{value[:keep]}{'*' * max(4, min(12, len(value) - keep * 2))}{value[-keep:]}"


def request_summary(resp: HttpResponse) -> str:
    lines = [
        f"{resp.method} {resp.url}",
        f"-> {resp.status} ({resp.elapsed_ms} ms){' [cached]' if resp.from_cache else ''}",
    ]
    if resp.error:
        lines.append(f"error: {resp.error}")
    return redact("\n".join(lines), limit=600)


def response_excerpt(resp: HttpResponse, limit: int = 900) -> str:
    head = "\n".join(f"{k}: {v}" for k, v in list(resp.headers.items())[:25])
    body = redact(resp.text, limit)
    return redact(f"{head}\n\n{body}", limit=limit + 1200)
