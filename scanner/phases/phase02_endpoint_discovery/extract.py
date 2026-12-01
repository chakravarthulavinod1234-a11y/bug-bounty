"""HTML, robots.txt and sitemap parsing helpers for Phase 2.

Everything here is pure and synchronous: the phase owns all HTTP traffic so that
scope enforcement, rate limiting and caching stay in one place.
"""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urljoin, urlsplit

from bs4 import BeautifulSoup

logger = logging.getLogger(__name__)

# --------------------------------------------------------------------------- #
# Classification helpers
# --------------------------------------------------------------------------- #

JS_EXTENSIONS = {".js", ".mjs", ".cjs", ".jsx", ".es6"}

ASSET_EXTENSIONS = {
    ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".avif", ".ico",
    ".bmp", ".woff", ".woff2", ".ttf", ".eot", ".otf", ".mp4", ".webm", ".mp3",
    ".wav", ".ogg", ".pdf", ".zip", ".gz", ".tar", ".7z", ".rar", ".exe", ".dmg",
    ".iso", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".csvx", ".swf",
}

#: Non-page extensions that are still worth recording but never worth crawling.
NON_HTML_EXTENSIONS = ASSET_EXTENSIONS | JS_EXTENSIONS | {
    ".json", ".xml", ".txt", ".map", ".yaml", ".yml", ".conf", ".ini", ".log",
}

UUID_RE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
HEX_ID_RE = re.compile(r"^(?:[0-9a-f]{16,}|[0-9A-F]{16,})$")
NUMERIC_RE = re.compile(r"^\d{1,18}$")

WS_URL_RE = re.compile(r"wss?://[^\s'\"`<>()\\,;]+", re.IGNORECASE)
HTTP_URL_RE = re.compile(r"https?://[^\s'\"`<>()\\,;]+", re.IGNORECASE)
WS_PATH_HINTS = ("/ws", "/websocket", "/socket.io", "/notifications", "/sockjs", "/graphql-ws")


def extension_of(url: str) -> str:
    path = urlsplit(url).path or ""
    last = path.rsplit("/", 1)[-1]
    if "." not in last:
        return ""
    return "." + last.rsplit(".", 1)[-1].lower()


def is_js_url(url: str) -> bool:
    return extension_of(url) in JS_EXTENSIONS


def is_asset_url(url: str) -> bool:
    return extension_of(url) in ASSET_EXTENSIONS


def looks_like_html_text(text: str) -> bool:
    head = (text or "").lstrip()[:400].lower()
    return head.startswith("<!doctype html") or head.startswith("<html") or "<html" in head


def path_template(path: str) -> tuple[str, list[tuple[str, str]]]:
    """Turn ``/v1/users/42/billing`` into ``/v1/users/{id}/billing``.

    Returns the template plus the ``(name, sample)`` pairs that were substituted so
    the caller can record concrete path parameters.
    """
    if not path:
        return path, []
    segments = path.split("/")
    template: list[str] = []
    params: list[tuple[str, str]] = []
    for segment in segments:
        if not segment:
            template.append(segment)
            continue
        if NUMERIC_RE.match(segment):
            params.append(("id", segment))
            template.append("{id}")
        elif UUID_RE.fullmatch(segment):
            params.append(("uuid", segment))
            template.append("{uuid}")
        elif HEX_ID_RE.match(segment):
            params.append(("id", segment))
            template.append("{id}")
        else:
            template.append(segment)
    return "/".join(template), params


# --------------------------------------------------------------------------- #
# HTML extraction
# --------------------------------------------------------------------------- #


@dataclass
class FormField:
    name: str
    kind: str  # text | hidden | file | select | textarea | submit


@dataclass
class FormInfo:
    action: str
    method: str = "GET"
    fields: list[FormField] = field(default_factory=list)

    @property
    def enctype(self) -> str:
        return "multipart" if any(f.kind == "file" for f in self.fields) else "form"


@dataclass
class HtmlExtraction:
    """Everything Phase 2 learns from one HTML document."""

    urls: list[tuple[str, str]] = field(default_factory=list)  # (absolute url, kind)
    forms: list[FormInfo] = field(default_factory=list)
    json_keys: list[str] = field(default_factory=list)

    def add(self, base_url: str, raw: object, kind: str) -> None:
        if not isinstance(raw, str):
            return
        value = raw.strip()
        if not value or value.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
            return
        try:
            absolute = urljoin(base_url, value)
        except ValueError:
            return
        if not absolute.lower().startswith(("http://", "https://")):
            return
        pair = (absolute, kind)
        if pair not in self.urls:
            self.urls.append(pair)

    # convenience views ------------------------------------------------- #
    @property
    def js_urls(self) -> list[str]:
        return [u for u, kind in self.urls if kind in {"script", "modulepreload"}]

    @property
    def page_urls(self) -> list[str]:
        return [u for u, kind in self.urls if kind in {"link", "iframe", "frame", "meta", "form"}]

    @property
    def asset_urls(self) -> list[str]:
        return [u for u, kind in self.urls if kind in {"asset", "style"}]


_SRCSET_SPLIT = re.compile(r",\s*(?=[^\s,]+(?:\s+[0-9.]+[wx])?)")


def _parse_srcset(value: str) -> list[str]:
    out: list[str] = []
    for candidate in _SRCSET_SPLIT.split(value or ""):
        candidate = candidate.strip()
        if not candidate:
            continue
        out.append(candidate.split(" ")[0].strip())
    return out


def _meta_refresh_target(content: str) -> str | None:
    match = re.search(r"url\s*=\s*['\"]?([^'\";]+)", content or "", re.IGNORECASE)
    return match.group(1).strip() if match else None


def extract_html(base_url: str, html: str) -> HtmlExtraction:
    """Extract links, forms, assets, JS and JSON-LD references from an HTML page."""
    result = HtmlExtraction()
    if not html:
        return result
    try:
        soup = BeautifulSoup(html, "lxml")
    except Exception:  # pragma: no cover - lxml should be present
        soup = BeautifulSoup(html, "html.parser")

    page_base = base_url
    base_tag = soup.find("base", href=True)
    if base_tag is not None:
        try:
            page_base = urljoin(base_url, str(base_tag.get("href")))
        except ValueError:
            page_base = base_url

    for tag in soup.find_all("a", href=True):
        result.add(page_base, tag.get("href"), "link")
    for tag in soup.find_all("area", href=True):
        result.add(page_base, tag.get("href"), "link")
    for tag in soup.find_all("link", href=True):
        rel = " ".join(tag.get("rel") or []).lower()
        if "stylesheet" in rel or "icon" in rel or "preload" in rel:
            kind = "style" if "stylesheet" in rel else "asset"
        elif "canonical" in rel or "alternate" in rel:
            kind = "link"
        else:
            kind = "asset"
        result.add(page_base, tag.get("href"), kind)
    for tag in soup.find_all("script", src=True):
        result.add(page_base, tag.get("src"), "script")
    for tag in soup.find_all("img", src=True):
        result.add(page_base, tag.get("src"), "asset")
    for tag in soup.find_all(["source", "video", "audio", "track", "embed"], src=True):
        result.add(page_base, tag.get("src"), "asset")
    for tag in soup.find_all(["iframe", "frame"], src=True):
        result.add(page_base, tag.get("src"), "iframe")
    for tag in soup.find_all("object", data=True):
        result.add(page_base, tag.get("data"), "asset")
    for tag in soup.find_all(srcset=True):
        for candidate in _parse_srcset(str(tag.get("srcset") or "")):
            result.add(page_base, candidate, "asset")
    for tag in soup.find_all("meta", attrs={"http-equiv": True}):
        if str(tag.get("http-equiv", "")).lower() == "refresh":
            target = _meta_refresh_target(str(tag.get("content") or ""))
            if target:
                result.add(page_base, target, "meta")

    # forms + their fields
    for form in soup.find_all("form"):
        action = str(form.get("action") or base_url)
        method = str(form.get("method") or "GET").upper()
        fields: list[FormField] = []
        for input_tag in form.find_all(["input", "select", "textarea", "button"]):
            name = input_tag.get("name")
            if not name:
                continue
            tag_name = input_tag.name or "input"
            input_type = str(input_tag.get("type") or "").lower()
            if tag_name == "input":
                kind = input_type or "text"
            elif tag_name in {"select", "textarea", "button"}:
                kind = tag_name
            else:  # pragma: no cover - defensive
                kind = "text"
            fields.append(FormField(name=str(name), kind=kind))
        info = FormInfo(action=action, method=method, fields=fields)
        result.forms.append(info)
        result.add(page_base, action, "form")

    # inline JSON-LD / hydration blobs -> url values and property names
    for script in soup.find_all("script", attrs={"type": True}):
        script_type = str(script.get("type") or "").lower()
        if script_type not in {"application/ld+json", "application/json", "importmap"}:
            continue
        payload = script.string or script.get_text() or ""
        if not payload.strip():
            continue
        try:
            parsed = json.loads(payload)
        except (ValueError, TypeError):
            continue
        for key, value in _walk_json(parsed):
            if key and isinstance(key, str) and key not in result.json_keys:
                result.json_keys.append(key)
            if isinstance(value, str) and value.startswith(("http://", "https://", "/")):
                result.add(page_base, value, "jsonld")
    return result


_JSON_URL_KEYS = {"url", "@id", "sameAs", "target", "href", "endpoint", "action", "src"}


def _walk_json(payload: object, depth: int = 0) -> list[tuple[str | None, object]]:
    """Flatten a JSON payload into ``(key, scalar)`` pairs (bounded depth)."""
    pairs: list[tuple[str | None, object]] = []
    if depth > 6:
        return pairs
    if isinstance(payload, dict):
        for key, value in payload.items():
            if isinstance(value, (dict, list)):
                pairs.extend(_walk_json(value, depth + 1))
            else:
                pairs.append((str(key), value))
    elif isinstance(payload, list):
        for item in payload:
            pairs.extend(_walk_json(item, depth + 1))
    return pairs


# --------------------------------------------------------------------------- #
# robots.txt
# --------------------------------------------------------------------------- #


@dataclass
class RobotsInfo:
    disallow: list[str] = field(default_factory=list)
    allow: list[str] = field(default_factory=list)
    sitemaps: list[str] = field(default_factory=list)

    @property
    def usable(self) -> bool:
        return bool(self.disallow or self.allow or self.sitemaps)


def parse_robots(text: str) -> RobotsInfo:
    """Parse robots.txt, keeping only the rules that apply to ``User-agent: *``."""
    info = RobotsInfo()
    in_star = False
    saw_rule_for_current_agent = False
    for raw_line in (text or "").splitlines():
        line = raw_line.split("#", 1)[0].strip()
        if not line or ":" not in line:
            continue
        key, _, value = line.partition(":")
        key = key.strip().lower()
        value = value.strip()
        if key == "user-agent":
            agent = value.lower()
            if in_star and not saw_rule_for_current_agent:
                in_star = agent == "*"
            else:
                in_star = agent == "*"
            saw_rule_for_current_agent = False
            continue
        if key == "sitemap":
            if value and value not in info.sitemaps:
                info.sitemaps.append(value)
            continue
        if not in_star:
            continue
        saw_rule_for_current_agent = True
        if key == "disallow" and value:
            if value not in info.disallow:
                info.disallow.append(value)
        elif key == "allow" and value:
            if value not in info.allow:
                info.allow.append(value)
    return info


def robots_allows(url: str, info: RobotsInfo) -> bool:
    """Longest-match robots evaluation (``Allow`` wins ties)."""
    if not info or not (info.disallow or info.allow):
        return True
    path = urlsplit(url).path or "/"
    best_len = -1
    allowed = True
    for rule in info.allow:
        clean = rule.replace("*", "")
        if clean and path.startswith(clean) and len(clean) >= best_len:
            best_len = len(clean)
            allowed = True
    for rule in info.disallow:
        clean = rule.replace("*", "")
        if not clean:
            continue
        if path.startswith(clean) and len(clean) > best_len:
            best_len = len(clean)
            allowed = False
    return allowed


# --------------------------------------------------------------------------- #
# sitemaps
# --------------------------------------------------------------------------- #

_LOC_RE = re.compile(r"<loc>\s*([^<\s]+)\s*</loc>", re.IGNORECASE)


def parse_sitemap(xml_text: str) -> tuple[list[str], bool]:
    """Return ``(urls, is_index)`` for a sitemap or sitemap index document."""
    text = xml_text or ""
    is_index = "<sitemapindex" in text.lower()
    urls = [value.strip() for value in _LOC_RE.findall(text) if value.strip()]
    return urls, is_index


# --------------------------------------------------------------------------- #
# WebSocket / endpoint references inside arbitrary bodies
# --------------------------------------------------------------------------- #


def find_websocket_refs(text: str, limit: int = 40) -> list[str]:
    """Find ``ws(s)://`` URLs and WebSocket-ish HTTP paths in a body."""
    found: list[str] = []
    for match in WS_URL_RE.findall(text or ""):
        cleaned = match.rstrip(".")
        if cleaned not in found:
            found.append(cleaned)
        if len(found) >= limit:
            return found
    for match in HTTP_URL_RE.findall(text or ""):
        cleaned = match.rstrip(".")
        path = urlsplit(cleaned).path.lower()
        if any(hint in path for hint in WS_PATH_HINTS) and cleaned not in found:
            found.append(cleaned)
        if len(found) >= limit:
            break
    return found
