"""Technology fingerprinting for the attack-surface phase.

Fingerprints are data-driven: the primary source is
``intelligence/fingerprints/technologies.json``; when that file is missing or
invalid the loader falls back to
:data:`scanner.detection.intel.FALLBACK_TECHNOLOGIES`.

Matching is evidence-based - a technology is only reported when a concrete
response artefact (header, cookie, body marker, asset path) supports it, and a
version is only reported when a version string is actually observed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Iterable, Mapping, Sequence

from scanner.detection.intel import FALLBACK_TECHNOLOGIES, load

TECHNOLOGIES_FILE = "fingerprints/technologies.json"

#: Headers specific enough that a single match identifies the product.
STRONG_HEADERS: frozenset[str] = frozenset(
    {
        "x-aspnet-version",
        "x-nextjs-cache",
        "x-nextjs-prerender",
        "x-drupal-cache",
        "x-generator",
        "x-jenkins",
        "x-jenkins-session",
        "kbn-name",
        "kbn-version",
        "x-kong-proxy-latency",
        "x-krakend",
        "x-graphql-endpoint",
        "x-gitlab-meta",
        "x-magento-cache-debug",
        "x-magento-tags",
        "x-shopid",
        "x-shardid",
        "x-sucuri-id",
        "x-amzn-waf-action",
        "x-akamai-transformed",
        "x-fastly-request-id",
        "x-amz-cf-id",
        "x-azure-ref",
        "x-served-by",
        "x-varnish",
        "cf-ray",
        "cf-cache-status",
        "x-amz-cf-id",
        "x-amz-cf-pop",
        "x-akamai-grn",
        "akamai-grn",
        "x-iinfo",
        "x-shopify-stage",
        "x-contextid",
    }
)

#: Body markers too generic to identify a product on their own.
WEAK_BODY_MARKERS: frozenset[str] = frozenset({"tailwind", "graphql", "laravel", "csrf-token"})

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
_META_GENERATOR_RE = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']{1,120})[\"']", re.IGNORECASE
)
_META_GENERATOR_RE_ALT = re.compile(
    r"<meta[^>]+content=[\"']([^\"']{1,120})[\"'][^>]+name=[\"']generator[\"']", re.IGNORECASE
)
_VERSION_IN_TEXT_RE = re.compile(r"^(?P<name>[A-Za-z][\w .+/-]{0,48}?)[\s/]+v?(?P<version>\d+(?:\.\d+){0,3}[0-9A-Za-z.\-+]*)$")
_ASSET_REF_RE = re.compile(
    r"""(?:src|href)\s*=\s*["']([^"'>\s]{1,300})["']""", re.IGNORECASE
)


@dataclass
class TechnologyHit:
    """One detected technology."""

    name: str
    category: str = ""
    version: str | None = None
    evidence: list[str] = field(default_factory=list)
    source: str = "fingerprint"
    confidence: float = 0.7

    @property
    def label(self) -> str:
        """``"Nginx 1.18.0"`` or ``"Nginx"`` - only versioned when observed."""
        if self.version:
            return f"{self.name} {self.version}"
        return self.name

    def merge(self, other: "TechnologyHit") -> None:
        if other.version and not self.version:
            self.version = other.version
        if other.category and not self.category:
            self.category = other.category
        for item in other.evidence:
            if item not in self.evidence:
                self.evidence.append(item)
        self.confidence = max(self.confidence, other.confidence)
        if other.source and other.source not in self.source:
            self.source = f"{self.source},{other.source}".strip(",")


@dataclass
class Fingerprint:
    """Normalised fingerprint definition."""

    name: str
    category: str = ""
    headers: dict[str, str] = field(default_factory=dict)
    cookies: list[str] = field(default_factory=list)
    body: list[str] = field(default_factory=list)
    paths: list[str] = field(default_factory=list)
    version_patterns: list[re.Pattern[str]] = field(default_factory=list)


def _as_list(value: Any) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        return [value] if value.strip() else []
    if isinstance(value, (list, tuple, set)):
        return [str(item) for item in value if str(item).strip()]
    return []


def _as_headers(value: Any) -> dict[str, str]:
    if isinstance(value, Mapping):
        return {str(k).strip().lower(): str(v if v is not None else "") for k, v in value.items()}
    return {}


def _compile_patterns(raw: Iterable[Any]) -> list[re.Pattern[str]]:
    compiled: list[re.Pattern[str]] = []
    for pattern in raw:
        text = str(pattern)
        if not text:
            continue
        try:
            compiled.append(re.compile(text, re.IGNORECASE))
        except re.error:  # invalid pattern in the data file must not break the scan
            continue
    return compiled


def _normalise_entries(entries: Any) -> list[Fingerprint]:
    if not isinstance(entries, (list, tuple)):
        return []
    fingerprints: list[Fingerprint] = []
    for entry in entries:
        if not isinstance(entry, Mapping):
            continue
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        fingerprints.append(
            Fingerprint(
                name=name,
                category=str(entry.get("category") or "").strip(),
                headers=_as_headers(entry.get("headers")),
                cookies=[c.strip().lower() for c in _as_list(entry.get("cookies")) if c.strip()],
                body=[b.strip().lower() for b in _as_list(entry.get("body")) if b.strip()],
                paths=[p.strip().lower() for p in _as_list(entry.get("paths")) if p.strip()],
                version_patterns=_compile_patterns(_as_list(entry.get("version_patterns"))),
            )
        )
    return fingerprints


class FingerprintLibrary:
    """Loads and applies the technology fingerprint database."""

    def __init__(self, fingerprints: Sequence[Fingerprint], source: str = TECHNOLOGIES_FILE) -> None:
        self.fingerprints = list(fingerprints)
        self.source = source

    @property
    def is_fallback(self) -> bool:
        return self.source == "builtin-fallback"

    @classmethod
    def load(cls) -> "FingerprintLibrary":
        """Load the JSON database, falling back to the built-in minimal set."""
        raw = load(TECHNOLOGIES_FILE, None)
        fingerprints = _normalise_entries(raw)
        if fingerprints:
            return cls(fingerprints, source=TECHNOLOGIES_FILE)
        return cls(_normalise_entries(FALLBACK_TECHNOLOGIES), source="builtin-fallback")

    # ------------------------------------------------------------------ #
    def match(
        self,
        *,
        headers: Mapping[str, str] | None = None,
        cookies: Iterable[str] = (),
        body: str = "",
        asset_urls: Iterable[str] = (),
    ) -> list[TechnologyHit]:
        """Return every technology supported by the supplied evidence."""
        header_map = {str(k).lower(): str(v or "") for k, v in (headers or {}).items()}
        header_blob = "\n".join(f"{k}: {v}" for k, v in header_map.items()).lower()
        cookie_names = {c.strip().lower() for c in cookies if c and c.strip()}
        body_lower = (body or "").lower()
        asset_joined = "\n".join(str(u) for u in asset_urls if u).lower()

        hits: dict[str, TechnologyHit] = {}
        for fp in self.fingerprints:
            evidence = self._collect_evidence(fp, header_map, header_blob, cookie_names,
                                               body_lower, asset_joined)
            if not evidence:
                continue
            version = self._version(fp, header_blob, body_lower)
            hit = TechnologyHit(
                name=fp.name,
                category=fp.category,
                version=version,
                evidence=evidence[:6],
                confidence=0.9 if len(evidence) >= 2 else 0.65,
            )
            self._merge(hits, hit)
        return list(hits.values())

    # ------------------------------------------------------------------ #
    @staticmethod
    def _collect_evidence(
        fp: Fingerprint,
        header_map: Mapping[str, str],
        header_blob: str,
        cookie_names: set[str],
        body_lower: str,
        asset_joined: str,
    ) -> list[str]:
        evidence: list[str] = []

        if fp.headers:
            header_matches: list[str] = []
            matched_keys: list[str] = []
            for name, needle in fp.headers.items():
                value = header_map.get(name)
                if value is None or not value.strip():
                    continue
                if needle and needle.lower() not in value.lower():
                    continue
                header_matches.append(f"header {name}: {value[:80]}")
                matched_keys.append(name)
            if len(header_matches) == len(fp.headers):
                evidence.extend(header_matches)
            elif any(key in STRONG_HEADERS for key in matched_keys):
                # A single specific header is authoritative on its own.
                evidence.extend(m for m, k in zip(header_matches, matched_keys) if k in STRONG_HEADERS)

        for cookie in fp.cookies:
            if any(name.startswith(cookie) or cookie in name for name in cookie_names):
                evidence.append(f"cookie {cookie}")

        body_hits = 0
        for marker in fp.body:
            if marker in body_lower:
                body_hits += 1
                if len(evidence) < 6:
                    evidence.append(f"body marker {marker!r}")
                if marker not in WEAK_BODY_MARKERS:
                    break
        if body_hits and not any(e.startswith("body marker") for e in evidence):
            evidence.append("body marker")

        for hint in fp.paths:
            # Asset-path hints are matched against referenced URLs only: matching raw
            # body text makes generic hints (e.g. "/script") fire almost everywhere.
            if hint.startswith("."):
                if hint in asset_joined:
                    evidence.append(f"asset path {hint}")
            elif hint in asset_joined:
                evidence.append(f"path hint {hint}")
        return evidence

    @staticmethod
    def _version(fp: Fingerprint, header_blob: str, body_lower: str) -> str | None:
        for pattern in fp.version_patterns:
            for haystack in (header_blob, body_lower):
                match = pattern.search(haystack)
                if match and match.groups():
                    candidate = (match.group(1) or "").strip()
                    if candidate and len(candidate) <= 24:
                        return candidate
        return None

    @staticmethod
    def _merge(hits: dict[str, TechnologyHit], hit: TechnologyHit) -> None:
        key = hit.name.strip().lower()
        if not key:
            return
        existing = hits.get(key)
        if existing is None:
            hits[key] = hit
        else:
            existing.merge(hit)


# --------------------------------------------------------------------------- #
# Generic (non-database) signals
# --------------------------------------------------------------------------- #


def _split_product_version(text: str) -> tuple[str, str | None]:
    """``"FixtureCMS 2.4.1"`` -> ``("FixtureCMS", "2.4.1")``."""
    value = (text or "").strip().strip(";,")
    if not value:
        return "", None
    match = _VERSION_IN_TEXT_RE.match(value)
    if match:
        return match.group("name").strip(" -/"), match.group("version")
    token = value.split("(")[0].strip()
    if token and len(token) <= 60:
        return token, None
    return "", None


def generic_signals(headers: Mapping[str, str], body: str) -> list[TechnologyHit]:
    """Header/meta-generator derived technologies not covered by the database."""
    hits: list[TechnologyHit] = []
    header_map = {str(k).lower(): str(v or "") for k, v in headers.items()}

    generator = header_map.get("x-generator", "").strip()
    body_generator = ""
    if not generator and body:
        match = _META_GENERATOR_RE.search(body) or _META_GENERATOR_RE_ALT.search(body)
        if match:
            body_generator = match.group(1)
    product = generator or body_generator
    if product:
        name, version = _split_product_version(product)
        if name:
            hits.append(
                TechnologyHit(
                    name=name,
                    category="cms",
                    version=version,
                    evidence=[
                        ("header x-generator: " if generator else "meta generator: ") + product[:80]
                    ],
                    source="generic-generator",
                    confidence=0.8,
                )
            )

    powered_by = header_map.get("x-powered-by", "").strip()
    if powered_by:
        name, version = _split_product_version(powered_by)
        if name:
            hits.append(
                TechnologyHit(
                    name=name,
                    category="framework",
                    version=version,
                    evidence=[f"header x-powered-by: {powered_by[:80]}"],
                    source="generic-powered-by",
                    confidence=0.75,
                )
            )

    aspnet = header_map.get("x-aspnet-version", "").strip()
    if aspnet and re.match(r"^\d+(\.\d+)+$", aspnet):
        hits.append(
            TechnologyHit(
                name="ASP.NET",
                category="framework",
                version=aspnet,
                evidence=[f"header x-aspnet-version: {aspnet}"],
                source="generic-aspnet",
                confidence=0.9,
            )
        )

    powered_cms = header_map.get("x-drupal-cache", "")
    if powered_cms:
        hits.append(
            TechnologyHit(
                name="Drupal",
                category="cms",
                evidence=["header x-drupal-cache present"],
                source="generic-header",
                confidence=0.7,
            )
        )
    return hits


def merge_hits(*groups: Iterable[TechnologyHit]) -> list[TechnologyHit]:
    """Merge hits from several detectors, preferring the versioned evidence."""
    merged: dict[str, TechnologyHit] = {}
    for group in groups:
        for hit in group:
            key = hit.name.strip().lower()
            if not key:
                continue
            existing = merged.get(key)
            if existing is None:
                merged[key] = hit
            else:
                existing.merge(hit)
    return list(merged.values())


# --------------------------------------------------------------------------- #
# Response helpers
# --------------------------------------------------------------------------- #


def extract_title(body: str) -> str | None:
    """HTML ``<title>`` content, whitespace-collapsed and length-capped."""
    if not body:
        return None
    match = _TITLE_RE.search(body[:200_000])
    if not match:
        return None
    title = re.sub(r"\s+", " ", match.group(1)).strip()
    return title[:300] or None


def extract_cookie_names(set_cookie_values: Iterable[str]) -> list[str]:
    """Cookie names from one or more ``Set-Cookie`` header values."""
    names: list[str] = []
    for raw in set_cookie_values:
        for chunk in str(raw or "").split(","):
            pair = chunk.split(";", 1)[0].strip()
            if not pair or "=" not in pair:
                continue
            name = pair.split("=", 1)[0].strip()
            if name and name not in names:
                names.append(name)
    return names


def extract_asset_urls(body: str, limit: int = 60) -> list[str]:
    """Script/link reference URLs found in an HTML body."""
    if not body:
        return []
    found: list[str] = []
    for match in _ASSET_REF_RE.finditer(body[:300_000]):
        url = match.group(1).strip()
        if not url or url.startswith(("data:", "javascript:", "#")):
            continue
        if url not in found:
            found.append(url)
        if len(found) >= limit:
            break
    return found


__all__ = [
    "Fingerprint",
    "FingerprintLibrary",
    "STRONG_HEADERS",
    "TECHNOLOGIES_FILE",
    "TechnologyHit",
    "extract_asset_urls",
    "extract_cookie_names",
    "extract_title",
    "generic_signals",
    "merge_hits",
]
