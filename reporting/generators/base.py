"""Shared report-generation primitives.

This module owns the public :class:`ReportGenerator` contract, deterministic file
naming, mandatory secret redaction and the persistence of ``Report`` rows.

Nothing here talks to a live target: a report is always rendered from data that
already lives in the database, so reports can be regenerated at any time.
"""

from __future__ import annotations

import datetime as dt
import logging
import re
from pathlib import Path
from typing import Any, Iterable, Sequence

from sqlalchemy.orm import Session

from backend.models.models import Report, Scan
from scanner.engine.config import APP_VERSION, REPORT_DIR

logger = logging.getLogger(__name__)

#: Bumped whenever the shape of the generated JSON changes.
FORMAT_VERSION = "1.0"

#: Formats accepted by :meth:`ReportGenerator.generate`.
SUPPORTED_FORMATS: tuple[str, ...] = ("html", "pdf", "json", "csv")

#: Severity vocabulary, most severe first. Anything unknown maps to ``informational``.
SEVERITY_ORDER: tuple[str, ...] = ("critical", "high", "medium", "low", "informational")

SEVERITY_RANK: dict[str, int] = {name: index for index, name in enumerate(SEVERITY_ORDER)}

SEVERITY_LABEL: dict[str, str] = {
    "critical": "Critical",
    "high": "High",
    "medium": "Medium",
    "low": "Low",
    "informational": "Informational",
}

SEVERITY_COLOR: dict[str, str] = {
    "critical": "#7f1d1d",
    "high": "#b91c1c",
    "medium": "#c2410c",
    "low": "#0f766e",
    "informational": "#1d4ed8",
}

#: One-line explanation used by the severity-classification legend (section 15).
SEVERITY_MEANING: dict[str, str] = {
    "critical": (
        "Directly exploitable exposure of production data, credentials or full "
        "administrative control. Remotely reachable, no or trivial preconditions, "
        "and requires immediate remediation."
    ),
    "high": (
        "Exploitable weakness that leaks sensitive material or meaningfully "
        "expands the attack surface (live credentials, internal topology, "
        "authentication metadata). Remediate in the current sprint."
    ),
    "medium": (
        "Real weakness with a narrower impact or an extra precondition "
        "(version disclosure with known CVE mapping, weak hardening, "
        "incomplete configuration). Remediate in the next cycle."
    ),
    "low": (
        "Minor disclosure or hardening gap that assists reconnaissance but is "
        "not exploitable on its own."
    ),
    "informational": (
        "Observation recorded for completeness: inventory, metadata or "
        "configuration facts with no direct security consequence."
    ),
}

SEVERITY_SLA: dict[str, str] = {
    "critical": "24-48 hours",
    "high": "7 days",
    "medium": "30 days",
    "low": "90 days",
    "informational": "Next review",
}

_SCRIPT_FORMAT = "%Y%m%dT%H%M%SZ"


# --------------------------------------------------------------------------- #
# Severity helpers
# --------------------------------------------------------------------------- #
def normalize_severity(value: Any) -> str:
    """Coerce any severity-ish value into the canonical vocabulary."""
    text = str(value or "").strip().lower()
    if text in SEVERITY_RANK:
        return text
    if text in {"info", "informative", "note"}:
        return "informational"
    if text in {"moderate", "med"}:
        return "medium"
    return "informational"


def severity_sort_key(severity: Any) -> int:
    return SEVERITY_RANK[normalize_severity(severity)]


def empty_severity_counts() -> dict[str, int]:
    return {name: 0 for name in SEVERITY_ORDER}


def count_severities(values: Iterable[Any]) -> dict[str, int]:
    counts = empty_severity_counts()
    for value in values:
        counts[normalize_severity(value)] += 1
    return counts


# --------------------------------------------------------------------------- #
# Mandatory redaction
# --------------------------------------------------------------------------- #
#: Applied to *every* string that reaches a report.  The engine already redacts
#: when it stores evidence, but reports are the shared artefact (mail, tickets,
#: PDFs), so the guarantee is re-established here instead of being trusted.
_SECRET_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    # credentials embedded in a URL: scheme://user:password@host
    (
        re.compile(r"(?P<scheme>[a-zA-Z][a-zA-Z0-9+.\-]*://)(?P<user>[^/\s:@]{1,120}):(?P<pw>[^/\s@]{1,200})@"),
        r"\g<scheme>\g<user>:***REDACTED***@",
    ),
    # PEM private key bodies
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL,
        ),
        "-----BEGIN PRIVATE KEY-----***REDACTED***-----END PRIVATE KEY-----",
    ),
    # AWS access key id
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AKIA***REDACTED***"),
    # AWS secret access key shapes seen in .env files
    (re.compile(r"\b[A-Za-z0-9/+]{38,42}={0,2}\b(?<=KEY)"), "***REDACTED***"),
    # Stripe
    (re.compile(r"\bsk_(?:live|test)_[A-Za-z0-9]{8,}\b"), "sk_***REDACTED***"),
    (re.compile(r"\bpk_(?:live|test)_[A-Za-z0-9]{8,}\b"), "pk_***REDACTED***"),
    # GitHub / GitLab / Slack / Google / SendGrid / Twilio
    (re.compile(r"\bgh[pousr]_[A-Za-z0-9]{16,}\b"), "ghp_***REDACTED***"),
    (re.compile(r"\bglpat-[A-Za-z0-9_\-]{16,}\b"), "glpat-***REDACTED***"),
    (re.compile(r"\bxox[abposr]-[A-Za-z0-9\-]{8,}\b"), "xoxb-***REDACTED***"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{30,}\b"), "AIza***REDACTED***"),
    (re.compile(r"\bSG\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b"), "SG.***REDACTED***"),
    # JSON Web Tokens
    (
        re.compile(r"\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\b"),
        "eyJ***JWT-REDACTED***",
    ),
    # Bearer tokens in headers
    (re.compile(r"(?i)(authorization\s*:\s*bearer\s+)(\S+)"), r"\1***REDACTED***"),
    (re.compile(r"(?i)(x-api-key\s*:\s*)(\S+)"), r"\1***REDACTED***"),
    # key = value / "key": "value" style assignments (prefixes allowed, so
    # AWS_SECRET_ACCESS_KEY / STRIPE_SECRET_KEY / DATABASE_PASSWORD all match)
    (
        re.compile(
            r"""(?ix)
            (?P<key>
                [A-Za-z0-9_.\-]{0,40}
                (?:password|passwd|passphrase
                 |client[_-]?secret|api[_-]?key|apikey
                 |access[_-]?key(?:_id)?|secret[_-]?key|private[_-]?key
                 |auth[_-]?token|access[_-]?token|bearer[_-]?token
                 |jwt[_-]?secret|session[_-]?key|encryption[_-]?key|
                   signing[_-]?key)
                \s*["']?\s*[:=]\s*["']?
            )
            (?P<value>[^\s"',;&}\]\)]{4,})
            """
        ),
        r"\g<key>***REDACTED***",
    ),
    # nested JSON credential shape, e.g. {"SPRING_DATASOURCE_PASSWORD":{"value":"hunter2"}}
    (
        re.compile(
            r"""(?ix)
            (?P<key>"?[A-Za-z0-9_.\-]*
                (?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|
                   private[_-]?key|credential)s?
                "?\s*:\s*\{\s*"value"\s*:\s*")
            (?P<value>[^"]{4,})
            (?P<close>")
            """
        ),
        r"\g<key>***REDACTED***\g<close>",
    ),
)

#: Anything longer than this inside a report cell is cut (keeps PDFs/HTML bounded).
MAX_TEXT_CHARS = 1400


def _redact_json_credentials(text: str) -> str:
    """Mask the value stored under any credential-looking JSON key.

    Handles nested shapes the flat ``key: value`` pattern cannot, e.g.
    ``{"SPRING_DATASOURCE_PASSWORD": {"value": "hunter2"}}`` from Spring
    Actuator or ``{"password": "hunter2"}`` from a config file.
    """
    if '"' not in text:
        return text

    key_pattern = re.compile(
        r'(?i)"(?P<key>[A-Za-z0-9_.\-]{0,64}'
        r'(?:password|passwd|pwd|secret|token|api[_-]?key|apikey|access[_-]?key|'
        r'private[_-]?key|credential|connection[_-]?string)'
        r'[A-Za-z0-9_.\-]{0,64})"\s*:\s*'
    )
    out: list[str] = []
    cursor = 0
    for match in key_pattern.finditer(text):
        if match.start() < cursor:
            continue
        # Skip an optional wrapper such as  {  "value":  before the literal.
        tail = text[match.end(): match.end() + 120]
        wrapper = re.match(r'\{\s*(?:"value"\s*:\s*)?', tail)
        offset = match.end() + (wrapper.end() if wrapper else 0)
        literal = re.match(r'"([^"\\]{1,400})"|(\d{1,20})', text[offset:])
        if not literal:
            continue
        start, end = offset + literal.start(), offset + literal.end()
        if start < cursor:
            continue
        out.append(text[cursor:start])
        out.append('"***REDACTED***"' if literal.group(0).startswith('"') else "***REDACTED***")
        cursor = end
    if not out:
        return text
    out.append(text[cursor:])
    return "".join(out)


def scrub_text(value: Any, limit: int | None = None) -> str:
    """Redact secret material in *value* and optionally bound its length."""
    if value is None:
        return ""
    text = value if isinstance(value, str) else str(value)
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    text = _redact_json_credentials(text)
    if limit is not None and len(text) > limit:
        text = text[:limit].rstrip() + f" ... [truncated, {len(text)} chars]"
    return text


#: Mapping keys whose *value* is a detected secret and must be masked outright.
_SECRET_VALUE_KEYS: frozenset[str] = frozenset(
    {
        "secret_value",
        "raw_value",
        "plaintext",
        "secret",
        "password",
        "passwd",
        "token",
        "api_key",
        "apikey",
        "access_key",
        "secret_key",
        "private_key",
        "credential",
        "value_raw",
    }
)


def scrub_obj(value: Any, depth: int = 0) -> Any:
    """Recursively scrub a JSON-ish structure (depth-bounded).

    Two mechanisms run together:

    * :func:`scrub_text` on every string (shape-based redaction);
    * outright masking of values under known secret keys (``meta.secret_value``
      holds the raw detected secret, which no report may print).
    """
    if depth > 24:
        return value
    if isinstance(value, str):
        return scrub_text(value)
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in value.items():
            name = str(key)
            if name.lower() in _SECRET_VALUE_KEYS and isinstance(item, str) and item.strip():
                out[name] = mask_value(item)
            else:
                out[name] = scrub_obj(item, depth + 1)
        return out
    if isinstance(value, (list, tuple)):
        return [scrub_obj(item, depth + 1) for item in value]
    return value


def mask_value(value: Any, keep: int = 4) -> str:
    """Masked form of a detected secret value (never returns the full secret)."""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) <= keep:
        return "*" * len(text)
    return f"{text[:keep]}{'*' * min(12, max(4, len(text) - keep * 2))}{text[-keep:]}"


# --------------------------------------------------------------------------- #
# File naming
# --------------------------------------------------------------------------- #
_SAFE_NAME = re.compile(r"[^A-Za-z0-9.\-_]+")


def _safe_slug(value: Any, fallback: str = "target") -> str:
    text = _SAFE_NAME.sub("-", str(value or "").strip()).strip("-._")
    return (text or fallback)[:60]


def utc_stamp(moment: dt.datetime | None = None) -> str:
    moment = moment or dt.datetime.now(dt.timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=dt.timezone.utc)
    return moment.astimezone(dt.timezone.utc).strftime(_SCRIPT_FORMAT)


def report_extension(fmt: str) -> str:
    return "csv.zip" if fmt == "csv" else fmt


def build_filename(root_domain: str, scan_id: str, fmt: str, stamp: str) -> str:
    """``nexus_<root_domain>_<scanid[:8]>_<UTCstamp>.<ext>``"""
    return f"nexus_{_safe_slug(root_domain)}_{scan_id[:8]}_{stamp}.{report_extension(fmt)}"


# --------------------------------------------------------------------------- #
# Generator
# --------------------------------------------------------------------------- #
class ReportGenerator:
    """Renders and persists reports for one scan.

    The interface is fixed by ``CONTRACTS.md`` §9 and is used directly by the API.
    """

    def __init__(self, db: Session) -> None:
        self.db = db
        self.logger = logging.getLogger(f"{__name__}.{type(self).__name__}")

    # ------------------------------------------------------------------ #
    def build_context(self, scan_id: str) -> dict[str, Any]:
        """Collect every piece of data a template needs (raises ``KeyError``)."""
        from reporting.generators.context import build_context as _build_context

        return _build_context(self.db, scan_id)

    # ------------------------------------------------------------------ #
    def generate(self, scan_id: str, fmt: str) -> Report:
        """Render *scan_id* as *fmt*, write the file and persist the ``Report`` row."""
        fmt = (fmt or "").strip().lower()
        if fmt not in SUPPORTED_FORMATS:
            raise ValueError(
                f"unsupported report format {fmt!r}; expected one of {', '.join(SUPPORTED_FORMATS)}"
            )

        context = self.build_context(scan_id)
        scan = self.db.get(Scan, scan_id)
        if scan is None:  # pragma: no cover - build_context already raised
            raise KeyError(f"unknown scan {scan_id!r}")

        stamp = utc_stamp()
        filename = build_filename(scan.root_domain or scan.target_url, scan.id, fmt, stamp)
        out_dir = Path(REPORT_DIR) / scan.id
        out_dir.mkdir(parents=True, exist_ok=True)
        path = out_dir / filename

        logger.info("rendering %s report for scan %s -> %s", fmt, scan.id, path)
        if fmt == "html":
            from reporting.generators.html import render_html

            render_html(context, path)
        elif fmt == "pdf":
            from reporting.generators.pdf import render_pdf

            render_pdf(context, path)
        elif fmt == "json":
            from reporting.generators.json_export import render_json

            render_json(context, path)
        else:
            from reporting.generators.csv_export import render_csv_bundle

            render_csv_bundle(context, path)

        if not path.exists():  # pragma: no cover - defensive
            raise RuntimeError(f"report renderer produced no file at {path}")
        size = path.stat().st_size

        report = Report(
            scan_id=scan.id,
            format=fmt,
            filename=filename,
            path=str(path.resolve()),
            size_bytes=int(size),
        )
        self.db.add(report)
        self.db.commit()
        self.db.refresh(report)
        logger.info("persisted report %s (%s, %d bytes)", report.id, filename, size)
        return report

    # ------------------------------------------------------------------ #
    def generate_all(self, scan_id: str) -> dict[str, Report]:
        """Convenience helper: render every supported format once."""
        return {fmt: self.generate(scan_id, fmt) for fmt in SUPPORTED_FORMATS}


def list_reports(db: Session, scan_id: str) -> Sequence[Report]:
    """Reports for one scan, newest first (used by the CLI)."""
    from sqlalchemy import select

    rows = db.scalars(
        select(Report).where(Report.scan_id == scan_id).order_by(Report.created_at.desc())
    ).all()
    return list(rows)


def scanner_version() -> str:
    return APP_VERSION
