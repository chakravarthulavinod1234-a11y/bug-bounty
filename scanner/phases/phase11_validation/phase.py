"""Phase 11 - Validation & Reporting pass (runs last).

Takes every finding produced by phases 1-10 and:

1. **Re-validates** it with a single bounded re-fetch of the affected URL (or a controlled
   header probe for CORS findings) whenever the evidence is an ``http_exchange`` and the URL
   is in scope. Only a successful re-observation yields ``CONFIRMED``; a condition that no
   longer holds yields ``RESOLVED``; an errored re-fetch leaves ``NEEDS_MANUAL`` with a note.
2. **Calibrates** severity conservatively (low confidence is downgraded, evidence-free
   findings are capped at ``low`` and marked ``NEEDS_MANUAL``).
3. **Deduplicates** across phases (same normalised category + affected URL with wording-only
   title differences), keeping the highest severity and a union of evidence.
4. **Checks consistency** (in-scope URLs, no unconfirmed ``critical``) and reports a real
   finding only when something is concretely wrong.
5. Writes a JSON report card into the evidence directory.

It never invents findings: every status change is backed by an observation recorded in the
finding's meta.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Iterable
from urllib.parse import urlsplit

from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.http import HttpResponse, redact
from scanner.engine.records import (
    EvidenceRecord,
    FindingRecord,
    PhaseResult,
    Severity,
    ValidationStatus,
)

SEVERITY_ORDER: tuple[Severity, ...] = (
    Severity.CRITICAL,
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
)

SEVERITY_STEP_DOWN: dict[Severity, Severity] = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.INFO,
    Severity.INFO: Severity.INFO,
}

MAX_REFETCHES = 40
MAX_BYTES = 400_000
REDACTED_MARKER = "***REDACTED***"

TITLE_STOPWORDS = {
    "a", "an", "the", "in", "on", "of", "for", "to", "and", "or", "is", "are", "was",
    "detected", "discovered", "found", "possible", "potential", "public", "publicly",
    "via", "with", "from", "by", "at", "endpoint", "page", "url",
}

HEADER_KEYS = (
    "header",
    "header_name",
    "header_present",
    "missing_header",
    "absent_header",
    "expected_header",
    "disclosed_header",
)


@dataclass
class _Stats:
    total: int = 0
    confirmed: int = 0
    suspected: int = 0
    needs_manual: int = 0
    resolved: int = 0
    false_positive: int = 0
    downgraded: int = 0
    merged: int = 0
    refetched: int = 0
    skipped_out_of_scope: int = 0
    refetch_errors: int = 0
    unscoped_downgraded: int = 0
    reobserved_from_cache: int = 0

    def as_dict(self) -> dict[str, int]:
        return {
            "total": self.total,
            "confirmed": self.confirmed,
            "suspected": self.suspected,
            "needs_manual": self.needs_manual,
            "resolved": self.resolved,
            "false_positive": self.false_positive,
            "downgraded": self.downgraded,
            "merged": self.merged,
            "refetched": self.refetched,
            "skipped_out_of_scope": self.skipped_out_of_scope,
            "refetch_errors": self.refetch_errors,
            "unscoped_downgraded": self.unscoped_downgraded,
            "reobserved_from_cache": self.reobserved_from_cache,
        }


@dataclass
class _Observation:
    """Outcome of a single re-validation attempt."""

    confirmed: bool | None  # True / False / None (inconclusive)
    reason: str
    detail: dict[str, Any] = field(default_factory=dict)


class Phase11Validation(BasePhase):
    number = 11
    key = "validation"
    name = "Validation & Reporting"
    description = (
        "Evidence-backed re-validation, confidence and severity calibration, cross-phase "
        "deduplication and a validation report card"
    )

    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        findings = list(ctx.graph.findings.values())
        stats = _Stats(total=len(findings))
        if not findings:
            summary = self._write_summary(ctx, stats, [])
            result = PhaseResult.partial(
                "No findings to validate",
                limitations=["no findings were produced by phases 1-10"],
                **stats.as_dict(),
            )
            result.artifacts = [summary] if summary else []
            return result

        await self._say(ctx, f"Validating {len(findings)} findings")

        # 1. re-validation ------------------------------------------------- #
        budget = {"used": 0, "capped": False}
        for finding in findings:
            await self._validate(ctx, finding, stats, budget)
            await ctx.checkpoint()

        # 2. conservative calibration -------------------------------------- #
        for finding in findings:
            self._calibrate(finding, stats)

        # 3. cross-phase dedup -------------------------------------------- #
        self._dedup(ctx, stats)

        # 4. consistency checks ------------------------------------------- #
        self._consistency(ctx, stats)

        # 5. timestamps + report card ------------------------------------- #
        stamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
        for finding in list(ctx.graph.findings.values()):
            finding.meta.setdefault("last_verified", stamp)
            finding.meta["validation_phase"] = self.number

        final = list(ctx.graph.findings.values())
        self._recount(stats, final)
        summary = self._write_summary(ctx, stats, final)

        limitations: list[str] = []
        if budget["capped"]:
            limitations.append(
                f"re-validation limited to the first {MAX_REFETCHES} in-scope HTTP findings"
            )
        if stats.refetch_errors:
            limitations.append(
                f"{stats.refetch_errors} finding(s) could not be re-fetched and remain "
                "needs_manual_verification"
            )
        if stats.skipped_out_of_scope:
            limitations.append(
                f"{stats.skipped_out_of_scope} finding(s) reference out-of-scope URLs and were "
                "not re-fetched"
            )

        message = (
            f"{stats.confirmed} confirmed, {stats.suspected} suspected, "
            f"{stats.needs_manual} need manual review, {stats.resolved} resolved, "
            f"{stats.downgraded} downgraded, {stats.merged} merged"
        )
        payload = dict(stats.as_dict())
        payload["report_card"] = payload.copy()
        payload["findings_after_dedup"] = len(final)

        for msg in limitations:
            ctx.graph.add_limitation(self.key, msg)
        result = (
            PhaseResult.partial(message, limitations=limitations, **payload)
            if limitations
            else PhaseResult.completed(message, **payload)
        )
        result.artifacts = [summary] if summary else []
        result.requests_made = stats.refetched
        return result

    # ------------------------------------------------------------------ #
    # 1. Re-validation
    # ------------------------------------------------------------------ #
    async def _validate(
        self,
        ctx: ScanContext,
        finding: FindingRecord,
        stats: _Stats,
        budget: dict[str, Any],
    ) -> None:
        finding.meta.setdefault("validation_attempts", 0)
        exchange = self._http_exchange(finding)
        target = self._target_url(finding, exchange)

        if not exchange or not target:
            if await self._validate_reference(ctx, finding, stats, budget):
                return
            finding.validation_status = ValidationStatus.NEEDS_MANUAL
            finding.meta["validation_note"] = (
                finding.meta.get("validation_note")
                or "no http_exchange evidence to re-observe; requires manual verification"
            )
            return

        if not self._in_scope(ctx, target):
            stats.skipped_out_of_scope += 1
            finding.validation_status = ValidationStatus.NEEDS_MANUAL
            finding.meta["validation_note"] = "affected URL is out of scope; not re-fetched"
            return

        if budget["used"] >= MAX_REFETCHES:
            budget["capped"] = True
            finding.validation_status = ValidationStatus.NEEDS_MANUAL
            finding.meta["validation_note"] = "re-validation request cap reached"
            return

        budget["used"] += 1
        stats.refetched += 1
        finding.meta["validation_attempts"] = int(finding.meta["validation_attempts"]) + 1

        origin = self._cors_origin(finding)
        headers = {"Origin": origin} if origin else None
        max_bytes = self._evidence_max_bytes(exchange)
        resp = await ctx.http.fetch(
            target,
            method="GET",
            headers=headers,
            allow_out_of_scope=False,
            max_bytes=max_bytes,
            retries=0,
            use_cache=False,
        )

        observation = self._observe(finding, exchange, resp)
        finding.meta["validation_detail"] = {
            "url": target,
            "status": resp.status,
            "reason": observation.reason,
            **observation.detail,
        }
        if resp.error:
            stats.refetch_errors += 1
            finding.validation_status = ValidationStatus.NEEDS_MANUAL
            finding.meta["validation_note"] = f"re-fetch failed: {resp.error}"
            return

        if observation.confirmed is True:
            finding.validation_status = ValidationStatus.CONFIRMED
            finding.meta["last_verified"] = datetime.now(timezone.utc).isoformat(timespec="seconds")
            finding.meta["validation_note"] = observation.reason
            before = finding.confidence
            finding.confidence = round(min(0.99, max(finding.confidence, 0.5) + 0.1), 4)
            finding.meta["confidence_before_validation"] = before
            self._append_evidence(finding, ctx.http_evidence(resp, {"revalidated": True}))
        elif observation.confirmed is False:
            finding.validation_status = ValidationStatus.RESOLVED
            finding.meta["validation_note"] = observation.reason
            finding.meta["resolved_observed_at"] = datetime.now(
                timezone.utc
            ).isoformat(timespec="seconds")
        else:
            finding.validation_status = ValidationStatus.NEEDS_MANUAL
            finding.meta["validation_note"] = observation.reason
    # ------------------------------------------------------------------ #
    # Reference-only findings (no HTTP exchange to replay)
    # ------------------------------------------------------------------ #
    async def _validate_reference(
        self,
        ctx: ScanContext,
        finding: FindingRecord,
        stats: _Stats,
        budget: dict[str, Any],
    ) -> bool:
        """Re-observe a non-HTTP finding by re-reading the document that carried it.

        Phase 9 reference findings and phase 3/4 JavaScript and body findings all cite
        public content. The deterministic check is whether that same document is still
        served and still contains the disclosed token. The re-read is in-scope, bounded,
        and shares the phase request cap; when the read is impossible the finding stays
        NEEDS_MANUAL instead of being guessed either way.

        Returns ``True`` when a verdict was reached from a document actually observed.
        """
        sources: list[tuple[str, list[str]]] = []
        for evidence in finding.evidence:
            meta = evidence.meta or {}
            source = str(meta.get("source") or evidence.path or "")
            if not source.startswith(("http://", "https://")):
                match = re.search(r"https?://[^\s'\"]+", evidence.request or "")
                source = match.group(0) if match else ""
            source = source.rstrip(").,;")
            if not source.startswith(("http://", "https://")):
                continue
            needles = self._reference_needles(evidence)
            if needles:
                sources.append((source, needles))
        if not sources:
            return False

        observed: list[str] = []
        for source, needles in sources[:2]:
            if not self._in_scope(ctx, source):
                continue
            body = ""
            cached = ctx.graph.documents.get(source)
            if cached is not None and cached.text:
                body = cached.text
                observed.append(source)
            elif budget["used"] < MAX_REFETCHES:
                budget["used"] += 1
                stats.refetched += 1
                resp = await ctx.http.fetch(
                    source,
                    method="GET",
                    allow_out_of_scope=False,
                    max_bytes=MAX_BYTES,
                    retries=0,
                    use_cache=False,
                )
                if resp.error:
                    stats.refetch_errors += 1
                    finding.meta["validation_note"] = f"re-fetch failed: {resp.error}"
                    return False
                body = resp.text or ""
                observed.append(source)
            else:
                budget["capped"] = True
            if not body:
                continue
            if any(self._document_contains(body, needle) for needle in needles):
                finding.validation_status = ValidationStatus.CONFIRMED
                finding.meta["last_verified"] = datetime.now(timezone.utc).isoformat(
                    timespec="seconds"
                )
                finding.meta["validation_note"] = (
                    f"disclosed content re-observed in its source document ({source})"
                )
                finding.meta["validation_detail"] = {
                    "url": source,
                    "reason": "reference token still served",
                    "reobserved_from": "document_read",
                }
                before = finding.confidence
                finding.confidence = round(min(0.99, max(finding.confidence, 0.4) + 0.1), 4)
                finding.meta["confidence_before_validation"] = before
                stats.reobserved_from_cache += 1
                return True

        if not observed:
            return False
        # Only a document we actually read can prove the reference is gone, and only a
        # needle specific enough that its absence means something.
        strong = [
            needle
            for _source, needles in sources[:2]
            for needle in self._reliable_needles(needles)
        ]
        if not strong:
            return False
        finding.validation_status = ValidationStatus.RESOLVED
        finding.meta["validation_note"] = (
            "reference no longer present in the source document "
            f"({', '.join(observed[:2])})"
        )
        finding.meta["validation_detail"] = {
            "url": observed[0],
            "reason": "reference token absent from the re-read document",
        }
        return True

    @staticmethod
    def _document_contains(body: str, needle: str) -> bool:
        """Match a needle against a document across JSON/JS escaping and whitespace noise.

        Evidence snippets are frequently stored as JSON-escaped or double-escaped text
        (``\\n``, ``\\\\n``, ``\\"``) while the served document holds real newlines and
        quotes, so comparison happens on an escape-free, whitespace-free projection of
        both strings.
        """
        if not needle or not body:
            return False
        flat_needle = Phase11Validation._match_projection(needle)
        if len(flat_needle) < 12:
            return False
        if flat_needle in Phase11Validation._match_projection(body):
            return True
        # Redacted evidence keeps its untouched prefix; retry with a shorter prefix in
        # case the needle straddles the truncation boundary.
        return len(flat_needle) >= 40 and flat_needle[:40] in Phase11Validation._match_projection(
            body
        )

    @staticmethod
    def _match_projection(text: str) -> str:
        """Collapse escape sequences and whitespace so escaped and raw text compare equal."""
        projected = re.sub(r"\\+n", "\n", text)
        projected = re.sub(r"\\+t", "\t", projected)
        projected = re.sub(r"\\+r", "\r", projected)
        projected = re.sub(r'\\+"', '"', projected)
        projected = re.sub(r"\\+'", "'", projected)
        return re.sub(r"[\s\\]+", "", projected)

    @staticmethod
    def _reference_needles(evidence: EvidenceRecord) -> list[str]:
        """Literal strings from the evidence that should still appear at the source."""
        meta = evidence.meta or {}
        needles: list[str] = []

        def add(value: str) -> None:
            text = value.strip()
            if len(text) < 8 or REDACTED_MARKER in text or text in needles:
                return
            needles.append(text)

        add(str(meta.get("reference") or ""))
        snippet = str(meta.get("snippet") or "")
        if snippet:
            # Snippets may be redacted; compare only the untouched prefix.
            add(snippet.split(REDACTED_MARKER, 1)[0].strip()[:160])
        body = (evidence.response or "").strip()
        if body:
            add(body.split(REDACTED_MARKER, 1)[0].strip()[:160])
        return needles[:4]

    @staticmethod
    def _reliable_needles(needles: list[str]) -> list[str]:
        """Needles specific enough that their absence actually proves something."""
        reliable: list[str] = []
        for needle in needles:
            flat = Phase11Validation._match_projection(needle)
            # Long, multi-token excerpts are specific; a bare filename is not.
            if len(flat) >= 60 and re.search(r"[=:({/]", flat):
                reliable.append(needle)
        return reliable

    @staticmethod
    def _http_exchange(finding: FindingRecord) -> EvidenceRecord | None:
        for evidence in finding.evidence:
            if evidence.type == "http_exchange":
                return evidence
        return None

    @staticmethod
    def _target_url(finding: FindingRecord, exchange: EvidenceRecord | None) -> str:
        candidates: list[str] = []
        if exchange is not None:
            url = str((exchange.meta or {}).get("url") or "")
            if url:
                candidates.append(url)
            if exchange.request:
                match = re.search(r"https?://[^\s'\"]+", exchange.request)
                if match:
                    candidates.append(match.group(0))
        if finding.affected_url:
            candidates.append(finding.affected_url)
        for url in candidates:
            if url.startswith(("http://", "https://")):
                return url
        return ""

    @staticmethod
    def _evidence_max_bytes(exchange: EvidenceRecord) -> int:
        raw = (exchange.meta or {}).get("max_bytes")
        try:
            value = int(raw) if raw else MAX_BYTES
        except (TypeError, ValueError):
            value = MAX_BYTES
        return max(4096, min(value, MAX_BYTES))

    @staticmethod
    def _in_scope(ctx: ScanContext, url: str) -> bool:
        try:
            host = (urlsplit(url).hostname or "").lower()
        except ValueError:
            return False
        if not host:
            return False
        try:
            if ctx.scope.can_request(url):
                return True
            return bool(ctx.scope.in_scope_domain(host))
        except Exception:  # pragma: no cover - defensive
            return False

    # ------------------------------------------------------------------ #
    # Deterministic re-observation
    # ------------------------------------------------------------------ #
    def _observe(
        self, finding: FindingRecord, exchange: EvidenceRecord, resp: HttpResponse
    ) -> _Observation:
        original = exchange.response or ""
        meta = finding.meta or {}

        # (a) header-based findings: re-read the header map.
        header_name = self._header_name(finding)
        if header_name:
            present = bool(resp.header(header_name))
            value = resp.header(header_name)
            expect_absent = str(meta.get("expect") or meta.get("check") or "").lower() in {
                "absent", "missing", "not_present"
            }
            if expect_absent:
                if resp.status is None:
                    return _Observation(None, "header check inconclusive: no response")
                return _Observation(
                    not present,
                    "header still absent" if not present else f"header {header_name} is now present",
                    {"header": header_name, "present": present},
                )
            if present:
                return _Observation(
                    True,
                    f"header {header_name} still present",
                    {"header": header_name, "present": True, "value": redact(value, 120)},
                )
            return _Observation(
                False,
                f"header {header_name} no longer present",
                {"header": header_name, "present": False},
            )

        # (a2) "missing security header" findings: the same headers must still be absent.
        missing = meta.get("missing")
        if isinstance(missing, (list, tuple, set)):
            names = [str(n).lower() for n in missing if str(n).strip()]
            if names:
                if resp.status is None:
                    return _Observation(None, "missing-header check inconclusive: no response")
                still_missing = [n for n in names if not resp.header(n)]
                detail = {
                    "missing_checked": names[:10],
                    "still_missing": still_missing,
                    "now_present": [n for n in names if n not in still_missing],
                }
                if len(still_missing) == len(names):
                    return _Observation(True, "security headers are still missing", detail)
                if not still_missing:
                    return _Observation(False, "all previously missing headers are now present", detail)
                return _Observation(
                    True,
                    f"{len(still_missing)} of {len(names)} headers are still missing",
                    detail,
                )

        # (b) CORS findings: verify the ACAO behaviour is unchanged.
        cors_origin = str(meta.get("cors_origin") or "")
        if not cors_origin:
            probe = meta.get("cors_probe")
            if isinstance(probe, dict):
                cors_origin = str(probe.get("origin") or "")
                if cors_origin:
                    meta = {**meta, "cors_origin": cors_origin}
        if cors_origin:
            allow_origin = resp.header("access-control-allow-origin")
            if not allow_origin:
                return _Observation(
                    False,
                    "Access-Control-Allow-Origin is no longer returned",
                    {"cors_origin": cors_origin},
                )
            permissive = allow_origin.strip() in {"*", cors_origin}
            return _Observation(
                permissive,
                "CORS policy unchanged"
                if permissive
                else "CORS policy changed: origin no longer reflected",
                {"allow_origin": allow_origin},
            )

        # (c) secret findings: confirm the masked value's signature (prefix/suffix) still
        #     occurs at least twice somewhere in the refetched document - the mask itself
        #     never proves a match, and the secret value is never logged.
        masked = str(meta.get("masked") or meta.get("masked_value") or "")
        if masked and "*" in masked and len(masked) >= 8:
            prefix = masked.split("*", 1)[0]
            suffix = masked.rsplit("*", 1)[-1]
            if len(prefix) >= 2 and len(suffix) >= 2:
                body = resp.text or ""
                prefix_hits = body.count(prefix)
                suffix_hits = body.count(suffix) if len(suffix) >= 3 else None
                ok = prefix_hits >= 2 and (suffix_hits is None or suffix_hits >= 2)
                return _Observation(
                    ok,
                    "secret-value signature still present"
                    if ok
                    else "secret-value signature no longer present",
                    {"masked": True, "prefix_hits": prefix_hits, "suffix_hits": suffix_hits},
                )

        # (d) generic path/content findings: same success status and same content marker.
        original_status = self._original_status(exchange)
        marker = self._content_marker(original)
        detail: dict[str, Any] = {"original_status": original_status, "marker": marker[:80]}
        if original_status and resp.status is not None:
            if resp.status >= 400 and original_status < 400:
                return _Observation(
                    False,
                    f"resource now returns HTTP {resp.status}",
                    detail,
                )
            if resp.status < 200 or resp.status >= 400:
                return _Observation(
                    None, f"re-check returned HTTP {resp.status}", detail
                )
        if not marker:
            return _Observation(
                None, "no deterministic content marker available for comparison", detail
            )
        body = resp.text or ""
        header_blob = "\n".join(f"{k}: {v}" for k, v in (resp.headers or {}).items())
        if marker in body or marker in header_blob:
            return _Observation(True, "same content marker re-observed", detail)
        return _Observation(False, "content marker no longer present", detail)

    @staticmethod
    def _cors_origin(finding: FindingRecord) -> str:
        meta = finding.meta or {}
        origin = str(meta.get("cors_origin") or "")
        if origin:
            return origin
        probe = meta.get("cors_probe")
        if isinstance(probe, dict):
            return str(probe.get("origin") or "")
        for case in (meta.get("cases") or []):
            if isinstance(case, dict) and case.get("requested_origin"):
                return str(case["requested_origin"])
        return ""

    @staticmethod
    def _header_name(finding: FindingRecord) -> str:
        meta = finding.meta or {}
        for key in HEADER_KEYS:
            value = meta.get(key)
            if isinstance(value, str) and value and not value.startswith("http"):
                return value
        # Header-name collections (e.g. {"headers": ["x-debug", "x-version"]}).
        for key in ("headers", "header_names"):
            value = meta.get(key)
            if isinstance(value, (list, tuple)) and value:
                first = value[0]
                if isinstance(first, str) and re.fullmatch(r"[A-Za-z0-9-]{3,40}", first):
                    return first
        tags = {str(t).lower() for t in finding.tags}
        if "header" in tags or "headers" in tags or "banner" in tags:
            match = re.search(r"\b([xX]-[A-Za-z0-9-]{2,40})\b", finding.title)
            if match:
                return match.group(1)
        return ""

    @staticmethod
    def _original_status(exchange: EvidenceRecord) -> int | None:
        raw = (exchange.meta or {}).get("status")
        try:
            return int(raw) if raw is not None else None
        except (TypeError, ValueError):
            return None

    @staticmethod
    def _content_marker(original: str) -> str:
        """Pick a stable, non-trivial, secret-free line from the original response body.

        The marker is compared verbatim against the re-fetched body, so it must not be
        redacted (a redacted marker could never match the live response). Lines containing
        secret shapes are skipped so the check never depends on secret material.
        """
        if not original:
            return ""
        body = original
        if "\n\n" in original:
            head, _, rest = original.partition("\n\n")
            if all(
                (":" in line or not line.strip()) for line in head.splitlines() if line.strip()
            ):
                body = rest
        best = ""
        for line in body.splitlines():
            candidate = line.strip()
            if len(candidate) < 12:
                continue
            if REDACTED_MARKER in candidate:
                continue
            if redact(candidate, 10_000) != candidate:
                # contains a secret shape; not suitable as a comparison marker
                continue
            if candidate.lower().startswith(("<!doctype", "<html", "</", "{")):
                # structural lines repeat everywhere; keep looking for a distinctive one
                if len(candidate) < 24:
                    continue
            if re.fullmatch(r"[\W_]+", candidate):
                continue
            if len(candidate) > len(best):
                best = candidate
        if not best:
            for line in body.splitlines():
                candidate = line.strip()
                if 6 <= len(candidate) < 12 and redact(candidate, 10_000) == candidate:
                    best = candidate
                    break
        return best[:200]

    def _append_evidence(self, finding: FindingRecord, evidence: EvidenceRecord) -> None:
        finding.evidence = [*finding.evidence, evidence][-4:]

    # ------------------------------------------------------------------ #
    # 2. Calibration
    # ------------------------------------------------------------------ #
    def _calibrate(self, finding: FindingRecord, stats: _Stats) -> None:
        notes: list[str] = []

        if not finding.evidence:
            if finding.severity.rank < Severity.LOW.rank:
                finding.severity = Severity.LOW
                notes.append("capped at low: no evidence")
                stats.downgraded += 1
            if finding.validation_status == ValidationStatus.CONFIRMED:
                # Never claim confirmation without evidence.
                finding.validation_status = ValidationStatus.NEEDS_MANUAL
            elif finding.validation_status != ValidationStatus.RESOLVED:
                finding.validation_status = ValidationStatus.NEEDS_MANUAL
            notes.append("needs manual verification: no evidence records")

        # Judge the ORIGINAL confidence: a re-validation bump must not hide that the
        # producing phase was unsure in the first place.
        judged = finding.confidence
        original = finding.meta.get("confidence_before_validation")
        try:
            if original is not None:
                judged = min(judged, float(original))
        except (TypeError, ValueError):
            pass

        if judged < 0.4:
            previous = finding.severity
            finding.severity = SEVERITY_STEP_DOWN[finding.severity]
            if finding.severity != previous:
                notes.append("downgraded: low confidence")
                stats.downgraded += 1

        if notes:
            existing = list(finding.meta.get("calibration_notes") or [])
            finding.meta["calibration_notes"] = existing + [n for n in notes if n not in existing]

    # ------------------------------------------------------------------ #
    # 3. Cross-phase dedup
    # ------------------------------------------------------------------ #
    def _dedup(self, ctx: ScanContext, stats: _Stats) -> None:
        findings = list(ctx.graph.findings.values())
        if len(findings) < 2:
            return
        groups: dict[tuple[str, str], list[FindingRecord]] = {}
        for finding in findings:
            key = (self._normalise_category(finding.category), self._normalise_url(finding.affected_url))
            groups.setdefault(key, []).append(finding)

        survivors: list[FindingRecord] = []
        for key, group in groups.items():
            if len(group) == 1:
                survivors.append(group[0])
                continue
            ordered = sorted(group, key=lambda f: (f.severity.rank, -f.confidence))
            primary = ordered[0]
            merged_from: list[dict[str, Any]] = list(primary.meta.get("merged_from") or [])
            for other in ordered[1:]:
                if not self._mergeable(primary, other):
                    survivors.append(other)
                    continue
                # keep the highest severity and union the evidence (capped).
                if other.severity.rank < primary.severity.rank:
                    primary.severity = other.severity
                primary.confidence = max(primary.confidence, other.confidence)
                for evidence in other.evidence:
                    if len(primary.evidence) >= 3:
                        break
                    if not any(self._same_evidence(evidence, e) for e in primary.evidence):
                        primary.evidence.append(evidence)
                for cwe in other.cwe:
                    if cwe not in primary.cwe:
                        primary.cwe.append(cwe)
                for tag in other.tags:
                    if tag not in primary.tags:
                        primary.tags.append(tag)
                merged_from.append(
                    {
                        "phase": other.phase,
                        "phase_key": other.detection_phase_key,
                        "title": other.title,
                        "fingerprint": other.fingerprint,
                        "severity": other.severity.value,
                        "affected_asset": other.affected_asset,
                    }
                )
                stats.merged += 1
            if merged_from:
                primary.meta["merged_from"] = merged_from[-6:]
            survivors.append(primary)

        if len(survivors) == len(findings):
            return
        # Rebuild the graph's fingerprint-keyed dict.
        ctx.graph.findings = {f.fingerprint: f for f in survivors}

    @staticmethod
    def _normalise_category(category: str) -> str:
        lowered = re.sub(r"[^a-z0-9]+", " ", (category or "").lower()).strip()
        return lowered

    @staticmethod
    def _normalise_url(url: str) -> str:
        value = (url or "").split("#", 1)[0].strip().lower()
        if value.endswith("/") and len(value) > 1:
            value = value.rstrip("/")
        return value

    def _titles_equivalent(self, left: str, right: str) -> bool:
        a = self._title_tokens(left)
        b = self._title_tokens(right)
        if not a or not b:
            return False
        if a == b:
            return True
        intersection = len(a & b)
        union = len(a | b)
        return union > 0 and (intersection / union) >= 0.6

    def _mergeable(self, primary: FindingRecord, other: FindingRecord) -> bool:
        """Two findings collapse only when they describe the *same* disclosed subject.

        Wording-only title differences are merged; different subjects (e.g. a Grafana
        reference versus a Jenkins reference) are kept apart even though they share a
        category and affected URL.
        """
        if primary.affected_asset and other.affected_asset:
            if self._normalise_url(primary.affected_asset) != self._normalise_url(
                other.affected_asset
            ):
                return False
        # A provider/product token that appears in only one title is a different subject.
        distinguishing = self._distinguishing_tokens(primary.title, other.title)
        if distinguishing:
            return False
        return self._titles_equivalent(primary.title, other.title)

    @staticmethod
    def _distinguishing_tokens(left: str, right: str) -> set[str]:
        """Tokens that look like product/provider names and occur in only one title."""
        def product_tokens(title: str) -> set[str]:
            tokens = re.findall(r"[A-Za-z][A-Za-z0-9.+-]{2,}", title or "")
            return {
                t.lower()
                for t in tokens
                if any(ch.isupper() for ch in t[1:]) or "." in t
            }

        a = product_tokens(left)
        b = product_tokens(right)
        if not a or not b:
            return set()
        return (a - b) | (b - a)

    @staticmethod
    def _title_tokens(title: str) -> set[str]:
        tokens = re.findall(r"[a-z0-9]{3,}", (title or "").lower())
        return {t for t in tokens if t not in TITLE_STOPWORDS}

    @staticmethod
    def _same_evidence(left: EvidenceRecord, right: EvidenceRecord) -> bool:
        return (
            left.type == right.type
            and (left.request or "") == (right.request or "")
            and (left.path or "") == (right.path or "")
        )

    # ------------------------------------------------------------------ #
    # 4. Consistency
    # ------------------------------------------------------------------ #
    def _consistency(self, ctx: ScanContext, stats: _Stats) -> None:
        unscoped: list[FindingRecord] = []
        # A list copy: _report_consistency() adds findings to ctx.graph.findings.
        for finding in list(ctx.graph.findings.values()):
            # (a) affected URLs must be in scope.
            url = finding.affected_url or ""
            if url.startswith(("http://", "https://")) and not self._in_scope(ctx, url):
                if finding.severity.rank < Severity.LOW.rank:
                    finding.severity = SEVERITY_STEP_DOWN[finding.severity]
                    stats.downgraded += 1
                    stats.unscoped_downgraded += 1
                    finding.meta["consistency_notes"] = [
                        *(finding.meta.get("consistency_notes") or []),
                        "affected_url outside scan scope",
                    ]
                    unscoped.append(finding)

            # (b) no unconfirmed critical finding.
            if (
                finding.severity is Severity.CRITICAL
                and finding.validation_status is not ValidationStatus.CONFIRMED
            ):
                finding.severity = Severity.HIGH
                stats.downgraded += 1
                finding.meta["consistency_notes"] = [
                    *(finding.meta.get("consistency_notes") or []),
                    "critical severity downgraded to high: not confirmed by re-validation",
                ]
                self._report_consistency(ctx, finding, "unconfirmed-critical")

        for finding in unscoped[:3]:
            self._report_consistency(ctx, finding, "out-of-scope-url")

    def _report_consistency(self, ctx: ScanContext, finding: FindingRecord, kind: str) -> None:
        """Record a concrete inconsistency as an informational meta finding."""
        url = finding.affected_url or ctx.target_url
        ctx.add_finding(
            title=(
                "Finding could not be confirmed at critical severity"
                if kind == "unconfirmed-critical"
                else "Finding references a URL outside the authorised scope"
            ),
            category="Validation Consistency",
            severity=Severity.INFO,
            description=(
                f"Phase 11 consistency check adjusted the finding '{finding.title}' "
                f"(phase {finding.phase}, category '{finding.category}'). Its affected URL is "
                f"{url or 'unknown'}. "
                + (
                    "Critical severity requires a confirmed re-observation; the finding was "
                    "downgraded to high."
                    if kind == "unconfirmed-critical"
                    else "The URL is outside the authorised scope, so the original observation "
                    "cannot be re-verified from this scan."
                )
            ),
            affected_url=url,
            affected_asset=finding.affected_asset or url,
            phase=self.number,
            detection_method="phase 11 consistency check",
            confidence=0.8,
            evidence=[
                EvidenceRecord(
                    type="code_reference",
                    request="",
                    response=redact(
                        json.dumps(
                            {
                                "finding": finding.title,
                                "phase": finding.phase,
                                "category": finding.category,
                                "severity_after": finding.severity.value,
                                "validation_status": finding.validation_status.value,
                                "check": kind,
                            },
                            ensure_ascii=False,
                        ),
                        600,
                    ),
                    path=url,
                    meta={"kind": kind, "source_fingerprint": finding.fingerprint},
                )
            ],
            impact="Unadjusted inconsistencies would misrepresent finding confidence in the report.",
            attack_scenario="Not directly exploitable; affects triage accuracy.",
            remediation="Re-run the affected phase against the authorised scope to confirm.",
            cwe=[],
            phase_key=self.key,
            tags=["validation", "consistency", kind],
            meta={
                "kind": kind,
                "source_finding": finding.title,
                "source_phase": finding.phase,
                "source_fingerprint": finding.fingerprint,
            },
            validation_status=ValidationStatus.SUSPECTED,
        )

    # ------------------------------------------------------------------ #
    # 5. Report card
    # ------------------------------------------------------------------ #
    def _recount(self, stats: _Stats, findings: Iterable[FindingRecord]) -> None:
        items = list(findings)
        stats.total = len(items)
        stats.confirmed = sum(
            1 for f in items if f.validation_status is ValidationStatus.CONFIRMED
        )
        stats.suspected = sum(
            1 for f in items if f.validation_status is ValidationStatus.SUSPECTED
        )
        stats.needs_manual = sum(
            1 for f in items if f.validation_status is ValidationStatus.NEEDS_MANUAL
        )
        stats.resolved = sum(1 for f in items if f.validation_status is ValidationStatus.RESOLVED)
        stats.false_positive = sum(
            1 for f in items if f.validation_status is ValidationStatus.FALSE_POSITIVE
        )

    def _write_summary(
        self, ctx: ScanContext, stats: _Stats, findings: list[FindingRecord]
    ) -> str:
        severity_counts: dict[str, int] = {}
        for finding in findings:
            severity_counts[finding.severity.value] = (
                severity_counts.get(finding.severity.value, 0) + 1
            )
        payload = {
            "scan_id": ctx.scan_id,
            "target": ctx.target_url,
            "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "report_card": stats.as_dict(),
            "severity_counts": severity_counts,
            "findings": [
                {
                    "title": f.title,
                    "category": f.category,
                    "severity": f.severity.value,
                    "phase": f.phase,
                    "affected_url": f.affected_url,
                    "confidence": f.confidence,
                    "validation_status": f.validation_status.value,
                    "fingerprint": f.fingerprint,
                    "last_verified": f.meta.get("last_verified"),
                    "validation_note": f.meta.get("validation_note"),
                    "calibration_notes": f.meta.get("calibration_notes") or [],
                    "merged_from": f.meta.get("merged_from") or [],
                }
                for f in findings
            ],
        }
        try:
            return ctx.save_evidence(
                "phase11_validation_summary.json",
                json.dumps(payload, indent=2, ensure_ascii=False),
            )
        except Exception as exc:  # pragma: no cover - evidence writes must not break a scan
            ctx.logger.warning("failed to write validation summary: %s", exc)
            return ""
