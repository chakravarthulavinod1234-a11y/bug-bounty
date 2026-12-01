"""Phase 4 — Sensitive Information Discovery.

Runs two independent engines over every public body the scan has already cached:

* :class:`scanner.detection.secrets.SecretScanner` — 120+ signature-based credential
  detections with real confidence scoring.
* :class:`scanner.detection.sensitive.SensitiveDataScanner` — non-secret internal detail
  (private address space, internal DNS, stack traces, absolute paths, developer comments,
  CI/CD references, tenant identifiers, default passwords, ...).

Design notes
------------
* The corpus is ``ctx.graph.documents`` — the bodies cached by Phases 1/2/3/5.  When that
  corpus is too small to be meaningful the phase fetches a bounded, safe seed set itself.
* Bodies stay in memory in the graph; findings persist **masked** values only.  The raw
  secret never reaches a title, a description or the database.
* Every loop is bounded (documents, characters per document, matches per signature).
"""

from __future__ import annotations

import logging
from typing import Any, Sequence
from urllib.parse import urlsplit

from scanner.detection.secrets import (
    MAX_TEXT_CHARS,
    SecretMatch,
    SecretScanner,
)
from scanner.detection.sensitive import (
    STRUCTURAL_KINDS,
    SensitiveDataScanner,
    SensitiveMatch,
)
from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.graph import DocumentRecord
from scanner.engine.records import (
    EvidenceRecord,
    PhaseResult,
    Severity,
    ValidationStatus,
)

logger = logging.getLogger(__name__)

#: Documents analysed per scan (whole-corpus cap).
MAX_DOCUMENTS = 150
#: Bytes/characters analysed per document.
MAX_CHARS_PER_DOCUMENT = MAX_TEXT_CHARS
#: Below this many cached documents the phase widens the corpus itself.
MIN_CORPUS = 3
#: Well-known files Phase 4 owns (Phase 5 owns .env/.git/backups and must not be duplicated).
WELL_KNOWN_FILES: tuple[str, ...] = (
    "/manifest.json",
    "/asset-manifest.json",
    "/site.webmanifest",
    "/browserconfig.xml",
    "/.well-known/security.txt",
    "/README.md",
    "/CHANGELOG.md",
)
#: Extra seed paths used when the corpus is empty (plus every JS URL P3 discovered).
SEED_PATHS: tuple[str, ...] = (
    "/",
    "/robots.txt",
    "/sitemap.xml",
    "/static/app.js",
)
MAX_SEED_JS_FILES = 10
MAX_OCCURRENCES = 10
#: Maximum characters of a sensitive value kept in a finding's metadata preview.
MAX_STORED_VALUE_CHARS = 160

_JS_SUFFIXES = (".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".map", ".chunk.js")

_SEVERITY_MAP = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}

#: How a sensitive-data kind is reported (severity + wording).
_KIND_RULES: dict[str, dict[str, Any]] = {
    "stack_trace": {
        "severity": Severity.LOW,
        "title": "Stack Trace Disclosed in Public Response",
        "impact": "Stack traces reveal framework versions, file paths and internal "
        "call structure that shortcut further exploitation.",
    },
    "sql_error": {
        "severity": Severity.MEDIUM,
        "title": "Database Error Message Disclosed",
        "impact": "Raw SQL errors disclose schema, table names and the database engine, "
        "enabling targeted injection and enumeration.",
    },
    "orm_error": {
        "severity": Severity.MEDIUM,
        "title": "ORM/Framework Database Error Disclosed",
        "impact": "ORM error classes fingerprint the framework and query layer.",
    },
    "verbose_error": {
        "severity": Severity.LOW,
        "title": "Verbose Runtime Error Disclosed",
        "impact": "Verbose errors disclose internal implementation details to clients.",
    },
    "absolute_path": {
        "severity": Severity.LOW,
        "title": "Server Filesystem Path Disclosed",
        "impact": "Absolute paths reveal the deployment layout and file naming conventions.",
    },
    "internal_hostname": {
        "severity": Severity.LOW,
        "title": "Internal Hostname Disclosed",
        "impact": "Internal DNS names map the private network for lateral movement.",
    },
    "private_ipv4": {
        "severity": Severity.LOW,
        "title": "Private IP Address Disclosed",
        "impact": "RFC1918 addresses expose internal network topology.",
    },
    "internal_url": {
        "severity": Severity.LOW,
        "title": "Internal URL Disclosed",
        "impact": "Internal URLs disclose private services that are not meant to be public.",
    },
    "internal_email": {
        "severity": Severity.LOW,
        "title": "Internal Email Address Disclosed",
        "impact": "Internal addresses feed phishing and username enumeration.",
    },
    "sensitive_comment": {
        "severity": Severity.LOW,
        "title": "Sensitive Developer Comment Disclosed",
        "impact": "Developer comments disclose debug state, credentials hints and unfinished work.",
    },
    "ci_cd_iac": {
        "severity": Severity.INFO,
        "title": "CI/CD or Infrastructure Reference Disclosed",
        "impact": "Pipeline and IaC references point to build systems worth reviewing.",
    },
    "tenant_identifier": {
        "severity": Severity.INFO,
        "title": "Tenant / Account Identifier Disclosed",
        "impact": "Internal identifiers help enumerate tenants and correlate records.",
    },
    "financial_data": {
        "severity": Severity.LOW,
        "title": "Financial or Health Data Field Disclosed",
        "impact": "Financial/health fields returned to anonymous clients may be regulated data.",
    },
    "debug_flag": {
        "severity": Severity.INFO,
        "title": "Debug Mode Enabled in Public Configuration",
        "impact": "Debug flags in production may enable verbose output and unsafe behaviour.",
    },
    "backup_dump": {
        "severity": Severity.LOW,
        "title": "Database Dump / Backup Reference Disclosed",
        "impact": "Backup filenames lead to downloadable data sets.",
    },
    "default_credentials": {
        "severity": Severity.LOW,
        "title": "Default Credentials Disclosed",
        "impact": "Published default credential pairs invite direct authentication attempts.",
    },
    "hardcoded_password": {
        "severity": Severity.MEDIUM,
        "title": "Hardcoded Password Disclosed",
        "impact": "A plaintext password in public content grants access to the account it belongs to.",
    },
    "source_code": {
        "severity": Severity.LOW,
        "title": "Original Source Code Disclosed",
        "impact": "Public source maps expose original source, comments and internal module layout.",
    },
}

_DEFAULT_REMEDIATION = {
    "stack_trace": "Return generic error pages and keep stack traces in server logs.",
    "sql_error": "Catch database errors and return a generic message; log details server-side.",
    "orm_error": "Catch ORM exceptions and return a generic message.",
    "verbose_error": "Disable debug output in production builds and deployments.",
    "absolute_path": "Remove filesystem paths from error responses and API payloads.",
    "internal_hostname": "Replace internal hostnames with public aliases or opaque identifiers.",
    "private_ipv4": "Do not return private addressing in public payloads.",
    "internal_url": "Proxy internal services behind the public origin.",
    "internal_email": "Publish role-based addresses only (support@, security@).",
    "sensitive_comment": "Strip developer comments during the build step.",
    "ci_cd_iac": "Keep build/deploy descriptors outside the document root.",
    "tenant_identifier": "Return opaque identifiers or require authentication.",
    "financial_data": "Require authentication and authorisation for financial/health fields.",
    "debug_flag": "Disable debug flags in production configuration.",
    "backup_dump": "Move backups outside the web root and remove links to them.",
    "default_credentials": "Change default credentials before deployment.",
    "hardcoded_password": "Move the password to server-side secret storage and rotate it.",
    "source_code": "Exclude source maps from production builds or restrict access to them.",
}


class Phase04SensitiveInformation(BasePhase):
    """Signature-based secret and sensitive-data discovery with mandatory redaction."""

    number = 4
    key = "sensitive_information"
    name = "Sensitive Information Discovery"
    description = (
        "Signature-based secret and sensitive-data detection across cached public bodies "
        "with entropy scoring, context rules and mandatory redaction"
    )

    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        limitations: list[str] = []
        await self._say(ctx, "Phase 4: building the analysis corpus from cached documents")

        secret_scanner = self._build_secret_scanner(limitations)
        sensitive_scanner = self._build_sensitive_scanner(limitations)

        documents, corpus_notes = await self._collect_corpus(ctx)
        limitations.extend(corpus_notes)
        if not documents:
            return PhaseResult.partial(
                "No public documents could be analysed",
                limitations=limitations + ["corpus empty: no cached or fetchable documents"],
                documents_scanned=0,
                secrets_found={},
                sensitive_findings=0,
            )

        await self._say(ctx, f"Phase 4: analysing {len(documents)} documents for secrets")

        secret_matches: list[SecretMatch] = []
        sensitive_matches: list[SensitiveMatch] = []
        analysed = 0
        for index, document in enumerate(documents):
            if index % 25 == 0:
                await ctx.checkpoint()
            text = (document.text or "")[:MAX_CHARS_PER_DOCUMENT]
            if not text:
                continue
            analysed += 1
            secret_matches.extend(
                secret_scanner.scan_text(
                    text,
                    source_url=document.url,
                    content_type=document.content_type or "",
                )
            )
            sensitive_matches.extend(
                sensitive_scanner.scan_text(
                    text,
                    source_url=document.url,
                    content_type=document.content_type or "",
                )
            )

        status_by_url = {d.url: d.status for d in documents}
        content_type_by_url = {d.url: (d.content_type or "") for d in documents}
        secret_matches = self._suppress_generic_duplicates(secret_matches)
        sensitive_matches = self._suppress_cross_engine_duplicates(secret_matches, sensitive_matches)

        secret_findings = self._report_secrets(
            ctx, secret_matches, status_by_url, content_type_by_url, secret_scanner
        )
        sensitive_findings = self._report_sensitive(ctx, sensitive_matches)

        by_severity: dict[str, int] = {}
        by_signature: dict[str, int] = {}
        for match in secret_matches:
            by_severity[match.severity] = by_severity.get(match.severity, 0) + 1
            by_signature[match.signature_id] = by_signature.get(match.signature_id, 0) + 1

        stats = {
            "documents_scanned": analysed,
            "documents_available": len(documents),
            "secrets_found": by_severity,
            "secret_matches": len(secret_matches),
            "secrets_findings": secret_findings,
            "sensitive_findings": sensitive_findings,
            "sensitive_matches": len(sensitive_matches),
            "by_signature": dict(sorted(by_signature.items(), key=lambda kv: -kv[1])[:25]),
            "top_signatures": [
                {"signature_id": sid, "count": count}
                for sid, count in sorted(by_signature.items(), key=lambda kv: -kv[1])[:10]
            ],
            "signatures_loaded": secret_scanner.signature_count,
            "patterns_loaded": sensitive_scanner.pattern_count,
            "sensitive_kinds": self._kind_counts(sensitive_matches),
        }

        await self._say(
            ctx,
            f"Phase 4: {len(secret_matches)} secret matches / {len(sensitive_matches)} "
            f"sensitive matches over {analysed} documents",
        )

        message = (
            f"Analysed {analysed} public documents: {len(secret_matches)} secret matches and "
            f"{len(sensitive_matches)} sensitive-data matches"
        )
        if limitations:
            return PhaseResult.partial(message, limitations=limitations, **stats)
        return PhaseResult.completed(message, **stats)

    # ------------------------------------------------------------------ #
    # Engine construction
    # ------------------------------------------------------------------ #
    def _build_secret_scanner(self, limitations: list[str]) -> SecretScanner:
        scanner = SecretScanner()
        if scanner.signature_count == 0:
            limitations.append("no secret signatures could be compiled")
        for error in scanner.load_errors[:5]:
            limitations.append(f"secret signature problem: {error}")
        return scanner

    def _build_sensitive_scanner(self, limitations: list[str]) -> SensitiveDataScanner:
        scanner = SensitiveDataScanner()
        if scanner.pattern_count == 0:
            limitations.append("no sensitive-information patterns could be compiled")
        for error in scanner.load_errors[:5]:
            limitations.append(f"sensitive pattern problem: {error}")
        return scanner

    # ------------------------------------------------------------------ #
    # Corpus assembly
    # ------------------------------------------------------------------ #
    async def _collect_corpus(self, ctx: ScanContext) -> tuple[list[DocumentRecord], list[str]]:
        """Return the documents to analyse plus the limitations of that corpus."""
        limitations: list[str] = []
        cached = list(ctx.graph.documents.values())

        if len(cached) < MIN_CORPUS:
            cached = await self._seed_corpus(ctx, cached, limitations)

        await self._fetch_well_known(ctx, limitations)

        # Re-read the graph: seeding and well-known fetches added documents.
        documents = list(ctx.graph.documents.values())
        if len(documents) > MAX_DOCUMENTS:
            limitations.append(
                f"corpus capped at {MAX_DOCUMENTS} of {len(documents)} cached documents"
            )
            documents = documents[:MAX_DOCUMENTS]

        truncated = [d for d in documents if len(d.text or "") > MAX_CHARS_PER_DOCUMENT]
        if truncated:
            limitations.append(
                f"{len(truncated)} document(s) truncated to {MAX_CHARS_PER_DOCUMENT} characters"
            )
        if len(documents) < MIN_CORPUS * 2:
            limitations.append(
                f"small corpus ({len(documents)} documents): detection coverage is limited"
            )
        return documents, limitations

    async def _seed_corpus(
        self,
        ctx: ScanContext,
        cached: list[DocumentRecord],
        limitations: list[str],
    ) -> list[DocumentRecord]:
        """Fetch a bounded, safe seed set because earlier phases cached too little."""
        urls: list[str] = []
        urls.append(ctx.target_url)
        for origin in ctx.graph.live_origins()[:5]:
            urls.append(f"{origin}/")
        for path in SEED_PATHS:
            urls.append(f"{ctx.scope.origin}{path}")
        js_urls = ctx.graph.js_urls()[:MAX_SEED_JS_FILES]
        urls.extend(js_urls)
        urls.extend(
            url
            for url in ctx.graph.endpoint_urls()[:20]
            if any(url.lower().endswith(suffix) for suffix in (".json", ".txt", ".xml", ".js"))
        )

        seen: set[str] = set()
        ordered: list[str] = []
        for url in urls:
            normalized = ctx.scope.normalize_url(url)
            if not normalized or normalized in seen:
                continue
            seen.add(normalized)
            ordered.append(normalized)

        if not ordered:
            limitations.append("no in-scope seed URLs available to widen the corpus")
            return cached

        await self._say(ctx, f"Phase 4: seeding corpus with {len(ordered)} bounded URLs")
        fetched = 0
        for url in ordered:
            await ctx.checkpoint()
            resp = await ctx.fetch_and_remember(url, source="phase04-seed")
            if resp.status is not None and 200 <= resp.status < 300 and resp.text:
                fetched += 1
            if fetched >= 25:
                break
        if fetched == 0:
            limitations.append("seed fetches returned no usable bodies")
        return list(ctx.graph.documents.values())

    async def _fetch_well_known(self, ctx: ScanContext, limitations: list[str]) -> None:
        """Probe the small set of high-value public descriptors Phase 4 owns."""
        origin = ctx.scope.origin
        fetched = 0
        failed = 0
        for path in WELL_KNOWN_FILES:
            await ctx.checkpoint()
            url = f"{origin}{path}"
            if url in ctx.graph.documents:
                continue
            resp = await ctx.http.fetch(url)
            if resp.status is not None and 200 <= resp.status < 300 and resp.text:
                ctx.remember(resp, source="phase04-well-known")
                fetched += 1
            elif resp.error:
                failed += 1
        if fetched:
            await self._say(ctx, f"Phase 4: remembered {fetched} well-known descriptor file(s)")
        if failed:
            limitations.append(
                f"{failed} of {len(WELL_KNOWN_FILES)} well-known descriptor fetches errored"
            )

    # ------------------------------------------------------------------ #
    # Secret findings
    # ------------------------------------------------------------------ #
    @staticmethod
    def _suppress_generic_duplicates(matches: Sequence[SecretMatch]) -> list[SecretMatch]:
        """Drop ``generic_*`` matches when a specific signature already claimed the value."""
        specific_values = {
            m.matched_value for m in matches if not m.signature_id.startswith("generic_")
        }
        out: list[SecretMatch] = []
        for match in matches:
            if match.signature_id.startswith("generic_") and match.matched_value in specific_values:
                continue
            out.append(match)
        return out

    @staticmethod
    def _suppress_cross_engine_duplicates(
        secret_matches: Sequence[SecretMatch],
        sensitive_matches: Sequence[SensitiveMatch],
    ) -> list[SensitiveMatch]:
        """Drop ``hardcoded_password`` hits already reported as a credential by the secret engine."""
        claimed = {match.matched_value for match in secret_matches}
        return [
            match
            for match in sensitive_matches
            if not (match.kind == "hardcoded_password" and match.matched_value in claimed)
        ]

    @staticmethod
    def _kind_counts(matches: Sequence[SensitiveMatch]) -> dict[str, int]:
        counts: dict[str, int] = {}
        for match in matches:
            counts[match.kind] = counts.get(match.kind, 0) + 1
        return dict(sorted(counts.items(), key=lambda kv: -kv[1]))

    @staticmethod
    def _location_label(url: str, content_type: str) -> str:
        raw_path = urlsplit(url).path or "/"
        path = raw_path.lower()
        ctype = (content_type or "").lower()
        if path.endswith(".map"):
            return "a client-side source map"
        if path.endswith(_JS_SUFFIXES):
            return "client-side JavaScript"
        if path == "/.env" or path.endswith("/.env"):
            return "/.env"
        if "json" in ctype or path.endswith(".json"):
            return "a public JSON response"
        if path.endswith((".yml", ".yaml", ".tf", ".tfvars", ".ini", ".conf", ".cfg")):
            return "a public configuration file"
        if path.endswith((".md", ".txt", ".xml", ".webmanifest")):
            return f"public file {raw_path}"
        if "html" in ctype:
            return "the page HTML"
        return f"{raw_path}" if raw_path != "/" else "the public home page"

    def _report_secrets(
        self,
        ctx: ScanContext,
        matches: Sequence[SecretMatch],
        status_by_url: dict[str, int | None],
        content_type_by_url: dict[str, str],
        scanner: SecretScanner,
    ) -> int:
        """Create one finding per (signature_id, primary source) and return the count."""
        signatures = {s.id: s for s in scanner.signatures}
        grouped: dict[str, list[SecretMatch]] = {}
        for match in matches:
            grouped.setdefault(match.signature_id, []).append(match)

        created = 0
        for signature_id, group in grouped.items():
            # Prefer a body that was actually served with HTTP 200 as the primary source.
            group.sort(
                key=lambda m: (
                    status_by_url.get(m.source_url) != 200,
                    -m.confidence,
                    m.source_url,
                )
            )
            primary = group[0]
            signature = signatures.get(signature_id)
            severity = _SEVERITY_MAP.get(primary.severity, Severity.MEDIUM)
            occurrences: list[str] = []
            for match in group:
                if match.source_url and match.source_url not in occurrences:
                    occurrences.append(match.source_url)
            occurrences = occurrences[:MAX_OCCURRENCES]

            label = self._location_label(
                primary.source_url, content_type_by_url.get(primary.source_url, "")
            )
            title = f"{primary.name} exposed in {label}"
            # CONFIRMED only when at least one occurrence sits in a live 200-OK response.
            validated = any(status_by_url.get(url) == 200 for url in occurrences)

            description = self._secret_description(primary, occurrences, validated)
            evidence = [
                EvidenceRecord(
                    type="code_reference",
                    request=f"GET {primary.source_url}",
                    response=primary.context,
                    path=primary.source_url,
                    meta={
                        "signature": primary.signature_id,
                        "masked_value": primary.masked_value,
                        "confidence": round(primary.confidence, 3),
                        "entropy": primary.entropy,
                        "line": primary.line,
                        "raw_masked": primary.masked_value,
                    },
                )
            ]
            meta = {
                "signature_id": primary.signature_id,
                "category": primary.category,
                "masked_value": primary.masked_value,
                "raw_masked": primary.masked_value,
                "entropy": primary.entropy,
                "line": primary.line,
                "confidence_factors": primary.confidence_factors,
                "occurrences": occurrences,
                "occurrence_count": len(group),
            }
            finding = ctx.add_finding(
                title=title,
                category=primary.category,
                severity=severity,
                description=description,
                affected_url=primary.source_url,
                affected_asset=urlsplit(primary.source_url).netloc or primary.source_url,
                phase=self.number,
                detection_method="signature-regex+entropy+context-rules",
                confidence=primary.confidence,
                evidence=evidence,
                impact=primary.impact
                or (signature.impact if signature else "")
                or "The credential may grant access to the associated service.",
                attack_scenario=(
                    "An unauthenticated attacker can read this public asset and reuse the "
                    "credential directly against the provider's API."
                ),
                remediation=primary.remediation
                or (signature.remediation if signature else "")
                or "Rotate the credential and remove it from public assets.",
                validation_status=(
                    ValidationStatus.CONFIRMED if validated else ValidationStatus.SUSPECTED
                ),
                cwe=list(primary.cwe),
                phase_key=self.key,
                tags=list(primary.tags) + ["secret", "exposure"],
                meta=meta,
            )
            if finding is not None:
                created += 1
        return created

    @staticmethod
    def _secret_description(
        primary: SecretMatch,
        occurrences: Sequence[str],
        validated: bool,
    ) -> str:
        others = [u for u in occurrences if u != primary.source_url]
        occurrence_text = ""
        if others:
            shown = ", ".join(others[:5])
            more = f" (+{len(others) - 5} more)" if len(others) > 5 else ""
            occurrence_text = f" The same value also appears at {shown}{more}."
        validation_text = (
            "The value was returned in a live HTTP 200 response by the target."
            if validated
            else "The body could not be confirmed as a live 200-OK response."
        )
        return (
            f"A value matching the '{primary.name}' signature ({primary.signature_id}) was found "
            f"in {primary.source_url} at line {primary.line}. "
            f"Detected by regex signature matching with Shannon-entropy confirmation "
            f"(entropy {primary.entropy} bits/char, confidence {primary.confidence:.2f}). "
            f"Masked value: {primary.masked_value}. "
            f"Category: {primary.category}.{occurrence_text} {validation_text} "
            "Potential secret — not verified as live/active by the scanner."
        )

    # ------------------------------------------------------------------ #
    # Sensitive-data findings
    # ------------------------------------------------------------------ #
    def _report_sensitive(self, ctx: ScanContext, matches: Sequence[SensitiveMatch]) -> int:
        """Create one finding per (kind, host) and return the count."""
        buckets: dict[tuple[str, str], list[SensitiveMatch]] = {}
        for match in matches:
            host = urlsplit(match.source_url).netloc.lower() or match.source_url
            buckets.setdefault((match.kind, host), []).append(match)

        created = 0
        for (kind, host), group in buckets.items():
            rule = _KIND_RULES.get(kind) or {
                "severity": Severity.INFO,
                "title": f"{group[0].name} Disclosed",
                "impact": "Internal detail is exposed to unauthenticated clients.",
            }
            group.sort(key=lambda m: (-m.confidence, m.source_url))
            primary = group[0]
            severity = rule["severity"]
            if kind not in STRUCTURAL_KINDS:
                severity = Severity.INFO

            distinct: list[str] = []
            for match in group:
                # Some patterns (verbose errors, source maps) match long spans; keep the
                # stored preview readable and bounded.
                value = (match.masked_value or "").strip()
                if len(value) > MAX_STORED_VALUE_CHARS:
                    value = value[:MAX_STORED_VALUE_CHARS] + "..."
                if value and value not in distinct:
                    distinct.append(value)
            urls: list[str] = []
            for match in group:
                if match.source_url and match.source_url not in urls:
                    urls.append(match.source_url)
            urls = urls[:MAX_OCCURRENCES]

            title = f"{rule['title']} ({host})" if host else rule["title"]
            values_text = ", ".join(distinct[:6])
            more = f" (+{len(distinct) - 6} more)" if len(distinct) > 6 else ""
            description = (
                f"{primary.description or primary.name} Found in {len(urls)} public "
                f"document(s) on {host or primary.source_url}. "
                f"Distinct values: {values_text}{more}. "
                f"Detected by the sensitive-data pattern '{primary.pattern_id}' "
                f"(confidence {primary.confidence:.2f})."
            )
            evidence = [
                EvidenceRecord(
                    type="code_reference",
                    request=f"GET {primary.source_url}",
                    response=primary.context,
                    path=primary.source_url,
                    meta={
                        "kind": primary.kind,
                        "pattern": primary.pattern_id,
                        "line": primary.line,
                        "occurrences": urls,
                    },
                )
            ]
            meta = {
                "kind": primary.kind,
                "pattern_id": primary.pattern_id,
                "masked_value": primary.masked_value,
                "values": distinct[:20],
                "count": len(distinct),
                "occurrences": urls,
                "line": primary.line,
            }
            finding = ctx.add_finding(
                title=title,
                category=primary.category,
                severity=severity,
                description=description,
                affected_url=primary.source_url,
                affected_asset=host or primary.source_url,
                phase=self.number,
                detection_method=f"sensitive-pattern:{primary.pattern_id}",
                confidence=primary.confidence,
                evidence=evidence,
                impact=rule["impact"],
                attack_scenario=(
                    "An attacker uses this internal detail to refine targeting, "
                    "fingerprint the stack or enumerate internal services."
                ),
                remediation=primary.remediation
                or _DEFAULT_REMEDIATION.get(primary.kind, "Remove the detail from public responses."),
                validation_status=ValidationStatus.CONFIRMED,
                cwe=list(primary.cwe),
                phase_key=self.key,
                tags=list(primary.tags) + ["sensitive-information"],
                meta=meta,
            )
            if finding is not None:
                created += 1
        return created


__all__ = ["Phase04SensitiveInformation", "MAX_DOCUMENTS", "WELL_KNOWN_FILES"]
