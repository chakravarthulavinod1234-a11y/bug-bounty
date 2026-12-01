"""Phase 5 - Common Disclosure Locations.

Bounded, HEAD-first probing of the locations that historically leak the most:
dotfiles, VCS metadata, backups, database dumps, CI definitions, debug consoles
and API specifications.

Design notes
------------
* **Nothing is reported on a 200 alone.**  Each response is validated against
  ``intelligence/rules/disclosure_rules.json``; SPA fallbacks (an app returning
  its home page for every unknown path) are detected from a per-origin baseline
  and discarded.
* **Bounded by construction.**  A global request budget of
  ``min(400, 60 * origins)`` is shared by every origin through
  :class:`~.probes.RequestBudget`; archives are never downloaded (``HEAD`` only,
  with a 512-byte magic-byte fallback when the server refuses ``HEAD``), and each
  ``GET`` is capped by the entry's ``max_bytes``.
* **Honest coverage.**  When the budget runs out the phase returns ``partial``
  and states exactly how many paths were left unprobed.

Every discovered body is handed to ``ctx.remember`` so phase 4 can run its secret
engine over it - that is how an exposed ``.env`` becomes a *secret* finding and
not merely a "this file exists" note.
"""

from __future__ import annotations

import asyncio
from typing import Any

from scanner.detection import intel
from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.records import PhaseResult

from scanner.phases.phase05_disclosure_locations import findings as finding_helpers
from scanner.phases.phase05_disclosure_locations import probes as probe_helpers
from scanner.phases.phase05_disclosure_locations.validators import (
    DisclosureValidator,
    OriginBaseline,
    build_baseline,
)

DEFAULT_WORDLIST = "wordlists/disclosure_paths.json"
DEFAULT_RULES = "rules/disclosure_rules.json"

#: Categories collapsed into one informational finding per origin.
COLLAPSE_CATEGORIES = {"metadata"}


class Phase05DisclosureLocations(BasePhase):
    number = 5
    key = "disclosure_locations"
    name = "Common Disclosure Locations"
    description = (
        "Bounded probing of .env, VCS metadata, backups, CI/CD, debug consoles and "
        "API documentation with content validation and SPA fallback rejection"
    )

    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        settings = ctx.settings
        if not getattr(settings, "enable_disclosure_probing", True):
            return PhaseResult.skipped("Disclosure probing disabled in settings")

        # NOTE: intel.load() is lru_cache'd, so pass no unhashable defaults.
        rules_raw = intel.load(DEFAULT_RULES)
        wordlist = intel.load(DEFAULT_WORDLIST)
        if not isinstance(wordlist, list) or not wordlist:
            return PhaseResult.unsupported(
                "Disclosure wordlist unavailable",
                limitations=[f"intelligence/{DEFAULT_WORDLIST} is missing or empty"],
            )
        rules: dict[str, Any] = rules_raw if isinstance(rules_raw, dict) else {}

        validator = DisclosureValidator(rules)
        entries = probe_helpers.load_entries(wordlist, validator)
        if not entries:
            return PhaseResult.unsupported(
                "Disclosure wordlist contained no valid entries",
                limitations=["no wordlist entry passed schema validation"],
            )

        origins = self._origins(ctx)
        stats = probe_helpers.ProbeStats(paths_considered=len(entries) * len(origins))
        stats.budget = probe_helpers.request_budget(len(origins), len(entries))
        budget = probe_helpers.RequestBudget(limit=stats.budget)
        await self._say(
            ctx,
            f"Probing {len(entries)} disclosure locations across {len(origins)} origin(s) "
            f"(budget {stats.budget} requests)",
        )

        baselines = await self._baselines(ctx, origins)
        promoter = finding_helpers.CredentialPromoter(rules)

        findings_added = 0
        unprobed_origins: list[str] = []
        exhausted = False

        for origin in origins:
            await ctx.checkpoint()
            if budget.exhausted:
                exhausted = True
                unprobed_origins.append(origin)
                stats.paths_skipped_budget += len(entries)
                continue
            baseline = baselines.get(origin)
            hits, skipped = await self._probe_origin(
                ctx, origin, entries, validator, baseline, promoter, budget, stats
            )
            stats.paths_skipped_budget += skipped
            if skipped:
                exhausted = True
                unprobed_origins.append(origin)

            # Register endpoints/documents first so downstream phases see them
            # even if a later origin is cut short by the budget.
            for hit in hits:
                finding_helpers.register_endpoint(ctx, hit)
                finding_helpers.store_document(ctx, hit)

            findings_added += self._emit_findings(ctx, origin, hits, rules)

        stats.requests = budget.used
        stats.found = findings_added
        summary = (
            f"{findings_added} disclosure finding(s) from {stats.paths_probed} probed path(s) "
            f"on {len(origins)} origin(s) using {stats.requests} request(s) "
            f"({stats.soft404_rejected} soft-404 and {stats.validation_rejected} "
            f"content-validation rejection(s))"
        )

        limitations: list[str] = []
        if exhausted:
            limitations.append(
                f"Request budget of {stats.budget} exhausted: {stats.paths_skipped_budget} "
                f"path(s) were not probed"
                + (f" on {', '.join(unprobed_origins)}" if unprobed_origins else "")
            )
            for origin in unprobed_origins:
                ctx.graph.add_limitation(self.key, f"disclosure probing incomplete for {origin}")
        if stats.request_errors:
            limitations.append(
                f"{stats.request_errors} probe request(s) failed at the transport level "
                "and produced no verdict"
            )
        counts: dict[str, Any] = stats.as_dict()
        counts["origins"] = len(origins)
        counts["entries"] = len(entries)

        # A couple of transient transport failures are reported as a limitation;
        # a systematic failure rate means the coverage claim is not safe.
        degraded = stats.request_errors >= 3 and stats.request_errors > max(
            2, stats.requests // 50
        )
        if exhausted or degraded:
            return PhaseResult.partial(summary, limitations=limitations, **counts)
        return PhaseResult.completed(summary, **counts)

    # ------------------------------------------------------------------ #
    # findings
    # ------------------------------------------------------------------ #
    def _emit_findings(
        self,
        ctx: ScanContext,
        origin: str,
        hits: list[finding_helpers.DisclosureHit],
        rules: dict[str, Any],
    ) -> int:
        """Emit findings for one origin, collapsing low-value metadata files.

        Trailing-slash twins (``/actuator/env`` and ``/actuator/env/``) are the same
        resource on most stacks, so only the canonical (shorter) form is reported.
        """
        added = 0
        canonical: dict[str, finding_helpers.DisclosureHit] = {}
        for hit in hits:
            key = hit.path.rstrip("/") or "/"
            current = canonical.get(key)
            if current is None or len(hit.path) < len(current.path):
                canonical[key] = hit

        metadata: list[finding_helpers.DisclosureHit] = []
        for hit in canonical.values():
            if hit.category in COLLAPSE_CATEGORIES:
                metadata.append(hit)
                continue
            if finding_helpers.build_finding(ctx, hit, rules):
                added += 1

        if len(metadata) == 1:
            # A single metadata file is not worth a collapsed row.
            if finding_helpers.build_finding(ctx, metadata[0], rules):
                added += 1
        elif metadata:
            if finding_helpers.build_metadata_finding(ctx, origin, metadata, rules):
                added += 1
        return added

    # ------------------------------------------------------------------ #
    # origins / baselines
    # ------------------------------------------------------------------ #
    def _origins(self, ctx: ScanContext) -> list[str]:
        origins: list[str] = []
        for origin in ctx.graph.live_origins() or []:
            clean = (origin or "").rstrip("/")
            if clean and clean not in origins and ctx.scope.can_request(clean):
                origins.append(clean)
        fallback = ctx.scope.origin.rstrip("/")
        if fallback and fallback not in origins:
            origins.insert(0, fallback)
        return origins

    async def _baselines(self, ctx: ScanContext, origins: list[str]) -> dict[str, OriginBaseline]:
        """Fetch each origin's home page once to detect SPA/soft-404 behaviour."""
        baselines: dict[str, OriginBaseline] = {}

        async def _one(origin: str) -> None:
            home_url = origin + "/"
            try:
                resp = await ctx.http.fetch(
                    home_url, max_bytes=min(400_000, ctx.settings.max_response_bytes)
                )
            except Exception as exc:  # pragma: no cover - a baseline must never break the phase
                ctx.logger.debug("phase5 baseline fetch failed for %s: %s", origin, exc)
                return
            if resp.ok and resp.text:
                baselines[origin] = build_baseline(origin, home_url, resp)

        if origins:
            await asyncio.gather(*(_one(origin) for origin in origins))
        return baselines

    # ------------------------------------------------------------------ #
    # probing
    # ------------------------------------------------------------------ #
    async def _probe_origin(
        self,
        ctx: ScanContext,
        origin: str,
        entries: list[dict[str, Any]],
        validator: DisclosureValidator,
        baseline: OriginBaseline | None,
        promoter: finding_helpers.CredentialPromoter,
        budget: probe_helpers.RequestBudget,
        stats: probe_helpers.ProbeStats,
    ) -> tuple[list[finding_helpers.DisclosureHit], int]:
        """Probe one origin, bounded by the shared budget. Returns (hits, skipped)."""
        concurrency = max(1, min(int(ctx.settings.concurrency), 8))
        semaphore = asyncio.Semaphore(concurrency)
        skipped = 0

        async def _run(entry: dict[str, Any]) -> finding_helpers.DisclosureHit | None:
            nonlocal skipped
            if not await budget.reserve():
                skipped += 1
                return None
            spec = probe_helpers.plan(entry, origin, validator)
            async with semaphore:
                await ctx.checkpoint()
                try:
                    return await self._probe_one(ctx, spec, validator, baseline, promoter, stats, budget)
                except asyncio.CancelledError:  # pragma: no cover - propagate cancellation
                    raise
                except Exception as exc:  # pragma: no cover - defensive
                    ctx.logger.debug("phase5 probe failed %s: %s", spec.url, exc)
                    return None

        results = await asyncio.gather(*(_run(entry) for entry in entries))
        hits = [hit for hit in results if hit is not None]
        return hits, skipped

    async def _probe_one(
        self,
        ctx: ScanContext,
        spec: probe_helpers.ProbeSpec,
        validator: DisclosureValidator,
        baseline: OriginBaseline | None,
        promoter: finding_helpers.CredentialPromoter,
        stats: probe_helpers.ProbeStats,
        budget: probe_helpers.RequestBudget,
    ) -> finding_helpers.DisclosureHit | None:
        """Perform and validate a single path probe."""
        if spec.verb == "HEAD":
            return await self._probe_head(ctx, spec, validator, baseline, stats, budget)

        stats.get_requests += 1
        resp = await ctx.http.fetch(spec.url, method="GET", max_bytes=spec.max_bytes)
        if not resp.ok:
            stats.request_errors += 1
            return None
        stats.paths_probed += 1
        if resp.status == 200:
            stats.responses_ok += 1
        return self._validate_body(spec, resp, validator, baseline, promoter, stats)

    async def _probe_head(
        self,
        ctx: ScanContext,
        spec: probe_helpers.ProbeSpec,
        validator: DisclosureValidator,
        baseline: OriginBaseline | None,
        stats: probe_helpers.ProbeStats,
        budget: probe_helpers.RequestBudget,
    ) -> finding_helpers.DisclosureHit | None:
        """Archive/binary probe: HEAD first, never a full body download."""
        stats.head_requests += 1
        resp = await ctx.http.fetch(spec.url, method="HEAD", max_bytes=1024)
        if not resp.ok:
            stats.request_errors += 1
            return None
        stats.paths_probed += 1
        if resp.status == 200:
            stats.responses_ok += 1

        # Some servers refuse HEAD (405/501) or hide files from it (403). A
        # 512-byte GET is enough for the magic bytes and still never downloads
        # the archive itself.
        if not probe_helpers.head_fallback_allowed(resp.status, validator):
            return self._validate_head(spec, resp, stats)
        if not await budget.reserve():
            return None
        stats.get_requests += 1
        prefix = await ctx.http.fetch(spec.url, method="GET", max_bytes=probe_helpers.HEAD_SUBSTITUTE_BYTES)
        if not prefix.ok:
            stats.request_errors += 1
            return None
        if prefix.status == 200:
            stats.responses_ok += 1
        hit = self._validate_body(spec, prefix, validator, baseline, None, stats, head_substitute=True)
        if hit is not None:
            hit.truncated = True
            hit.content_length = _content_length(prefix) or hit.content_length
        return hit

    def _validate_body(
        self,
        spec: probe_helpers.ProbeSpec,
        resp: Any,
        validator: DisclosureValidator,
        baseline: OriginBaseline | None,
        promoter: finding_helpers.CredentialPromoter | None,
        stats: probe_helpers.ProbeStats,
        *,
        head_substitute: bool = False,
    ) -> finding_helpers.DisclosureHit | None:
        """Validate a fetched body against the rule book."""
        outcome = validator.validate(
            path=spec.path,
            expect=spec.expect,
            body=resp.text,
            content_type=resp.content_type,
            status=resp.status,
            baseline=baseline,
            truncated=resp.truncated or head_substitute,
        )
        if not outcome.ok:
            if outcome.detail.get("soft_404"):
                stats.soft404_rejected += 1
            else:
                stats.validation_rejected += 1
            return None
        credential = ""
        if promoter is not None and spec.category in finding_helpers.CREDENTIAL_CATEGORIES:
            credential = promoter.detect(resp.text)
        return finding_helpers.DisclosureHit(
            url=resp.url or spec.url,
            path=spec.path,
            category=spec.category,
            severity=spec.severity,
            expect=spec.expect,
            confidence=outcome.confidence,
            keys=outcome.keys[:40],
            content_length=len(resp.text or ""),
            status=resp.status,
            detail=outcome.detail | {"reason": outcome.reason},
            credential_hit=credential,
            resp=resp,
            truncated=resp.truncated or head_substitute,
        )

    def _validate_head(
        self,
        spec: probe_helpers.ProbeSpec,
        resp: Any,
        stats: probe_helpers.ProbeStats,
    ) -> finding_helpers.DisclosureHit | None:
        """Validate an archive/binary probe from headers only (no body download)."""
        if resp.status != 200:
            return None
        length = _content_length(resp)
        content_type = (resp.content_type or "").lower()
        if length <= 0:
            # A zero/unknown-length 200 is not evidence of an archive.
            return None
        # An HTML/JSON catch-all that answers every path with the home page must
        # never be mistaken for an archive.
        if "html" in content_type or "json" in content_type or "javascript" in content_type:
            return None
        if spec.expect == "archive" and content_type:
            if not _content_type_suggests_archive(content_type):
                return None
        if spec.expect == "binary" and not content_type:
            return None
        return finding_helpers.DisclosureHit(
            url=resp.url or spec.url,
            path=spec.path,
            category=spec.category,
            severity=spec.severity,
            expect=spec.expect,
            confidence=0.6,
            keys=[],
            content_length=length,
            status=resp.status,
            detail={
                "reason": (
                    f"HEAD {resp.status}, Content-Length {length}, "
                    f"type {content_type or 'unknown'} (body not downloaded)"
                ),
                "head_only": True,
            },
            resp=resp,
        )


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #


def _content_length(resp: Any) -> int:
    raw = resp.header("content-length") if hasattr(resp, "header") else ""
    try:
        return int(str(raw).strip())
    except (TypeError, ValueError):
        return len(getattr(resp, "text", "") or "")


def _content_type_suggests_archive(content_type: str) -> bool:
    ctype = (content_type or "").lower()
    return any(token in ctype for token in ("zip", "gzip", "tar", "rar", "7z", "octet-stream"))


__all__ = ["Phase05DisclosureLocations"]
