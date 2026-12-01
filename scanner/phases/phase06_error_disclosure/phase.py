"""Phase 6 - Error-Based Information Disclosure.

Safe, bounded malformed-input probing.  Every request is a plain ``GET`` except at
most three ≤200-byte ``POST`` bodies aimed at endpoints that the crawler already
saw accepting ``POST`` and whose path is not in a mutating family
(``/import``, ``/upload``, ``/delete``, ``/checkout`` ...).

What is reported
----------------
A finding requires an *error signature* from
``intelligence/patterns/error_signatures.json`` in the response body - a 500 alone
is not disclosure.  Baseline responses are analysed too, because plenty of APIs
answer a well-formed request with a full stack trace on their own.

What is measured
----------------
``probes_run``, ``errors_triggered``, ``signatures_matched`` and
``targets_skipped`` are always reported so the phase can state its real coverage
instead of implying exhaustiveness.
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from typing import Any, Iterator
from urllib.parse import urlsplit

from scanner.detection import intel
from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.records import EndpointRecord, PhaseResult, Severity, ValidationStatus

from scanner.phases.phase06_error_disclosure import probes as probe_helpers
from scanner.phases.phase06_error_disclosure.signatures import (
    SignatureLibrary,
    SignatureMatch,
    is_error_status,
)

DEFAULT_SIGNATURES = "patterns/error_signatures.json"

#: Absolute ceiling on requests spent by this phase, whatever the target count.
MAX_PROBES = 200

#: Response bodies larger than this are not analysed for signatures.
MAX_ANALYSIS_BYTES = 120_000

#: Signature categories that count as disclosure even on a ``2xx`` response.
#: A healthy page linking to ``internal.local`` is not error disclosure; a 200 that
#: carries ``PDOException`` most certainly is.
ERROR_BODY_CATEGORIES = {
    "php", "sql", "python", "java", "dotnet", "node", "go", "ruby",
    "framework", "template", "filesystem", "source", "generic", "config",
}


@dataclass
class _TargetState:
    """Baseline information and counters for one selected endpoint."""

    target: probe_helpers.Target
    baseline: dict[str, Any] = field(default_factory=dict)
    baseline_resp: Any = None
    baseline_matches: list[SignatureMatch] = field(default_factory=list)
    probes_run: int = 0
    errors: int = 0


@dataclass
class _Hit:
    """One (signature, target) candidate before de-duplication."""

    match: SignatureMatch
    state: _TargetState
    resp: Any
    description: str


class Phase06ErrorDisclosure(BasePhase):
    number = 6
    key = "error_disclosure"
    name = "Error-Based Information Disclosure"
    description = (
        "Safe malformed-input probes (type confusion, invalid ids, Accept negotiation, "
        "truncated bodies) matched against framework/SQL/stack-trace signatures"
    )

    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        if not getattr(ctx.settings, "enable_error_probing", True):
            return PhaseResult.skipped("Error probing disabled in settings")

        library = SignatureLibrary(intel.load(DEFAULT_SIGNATURES))
        if len(library) == 0:
            return PhaseResult.unsupported(
                "Error signature library unavailable",
                limitations=[f"intelligence/{DEFAULT_SIGNATURES} is missing, empty or invalid"],
            )

        candidates = self._endpoint_candidates(ctx)
        targets = probe_helpers.build_targets(
            self._home(ctx),
            candidates,
            scope_check=ctx.scope.can_request,
            limit=probe_helpers.MAX_TARGETS,
            methods=self._method_map(ctx),
        )
        if not targets:
            return PhaseResult.skipped("No in-scope targets available for error probing")

        states: dict[str, _TargetState] = {t.url: _TargetState(target=t) for t in targets}

        # ---- 1. baselines: one GET per target -------------------------- #
        await self._baselines(ctx, states, library)

        # ---- 2. probe plan -------------------------------------------- #
        oversized = bool(getattr(ctx.settings, "enable_oversized_payload_tests", False))
        post_capable = {t.url for t in targets if t.method.upper() in {"POST", "PUT", "PATCH"}}
        plan_targets = [
            probe_helpers.Target(
                url=t.url,
                method="POST" if t.url in post_capable else "GET",
                reason=t.reason,
                params=t.params,
                content_type=t.content_type,
                is_home=t.is_home,
            )
            for t in targets
        ]
        probes = probe_helpers.plan_probes(
            plan_targets, enable_oversized=oversized, enable_post=bool(post_capable)
        )
        probes = [p for p in probes if probe_helpers.absolutely_safe(p)][:MAX_PROBES]

        await self._say(
            ctx,
            f"Error probing {len(targets)} target(s) with {len(probes)} probe(s)"
            + (" (oversized payload tests enabled)" if oversized else ""),
        )

        # ---- 3. run probes -------------------------------------------- #
        hits: list[_Hit] = list(self._baseline_hits(states))
        hits.extend(await self._run_probes(ctx, states, probes, library))

        # ---- 4. de-duplicate per (signature, target) and emit ---------- #
        best: dict[tuple[str, str], _Hit] = {}
        for hit in hits:
            key = (hit.match.id, hit.state.target.url)
            current = best.get(key)
            if current is None or Severity(hit.match.severity).rank < Severity(
                current.match.severity
            ).rank:
                best[key] = hit

        added = 0
        for hit in best.values():
            if self._emit(ctx, hit):
                added += 1

        probes_run = sum(state.probes_run for state in states.values())
        errors_triggered = sum(state.errors for state in states.values())
        stats: dict[str, Any] = {
            "targets": len(targets),
            "targets_skipped": max(0, len(candidates) - (len(targets) - 1)),
            "probes_run": probes_run,
            "baseline_requests": sum(1 for s in states.values() if s.baseline_resp is not None),
            "errors_triggered": errors_triggered,
            "signatures_matched": len(hits),
            "findings": added,
            "oversized_enabled": oversized,
            "signature_library": len(library),
        }
        summary = (
            f"{added} error-disclosure finding(s) from {probes_run} probe(s) on "
            f"{len(targets)} target(s); {errors_triggered} probe(s) reached an error state, "
            f"{len(hits)} signature match(es)"
        )

        limitations: list[str] = []
        if stats["targets_skipped"] > 0:
            limitations.append(
                f"{stats['targets_skipped']} in-scope endpoint(s) were not probed "
                f"(target cap {probe_helpers.MAX_TARGETS})"
            )
        if not oversized:
            limitations.append(
                "Oversized payload tests were skipped (enable_oversized_payload_tests=false)"
            )
        if not post_capable:
            limitations.append(
                "No POST-capable endpoint was known, so malformed-body probes were skipped"
            )

        if limitations:
            for text in limitations:
                ctx.graph.add_limitation(self.key, text)
            return PhaseResult.partial(summary, limitations=limitations, **stats)
        return PhaseResult.completed(summary, **stats)

    # ------------------------------------------------------------------ #
    # targets
    # ------------------------------------------------------------------ #
    def _home(self, ctx: ScanContext) -> str:
        """The home page URL, normalised to a path so a target with a path works."""
        url = ctx.target_url or ctx.scope.origin
        parts = urlsplit(url)
        if not parts.path:
            return url.rstrip("/") + "/"
        return url

    def _endpoint_candidates(self, ctx: ScanContext) -> list[str]:
        """Endpoint URLs from the graph, POST-capable ones first."""
        records: list[EndpointRecord] = list(ctx.graph.endpoints.values())
        records.sort(key=lambda r: (r.method.upper() not in {"POST", "PUT", "PATCH"}, r.url))
        return [r.url for r in records]

    def _method_map(self, ctx: ScanContext) -> dict[str, str]:
        """URL -> discovered HTTP method, so POST-only routes can be exercised."""
        return {record.url: (record.method or "GET").upper() for record in ctx.graph.endpoints.values()}

    # ------------------------------------------------------------------ #
    # baselines
    # ------------------------------------------------------------------ #
    async def _baselines(
        self, ctx: ScanContext, states: dict[str, _TargetState], library: SignatureLibrary
    ) -> None:
        """One bounded GET per target; the response is analysed for signatures."""
        semaphore = asyncio.Semaphore(max(1, min(int(ctx.settings.concurrency), 8)))

        async def _one(state: _TargetState) -> None:
            async with semaphore:
                await ctx.checkpoint()
                try:
                    resp = await ctx.http.fetch(
                        state.target.url,
                        method="GET",
                        max_bytes=min(MAX_ANALYSIS_BYTES, ctx.settings.max_response_bytes),
                    )
                except Exception as exc:  # pragma: no cover - baseline must not break the phase
                    ctx.logger.debug("phase6 baseline failed for %s: %s", state.target.url, exc)
                    return
                if not resp.ok:
                    return
                state.baseline_resp = resp
                state.baseline = probe_helpers.response_shape(resp)
                state.baseline_matches = _analyse(resp, library)

        await asyncio.gather(*(_one(state) for state in states.values()))
    # ------------------------------------------------------------------ #
    # probes
    # ------------------------------------------------------------------ #
    async def _run_probes(
        self,
        ctx: ScanContext,
        states: dict[str, _TargetState],
        probes: list[probe_helpers.Probe],
        library: SignatureLibrary,
    ) -> list[_Hit]:
        """Execute every probe exactly once and keep the meaningful outcomes."""
        semaphore = asyncio.Semaphore(max(1, min(int(ctx.settings.concurrency), 8)))
        hits: list[_Hit] = []

        async def _one(probe: probe_helpers.Probe) -> None:
            state = _state_for(probe, states)
            if state is None:
                return
            async with semaphore:
                await ctx.checkpoint()
                try:
                    resp = await ctx.http.fetch(
                        probe.url,
                        method=probe.method,
                        headers=probe.headers or None,
                        data=probe.body,
                        max_bytes=min(MAX_ANALYSIS_BYTES, ctx.settings.max_response_bytes),
                        use_cache=False,
                    )
                except Exception as exc:  # pragma: no cover - defensive
                    ctx.logger.debug("phase6 probe failed %s: %s", probe.url, exc)
                    return
            state.probes_run += 1
            if not resp.ok:
                return

            matches = _analyse(resp, library)
            fresh = _new_signatures(matches, state.baseline_matches)
            shape = probe_helpers.response_shape(resp)
            changed, why = probe_helpers.changed_into_error(
                state.baseline, shape, signatures_present=bool(fresh)
            )
            if is_error_status(resp.status):
                changed = True
                why = f"error status {resp.status}"
            if not changed:
                return
            state.errors += 1
            description = f"{probe.description} ({why})" if why else probe.description
            # Only signatures the baseline did not already contain are new
            # information attributable to this probe.
            for match in (fresh or matches):
                hits.append(_Hit(match=match, state=state, resp=resp, description=description))

        if probes:
            await asyncio.gather(*(_one(probe) for probe in probes))
        return hits

    # ------------------------------------------------------------------ #
    # findings
    # ------------------------------------------------------------------ #
    def _baseline_hits(self, states: dict[str, _TargetState]) -> Iterator[_Hit]:
        """Endpoints that already leak a stack trace on a plain, unmodified GET."""
        for state in states.values():
            if state.baseline_resp is None or not state.baseline_matches:
                continue
            for match in state.baseline_matches:
                yield _Hit(
                    match=match,
                    state=state,
                    resp=state.baseline_resp,
                    description="unmodified GET (the endpoint discloses this without any probe)",
                )

    def _emit(self, ctx: ScanContext, hit: _Hit) -> bool:
        match = hit.match
        state = hit.state
        resp = hit.resp
        url = state.target.url
        path = urlsplit(url).path or "/"
        try:
            severity = Severity(match.severity)
        except ValueError:  # pragma: no cover - library values are validated
            severity = Severity.LOW

        description = (
            f"Probe: {hit.description}. "
            f"Matched signature {match.id!r} ({match.name}, {match.category}) in the "
            f"{getattr(resp, 'status', 'n/a')} response for {path}. "
            f"Matched text: {match.matched_text!r}. "
            f"Impact: {match.impact}"
        )
        evidence = [
            ctx.http_evidence(
                resp,
                extra={
                    "probe": hit.description,
                    "signature": match.id,
                    "signature_name": match.name,
                    "matched_text": match.matched_text,
                    "cwe": match.cwe,
                    "target": url,
                },
            )
        ]
        record = ctx.add_finding(
            title=f"{match.name} disclosed at {path}",
            category="Error-Based Information Disclosure",
            severity=severity,
            description=description,
            affected_url=url,
            affected_asset=url,
            phase=6,
            detection_method=f"malformed-input error probe matched error signature {match.id}",
            confidence=match.confidence,
            evidence=evidence,
            impact=match.impact,
            attack_scenario=(
                "An attacker collects framework versions, file paths, query fragments and "
                "internal hostnames from error messages, then selects version-specific "
                "exploits or crafts injection payloads against the revealed schema."
            ),
            remediation=match.remediation,
            validation_status=(
                ValidationStatus.CONFIRMED
                if match.confidence >= 0.85
                else ValidationStatus.SUSPECTED
            ),
            cwe=match.cwe or ["CWE-209"],
            phase_key=self.key,
            tags=list(dict.fromkeys(["error-disclosure", match.category, *match.tags]))[:8],
            meta={
                "probe": hit.description,
                "signature": match.id,
                "signature_name": match.name,
                "signature_category": match.category,
                "status": getattr(resp, "status", None),
                "matched_text": match.matched_text,
                "target": url,
                "is_baseline": hit.description.startswith("unmodified GET"),
            },
        )
        return record is not None


# --------------------------------------------------------------------------- #
# module helpers
# --------------------------------------------------------------------------- #


def _analyse(resp: Any, library: SignatureLibrary) -> list[SignatureMatch]:
    """Signatures in a response body, filtered for *disclosure* relevance.

    Only signatures whose match is directly attributable to an error are kept for
    a ``2xx`` body (a healthy page that merely mentions ``admin.local`` in a link
    is not error disclosure), while an error status keeps every match.
    """
    body = (getattr(resp, "text", "") or "")[:MAX_ANALYSIS_BYTES]
    if not body:
        return []
    matches = library.analyse(body)
    if is_error_status(getattr(resp, "status", None)):
        return matches
    return [m for m in matches if m.category in ERROR_BODY_CATEGORIES]


def _new_signatures(
    matches: list[SignatureMatch], baseline: list[SignatureMatch]
) -> list[SignatureMatch]:
    """Signatures present now but absent from this target's baseline."""
    baseline_ids = {m.id for m in baseline}
    return [m for m in matches if m.id not in baseline_ids]


def _state_for(probe: probe_helpers.Probe, states: dict[str, _TargetState]) -> _TargetState | None:
    """Map a probe back to the target it was planned from."""
    direct = states.get(probe.url)
    if direct is not None:
        return direct
    base = probe.url.split("?", 1)[0]
    if base in states:
        return states[base]
    # Accept-negotiation probes keep the exact URL but are keyed by it, so this
    # is only needed for trailing-slash twins.
    for url, state in states.items():
        if base.rstrip("/") == url.rstrip("/"):
            return state
    return None


__all__ = ["Phase06ErrorDisclosure"]
