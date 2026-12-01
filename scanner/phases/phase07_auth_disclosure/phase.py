"""Phase 7 - Authentication & Authorization Disclosure.

Probes the anonymous metadata surface of the target: profile/session endpoints that
answer without credentials, cookies and their attributes, JWTs readable by anonymous
clients, tenant/role identifiers and object-reference candidates.

Anonymous-first by design
-------------------------
No credential is ever guessed or created. If the operator supplies
``options["auth_accounts"]``, those accounts are replayed against a bounded endpoint
list purely to *diff* response bodies for privilege review; without them the phase
records that role comparison was skipped.

The phase never claims an authentication or authorization bypass. It reports what was
observed being disclosed, and marks object-level leads ``needs_manual_verification``.
"""

from __future__ import annotations

import json
import logging
import re
from typing import Any

from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.http import HttpResponse
from scanner.engine.records import (
    EvidenceRecord,
    PhaseResult,
    Severity,
    ValidationStatus,
)
from scanner.phases.phase07_auth_disclosure.analyzer import (
    AnonymousProbe,
    OriginAuthAnalysis,
    flatten,
)
from scanner.phases.phase07_auth_disclosure.rules import AuthRules, load_auth_rules

logger = logging.getLogger(__name__)

#: Documents scanned for embedded JWTs (public JS only - already cached by earlier phases).
MAX_ASSET_DOCUMENTS = 25
#: Extra JS files Phase 7 may fetch itself when the cache has too little JavaScript.
MAX_ASSET_FETCHES = 8

_SCRIPT_SRC_RE = re.compile(
    r"<script\b[^>]*?\bsrc\s*=\s*[\"']([^\"'#>]+)[\"']", re.IGNORECASE
)


def _script_sources(html: str, origin: str) -> list[str]:
    """Extract ``<script src>`` URLs from HTML (regex only, no JS execution)."""
    out: list[str] = []
    for raw in _SCRIPT_SRC_RE.findall(html or ""):
        candidate = raw.strip()
        if not candidate or candidate.startswith(("data:", "blob:")):
            continue
        if candidate.startswith("//"):
            candidate = f"{origin.split('://')[0]}:{candidate}"
        elif candidate.startswith("/"):
            candidate = origin.rstrip("/") + candidate
        elif not candidate.lower().startswith(("http://", "https://")):
            candidate = origin.rstrip("/") + "/" + candidate.lstrip("./")
        if candidate not in out:
            out.append(candidate)
    return out


class Phase07AuthDisclosure(BasePhase):
    number = 7
    key = "auth_disclosure"
    name = "Authentication & Authorization Disclosure"
    description = (
        "Anonymous user data, PII, JWT claims, cookie attributes, session metadata and "
        "sequential object references"
    )

    async def run(self, ctx: ScanContext) -> PhaseResult:
        if not ctx.settings.enable_auth_checks:
            return PhaseResult.skipped("Authentication checks disabled in settings")

        rules = load_auth_rules()
        origins = self._origins(ctx)
        if not origins:
            return PhaseResult.skipped("No live origin available for authentication checks")

        logger.info("phase07 probing authentication disclosure for %d origin(s)", len(origins))
        await self._say(ctx, f"Probing anonymous auth surface on {len(origins)} origin(s)")

        asset_documents = await self._collect_asset_documents(ctx)
        accounts = self._auth_accounts(ctx)

        stats: dict[str, Any] = {
            "origins": len(origins),
            "endpoints_checked": 0,
            "anonymous_data_endpoints": 0,
            "cookies_flagged": 0,
            "jwt_tokens_found": 0,
            "issues_by_type": {},
            "requests_made": 0,
            "set_cookie_observed": 0,
        }
        limitations: list[str] = []
        analyses: dict[str, OriginAuthAnalysis] = {}

        for origin in origins:
            ctx.check_cancelled()
            analysis = OriginAuthAnalysis(origin=origin, rules=rules)
            try:
                collected = await self._probe_origin(ctx, origin, analysis, rules)
            except Exception as exc:  # pragma: no cover - per-origin isolation
                logger.warning("phase07 probing failed for %s: %s", origin, exc)
                limitations.append(f"Auth probing failed for {origin}: {exc}")
                continue
            stats["requests_made"] += collected["requests"]
            limitations.extend(collected["limitations"])

            if asset_documents:
                analysis.add_asset_jwts(asset_documents)
            if accounts:
                diff = await self._compare_accounts(ctx, origin, accounts, rules)
                analysis.account_diff.extend(diff["diffs"])
                stats["requests_made"] += diff["requests"]
                limitations.extend(diff["limitations"])

            analyses[origin] = analysis
            origin_stats = analysis.stats()
            stats["endpoints_checked"] += origin_stats["probes"]
            stats["anonymous_data_endpoints"] += origin_stats["anonymous_data_endpoints"]
            stats["cookies_flagged"] += origin_stats["cookies_flagged"]
            stats["jwt_tokens_found"] += origin_stats["jwt_tokens_found"]
            stats["set_cookie_observed"] = stats.get("set_cookie_observed", 0) + origin_stats[
                "set_cookie_observed"
            ]
            if origin_stats["anonymous_data_endpoints"] and not origin_stats["set_cookie_observed"]:
                limitations.append(
                    f"{origin} issued no Set-Cookie header on the probed endpoints, so cookie "
                    "attribute analysis could not cover an authenticated session"
                )

            for issue in analysis.build_issues():
                ctx.check_cancelled()
                if self._emit(ctx, issue, analysis):
                    stats["findings_emitted"] = stats.get("findings_emitted", 0) + 1
                stats["issues_by_type"][issue["kind"]] = (
                    stats["issues_by_type"].get(issue["kind"], 0) + 1
                )
            await ctx.checkpoint()

        if not accounts:
            limitations.append(
                "Role comparison was skipped: no auth_accounts were supplied in scan options"
            )

        if analyses:
            snapshot = {
                origin: {
                    "stats": a.stats(),
                    "probes": [
                        {
                            "url": p.url,
                            "status": p.status,
                            "label": p.label,
                            "expectation": p.expectation,
                            "content_type": p.content_type,
                        }
                        for p in a.probes
                    ],
                    "pii_fields": {
                        k: {"severity": v["severity"], "urls": sorted(v["urls"])[:5]}
                        for k, v in a.pii_hits.items()
                    },
                    "identifier_fields": {
                        k: {"severity": v["severity"], "urls": sorted(v["urls"])[:5]}
                        for k, v in a.identifier_hits.items()
                    },
                    "cookies": [
                        {"name": c.name, "attributes": c.attributes, "problems": c.problems}
                        for c in a.cookies[:20]
                    ],
                    "jwts": [
                        {
                            "source": j.source,
                            "url": j.url,
                            "token_prefix": j.token_prefix,
                            "header": j.header,
                            "claims": j.claims,
                        }
                        for j in a.jwts[:10]
                    ],
                    "sequential_refs": a.sequential_refs[:5],
                    "role_model": a.role_model,
                    "auth_required_endpoints": [p.url for p in a.unauth_probes][:20],
                }
                for origin, a in analyses.items()
            }
            ctx.save_evidence("auth_surface.json", _json(snapshot), subdir="phase07")

        stats["unique_findings"] = len(
            [f for f in ctx.graph.findings.values() if f.detection_phase_key == self.key]
        )
        stats["findings"] = stats.pop("findings_emitted", 0)
        stats["issues_before_dedup"] = sum(stats["issues_by_type"].values())
        stats["auth_rules"] = len(rules.endpoint_specs)

        if not analyses:
            return PhaseResult.failed(
                "Auth disclosure probing collected no response",
                error="no responses collected",
            )

        message = (
            f"Checked {stats['endpoints_checked']} anonymous auth endpoint(s); "
            f"{stats['anonymous_data_endpoints']} answered with data; "
            f"produced {stats['findings']} finding(s)"
        )
        if limitations:
            return PhaseResult.partial(message, limitations=limitations, **stats)
        return PhaseResult.completed(message, **stats)

    # ------------------------------------------------------------------ #
    # Probing
    # ------------------------------------------------------------------ #
    async def _probe_origin(
        self, ctx: ScanContext, origin: str, analysis: OriginAuthAnalysis, rules: AuthRules
    ) -> dict[str, Any]:
        """Probe the bounded list of candidate auth endpoints for one origin."""
        requests = 0
        missing: list[str] = []
        limitations: list[str] = []
        candidates = rules.endpoint_specs
        budget = rules.max_probes
        if len(candidates) > budget:
            limitations.append(
                f"{len(candidates) - budget} candidate auth endpoint(s) on {origin} skipped "
                f"(cap {budget} per origin)"
            )
            candidates = candidates[:budget]

        not_found = 0
        for spec in candidates:
            ctx.check_cancelled()
            url = origin + str(spec["path"])
            if ctx.scope.normalize_url(url) is None:
                continue
            resp = await ctx.http.fetch(url, use_cache=False)
            requests += 1
            probe = AnonymousProbe(
                url=resp.url or url,
                label=str(spec.get("label") or spec["path"]),
                status=resp.status,
                content_type=resp.content_type,
                payload=resp.json() if resp.ok and "json" in (resp.content_type or "").lower() else None,
                response=resp,
                expectation=str(spec.get("expect") or ""),
            )
            analysis.add_probe(probe)
            if resp.status is None or resp.status >= 500:
                not_found += 1
            elif resp.status == 404:
                not_found += 1
                missing.append(url)
            elif resp.status == 200:
                # Remember anonymous data bodies so later phases can mine them.
                ctx.remember(resp, source=self.key)
                logger.debug("anonymous data at %s", resp.url)

        if missing:
            analysis.missing_probes = missing[:20]
        if not_found == len(candidates):
            limitations.append(
                f"No candidate authentication endpoint answered on {origin} "
                "(all 404/error) - the anonymous auth surface may be undiscovered"
            )
        return {"requests": requests, "limitations": limitations}

    def _origins(self, ctx: ScanContext) -> list[str]:
        origins: list[str] = []
        for origin in ctx.graph.live_origins():
            if origin:
                normalized = origin.rstrip("/")
                if normalized not in origins:
                    origins.append(normalized)
        fallback = ctx.scope.origin.rstrip("/")
        if fallback not in origins:
            origins.insert(0, fallback)
        return origins[: ctx.settings.max_hosts]

    def _asset_documents(self, ctx: ScanContext) -> list[tuple[str, str]]:
        """Public JS/HTML documents already cached by earlier phases (bounded)."""
        documents: list[tuple[str, str]] = []
        for record in ctx.graph.documents.values():
            ctype = (record.content_type or "").lower()
            if "javascript" not in ctype and "html" not in ctype:
                continue
            if not record.text:
                continue
            documents.append((record.url, record.text))
            if len(documents) >= MAX_ASSET_DOCUMENTS:
                break
        return documents

    async def _collect_asset_documents(self, ctx: ScanContext) -> list[tuple[str, str]]:
        """Public JS/HTML sources that may embed a JWT.

        Earlier phases usually cache the JS corpus, but Phase 7 must not depend on that
        ordering: when the cache holds too little JavaScript it fetches the registered
        JS URLs plus the ``<script src>`` targets of the home page itself (bounded, regex
        only - no JavaScript execution or link parsing).
        """
        documents = self._asset_documents(ctx)
        js_docs = [d for d in documents if d[0].lower().split("?", 1)[0].endswith((".js", ".mjs"))]
        if len(js_docs) >= 3:
            return documents

        budget = MAX_ASSET_FETCHES
        seen = {url for url, _ in documents}
        targets: list[str] = []
        for url in ctx.graph.js_urls():
            if url not in seen and ctx.scope.normalize_url(url) is not None:
                targets.append(url)
        if len(targets) < budget:
            home = await ctx.fetch_and_remember(ctx.target_url, source=self.key)
            for url in _script_sources(home.text or "", ctx.scope.origin):
                if url not in seen and url not in targets and ctx.scope.normalize_url(url) is not None:
                    targets.append(url)

        for url in targets[:budget]:
            ctx.check_cancelled()
            resp = await ctx.fetch_and_remember(url, source=self.key)
            if resp.ok and resp.text:
                documents.append((resp.url, resp.text))
        logger.debug("phase07 asset corpus: %d document(s)", len(documents))
        return documents[:MAX_ASSET_DOCUMENTS]

    def _auth_accounts(self, ctx: ScanContext) -> list[dict[str, Any]]:
        raw = ctx.options.get("auth_accounts") if ctx.options else None
        accounts: list[dict[str, Any]] = []
        if isinstance(raw, list):
            for index, item in enumerate(raw[:5]):
                if not isinstance(item, dict):
                    continue
                headers = item.get("headers")
                if not isinstance(headers, dict) or not headers:
                    continue
                accounts.append(
                    {
                        "label": str(item.get("label") or f"account{index + 1}"),
                        "headers": {str(k): str(v) for k, v in headers.items()},
                    }
                )
        return accounts

    async def _compare_accounts(
        self,
        ctx: ScanContext,
        origin: str,
        accounts: list[dict[str, Any]],
        rules: AuthRules,
    ) -> dict[str, Any]:
        """Replay a bounded endpoint list per account and diff the bodies."""
        requests = 0
        limitations: list[str] = []
        diffs: list[dict[str, Any]] = []
        candidates = rules.endpoint_specs[: rules.max_account_endpoints]
        for spec in candidates:
            url = origin + str(spec["path"])
            if ctx.scope.normalize_url(url) is None:
                continue
            baseline_resp = await ctx.http.fetch(url, use_cache=False)
            requests += 1
            if baseline_resp.status != 200:
                continue
            baseline = self._shape(baseline_resp)
            per_account: dict[str, Any] = {}
            for account in accounts:
                ctx.check_cancelled()
                resp = await ctx.http.fetch(
                    url, headers=account["headers"], use_cache=False
                )
                requests += 1
                if resp.status is None:
                    limitations.append(
                        f"Account '{account['label']}' replay of {url} failed: {resp.error}"
                    )
                    continue
                per_account[account["label"]] = {
                    "status": resp.status,
                    "keys": sorted(self._shape(resp).keys()),
                }
            shapes = list(per_account.values())
            if len(shapes) < 2:
                continue
            if any(s["status"] != shapes[0]["status"] for s in shapes) or any(
                s["keys"] != shapes[0]["keys"] for s in shapes
            ):
                diffs.append(
                    {
                        "url": url,
                        "anonymous_keys": sorted(baseline.keys()),
                        "accounts": per_account,
                        "note": "Response shape/status differs by account - manual privilege review.",
                    }
                )
        return {"requests": requests, "diffs": diffs, "limitations": limitations}

    @staticmethod
    def _shape(resp: HttpResponse) -> dict[str, Any]:
        payload = resp.json()
        if payload is None:
            return {"<body>": len(resp.text or "")}
        return {key: True for key, _ in flatten(payload)}

    # ------------------------------------------------------------------ #
    # Findings
    # ------------------------------------------------------------------ #
    def _emit(
        self, ctx: ScanContext, issue: dict[str, Any], analysis: OriginAuthAnalysis
    ) -> bool:
        """Persist one auth-disclosure issue; returns True when it was newly added."""
        evidence = self._evidence(ctx, issue, analysis)
        affected_url = (issue.get("evidence_urls") or [analysis.origin])[0]
        status = issue.get("validation_status", ValidationStatus.CONFIRMED.value)
        if isinstance(status, str):
            status = ValidationStatus(status)
        added = ctx.add_finding(
            title=f"{issue['title']} [{analysis.origin}]",
            category=str(issue["kind"]),
            severity=Severity(issue["severity"]),
            description=str(issue["description"]),
            affected_url=affected_url,
            affected_asset=ctx.scope.root_host,
            phase=self.number,
            detection_method="anonymous_auth_surface_probe",
            confidence=float(issue.get("confidence", 0.85)),
            evidence=evidence,
            impact=str(issue.get("impact") or ""),
            attack_scenario=str(issue.get("attack_scenario") or ""),
            remediation=str(issue.get("remediation") or ""),
            validation_status=status,
            cwe=list(issue.get("cwe") or []),
            phase_key=self.key,
            tags=list(issue.get("tags") or []),
            meta=issue.get("meta") or {},
        )
        if added is None:
            logger.debug("duplicate auth finding suppressed: %s", issue["title"])
        return added is not None

    def _evidence(
        self, ctx: ScanContext, issue: dict[str, Any], analysis: OriginAuthAnalysis
    ) -> list[EvidenceRecord]:
        evidence: list[EvidenceRecord] = []
        extra = dict(issue.get("evidence_extra") or {})
        wanted = [u for u in (issue.get("evidence_urls") or []) if u]

        if issue.get("evidence_kind") == "asset":
            # JWT discovered in a public asset: evidence is the asset exchange, not a
            # profile endpoint.
            asset_url = str(extra.get("asset_url") or (wanted[0] if wanted else ""))
            asset_resp = self._asset_response(ctx, asset_url)
            if asset_resp is not None:
                evidence.append(ctx.http_evidence(asset_resp, extra=extra))
        else:
            for url in wanted[:2]:
                probe = next((p for p in analysis.probes if p.url == url), None)
                if probe is not None:
                    evidence.append(ctx.http_evidence(probe.response, extra=extra))

        if not evidence and analysis.probes:
            evidence.append(ctx.http_evidence(analysis.probes[0].response, extra=extra))
        # Structured detail survives even when the representative body is truncated,
        # and is the primary record for decoded JWT claims.
        evidence.append(
            EvidenceRecord(
                type="code_reference",
                request=f"GET {wanted[0] if wanted else analysis.origin}",
                response=_json(
                    {
                        "kind": issue["kind"],
                        "severity": issue["severity"],
                        "meta": issue.get("meta") or {},
                    }
                ),
                meta={
                    "decoded_claims": extra.get("claims"),
                    "token_prefix": extra.get("token_prefix"),
                    "token_snippet": extra.get("snippet"),
                },
            )
        )
        return evidence

    @staticmethod
    def _asset_response(ctx: ScanContext, url: str) -> HttpResponse | None:
        """Rebuild an ``HttpResponse`` for a document already cached in the graph."""
        record = ctx.graph.documents.get(url)
        if record is None:
            return None
        return HttpResponse(
            url=record.url,
            status=record.status,
            headers={str(k).lower(): str(v) for k, v in (record.headers or {}).items()},
            text=record.text or "",
            content_type=record.content_type or "",
            method="GET",
        )


def _json(value: Any) -> str:
    return json.dumps(value, indent=2, default=str, ensure_ascii=False)[:20000]
