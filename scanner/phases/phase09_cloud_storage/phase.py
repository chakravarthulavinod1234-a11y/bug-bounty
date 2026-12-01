"""Phase 9 - Cloud & Storage Disclosure.

Discovers cloud storage buckets (S3, Azure Blob/File/Queue/Table, GCS, DigitalOcean
Spaces, Firebase, Supabase, MinIO/S3-compatible) and internal management interfaces
(Grafana, Kibana, Jenkins, Vault, Elasticsearch, ...) that are referenced by content the
scan already collected, then performs a small number of bounded, unauthenticated access
checks to distinguish three states:

``reference``
    The URL/identifier only appears in public content.
``accessible``
    A bounded unauthenticated GET returned ``200`` and the body has the provider's
    expected shape (e.g. an S3/GCS ``ListBucketResult``).
``exposure``
    ``accessible`` *and* the body contains at least one object entry, i.e. anonymous
    enumeration/download of objects is possible.

Safety: only GET/HEAD, ``max_bytes`` <= 4096, one listing page, no credentials, no object
downloads, per-host capped, and the whole phase bounded by
``intelligence/rules/cloud_rules.json``.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import urlsplit

from scanner.detection import intel
from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.http import HttpResponse, redact
from scanner.engine.records import EvidenceRecord, PhaseResult, Severity, ValidationStatus

CATEGORY_STORAGE = "Cloud Storage Disclosure"
CATEGORY_MANAGEMENT = "Cloud Management Interface Disclosure"

STATE_REFERENCE = "reference"
STATE_ACCESSIBLE = "accessible"
STATE_EXPOSURE = "exposure"

SEVERITY_BY_NAME: dict[str, Severity] = {
    "critical": Severity.CRITICAL,
    "high": Severity.HIGH,
    "medium": Severity.MEDIUM,
    "low": Severity.LOW,
    "informational": Severity.INFO,
    "info": Severity.INFO,
}

# Which graph asset kind best describes a management interface.
MANAGEMENT_ASSET_KINDS: dict[str, str] = {
    "grafana": "monitoring",
    "kibana": "monitoring",
    "prometheus": "monitoring",
    "elasticsearch": "monitoring",
    "opensearch": "monitoring",
    "jenkins": "admin_panel",
    "sonarqube": "admin_panel",
    "nexus_repository": "admin_panel",
    "artifactory": "admin_panel",
    "docker_registry": "admin_panel",
    "kubernetes_dashboard": "admin_panel",
    "rabbitmq_management": "admin_panel",
    "consul": "admin_panel",
    "nomad": "admin_panel",
    "vault": "service",
    "kafka_broker": "service",
    "redis_service": "service",
    "mongodb_service": "service",
    "postgres_service": "service",
    "mysql_service": "service",
    "couchdb": "service",
}


def _load_intel(relative: str, expected: type) -> Any:
    """Load an intelligence JSON file, tolerating a missing or wrong-shaped file.

    ``intel.load`` is ``lru_cache``d, so only hashable arguments may be passed.
    """
    data = intel.load(relative)
    if isinstance(data, expected):
        return data
    return expected()


@dataclass
class Reference:
    """One provider reference found in already-collected evidence."""

    provider: str
    display_name: str
    kind: str  # storage | management
    url: str
    host: str
    identifier: str  # bucket / account / host
    groups: dict[str, str]
    source_url: str
    origin: str
    snippet: str
    spec: dict[str, Any] = field(default_factory=dict)

    @property
    def identity(self) -> tuple[str, str]:
        return (self.provider, self.identifier.lower())


@dataclass
class _Budget:
    """Bounded request budget for cross-origin checks."""

    max_requests: int
    per_host_cap: int
    max_access_checks: int
    max_management_checks: int
    requests: int = 0
    access_checks: int = 0
    management_checks: int = 0
    per_host: dict[str, int] = field(default_factory=dict)
    exhausted: bool = False

    def can_spend(self, host: str, *, management: bool = False) -> bool:
        if self.requests >= self.max_requests:
            return False
        if management and self.management_checks >= self.max_management_checks:
            return False
        if not management and self.access_checks >= self.max_access_checks:
            return False
        return self.per_host.get(host, 0) < self.per_host_cap

    def spend(self, host: str, *, management: bool = False) -> None:
        self.requests += 1
        if management:
            self.management_checks += 1
        else:
            self.access_checks += 1
        self.per_host[host] = self.per_host.get(host, 0) + 1


class Phase09CloudStorage(BasePhase):
    number = 9
    key = "cloud_storage"
    name = "Cloud & Storage Disclosure"
    description = (
        "S3/Blob/GCS/Firebase/Supabase references and bounded, non-destructive access checks "
        "that separate a reference from an anonymously listable bucket"
    )

    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        if not ctx.settings.enable_cloud_checks:
            return PhaseResult.skipped("Cloud checks disabled in settings (enable_cloud_checks=false)")

        rules: dict[str, Any] = _load_intel("rules/cloud_rules.json", dict)
        providers: list[dict[str, Any]] = _load_intel("patterns/cloud_providers.json", list)
        if not providers:
            return PhaseResult.partial(
                "Cloud provider intelligence unavailable",
                limitations=["intelligence/patterns/cloud_providers.json missing or invalid"],
            )

        max_bytes = int(rules.get("max_bytes", 4096))
        per_host_cap = int(rules.get("per_host_cap", 2))
        budget = _Budget(
            max_requests=int(rules.get("max_requests", 40)),
            per_host_cap=per_host_cap,
            max_access_checks=int(rules.get("max_access_checks", 25)),
            max_management_checks=int(rules.get("max_management_checks", 12)),
        )

        corpus = self._corpus(ctx)
        if not corpus:
            return PhaseResult.partial(
                "No cached documents or assets to analyse for cloud references",
                limitations=["cloud discovery needs documents/assets from earlier phases"],
                documents=0,
            )
        await self._say(ctx, f"Scanning {len(corpus)} cached sources for cloud references")

        references = self._find_references(corpus, providers)
        if not references:
            return PhaseResult.completed(
                "No cloud or storage references found in collected content",
                references=0,
                providers=0,
                requests_made=0,
                documents=len(corpus),
            )

        # ---- register assets (evidence: the reference itself) ---------- #
        await self._register_assets(ctx, references, rules)

        # ---- bounded access checks ------------------------------------ #
        states: dict[tuple[str, str], dict[str, Any]] = {}
        if ctx.settings.enable_cloud_checks:
            states = await self._run_access_checks(ctx, references, budget, max_bytes)
        await ctx.checkpoint()

        # ---- findings -------------------------------------------------- #
        storage_refs = [r for r in references if r.kind == "storage"]
        management_refs = [r for r in references if r.kind == "management"]

        ref_budget = int((rules.get("limits") or {}).get("max_reference_findings", 14))
        mgmt_budget = int((rules.get("limits") or {}).get("max_management_findings", 8))
        access_budget = int((rules.get("limits") or {}).get("max_access_findings", 10))

        reference_findings = self._emit_reference_findings(
            ctx, references, states, ref_budget + mgmt_budget
        )
        access_findings = self._emit_access_findings(ctx, references, states, access_budget)
        management_findings = self._emit_management_findings(
            ctx, management_refs, states, mgmt_budget
        )
        findings = reference_findings + access_findings + management_findings

        # ---- stats / status ------------------------------------------- #
        accessible = [k for k, v in states.items() if v["state"] == STATE_ACCESSIBLE]
        exposures = [k for k, v in states.items() if v["state"] == STATE_EXPOSURE]
        unreachable = [k for k, v in states.items() if v.get("result") == "unreachable"]
        reachable_management = [
            k for k, v in states.items() if v.get("management") and v.get("reachable")
        ]

        limitations: list[str] = []
        degraded = False
        checked = int(budget.access_checks) + int(budget.management_checks)
        if checked and len(unreachable) == checked:
            limitations.append("external access checks unavailable")
            degraded = True
        elif unreachable:
            limitations.append(
                f"external access checks unreachable for {len(unreachable)} of {checked} references"
            )
            degraded = True
        if budget.exhausted:
            skipped = max(0, len(storage_refs) - budget.access_checks)
            limitations.append(
                f"cloud access-check budget exhausted ({budget.requests}/{budget.max_requests} "
                f"requests, per-host cap {per_host_cap}); {skipped} references not checked"
            )
            degraded = True
        if not states and references:
            limitations.append("cloud access checks did not run")
            degraded = True

        stats: dict[str, Any] = {
            "documents": len(corpus),
            "references": len(references),
            "storage_references": len(storage_refs),
            "management_references": len(management_refs),
            "providers": len({r.provider for r in references}),
            "unique_storage_targets": len({r.identity for r in storage_refs}),
            "access_checks": budget.access_checks,
            "management_checks": budget.management_checks,
            "accessible": len(accessible),
            "exposures": len(exposures),
            "unreachable": len(unreachable),
            "management_reachable": len(reachable_management),
            "requests_made": budget.requests,
            "findings": len(findings),
            "states": {
                STATE_REFERENCE: len(references) - len(accessible) - len(exposures),
                STATE_ACCESSIBLE: len(accessible),
                STATE_EXPOSURE: len(exposures),
            },
        }
        if degraded:
            for msg in limitations:
                ctx.graph.add_limitation(self.key, msg)
            return PhaseResult.partial(
                f"{len(references)} cloud references, {len(exposures)} anonymous listings, "
                f"{len(accessible)} accessible resources",
                limitations=limitations,
                **stats,
            )
        return PhaseResult.completed(
            f"{len(references)} cloud references, {len(exposures)} anonymous listings, "
            f"{len(accessible)} accessible resources",
            **stats,
        )

    # ------------------------------------------------------------------ #
    # Corpus
    # ------------------------------------------------------------------ #
    def _corpus(self, ctx: ScanContext) -> list[tuple[str, str]]:
        """Bodies + headers of cached documents, plus registered assets/endpoints."""
        items: list[tuple[str, str]] = []
        seen: set[str] = set()
        for doc in ctx.graph.documents.values():
            text = doc.text or ""
            header_blob = "\n".join(f"{k}: {v}" for k, v in (doc.headers or {}).items())
            blob = f"{doc.url}\n{header_blob}\n{text}"
            key = f"doc:{doc.url}"
            if key in seen or not blob.strip():
                continue
            seen.add(key)
            items.append((doc.url, blob))
        for asset in ctx.graph.assets.values():
            blob = f"{asset.value} {asset.url or ''}".strip()
            key = f"asset:{asset.kind}:{asset.value}"
            if not blob or key in seen:
                continue
            seen.add(key)
            items.append((asset.source or asset.url or "graph-asset", blob))
        for endpoint in ctx.graph.endpoints.values():
            key = f"ep:{endpoint.url}"
            if key in seen:
                continue
            seen.add(key)
            items.append((endpoint.url, endpoint.url))
        return items

    # ------------------------------------------------------------------ #
    # Reference extraction
    # ------------------------------------------------------------------ #
    def _find_references(
        self, corpus: Iterable[tuple[str, str]], providers: list[dict[str, Any]]
    ) -> list[Reference]:
        compiled: list[tuple[dict[str, Any], re.Pattern[str]]] = []
        for spec in providers:
            pattern = spec.get("pattern")
            if not pattern:
                continue
            try:
                compiled.append((spec, re.compile(pattern)))
            except re.error as exc:  # pragma: no cover - data file guard
                logging.getLogger(__name__).warning(
                    "invalid cloud provider pattern %s: %s", spec.get("provider"), exc
                )

        found: dict[tuple[str, str, str], Reference] = {}
        for source_url, text in corpus:
            if not text:
                continue
            origin = self._origin_of(source_url)
            for spec, regex in compiled:
                for match in regex.finditer(text):
                    reference = self._build_reference(spec, match, text, source_url, origin)
                    if reference is None:
                        continue
                    key = (reference.provider, reference.url.lower(), reference.source_url)
                    if key in found:
                        continue
                    found[key] = reference
        references = list(found.values())
        # Stable, provider-grouped output keeps evidence reproducible.
        references.sort(key=lambda r: (r.kind, r.provider, r.url))
        return references

    def _build_reference(
        self,
        spec: dict[str, Any],
        match: re.Match[str],
        text: str,
        source_url: str,
        origin: str,
    ) -> Reference | None:
        groups = {k: v for k, v in match.groupdict().items() if v}
        raw = (match.group(0) or "").strip().rstrip(").,;'\"")
        if not raw:
            return None
        url = raw if re.match(r"^https?://", raw, re.I) else f"https://{raw.lstrip('/')}"
        try:
            parts = urlsplit(url)
        except ValueError:
            return None
        host = (parts.hostname or "").lower()
        if not host and not groups:
            return None
        identifier = (
            groups.get("bucket")
            or groups.get("account")
            or groups.get("dist")
            or groups.get("host")
            or host
        )
        if not identifier:
            return None
        start = max(0, match.start() - 60)
        end = min(len(text), match.end() + 60)
        snippet = redact(text[start:end].replace("\n", " ").strip(), 240)
        return Reference(
            provider=str(spec.get("provider") or "unknown"),
            display_name=str(spec.get("display_name") or spec.get("provider") or "Cloud resource"),
            kind=str(spec.get("kind") or "storage"),
            url=url,
            host=host or identifier,
            identifier=str(identifier),
            groups=groups,
            source_url=source_url,
            origin=origin,
            snippet=snippet,
            spec=spec,
        )

    @staticmethod
    def _origin_of(url: str) -> str:
        try:
            parts = urlsplit(url)
        except ValueError:
            return url
        if parts.scheme and parts.netloc:
            return f"{parts.scheme}://{parts.netloc}"
        return url or "unknown"

    # ------------------------------------------------------------------ #
    # Assets
    # ------------------------------------------------------------------ #
    async def _register_assets(
        self, ctx: ScanContext, references: list[Reference], rules: dict[str, Any]
    ) -> None:
        for reference in references:
            meta = {
                "provider": reference.provider,
                "provider_name": reference.display_name,
                "kind": reference.kind,
                "state": STATE_REFERENCE,
                "reference": reference.url,
                "source": reference.source_url,
            }
            if reference.kind == "storage":
                ctx.graph.add_asset(
                    "storage_bucket",
                    reference.identifier,
                    source=f"phase09:{self.key}",
                    url=reference.url,
                    meta=meta,
                )
                ctx.graph.add_asset(
                    "cloud_reference",
                    reference.host,
                    source=f"phase09:{self.key}",
                    url=reference.url,
                    meta=meta,
                )
            else:
                ctx.graph.add_asset(
                    MANAGEMENT_ASSET_KINDS.get(reference.provider, "cloud_reference"),
                    reference.host,
                    source=f"phase09:{self.key}",
                    url=reference.url,
                    meta=meta,
                )

    # ------------------------------------------------------------------ #
    # Access checks
    # ------------------------------------------------------------------ #
    async def _run_access_checks(
        self,
        ctx: ScanContext,
        references: list[Reference],
        budget: _Budget,
        max_bytes: int,
    ) -> dict[tuple[str, str], dict[str, Any]]:
        states: dict[tuple[str, str], dict[str, Any]] = {}

        # Storage first: one check per unique (provider, identifier).
        storage: dict[tuple[str, str], Reference] = {}
        for reference in references:
            if reference.kind != "storage" or not reference.spec.get("access_check"):
                continue
            storage.setdefault(reference.identity, reference)

        for identity, reference in storage.items():
            url = self._render_template(str(reference.spec.get("url_template") or ""), reference.groups)
            if not url:
                states[identity] = {
                    "state": STATE_REFERENCE,
                    "result": "no_check_url",
                    "provider": reference.provider,
                    "note": "no unauthenticated access-check URL could be derived",
                }
                continue
            try:
                host = (urlsplit(url).hostname or reference.host).lower()
            except ValueError:
                host = reference.host
            if not budget.can_spend(host):
                budget.exhausted = True
                states[identity] = {
                    "state": STATE_REFERENCE,
                    "result": "not_checked",
                    "provider": reference.provider,
                    "note": "request budget exhausted or per-host cap reached",
                }
                continue
            await ctx.checkpoint()
            budget.spend(host)
            resp = await ctx.http.fetch(
                url,
                method="GET",
                allow_out_of_scope=True,
                max_bytes=max_bytes,
                retries=0,
                use_cache=True,
            )
            state, detail = self._classify_response(resp, reference.spec, max_bytes)
            detail.update(
                {
                    "state": state,
                    "provider": reference.provider,
                    "provider_name": reference.display_name,
                    "check_url": url,
                    "identifier": reference.identifier,
                    "reference": reference.url,
                }
            )
            if resp.error:
                detail["note"] = f"access check failed: {resp.error}"
            states[identity] = detail
            await self._say(
                ctx,
                f"{reference.display_name} {reference.identifier}: {state} ({resp.status or resp.error})",
            )

        # Management interfaces: one root GET per host, no auth attempt.
        management: dict[tuple[str, str], Reference] = {}
        for reference in references:
            if reference.kind != "management":
                continue
            key = (reference.provider, reference.host.lower())
            management.setdefault(key, reference)

        for identity, reference in management.items():
            url = self._render_template(str(reference.spec.get("url_template") or ""), reference.groups)
            url = url or f"https://{reference.host}/"
            try:
                host = (urlsplit(url).hostname or reference.host).lower()
            except ValueError:
                host = reference.host
            if not budget.can_spend(host, management=True):
                budget.exhausted = True
                states[identity] = {
                    "state": STATE_REFERENCE,
                    "result": "not_checked",
                    "management": True,
                    "provider": reference.provider,
                    "note": "management check budget exhausted",
                }
                continue
            await ctx.checkpoint()
            budget.spend(host, management=True)
            resp = await ctx.http.fetch(
                url,
                method="GET",
                allow_out_of_scope=True,
                max_bytes=max_bytes,
                retries=0,
                use_cache=True,
            )
            detail = self._classify_management(resp, reference, max_bytes)
            detail.update(
                {
                    "management": True,
                    "provider": reference.provider,
                    "provider_name": reference.display_name,
                    "check_url": url,
                    "reference": reference.url,
                }
            )
            states[identity] = detail
        return states

    def _classify_response(
        self, resp: HttpResponse, spec: dict[str, Any], max_bytes: int
    ) -> tuple[str, dict[str, Any]]:
        detail: dict[str, Any] = {
            "status": resp.status,
            "content_type": resp.content_type,
            "method": resp.method,
            "truncated": resp.truncated,
            "max_bytes": max_bytes,
            "evidence_excerpt": redact(resp.text or "", 300),
        }
        if resp.error or resp.status is None:
            detail["result"] = "unreachable"
            return STATE_REFERENCE, detail
        body = (resp.text or "")[:max_bytes]
        low = body.lower()
        markers = spec.get("listing_markers") or {}
        positive = [m for m in markers.get("positive", []) if m.lower() in low]
        objects = [m for m in markers.get("object", []) if m.lower() in low]
        negative = [m for m in markers.get("negative", []) if m.lower() in low]
        detail.update(
            {
                "positive_markers": positive,
                "object_markers": objects,
                "negative_markers": negative,
            }
        )
        if resp.status != 200:
            detail["result"] = "not_public"
            return STATE_REFERENCE, detail
        if negative and not positive:
            detail["result"] = "provider_error"
            return STATE_REFERENCE, detail
        if not positive:
            detail["result"] = "shape_mismatch"
            return STATE_REFERENCE, detail
        detail["result"] = "public"
        if objects:
            detail["result"] = "anonymous_listing"
            return STATE_EXPOSURE, detail
        return STATE_ACCESSIBLE, detail

    def _classify_management(
        self, resp: HttpResponse, reference: Reference, max_bytes: int
    ) -> dict[str, Any]:
        detail: dict[str, Any] = {
            "status": resp.status,
            "content_type": resp.content_type,
            "method": resp.method,
            "max_bytes": max_bytes,
            "reachable": False,
            "state": STATE_REFERENCE,
            "evidence_excerpt": redact(resp.text or "", 300),
        }
        if resp.error or resp.status is None:
            detail["result"] = "unreachable"
            return detail
        if resp.status >= 400:
            detail["result"] = f"http_{resp.status}"
            return detail
        body = (resp.text or "")[:max_bytes]
        low = body.lower()
        title = ""
        match = re.search(r"<title[^>]*>([^<]{1,120})</title>", body, re.I)
        if match:
            title = match.group(1).strip()
        label = reference.display_name.lower()
        tokens = [t for t in re.split(r"[^a-z]+", label) if len(t) > 3]
        title_hit = bool(title) and (
            label in title.lower() or any(t in low for t in tokens)
        )
        detail.update({"title": title or None, "title_matched": title_hit, "result": "responded"})
        if title_hit or (resp.status == 200 and label in low):
            detail["reachable"] = True
            detail["state"] = STATE_ACCESSIBLE
        return detail

    @staticmethod
    def _render_template(template: str, groups: dict[str, str]) -> str | None:
        """Fill a URL template from named regex groups; drop optional missing segments."""
        if not template:
            return None
        out = template
        for key, value in groups.items():
            out = out.replace("{" + key + "}", value)
        for key in ("region", "container", "path", "dist"):
            token = "{" + key + "}"
            if token in out:
                out = out.replace(token + ".", "").replace(token, "")
        if "{" in out:
            return None
        return out

    # ------------------------------------------------------------------ #
    # Findings
    # ------------------------------------------------------------------ #
    def _emit_reference_findings(
        self,
        ctx: ScanContext,
        references: list[Reference],
        states: dict[tuple[str, str], dict[str, Any]],
        limit: int,
    ) -> list[str]:
        """One Informational finding per (provider, source origin)."""
        grouped: dict[tuple[str, str], list[Reference]] = {}
        for reference in references:
            grouped.setdefault((reference.provider, reference.origin), []).append(reference)

        created: list[str] = []
        for (provider, origin), group in sorted(grouped.items(), key=lambda kv: kv[0]):
            if len(created) >= limit:
                remaining = len(grouped) - len(created)
                ctx.graph.add_limitation(
                    self.key, f"cloud reference findings truncated ({remaining} provider/origin groups)"
                )
                break
            head = group[0]
            urls = sorted({r.url for r in group})
            checked = [
                states.get(r.identity) for r in group if states.get(r.identity) is not None
            ]
            states_seen = sorted({str(c.get("state")) for c in checked if c}) or [STATE_REFERENCE]
            category = CATEGORY_STORAGE if head.kind == "storage" else CATEGORY_MANAGEMENT
            title = (
                f"{head.display_name} reference disclosed in public content"
                if head.kind == "storage"
                else f"{head.display_name} interface referenced in public content"
            )
            description = (
                f"Public content at {origin} references {len(group)} {head.display_name} "
                f"resource(s): {', '.join(urls[:5])}"
                f"{' ...' if len(urls) > 5 else ''}. "
                "State: reference - the identifier is disclosed but no anonymous access was "
                "confirmed"
                + ("" if states_seen == [STATE_REFERENCE] else f" (access state: {', '.join(states_seen)})")
                + "."
            )
            evidence: list[EvidenceRecord] = []
            for reference in group[:3]:
                evidence.append(
                    EvidenceRecord(
                        type="code_reference",
                        request="",
                        response=reference.snippet,
                        path=reference.source_url,
                        meta={
                            "reference": reference.url,
                            "provider": reference.provider,
                            "state": STATE_REFERENCE,
                            "source": reference.source_url,
                        },
                    )
                )
            added = ctx.add_finding(
                title=title,
                category=category,
                severity=Severity.INFO,
                description=description,
                affected_url=origin,
                affected_asset=head.identifier if head.kind == "storage" else head.host,
                phase=self.number,
                detection_method="public-content reference analysis (document bodies, headers, assets)",
                confidence=0.75,
                evidence=evidence,
                impact=(
                    "Cloud resource names and endpoints become part of the target's public "
                    "attack surface; they can be probed by third parties for weak ACLs."
                ),
                attack_scenario=(
                    "An attacker enumerates the disclosed bucket/dashboard name and checks whether "
                    "anonymous read or listing is enabled."
                ),
                remediation=str(head.spec.get("remediation") or "Review whether the reference must be public."),
                cwe=[c.strip() for c in str(head.spec.get("cwe") or "").split(",") if c.strip()],
                phase_key=self.key,
                tags=["cloud", head.kind, head.provider, "reference"],
                meta={
                    "state": STATE_REFERENCE,
                    "provider": provider,
                    "provider_name": head.display_name,
                    "source": origin,
                    "sources": sorted({r.source_url for r in group})[:5],
                    "references": urls[:10],
                    "identifier": head.identifier,
                    "access_states": states_seen,
                },
                validation_status=ValidationStatus.SUSPECTED,
            )
            if added:
                created.append(added.fingerprint)
        return created

    def _emit_access_findings(
        self,
        ctx: ScanContext,
        references: list[Reference],
        states: dict[tuple[str, str], dict[str, Any]],
        limit: int,
    ) -> list[str]:
        created: list[str] = []
        by_identity: dict[tuple[str, str], Reference] = {}
        for reference in references:
            if reference.kind == "storage":
                by_identity.setdefault(reference.identity, reference)

        for identity, reference in sorted(by_identity.items(), key=lambda kv: str(kv[0])):
            detail = states.get(identity)
            if not detail:
                continue
            state = str(detail.get("state"))
            if state not in (STATE_ACCESSIBLE, STATE_EXPOSURE):
                continue
            if len(created) >= limit:
                ctx.graph.add_limitation(self.key, "cloud access findings truncated by reporting limit")
                break
            exposure = state == STATE_EXPOSURE
            severity = SEVERITY_BY_NAME.get(
                str(
                    reference.spec.get(
                        "severity_listing" if exposure else "severity_accessible"
                    )
                ),
                Severity.LOW if not exposure else Severity.HIGH,
            )
            check_url = str(detail.get("check_url") or reference.url)
            title = (
                f"Anonymous listing enabled on {reference.display_name} container "
                f"'{reference.identifier}'"
                if exposure
                else f"{reference.display_name} container '{reference.identifier}' readable anonymously"
            )
            description = (
                f"A bounded unauthenticated GET to {check_url} returned HTTP "
                f"{detail.get('status')} with the expected {reference.display_name} response shape "
                f"({', '.join(map(str, detail.get('positive_markers') or [])) or 'provider markers'}). "
                + (
                    f"The response contains object entries ({', '.join(map(str, detail.get('object_markers') or []))}), "
                    "so an anonymous client can enumerate the container. State: confirmed exposure."
                    if exposure
                    else "No object entries were present in the first 4 KB, so anonymous read is "
                    "confirmed but anonymous enumeration is not. State: accessible."
                )
            )
            ctx.add_finding(
                title=title,
                category=CATEGORY_STORAGE,
                severity=severity,
                description=description,
                affected_url=check_url,
                affected_asset=reference.identifier,
                phase=self.number,
                detection_method="bounded unauthenticated GET (no credentials, <=4 KB, single listing page)",
                confidence=0.9 if exposure else 0.75,
                evidence=[
                    EvidenceRecord(
                        type="http_exchange",
                        request=f"GET {check_url}",
                        response=redact(
                            f"HTTP {detail.get('status')}\n"
                            f"content-type: {detail.get('content_type')}\n\n"
                            f"{detail.get('evidence_excerpt') or ''}",
                            900,
                        ),
                        meta={
                            "status": detail.get("status"),
                            "url": check_url,
                            "state": state,
                            "provider": reference.provider,
                            "max_bytes": detail.get("max_bytes"),
                        },
                    ),
                    EvidenceRecord(
                        type="code_reference",
                        request="",
                        response=reference.snippet,
                        path=reference.source_url,
                        meta={
                            "reference": reference.url,
                            "provider": reference.provider,
                            "state": STATE_REFERENCE,
                        },
                    ),
                ],
                impact=(
                    "Anonymous clients can list and read stored objects, which may expose backups, "
                    "exports, media and customer documents."
                    if exposure
                    else "Anonymous clients can read objects whose names they know or guess."
                ),
                attack_scenario=(
                    "An attacker requests the bucket listing, harvests object keys and downloads the "
                    "documents that were meant to be private."
                ),
                remediation=str(reference.spec.get("remediation") or "Restrict anonymous access."),
                cwe=[c.strip() for c in str(reference.spec.get("cwe") or "").split(",") if c.strip()],
                phase_key=self.key,
                tags=["cloud", "storage", reference.provider, state],
                meta={
                    "state": state,
                    "provider": reference.provider,
                    "provider_name": reference.display_name,
                    "identifier": reference.identifier,
                    "check_url": check_url,
                    "http_status": detail.get("status"),
                    "object_markers": detail.get("object_markers"),
                    "reference": reference.url,
                    "source": reference.source_url,
                    "max_bytes": detail.get("max_bytes"),
                    "anonymous": True,
                },
                validation_status=ValidationStatus.SUSPECTED,
            )
            created.append(identity[1])
        return created

    def _emit_management_findings(
        self,
        ctx: ScanContext,
        references: list[Reference],
        states: dict[tuple[str, str], dict[str, Any]],
        limit: int,
    ) -> list[str]:
        created: list[str] = []
        for reference in references:
            key = (reference.provider, reference.host.lower())
            detail = states.get(key)
            if not detail or not detail.get("reachable"):
                continue
            if len(created) >= limit:
                ctx.graph.add_limitation(self.key, "management interface findings truncated")
                break
            check_url = str(detail.get("check_url") or reference.url)
            severity = SEVERITY_BY_NAME.get(
                str(reference.spec.get("severity_accessible") or "low"), Severity.LOW
            )
            title = f"Management interface publicly reachable: {reference.display_name}"
            ctx.add_finding(
                title=title,
                category=CATEGORY_MANAGEMENT,
                severity=severity,
                description=(
                    f"{reference.display_name} at {check_url} answered HTTP {detail.get('status')} "
                    f"to an unauthenticated request"
                    + (f" with page title '{detail.get('title')}'" if detail.get("title") else "")
                    + ". State: accessible - the UI responds anonymously; no login attempt was made."
                ),
                affected_url=check_url,
                affected_asset=reference.host,
                phase=self.number,
                detection_method="single unauthenticated GET of the interface root (no credential use)",
                confidence=0.7,
                evidence=[
                    EvidenceRecord(
                        type="http_exchange",
                        request=f"GET {check_url}",
                        response=redact(
                            f"HTTP {detail.get('status')}\n\n{detail.get('evidence_excerpt') or ''}", 700
                        ),
                        meta={"status": detail.get("status"), "url": check_url, "state": STATE_ACCESSIBLE},
                    )
                ],
                impact=(
                    f"A publicly reachable {reference.display_name} UI exposes operational metadata "
                    "and is an authentication-bypass target."
                ),
                attack_scenario=(
                    "An attacker fingerprints the exposed UI version and attempts default "
                    "credentials or a known authentication bypass."
                ),
                remediation=str(
                    reference.spec.get("remediation")
                    or "Place the interface behind authentication and restrict network access."
                ),
                cwe=["CWE-284"],
                phase_key=self.key,
                tags=["cloud", "management", reference.provider, "reference"],
                meta={
                    "state": STATE_ACCESSIBLE,
                    "provider": reference.provider,
                    "provider_name": reference.display_name,
                    "host": reference.host,
                    "check_url": check_url,
                    "http_status": detail.get("status"),
                    "title": detail.get("title"),
                    "reference": reference.url,
                    "source": reference.source_url,
                },
                validation_status=ValidationStatus.SUSPECTED,
            )
            created.append(reference.host)
        return created
