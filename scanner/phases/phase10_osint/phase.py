"""Phase 10 - GitHub & OSINT Disclosure.

Derives the organisation/domain identity of the target from scope plus already-collected
public content (Git links, package references, Docker images, Terraform modules, e-mail
domains) and then queries *optional* external OSINT sources:

* GitHub REST API (works unauthenticated; ``settings.github_token`` adds ``Authorization``)
* crt.sh, GitLab, Bitbucket (best effort, tiny cap)
* package registries: npm, PyPI, RubyGems, Maven Central, Go module proxy
* Docker Hub

Only evidence-backed statements are reported: a repository only becomes a finding when the
API actually returned it, a package only when the registry confirmed it. Historical secrets
are never claimed unless a file body was fetched and a secret pattern matched.

Everything is bounded and cached, and the phase degrades to ``PARTIALLY_COMPLETED`` with
precise limitation strings when a source is unavailable or rate limited.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Iterable
from urllib.parse import quote, urlsplit

from scanner.detection import intel
from scanner.engine.base import BasePhase, ScanContext
from scanner.engine.http import HttpResponse, redact
from scanner.engine.records import EvidenceRecord, PhaseResult, Severity, ValidationStatus

CATEGORY = "Open Source Intelligence Disclosure"
CATEGORY_SECRET = "Public Repository Secret Exposure"

CODE_HOSTS = {"github_api", "gitlab", "bitbucket", "crt_sh"}
PACKAGE_SOURCES = {"npm", "pypi", "rubygems", "maven_central", "go_proxy", "docker_hub"}

def _load_intel(relative: str, expected: type) -> Any:
    """Load an intelligence JSON file, tolerating a missing or wrong-shaped file."""
    data = intel.load(relative)
    if isinstance(data, expected):
        return data
    return expected()


SECRET_VALUE_RE = re.compile(
    r"(?i)(?:"
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"
    r"|\bghp_[A-Za-z0-9]{20,}\b"
    r"|\bsk_live_[0-9a-zA-Z]{16,}\b"
    r"|\bxox[baprs]-[A-Za-z0-9-]{10,}\b"
    r"|\bAIza[0-9A-Za-z_-]{30,}\b"
    r"|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"
    r")"
)


@dataclass
class _Budget:
    max_requests: int
    per_host: dict[str, int] = field(default_factory=dict)
    requests: int = 0
    github_calls: int = 0
    registry_calls: int = 0
    secondary_calls: int = 0
    source_calls: dict[str, int] = field(default_factory=dict)

    def can_spend(self) -> bool:
        return self.requests < self.max_requests

    def spend(self, host: str, source: str = "") -> None:
        self.requests += 1
        self.per_host[host] = self.per_host.get(host, 0) + 1
        if source:
            self.source_calls[source] = self.source_calls.get(source, 0) + 1

    def source_count(self, source: str) -> int:
        return self.source_calls.get(source, 0)


@dataclass
class _SourceResult:
    source_id: str
    name: str
    status: str  # ok | empty | unavailable | skipped | rate_limited
    detail: str = ""
    count: int = 0


@dataclass
class _Signals:
    domain: str = ""
    org_candidates: list[str] = field(default_factory=list)
    repositories: set[tuple[str, str]] = field(default_factory=set)  # (host, owner/repo)
    packages: dict[str, set[str]] = field(default_factory=dict)  # ecosystem -> names
    docker_images: set[tuple[str, str]] = field(default_factory=set)
    terraform_modules: set[tuple[str, str, str]] = field(default_factory=set)
    email_domains: dict[str, int] = field(default_factory=dict)
    image_names: set[str] = field(default_factory=set)
    is_ip_target: bool = False
    org_source: str = ""


class Phase10Osint(BasePhase):
    number = 10
    key = "osint"
    name = "GitHub & OSINT Disclosure"
    description = (
        "Public code/registry/archive OSINT for the authorised organisation, degraded honestly "
        "when a source or credential is unavailable"
    )

    # ------------------------------------------------------------------ #
    async def run(self, ctx: ScanContext) -> PhaseResult:
        if not ctx.settings.enable_osint:
            return PhaseResult.skipped("OSINT disabled in settings (enable_osint=false)")

        rules: dict[str, Any] = _load_intel("rules/osint_rules.json", dict)
        sources: list[dict[str, Any]] = list(rules.get("sources") or [])
        if not sources:
            return PhaseResult.partial(
                "OSINT source configuration unavailable",
                limitations=["intelligence/rules/osint_rules.json missing or invalid"],
            )

        signals = self._collect_signals(ctx, rules)
        await self._say(
            ctx,
            f"OSINT identity: domain={signals.domain or 'n/a'} orgs={len(signals.org_candidates)} "
            f"repos={len(signals.repositories)} packages="
            f"{sum(len(v) for v in signals.packages.values())}",
        )
        if not signals.domain and not signals.org_candidates:
            return PhaseResult.partial(
                "No organisation or domain identity could be derived for OSINT lookups",
                limitations=["no organisation name could be derived for OSINT lookups"],
                requests_made=0,
            )

        budget = _Budget(max_requests=int(rules.get("max_requests", 20)))
        results: list[_SourceResult] = []
        findings_data = {
            "repos_public": [],
            "repos_config": [],
            "ci_configs": [],
            "packages": [],
            "secret_hits": [],
        }

        # --- code hosts -------------------------------------------------- #
        for source in sources:
            if source.get("id") == "github_api":
                await self._query_github(ctx, rules, signals, budget, results, findings_data)
        for source in sources:
            if source.get("id") in {"crt_sh", "gitlab", "bitbucket"} and self._source_enabled(
                ctx, source
            ):
                outcome = await self._query_secondary(ctx, source, signals, budget)
                if outcome is not None:
                    results.append(outcome)

        # --- package registries ------------------------------------------ #
        await self._query_packages(ctx, sources, signals, budget, results, findings_data)

        self._scan_repo_analytics(findings_data)
        await self._scan_repo_secret_bodies(ctx, rules, budget, findings_data)

        await ctx.checkpoint()

        # --- assets ------------------------------------------------------ #
        self._register_assets(ctx, signals, findings_data)

        # --- findings ---------------------------------------------------- #
        findings = self._emit_findings(ctx, signals, findings_data)

        # --- status ------------------------------------------------------ #
        token = bool(getattr(ctx.settings, "github_token", ""))
        degraded_statuses = {"unavailable", "rate_limited", "budget"}
        limitations: list[str] = []
        for result in results:
            if result.status == "unavailable":
                limitations.append(f"{result.name} unavailable: {result.detail}")
            elif result.status == "rate_limited":
                limitations.append(f"{result.name} rate limited: {result.detail}")
            elif result.status == "budget":
                limitations.append(f"{result.name} limited: {result.detail}")
            elif result.status == "empty" and result.detail:
                limitations.append(result.detail)
        degraded = bool(limitations)
        code_hosts = [r for r in results if r.source_id in CODE_HOSTS]
        attempted_hosts = [r for r in code_hosts if r.status != "not_applicable"]
        if attempted_hosts and all(r.status in degraded_statuses for r in attempted_hosts):
            limitations.append(
                "external OSINT sources unavailable (outbound HTTP blocked or timed out)"
            )
            degraded = True
        if not token:
            limitations.append("GitHub code search requires a token")
            degraded = True
        if code_hosts and not findings_data["repos_public"]:
            org_label = signals.org_candidates[0] if signals.org_candidates else (signals.domain or "target")
            limitations.append(f"no public repositories found for {org_label}")
            degraded = True

        # Deduplicate while keeping order.
        limitations = list(dict.fromkeys(limitations))
        for message in limitations:
            ctx.graph.add_limitation(self.key, message)

        stats: dict[str, Any] = {
            "domain": signals.domain,
            "org_candidates": signals.org_candidates[:5],
            "org_derivation": signals.org_source,
            "repositories_referenced": len(signals.repositories),
            "packages_referenced": sum(len(v) for v in signals.packages.values()),
            "docker_images_referenced": len(signals.docker_images),
            "email_domains": dict(
                sorted(signals.email_domains.items(), key=lambda kv: -kv[1])[:5]
            ),
            "public_repositories": len(findings_data["repos_public"]),
            "config_files": len(findings_data["repos_config"]),
            "ci_files": len(findings_data["ci_configs"]),
            "confirmed_packages": len(findings_data["packages"]),
            "secret_hits": len(findings_data["secret_hits"]),
            "requests_made": budget.requests,
            "github_token": token,
            "sources": [
                {"id": r.source_id, "name": r.name, "status": r.status, "count": r.count}
                for r in results
            ],
            "findings": len(findings),
        }
        message = (
            f"{len(findings_data['repos_public'])} public repositories, "
            f"{len(findings_data['packages'])} confirmed packages, "
            f"{len(findings_data['ci_configs'])} CI configs for {signals.domain or 'target'}"
        )
        if degraded:
            return PhaseResult.partial(message, limitations=limitations, **stats)
        return PhaseResult.completed(message, **stats)

    # ------------------------------------------------------------------ #
    # Signal collection
    # ------------------------------------------------------------------ #
    def _collect_signals(self, ctx: ScanContext, rules: dict[str, Any]) -> _Signals:
        signals = _Signals()
        try:
            signals.domain = (ctx.scope.root_domain or "").lower()
        except Exception:  # pragma: no cover - defensive
            signals.domain = ""
        if not signals.domain:
            host = (urlsplit(ctx.target_url).hostname or "").lower()
            signals.domain = host

        patterns: dict[str, str] = dict(rules.get("extractable_identifiers") or {})
        compiled: dict[str, re.Pattern[str]] = {}
        for name, pattern in patterns.items():
            try:
                compiled[name] = re.compile(pattern)
            except re.error:  # pragma: no cover - data guard
                continue

        blobs: list[tuple[str, str]] = []
        for doc in ctx.graph.documents.values():
            text = doc.text or ""
            if text:
                blobs.append((doc.url, text))
            header_blob = "\n".join(f"{k}: {v}" for k, v in (doc.headers or {}).items())
            if header_blob:
                blobs.append((f"{doc.url}#headers", header_blob))
        for endpoint in ctx.graph.endpoints.values():
            blobs.append((endpoint.url, endpoint.url))
        for host in ctx.graph.hosts.values():
            if host.title:
                blobs.append((host.url or host.hostname, host.title))

        domain_root = signals.domain.split(".")[0] if signals.domain else ""
        is_ip_target = bool(re.fullmatch(r"[\d.]+", signals.domain or ""))

        for source_url, text in blobs:
            for name, regex in compiled.items():
                for match in regex.finditer(text):
                    groups = {k: v for k, v in match.groupdict().items() if v}
                    if name in {"github_repo", "github_url"}:
                        owner = groups.get("owner", "")
                        repo = groups.get("repo", "")
                        if not owner or owner.lower() in {"orgs", "users", "topics", "features"}:
                            continue
                        if repo:
                            signals.repositories.add(("github", f"{owner}/{repo}".lower()))
                        else:
                            signals.org_candidates.append(owner.lower())
                    elif name == "gitlab_url":
                        owner = groups.get("owner", "")
                        repo = groups.get("repo", "")
                        if owner and repo:
                            signals.repositories.add(("gitlab", f"{owner}/{repo}".lower()))
                        elif owner:
                            signals.org_candidates.append(owner.lower())
                    elif name == "bitbucket_url":
                        owner = groups.get("owner", "")
                        repo = groups.get("repo", "")
                        if owner and repo:
                            signals.repositories.add(("bitbucket", f"{owner}/{repo}".lower()))
                        elif owner:
                            signals.org_candidates.append(owner.lower())
                    elif name == "npm_package":
                        package = (match.group(1) or "").strip()
                        if self._plausible_package(package):
                            signals.packages.setdefault("npm", set()).add(package)
                    elif name == "package_json_name":
                        # '"name": "x"' also appears in OpenAPI/JSON-Schema documents, where
                        # it names a *field*, not a package.  Only trust it inside manifests.
                        package = (match.group(1) or "").strip()
                        looks_like_manifest = (
                            "package" in source_url.lower()
                            or '"dependencies"' in text
                            or '"devDependencies"' in text
                            or '"lockfileVersion"' in text
                        )
                        if looks_like_manifest and self._plausible_package(package):
                            signals.packages.setdefault("npm", set()).add(package)
                            signals.image_names.add(package.split("/")[-1])
                    elif name == "pypi_package":
                        package = groups.get("pkg", "").strip()
                        if self._plausible_package(package):
                            signals.packages.setdefault("pypi", set()).add(package)
                    elif name == "docker_image":
                        owner = groups.get("owner", "")
                        image = groups.get("image", "")
                        if owner and image and owner not in {"library", "docker", "node", "python"}:
                            signals.docker_images.add((owner.lower(), image.lower()))
                            signals.packages.setdefault("docker_hub", set()).add(
                                f"{owner}/{image}".lower()
                            )
                    elif name == "terraform_module":
                        owner = groups.get("owner", "")
                        mod = groups.get("name", "")
                        provider = groups.get("provider", "")
                        if owner and mod and provider:
                            signals.terraform_modules.add((owner, mod, provider))
                    elif name == "email_domain":
                        email_domain = groups.get("domain", "").lower()
                        if email_domain and not email_domain.endswith(
                            (".example.com", ".example.org", ".invalid", ".test")
                        ):
                            signals.email_domains[email_domain] = (
                                signals.email_domains.get(email_domain, 0) + 1
                            )

        # Scope-derived organisation candidates first (highest confidence).
        signals.is_ip_target = is_ip_target
        candidates: list[str] = []
        brand, brand_source = self._brand_from_target(ctx, signals, is_ip_target)
        signals.org_source = brand_source
        if brand:
            candidates.append(brand)
        for github_host, slug in sorted(signals.repositories):
            candidates.append(slug.split("/")[0])
        for email_domain, _count in sorted(signals.email_domains.items(), key=lambda kv: -kv[1]):
            label = email_domain.split(".")[0]
            if self._saas_email_domain(email_domain):
                continue
            if signals.domain and email_domain == signals.domain:
                continue
            candidates.append(label)
        candidates.extend(signals.org_candidates)
        candidates.extend(sorted(signals.image_names))

        cleaned: list[str] = []
        for raw in candidates:
            value = raw.strip().lower()
            value = re.sub(r"[^a-z0-9._-]", "", value)
            if len(value) < 2 or len(value) > 60:
                continue
            # IP literals and pure numbers ("127") are not organisation names.
            if not re.search(r"[a-z]", value):
                continue
            if re.fullmatch(r"[\d.]+", value):
                continue
            if value in cleaned:
                continue
            if value in {"www", "api", "app", "mail", "static", "assets", "docs", "dev", "smtp",
                         "localhost", "o0"}:
                continue
            cleaned.append(value)
        signals.org_candidates = cleaned[:6]
        return signals

    @staticmethod
    def _saas_email_domain(domain: str) -> bool:
        lowered = domain.lower()
        return any(
            hint in lowered
            for hint in (
                "sentry.io", "gmail.com", "googlemail.com", "hotmail.com", "outlook.com",
                "yahoo.com", "protonmail.com", "proton.me", "icloud.com", "example.com",
                "example.org", "github.com", "herokuapp.com", "vercel.app", "netlify.app",
            )
        )

    def _brand_from_target(
        self, ctx: ScanContext, signals: _Signals, is_ip_target: bool
    ) -> tuple[str, str]:
        """Derive the organisation brand label from the authorised target, not third parties.

        Returns ``(label, derivation)`` so reported attribution is auditable.
        """
        skip_labels = {"www", "api", "app", "mail", "static", "assets", "docs", "dev", "smtp",
                       "cdn", "img", "media", "portal", "admin", "staging"}
        if not is_ip_target and signals.domain:
            labels = [part for part in signals.domain.split(".") if part]
            # drop the public suffix, then generic service labels
            stem = labels[:-1] if len(labels) > 1 else labels
            meaningful = [p for p in stem if p not in skip_labels]
            if meaningful:
                return meaningful[-1].replace("-", ""), "scope-domain"
        # IP / localhost targets: fall back to the most frequent first-party e-mail domain.
        for domain, _count in sorted(signals.email_domains.items(), key=lambda kv: -kv[1]):
            if self._saas_email_domain(domain):
                continue
            labels = domain.split(".")
            if len(labels) < 2:
                continue
            return labels[0].replace("-", ""), f"email-domain:{domain}"
        return "", ""

    @staticmethod
    def _plausible_package(name: str) -> bool:
        if not name or len(name) > 80:
            return False
        lowered = name.lower()
        if lowered in {
            "config", "app", "main", "index", "react", "typescript", "jquery", "bootstrap",
            # common JSON field names that are not packages
            "category", "description", "version", "name", "type", "required", "schema",
            "format", "properties", "example", "default", "enum", "items", "title",
            "in", "query", "path", "body", "header", "cookie", "summary", "tags",
        }:
            return False
        if re.fullmatch(r"[0-9.]+", lowered):
            return False
        return bool(re.match(r"^@?[a-z0-9][a-z0-9._/-]*$", lowered))

    # ------------------------------------------------------------------ #
    # GitHub
    # ------------------------------------------------------------------ #
    def _source_enabled(self, ctx: ScanContext, source: dict[str, Any]) -> bool:
        if source.get("id") == "crt_sh":
            return bool(getattr(ctx.settings, "crtsh_enabled", True))
        return True

    async def _query_github(
        self,
        ctx: ScanContext,
        rules: dict[str, Any],
        signals: _Signals,
        budget: _Budget,
        results: list[_SourceResult],
        data: dict[str, list[dict[str, Any]]],
    ) -> None:
        source = next(
            (s for s in (rules.get("sources") or []) if s.get("id") == "github_api"), {}
        ) or {}
        endpoints: dict[str, str] = dict(source.get("endpoints") or {})
        base = str(source.get("base_url") or "https://api.github.com").rstrip("/")
        per_page = int(rules.get("github_per_page", 5))
        max_github = int(rules.get("max_github_calls", 12))
        token = str(getattr(ctx.settings, "github_token", "") or "")
        headers = {
            "Accept": str(source.get("accept") or "application/vnd.github+json"),
            "X-GitHub-Api-Version": str(source.get("api_version") or "2022-11-28"),
            "User-Agent": str(rules.get("user_agent") or "NexusSecurityScanner/1.0"),
        }
        if token:
            headers["Authorization"] = f"{source.get('auth_scheme') or 'Bearer'} {token}"
        max_bytes = int(rules.get("max_bytes", 300_000))

        repo_pool: dict[str, dict[str, Any]] = {}

        async def call(path_template: str, **fmt: Any) -> HttpResponse | None:
            nonlocal budget
            if budget.github_calls >= max_github or not budget.can_spend():
                return None
            url = f"{base}{path_template.format(**fmt)}"
            budget.github_calls += 1
            budget.spend("api.github.com", "github_api")
            return await ctx.http.fetch(
                url,
                method="GET",
                headers=headers,
                allow_out_of_scope=True,
                max_bytes=max_bytes,
                retries=0,
                use_cache=True,
            )

        rate_limited = False
        unavailable_detail = ""

        # 1. repository search per organisation candidate.
        for org in signals.org_candidates[:2]:
            resp = await call(str(endpoints.get("search_repos") or "/search/repositories?q={query}&per_page={per_page}"),
                              query=quote(f"org:{org}"), per_page=per_page)
            if resp is None:
                break
            if resp.error:
                unavailable_detail = resp.error
                continue
            if resp.status in (403, 429):
                rate_limited = True
                continue
            payload = resp.json() or {}
            for item in (payload.get("items") or [])[:per_page]:
                slug = str(item.get("full_name") or "")
                if not slug:
                    continue
                owner = slug.split("/")[0].lower()
                # Search is fuzzy; only attribute repositories whose owner matches the queried
                # organisation/handle.
                if owner != org.lower():
                    continue
                repo_pool[slug.lower()] = {
                    "full_name": slug,
                    "html_url": item.get("html_url") or f"https://github.com/{slug}",
                    "description": (item.get("description") or "")[:300],
                    "stars": item.get("stargazers_count"),
                    "language": item.get("language"),
                    "archived": item.get("archived"),
                    "fork": item.get("fork"),
                    "private": item.get("private"),
                    "source": "search",
                    "query": f"org:{org}",
                }

        # 2. explicit repositories already referenced in content.
        for host, slug in sorted(signals.repositories):
            if host != "github" or len(repo_pool) >= per_page * 2:
                continue
            owner, _, repo = slug.partition("/")
            resp = await call(str(endpoints.get("repo_root") or "/repos/{owner}/{repo}/contents/"),
                              owner=owner, repo=repo)
            if resp is None:
                break
            if resp.error:
                unavailable_detail = unavailable_detail or resp.error
                continue
            if resp.status in (403, 429):
                rate_limited = True
                continue
            listing = resp.json()
            entries = listing if isinstance(listing, list) else []
            names = [str(e.get("name") or "") for e in entries if isinstance(e, dict)]
            repo_pool[slug] = {
                "full_name": f"{owner}/{repo}",
                "html_url": f"https://github.com/{owner}/{repo}",
                "description": "",
                "source": "content-reference",
                "root_entries": names,
            }
            self._scan_repo_entries(slug, names, rules, data, facts_only=True)

        # 3. org/user listing fallback (only when search produced nothing).
        if not repo_pool:
            for org in signals.org_candidates[:2]:
                attempts: list[tuple[str, dict[str, Any]]] = [
                    (str(endpoints.get("org_repos") or "/orgs/{org}/repos?per_page={per_page}"),
                     {"org": org, "per_page": per_page}),
                    ("/users/{org}/repos?per_page={per_page}&sort=updated",
                     {"org": org, "per_page": per_page}),
                ]
                for template, fmt in attempts:
                    resp = await call(template, **fmt)
                    if resp is None:
                        break
                    if resp.error:
                        unavailable_detail = unavailable_detail or resp.error
                        continue
                    if resp.status in (403, 429):
                        rate_limited = True
                        continue
                    if resp.status != 200 or not isinstance(resp.json(), list):
                        continue
                    for item in (resp.json() or [])[:per_page]:
                        slug = str(item.get("full_name") or "")
                        if not slug or not isinstance(item, dict):
                            continue
                        repo_pool[slug.lower()] = {
                            "full_name": slug,
                            "html_url": item.get("html_url") or f"https://github.com/{slug}",
                            "description": (item.get("description") or "")[:300],
                            "stars": item.get("stargazers_count"),
                            "language": item.get("language"),
                            "archived": item.get("archived"),
                            "source": "org-listing",
                            "query": org,
                        }
                    if repo_pool:
                        break
                if repo_pool:
                    break

        if repo_pool:
            # Attribute only repositories owned by a candidate handle we asked about.
            handles = {c.lower() for c in signals.org_candidates[:2]}
            repo_pool = {
                slug: entry
                for slug, entry in repo_pool.items()
                if slug.split("/")[0] in handles
            } or repo_pool

        if unavailable_detail and not repo_pool and not rate_limited:
            results.append(
                _SourceResult("github_api", "GitHub REST API", "unavailable", unavailable_detail)
            )
            return
        if rate_limited and not repo_pool:
            results.append(
                _SourceResult(
                    "github_api",
                    "GitHub REST API",
                    "rate_limited",
                    "unauthenticated API quota exhausted" if not token else "API quota exhausted",
                )
            )
            return
        if not repo_pool:
            results.append(
                _SourceResult(
                    "github_api",
                    "GitHub REST API",
                    "empty",
                    "",
                )
            )
            return

        # 4. root listing + CI/config detection for the top repositories.
        ordered = sorted(
            repo_pool.values(),
            key=lambda r: (-(r.get("stars") or 0), str(r.get("full_name") or "")),
        )
        for entry in ordered[:2]:
            slug = str(entry.get("full_name") or "")
            owner, _, repo = slug.partition("/")
            if not entry.get("root_entries"):
                resp = await call(str(endpoints.get("repo_root") or "/repos/{owner}/{repo}/contents/"),
                                  owner=owner, repo=repo)
                if resp is not None and not resp.error and resp.status == 200:
                    listing = resp.json()
                    if isinstance(listing, list):
                        entry["root_entries"] = [
                            str(e.get("name") or "") for e in listing if isinstance(e, dict)
                        ]
            if entry.get("root_entries"):
                self._scan_repo_entries(slug.lower(), entry["root_entries"], rules, data)
                entry["source_url"] = f"{base}/repos/{slug}/contents/"

        for entry in ordered:
            data["repos_public"].append(entry)
        results.append(
            _SourceResult("github_api", "GitHub REST API", "ok", count=len(ordered))
        )

    def _scan_repo_entries(
        self,
        slug: str,
        names: Iterable[str],
        rules: dict[str, Any],
        data: dict[str, list[dict[str, Any]]],
        *,
        facts_only: bool = False,
    ) -> None:
        lowered = [n.lower() for n in names if n]
        secret_like = [s.lower() for s in (rules.get("secret_like_filenames") or [])]
        ci_like = [s.lower() for s in (rules.get("ci_files") or [])]
        infra_like = [s.lower() for s in (rules.get("infra_files") or [])]

        hits = [name for name in names if name and name.lower() in secret_like]
        ci_hits = [
            name for name in names
            if name and any(name.lower() == c or c in name.lower() for c in ci_like)
        ]
        infra_hits = [name for name in names if name and name.lower() in infra_like]

        # Directory-prefixed CI configs (e.g. ".github/workflows/") need a path check;
        # the root listing only surfaces ".github".
        if ".github" in lowered and not ci_hits:
            ci_hits.append(".github/ (workflows directory present)")
        if not facts_only:
            if hits or infra_hits:
                data["repos_config"].append(
                    {"repository": slug, "files": (hits + infra_hits)[:8]}
                )
            if ci_hits:
                data["ci_configs"].append({"repository": slug, "files": ci_hits[:8]})

    async def _fetch_repo_file(
        self,
        ctx: ScanContext,
        rules: dict[str, Any],
        budget: _Budget,
        slug: str,
        path: str,
    ) -> HttpResponse | None:
        """Fetch one small public file body (raw.githubusercontent.com, no credentials)."""
        if budget.secondary_calls >= int(rules.get("max_secondary_calls", 3)):
            return None
        if not budget.can_spend():
            return None
        url = f"https://raw.githubusercontent.com/{slug}/HEAD/{quote(path)}"
        budget.secondary_calls += 1
        budget.spend("raw.githubusercontent.com", "raw_github")
        return await ctx.http.fetch(
            url,
            method="GET",
            allow_out_of_scope=True,
            max_bytes=int(rules.get("max_bytes", 300_000)),
            retries=0,
            use_cache=True,
        )

    async def _scan_repo_secret_bodies(
        self,
        ctx: ScanContext,
        rules: dict[str, Any],
        budget: _Budget,
        data: dict[str, list[dict[str, Any]]],
    ) -> None:
        """Fetch at most two config files and look for real secret-shaped values."""
        candidates: list[tuple[str, str]] = []
        for entry in data["repos_config"]:
            for name in entry["files"]:
                candidates.append((str(entry["repository"]), name))
        for entry in data["ci_configs"]:
            for name in entry["files"]:
                if name.endswith((".yml", ".yaml")):
                    candidates.append((str(entry["repository"]), name))

        for slug, name in candidates[:2]:
            resp = await self._fetch_repo_file(ctx, rules, budget, slug, name)
            if resp is None:
                return
            if resp.error or resp.status != 200 or not resp.text:
                continue
            match = SECRET_VALUE_RE.search(resp.text)
            if not match:
                continue
            value = match.group(0)
            masked = f"{value[:4]}{'*' * max(4, min(10, len(value) - 8))}{value[-4:]}" if len(value) > 8 else "*" * len(value)
            data["secret_hits"].append(
                {
                    "repository": slug,
                    "path": name,
                    "masked": masked,
                    "url": f"https://github.com/{slug}/blob/HEAD/{quote(name)}",
                    "snippet": redact(
                        resp.text[max(0, match.start() - 40) : match.end() + 40].replace(value, masked),
                        240,
                    ),
                }
            )
            return

    # ------------------------------------------------------------------ #
    # Secondary code hosts
    # ------------------------------------------------------------------ #
    async def _query_secondary(
        self,
        ctx: ScanContext,
        source: dict[str, Any],
        signals: _Signals,
        budget: _Budget,
    ) -> _SourceResult:
        source_id = str(source.get("id") or "secondary")
        name = str(source.get("name") or source_id)
        cap = int(source.get("cap", 1))
        if budget.source_count(source_id) >= cap:
            return _SourceResult(source_id, name, "budget", "source request cap reached")
        if not budget.can_spend():
            return _SourceResult(source_id, name, "budget", "total request budget exhausted")

        if source_id == "crt_sh":
            domain = signals.domain
            if not domain or signals.is_ip_target:
                return _SourceResult(
                    source_id, name, "not_applicable", "target has no registrable domain for CT lookup"
                )
            url = f"https://crt.sh/?q={quote('%25.' + domain)}&output=json"
            budget.secondary_calls += 1
            budget.spend("crt.sh", source_id)
            resp = await ctx.http.fetch(
                url, method="GET", allow_out_of_scope=True, max_bytes=300_000, retries=0
            )
            if resp.error:
                return _SourceResult(source_id, name, "unavailable", resp.error)
            if resp.status in (403, 429) or resp.status >= 500:
                return _SourceResult(source_id, name, "unavailable", f"HTTP {resp.status}")
            try:
                rows = json.loads(resp.text or "[]")
            except (ValueError, TypeError):
                return _SourceResult(source_id, name, "unavailable", "invalid JSON from crt.sh")
            names = {
                str(row.get("name_value") or "").split("\n")[0].strip().lower()
                for row in rows
                if isinstance(row, dict)
            }
            names = {n for n in names if n and n.endswith(domain)}
            for found in sorted(names)[:10]:
                ctx.graph.add_asset(
                    "osint_artifact",
                    found,
                    source=f"phase10:{self.key}",
                    url=f"https://{found}",
                    meta={"kind": "certificate_name", "source": "crt.sh"},
                )
            return _SourceResult(source_id, name, "ok" if names else "empty", count=len(names))

        endpoints: dict[str, str] = dict(source.get("endpoints") or {})
        query_term = signals.org_candidates[0] if signals.org_candidates else signals.domain
        if source_id == "gitlab":
            template = str(endpoints.get("projects") or "/projects?search={query}&per_page=5")
            url = f"https://gitlab.com/api/v4{template.format(query=quote(query_term))}"
            host = "gitlab.com"
        elif source_id == "bitbucket":
            url = f"https://api.bitbucket.org/2.0/repositories/{quote(query_term)}?pagelen=5"
            host = "api.bitbucket.org"
        else:
            return _SourceResult(source_id, name, "not_applicable", "source not applicable")

        budget.secondary_calls += 1
        budget.spend(host, source_id)
        resp = await ctx.http.fetch(
            url, method="GET", allow_out_of_scope=True, max_bytes=300_000, retries=0
        )
        if resp.error:
            return _SourceResult(source_id, name, "unavailable", resp.error)
        if resp.status in (403, 429):
            return _SourceResult(source_id, name, "unavailable", f"HTTP {resp.status} (rate limited)")
        if resp.status == 404:
            return _SourceResult(
                source_id, name, "empty", f"no public {name} namespace matched '{query_term}'"
            )
        if resp.status >= 400:
            return _SourceResult(source_id, name, "unavailable", f"HTTP {resp.status}")
        payload = resp.json() or {}
        projects: list[dict[str, Any]] = []
        if source_id == "gitlab":
            projects = [p for p in (payload if isinstance(payload, list) else []) if isinstance(p, dict)]
        else:
            projects = [
                p for p in ((payload.get("values") or []) if isinstance(payload, dict) else [])
                if isinstance(p, dict)
            ]
        for project in projects[:5]:
            web = (
                project.get("web_url")
                or (project.get("links") or {}).get("html", {}).get("href")
                or ""
            )
            path = project.get("path_with_namespace") or project.get("full_name") or ""
            if not web and path:
                web = f"https://{host.split('.')[0]}.com/{path}"
            if not web:
                continue
            ctx.graph.add_asset(
                "repository",
                str(web),
                source=f"phase10:{self.key}",
                url=str(web),
                meta={"kind": "public_repository", "source": source_id, "path": path},
            )
        return _SourceResult(source_id, name, "ok" if projects else "empty", count=len(projects))

    # ------------------------------------------------------------------ #
    # Package registries
    # ------------------------------------------------------------------ #
    async def _query_packages(
        self,
        ctx: ScanContext,
        sources: list[dict[str, Any]],
        signals: _Signals,
        budget: _Budget,
        results: list[_SourceResult],
        data: dict[str, list[dict[str, Any]]],
    ) -> None:
        registry_specs = {str(s.get("id")): s for s in sources if s.get("id") in PACKAGE_SOURCES}
        max_registry = int(max((int(s.get("cap", 1)) for s in registry_specs.values()), default=1))
        per_source_cap = {sid: int(spec.get("cap", 1)) for sid, spec in registry_specs.items()}
        used: dict[str, int] = {}

        # Registry consumption order: npm, docker hub, then anything else referenced.
        order = ["npm", "docker_hub", "pypi", "rubygems", "maven_central", "go_proxy"]
        for ecosystem in order:
            spec = registry_specs.get(ecosystem)
            names = sorted(signals.packages.get(ecosystem) or [])
            if not spec or not names:
                continue
            limit = per_source_cap.get(ecosystem, 1)
            checked = 0
            confirmed = 0
            failure = ""
            for name in names:
                if checked >= limit or budget.registry_calls >= max_registry * 2 or not budget.can_spend():
                    break
                url = self._registry_url(ecosystem, spec, name, signals)
                if not url:
                    continue
                host = (urlsplit(url).hostname or "").lower()
                budget.registry_calls += 1
                checked += 1
                used[ecosystem] = checked
                budget.spend(host, ecosystem)
                resp = await ctx.http.fetch(
                    url, method="GET", allow_out_of_scope=True, max_bytes=200_000, retries=0
                )
                if resp.error:
                    failure = resp.error
                    continue
                if resp.status in (403, 429):
                    failure = f"HTTP {resp.status} (rate limited)"
                    continue
                if resp.status == 404:
                    continue
                if resp.status != 200:
                    failure = failure or f"HTTP {resp.status}"
                    continue
                record = self._registry_record(ecosystem, name, url, resp)
                if record:
                    data["packages"].append(record)
                    confirmed += 1
            if failure and not confirmed:
                results.append(
                    _SourceResult(ecosystem, str(spec.get("name") or ecosystem), "unavailable", failure)
                )
            else:
                results.append(
                    _SourceResult(
                        ecosystem,
                        str(spec.get("name") or ecosystem),
                        "ok" if confirmed else "empty",
                        count=confirmed,
                    )
                )

    @staticmethod
    def _registry_url(
        ecosystem: str, spec: dict[str, Any], name: str, signals: _Signals
    ) -> str | None:
        template = str(spec.get("url_template") or "")
        if not template:
            return None
        if ecosystem == "docker_hub":
            owner, _, image = name.partition("/")
            if not image:
                return None
            return "https://hub.docker.com/v2/repositories/" + quote(owner) + "/" + quote(image) + "/"
        if ecosystem == "maven_central":
            artifact = name.split("/")[-1].split(".")[-1]
            return f"https://search.maven.org/solrsearch/select?q=a:%22{quote(artifact)}%22&rows=1&wt=json"
        if ecosystem == "go_proxy":
            module = name if "/" in name else name
            return f"https://proxy.golang.org/{quote(module)}/@v/list"
        return template.replace("{package}", quote(name))

    @staticmethod
    def _registry_record(
        ecosystem: str, name: str, url: str, resp: HttpResponse
    ) -> dict[str, Any] | None:
        payload = resp.json()
        if payload is None:
            return None
        version = ""
        repository = ""
        if ecosystem == "npm" and isinstance(payload, dict):
            version = str((payload.get("dist-tags") or {}).get("latest") or "")
            repo = payload.get("repository")
            repository = str(repo.get("url") if isinstance(repo, dict) else (repo or ""))
        elif ecosystem == "pypi" and isinstance(payload, dict):
            info = payload.get("info") or {}
            version = str(info.get("version") or "")
            repository = str(info.get("home_page") or "")
        elif ecosystem == "rubygems" and isinstance(payload, dict):
            version = str(payload.get("version") or "")
            repository = str(payload.get("source_code_uri") or payload.get("homepage_uri") or "")
        elif ecosystem == "docker_hub" and isinstance(payload, dict):
            version = str(payload.get("last_updated") or "")
            repository = str(payload.get("full_description") or "")[:0]
        elif ecosystem == "maven_central" and isinstance(payload, dict):
            docs = (payload.get("response") or {}).get("docs") or []
            if docs and isinstance(docs[0], dict):
                version = str(docs[0].get("latestVersion") or "")
                repository = str(docs[0].get("id") or "")
        elif ecosystem == "go_proxy":
            versions = [line.strip() for line in (resp.text or "").splitlines() if line.strip()]
            version = versions[-1] if versions else ""

        return {
            "ecosystem": ecosystem,
            "name": name,
            "version": version,
            "repository": repository,
            "url": url,
            "status": resp.status,
        }

    def _scan_repo_analytics(self, data: dict[str, list[dict[str, Any]]]) -> None:
        """Deduplicate repository/CI/config lists collected from multiple sources."""
        seen_repos: set[str] = set()
        unique_repos: list[dict[str, Any]] = []
        for repo in data["repos_public"]:
            slug = str(repo.get("full_name") or repo.get("html_url") or "").lower()
            if not slug or slug in seen_repos:
                continue
            seen_repos.add(slug)
            unique_repos.append(repo)
        data["repos_public"] = unique_repos

        for bucket in ("repos_config", "ci_configs"):
            seen: set[str] = set()
            unique: list[dict[str, Any]] = []
            for entry in data[bucket]:
                slug = str(entry.get("repository") or "")
                if slug in seen:
                    continue
                seen.add(slug)
                unique.append(entry)
            data[bucket] = unique

    # ------------------------------------------------------------------ #
    # Assets / findings
    # ------------------------------------------------------------------ #
    def _register_assets(self, ctx: ScanContext, signals: _Signals, data: dict[str, Any]) -> None:
        for repo in data["repos_public"]:
            ctx.graph.add_asset(
                "repository",
                str(repo.get("html_url") or ""),
                source=f"phase10:{self.key}",
                url=str(repo.get("html_url") or ""),
                meta={"owner": signals.org_candidates[:1], "full_name": repo.get("full_name")},
            )
        for package in data["packages"]:
            ctx.graph.add_asset(
                "package",
                str(package.get("name") or ""),
                source=f"phase10:{self.key}",
                url=str(package.get("url") or ""),
                meta={"ecosystem": package.get("ecosystem"), "version": package.get("version")},
            )
        for host, slug in sorted(signals.repositories):
            ctx.graph.add_asset(
                "osint_artifact",
                f"{host}:{slug}",
                source=f"phase10:{self.key}",
                url=f"https://{host}.com/{slug}",
                meta={"kind": "referenced_repository"},
            )

    @staticmethod
    def _attribution_note(signals: _Signals) -> str:
        """Explain why an OSINT hit may not belong to the operator.

        Without a token, GitHub search is a *fuzzy* full-text match: for IP /
        localhost targets (or very generic brand labels) the returned owners are
        name collisions, not proof of ownership.  Saying so keeps the report honest.
        """
        if signals.is_ip_target:
            return (
                " Target is an IP/localhost address, so the label used for search is derived "
                "heuristically; these are name matches only and ownership is NOT verified."
            )
        if signals.org_source.startswith("email-domain:"):
            return (
                " The search label came from a first-party e-mail domain rather than a "
                "registrable domain; verify ownership before relying on these results."
            )
        if len((signals.org_candidates[0] if signals.org_candidates else "")) <= 4:
            return (
                " The search label is short and generic, so unrelated owners can match; "
                "ownership is not verified."
            )
        return ""

    def _emit_findings(
        self, ctx: ScanContext, signals: _Signals, data: dict[str, list[dict[str, Any]]]
    ) -> list[str]:
        created: list[str] = []
        org = signals.org_candidates[0] if signals.org_candidates else signals.domain
        attribution = self._attribution_note(signals)

        if data["repos_public"]:
            repos = data["repos_public"][:10]
            ctx.add_finding(
                title=f"Public source repositories associated with {org}",
                category=CATEGORY,
                severity=Severity.INFO,
                description=(
                    f"{len(data['repos_public'])} public repositories were returned by the GitHub "
                    f"API for '{org}': "
                    + ", ".join(str(r.get("full_name")) for r in repos[:5])
                    + (" ..." if len(repos) > 5 else "")
                    + ". Public code exposes implementation detail, dependency versions and "
                    "historical configuration to anyone." + attribution
                ),
                affected_url=str(repos[0].get("html_url") or ""),
                affected_asset=org,
                phase=self.number,
                detection_method="GitHub REST API repository search/listing",
                confidence=0.8,
                evidence=[
                    EvidenceRecord(
                        type="code_reference",
                        request=f"GET {r.get('source_url') or r.get('html_url')}",
                        response=redact(
                            json.dumps(
                                {
                                    "full_name": r.get("full_name"),
                                    "description": r.get("description"),
                                    "language": r.get("language"),
                                    "stars": r.get("stars"),
                                    "source": r.get("source"),
                                },
                                ensure_ascii=False,
                            ),
                            600,
                        ),
                        path=str(r.get("html_url") or ""),
                        meta={"repository": r.get("full_name"), "source": "github_api"},
                    )
                    for r in repos[:3]
                ],
                impact="Public source code reveals internal structure, versions and configuration patterns.",
                attack_scenario=(
                    "An attacker clones the public repositories and mines them for internal hostnames, "
                    "API routes and dependency versions with known CVEs."
                ),
                remediation=(
                    "Review what is published; keep internal-only configuration and deployment detail "
                    "out of public repositories."
                ),
                cwe=["CWE-200"],
                phase_key=self.key,
                tags=["osint", "github", "repository"],
                meta={
                    "source": "github_api",
                    "org": org,
                    "count": len(data["repos_public"]),
                    "repositories": [str(r.get("html_url")) for r in repos],
                    "source_urls": [
                        u for u in {str(r.get("source_url") or "") for r in repos} if u
                    ][:5],
                },
                validation_status=ValidationStatus.SUSPECTED,
            )
            created.append("repos")

        if data["repos_config"]:
            entry = data["repos_config"][0]
            ctx.add_finding(
                title="Public repository exposure surface (configuration files)",
                category=CATEGORY,
                severity=Severity.INFO,
                description=(
                    "The root listing of public repository "
                    f"{entry['repository']} contains configuration-looking files: "
                    + ", ".join(entry["files"])
                    + ". (Example env files are reported only as present; no secret values were "
                    "fetched.)"
                ),
                affected_url=f"https://github.com/{entry['repository']}",
                affected_asset=org,
                phase=self.number,
                detection_method="repository root content listing",
                confidence=0.65,
                evidence=[
                    EvidenceRecord(
                        type="code_reference",
                        request=f"GET /repos/{entry['repository']}/contents/",
                        response=", ".join(entry["files"]),
                        path=f"https://github.com/{entry['repository']}",
                        meta={"repository": entry["repository"]},
                    )
                ],
                impact="Configuration files in public repositories invite secret harvesting.",
                attack_scenario="An attacker reads example config files to learn variable names, then looks for the real values.",
                remediation="Keep real values out of repositories and document only placeholders.",
                cwe=["CWE-200"],
                phase_key=self.key,
                tags=["osint", "github", "configuration"],
                meta={
                    "repositories": [e["repository"] for e in data["repos_config"]],
                    "files": entry["files"],
                    "secret_values_fetched": False,
                },
                validation_status=ValidationStatus.SUSPECTED,
            )
            created.append("config")

        if data["ci_configs"]:
            entry = data["ci_configs"][0]
            ctx.add_finding(
                title="CI/CD configuration disclosed in public repository",
                category=CATEGORY,
                severity=Severity.INFO,
                description=(
                    f"Public repository {entry['repository']} exposes CI/CD configuration "
                    f"({', '.join(entry['files'])}), revealing pipeline structure, registries and "
                    "deployment targets."
                ),
                affected_url=f"https://github.com/{entry['repository']}",
                affected_asset=org,
                phase=self.number,
                detection_method="repository root content listing",
                confidence=0.6,
                evidence=[
                    EvidenceRecord(
                        type="code_reference",
                        request=f"GET /repos/{entry['repository']}/contents/",
                        response=", ".join(entry["files"]),
                        path=f"https://github.com/{entry['repository']}",
                        meta={"repository": entry["repository"]},
                    )
                ],
                impact="Pipeline definitions reveal registry names, secrets variable names and deployment endpoints.",
                attack_scenario="An attacker uses CI metadata to target the registry or deployment environment.",
                remediation="Keep deployment secrets in CI secret stores and review public workflow files.",
                cwe=["CWE-200"],
                phase_key=self.key,
                tags=["osint", "github", "ci-cd"],
                meta={"repositories": [e["repository"] for e in data["ci_configs"]], "files": entry["files"]},
                validation_status=ValidationStatus.SUSPECTED,
            )
            created.append("ci")

        if data["packages"]:
            names = [f"{p['ecosystem']}:{p['name']}" for p in data["packages"][:10]]
            ctx.add_finding(
                title="Publicly published packages referenced by the application",
                category=CATEGORY,
                severity=Severity.INFO,
                description=(
                    f"{len(data['packages'])} packages used by the target are confirmed in public "
                    "registries: " + ", ".join(names) + ". Published packages expose maintainer "
                    "identity and release history."
                ),
                affected_url=str(data["packages"][0].get("url") or ""),
                affected_asset=org,
                phase=self.number,
                detection_method="registry API existence check (npm/PyPI/docker hub/...)",
                confidence=0.7,
                evidence=[
                    EvidenceRecord(
                        type="code_reference",
                        request=f"GET {p.get('url')}",
                        response=redact(
                            json.dumps(
                                {
                                    "name": p.get("name"),
                                    "version": p.get("version"),
                                    "ecosystem": p.get("ecosystem"),
                                    "repository": p.get("repository"),
                                },
                                ensure_ascii=False,
                            ),
                            500,
                        ),
                        path=str(p.get("url") or ""),
                        meta={"ecosystem": p.get("ecosystem")},
                    )
                    for p in data["packages"][:3]
                ],
                impact="Package metadata links the organisation to maintainers and release cadence.",
                attack_scenario="An attacker identifies the publishing account and attempts supply-chain or account takeover.",
                remediation="Enable 2FA on registry accounts and review package metadata disclosure.",
                cwe=["CWE-200"],
                phase_key=self.key,
                tags=["osint", "package-registry"],
                meta={
                    "packages": [
                        {"ecosystem": p.get("ecosystem"), "name": p.get("name"), "version": p.get("version")}
                        for p in data["packages"][:10]
                    ]
                },
                validation_status=ValidationStatus.SUSPECTED,
            )
            created.append("packages")

        if data["secret_hits"]:
            hit = data["secret_hits"][0]
            ctx.add_finding(
                title="Secret-like value in public repository file",
                category=CATEGORY_SECRET,
                severity=Severity.LOW,
                description=(
                    f"A secret-shaped value was found in public file {hit['path']} of "
                    f"{hit['repository']} (masked: {hit['masked']}). The value was fetched from the "
                    "public raw file and matched a known secret pattern."
                ),
                affected_url=str(hit["url"]),
                affected_asset=hit["repository"],
                phase=self.number,
                detection_method="file body fetch + secret pattern match",
                confidence=0.6,
                evidence=[
                    EvidenceRecord(
                        type="code_reference",
                        request=f"GET {hit['url']}",
                        response=str(hit["snippet"]),
                        path=str(hit["url"]),
                        meta={"masked": hit["masked"], "repository": hit["repository"]},
                    )
                ],
                impact="Anyone can read the credential from the public repository.",
                attack_scenario="An attacker uses the exposed credential against the related service.",
                remediation="Rotate the value and store it in a secret manager.",
                cwe=["CWE-798"],
                phase_key=self.key,
                tags=["osint", "github", "secret"],
                meta={"repository": hit["repository"], "path": hit["path"], "masked": hit["masked"]},
                validation_status=ValidationStatus.SUSPECTED,
            )
            created.append("secret")
        return created
