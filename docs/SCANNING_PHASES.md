# Scanning Phases

Nexus runs eleven phases in a fixed order against one authorised target. Phases share a single
discovery graph, a single HTTP engine (so one global rate limit and one honest request counter),
and one evidence directory (`storage/evidence/<scan-id>/`).

The phase list below is generated from — and must match — `PHASE_SPECS` in
`scanner/engine/registry.py`. Each phase returns a real status:

| Status | Meaning |
| --- | --- |
| `completed` | Every check the phase defines actually ran |
| `partially_completed` | Checks ran but coverage was incomplete; `limitations` explains exactly what was missed |
| `skipped` | Deliberately not run (disabled by a setting, or a prerequisite was absent) |
| `unsupported` | The check needs a capability that is not available (e.g. a missing binary or browser) |
| `failed` | The phase raised an error; `error` carries the message |

**Read the limitations.** A `partially_completed` phase with an empty-looking result usually means
"the tool was missing", not "the target is clean". Those limitations are shown per phase in the UI
and printed in every report.

---

## Table of contents

1. [Phase 1 — Attack Surface Enumeration](#phase-1--attack-surface-enumeration)
2. [Phase 2 — Endpoint Discovery](#phase-2--endpoint-discovery)
3. [Phase 3 — Deep JavaScript Analysis](#phase-3--deep-javascript-analysis)
4. [Phase 4 — Sensitive Information Discovery](#phase-4--sensitive-information-discovery)
5. [Phase 5 — Common Disclosure Locations](#phase-5--common-disclosure-locations)
6. [Phase 6 — Error-Based Information Disclosure](#phase-6--error-based-information-disclosure)
7. [Phase 7 — Authentication & Authorization Disclosure](#phase-7--authentication--authorization-disclosure)
8. [Phase 8 — HTTP Header & Metadata Disclosure](#phase-8--http-header--metadata-disclosure)
9. [Phase 9 — Cloud & Storage Disclosure](#phase-9--cloud--storage-disclosure)
10. [Phase 10 — GitHub & OSINT Disclosure](#phase-10--github--osint-disclosure)
11. [Phase 11 — Validation & Reporting](#phase-11--validation--reporting)

---

## Phase 1 — Attack Surface Enumeration

| | |
| --- | --- |
| **Key** | `attack_surface` |
| **Class** | `Phase01AttackSurface` |
| **Module** | `scanner/phases/phase01_attack_surface/` |

### Purpose

Establish what exists. Everything downstream iterates the hosts this phase publishes, so it must
always ingest the root target — even when every enumeration source is unavailable.

### What it checks

- Certificate-transparency subdomain discovery via the public crt.sh API (`NEXUS_CRTSH_ENABLED`).
- Optional passive enumeration through `subfinder`, `amass`, `assetfinder`, `findomain`.
- DNS resolution of every candidate name (A/AAAA/CNAME/MX/TXT/NS) with TTLs.
- Liveness probing of the root host plus enumerated hosts: scheme, status code, page title, `Server`.
- Technology fingerprinting (headers, cookies, body markers, generator meta) against
  `intelligence/fingerprints/technologies.json` with built-in fallbacks.
- Surface classification: admin panels, staging/pre-prod hosts, API/GraphQL endpoints,
  documentation, CDN edges, monitoring/debug interfaces, upload services.
- Bounded port/service observation when `nmap` is available.

### Evidence collected

- One `HostRecord` per live host (`status_code`, `url`, `title`, `server`, `technologies`).
- `SubdomainRecord` + `DnsRecord` rows with the source that produced them.
- `AssetRecord` rows for each classified surface, with the URL that justified the classification.
- Fingerprint match rationale in the technology's `meta`.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| Staging / pre-production host publicly reachable | medium |
| Exposed admin panel without authentication | medium → high |
| Debug/monitoring interface reachable (Grafana, Kibana, Jenkins, Spring Actuator root) | low → medium |
| Version-bearing technology disclosure (framework/server version) | low → informational |
| Directory-listing upload surface | low |

### Settings that affect it

`NEXUS_ENABLE_SUBDOMAIN_ENUM`, `NEXUS_CRTSH_ENABLED`, `NEXUS_MAX_HOSTS`, `NEXUS_RATE_LIMIT`,
`NEXUS_REQUEST_TIMEOUT`, `NEXUS_SUBFINDER_PATH`, `NEXUS_AMASS_PATH`, `NEXUS_ASSETFINDER_PATH`,
`NEXUS_FINDOMAIN_PATH`, `NEXUS_NMAP_PATH`, `NEXUS_HTTPX_PATH`.

### External integrations

crt.sh (HTTP), `subfinder`, `amass`, `assetfinder`, `findomain`, `httpx`, `nmap`.

### Limitations & safety notes

- crt.sh rate limits aggressively; HTTP 429 produces a recorded limitation, not a failure.
- Without a subdomain tool and with crt.sh unavailable, coverage is the root host only — stated in
  `limitations`.
- Port observation is bounded and TCP-connect based; it is not a full `nmap -sV` sweep unless the
  binary is present and the phase decides to use it.
- Newly discovered hosts enter scope as *pending*; nothing is scanned off-domain without approval.

---

## Phase 2 — Endpoint Discovery

| | |
| --- | --- |
| **Key** | `endpoint_discovery` |
| **Class** | `Phase02EndpointDiscovery` |
| **Module** | `scanner/phases/phase02_endpoint_discovery/` |

### Purpose

Turn hosts into an endpoint inventory: every URL worth looking at, with its parameters and source,
so later phases can reason about specific surfaces instead of guessing paths.

### What it checks

- `robots.txt` (including `Disallow` entries that reveal admin paths) and `sitemap.xml`.
- Bounded breadth-first crawl from each live origin, depth-capped and URL-capped, honouring
  robots.txt when `NEXUS_RESPECT_ROBOTS=true`.
- Link, form (`action`, method, enctype) and `src`/`href` extraction from HTML.
- API discovery: `/openapi.json`, `/swagger.json`, `/api-docs`, `/docs`, `/graphiql`, GraphQL
  introspection availability.
- Parameter inventory: query strings, form fields, path segments that look like identifiers.
- Optional archive/crawler augmentation via `katana`, `gau`, `waybackurls`, `waymore`, `hakrawler`,
  `gospider`.
- Body caching of fetched documents (`ctx.remember`) so Phase 4 can analyse content without
  re-fetching.

### Evidence collected

- `EndpointRecord` per URL: method, path, status code, content type, `params`, discovery `source`.
- `ParameterRecord` per (name, location, endpoint).
- `JsFileRecord` registrations for later JavaScript analysis.
- Cached `DocumentRecord` bodies for the sensitive-information phase.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| Exposed OpenAPI/Swagger specification | low → medium |
| GraphQL endpoint with introspection enabled | low → medium |
| Administrative or internal path discovered in `robots.txt` | low |
| Legacy/versioned API surface still reachable (`/api/v1`, `/api/legacy`) | informational |
| Endpoint returning data without authentication (`requires_auth=false` + data body) | medium |

### Settings that affect it

`NEXUS_CRAWL_DEPTH`, `NEXUS_MAX_URLS_PER_HOST`, `NEXUS_MAX_TOTAL_ENDPOINTS`, `NEXUS_RESPECT_ROBOTS`,
`NEXUS_RATE_LIMIT`, `NEXUS_CONCURRENCY`, `NEXUS_MAX_RESPONSE_BYTES`, `NEXUS_KATANA_PATH`,
`NEXUS_GAU_PATH`, `NEXUS_WAYBACKURLS_PATH`, `NEXUS_WAYMORE_PATH`, `NEXUS_HAKRAWLER_PATH`,
`NEXUS_GOSPIDER_PATH`.

### External integrations

`katana`, `gau`, `waybackurls`, `waymore`, `hakrawler`, `gospider` (all optional).

### Limitations & safety notes

- The crawl is deliberately small by default (depth 3, 120 URLs/host, 800 endpoints/scan). Increase
  it for large applications, and expect longer scans.
- `robots.txt` Disallow rules are *recorded* but not crawled unless respect-robots is disabled.
- JavaScript-rendered navigation is missed without browser rendering; Phase 3 partially compensates
  by reading bundles.
- Query-string fuzzing is not performed here — no payloads are sent, only followed links and forms.

---

## Phase 3 — Deep JavaScript Analysis

| | |
| --- | --- |
| **Key** | `javascript_analysis` |
| **Class** | `Phase03JavascriptAnalysis` |
| **Module** | `scanner/phases/phase03_javascript_analysis/` |

### Purpose

Modern applications hide their real surface in bundles. This phase reads the JavaScript and
extracts routes, parameters, endpoints, config objects and secret hints that the HTML never shows.

### What it checks

- Every registered JS file plus bundles referenced from HTML (`script src`, dynamic `import()`).
- Client-side route tables (`routes = […]`, router configuration objects).
- Fetch/XHR/axios call sites: URL literals, base URLs, HTTP methods.
- GraphQL query strings and operation names.
- Config/bootstrap objects: `window.__CONFIG__`, `apiBase`, Firebase/Sentry/Stripe/OAuth
  initialisers, `clientId`s, project ids.
- `localStorage`/`sessionStorage` keys that suggest token storage.
- Source-map availability (`.js.map`) and `sourcesContent` exposure.
- Optional headless rendering (Playwright) to capture runtime-injected scripts.

### Evidence collected

- `JsFileRecord` per file (size, sha256, source).
- `ApiRouteRecord` per extracted route (method, kind: `rest` / `graphql` / `websocket`).
- Code-context excerpts written to `storage/evidence/<scan-id>/` for each extracted item.
- Cached JS bodies in the discovery graph for Phase 4 secret scanning.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| API key or token embedded in a client bundle | medium → high |
| Source map published with `sourcesContent` (source code disclosure) | low → medium |
| Internal-only route names disclosed (`/api/internal/debug/state`) | low |
| Long-lived JWT stored in `localStorage` | low → medium |
| GraphQL schema/operation names exposed client-side | informational |

### Settings that affect it

`NEXUS_ENABLE_JS_ANALYSIS`, `NEXUS_MAX_JS_FILES`, `NEXUS_MAX_RESPONSE_BYTES`,
`NEXUS_ENABLE_BROWSER_RENDERING`, `NEXUS_CONCURRENCY`, `NEXUS_RATE_LIMIT`.

### External integrations

Playwright + Chromium (only when `NEXUS_ENABLE_BROWSER_RENDERING=true`); no other binaries.

### Limitations & safety notes

- Bundle analysis is textual. Minified, string-obfuscated or dynamically constructed URLs can be
  missed — those are recorded as analysis limitations rather than reported as "no routes".
- Only the first `max_js_files` bundles are analysed.
- Without Playwright, runtime-only scripts (injected after load) are invisible.
- No code is executed; bundles are parsed as text, never run.

---

## Phase 4 — Sensitive Information Discovery

| | |
| --- | --- |
| **Key** | `sensitive_information` |
| **Class** | `Phase04SensitiveInformation` |
| **Module** | `scanner/phases/phase04_sensitive_information/` |

### Purpose

Find secrets and sensitive data in the corpus already collected, then prove them with a precise
match. This is the phase that turns "there is a key in the bundle" into "this exact string at this
offset matches the Stripe-secret signature with 0.9 confidence".

### What it checks

Signature families from `intelligence/signatures/secrets.json` (with built-in fallbacks):

- Cloud credentials: AWS access key/secret, GCP service account material, Azure storage keys.
- Payment/API keys: Stripe (`sk_live_`), Google API keys (`AIza…`), GitHub tokens (`ghp_`), Slack
  (`xoxb-`), Twilio, SendGrid, Mailgun, npm.
- Authentication material: JWT, bearer tokens, private key blocks (RSA/EC/OpenSSH/PGP), basic-auth
  URLs.
- Connection strings: `postgres://`, `mysql://`, `mongodb://`, `redis://`, `amqp://` with embedded
  credentials.
- Sensitive data patterns: email addresses in odd places, internal hostnames, IPv4 private ranges,
  employee identifiers, SSN/account fragments.

Cross-checks: entropy threshold, key-name context (`apiKey`, `secret`, `token`, `password`) and
duplicate suppression by value hash.

### Evidence collected

- Exact match location (URL, file, byte offset or line), plus a bounded code/JSON excerpt.
- **Redacted** value in the finding (`AKIA…LE`, first 4 + last 2 characters); the full value stays
  in the evidence file on disk.
- Signature id, pattern, entropy score and confidence in `meta`.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| Live-looking cloud access key in client-accessible content | high → critical |
| Private key block exposed | high |
| Database URL with embedded password | high |
| Third-party API secret in a bundle | medium → high |
| JWT with privileged claims in public HTML | medium |
| Email address / internal hostname disclosure | low → informational |

### Settings that affect it

`NEXUS_MAX_RESPONSE_BYTES`, `NEXUS_MAX_JS_FILES`, `NEXUS_CONCURRENCY` (only affects the bounded
top-up fetches). The phase reads `ctx.graph.documents` first and only fetches its own bounded seed
set when that corpus is empty.

### External integrations

None — pure text/signature analysis of already-collected content.

### Limitations & safety notes

- **Format matching is not liveness testing.** A well-formed key is not automatically a working key;
  Nexus does not call third-party APIs to validate a secret (that would leak it to a third party).
  Findings say "format-valid, unverified".
- Secrets inside binary assets (images, WASM, fonts) are not scanned.
- Values are redacted by default. Use the evidence file (with file permissions you control) when you
  need the full string.
- If the document corpus is empty (e.g. Phase 2 was skipped), the phase fetches a small bounded seed
  set and records that as a limitation.

---

## Phase 5 — Common Disclosure Locations

| | |
| --- | --- |
| **Key** | `disclosure_locations` |
| **Class** | `Phase05DisclosureLocations` |
| **Module** | `scanner/phases/phase05_disclosure_locations/` |

### Purpose

Check the boring, high-yield places humans forget: environment files, VCS metadata, backups, CI
descriptors, lockfiles and debug endpoints.

### What it checks

Wordlists from `intelligence/wordlists/disclosure_paths.json`, including:

- Environment/config: `/.env`, `/.env.local`, `/.env.production`, `/config.json`, `/config.yml`,
  `/settings.py`, `/appsettings.json`.
- VCS: `/.git/config`, `/.git/HEAD`, `/.svn/entries`, `/.hg/requires`.
- CI/CD & containers: `/Dockerfile`, `/docker-compose.yml`, `/.gitlab-ci.yml`, `/.github/workflows/…`,
  `/.travis.yml`, `/Jenkinsfile`.
- Dependency manifests: `/composer.lock`, `/package-lock.json`, `/yarn.lock`, `/Gemfile.lock`,
  `/requirements.txt`, `/go.sum`.
- Backups/archives: `/*.bak`, `/*.old`, `/*.zip`, `/*.tar.gz`, `/backup.sql`, `/dump.sql`.
- Debug/status: `/phpinfo.php`, `/server-status`, `/server-info`, `/actuator`, `/actuator/env`,
  `/actuator/health`, `/metrics`, `/health`, `/healthz`, `/version`, `/debug`, `/.well-known/security.txt`.
- Directory listings (`Index of /…`) and file-type recognition on the response.

Content is validated before a finding is raised (an SPA catch-all returning 200 HTML for
`/.env` does not produce an `.env` finding — the body must parse like the expected format).

### Evidence collected

- Status code, content type, body size and a bounded body excerpt per probed path.
- Parsed values where applicable (env keys, VCS remote URL, framework versions).
- The full response body for confirmed hits in `storage/evidence/<scan-id>/`.
- `DocumentRecord` caching so Phase 4 can scan discovered configuration files.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| `.env` file publicly readable | high → critical |
| `.git/` metadata exposed (remote URL, HEAD, config) | medium → high |
| SQL dump / backup archive reachable | high |
| `phpinfo()` / `server-status` exposed | medium |
| Spring Actuator `env` exposing datasource credentials | high |
| Dependency lockfile exposed (version inventory for attackers) | low |
| Directory listing enabled | low |
| `security.txt` present | informational (positive control) |

### Settings that affect it

`NEXUS_ENABLE_DISCLOSURE_PROBING`, `NEXUS_RATE_LIMIT`, `NEXUS_CONCURRENCY`,
`NEXUS_MAX_RESPONSE_BYTES`, `NEXUS_RESPECT_ROBOTS`.

### External integrations

None (wordlist is bundled JSON).

### Limitations & safety notes

- Probing is a bounded list of GETs — no extension fuzzing, no brute force, no wordlist of 100k
  paths.
- WAF/CDN catch-all pages can mask real 404s; the phase validates content shape to avoid false
  positives, at the cost of occasionally missing a real file that looks generic.
- Everything is read-only; no backup or config file is modified.

---

## Phase 6 — Error-Based Information Disclosure

| | |
| --- | --- |
| **Key** | `error_disclosure` |
| **Class** | `Phase06ErrorDisclosure` |
| **Module** | `scanner/phases/phase06_error_disclosure/` |

### Purpose

Coax the application into telling you how it is built: stack traces, SQL fragments, framework
paths, ORM internals and debug flags.

### What it checks

Small, safe input mutations against already-discovered endpoints, matched against
`intelligence/patterns/error_signatures.json`:

- Type confusion on numeric/id parameters (`?id=abc`, `?page=0`, `?limit=-1`).
- Malformed JSON bodies on JSON endpoints (with `Content-Type: application/json`).
- Content-negotiation mismatch (`Accept: application/json` on an HTML route, and the reverse).
- Array/object injection into scalar parameters (`?id[]=1`, `?q[a]=1`).
- Boundary values (very long strings, unicode, null bytes) — bounded length, no exploitation.
- HTTP method mismatch (`POST` to a `GET`-only route) and unknown-route 404/500 pages.
- Framework-specific tell-tales in default error pages (Django `DEBUG = True`, Laravel Ignition,
  Symfony profiler, Spring whitelabel, Next.js error overlay, PHP `display_errors`).
- Optional oversized-body probes when `NEXUS_ENABLE_OVERSIZED_PAYLOADS=true`.

### Evidence collected

- The exact mutated request (method, path, headers, bounded body).
- The response status plus the matched error excerpt and the signature id that matched.
- Framework/path/file/line fragments extracted from the trace.
- Full error bodies in `storage/evidence/<scan-id>/`.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| Stack trace with absolute file paths | medium |
| SQL/ORM error exposing table, column or query structure | medium |
| Debug mode enabled in production (`DEBUG=True`, Ignition, whitelabel) | medium → high |
| Framework and exact version leaked in an error page | low |
| Verbose 500 on a public endpoint | low → medium |

### Settings that affect it

`NEXUS_ENABLE_ERROR_PROBING`, `NEXUS_ENABLE_OVERSIZED_PAYLOADS`, `NEXUS_RATE_LIMIT`,
`NEXUS_CONCURRENCY`, `NEXUS_REQUEST_TIMEOUT`.

### External integrations

None.

### Limitations & safety notes

- No SQL injection payloads, no template injection payloads, no XSS payloads. Only type/format
  confusion that a normal client could produce. Exploitation is out of scope by design.
- Parameter discovery limits what can be probed: an endpoint with no discovered parameters is only
  probed via method/negotiation mismatches.
- Applications with custom error handling hide everything — a silent result is not proof of a
  hardened error handler, only that nothing matched.
- Oversized probes are opt-in because they send larger bodies; leave them off against fragile
  production systems.

---

## Phase 7 — Authentication & Authorization Disclosure

| | |
| --- | --- |
| **Key** | `auth_disclosure` |
| **Class** | `Phase07AuthDisclosure` |
| **Module** | `scanner/phases/phase07_auth_disclosure/` |

### Purpose

Describe the authentication model the application reveals to anonymous users — and where it leaks
identifiers or decisions it should not.

### What it checks

- Anonymous "who am I" style endpoints (`/api/v1/me`, `/api/user`, `/api/session`): what is returned
  when unauthenticated, and whether it includes debug or internal data.
- Cookie hygiene: `Secure`, `HttpOnly`, `SameSite`, `Domain`, `Path`, lifetime, and suggestive names
  (`session`, `jwt`, `auth`, `remember`).
- JWT observation: decode header/payload of any token found (no signature verification claims),
  extracting `alg`, `role`, `scope`, `tenant`, `sub`, `iss`, `exp`.
- Role, tenant, organisation and account identifiers visible in anonymous responses.
- Login/auth endpoint inventory: SSO issuer, OAuth `client_id`, redirect URIs, password-reset flows.
- Indications of unauthenticated data access on endpoints that look protected (`admin`, `billing`,
  `audit`, `internal`).
- Optional: attempt no credentials at all — the phase never guesses or stuffs passwords.

### Evidence collected

- The anonymous request/response pair for each observed auth surface.
- Decoded JWT header and payload (with a note that the signature is not verified).
- Cookie attribute table per `Set-Cookie` header.
- Identifier inventory with the exact JSON path each identifier came from.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| Sensitive data returned to anonymous users | high |
| Session cookie without `Secure`/`HttpOnly` | medium |
| `SameSite=None` without `Secure` | low → medium |
| JWT with privileged claims exposed in public content | medium |
| Tenant/organisation identifiers enumerable anonymously | low → medium |
| OAuth `client_id` / SSO issuer disclosure | informational |

### Settings that affect it

`NEXUS_ENABLE_AUTH_CHECKS`, `NEXUS_RATE_LIMIT`, `NEXUS_MAX_RESPONSE_BYTES`,
`NEXUS_CONCURRENCY`.

### External integrations

None.

### Limitations & safety notes

- Anonymous only. Nexus never logs in, never sprays credentials and never uses a session you did not
  provide. Authenticated-only disclosure needs a separate credentialed pass.
- JWT signature/liveness is not verified — a decoded token proves structure and claims, not validity.
- A cookie missing `Secure` matters only over plaintext HTTP; the finding says so rather than
  overstating impact.
- Gating decisions (whether a specific role *should* see a field) require human judgement; the phase
  reports exposure, not broken authorisation logic it cannot prove without a second identity.

---

## Phase 8 — HTTP Header & Metadata Disclosure

| | |
| --- | --- |
| **Key** | `header_disclosure` |
| **Class** | `Phase08HeaderDisclosure` |
| **Module** | `scanner/phases/phase08_header_disclosure/` |

### Purpose

Read the response metadata: banners, debug headers, CORS policy, cache behaviour, request-ID
surfaces and security-header posture.

### What it checks

Rules from `intelligence/rules/headers.json` / `headers_rules.json`:

- Banner/version headers: `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-Generator`,
  `X-Runtime`, `X-Version`, `X-Build-ID`, `X-Backend`, `X-Environment`, `X-Debug`.
- Internal infrastructure leakage: `X-Internal-Host`, `Via`, `X-Cache`, `X-Served-By`,
  `X-Amz-Cf-Id`, hostnames with `.local`/`.internal` suffixes.
- CORS: `Access-Control-Allow-Origin` (`*`, or reflecting an arbitrary `Origin`),
  `Access-Control-Allow-Credentials: true` combined with a wildcard/reflected origin,
  allowed methods/headers breadth — verified with a controlled foreign `Origin` request.
- Security-header posture: presence/values of `Content-Security-Policy`, `Strict-Transport-Security`,
  `X-Content-Type-Options`, `X-Frame-Options`/`frame-ancestors`, `Referrer-Policy`,
  `Permissions-Policy` (missing headers are hardening observations, not vulnerabilities).
- Cache behaviour on data endpoints: `Cache-Control: public` on authenticated-looking responses,
  missing `Vary: Origin` with CORS.
- Request-ID correlation headers (`X-Request-ID`, `X-Correlation-ID`) — informational, useful for
  support/traceability questions.

### Evidence collected

- Complete response headers for each examined host/endpoint path.
- The controlled CORS request (foreign `Origin`) and its exact response headers.
- Matched rule id, header name, value and the comparison baseline.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| CORS reflecting arbitrary origins with credentials | medium → high |
| Debug header enabled (`X-Debug: true`) | low → medium |
| Internal hostname disclosed in a header | low |
| Exact server/framework version disclosed | low → informational |
| Missing CSP / HSTS on a production site | informational (hardening) |
| Cacheable authenticated response | low → medium |

### Settings that affect it

`NEXUS_RATE_LIMIT`, `NEXUS_CONCURRENCY`, `NEXUS_REQUEST_TIMEOUT`, `NEXUS_USER_AGENT`.

### External integrations

None. CORS verification sends one extra request with a controlled `Origin`, to a target already in
scope.

### Limitations & safety notes

- Header findings are frequently *low* by design. A missing optional security header without
  demonstrated impact is a report-only hardening observation, not an exploitable vulnerability —
  Nexus labels it that way.
- CDN-injected headers describe the CDN, not the application; the finding text names the source.
- Header behaviour can differ per route and per region. Only the paths the scan actually visited are
  representative.

---

## Phase 9 — Cloud & Storage Disclosure

| | |
| --- | --- |
| **Key** | `cloud_storage` |
| **Class** | `Phase09CloudStorage` |
| **Module** | `scanner/phases/phase09_cloud_storage/` |

### Purpose

Find the cloud resources the application references — buckets, blobs and hosted services — and check
whether any of them are anonymously readable.

### What it checks

Provider patterns from `intelligence/patterns/cloud_providers.json`:

- AWS S3 virtual-host (`bucket.s3.amazonaws.com`) and path-style URLs, plus bare bucket names in JS
  config.
- Azure Blob (`*.blob.core.windows.net`), Google Cloud Storage (`storage.googleapis.com`),
  Firebase (`*.firebaseapp.com`, `*.firebaseio.com`, Firestore), Supabase.
- DigitalOcean Spaces, Backblaze B2, Wasabi, Rackspace Cloud Files.
- CloudFront/Cloudflare-fronted asset hosts (recorded as CDN assets, not storage).
- Bounded, read-only access checks: an unauthenticated `GET` of the bucket root/object and
  interpretation of `ListBucketResult` (public listing) vs `AccessDenied` vs successful object fetch.
- Signed-URL detection with expiry inspection (does not attempt to reuse the signature).

### Evidence collected

- Every reference with the URL and the document it came from.
- Access-check request/response (status, provider error code, truncated listing).
- Bucket listing excerpts (bounded) written to `storage/evidence/<scan-id>/`.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| Publicly listable S3/GCS/Blob bucket | medium → high |
| Publicly readable objects containing sensitive data | high |
| Bucket name/tenant disclosure without exposure | low → informational |
| Long-lived signed URL exposed | low → medium |

### Settings that affect it

`NEXUS_ENABLE_CLOUD_CHECKS`, `NEXUS_RATE_LIMIT`, `NEXUS_REQUEST_TIMEOUT`,
`NEXUS_MAX_RESPONSE_BYTES`.

### External integrations

Direct HTTPS requests to the provider endpoints (no SDKs, no credentials).

### Limitations & safety notes

- **Read-only.** Nexus never writes, never uploads and never deletes. If a bucket is writeable, the
  report says "writeability not tested".
- Provider responses are interpreted conservatively: a 403 is recorded as "exists, not publicly
  readable", not as a finding.
- Bucket enumeration is limited to references actually found in the target's own content — Nexus
  does not brute-force bucket names against the provider.
- Cross-account/permission misconfiguration deeper than anonymous access requires credentials and is
  out of scope.

---

## Phase 10 — GitHub & OSINT Disclosure

| | |
| --- | --- |
| **Key** | `osint` |
| **Class** | `Phase10Osint` |
| **Module** | `scanner/phases/phase10_osint/` |

### Purpose

Look at what the organisation publishes outside its own web server: public repositories, package
registries and archives — where credentials, internal hostnames and infrastructure details commonly
leak.

### What it checks

Rules from `intelligence/rules/osint_rules.json`:

- GitHub code search for the root domain and organisation (requires `NEXUS_GITHUB_TOKEN` for useful
  quota; anonymous access is heavily rate limited).
- Repository metadata: public repos, default branches, topics, and files that should not be public
  (`id_rsa`, `.env`, `terraform.tfvars`, kubeconfigs).
- Package registry presence (npm/PyPI) for the domain-derived names.
- Web archive references (Wayback) that mention internal hostnames that no longer resolve.
- Terraform/CI artefacts referencing bucket names, account ids and internal endpoints.
- Correspondence between OSINT findings and assets discovered in Phase 1 (cross-validation).

### Evidence collected

- The search query, result URL, and the matched excerpt for each hit.
- Repository/package identifiers and the reason they were linked to the target.
- Cross-references stored in `AssetRecord(kind="osint_artifact")` / `repository` / `package`.

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| Credential committed to a public repository | high → critical |
| Internal hostname/infrastructure detail in public code | low → medium |
| Public repo exposing deployment configuration | medium |
| Package published under the organisation's namespace (supply-chain surface) | informational |
| Archived page still referencing removed internal systems | informational |

### Settings that affect it

`NEXUS_ENABLE_OSINT`, `NEXUS_GITHUB_TOKEN`, `NEXUS_RATE_LIMIT`, `NEXUS_REQUEST_TIMEOUT`.

### External integrations

GitHub REST API (optional token), package registries, the Wayback Machine. All optional; each gives
a recorded limitation when unavailable.

### Limitations & safety notes

- **Attribution risk.** OSINT hits are linked by name similarity; the finding states *how* the link
  was made (domain in README, org name match) so a reviewer can reject false attributions.
- Anonymous GitHub search is limited to a handful of requests per minute; without a token the phase
  is shallow by design and says so.
- Only public data is read. No repository is cloned unless a wrapper tool is available, and no
  authentication is attempted with found credentials.
- Scope is the authorised organisation only — the phase does not wander into unrelated
  organisations that happen to share a string.

---

## Phase 11 — Validation & Reporting

| | |
| --- | --- |
| **Key** | `validation` |
| **Class** | `Phase11Validation` |
| **Module** | `scanner/phases/phase11_validation/` |

### Purpose

Make the result set trustworthy before it reaches a human: re-fetch, de-duplicate, calibrate. This
phase runs last and is explicitly forbidden from inventing findings.

### What it checks

- **Re-validation:** re-fetches the evidence URL for a sample of findings (bounded) and confirms the
  matched marker is still present → `validation_status = confirmed`; gone → `false_positive`/`resolved`
  with the reason recorded.
- **Deduplication:** collapses findings that share a fingerprint despite different URLs/phases
  (e.g. the same key found in HTML and in the bundle), keeping the strongest evidence and noting the
  other locations in `meta`.
- **Severity calibration:** applies the calibration rules (secret confirmed in a public asset + live
  context → raise; header-only disclosure → low; unverified format-only secret → keep medium and mark
  "unverified").
- **Confidence adjustment:** evidence re-fetch success raises confidence; a failed re-fetch lowers it
  rather than deleting the finding.
- **Summary construction:** populates the counts, top categories and per-phase findings numbers used
  by the dashboard and reports.
- **Dedup/calibration notes** are attached as findings of their own only where the adjustment itself
  is reportable (e.g. "same secret found in 3 public assets").

### Evidence collected

- The re-validation request/response pair per re-checked finding.
- Before/after severity and confidence with the rule that changed them, in `meta.calibration`.
- A validation summary in the phase stats (checked, confirmed, downgraded, deduplicated).

### Findings produced (typical severities)

| Finding | Typical severity |
| --- | --- |
| Duplicate disclosure across multiple public assets (aggregated) | inherits the strongest severity |
| Confirmed exposure (status upgraded) | inherits, with raised confidence |
| Stale/removed disclosure detected on re-fetch | recorded as `resolved`, informational |

### Settings that affect it

`NEXUS_RATE_LIMIT`, `NEXUS_REQUEST_TIMEOUT`, `NEXUS_MAX_RESPONSE_BYTES`.

### External integrations

None.

### Limitations & safety notes

- Re-validation is **sampled and bounded** — it never re-fetches every finding on a large scan; the
  number checked is reported in the phase stats.
- A finding that could not be re-checked keeps its original status; it is not silently dropped.
- Calibration is rule-based, not authoritative. A reviewer can (and should) override severity in a
  client report.
- This phase cannot add findings without prior evidence by contract — if you see a finding whose
  `phase` is 11, it is a dedup/calibration artefact, and its evidence points at the original
  disclosure.

---

## Cross-phase behaviour worth knowing

**Ordering dependencies** (from `CONTRACTS.md` §4):

- Phase 1 must publish live hosts and origins; Phases 2, 3, 5, 7, 8, 9 all iterate them.
- Phase 2 must publish endpoints and JS file registrations for Phase 3.
- Phase 4 reads the document corpus cached by Phases 1/2/3/5 and only fetches its own seeds when that
  corpus is empty.
- Phase 11 runs last over `graph.findings` and may only adjust existing findings.

**Turning phases off.** Disabling a phase with its `NEXUS_ENABLE_*` flag reports it as `skipped` —
never as a clean result. Downstream phases degrade the same way and record why.

**Where results come from.** Every finding in the UI and in reports is a `findings` row with an
`evidence` child row; nothing is generated at display time. That is what makes the report defensible.

**Bounded by default.** Defaults are intentionally conservative (8 req/s, 8 concurrent, depth 3,
120 URLs/host, 800 endpoints, 60 JS files, 25 hosts). Raise them for internal applications; keep them
low for fragile production systems.
