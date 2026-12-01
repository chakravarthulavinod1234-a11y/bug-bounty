"""Local fixture web application used for all Nexus tests.

Deliberately contains safe, simulated examples of everything the scanner detects:

* technology disclosure (headers, generator meta, script paths)
* exposed test configuration (``/.env``, ``/config.json``, ``/.git/config``)
* mock API routes (REST, GraphQL, OpenAPI, WebSocket)
* test JavaScript files with hidden routes, config keys and fake secrets
* simulated sensitive strings (obviously fake, no real credentials)
* verbose error messages and stack traces
* header disclosure (Server, X-Powered-By, X-Debug, CORS, internal hostnames)
* mock cloud resource references (S3/Blob/GCS/Firebase style URLs)
* public documentation
* authentication metadata (anonymous profile endpoint, JWT, cookies)

Run:  python -m tests.fixtures.testapp.app --port 8899
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

try:
    from fastapi import FastAPI, Request, Response
    from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
except ImportError:  # pragma: no cover - fixture requires fastapi
    raise SystemExit("The fixture app requires fastapi. Install requirements.txt first.")

BASE = "http://127.0.0.1:8899"

app = FastAPI(title="Nexus Fixture App", docs_url="/api-docs", openapi_url="/openapi.json")

# --------------------------------------------------------------------------- #
# obviously fake credentials (format-valid, never real)
# --------------------------------------------------------------------------- #
FAKE = {
    "aws_key": "AKIAIOSFODNN7EXAMPLE",
    "aws_secret": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "google_key": "AIzaSyD-EXAMPLEFAKEKEY1234567890abcdefg",
    "stripe_key": "FAKE_STRIPE_SECRET_FOR_TESTS",
    "github_token": "ghp_EXAMPLEfakeTOKEN0000000000000000000000",
    "slack_token": "xoxb-EXAMPLE-FAKE-TOKEN-000000000000",
    "jwt": (
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9."
        "eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwicm9sZSI6ImFkbWluIiwidGVuYW50Ijoi"
        "YWNtZS1wcm9kIiwiaWF0IjoxNTE2MjM5MDIyfQ."
        "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
    ),
    "private_key": (
        "-----BEGIN RSA PRIVATE KEY-----\n"
        "MIIEowIBAAKCAQEAexamplefakekeymaterialnotarealkey000000000000000000\n"
        "-----END RSA PRIVATE KEY-----"
    ),
    "db_password": "Sup3rS3cretTestPw!",
    "internal_url": "http://internal-db.fixture.local:5432",
    "private_ip": "10.20.30.40",
}

FIXTURE_ENV = f"""# fixture only - fake values
APP_ENV=production
APP_DEBUG=true
DATABASE_URL=postgres://fixture_user:{FAKE['db_password']}@internal-db.fixture.local:5432/fixture
AWS_ACCESS_KEY_ID={FAKE['aws_key']}
AWS_SECRET_ACCESS_KEY={FAKE['aws_secret']}
STRIPE_SECRET_KEY={FAKE['stripe_key']}
REDIS_URL=redis://:cachepw@10.20.30.41:6379/0
SMTP_PASSWORD=smtp-test-password
JWT_SECRET=fixture-jwt-hmac-secret-value
"""

INDEX_HTML = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Nexus Fixture App - Public Portal</title>
  <meta name="generator" content="FixtureCMS 2.4.1">
  <meta name="description" content="Local fixture application for scanner integration tests">
  <link rel="stylesheet" href="/static/bootstrap.min.css">
  <link rel="stylesheet" href="/static/app.css">
  <script src="/static/jquery.min.js"></script>
  <script src="/static/app.js"></script>
  <script type="module" src="/static/main.chunk.js"></script>
</head>
<body data-reactroot="">
  <nav>
    <a href="/">Home</a>
    <a href="/about">About</a>
    <a href="/docs">Documentation</a>
    <a href="/api/products?limit=10&sort=asc">Products API</a>
    <a href="/admin/">Admin</a>
    <a href="/uploads/">Uploads</a>
  </nav>
  <main>
    <h1>Fixture App</h1>
    <p>Contact: support@fixture.local &mdash; engineering: dev-team@fixture.local</p>
    <form action="/api/search" method="GET">
      <input name="q" placeholder="search">
      <select name="category"><option>all</option></select>
      <button type="submit">Search</button>
    </form>
    <form action="/api/feedback" method="POST" enctype="multipart/form-data">
      <input name="subject"><textarea name="message"></textarea>
      <input type="file" name="attachment"><button>Send</button>
    </form>
    <!-- TODO: remove debug flag before release; internal host: app-01.fixture.local -->
    <a href="{FAKE['internal_url']}">internal metrics</a>
    <img src="/static/logo.png" alt="logo">
    <script>
      window.__FIXTURE_CONFIG__ = {{"apiBase": "/api", "environment": "production",
        "featureFlags": {{"newCheckout": true, "betaSearch": false}},
        "sentryDsn": "https://examplepublickey@o0.ingest.sentry.io/0"}};
    </script>
  </main>
  <footer>Fixture App v2.4.1 &middot; <a href="/sitemap.xml">sitemap</a></footer>
</body>
</html>
"""

APP_JS = f"""(function () {{
  "use strict";
  const API = "/api";
  const config = {{
    apiKey: "{FAKE['google_key']}",
    githubToken: "{FAKE['github_token']}",
    slackToken: "{FAKE['slack_token']}",
    jwtSecret: "fixture-jwt-hmac-secret-value",
    stripePublishable: "pk_test_fixture0000000000000000",
    firebase: {{ apiKey: "{FAKE['google_key']}", projectId: "fixture-project" }},
    oauth: {{ authorizeUrl: "https://auth.fixture.local/oauth2/authorize", clientId: "fixture-web" }},
    featureFlagDebug: true
  }};

  // hidden routes
  const routes = [
    "/api/v1/users/{{id}}",
    "/api/v1/users/{{id}}/billing",
    "/api/v1/admin/audit-log",
    "/api/v2/export/report",
    "/api/v2/import/customers",
    "/api/internal/debug/state",
    "/api/health/detail",
    "/graphql",
    "/ws/notifications"
  ];

  async function loadUser(id) {{
    return fetch(API + "/v1/users/" + id, {{
      headers: {{ Authorization: "Bearer {FAKE['jwt']}" }}
    }});
  }}

  function loadOrders(id) {{
    const xhr = new XMLHttpRequest();
    xhr.open("GET", "/api/v1/users/" + id + "/orders?status=open&page=1");
    xhr.setRequestHeader("X-API-Key", config.apiKey);
    xhr.send();
  }}

  const axiosInstance = axios.create({{ baseURL: "/api/v2" }});
  axiosInstance.post("/import/customers", {{ dryRun: false, source: "crm" }});

  const socket = new WebSocket("wss://fixture.local/ws/notifications");
  localStorage.setItem("fixture.token", "{FAKE['jwt']}");
  localStorage.setItem("fixture_theme", "dark");
  sessionStorage.setItem("fixture.sessionId", "sess-fixture-0001");

  const gql = `query UserBilling($id: ID!) {{ user(id: $id) {{ id email role tenant balance }} }}`;

  new Worker("/static/worker.js");
  navigator.serviceWorker && navigator.serviceWorker.register("/service-worker.js");

  window.__APP_BOOTSTRAP__ = {{ routes, config, buildId: "fixture-build-2024-11" }};
}})();
"""

MAIN_CHUNK_JS = """/** webpack chunk - fixture */
import { renderApp } from "/static/chunk-vendors.js";
const endpoints = {
  profile: "/api/v1/me",
  tenantSettings: "/api/v1/tenant/settings",
  uploadAvatar: "/api/v1/me/avatar",
  exportData: "/api/v1/me/export?format=json",
  debugInfo: "/api/internal/debug/env"
};
const params = ["userId", "tenantId", "role", "includeBilling", "impersonate"];
export default endpoints;
console.log("chunk loaded", params);
"""

PRODUCTS = [
    {"id": 1, "name": "Widget", "price": 9.99, "internal_cost": 3.5, "tenant_id": "acme-prod"},
    {"id": 2, "name": "Gadget", "price": 19.99, "internal_cost": 7.25, "tenant_id": "acme-prod"},
]

CUSTOMERS = [
    {"id": 1001, "email": "alice@example.com", "role": "customer", "tenant": "acme-prod",
     "account_number": "ACCT-1001", "ssn_last4": "1234"},
    {"id": 1002, "email": "bob@example.com", "role": "customer", "tenant": "acme-prod",
     "account_number": "ACCT-1002", "ssn_last4": "5678"},
]


# --------------------------------------------------------------------------- #
# Middleware: header disclosure
# --------------------------------------------------------------------------- #
@app.middleware("http")
async def add_disclosing_headers(request: Request, call_next):
    response: Response = await call_next(request)
    response.headers["Server"] = "nginx/1.18.0 (Ubuntu)"
    response.headers["X-Powered-By"] = "PHP/7.4.3"
    response.headers["X-AspNet-Version"] = "4.0.30319"
    response.headers["X-Generator"] = "FixtureCMS 2.4.1"
    response.headers["X-Runtime"] = "0.084512"
    response.headers["X-Version"] = "2.4.1"
    response.headers["X-Backend"] = "app-01.fixture.local:8080"
    response.headers["X-Environment"] = "production"
    response.headers["X-Debug"] = "true"
    response.headers["X-Request-ID"] = "req-fixture-0001"
    response.headers["X-Correlation-ID"] = "corr-fixture-0001"
    response.headers["X-Build-ID"] = "fixture-build-2024-11"
    if request.url.path.startswith("/api"):
        response.headers["Access-Control-Allow-Origin"] = "*"
        response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, DELETE, OPTIONS"
        response.headers["Access-Control-Allow-Headers"] = "Authorization, X-API-Key, Content-Type"
        response.headers["Access-Control-Allow-Credentials"] = "true"
    response.headers["X-Internal-Host"] = "internal-db.fixture.local"
    return response


# --------------------------------------------------------------------------- #
# Pages
# --------------------------------------------------------------------------- #
@app.get("/", response_class=HTMLResponse)
async def index() -> str:
    return INDEX_HTML


@app.get("/about", response_class=HTMLResponse)
async def about() -> str:
    return """<html><head><title>About - Fixture App</title>
<link rel="stylesheet" href="/static/app.css"></head><body>
<h1>About</h1><p>Fixture app for automated security testing.</p>
<a href="/docs">Docs</a> <a href="/status">Status</a>
<script src="/static/app.js"></script></body></html>"""


@app.get("/docs", response_class=HTMLResponse)
async def docs() -> str:
    return """<html><head><title>Documentation - Fixture App</title></head><body>
<h1>Public documentation</h1>
<p>API base: <code>https://api.fixture.local/v2</code></p>
<p>Storage bucket: <code>https://fixture-assets.s3.amazonaws.com</code></p>
<p>Docs mirror: <code>https://fixture-docs.s3.amazonaws.com/index.html</code></p>
<p>GCS: <code>https://storage.googleapis.com/fixture-public/index.html</code></p>
<p>Firebase: <code>https://fixture-project.firebaseapp.com</code></p>
<p>Grafana: <code>https://grafana.fixture.local</code> Kibana: <code>https://kibana.fixture.local:5601</code></p>
<p>Jenkins: <code>https://jenkins.fixture.local:8080</code></p>
<p>support@fixture.local</p>
<pre id="integration-config">
github_token = {FAKE['github_token']}
slack_token  = {FAKE['slack_token']}
</pre>
</body></html>"""


@app.get("/status", response_class=HTMLResponse)
async def status_page() -> str:
    return "<html><body><h1>Status</h1><p>All systems operational</p></body></html>"


@app.get("/uploads/", response_class=HTMLResponse)
async def uploads_index() -> str:
    return """<html><head><title>Index of /uploads</title></head><body>
<h1>Index of /uploads</h1><ul>
<li><a href="/uploads/report-2024.pdf">report-2024.pdf</a></li>
<li><a href="/uploads/export.csv">export.csv</a></li>
</ul></body></html>"""


@app.get("/admin/", response_class=HTMLResponse)
async def admin_index() -> str:
    return """<html><head><title>Admin Console</title>
<script src="/static/admin.js"></script></head><body>
<h1>Admin Console</h1><p>Admin panel: manage users, tenants and exports.</p>
<a href="/admin/users">Users</a> <a href="/admin/settings">Settings</a>
</body></html>"""


@app.get("/admin/users", response_class=HTMLResponse)
async def admin_users() -> str:
    return "<html><body><h1>Admin Users</h1><p>User administration page.</p></body></html>"


@app.get("/admin/settings", response_class=HTMLResponse)
async def admin_settings() -> str:
    return "<html><body><h1>Admin Settings</h1><p>Settings page.</p></body></html>"


# --------------------------------------------------------------------------- #
# Public assets
# --------------------------------------------------------------------------- #
@app.get("/static/app.js")
async def static_app_js() -> Response:
    return Response(APP_JS, media_type="application/javascript")


@app.get("/static/main.chunk.js")
async def static_main_chunk() -> Response:
    return Response(MAIN_CHUNK_JS, media_type="application/javascript")


@app.get("/static/worker.js")
async def static_worker() -> Response:
    return Response("self.onmessage = (e) => { fetch('/api/v1/internal/worker-ping'); };",
                    media_type="application/javascript")


@app.get("/static/admin.js")
async def static_admin_js() -> Response:
    return Response("""
fetch('/api/v1/admin/audit-log?limit=100').then(r => r.json());
const adminToken = 'eyJhbGciOiJIUzI1NiJ9.eyJyb2xlIjoiYWRtaW4ifQ.signature-placeholder';
fetch('/api/internal/debug/state');
""", media_type="application/javascript")


@app.get("/static/app.css")
async def static_css() -> Response:
    return Response("body{font-family:sans-serif}/* fixture styles */", media_type="text/css")


@app.get("/static/bootstrap.min.css")
async def static_bootstrap() -> Response:
    return Response("/*! Bootstrap v5.3.0 */ body{margin:0}", media_type="text/css")


@app.get("/static/jquery.min.js")
async def static_jquery() -> Response:
    return Response("/*! jQuery v3.7.1 */ !function(e){}();", media_type="application/javascript")


@app.get("/static/logo.png")
async def static_logo() -> Response:
    png = bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000a49444154789c6300010000050001"
        "0d0a2db40000000049454e44ae426082"
    )
    return Response(png, media_type="image/png")


@app.get("/service-worker.js")
async def service_worker() -> Response:
    return Response("self.addEventListener('fetch', () => {});",
                    media_type="application/javascript")


# --------------------------------------------------------------------------- #
# Well-known / discovery
# --------------------------------------------------------------------------- #
@app.get("/robots.txt", response_class=PlainTextResponse)
async def robots() -> str:
    return "User-agent: *\nDisallow: /admin/\nAllow: /\nSitemap: " + BASE + "/sitemap.xml\n"


@app.get("/sitemap.xml")
async def sitemap() -> Response:
    urls = ["/", "/about", "/docs", "/status", "/api/products"]
    body = '<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">'
    body += "".join(f"<url><loc>{BASE}{u}</loc></url>" for u in urls)
    body += "</urlset>"
    return Response(body, media_type="application/xml")


@app.get("/.well-known/security.txt", response_class=PlainTextResponse)
async def security_txt() -> str:
    return "Contact: mailto:security@fixture.local\nExpires: 2027-01-01T00:00:00Z\n"


# --------------------------------------------------------------------------- #
# Disclosure locations
# --------------------------------------------------------------------------- #
@app.get("/.env", response_class=PlainTextResponse)
async def dot_env() -> str:
    return FIXTURE_ENV


@app.get("/config.json")
async def config_json() -> JSONResponse:
    return JSONResponse({
        "environment": "production",
        "debug": True,
        "database": {"host": "internal-db.fixture.local", "port": 5432,
                     "user": "fixture_user", "password": FAKE["db_password"],
                     "name": "fixture"},
        "redis": {"host": "10.20.30.41", "port": 6379},
        "aws": {"key": FAKE["aws_key"], "region": "us-east-1",
                "bucket": "fixture-assets"},
        "features": {"betaSearch": False, "newCheckout": True},
        "tls": {"pem": FAKE["private_key"]},
        "integrations": {"slack": FAKE["slack_token"], "github": FAKE["github_token"]},
    })


@app.get("/.git/config", response_class=PlainTextResponse)
async def git_config() -> str:
    return """[core]
\trepositoryformatversion = 0
[remote "origin"]
\turl = git@github.com:fixture-org/fixture-app.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[user]
\temail = dev-team@fixture.local
"""


@app.get("/.git/HEAD", response_class=PlainTextResponse)
async def git_head() -> str:
    return "ref: refs/heads/main\n"


@app.get("/composer.lock")
async def composer_lock() -> JSONResponse:
    return JSONResponse({"_readme": ["fixture"], "packages": [
        {"name": "monolog/monolog", "version": "2.9.1"},
        {"name": "guzzlehttp/guzzle", "version": "7.8.1"},
    ]})


@app.get("/package-lock.json")
async def package_lock() -> JSONResponse:
    return JSONResponse({
        "name": "fixture-app", "lockfileVersion": 3,
        "packages": {"": {"name": "fixture-app", "version": "2.4.1"}},
        "dependencies": {"lodash": {"version": "4.17.20"}, "axios": {"version": "1.6.0"}},
    })


@app.get("/Dockerfile", response_class=PlainTextResponse)
async def dockerfile() -> str:
    return "FROM node:18-alpine\nWORKDIR /app\nENV NODE_ENV=production\nCMD [\"node\",\"server.js\"]\n"


@app.get("/docker-compose.yml", response_class=PlainTextResponse)
async def compose() -> str:
    return "services:\n  web:\n    image: fixture-app:2.4.1\n    ports:\n      - '8080:8080'\n"


@app.get("/.gitlab-ci.yml", response_class=PlainTextResponse)
async def gitlab_ci() -> str:
    return "stages: [build, deploy]\nbuild:\n  script: [npm ci, npm run build]\n"


# debug / status endpoints ------------------------------------------------ #
@app.get("/phpinfo.php", response_class=HTMLResponse)
async def phpinfo() -> str:
    return """<html><body><h1>PHP Version 7.4.3</h1>
<table><tr><td>System</td><td>Linux app-01 5.4.0-150-generic</td></tr>
<tr><td>DOCUMENT_ROOT</td><td>/var/www/fixture/public</td></tr>
<tr><td>Server API</td><td>FPM/FastCGI</td></tr></table></body></html>"""


@app.get("/server-status", response_class=HTMLResponse)
async def server_status() -> str:
    return """<html><body><h1>Apache Server Status for app-01.fixture.local</h1>
<dl><dt>Server Version: Apache/2.4.41 (Ubuntu) OpenSSL/1.1.1f</dt>
<dt>Server MPM: event</dt><dt>Total Accesses: 4821</dt></dl></body></html>"""


@app.get("/actuator")
async def actuator_root() -> JSONResponse:
    return JSONResponse({"_links": {
        "self": {"href": BASE + "/actuator", "templated": False},
        "health": {"href": BASE + "/actuator/health"},
        "env": {"href": BASE + "/actuator/env"},
        "metrics": {"href": BASE + "/actuator/metrics"},
    }})


@app.get("/actuator/env")
async def actuator_env() -> JSONResponse:
    return JSONResponse({"activeProfiles": ["production"], "propertySources": [
        {"name": "systemEnvironment", "properties": {
            "DATABASE_URL": {"value": "jdbc:postgresql://internal-db.fixture.local:5432/fixture"},
            "SPRING_DATASOURCE_PASSWORD": {"value": FAKE["db_password"]},
        }}
    ]})


@app.get("/actuator/health")
async def actuator_health() -> JSONResponse:
    return JSONResponse({"status": "UP", "components": {
        "db": {"status": "UP", "details": {"database": "PostgreSQL", "version": "14.9"}},
        "redis": {"status": "UP"},
    }})


@app.get("/server-info", response_class=HTMLResponse)
async def server_info() -> str:
    return ("<html><body><h1>Server Information</h1><pre>Server Version: Apache/2.4.41\n"
            "Hostname: app-01.fixture.local\nDocumentRoot: /var/www/fixture/public</pre></body></html>")


@app.get("/metrics", response_class=PlainTextResponse)
async def metrics() -> str:
    return "# HELP app_requests_total Total requests\napp_requests_total{status=\"200\"} 4821\n"


@app.get("/health")
async def health() -> JSONResponse:
    return JSONResponse({"status": "ok", "version": "2.4.1"})


@app.get("/healthz")
async def healthz() -> JSONResponse:
    return JSONResponse({"status": "ok"})


@app.get("/version")
async def version_ep() -> JSONResponse:
    return JSONResponse({"version": "2.4.1", "build": "fixture-build-2024-11",
                         "commit": "abc1234", "node": "18.19.0"})


# API documentation ------------------------------------------------------- #
@app.get("/openapi.json")
async def openapi_doc() -> JSONResponse:
    return JSONResponse({
        "openapi": "3.0.1",
        "info": {"title": "Fixture API", "version": "2.4.1",
                 "description": "Internal fixture API"},
        "servers": [{"url": "https://api.fixture.local/v2"}],
        "paths": {
            "/v1/users/{id}": {"get": {"summary": "Get user", "parameters": [
                {"name": "id", "in": "path", "required": True}]}},
            "/v1/users/{id}/billing": {"get": {"summary": "Billing"}},
            "/v1/admin/audit-log": {"get": {"summary": "Audit log"}},
            "/v2/export/report": {"post": {"summary": "Export report"}},
        },
    })


@app.get("/swagger.json")
async def swagger_doc() -> JSONResponse:
    return JSONResponse({"swagger": "2.0", "info": {"title": "Fixture Legacy API", "version": "1.0"},
                         "basePath": "/api", "paths": {"/v1/legacy": {"get": {}}}})


# --------------------------------------------------------------------------- #
# API endpoints
# --------------------------------------------------------------------------- #
@app.get("/api/products")
async def products(limit: int = 10, sort: str = "asc") -> JSONResponse:
    return JSONResponse({"items": PRODUCTS[:limit], "total": len(PRODUCTS),
                         "internal": {"cache": "redis:6379", "shard": "db-01.fixture.local"}})


@app.get("/api/search")
async def search(q: str = "", category: str = "all") -> JSONResponse:
    return JSONResponse({"query": q, "category": category, "results": PRODUCTS})


@app.post("/api/feedback")
async def feedback() -> JSONResponse:
    return JSONResponse({"ok": True, "received": "feedback"})


@app.get("/api/v1/users/{user_id}")
async def get_user(user_id: str) -> JSONResponse:
    return JSONResponse({
        "id": user_id, "email": "alice@example.com", "name": "Alice", "role": "customer",
        "tenant_id": "acme-prod", "account_id": "ACCT-1001", "org_id": "org-acme",
        "permissions": ["read:self", "write:self"], "created_at": "2023-01-04T10:00:00Z",
        "internal_notes": "VIP customer, escalate to tier-2",
    })


@app.get("/api/v1/users/{user_id}/billing")
async def user_billing(user_id: str) -> JSONResponse:
    return JSONResponse({"user_id": user_id, "balance": 128.4, "plan": "pro",
                         "card_last4": "4242", "invoice_url": "/api/v2/export/report?type=invoice"})


@app.get("/api/v1/users/{user_id}/orders")
async def user_orders(user_id: str, status: str = "open", page: int = 1) -> JSONResponse:
    return JSONResponse({"user_id": user_id, "status": status, "page": page,
                         "orders": [{"id": "ORD-1", "total": 19.99}]})


@app.get("/api/v1/me")
async def whoami() -> JSONResponse:
    return JSONResponse({
        "authenticated": False, "user": None,
        "debug": {"session_id": "sess-fixture-0001", "ip": "10.20.30.40",
                  "backend": "app-01.fixture.local"},
    })


@app.get("/api/v1/tenant/settings")
async def tenant_settings() -> JSONResponse:
    return JSONResponse({"tenant_id": "acme-prod", "features": {"betaSearch": False},
                         "sso": {"issuer": "https://auth.fixture.local", "client_id": "fixture-web"}})


@app.get("/api/v1/admin/audit-log")
async def audit_log(limit: int = 100) -> JSONResponse:
    return JSONResponse({"items": [
        {"ts": "2024-11-01T10:00:00Z", "actor": "admin@fixture.local", "action": "user.update",
         "target": "ACCT-1001", "ip": "10.20.30.40"},
    ], "limit": limit})


@app.get("/api/internal/debug/env")
async def debug_env() -> JSONResponse:
    return JSONResponse({
        "environment": "production", "debug": True,
        "paths": {"root": "/var/www/fixture", "logs": "/var/log/fixture/app.log"},
        "database": {"url": "postgres://fixture_user:" + FAKE["db_password"] +
                     "@internal-db.fixture.local:5432/fixture"},
        "node_version": "18.19.0",
    })


@app.get("/api/internal/debug/state")
async def debug_state() -> JSONResponse:
    return JSONResponse({"sessions": 3, "queue_depth": 0, "workers": 4,
                         "internal_host": "app-01.fixture.local"})


@app.get("/api/health/detail")
async def health_detail() -> JSONResponse:
    return JSONResponse({"status": "ok", "checks": {"db": "ok", "redis": "ok", "smtp": "ok"}})


@app.get("/api/v2/export/report")
async def export_report(type: str = "summary") -> JSONResponse:
    return JSONResponse({"type": type, "generated": True, "url": "/uploads/report-2024.pdf"})


@app.post("/api/v2/import/customers")
async def import_customers() -> JSONResponse:
    return JSONResponse({"imported": 0, "dryRun": True})


@app.get("/api/legacy")
async def legacy() -> JSONResponse:
    return JSONResponse({"legacy": True, "deprecated": "use /api/v2"})


@app.get("/uploads/export.csv", response_class=PlainTextResponse)
async def uploads_csv() -> str:
    return "id,name,internal_cost\n1,Widget,3.50\n2,Gadget,7.25\n"


# GraphQL ----------------------------------------------------------------- #
@app.get("/graphql")
async def graphql_get() -> JSONResponse:
    return JSONResponse({"errors": [{"message": "Must provide query string."}]},
                        headers={"X-GraphQL-Endpoint": "true"})


@app.post("/graphql")
async def graphql_post(request: Request) -> JSONResponse:
    payload: dict[str, Any] = {}
    try:
        payload = await request.json()
    except Exception:
        payload = {}
    query = str(payload.get("query", ""))
    if "schema" in query or "__schema" in query:
        return JSONResponse({"data": {"__schema": {
            "queryType": {"name": "Query"},
            "types": [{"name": "User"}, {"name": "Billing"}, {"name": "Tenant"}],
        }}})
    return JSONResponse({"data": {"user": {"id": "1001", "email": "alice@example.com",
                                           "role": "customer", "tenant": "acme-prod"}}})


@app.get("/graphiql", response_class=HTMLResponse)
async def graphiql() -> str:
    return "<html><body><h1>GraphiQL</h1><p>GraphQL playground</p></body></html>"


# Verbose errors ---------------------------------------------------------- #
@app.get("/api/error/sql")
async def sql_error() -> Response:
    return Response(
        "<html><body><h1>500 Internal Server Error</h1>"
        "<pre>PDOException: SQLSTATE[42S02]: Base table or view not found: 1146 "
        "Table 'fixture_db.orders_v2' doesn't exist\n"
        "SELECT orders.*, users.email FROM orders JOIN users ON users.id = orders.user_id "
        "WHERE users.tenant_id = 'acme-prod'\nin /var/www/fixture/app/Models/Order.php on line 88"
        "</pre></body></html>",
        status_code=500,
        media_type="text/html",
    )


@app.get("/api/error/trace")
async def trace_error() -> JSONResponse:
    return JSONResponse(
        status_code=500,
        content={"error": "TypeError: Cannot read properties of undefined (reading 'total')",
                 "stack": ("TypeError: Cannot read properties of undefined (reading 'total')\n"
                           "    at BillingService.summarise (/srv/app/src/services/billing.ts:142:18)\n"
                           "    at processTicksAndRejections (node:internal/process/task_queues:95:5)\n"
                           "    at async /srv/app/src/routes/billing.js:31:12"),
                 "node": "18.19.0", "pid": 4412,
                 "cluster": "prod-eu-1", "host": "app-01.fixture.local"},
    )


@app.api_route("/api/echo", methods=["GET", "POST", "PUT", "DELETE"])
async def echo(request: Request) -> JSONResponse:
    """Reflects input - used by the error-probing and parameter tests."""
    body = ""
    try:
        body = (await request.body()).decode("utf-8", "replace")[:2000]
    except Exception:
        body = ""
    accept = request.headers.get("accept", "")
    marker = request.query_params.get("marker", "")
    if marker and ("application/json" not in accept and body and body.strip().startswith("{")):
        # deliberately verbose error path for malformed JSON negotiation
        return JSONResponse(
            status_code=500,
            content={"error": "UnhandledPromiseRejection",
                     "detail": "SyntaxError: Unexpected token in JSON at position 0",
                     "file": "/srv/app/src/middleware/parse.js:44"},
        )
    return JSONResponse({"method": request.method, "query": dict(request.query_params),
                         "body": body, "accept": accept})


@app.get("/api/debug/vars")
async def debug_vars() -> JSONResponse:
    return JSONResponse({"env": "production", "uptime": 86400,
                         "config_path": "/etc/fixture/config.yml",
                         "source_map": "/static/main.chunk.js.map"})


# Source map -------------------------------------------------------------- #
@app.get("/static/main.chunk.js.map")
async def source_map() -> JSONResponse:
    return JSONResponse({"version": 3, "file": "main.chunk.js",
                         "sources": ["/srv/app/src/main.ts", "/srv/app/src/api/client.ts"],
                         "sourcesContent": ["import { apiKey } from './config';\n"
                                            "const DEBUG = true;"]})


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #
def run(port: int = 8899, host: str = "127.0.0.1") -> None:  # pragma: no cover - manual runner
    import uvicorn

    uvicorn.run(app, host=host, port=port, log_level="warning")


if __name__ == "__main__":  # pragma: no cover
    port = 8899
    if "--port" in sys.argv:
        port = int(sys.argv[sys.argv.index("--port") + 1])
    run(port)
