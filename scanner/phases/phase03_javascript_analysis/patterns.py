"""Regular-expression pattern library for Phase 3 JavaScript analysis.

Patterns are grouped by what they extract so the parser can stay readable and
every match keeps a human-traceable meaning.  All patterns operate on comment-free
source (see :func:`scanner.phases.phase03_javascript_analysis.parser.remove_comments`).
"""

from __future__ import annotations

import re

# --------------------------------------------------------------------------- #
# Lexical helpers
# --------------------------------------------------------------------------- #

#: Double/single quoted strings (no newlines) and template literals.
STRING_LITERAL_RE = re.compile(
    r'"(?:[^"\\\n]|\\.)*"' r"|'(?:[^'\\\n]|\\.)*'" r"|`(?:[^`\\]|\\.)*`"
)

#: ``const|let|var name = "literal"`` (single string, no concatenation).
STRING_BINDING_RE = re.compile(
    r"(?:^|[;{}\n])\s*(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*"
    r"(\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')"
)

#: ``name: "literal"`` object properties (config blocks).
OBJECT_STRING_PROPERTY_RE = re.compile(
    r"([A-Za-z_$][\w$]*)\s*:\s*(\"(?:[^\"\\\n]|\\.)*\"|'(?:[^'\\\n]|\\.)*')"
)

# --------------------------------------------------------------------------- #
# Endpoint / path discovery
# --------------------------------------------------------------------------- #

#: Root-relative API-ish paths, optionally with template placeholders.
API_PATH_RE = re.compile(
    r"^/(?:api|v[1-9]\d*|graphql|graphiql|gql|ws|wss|admin|internal|private|uploads?|"
    r"static|assets?|auth|oauth2?|rest|rpc|services?|files?|webhooks?|notifications?|"
    r"notify|socket\.io|metrics|health(?:z)?|status|debug)"
    r"(?:/[A-Za-z0-9_\-./{}$:?=&%~@+,;\[\]]*)?$"
)

#: Any absolute http(s) URL literal.
ABSOLUTE_URL_RE = re.compile(r"^https?://[^\s'\"`<>\\]+$", re.IGNORECASE)

#: Any ws(s) URL literal.
WS_URL_RE = re.compile(r"^wss?://[^\s'\"`<>\\]+$", re.IGNORECASE)

#: ``fetch("...")`` / ``fetch(`...`)`` with an optional concatenation chain.
FETCH_CALL_RE = re.compile(r"\bfetch\s*\(\s*([^,)]{1,400}?)\s*[,)]")

#: ``axios.get(url)`` / ``axiosInstance.post(url, ...)``.
AXIOS_CALL_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*)\.(get|post|put|patch|delete|head|options|request)\s*\(\s*"
    r"([^,)]{1,400}?)\s*[,)]",
    re.IGNORECASE,
)

#: ``axios.create({ baseURL: "/api/v2" })``.
AXIOS_CREATE_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*axios\.create\s*\(\s*\{([^}]*)\}"
)

#: ``xhr.open("GET", "/api/...")``.
XHR_OPEN_RE = re.compile(
    r"\.open\s*\(\s*[\"'`]([A-Za-z]{3,7})[\"'`]\s*,\s*([^)]{1,400}?)\s*\)"
)

#: jQuery ``$.ajax({url: "..."})`` / ``$.get("...")`` / ``$.post("...")``.
JQUERY_AJAX_RE = re.compile(r"\$\.ajax\s*\(\s*\{([^}]{1,600})\}", re.DOTALL)
JQUERY_SHORTHAND_RE = re.compile(
    r"\$\.(get|post|getJSON|ajax)\s*\(\s*([^,)]{1,300}?)\s*[,)]", re.IGNORECASE
)

#: ``new WebSocket("wss://...")``.
WEBSOCKET_RE = re.compile(r"new\s+WebSocket\s*\(\s*([^)]{1,300}?)\s*[,)]")

#: ``new Worker("/static/worker.js")``.
WORKER_RE = re.compile(r"new\s+(?:Shared)?Worker\s*\(\s*([^)]{1,300}?)\s*[,)]")

#: ``serviceWorker.register("/sw.js")``.
SERVICE_WORKER_RE = re.compile(r"serviceWorker\s*\.\s*register\s*\(\s*([^)]{1,300}?)\s*[,)]")

#: ES module imports / dynamic imports / require calls.
IMPORT_FROM_RE = re.compile(r"\bimport\s+(?:[^;]{0,200}?\s+from\s+)?[\"'`]([^\"'`]{1,300})[\"'`]")
DYNAMIC_IMPORT_RE = re.compile(r"\bimport\s*\(\s*([^)]{1,300}?)\s*\)")
REQUIRE_RE = re.compile(r"\brequire\s*\(\s*[\"'`]([^\"'`]{1,300})[\"'`]\s*\)")

#: webpack runtime hints.
WEBPACK_FUNCTION_RE = re.compile(r"__webpack_(?:require|modules|exports|chunk_load)\w*")
WEBPACK_CHUNK_RE = re.compile(r"[\"'`]([\w~/-]*(?:chunk|vendors|runtime|bundle)[\w.~/-]*\.js)[\"'`]")
WEBPACK_CHUNK_MAP_RE = re.compile(
    r"\{\s*[\"']?(\d+|[\w-]+)[\"']?\s*:\s*[\"']([\w~/-]+)[\"']\s*\}"
)

#: Any ``.js`` reference inside a string.
JS_REFERENCE_RE = re.compile(r"[\"']([^\"'\s]{1,300}\.m?js(?:\?[^\"'\s]*)?)[\"']")

# --------------------------------------------------------------------------- #
# GraphQL
# --------------------------------------------------------------------------- #

GRAPHQL_DOC_RE = re.compile(
    r"\b(?:query|mutation|subscription)\s+([A-Za-z_]\w*)?\s*(?:\([^)]{0,400}\))?\s*\{"
)
GRAPHQL_GQL_RE = re.compile(r"\bgql\s*`([^`]{1,4000})`", re.DOTALL)
GRAPHQL_INLINE_RE = re.compile(r"[\"'`]\s*\{\s*(?:__typename|[a-z]\w*\s*(?:\([^)]*\))?\s*\{)")

# --------------------------------------------------------------------------- #
# Parameters / keys
# --------------------------------------------------------------------------- #

#: ``localStorage.setItem("key", ...)`` / ``sessionStorage.setItem``.
STORAGE_SET_RE = re.compile(
    r"\b(?:localStorage|sessionStorage)\s*\.\s*(?:setItem|getItem)\s*\(\s*"
    r"(?:\"([^\"]{1,120})\"|'([^']{1,120})'|`([^`]{1,120})`)"
)
STORAGE_PROPERTY_RE = re.compile(
    r"\b(?:localStorage|sessionStorage)\s*\.\s*([A-Za-z_$][\w$]*)\s*=(?!=)"
)

#: ``document.cookie = "name=value"``.
COOKIE_SET_RE = re.compile(
    r"document\s*\.\s*cookie\s*=\s*(?:`|\"|')\s*([A-Za-z0-9_\-.]{1,80})\s*="
)

#: FormData / append("field", ...) multipart field names.
FORMDATA_RE = re.compile(r"\.append\s*\(\s*(?:\"([A-Za-z0-9_\-.\[\]]{1,80})\"|'([^']{1,80})')")

#: Headers object keys that carry auth/tenant context.
HEADER_KEY_RE = re.compile(
    r"[\"'](X-[A-Za-z0-9-]{2,60}|Authorization|Cookie|Accept|Content-Type)[\"']\s*:"
)

#: Request-payload object literals: ``.post(url, { key: value })``.
PAYLOAD_OBJECT_RE = re.compile(
    r"\.(?:post|put|patch|delete|request)\s*\([^,]{1,300},\s*\{([^{}]{1,800})\}", re.DOTALL
)
#: ``body: JSON.stringify({ ... })`` / ``data: { ... }``.
PAYLOAD_INLINE_RE = re.compile(
    r"\b(?:body|data|payload|params|fields|form)\s*:\s*(?:JSON\.stringify\s*\(\s*)?\{([^{}]{1,800})\}",
    re.DOTALL,
)
OBJECT_KEY_RE = re.compile(r"(?:^|[,{])\s*[\"']?([A-Za-z_$][\w$]*)[\"']?\s*:")

#: Arrays of parameter names: ``const params = ["userId", "tenantId"]``.
PARAM_ARRAY_RE = re.compile(
    r"(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*\[([^\]]{1,600})\]"
)
STRING_IN_ARRAY_RE = re.compile(r"[\"']([A-Za-z_$][\w$.]{1,60})[\"']")
PARAM_ARRAY_NAMES = ("params", "parameters", "queryparams", "query", "fields", "args", "keys")

#: Query-string keys inside discovered URL literals are handled by urllib.

# --------------------------------------------------------------------------- #
# Secrets / configuration
# --------------------------------------------------------------------------- #

SECRET_PATTERNS: list[tuple[str, str, str, str]] = [
    # (id, name, regex, severity)
    (
        "google_api_key",
        "Google/Firebase API Key",
        r"\bAIza[0-9A-Za-z_\-]{35}\b",
        "medium",
    ),
    (
        "firebase_api_key",
        "Firebase Web API Key",
        r"\bAIza[0-9A-Za-z_\-]{35}\b",
        "medium",
    ),
    (
        "stripe_live_publishable",
        "Stripe Live Publishable Key",
        r"\bpk_live_[0-9A-Za-z]{10,}\b",
        "low",
    ),
    (
        "stripe_test_publishable",
        "Stripe Test Publishable Key",
        r"\bpk_test_[0-9A-Za-z]{10,}\b",
        "informational",
    ),
    (
        "stripe_secret_key",
        "Stripe Secret Key in Client Code",
        r"\bsk_live_[0-9A-Za-z]{10,}\b",
        "high",
    ),
    (
        "aws_access_key",
        "AWS Access Key ID",
        r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b",
        "high",
    ),
    (
        "google_oauth_client_secret",
        "OAuth Client Secret",
        r"\bGOCSPX-[0-9A-Za-z_\-]{10,}\b",
        "high",
    ),
    (
        "slack_token",
        "Slack Token",
        r"\bxox[abprs]-[0-9A-Za-z\-]{10,}\b",
        "medium",
    ),
    (
        "github_token",
        "GitHub Token",
        r"\bgh[pousr]_[0-9A-Za-z]{20,}\b",
        "high",
    ),
    (
        "private_key_block",
        "Private Key Block",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----",
        "high",
    ),
]

JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_\-]{6,}\.[A-Za-z0-9_\-]{4,}(?:\.[A-Za-z0-9_\-]{2,})?\b")

#: Generic "secret-ish" assignment used only to confirm a nearby secret context.
SECRET_ASSIGNMENT_RE = re.compile(
    r"([A-Za-z_$][\w$]*(?:secret|clientsecret|apikey|api_key|token|password|passwd)[\w$]*)"
    r"\s*[:=]\s*[\"'`]([^\"'`\s]{4,200})[\"'`]",
    re.IGNORECASE,
)

OAUTH_CONFIG_RE = re.compile(
    r"(authorizeUrl|authorizationUrl|authorize_endpoint|tokenUrl|token_endpoint|clientId|"
    r"client_id|clientSecret|client_secret|redirectUri|redirect_uri|scope)\s*:\s*"
    r"[\"'`]([^\"'`]{1,300})[\"'`]",
    re.IGNORECASE,
)

FIREBASE_PROPERTY_RE = re.compile(
    r"(apiKey|authDomain|projectId|storageBucket|messagingSenderId|appId|measurementId)\s*:\s*"
    r"[\"'`]([^\"'`]{1,200})[\"'`]"
)

JWT_LIBRARY_RE = re.compile(
    r"\b(jsonwebtoken|jwt\.sign|jwt\.verify|jose|jwt_decode|angular-jwt|pyjwt)\b"
)
JWT_ALGORITHM_RE = re.compile(r"algorithm\s*:\s*[\"'`](HS\d{3}|RS\d{3}|ES\d{3}|none)[\"'`]")

DEBUG_FLAG_RE = re.compile(
    r"\b([A-Za-z_$][\w$]*(?:debug|verbose|trace|devmode|dev_mode)[\w$]*)\s*[:=]\s*true\b",
    re.IGNORECASE,
)
FEATURE_FLAG_RE = re.compile(
    r"\b(featureFlags?|flags?)\s*[:=]\s*\{([^}]{1,600})\}", re.DOTALL
)

INTERNAL_HOST_RE = re.compile(
    r"\b([A-Za-z0-9][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-]+)*\."
    r"(?:local|internal|localdomain|lan|corp|intranet|svc|cluster\.local|home\.arpa))\b",
    re.IGNORECASE,
)
PRIVATE_IP_RE = re.compile(
    r"\b(?:10\.\d{1,3}\.\d{1,3}\.\d{1,3}"
    r"|192\.168\.\d{1,3}\.\d{1,3}"
    r"|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b"
)

BUILD_ID_RE = re.compile(
    r"(?:buildId|build_id|BUILD_ID|buildVersion|buildHash|__BUILD__)\s*[:=]\s*"
    r"[\"'`]([^\"'`]{1,120})[\"'`]"
)

SOURCE_MAP_COMMENT_RE = re.compile(r"//[#@]\s*sourceMappingURL=([^\s'\"]+)")
SOURCE_MAP_BLOCK_COMMENT_RE = re.compile(r"/\*[#@]\s*sourceMappingURL=([^\s*'\"]+)\s*\*/")

#: Things that are never useful endpoints even though they look path-like.
PATH_BLOCKLIST = {
    "/api/api", "/static/static", "/admin/admin",
}

__all__ = [name for name in dir() if name.isupper()]
