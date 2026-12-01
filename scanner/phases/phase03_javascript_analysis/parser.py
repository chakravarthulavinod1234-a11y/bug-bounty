"""Static analysis of JavaScript bundles for Phase 3.

The parser is deliberately structured rather than a single regex sweep: it strips
comments safely, learns string variable bindings, resolves the common
``"/api/v1/users/" + id`` style concatenations and template literals into endpoint
templates, and only then reports what it found together with the exact code
snippet that produced it.

Nothing here performs I/O; :mod:`scanner.phases.phase03_javascript_analysis.phase`
owns all HTTP traffic.
"""

from __future__ import annotations

import base64
import json
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from scanner.phases.phase03_javascript_analysis import patterns as P

# --------------------------------------------------------------------------- #
# Result types
# --------------------------------------------------------------------------- #


@dataclass
class EndpointHint:
    """A path/URL found in JavaScript, before it is absolutised."""

    value: str
    method: str = "GET"
    kind: str = "rest"  # rest | graphql | websocket | static | page | absolute
    via: str = ""
    snippet: str = ""
    position: int = 0

    @property
    def path(self) -> str:
        if self.value.startswith(("/", "ws://", "wss://", "http://", "https://")):
            if self.value.startswith(("ws://", "wss://", "http://", "https://")):
                return urlsplit(self.value).path or "/"
            return self.value.split("?", 1)[0].split("#", 1)[0]
        return self.value


@dataclass
class ParamHint:
    name: str
    location: str  # query | body | json | form | multipart | header | cookie | storage | path
    snippet: str = ""
    position: int = 0


@dataclass
class SecretHit:
    kind: str
    name: str
    value: str
    severity: str
    key_name: str = ""
    snippet: str = ""
    position: int = 0
    meta: dict = field(default_factory=dict)


@dataclass
class GraphqlHint:
    name: str
    document: str
    snippet: str = ""


@dataclass
class JsAnalysis:
    """Everything the parser learned from one bundle."""

    endpoints: list[EndpointHint] = field(default_factory=list)
    params: list[ParamHint] = field(default_factory=list)
    secrets: list[SecretHit] = field(default_factory=list)
    graphql: list[GraphqlHint] = field(default_factory=list)
    oauth: dict[str, str] = field(default_factory=dict)
    firebase: dict[str, str] = field(default_factory=dict)
    debug_flags: list[tuple[str, str]] = field(default_factory=list)  # (flag, snippet)
    feature_flags: list[str] = field(default_factory=list)
    internal_hosts: list[str] = field(default_factory=list)
    private_ips: list[str] = field(default_factory=list)
    build_ids: list[str] = field(default_factory=list)
    jwts: list[tuple[str, dict]] = field(default_factory=list)  # (token, claims)
    jwt_libraries: list[str] = field(default_factory=list)
    jwt_algorithms: list[str] = field(default_factory=list)
    source_map_url: str | None = None
    chunk_refs: list[str] = field(default_factory=list)
    webpack_hints: list[str] = field(default_factory=list)

    def endpoint_values(self) -> list[str]:
        seen: list[str] = []
        for hint in self.endpoints:
            if hint.value not in seen:
                seen.append(hint.value)
        return seen


# --------------------------------------------------------------------------- #
# Lexical utilities
# --------------------------------------------------------------------------- #


def remove_comments(source: str) -> str:
    """Strip ``//`` and ``/* */`` comments without touching string literals."""
    out: list[str] = []
    i = 0
    length = len(source)
    quote: str | None = None
    while i < length:
        char = source[i]
        if quote:
            out.append(char)
            if char == "\\" and i + 1 < length:
                out.append(source[i + 1])
                i += 2
                continue
            if char == quote:
                quote = None
            i += 1
            continue
        if char in ("'", '"', "`"):
            quote = char
            out.append(char)
            i += 1
            continue
        if char == "/" and i + 1 < length:
            nxt = source[i + 1]
            if nxt == "/":
                while i < length and source[i] != "\n":
                    i += 1
                continue
            if nxt == "*":
                end = source.find("*/", i + 2)
                i = length if end == -1 else end + 2
                continue
        out.append(char)
        i += 1
    return "".join(out)


def unquote(literal: str) -> str:
    """Return the contents of a string literal (single, double or template)."""
    text = literal.strip()
    if len(text) >= 2 and text[0] == text[-1] and text[0] in "\"'`":
        text = text[1:-1]
    text = text.replace("\\/", "/").replace("\\n", " ").replace("\\t", " ")
    # template-literal interpolation -> path template placeholder
    text = re.sub(r"\$\{\s*([A-Za-z_$][\w$]*)\s*\}", lambda m: "{" + m.group(1) + "}", text)
    text = re.sub(r"\$\{[^}]*\}", "{id}", text)
    return text


def snippet_at(source: str, position: int, radius: int = 120) -> str:
    """A one-line, bounded code snippet around ``position``."""
    start = max(0, position - radius)
    end = min(len(source), position + radius)
    fragment = source[start:end]
    fragment = " ".join(fragment.split())
    return fragment[:300]


def _line_of(source: str, position: int) -> int:
    return source.count("\n", 0, position) + 1


# --------------------------------------------------------------------------- #
# Binding resolution
# --------------------------------------------------------------------------- #


def collect_string_bindings(source: str) -> dict[str, str]:
    """Map ``name -> string value`` for simple string variable declarations."""
    bindings: dict[str, str] = {}
    for match in P.STRING_BINDING_RE.finditer(source):
        name = match.group(1)
        value = unquote(match.group(2))
        if not value or len(value) > 300:
            continue
        bindings[name] = value
    return bindings


def collect_axios_bases(source: str) -> dict[str, str]:
    """Map axios instance name -> baseURL."""
    bases: dict[str, str] = {}
    for match in P.AXIOS_CREATE_RE.finditer(source):
        name = match.group(1)
        body = match.group(2)
        found = re.search(
            r"baseURL\s*:\s*(?:\"([^\"]*)\"|'([^']*)'|`([^`]*)`)", body
        )
        if found:
            value = next((g for g in found.groups() if g is not None), "")
            if value:
                bases[name] = value
    return bases


def _placeholder(name: str) -> str:
    cleaned = name.strip()
    if cleaned.startswith("this."):
        cleaned = cleaned[5:]
    cleaned = re.sub(r"[^\w$]", "", cleaned)
    return "{" + (cleaned or "id") + "}"


def resolve_expression(
    expression: str,
    bindings: dict[str, str],
    *,
    max_segments: int = 12,
) -> str | None:
    """Resolve a JS expression into a path/URL template.

    Handles plain literals, template literals, ``+`` concatenation with known
    string bindings, and unknown identifiers (which become ``{name}`` placeholders).
    """
    expr = (expression or "").strip().rstrip(",;").strip()
    if not expr:
        return None
    if len(expr) > 600:
        return None

    parts = _split_concatenation(expr)
    if not parts:
        return None
    out: list[str] = []
    for raw in parts[:max_segments]:
        token = raw.strip()
        if not token:
            continue
        if token[0] in "\"'`" and token[-1] == token[0] and len(token) >= 2:
            out.append(unquote(token))
            continue
        if re.fullmatch(r"[A-Za-z_$][\w$]*", token):
            if token in bindings:
                out.append(bindings[token])
            elif token in {"window", "document", "undefined", "null"}:
                continue
            else:
                out.append(_placeholder(token))
            continue
        if re.fullmatch(r"this\.[A-Za-z_$][\w$]*", token):
            out.append(_placeholder(token))
            continue
        if re.fullmatch(r"\d+(?:\.\d+)?", token):
            out.append(token)
            continue
        # e.g. config.apiBase or API['v1'] -> try the last identifier
        attr = re.fullmatch(r"(?:[A-Za-z_$][\w$]*\.)*([A-Za-z_$][\w$]*)", token)
        if attr:
            name = attr.group(1)
            out.append(bindings.get(name, _placeholder(name)))
            continue
        return None
    value = "".join(out).strip()
    if not value:
        return None
    return value


def _split_concatenation(expr: str) -> list[str]:
    """Split on top-level ``+`` while respecting strings, brackets and parens."""
    parts: list[str] = []
    current: list[str] = []
    depth = 0
    quote: str | None = None
    i = 0
    while i < len(expr):
        char = expr[i]
        if quote:
            current.append(char)
            if char == "\\" and i + 1 < len(expr):
                current.append(expr[i + 1])
                i += 2
                continue
            if char == quote:
                quote = None
            i += 1
            continue
        if char in ("'", '"', "`"):
            quote = char
            current.append(char)
            i += 1
            continue
        if char in "([{":
            depth += 1
        elif char in ")]}":
            depth = max(0, depth - 1)
        if char == "+" and depth == 0:
            parts.append("".join(current))
            current = []
            i += 1
            continue
        current.append(char)
        i += 1
    if current:
        parts.append("".join(current))
    return [p for p in parts if p.strip()]


# --------------------------------------------------------------------------- #
# Endpoint extraction
# --------------------------------------------------------------------------- #


def _classify_path(value: str) -> str:
    lower = value.lower()
    if value.startswith(("ws://", "wss://")):
        return "websocket"
    path = urlsplit(value).path.lower() if not value.startswith("/") else value.split("?", 1)[0].lower()
    if any(hint in path for hint in (
        "/ws/", "/ws", "/websocket", "/socket.io", "/sockjs", "/graphql-ws"
    )) or path.rstrip("/").endswith("/notifications"):
        return "websocket"
    if any(hint in lower for hint in ("/graphql", "/graphiql", "/gql")):
        return "graphql"
    if re.search(r"\.m?js(?:[?#].*)?$", lower):
        return "static"
    if value.startswith(("http://", "https://")):
        return "absolute"
    return "rest"


def _is_reportable_path(value: str) -> bool:
    if not value:
        return False
    if len(value) > 500:
        return False
    if value in P.PATH_BLOCKLIST:
        return False
    if value.startswith(("ws://", "wss://")):
        return True
    if value.startswith(("http://", "https://")):
        path = urlsplit(value).path or "/"
        return path != "/" or bool(urlsplit(value).query)
    if not value.startswith("/"):
        return False
    if value == "/" or value.startswith("//"):
        return False
    return bool(P.API_PATH_RE.match(value) or P.JS_REFERENCE_RE.search(f'"{value}"'))


def extract_endpoints(source: str, bindings: dict[str, str] | None = None) -> list[EndpointHint]:
    """Extract endpoint/URL hints with method context where available."""
    bindings = bindings if bindings is not None else collect_string_bindings(source)
    axios_bases = collect_axios_bases(source)
    hints: list[EndpointHint] = []
    seen: set[tuple[str, str, str]] = set()

    def add(
        value: str | None,
        method: str = "GET",
        kind: str = "",
        via: str = "",
        position: int = 0,
    ) -> None:
        if not value:
            return
        value = value.strip()
        if not _is_reportable_path(value):
            return
        final_kind = kind or _classify_path(value)
        method = (method or "GET").upper()
        key = (value, method, final_kind)
        if key in seen:
            return
        seen.add(key)
        hints.append(
            EndpointHint(
                value=value,
                method=method,
                kind=final_kind,
                via=via,
                snippet=snippet_at(source, position),
                position=position,
            )
        )

    # 1. generic string literals ---------------------------------------- #
    for match in P.STRING_LITERAL_RE.finditer(source):
        raw = match.group(0)
        value = unquote(raw)
        if not value or len(value) > 500:
            continue
        if value.startswith(("/", "ws://", "wss://", "http://", "https://")) and (
            P.API_PATH_RE.match(value)
            or P.ABSOLUTE_URL_RE.match(value)
            or re.search(r"\.m?js(?:[?#].*)?$", value)
        ):
            add(value, via="string-literal", position=match.start())

    # 2. fetch(...) ----------------------------------------------------- #
    for match in P.FETCH_CALL_RE.finditer(source):
        resolved = resolve_expression(match.group(1), bindings)
        add(resolved, via="fetch", position=match.start())
        method = _method_from_options(source, match.end())
        if method and resolved:
            add(resolved, method=method, via="fetch-options", position=match.start())

    # 3. axios instance calls ------------------------------------------- #
    for match in P.AXIOS_CALL_RE.finditer(source):
        instance, method, raw_arg = match.group(1), match.group(2), match.group(3)
        if instance == "axios" and method.lower() == "create":
            continue
        resolved = resolve_expression(raw_arg, bindings)
        if resolved and not resolved.startswith(("/", "http://", "https://", "ws://", "wss://")):
            continue
        base = axios_bases.get(instance, "")
        if resolved and base and resolved.startswith("/") and not resolved.startswith(base):
            resolved = base.rstrip("/") + resolved
        add(resolved, method=method, via=f"axios.{method.lower()}", position=match.start())

    # 4. XMLHttpRequest.open(method, url) -------------------------------- #
    for match in P.XHR_OPEN_RE.finditer(source):
        method, raw_arg = match.group(1), match.group(2)
        add(
            resolve_expression(raw_arg, bindings),
            method=method,
            via="xhr",
            position=match.start(),
        )

    # 5. jQuery $.ajax({url: ...}) and $.get/$.post ---------------------- #
    for match in P.JQUERY_AJAX_RE.finditer(source):
        body = match.group(1)
        url_match = re.search(
            r"url\s*:\s*([^,}]{1,300})", body
        )
        method_match = re.search(r"(?:method|type)\s*:\s*[\"'`]([A-Za-z]+)[\"'`]", body)
        method = method_match.group(1) if method_match else "GET"
        if url_match:
            add(
                resolve_expression(url_match.group(1), bindings),
                method=method,
                via="jquery.ajax",
                position=match.start(),
            )
    for match in P.JQUERY_SHORTHAND_RE.finditer(source):
        call, raw_arg = match.group(1).lower(), match.group(2)
        if call == "ajax":
            continue
        method = "GET" if call in {"get", "getjson"} else "POST"
        add(
            resolve_expression(raw_arg, bindings),
            method=method,
            via=f"jquery.{call}",
            position=match.start(),
        )

    # 6. WebSocket / Worker / service worker / imports ------------------- #
    for match in P.WEBSOCKET_RE.finditer(source):
        add(resolve_expression(match.group(1), bindings), kind="websocket",
            via="websocket", position=match.start())
    for match in P.WORKER_RE.finditer(source):
        add(resolve_expression(match.group(1), bindings), kind="static",
            via="worker", position=match.start())
    for match in P.SERVICE_WORKER_RE.finditer(source):
        add(resolve_expression(match.group(1), bindings), kind="static",
            via="service-worker", position=match.start())
    for match in P.IMPORT_FROM_RE.finditer(source):
        value = unquote(match.group(1))
        if value.startswith(("/", "./", "../", "http://", "https://")):
            add(value, kind="static" if value.endswith((".js", ".mjs")) else "",
                via="import", position=match.start())
    for match in P.DYNAMIC_IMPORT_RE.finditer(source):
        add(resolve_expression(match.group(1), bindings), kind="static",
            via="dynamic-import", position=match.start())
    for match in P.REQUIRE_RE.finditer(source):
        value = unquote(match.group(1))
        if value.startswith(("/", "./", "../")):
            add(value, kind="static", via="require", position=match.start())
    return hints


def _method_from_options(source: str, position: int, window: int = 400) -> str | None:
    """Detect ``{method: "POST"}`` in the options object of a ``fetch(url, ...)`` call.

    Only the argument that immediately follows the URL is considered, so a later
    unrelated ``method:`` in the same statement is never misattributed.
    """
    fragment = source[position : position + window]
    stripped = fragment.lstrip()
    if not stripped.startswith(","):
        return None
    stripped = stripped[1:].lstrip()
    if not stripped.startswith("{"):
        return None
    end = stripped.find("}")
    if end == -1:
        return None
    options = stripped[: end + 1]
    match = re.search(r"method\s*:\s*[\"'`]([A-Za-z]{3,7})[\"'`]", options)
    return match.group(1).upper() if match else None


# --------------------------------------------------------------------------- #
# GraphQL
# --------------------------------------------------------------------------- #


def _balanced_braces(text: str, start: int, limit: int = 4000) -> str:
    """Return the balanced ``{...}`` block starting at ``start``."""
    depth = 0
    i = start
    end = min(len(text), start + limit)
    while i < end:
        char = text[i]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[start : i + 1]
        i += 1
    return text[start:end]


def extract_graphql(source: str) -> list[GraphqlHint]:
    """Find GraphQL documents: ``gql`` tags, ``query|mutation`` literals and inline docs."""
    hints: list[GraphqlHint] = []
    seen: set[str] = set()

    def add(name: str, document: str, position: int) -> None:
        document = " ".join(document.split())
        if not document or document in seen:
            return
        seen.add(document)
        hints.append(
            GraphqlHint(name=name or "anonymous", document=document[:2000],
                        snippet=snippet_at(source, position))
        )

    for match in P.GRAPHQL_GQL_RE.finditer(source):
        add("gql", match.group(1), match.start())

    for match in P.GRAPHQL_DOC_RE.finditer(source):
        brace = source.find("{", match.start())
        if brace == -1:
            continue
        document = source[match.start() : match.start()] + source[match.start():]
        document = _balanced_braces(source, brace)
        header = source[match.start() : brace]
        add(match.group(1) or "anonymous", header + document, match.start())

    # ``document: "query ..."`` string form
    for match in re.finditer(
        r"[\"'`]((?:query|mutation|subscription)\s+[A-Za-z_]\w*[^\"'`]{0,600})[\"'`]", source
    ):
        add("string", match.group(1), match.start())
    return hints


# --------------------------------------------------------------------------- #
# Parameters
# --------------------------------------------------------------------------- #


def extract_params(source: str, endpoints: list[EndpointHint] | None = None) -> list[ParamHint]:
    """Extract request/payload parameters and client-side storage keys."""
    params: list[ParamHint] = []
    seen: set[tuple[str, str]] = set()

    def add(name: str, location: str, position: int) -> None:
        name = (name or "").strip()
        if not name or len(name) > 80 or name in {"true", "false", "null", "undefined"}:
            return
        if not re.fullmatch(r"[A-Za-z_$][\w$.\-\[\]]*", name):
            return
        key = (name, location)
        if key in seen:
            return
        seen.add(key)
        params.append(ParamHint(name=name, location=location,
                                snippet=snippet_at(source, position), position=position))

    # storage keys
    for match in P.STORAGE_SET_RE.finditer(source):
        value = next((g for g in match.groups() if g), "")
        add(value, "storage", match.start())
    for match in P.STORAGE_PROPERTY_RE.finditer(source):
        add(match.group(1), "storage", match.start())

    # cookies
    for match in P.COOKIE_SET_RE.finditer(source):
        add(match.group(1), "cookie", match.start())

    # multipart / FormData fields
    for match in P.FORMDATA_RE.finditer(source):
        value = match.group(1) or match.group(2) or ""
        add(value, "multipart", match.start())

    # request headers
    for match in P.HEADER_KEY_RE.finditer(source):
        add(match.group(1), "header", match.start())

    # payload object literals
    for regex in (P.PAYLOAD_OBJECT_RE, P.PAYLOAD_INLINE_RE):
        for match in regex.finditer(source):
            body = match.group(1)
            for key_match in P.OBJECT_KEY_RE.finditer("{" + body + "}"):
                add(key_match.group(1), "json", match.start())

    # explicit parameter name arrays
    for match in P.PARAM_ARRAY_RE.finditer(source):
        name = match.group(1).lower()
        if name not in P.PARAM_ARRAY_NAMES:
            continue
        body = match.group(2)
        for item in P.STRING_IN_ARRAY_RE.finditer(body):
            add(item.group(1), "body", match.start())

    # axios/fetch URL query keys
    for hint in endpoints or []:
        if "?" in hint.value:
            query = hint.value.split("?", 1)[1].split("#", 1)[0]
            for pair in query.split("&"):
                if "=" in pair:
                    add(pair.split("=", 1)[0], "query", hint.position)
    return params


# --------------------------------------------------------------------------- #
# Secrets and configuration
# --------------------------------------------------------------------------- #


def _key_name_before(source: str, position: int, window: int = 90) -> str:
    """Find the property/variable name that owns the value at ``position``."""
    start = max(0, position - window)
    fragment = source[start:position]
    match = re.search(r"([A-Za-z_$][\w$]*)\s*[:=]\s*[\"'`]?\s*$", fragment)
    return match.group(1) if match else ""


def mask_secret(value: str, keep: int = 4) -> str:
    value = (value or "").strip()
    if len(value) <= keep * 2:
        return "*" * max(4, len(value))
    return f"{value[:keep]}{'*' * min(16, max(4, len(value) - keep * 2))}{value[-keep:]}"


def decode_jwt_claims(token: str) -> dict:
    """Decode (never verify) the payload of a JWT."""
    parts = token.split(".")
    if len(parts) < 2:
        return {}
    payload = parts[1]
    padding = "=" * (-len(payload) % 4)
    try:
        raw = base64.urlsafe_b64decode(payload + padding)
        decoded = json.loads(raw.decode("utf-8", "replace"))
        return decoded if isinstance(decoded, dict) else {}
    except Exception:  # noqa: BLE001 - malformed token never breaks analysis
        return {}


def extract_secrets(source: str) -> list[SecretHit]:
    """Cloud API keys, JWTs, OAuth secrets and private key blocks."""
    hits: list[SecretHit] = []
    seen: set[tuple[str, str]] = set()

    for kind, name, regex, severity in P.SECRET_PATTERNS:
        for match in re.finditer(regex, source):
            value = match.group(0)
            key = (kind, value)
            if key in seen:
                continue
            seen.add(key)
            hits.append(
                SecretHit(
                    kind=kind,
                    name=name,
                    value=value,
                    severity=severity,
                    key_name=_key_name_before(source, match.start()),
                    snippet=snippet_at(source, match.start()),
                    position=match.start(),
                )
            )

    for match in P.JWT_RE.finditer(source):
        token = match.group(0)
        if (("jwt", token)) in seen:
            continue
        claims = decode_jwt_claims(token)
        if not claims:
            continue
        seen.add(("jwt", token))
        hits.append(
            SecretHit(
                kind="jwt",
                name="JSON Web Token embedded in client code",
                value=token,
                severity="medium",
                key_name=_key_name_before(source, match.start()),
                snippet=snippet_at(source, match.start()),
                position=match.start(),
                meta={"claims": claims},
            )
        )
    return hits


def extract_config(source: str) -> dict:
    """OAuth/Firebase configuration, debug flags, internal hosts and build ids."""
    config: dict = {
        "oauth": {},
        "firebase": {},
        "debug_flags": [],
        "feature_flags": [],
        "internal_hosts": [],
        "private_ips": [],
        "build_ids": [],
        "jwt_libraries": [],
        "jwt_algorithms": [],
        "webpack_hints": [],
    }

    for match in P.OAUTH_CONFIG_RE.finditer(source):
        key = match.group(1).lower()
        value = match.group(2)
        if value and key not in config["oauth"]:
            config["oauth"][key] = value

    for match in P.FIREBASE_PROPERTY_RE.finditer(source):
        key = match.group(1)
        value = match.group(2)
        if value and key not in config["firebase"]:
            config["firebase"][key] = value

    for match in P.DEBUG_FLAG_RE.finditer(source):
        flag = match.group(1)
        entry = (flag, snippet_at(source, match.start()))
        if all(existing[0] != flag for existing in config["debug_flags"]):
            config["debug_flags"].append(entry)

    for match in P.FEATURE_FLAG_RE.finditer(source):
        body = match.group(2)
        for key_match in P.OBJECT_KEY_RE.finditer("{" + body + "}"):
            name = key_match.group(1)
            if name and name not in config["feature_flags"]:
                config["feature_flags"].append(name)

    for match in P.INTERNAL_HOST_RE.finditer(source):
        host = match.group(1).lower()
        if host not in config["internal_hosts"]:
            config["internal_hosts"].append(host)

    for match in P.PRIVATE_IP_RE.finditer(source):
        ip = match.group(0)
        if ip not in config["private_ips"]:
            config["private_ips"].append(ip)

    for match in P.BUILD_ID_RE.finditer(source):
        value = match.group(1).strip()
        if value and value not in config["build_ids"]:
            config["build_ids"].append(value)

    for match in P.JWT_LIBRARY_RE.finditer(source):
        name = match.group(1)
        if name not in config["jwt_libraries"]:
            config["jwt_libraries"].append(name)

    for match in P.JWT_ALGORITHM_RE.finditer(source):
        value = match.group(1)
        if value not in config["jwt_algorithms"]:
            config["jwt_algorithms"].append(value)

    for match in P.WEBPACK_FUNCTION_RE.finditer(source):
        name = match.group(0)
        if name not in config["webpack_hints"] and len(config["webpack_hints"]) < 10:
            config["webpack_hints"].append(name)

    return config


def extract_source_map_url(source: str) -> str | None:
    """Read ``//# sourceMappingURL=...`` when present (last occurrence wins)."""
    match = None
    for match in P.SOURCE_MAP_COMMENT_RE.finditer(source):
        pass
    if match:
        return match.group(1).strip()
    match = None
    for match in P.SOURCE_MAP_BLOCK_COMMENT_RE.finditer(source):
        pass
    return match.group(1).strip() if match else None


def extract_chunk_refs(source: str) -> list[str]:
    """webpack chunk / vendor bundle references."""
    refs: list[str] = []
    for regex in (P.WEBPACK_CHUNK_RE, P.WEBPACK_CHUNK_MAP_RE):
        for match in regex.finditer(source):
            candidate = match.group(match.lastindex or 1)
            if candidate not in refs and len(refs) < 40:
                refs.append(candidate)
    for match in P.JS_REFERENCE_RE.finditer(source):
        candidate = match.group(1)
        if candidate not in refs and len(refs) < 40:
            refs.append(candidate)
    return refs


# --------------------------------------------------------------------------- #
# Whole-file analysis
# --------------------------------------------------------------------------- #


def analyse(source: str) -> JsAnalysis:
    """Run the full static analysis pipeline over one JavaScript bundle."""
    analysis = JsAnalysis()
    if not source:
        return analysis
    stripped = remove_comments(source)
    bindings = collect_string_bindings(stripped)

    analysis.endpoints = extract_endpoints(stripped, bindings)
    analysis.params = extract_params(stripped, analysis.endpoints)
    analysis.secrets = extract_secrets(stripped)
    analysis.graphql = extract_graphql(stripped)

    config = extract_config(stripped)
    analysis.oauth = config["oauth"]
    analysis.firebase = config["firebase"]
    analysis.debug_flags = config["debug_flags"]
    analysis.feature_flags = config["feature_flags"]
    analysis.internal_hosts = config["internal_hosts"]
    analysis.private_ips = config["private_ips"]
    analysis.build_ids = config["build_ids"]
    analysis.jwt_libraries = config["jwt_libraries"]
    analysis.jwt_algorithms = config["jwt_algorithms"]
    analysis.webpack_hints = config["webpack_hints"]

    for hit in analysis.secrets:
        if hit.kind == "jwt":
            claims = hit.meta.get("claims") or {}
            if claims:
                analysis.jwts.append((hit.value, claims))

    analysis.source_map_url = extract_source_map_url(source)
    analysis.chunk_refs = extract_chunk_refs(stripped)
    return analysis


def line_number(source: str, position: int) -> int:
    """1-based line number for a character offset."""
    return _line_of(source, position)


__all__ = [
    "EndpointHint",
    "GraphqlHint",
    "JsAnalysis",
    "ParamHint",
    "SecretHit",
    "analyse",
    "collect_axios_bases",
    "collect_string_bindings",
    "decode_jwt_claims",
    "extract_chunk_refs",
    "extract_config",
    "extract_endpoints",
    "extract_graphql",
    "extract_params",
    "extract_secrets",
    "extract_source_map_url",
    "line_number",
    "mask_secret",
    "remove_comments",
    "resolve_expression",
    "snippet_at",
    "unquote",
]
