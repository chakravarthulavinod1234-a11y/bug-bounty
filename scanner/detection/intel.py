"""Intelligence loaders.

Phase modules read their data from ``intelligence/`` JSON files.  Every loader has a
built-in minimal fallback so a phase never fails just because a data file is missing.
Files are namespaced per consumer to keep contributions independent:

  intelligence/fingerprints/technologies.json   -> load("fingerprints/technologies.json")
  intelligence/signatures/secrets.json          -> load("signatures/secrets.json")
  intelligence/wordlists/disclosure_paths.json  -> load("wordlists/disclosure_paths.json")
  intelligence/patterns/error_signatures.json   -> load("patterns/error_signatures.json")
  intelligence/patterns/cloud_providers.json    -> load("patterns/cloud_providers.json")
  intelligence/rules/*.json                     -> load("rules/<name>.json")
"""

from __future__ import annotations

import json
import logging
from functools import lru_cache
from pathlib import Path
from typing import Any

from scanner.engine.config import INTELLIGENCE_DIR

logger = logging.getLogger(__name__)


@lru_cache(maxsize=64)
def load(relative_path: str, default: Any = None) -> Any:
    """Load a JSON intelligence file, returning ``default`` when unavailable."""
    path = INTELLIGENCE_DIR / relative_path
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        logger.debug("intelligence file missing: %s", relative_path)
        return default if default is not None else []
    except json.JSONDecodeError as exc:
        logger.warning("intelligence file invalid (%s): %s", relative_path, exc)
        return default if default is not None else []


def path(relative_path: str) -> Path:
    return INTELLIGENCE_DIR / relative_path


# --------------------------------------------------------------------------- #
# Minimal built-in fallbacks (used only when the JSON file is absent)
# --------------------------------------------------------------------------- #

FALLBACK_TECHNOLOGIES: list[dict[str, Any]] = [
    {"name": "WordPress", "category": "cms", "headers": {"x-powered-by": "wordpress"}, "body": ["wp-content", "wp-includes"]},
    {"name": "Drupal", "category": "cms", "body": ["sites/default/files", "drupal-settings-json"]},
    {"name": "Joomla", "category": "cms", "body": ["/media/system/js/", "joomla"]},
    {"name": "React", "category": "javascript", "body": ["data-reactroot", "__REACT_DEVTOOLS_GLOBAL_HOOK__"]},
    {"name": "Next.js", "category": "framework", "headers": {"x-powered-by": "next.js"}, "body": ["__NEXT_DATA__"]},
    {"name": "Vue.js", "category": "javascript", "body": ["data-v-", "__VUE__"]},
    {"name": "Angular", "category": "javascript", "body": ["ng-version", "ng-app"]},
    {"name": "jQuery", "category": "javascript", "body": ["jquery.min.js", "jquery.js"]},
    {"name": "Bootstrap", "category": "css", "body": ["bootstrap.min.css", "bootstrap.css"]},
    {"name": "Tailwind CSS", "category": "css", "body": ["tailwind"]},
    {"name": "Nginx", "category": "web server", "headers": {"server": "nginx"}},
    {"name": "Apache", "category": "web server", "headers": {"server": "apache"}},
    {"name": "IIS", "category": "web server", "headers": {"server": "microsoft-iis"}},
    {"name": "Cloudflare", "category": "cdn", "headers": {"server": "cloudflare", "cf-ray": ""}},
    {"name": "PHP", "category": "language", "headers": {"x-powered-by": "php"}},
    {"name": "ASP.NET", "category": "framework", "headers": {"x-aspnet-version": "", "x-powered-by": "asp.net"}},
    {"name": "Express", "category": "framework", "headers": {"x-powered-by": "express"}},
    {"name": "Django", "category": "framework", "body": ["csrfmiddlewaretoken"], "cookies": ["csrftoken"]},
    {"name": "Flask", "category": "framework", "headers": {"server": "werkzeug"}},
    {"name": "Laravel", "category": "framework", "cookies": ["laravel_session"]},
    {"name": "Ruby on Rails", "category": "framework", "cookies": ["_rails_session"], "headers": {"x-runtime": ""}},
    {"name": "GraphQL", "category": "api", "body": ["graphql", "__schema"]},
    {"name": "Google Analytics", "category": "analytics", "body": ["gtag(", "google-analytics.com"]},
]

FALLBACK_SECRET_PATTERNS: list[dict[str, Any]] = [
    {
        "id": "aws_access_key",
        "name": "AWS Access Key ID",
        "pattern": r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[0-9A-Z]{16}\b",
        "severity": "high",
        "category": "Cloud Credentials",
        "entropy_min": 0,
        "confidence": 0.9,
        "remediation": "Rotate the key and remove it from client-side code.",
    },
    {
        "id": "private_key",
        "name": "Private Key Block",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----",
        "severity": "high",
        "category": "Encryption Keys",
        "entropy_min": 0,
        "confidence": 0.95,
        "remediation": "Move the key server-side and rotate it.",
    },
    {
        "id": "jwt",
        "name": "JSON Web Token",
        "pattern": r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b",
        "severity": "medium",
        "category": "Tokens",
        "entropy_min": 0,
        "confidence": 0.75,
        "remediation": "Do not embed long-lived JWTs in public assets.",
    },
    {
        "id": "google_api_key",
        "name": "Google API Key",
        "pattern": r"\bAIza[0-9A-Za-z_-]{35}\b",
        "severity": "medium",
        "category": "API Keys",
        "entropy_min": 0,
        "confidence": 0.85,
        "remediation": "Restrict the key by referrer and API surface.",
    },
    {
        "id": "stripe_secret",
        "name": "Stripe Secret Key",
        "pattern": r"\bsk_live_[0-9a-zA-Z]{24,}\b",
        "severity": "high",
        "category": "API Keys",
        "entropy_min": 0,
        "confidence": 0.9,
        "remediation": "Rotate the Stripe secret key; never expose it client-side.",
    },
]
