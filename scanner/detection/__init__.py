"""Detection engines: signature-based secrets and non-secret sensitive information.

Both engines are data driven (``intelligence/signatures/secrets.json`` and
``intelligence/patterns/sensitive_info.json``) and share the redaction helpers from
:mod:`scanner.engine.http`.

Example
-------
>>> from scanner.detection import SecretScanner, SensitiveDataScanner
>>> scanner = SecretScanner()
>>> [m.signature_id for m in scanner.scan_text("aws_key = 'AKIAIOSFODNN7EXAMPLE'")]
['aws_access_key']
"""

from __future__ import annotations

from scanner.detection.sensitive import (
    FALLBACK_SENSITIVE_PATTERNS,
    INTERNAL_TLDS,
    SensitiveDataScanner,
    SensitiveMatch,
    SensitivePattern,
)
from scanner.detection.secrets import (
    MAX_TEXT_CHARS,
    MIN_VALUE_LENGTHS,
    PLACEHOLDER_TOKENS,
    SecretMatch,
    SecretScanner,
    SecretSignature,
    looks_like_placeholder,
    shannon_entropy,
)

__all__ = [
    # secrets
    "SecretScanner",
    "SecretSignature",
    "SecretMatch",
    "shannon_entropy",
    "looks_like_placeholder",
    "MIN_VALUE_LENGTHS",
    "PLACEHOLDER_TOKENS",
    "MAX_TEXT_CHARS",
    # sensitive information
    "SensitiveDataScanner",
    "SensitivePattern",
    "SensitiveMatch",
    "FALLBACK_SENSITIVE_PATTERNS",
    "INTERNAL_TLDS",
]
