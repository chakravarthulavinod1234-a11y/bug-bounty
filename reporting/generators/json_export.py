"""JSON export: the complete machine-readable report.

The shape is stable and versioned (``meta.format_version``):

    {"meta": {...}, "target": {...}, "config": {...}, "phases": [...],
     "summary": {...}, "assets": {...}, "endpoints": [...], "findings": [...],
     "limitations": {...}, "assessment": {...}}

Every list is complete (no row caps) so downstream tooling never needs the HTML.
"""

from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)


def build_document(context: dict[str, Any]) -> dict[str, Any]:
    """Project the shared report context onto the public JSON contract."""
    meta = context["meta"]
    return {
        "meta": {
            "scan_id": meta["scan_id"],
            "generated_at": meta["generated_at"],
            "scanner_name": meta["scanner_name"],
            "scanner_version": meta["scanner_version"],
            "format_version": meta["format_version"],
            "target_url": context["target"]["url"],
            "root_domain": context["target"]["root_domain"],
        },
        "target": context["target"],
        "config": {
            "scan_overrides": context["scan_config"],
            "effective_settings": context["configuration"]["effective"],
            "groups": context["configuration"]["groups"],
            "scope_rules": context["configuration"]["scope_rules"],
        },
        "timing": context["timing"],
        "status": context["status"],
        "summary": {
            "executive": context["executive_summary"],
            "attack_surface": context["attack_surface"],
            "severity_counts": context["executive_summary"]["counts"],
            "confidence_average": context["confidence"]["average"],
            "risk_score": context["final_assessment"]["risk_score"],
            "risk_rating": context["final_assessment"]["risk_rating"],
        },
        "phases": context["phases"],
        "assets": {
            "counts": context["attack_surface"],
            "by_kind": context["assets"]["by_kind"],
            "hosts": context["hosts"],
            "subdomains": context["subdomains"],
            "dns": context["dns_records"],
            "technologies": context["technologies"]["groups"],
            "technology_count": context["technologies"]["total"],
            "javascript": context["javascript"]["files"],
            "api_routes": context["api_routes"],
            "parameters": context["parameters"]["items"],
            "cloud_references": context["cloud_references"],
            "osint_artifacts": context["osint_artifacts"],
            "assets": context["assets"]["items"],
        },
        "endpoints": context["endpoints"],
        "findings": context["findings"],
        "findings_by_severity": {
            severity: [f["number"] for f in items]
            for severity, items in context["findings_by_severity"].items()
        },
        "sensitive_information": context["sensitive_information"],
        "evidence": [
            {"finding": f["title"], "severity": f["severity"], "evidence": f["evidence"]}
            for f in context["findings"]
            if f["has_evidence"]
        ],
        "severity_legend": context["severity_legend"],
        "confidence": context["confidence"],
        "business_impact": context["business_impact"],
        "remediation": context["remediation"],
        "limitations": context["limitations"],
        "logs": context["logs"],
        "reports": context["reports"],
        "assessment": context["final_assessment"],
    }


def render_json(context: dict[str, Any], path: Path) -> Path:
    """Write the JSON document to *path* (UTF-8, never raises on odd values)."""
    document = build_document(context)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(
        document,
        indent=2,
        ensure_ascii=False,
        default=str,
        sort_keys=False,
    )
    # ``ensure_ascii=False`` keeps real UTF-8 text; the fallback below guarantees
    # the file is always decodable even if a lone surrogate sneaks in.
    try:
        path.write_text(payload, encoding="utf-8")
    except UnicodeEncodeError:  # pragma: no cover - defensive
        path.write_text(
            json.dumps(document, indent=2, ensure_ascii=True, default=str),
            encoding="utf-8",
        )
    logger.info("wrote JSON report %s (%d bytes)", path, path.stat().st_size)
    return path
