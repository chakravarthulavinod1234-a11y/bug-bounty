"""CSV export strategy: **one ZIP bundle of plain CSV files**.

Chosen approach (documented in the CLI and in ``README.txt`` inside the archive):
the HTML/PDF/JSON formats carry narrative structure that a flat CSV cannot, so a
single discriminator-column CSV would either explode into one giant sparse sheet
or silently drop whole sections.  Instead ``generate(scan_id, "csv")`` writes

    nexus_<domain>_<scanid8>_<stamp>.csv.zip
      README.txt          - how to load the bundle (this explanation)
      summary.csv         - one row per key metric (severity counts, totals, rating)
      findings.csv        - PRIMARY table, one row per finding
      evidence.csv        - one row per evidence item, joined by finding_id
      endpoints.csv
      hosts.csv
      subdomains.csv
      dns.csv
      technologies.csv
      assets.csv
      js_files.csv
      api_routes.csv
      parameters.csv
      phases.csv
      limitations.csv

``Report.filename`` ends with ``.csv.zip`` and ``Report.format`` stays ``"csv"``,
so the API download route and the dashboard keep working unchanged.  The archive
is byte-deterministic for a given scan (fixed member order, fixed timestamps), so
the same scan always produces the same bundle.
"""

from __future__ import annotations

import csv
import io
import logging
import zipfile
from pathlib import Path
from typing import Any, Iterable, Sequence

logger = logging.getLogger(__name__)

#: Fixed archive timestamp -> deterministic output for test/diff purposes.
_ZIP_DATE = (1980, 1, 1, 0, 0, 0)

_README = """Nexus Security Scanner - CSV report bundle
=========================================

This archive contains one plain UTF-8 CSV file per data set from the scan.  Every
file has a header row and is comma-delimited with minimal quoting, so it loads
directly into Excel, Numbers, Google Sheets, pandas or `csvkit`.

Files
-----
summary.csv       Key metrics as (section, metric, value) rows. Start here.
findings.csv      PRIMARY table - one row per finding (severity, confidence, CWE,
                  CVE, remediation, impact, ...). Join to evidence.csv on finding_id.
evidence.csv     One row per evidence record (request/response excerpts).
endpoints.csv    Discovered HTTP endpoints with method, status and parameters.
hosts.csv        Live hosts with IP, status, server banner and technologies.
subdomains.csv   Enumerated subdomains with resolution state and IPs.
dns.csv          DNS records observed for the target.
technologies.csv Fingerprinted technologies (grouped by category, with versions).
assets.csv       Every discovered asset (kind, value, source, URL).
js_files.csv     JavaScript files (URL, size, SHA-256).
api_routes.csv   API routes extracted from JS/OpenAPI/GraphQL discovery.
parameters.csv   Parameters per endpoint/location.
phases.csv       Per-phase status, duration, requests and findings count.
limitations.csv  Every coverage limitation, per phase and global.

Notes
-----
* Secret values are masked in every file; raw credentials are never exported.
* Row order is deterministic (sorted, not insertion order).
* Rows are not truncated: the ZIP holds the complete data set.
"""


def _rows_to_csv(rows: Iterable[Sequence[Any]], header: Sequence[str]) -> str:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n", quoting=csv.QUOTE_MINIMAL)
    writer.writerow(list(header))
    for row in rows:
        writer.writerow(["" if value is None else value for value in row])
    return buffer.getvalue()


def _join(values: Any, limit: int | None = None) -> str:
    if not values:
        return ""
    items = [str(v) for v in (values if isinstance(values, (list, tuple)) else [values])]
    if limit is not None and len(items) > limit:
        return "; ".join(items[:limit]) + f"; (+{len(items) - limit} more)"
    return "; ".join(items)


def build_files(context: dict[str, Any]) -> "list[tuple[str, str]]":
    """Return ``[(member_name, csv_text), ...]`` in fixed order."""
    meta = context["meta"]
    target = context["target"]
    summary = context["executive_summary"]
    surface = context["attack_surface"]
    timing = context["timing"]
    assessment = context["final_assessment"]

    summary_rows: list[tuple[str, str, Any]] = [
        ("scan", "scan_id", meta["scan_id"]),
        ("scan", "target_url", target["url"]),
        ("scan", "root_domain", target["root_domain"]),
        ("scan", "label", target["label"]),
        ("scan", "status", context["status"]["status"]),
        ("scan", "scanner_version", meta["scanner_version"]),
        ("scan", "format_version", meta["format_version"]),
        ("scan", "generated_at", meta["generated_at"]),
        ("timing", "started_at", timing["started_at"]),
        ("timing", "finished_at", timing["finished_at"]),
        ("timing", "duration_seconds", timing["duration_seconds"]),
        ("risk", "risk_score", assessment["risk_score"]),
        ("risk", "risk_rating", assessment["risk_rating"]),
        ("risk", "confidence_average", summary["confidence_average"]),
        ("risk", "total_findings", summary["total_findings"]),
    ]
    for severity, count in summary["counts"].items():
        summary_rows.append(("severity", f"findings_{severity}", count))
    for key in sorted(surface):
        summary_rows.append(("attack_surface", key, surface[key]))

    findings_rows = [
        (
            f["number"],
            f["id"],
            f["severity"],
            f["confidence_pct"],
            f["title"],
            f["category"],
            f["affected_url"],
            f["affected_asset"],
            f["phase"],
            f["phase_key"],
            f["detection_method"],
            f["validation_status"],
            f["cvss_score"] if f["cvss_score"] is not None else "",
            _join(f["cwe"]),
            _join(f["cve"]),
            _join(f["tags"]),
            f["description"],
            f["impact"],
            f["attack_scenario"],
            f["remediation"],
            f["fingerprint"],
            f["evidence_total"],
        )
        for f in context["findings"]
    ]

    evidence_rows = [
        (
            f["number"],
            f["id"],
            f["title"],
            ev["type"],
            ev["request"],
            ev["response"],
            ev["path"],
        )
        for f in context["findings"]
        for ev in f["evidence"]
    ]

    endpoint_rows = [
        (
            e["method"],
            e["url"],
            e["path"],
            e["status_code"] if e["status_code"] is not None else "",
            e["content_type"],
            _join(e["params"]),
            e["source"],
            "yes" if e["requires_auth"] else "no",
        )
        for e in context["endpoints"]
    ]

    host_rows = [
        (
            h["hostname"],
            h["ip"],
            h["port"] if h["port"] is not None else "",
            h["scheme"],
            h["url"],
            h["status_code"] if h["status_code"] is not None else "",
            h["title"],
            h["server"],
            _join(h["technologies"]),
            h["source"],
            "yes" if h["in_scope"] else "no",
        )
        for h in context["hosts"]
    ]

    subdomain_rows = [
        (
            s["name"],
            s["source"],
            "yes" if s["resolved"] else "no",
            _join(s["ips"]),
            "yes" if s["in_scope"] else "no",
        )
        for s in context["subdomains"]
    ]

    dns_rows = [(d["name"], d["type"], d["value"], d["ttl"] if d["ttl"] is not None else "", d["source"])
                for d in context["dns_records"]]

    tech_rows = [
        (
            group["category"],
            item["name"],
            item["version"],
            item["hostname"] if "hostname" in item else _join(item["hosts"]),
            item["confidence_pct"],
            item["source"],
        )
        for group in context["technologies"]["groups"]
        for item in group["items"]
    ]

    asset_rows = [(a["kind"], a["value"], a["source"], a["url"]) for a in context["assets"]["items"]]

    js_rows = [
        (j["url"], j["size"] if j["size"] is not None else "", j["sha256"], j["source"])
        for j in context["javascript"]["files"]
    ]

    api_rows = [(a["method"], a["url"], a["kind"], a["source"]) for a in context["api_routes"]]

    param_rows = [
        (p["name"], p["location"], p["endpoint_url"], p["sample"], p["source"])
        for p in context["parameters"]["items"]
    ]

    phase_rows = [
        (
            p["number"],
            p["key"],
            p["name"],
            p["status"],
            p["message"],
            p["duration_seconds"] if p["duration_seconds"] is not None else "",
            p["findings_count"],
            p["requests_made"],
            _join(p["limitations"]),
            p["error"] or "",
        )
        for p in context["phases"]
    ]

    limitation_rows = [
        (phase_key, item) for phase_key, items in context["limitations"]["by_phase"].items() for item in items
    ] + [("global", item) for item in context["limitations"]["global"]]

    return [
        (
            "summary.csv",
            _rows_to_csv(summary_rows, ("section", "metric", "value")),
        ),
        (
            "findings.csv",
            _rows_to_csv(
                findings_rows,
                (
                    "number",
                    "finding_id",
                    "severity",
                    "confidence_pct",
                    "title",
                    "category",
                    "affected_url",
                    "affected_asset",
                    "phase",
                    "phase_key",
                    "detection_method",
                    "validation_status",
                    "cvss_score",
                    "cwe",
                    "cve",
                    "tags",
                    "description",
                    "impact",
                    "attack_scenario",
                    "remediation",
                    "fingerprint",
                    "evidence_count",
                ),
            ),
        ),
        (
            "evidence.csv",
            _rows_to_csv(
                evidence_rows,
                ("finding_number", "finding_id", "finding_title", "type", "request", "response", "path"),
            ),
        ),
        (
            "endpoints.csv",
            _rows_to_csv(
                endpoint_rows,
                ("method", "url", "path", "status_code", "content_type", "params", "source", "requires_auth"),
            ),
        ),
        (
            "hosts.csv",
            _rows_to_csv(
                host_rows,
                (
                    "hostname",
                    "ip",
                    "port",
                    "scheme",
                    "url",
                    "status_code",
                    "title",
                    "server",
                    "technologies",
                    "source",
                    "in_scope",
                ),
            ),
        ),
        (
            "subdomains.csv",
            _rows_to_csv(subdomain_rows, ("name", "source", "resolved", "ips", "in_scope")),
        ),
        ("dns.csv", _rows_to_csv(dns_rows, ("name", "type", "value", "ttl", "source"))),
        (
            "technologies.csv",
            _rows_to_csv(
                tech_rows, ("category", "name", "version", "hosts", "confidence_pct", "source")
            ),
        ),
        ("assets.csv", _rows_to_csv(asset_rows, ("kind", "value", "source", "url"))),
        ("js_files.csv", _rows_to_csv(js_rows, ("url", "size", "sha256", "source"))),
        ("api_routes.csv", _rows_to_csv(api_rows, ("method", "url", "kind", "source"))),
        (
            "parameters.csv",
            _rows_to_csv(param_rows, ("name", "location", "endpoint_url", "sample", "source")),
        ),
        (
            "phases.csv",
            _rows_to_csv(
                phase_rows,
                (
                    "number",
                    "key",
                    "name",
                    "status",
                    "message",
                    "duration_seconds",
                    "findings_count",
                    "requests_made",
                    "limitations",
                    "error",
                ),
            ),
        ),
        ("limitations.csv", _rows_to_csv(limitation_rows, ("scope", "limitation"))),
    ]


def render_csv_bundle(context: dict[str, Any], path: Path) -> Path:
    """Write the ZIP bundle described in the module docstring."""
    path.parent.mkdir(parents=True, exist_ok=True)
    files = build_files(context)
    with zipfile.ZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for name, text in [("README.txt", _README), *files]:
            info = zipfile.ZipInfo(name, date_time=_ZIP_DATE)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = 0o644 << 16
            archive.writestr(info, text.encode("utf-8", "replace"))
    logger.info("wrote CSV bundle %s (%d members, %d bytes)", path, len(files) + 1, path.stat().st_size)
    return path
