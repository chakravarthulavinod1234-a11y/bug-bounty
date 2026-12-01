"""Assemble every data structure a report template needs.

``build_context`` reads one scan out of the database and returns a plain
``dict`` of JSON-serialisable values.  All four renderers (HTML, PDF, JSON, CSV)
consume *that* dict, so the four formats can never disagree about a number, and
redaction happens exactly once, here, on the way out.

Sections (mirrors the report structure):

 1 executive_summary          11 endpoints
 2 target                     12 sensitive_information
 3 configuration              13 findings (grouped by severity)
 4 timing                     14 evidence
 5 status                     15 severity_legend
 6 phases                     16 confidence
 7 attack_surface             17 business_impact
 8 subdomains                 18 remediation
 9 hosts                      19 limitations
10 technologies               20 final_assessment

Plus ``dns_records``, ``api_routes``, ``javascript``, ``parameters``,
``cloud_references``, ``osint_artifacts`` and ``assets``.
"""

from __future__ import annotations

import datetime as dt
import logging
from pathlib import Path
from typing import Any, Iterable, Sequence

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from backend.models.models import (
    ApiRoute,
    Asset,
    DnsRecordModel,
    Endpoint,
    Finding,
    Host,
    JsFile,
    Parameter,
    Report,
    Scan,
    ScanLog,
    ScanPhase,
    Subdomain,
    Technology,
)
from scanner.engine.config import APP_VERSION, REPORT_DIR, Settings

from reporting.generators.base import (
    FORMAT_VERSION,
    MAX_TEXT_CHARS,
    SEVERITY_COLOR,
    SEVERITY_LABEL,
    SEVERITY_MEANING,
    SEVERITY_ORDER,
    SEVERITY_SLA,
    count_severities,
    empty_severity_counts,
    mask_value,
    normalize_severity,
    scrub_obj,
    scrub_text,
    severity_sort_key,
    utc_stamp,
)

logger = logging.getLogger(__name__)

#: HTML/PDF row caps (JSON/CSV always carry every row).
ENDPOINT_TABLE_LIMIT = 300
FINDING_EVIDENCE_LIMIT = 3
EVIDENCE_TEXT_LIMIT = 1200
MAX_SAMPLE_ROWS = 1500

CATEGORY_TITLES: dict[str, str] = {
    "sensitive_information": "Sensitive Information",
    "information_disclosure": "Information Disclosure",
    "secret": "Exposed Credential",
    "configuration": "Configuration",
    "headers": "HTTP Headers",
    "auth": "Authentication",
    "cloud": "Cloud & Storage",
    "osint": "OSINT",
}

PHASE_STATUS_LABEL: dict[str, str] = {
    "completed": "Completed",
    "partially_completed": "Partial",
    "running": "Running",
    "pending": "Pending",
    "failed": "Failed",
    "skipped": "Skipped",
    "unsupported": "Unsupported",
}


# --------------------------------------------------------------------------- #
# Small helpers
# --------------------------------------------------------------------------- #
def _iso(value: dt.datetime | None) -> str | None:
    if value is None:
        return None
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc).isoformat()


def _fmt_duration(seconds: float | None) -> str:
    if seconds is None:
        return "-"
    total = max(0.0, float(seconds))
    if total < 1:
        return f"{total * 1000:.0f} ms"
    if total < 60:
        return f"{total:.2f} s"
    minutes, rest = divmod(total, 60)
    if minutes < 60:
        return f"{int(minutes)}m {rest:04.1f}s"
    hours, minutes = divmod(int(minutes), 60)
    return f"{hours}h {minutes:02d}m {rest:04.0f}s"


def _fmt_ts(value: dt.datetime | None) -> str:
    if value is None:
        return "-"
    if value.tzinfo is None:
        value = value.replace(tzinfo=dt.timezone.utc)
    return value.astimezone(dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _pct(part: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return round(part / total * 100, 1)


def _dedupe(values: Iterable[Any]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for value in values:
        text = str(value or "").strip()
        if not text or text in seen:
            continue
        seen.add(text)
        out.append(text)
    return out


def _shorten(value: Any, limit: int = 160) -> str:
    text = " ".join(str(value or "").split())
    return text if len(text) <= limit else text[: limit - 1] + "\u2026"


# --------------------------------------------------------------------------- #
# Public entry point
# --------------------------------------------------------------------------- #
def build_context(db: Session, scan_id: str) -> dict[str, Any]:
    """Collect the complete report context for one scan.

    Raises ``KeyError`` when the scan does not exist.
    """
    scan = db.get(Scan, scan_id)
    if scan is None:
        raise KeyError(f"unknown scan {scan_id!r}")

    generated_at = dt.datetime.now(dt.timezone.utc)

    # ---- raw rows ----------------------------------------------------- #
    phases = list(
        db.scalars(
            select(ScanPhase).where(ScanPhase.scan_id == scan.id).order_by(ScanPhase.number)
        ).all()
    )
    findings = list(
        db.scalars(select(Finding).where(Finding.scan_id == scan.id)).all()
    )
    hosts = list(db.scalars(select(Host).where(Host.scan_id == scan.id)).all())
    subdomains = list(
        db.scalars(select(Subdomain).where(Subdomain.scan_id == scan.id)).all()
    )
    dns_records = list(
        db.scalars(select(DnsRecordModel).where(DnsRecordModel.scan_id == scan.id)).all()
    )
    technologies = list(
        db.scalars(select(Technology).where(Technology.scan_id == scan.id)).all()
    )
    endpoints = list(db.scalars(select(Endpoint).where(Endpoint.scan_id == scan.id)).all())
    js_files = list(db.scalars(select(JsFile).where(JsFile.scan_id == scan.id)).all())
    api_routes = list(
        db.scalars(select(ApiRoute).where(ApiRoute.scan_id == scan.id)).all()
    )
    parameters = list(db.scalars(select(Parameter).where(Parameter.scan_id == scan.id)).all())
    assets = list(db.scalars(select(Asset).where(Asset.scan_id == scan.id)).all())
    logs = list(
        db.scalars(
            select(ScanLog)
            .where(ScanLog.scan_id == scan.id)
            .order_by(ScanLog.created_at.desc())
            .limit(200)
        ).all()
    )
    report_rows = list(
        db.scalars(
            select(Report).where(Report.scan_id == scan.id).order_by(Report.created_at.desc())
        ).all()
    )

    summary = scan.summary or {}
    config = scan.config or {}
    scope = scan.scope or {}

    # ---- ordering: deterministic everywhere --------------------------- #
    findings.sort(
        key=lambda f: (
            severity_sort_key(f.severity),
            -float(f.confidence or 0),
            str(f.title or "").lower(),
            str(f.affected_url or ""),
        )
    )
    hosts.sort(key=lambda h: (str(h.hostname or "").lower(),))
    subdomains.sort(key=lambda s: (str(s.name or "").lower(),))
    dns_records.sort(key=lambda d: (str(d.name or "").lower(), str(d.rtype or ""), str(d.value or "")))
    technologies.sort(key=lambda t: (str(t.category or ""), str(t.name or "").lower(), str(t.hostname or "")))
    endpoints.sort(key=lambda e: (str(e.path or e.url or ""), str(e.method or "GET")))
    js_files.sort(key=lambda j: (str(j.url or ""),))
    api_routes.sort(key=lambda a: (str(a.url or ""), str(a.method or "GET")))
    parameters.sort(key=lambda p: (str(p.name or ""), str(p.location or "")))
    assets.sort(key=lambda a: (str(a.kind or ""), str(a.value or "").lower()))

    # ---- findings ----------------------------------------------------- #
    finding_dicts = [_finding_dict(f, index + 1) for index, f in enumerate(findings)]
    sev_counts = count_severities([f.severity for f in findings])
    grouped_findings = {
        sev: [f for f in finding_dicts if f["severity"] == sev]
        for sev in SEVERITY_ORDER
        if any(f["severity"] == sev for f in finding_dicts)
    }

    # ---- phases ------------------------------------------------------- #
    phase_dicts = [_phase_dict(p) for p in phases]
    phase_limitations = {
        p["key"]: p["limitations"] for p in phase_dicts if p["limitations"]
    }
    global_limitations = _global_limitations(summary, scope)

    # ---- assets / inventory ------------------------------------------- #
    tech_groups = _group_technologies(technologies)
    cloud_refs = [a for a in assets if a.kind in {"cloud_reference", "storage_bucket", "object_storage"}]
    osint = [a for a in assets if a.kind in {"osint_artifact", "repository", "package"}]
    asset_kinds: dict[str, int] = {}
    for asset in assets:
        asset_kinds[asset.kind or "other"] = asset_kinds.get(asset.kind or "other", 0) + 1

    reserved_endpoints = [
        a.value for a in assets if a.kind in {"api", "graphql", "admin_panel", "documentation",
                                             "staging", "debug_interface", "monitoring", "cdn"}
    ]

    attack_surface = {
        "hosts": len(hosts),
        "live_hosts": sum(1 for h in hosts if (h.status_code or 0) and (h.status_code or 0) < 500),
        "subdomains": len(subdomains),
        "resolved_subdomains": sum(1 for s in subdomains if s.resolved),
        "dns_records": len(dns_records),
        "endpoints": len(endpoints),
        "parameters": len(parameters),
        "unique_parameter_names": len({(p.name or "").lower() for p in parameters}),
        "javascript_files": len(js_files),
        "api_routes": len(api_routes),
        "technologies": len({(t.name or "").lower() for t in technologies}),
        "technology_instances": len(technologies),
        "assets": len(assets),
        "cloud_references": len(cloud_refs),
        "osint_artifacts": len(osint),
        "admin_interfaces": sum(1 for a in assets if a.kind == "admin_panel"),
        "documentation_endpoints": sum(1 for a in assets if a.kind == "documentation"),
        "debug_interfaces": sum(1 for a in assets if a.kind == "debug_interface"),
        "findings": len(findings),
        # ``requests`` is not in the orchestrator summary: it is tracked per phase,
        # so the report derives the total from the persisted phase rows.
        "requests": int(
            summary.get("requests")
            or sum(int(p.requests_made or 0) for p in phases)
        ),
    }

    # ---- risk / assessment -------------------------------------------- #
    risk_score, risk_rating = _risk_rating(sev_counts)
    confidence_avg = (
        round(sum(float(f.confidence or 0) for f in findings) / len(findings), 3)
        if findings
        else 0.0
    )
    findings_by_category: dict[str, int] = {}
    for finding in finding_dicts:
        findings_by_category[finding["category"]] = findings_by_category.get(finding["category"], 0) + 1

    top_risks = [f for f in finding_dicts if f["severity"] in {"critical", "high"}][:5]
    if len(top_risks) < 3:
        for finding in finding_dicts:
            if finding["severity"] == "medium" and finding not in top_risks:
                top_risks.append(finding)
            if len(top_risks) >= 5:
                break

    executive_summary = {
        "counts": sev_counts,
        "total_findings": len(findings),
        "risk_score": risk_score,
        "risk_rating": risk_rating,
        "confidence_average": confidence_avg,
        "narrative": _executive_narrative(scan, sev_counts, attack_surface, finding_dicts),
        "top_risks": [
            {
                "title": f["title"],
                "severity": f["severity"],
                "affected_url": f["affected_url"],
                "confidence_pct": f["confidence_pct"],
                "impact": _shorten(f["impact"] or f["description"], 220),
            }
            for f in top_risks
        ],
        "findings_by_category": dict(
            sorted(findings_by_category.items(), key=lambda kv: (-kv[1], kv[0]))
        ),
    }

    final_assessment = {
        "risk_score": risk_score,
        "risk_rating": risk_rating,
        "narrative": _final_narrative(scan, sev_counts, risk_rating, finding_dicts, phase_dicts),
        "next_actions": _next_actions(finding_dicts, phase_dicts, global_limitations, attack_surface),
        "remediation_priority": [
            {
                "priority": index + 1,
                "title": f["title"],
                "severity": f["severity"],
                "affected_url": f["affected_url"],
                "sla": SEVERITY_SLA[f["severity"]],
            }
            for index, f in enumerate(
                [f for f in finding_dicts if f["severity"] in {"critical", "high", "medium"}][:10]
            )
        ],
    }

    # ---- timing ------------------------------------------------------- #
    duration = scan.duration_seconds
    if duration is None and scan.started_at and scan.finished_at:
        start = scan.started_at if scan.started_at.tzinfo else scan.started_at.replace(tzinfo=dt.timezone.utc)
        end = scan.finished_at if scan.finished_at.tzinfo else scan.finished_at.replace(tzinfo=dt.timezone.utc)
        duration = round((end - start).total_seconds(), 2)

    timing = {
        "created_at": _iso(scan.created_at),
        "created_at_display": _fmt_ts(scan.created_at),
        "started_at": _iso(scan.started_at),
        "started_at_display": _fmt_ts(scan.started_at),
        "finished_at": _iso(scan.finished_at),
        "finished_at_display": _fmt_ts(scan.finished_at),
        "duration_seconds": duration,
        "duration_display": _fmt_duration(duration),
        "generated_at": generated_at.isoformat(),
        "generated_at_display": _fmt_ts(generated_at),
    }

    status_section = {
        "status": scan.status,
        "status_label": PHASE_STATUS_LABEL.get(scan.status, scan.status.title()),
        "progress": scan.progress or 0,
        "error": scrub_text(scan.error, MAX_TEXT_CHARS) if scan.error else None,
        "current_phase": scan.current_phase,
        "completed_phases": sum(1 for p in phase_dicts if p["status"] == "completed"),
        "partial_phases": sum(1 for p in phase_dicts if p["status"] == "partially_completed"),
        "failed_phases": sum(1 for p in phase_dicts if p["status"] == "failed"),
        "skipped_phases": sum(1 for p in phase_dicts if p["status"] in {"skipped", "unsupported"}),
        "pending_phases": sum(1 for p in phase_dicts if p["status"] in {"pending", "running"}),
        "total_phases": len(phase_dicts),
        "requests_total": int(
            summary.get("requests")
            or sum(int(p.requests_made or 0) for p in phases)
        ),
    }

    settings_snapshot = _settings_snapshot(config, scope)

    target = {
        "url": scan.target_url,
        "root_domain": scan.root_domain or "",
        "root_host": scope.get("root_host") or scan.root_domain or "",
        "label": scan.label or scan.target_url,
        "authorization_confirmed": bool(scan.authorization_confirmed),
        "scope": scrub_obj(scope),
        "approved_hosts": list(scope.get("approved_hosts") or []),
        "third_party_hosts": list(scope.get("third_party_hosts") or []),
        "rejected_hosts": list(scope.get("rejected_hosts") or []),
        "scope_rules": scope.get("scope_rules") or {},
        "safety": scope.get("safety") or [],
    }

    context: dict[str, Any] = {
        # meta / cover
        "meta": {
            "scan_id": scan.id,
            "generated_at": generated_at.isoformat(),
            "generated_at_display": _fmt_ts(generated_at),
            "scanner_name": "Nexus Security Scanner",
            "scanner_version": APP_VERSION,
            "format_version": FORMAT_VERSION,
            "report_dir": str(Path(REPORT_DIR)),
            "stamp": utc_stamp(generated_at),
        },
        "target": target,
        "configuration": settings_snapshot,
        "scan_config": scrub_obj(config),
        "timing": timing,
        "status": status_section,
        "executive_summary": executive_summary,
        "phases": phase_dicts,
        "limitations": {
            "by_phase": phase_limitations,
            "global": global_limitations,
            "total": sum(len(v) for v in phase_limitations.values()) + len(global_limitations),
        },
        "attack_surface": attack_surface,
        "subdomains": [_subdomain_dict(s) for s in subdomains],
        "hosts": [_host_dict(h) for h in hosts],
        "technologies": {
            "groups": tech_groups,
            "total": len(technologies),
            "unique": attack_surface["technologies"],
            "with_version": sum(1 for t in technologies if t.version),
        },
        "endpoints": [_endpoint_dict(e) for e in endpoints],
        "endpoint_table_limit": ENDPOINT_TABLE_LIMIT,
        "sensitive_information": _sensitive_section(finding_dicts),
        "findings": finding_dicts,
        "findings_by_severity": grouped_findings,
        "severity_legend": _severity_legend(sev_counts),
        "confidence": {
            "average": confidence_avg,
            "average_pct": int(round(confidence_avg * 100)),
            "items": [
                {
                    "title": f["title"],
                    "severity": f["severity"],
                    "confidence": f["confidence"],
                    "confidence_pct": f["confidence_pct"],
                    "validation_status": f["validation_status"],
                    "detection_method": f["detection_method"],
                }
                for f in finding_dicts
            ],
            "buckets": _confidence_buckets(finding_dicts),
        },
        "business_impact": _business_impact(finding_dicts, sev_counts),
        "remediation": _remediation_section(finding_dicts),
        "dns_records": [_dns_dict(d) for d in dns_records],
        "api_routes": [_api_route_dict(a) for a in api_routes],
        "javascript": {
            "files": [_js_dict(j) for j in js_files],
            "count": len(js_files),
            "total_bytes": sum(int(j.size or 0) for j in js_files),
        },
        "parameters": {
            "items": [_parameter_dict(p) for p in parameters],
            "count": len(parameters),
            "unique_names": attack_surface["unique_parameter_names"],
            "by_location": _count_by(parameters, "location"),
        },
        "cloud_references": [_asset_dict(a) for a in cloud_refs],
        "osint_artifacts": [_asset_dict(a) for a in osint],
        "assets": {
            "items": [_asset_dict(a) for a in assets],
            "count": len(assets),
            "by_kind": dict(sorted(asset_kinds.items(), key=lambda kv: (-kv[1], kv[0]))),
        },
        "reserved_endpoints": _dedupe(reserved_endpoints),
        "summary_raw": scrub_obj(summary),
        "logs": [
            {
                "level": log.level,
                "phase_key": log.phase_key or "",
                "message": scrub_text(log.message, 500),
                "created_at": _iso(log.created_at),
            }
            for log in logs
        ],
        "reports": [r.to_dict() for r in report_rows],
        "final_assessment": final_assessment,
        "assessment": final_assessment,  # JSON export alias
    }

    # Everything goes through one scrub pass so no renderer has to remember.
    return scrub_obj(context)


# --------------------------------------------------------------------------- #
# Section builders
# --------------------------------------------------------------------------- #
def _finding_dict(finding: Finding, number: int) -> dict[str, Any]:
    severity = normalize_severity(finding.severity)
    evidence = []
    for ev in list(finding.evidence or [])[:FINDING_EVIDENCE_LIMIT]:
        evidence.append(
            {
                "type": ev.type or "other",
                "request": scrub_text(ev.request, EVIDENCE_TEXT_LIMIT),
                "response": scrub_text(ev.response, EVIDENCE_TEXT_LIMIT),
                "path": scrub_text(ev.path, 500) if ev.path else "",
                "meta": scrub_obj(ev.meta or {}),
            }
        )
    confidence = float(finding.confidence or 0)
    return {
        "number": number,
        "id": finding.id,
        "fingerprint": finding.fingerprint,
        "title": scrub_text(finding.title, 400),
        "category": scrub_text(finding.category or "other", 120),
        "severity": severity,
        "severity_label": SEVERITY_LABEL[severity],
        "severity_color": SEVERITY_COLOR[severity],
        "confidence": confidence,
        "confidence_pct": int(round(confidence * 100)),
        "description": scrub_text(finding.description, MAX_TEXT_CHARS),
        "affected_url": scrub_text(finding.affected_url, 700),
        "affected_asset": scrub_text(finding.affected_asset, 400),
        "phase": finding.phase,
        "phase_key": finding.phase_key,
        "detection_method": scrub_text(finding.detection_method, 300),
        "impact": scrub_text(finding.impact, MAX_TEXT_CHARS),
        "attack_scenario": scrub_text(finding.attack_scenario, MAX_TEXT_CHARS),
        "remediation": scrub_text(finding.remediation, MAX_TEXT_CHARS),
        "validation_status": finding.validation_status,
        "cvss_score": finding.cvss_score,
        "cwe": list(finding.cwe or []),
        "cve": list(finding.cve or []),
        "tags": list(finding.tags or []),
        "meta": scrub_obj(finding.meta or {}),
        "first_discovered_at": _iso(finding.first_discovered_at),
        "last_verified_at": _iso(finding.last_verified_at),
        "evidence": evidence,
        "evidence_total": len(finding.evidence or []),
        "has_evidence": bool(evidence),
        "sla": SEVERITY_SLA[severity],
    }


def _phase_dict(phase: ScanPhase) -> dict[str, Any]:
    return {
        "number": phase.number,
        "key": phase.key,
        "name": phase.name,
        "status": phase.status,
        "status_label": PHASE_STATUS_LABEL.get(phase.status, str(phase.status).title()),
        "message": scrub_text(phase.message, 900),
        "stats": scrub_obj(phase.stats or {}),
        "limitations": [scrub_text(item, 400) for item in (phase.limitations or [])],
        "error": scrub_text(phase.error, 800) if phase.error else None,
        "requests_made": int(phase.requests_made or 0),
        "findings_count": int(phase.findings_count or 0),
        "started_at": _iso(phase.started_at),
        "started_at_display": _fmt_ts(phase.started_at),
        "finished_at": _iso(phase.finished_at),
        "finished_at_display": _fmt_ts(phase.finished_at),
        "duration_seconds": phase.duration_seconds,
        "duration_display": _fmt_duration(phase.duration_seconds),
        "stats_pairs": _stats_pairs(phase.stats or {}),
    }


def _stats_pairs(stats: dict[str, Any]) -> list[dict[str, str]]:
    pairs: list[dict[str, str]] = []
    for key in sorted(stats, key=str):
        value = stats[key]
        if isinstance(value, (dict, list)):
            rendered = f"{len(value)} item(s)" if value else "-"
        elif isinstance(value, bool):
            rendered = "yes" if value else "no"
        elif value is None:
            rendered = "-"
        else:
            rendered = scrub_text(str(value), 200)
        pairs.append({"key": _pretty_key(str(key)), "value": rendered})
    return pairs


def _pretty_key(key: str) -> str:
    return key.replace("_", " ").strip().capitalize()


def _subdomain_dict(subdomain: Subdomain) -> dict[str, Any]:
    return {
        "name": subdomain.name,
        "source": subdomain.source,
        "resolved": bool(subdomain.resolved),
        "ips": list(subdomain.ips or []),
        "in_scope": bool(subdomain.in_scope),
        "ip_display": ", ".join(list(subdomain.ips or [])[:4]) or "-",
    }


def _host_dict(host: Host) -> dict[str, Any]:
    techs = list(host.technologies or [])
    return {
        "hostname": host.hostname,
        "ip": host.ip or "",
        "port": host.port,
        "scheme": host.scheme or "https",
        "url": host.url or "",
        "status_code": host.status_code,
        "title": scrub_text(host.title, 300) if host.title else "",
        "server": scrub_text(host.server, 200) if host.server else "",
        "technologies": [scrub_text(t, 80) for t in techs],
        "technologies_display": ", ".join(techs[:6]) + (f" +{len(techs) - 6}" if len(techs) > 6 else ""),
        "source": host.source,
        "in_scope": bool(host.in_scope),
        "endpoint": host.url or host.hostname,
    }


def _endpoint_dict(endpoint: Endpoint) -> dict[str, Any]:
    params = [scrub_text(p, 80) for p in list(endpoint.params or [])]
    return {
        "method": endpoint.method or "GET",
        "url": scrub_text(endpoint.url, 1200),
        "path": scrub_text(endpoint.path, 500),
        "status_code": endpoint.status_code,
        "content_type": endpoint.content_type or "",
        "params": params,
        "params_display": ", ".join(params[:6]) + (f" +{len(params) - 6}" if len(params) > 6 else ""),
        "source": endpoint.source or "",
        "requires_auth": bool(endpoint.requires_auth),
    }


def _dns_dict(record: DnsRecordModel) -> dict[str, Any]:
    return {
        "name": record.name,
        "type": record.rtype,
        "value": scrub_text(record.value, 400),
        "ttl": record.ttl,
        "source": record.source,
    }


def _api_route_dict(route: ApiRoute) -> dict[str, Any]:
    return {
        "url": scrub_text(route.url, 800),
        "method": route.method or "GET",
        "kind": route.kind or "rest",
        "source": route.source or "",
    }


def _js_dict(js: JsFile) -> dict[str, Any]:
    return {
        "url": scrub_text(js.url, 900),
        "size": js.size,
        "size_display": _human_bytes(js.size),
        "sha256": js.sha256 or "",
        "sha256_short": (js.sha256 or "")[:16],
        "source": js.source or "",
    }


def _parameter_dict(parameter: Parameter) -> dict[str, Any]:
    return {
        "name": parameter.name,
        "location": parameter.location,
        "endpoint_url": scrub_text(parameter.endpoint_url, 700) if parameter.endpoint_url else "",
        "sample": scrub_text(parameter.sample, 200) if parameter.sample else "",
        "source": parameter.source or "",
    }


def _asset_dict(asset: Asset) -> dict[str, Any]:
    return {
        "kind": asset.kind,
        "value": scrub_text(asset.value, 600),
        "source": asset.source or "",
        "url": scrub_text(asset.url, 800) if asset.url else "",
        "meta": scrub_obj(asset.meta or {}),
    }


def _human_bytes(size: int | None) -> str:
    if not size:
        return "-"
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def _count_by(rows: Sequence[Any], attr: str) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        key = str(getattr(row, attr, "") or "unknown")
        counts[key] = counts.get(key, 0) + 1
    return dict(sorted(counts.items(), key=lambda kv: (-kv[1], kv[0])))


def _group_technologies(technologies: Sequence[Technology]) -> list[dict[str, Any]]:
    buckets: dict[str, dict[str, dict[str, Any]]] = {}
    for tech in technologies:
        category = (tech.category or "other").lower()
        name = tech.name or "unknown"
        bucket = buckets.setdefault(category, {})
        entry = bucket.setdefault(
            name,
            {
                "name": name,
                "category": category,
                "versions": [],
                "hosts": [],
                "confidence": float(tech.confidence or 0),
                "source": tech.source or "",
            },
        )
        if tech.version and tech.version not in entry["versions"]:
            entry["versions"].append(tech.version)
        if tech.hostname and tech.hostname not in entry["hosts"]:
            entry["hosts"].append(tech.hostname)
        entry["confidence"] = max(entry["confidence"], float(tech.confidence or 0))

    groups: list[dict[str, Any]] = []
    for category in sorted(buckets):
        items = sorted(buckets[category].values(), key=lambda item: item["name"].lower())
        groups.append(
            {
                "category": category,
                "category_label": category.title(),
                "count": len(items),
                "items": [
                    {
                        "name": item["name"],
                        "version": ", ".join(sorted(item["versions"])) or "-",
                        "versions": sorted(item["versions"]),
                        "hosts": sorted(item["hosts"]),
                        "hosts_display": ", ".join(sorted(item["hosts"])[:4])
                        + (f" +{len(item['hosts']) - 4}" if len(item["hosts"]) > 4 else ""),
                        "confidence_pct": int(round(item["confidence"] * 100)),
                        "source": item["source"],
                    }
                    for item in items
                ],
            }
        )
    return groups


def _sensitive_section(findings: Sequence[dict[str, Any]]) -> dict[str, Any]:
    """Section 12: sensitive information findings, secret values masked only."""
    items: list[dict[str, Any]] = []
    for finding in findings:
        meta = finding.get("meta") or {}
        category = (finding.get("category") or "").lower()
        looks_secret = (
            "secret" in category
            or "credential" in category
            or "sensitive" in category
            or bool(meta.get("secret_value"))
            or bool(meta.get("masked_value"))
        )
        if not looks_secret:
            continue
        raw_value = str(meta.get("secret_value") or meta.get("value") or "")
        masked = str(meta.get("masked_value") or "") or (mask_value(raw_value) if raw_value else "")
        matches = meta.get("matches") or meta.get("sample") or ""
        if not masked and matches:
            masked = mask_value(str(matches))
        items.append(
            {
                "title": finding["title"],
                "kind": str(meta.get("secret_type") or meta.get("kind") or finding["category"]),
                "severity": finding["severity"],
                "severity_label": finding["severity_label"],
                "confidence_pct": finding["confidence_pct"],
                "value_masked": masked or "(masked)",
                "location": finding["affected_url"] or finding["affected_asset"],
                "phase": finding["phase"],
                "detection_method": finding["detection_method"],
                "validation_status": finding["validation_status"],
            }
        )
    return {
        "items": items,
        "count": len(items),
        "by_severity": count_severities([item["severity"] for item in items]),
    }


def _severity_legend(sev_counts: dict[str, int]) -> list[dict[str, Any]]:
    total = sum(sev_counts.values())
    return [
        {
            "severity": sev,
            "label": SEVERITY_LABEL[sev],
            "color": SEVERITY_COLOR[sev],
            "meaning": SEVERITY_MEANING[sev],
            "sla": SEVERITY_SLA[sev],
            "count": sev_counts[sev],
            "percent": _pct(sev_counts[sev], total),
        }
        for sev in SEVERITY_ORDER
    ]


def _confidence_buckets(findings: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    buckets = [
        ("High (85-100%)", 0.85, 1.01),
        ("Medium (60-84%)", 0.60, 0.85),
        ("Low (0-59%)", 0.0, 0.60),
    ]
    out = []
    for label, low, high in buckets:
        count = sum(1 for f in findings if low <= float(f["confidence"]) < high)
        out.append({"label": label, "count": count, "percent": _pct(count, len(findings))})
    return out


def _business_impact(findings: Sequence[dict[str, Any]], counts: dict[str, int]) -> dict[str, Any]:
    items = [
        {
            "title": f["title"],
            "severity": f["severity"],
            "severity_label": f["severity_label"],
            "impact": f["impact"] or f["description"] or "Impact not recorded by the detecting phase.",
            "attack_scenario": f["attack_scenario"],
            "affected_url": f["affected_url"],
            "asset": f["affected_asset"],
            "cvss_score": f["cvss_score"],
            "cwe": f["cwe"],
        }
        for f in findings
    ]
    if not findings:
        aggregate = (
            "No vulnerabilities were recorded for this target. The exposure is limited to "
            "the inventoried attack surface listed in section 7."
        )
    elif counts["critical"] or counts["high"]:
        aggregate = (
            f"{counts['critical']} critical and {counts['high']} high severity finding(s) mean an "
            "attacker who reaches this target could obtain live credentials or internal "
            "topology without authentication. Combined with the "
            f"{sum(1 for _ in items)} recorded issues, the practical risk is a fast "
            "reconnaissance-to-access path rather than a theoretical weakness."
        )
    elif counts["medium"]:
        aggregate = (
            f"{counts['medium']} medium severity finding(s) provide reconnaissance value and "
            "hardening gaps. No directly exploitable exposure was demonstrated, but the "
            "disclosed detail shortens an attacker's path to the application internals."
        )
    else:
        aggregate = (
            f"{len(items)} low/informational observation(s) only. Business impact is limited to "
            "information hygiene: the disclosed material assists reconnaissance but does not "
            "grant access on its own."
        )
    return {"items": items, "count": len(items), "aggregate": aggregate}


def _remediation_section(findings: Sequence[dict[str, Any]]) -> dict[str, Any]:
    items = [
        {
            "title": f["title"],
            "severity": f["severity"],
            "severity_label": f["severity_label"],
            "sla": f["sla"],
            "remediation": f["remediation"] or "Remediation guidance was not recorded for this finding.",
            "affected_url": f["affected_url"],
            "cwe": f["cwe"],
        }
        for f in findings
    ]
    by_severity = count_severities([f["severity"] for f in findings])
    return {
        "items": items,
        "count": len(items),
        "by_severity": by_severity,
        "missing_guidance": sum(1 for f in findings if not f["remediation"]),
    }


def _global_limitations(summary: dict[str, Any], scope: dict[str, Any]) -> list[str]:
    out: list[str] = []
    limitations = summary.get("limitations")
    if isinstance(limitations, dict):
        for key, values in limitations.items():
            for value in values if isinstance(values, list) else [values]:
                out.append(f"{_pretty_key(str(key))}: {scrub_text(value, 300)}")
    elif isinstance(limitations, list):
        out.extend(scrub_text(item, 300) for item in limitations)
    if summary.get("cancelled"):
        out.append("The scan was cancelled before every phase finished; results are partial.")
    if not scope.get("approved_hosts"):
        out.append("No hosts were approved by the scope manager during this scan.")
    out.append(
        "Findings reflect non-destructive observation only: no exploitation, brute force or "
        "credential use was performed, so impact is inferred from the disclosed evidence."
    )
    return _dedupe(out)


def _settings_snapshot(config: dict[str, Any], scope: dict[str, Any]) -> dict[str, Any]:
    try:
        effective = Settings().apply(dict(config or {})).to_dict(redact=True)
    except Exception:  # pragma: no cover - settings must never break a report
        effective = {}
    rules = scope.get("scope_rules") or {}
    groups = {
        "HTTP behaviour": [
            "request_timeout",
            "connect_timeout",
            "rate_limit",
            "concurrency",
            "max_response_bytes",
            "user_agent",
        ],
        "Crawl limits": [
            "crawl_depth",
            "max_urls_per_host",
            "max_total_endpoints",
            "max_js_files",
            "max_hosts",
            "respect_robots",
        ],
        "Enabled checks": [
            "enable_subdomain_enum",
            "enable_osint",
            "enable_cloud_checks",
            "enable_disclosure_probing",
            "enable_error_probing",
            "enable_js_analysis",
            "enable_auth_checks",
            "enable_oversized_payload_tests",
            "enable_browser_rendering",
        ],
        "Integrations": [
            "subfinder_path",
            "httpx_path",
            "katana_path",
            "nmap_path",
            "amass_path",
            "github_token",
            "crtsh_enabled",
        ],
    }
    rendered_groups = []
    for group, keys in groups.items():
        rows = []
        for key in keys:
            if key not in effective:
                continue
            value = effective[key]
            if isinstance(value, bool):
                value = "enabled" if value else "disabled"
            rows.append({"key": _pretty_key(key), "value": value})
        if rows:
            rendered_groups.append({"group": group, "rows": rows})
    return {
        "effective": effective,
        "groups": rendered_groups,
        "overrides": scrub_obj(config or {}),
        "scope_rules": rules,
    }


def _risk_rating(counts: dict[str, int]) -> tuple[int, str]:
    """Deterministic 0-100 exposure index plus a five-level rating.

    The rating comes from explicit, documented rules on the severity mix (so a
    single critical finding is always reported as Critical, however small the
    numeric index is); the index itself is a smooth, saturating number used for
    display and trend comparison.
    """
    weighted = (
        counts["critical"] * 30.0
        + counts["high"] * 12.0
        + counts["medium"] * 4.0
        + counts["low"] * 1.0
        + counts["informational"] * 0.25
    )
    # Saturating map: 0 -> 0, 60 -> 60, 240 -> 80, large -> ~100.
    score = int(round(100.0 * weighted / (weighted + 60.0))) if weighted else 0

    if counts["critical"]:
        rating = "Critical"
    elif counts["high"]:
        rating = "High"
    elif counts["medium"]:
        rating = "Medium"
    elif counts["low"] or counts["informational"]:
        rating = "Low"
    else:
        rating = "Minimal"
    return score, rating


def _executive_narrative(
    scan: Scan,
    counts: dict[str, int],
    surface: dict[str, int],
    findings: Sequence[dict[str, Any]],
) -> str:
    target = scan.root_domain or scan.target_url
    total = sum(counts.values())
    parts = [
        f"Nexus assessed {scan.target_url} ({surface['hosts']} live host(s), "
        f"{surface['endpoints']} endpoint(s), {surface['javascript_files']} JavaScript file(s)) "
        f"and recorded {total} finding(s): "
        f"{counts['critical']} critical, {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low and {counts['informational']} informational."
    ]
    if findings:
        top = findings[0]
        parts.append(
            f"The most significant exposure is \u201c{_shorten(top['title'], 130)}\u201d "
            f"({top['severity_label']}, {top['confidence_pct']}% confidence) at "
            f"{_shorten(top['affected_url'] or top['affected_asset'] or target, 120)}."
        )
    if surface["parameters"]:
        parts.append(
            f"Attack surface for {target} covers {surface['parameters']} parameter(s), "
            f"{surface['api_routes']} API route(s) and {surface['technologies']} distinct "
            "technologies."
        )
    if counts["critical"] or counts["high"]:
        parts.append(
            "Because sensitive material is reachable without authentication, remediation should "
            "start with the exposed secrets and internal endpoints identified in section 13."
        )
    elif total == 0:
        parts.append(
            "No vulnerabilities were confirmed; treat this as a baseline inventory and re-scan "
            "after the next deployment."
        )
    else:
        parts.append(
            "No critical exposure was confirmed; the findings are informational or hardening "
            "issues that reduce the effort required for reconnaissance."
        )
    return " ".join(parts)


def _final_narrative(
    scan: Scan,
    counts: dict[str, int],
    rating: str,
    findings: Sequence[dict[str, Any]],
    phases: Sequence[dict[str, Any]],
) -> str:
    total = sum(counts.values())
    degraded = [p["name"] for p in phases if p["status"] in {"failed", "partially_completed", "unsupported", "skipped"}]
    coverage = (
        f"{len(phases) - len(degraded)} of {len(phases)} scan phases completed fully."
        if phases
        else "No phase results were recorded for this scan."
    )
    if degraded:
        coverage += " Reduced coverage in: " + ", ".join(degraded[:6]) + "."
    rating_text = {
        "Critical": "The overall security posture of this target is critical.",
        "High": "The overall security posture of this target is weak.",
        "Medium": "The overall security posture of this target is fair.",
        "Low": "The overall security posture of this target is acceptable.",
        "Minimal": "The overall security posture of this target is strong.",
    }[rating]
    reasoning = (
        f" {total} finding(s) with a severity mix of "
        f"{counts['critical']} critical / {counts['high']} high / {counts['medium']} medium / "
        f"{counts['low']} low / {counts['informational']} informational drive the "
        f"\u201c{rating}\u201d rating."
    )
    if findings:
        reasoning += (
            f" Mean detection confidence is "
            f"{int(round(sum(f['confidence'] for f in findings) / len(findings) * 100))}%."
        )
    return " ".join(
        [
            f"{rating_text}{reasoning}",
            coverage,
            "All observations are non-destructive and evidence-backed; see sections 13 and 14 "
            "before closing any item.",
        ]
    )


def _next_actions(
    findings: Sequence[dict[str, Any]],
    phases: Sequence[dict[str, Any]],
    global_limitations: Sequence[str],
    surface: dict[str, int],
) -> list[dict[str, str]]:
    actions: list[dict[str, str]] = []
    for finding in findings[:8]:
        if finding["severity"] in {"critical", "high"}:
            label = f"Remediate \u201c{_shorten(finding['title'], 90)}\u201d ({finding['sla']})"
        elif finding["severity"] == "medium":
            label = f"Plan remediation for \u201c{_shorten(finding['title'], 90)}\u201d"
        else:
            continue
        actions.append(
            {
                "priority": finding["severity_label"],
                "action": label,
                "where": _shorten(finding["affected_url"] or finding["affected_asset"], 100),
            }
        )
    for phase in phases:
        if phase["status"] == "failed":
            actions.append(
                {
                    "priority": "Coverage",
                    "action": f"Re-run phase {phase['number']} ({phase['name']}) - it failed",
                    "where": phase["message"] or "see section 6",
                }
            )
        elif phase["status"] in {"skipped", "unsupported"} and phase["number"] > 1:
            actions.append(
                {
                    "priority": "Coverage",
                    "action": f"Enable or install the tooling for phase {phase['number']} ({phase['name']})",
                    "where": (phase["limitations"] or [phase["message"]] or [""])[0][:100],
                }
            )
    if surface["admin_interfaces"]:
        actions.append(
            {
                "priority": "Review",
                "action": f"Confirm authentication on {surface['admin_interfaces']} discovered admin interface(s)",
                "where": "section 7 / admin assets",
            }
        )
    if not actions:
        actions.append(
            {
                "priority": "Baseline",
                "action": "No remediation required; schedule a periodic re-scan after each release",
                "where": "section 20",
            }
        )
    if global_limitations:
        actions.append(
            {
                "priority": "Assurance",
                "action": "Close the coverage gaps listed in section 19 before signing off",
                "where": f"{len(global_limitations)} global limitation(s)",
            }
        )
    return actions[:12]
