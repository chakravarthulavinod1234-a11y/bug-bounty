#!/usr/bin/env python3
"""Nexus Security Scanner command-line interface.

Everything the dashboard can do, from a terminal: create and run scans, inspect
results, export reports and serve the API.  Built on ``argparse`` for a stable
interface plus ``rich`` for readable tables; every command supports ``--json``
where a machine-readable result is useful.

    python cli.py version
    python cli.py tools
    python cli.py scan --url https://example.com --wait
    python cli.py scans --status completed
    python cli.py show --scan-id <id>
    python cli.py findings --scan-id <id> --severity high
    python cli.py report --scan-id <id> --format pdf --open
    python cli.py serve --port 8000
    python cli.py init-db

Exit codes: ``0`` success, ``1`` scan/command failure, ``2`` usage error.

CSV export strategy (also printed by ``report`` for ``--format csv``): the
generator writes a single ``.csv.zip`` bundle containing one plain CSV per data
set (``findings.csv`` is the primary table) plus a ``README.txt`` explaining the
layout, rather than one lossy discriminator-column file.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import os
import sys
import webbrowser
from pathlib import Path
from typing import Any, Iterable, Sequence

# --- make the repo importable when invoked from anywhere ------------------- #
ROOT = Path(__file__).resolve().parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EXIT_OK = 0
EXIT_FAILURE = 1
EXIT_USAGE = 2

SEVERITY_ORDER = ("critical", "high", "medium", "low", "informational")
SEVERITY_STYLE = {
    "critical": "bold white on dark_red",
    "high": "bold white on red",
    "medium": "bold white on dark_orange3",
    "low": "bold white on dark_cyan",
    "informational": "bold white on blue",
    "unknown": "white on grey37",
}
STATUS_STYLE = {
    "completed": "bold green",
    "partial": "bold yellow",
    "partially_completed": "bold yellow",
    "running": "bold cyan",
    "pending": "dim",
    "failed": "bold red",
    "cancelled": "yellow",
    "skipped": "dim",
    "unsupported": "dim",
}

logger = logging.getLogger("nexus.cli")


# --------------------------------------------------------------------------- #
# Console helpers
# --------------------------------------------------------------------------- #
def _console():
    """A console sized for readable tables.

    When stdout is a pipe (``| less``, ``> file``, a test harness) there is no
    terminal size to read, so a fixed comfortable width is used instead of
    rich's narrow 80-column default, which squeezes table columns.
    """
    import shutil
    import sys

    from rich.console import Console

    if sys.stdout.isatty():
        width = shutil.get_terminal_size((150, 40)).columns
    else:
        width = 150
    return Console(
        highlight=False,
        soft_wrap=False,
        width=max(110, min(width, 220)),
        emoji=False,
    )


def _err(message: str) -> None:
    """Print an error to stderr (works with or without rich)."""
    try:
        _console().print(f"[bold red]error:[/bold red] {message}", stderr=True)
    except Exception:  # pragma: no cover
        print(f"error: {message}", file=sys.stderr)


def _bootstrap(verbose: bool = False, quiet: bool = True) -> None:
    """Initialise logging and the database for every command.

    The CLI owns stdout: unless ``--verbose`` is given, engine INFO chatter is
    silenced so a command's output stays parseable (``--json`` especially).
    The rotating log file keeps everything regardless.
    """
    from backend.core.logging_config import setup_logging

    setup_logging("DEBUG" if verbose else None)
    if not verbose and quiet:
        logging.getLogger().setLevel(logging.WARNING)
        logging.getLogger("nexus").setLevel(logging.WARNING)
    from backend.database.session import init_db

    init_db()


def _db():
    from backend.database.session import get_session_factory

    return get_session_factory()()


def _emit_json(payload: Any) -> None:
    """Machine-readable output: nothing else may be printed on this path."""
    json.dump(payload, sys.stdout, indent=2, default=str, sort_keys=False)
    sys.stdout.write("\n")
    sys.stdout.flush()


def _severity_badge(severity: str):
    from rich.text import Text

    severity = (severity or "unknown").lower()
    return Text(severity.upper(), style=SEVERITY_STYLE.get(severity, "white on grey37"))


def _status_text(status: str):
    from rich.text import Text

    return Text(str(status or "-"), style=STATUS_STYLE.get(str(status), "white"))


def _human_bytes(size: int | None) -> str:
    if not size:
        return "0 B"
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def _redacted(payload: Any) -> Any:
    """Apply the reporting layer's mandatory redaction to CLI output.

    The CLI prints data straight from the database (including evidence text that
    the engine stored with its own lighter redaction), so the same scrubber the
    reports use is applied here before anything reaches a terminal or pipe.
    """
    try:
        from reporting.generators.base import scrub_obj

        return scrub_obj(payload)
    except Exception:  # pragma: no cover - reporting must never break the CLI
        return payload


#: Character budget for the Path/notes column in the tools table.
SHORTEN_PATH_WIDTH = 56


def _shorten(text: Any, limit: int = 60) -> str:
    """Collapse whitespace and truncate to ``limit`` characters on a safe boundary."""
    value = " ".join(str(text or "").split())
    if len(value) <= limit:
        return value
    return value[: max(1, limit - 1)].rstrip() + "…"


def _parse_config(raw: Sequence[str] | None) -> dict[str, Any]:
    """``--config crawl_depth=2 --config respect_robots=false`` -> dict."""
    config: dict[str, Any] = {}
    for item in raw or []:
        if "=" not in item:
            raise ValueError(f"--config expects key=value, got {item!r}")
        key, _, value = item.partition("=")
        key = key.strip()
        if not key:
            raise ValueError(f"--config expects a non-empty key in {item!r}")
        text = value.strip()
        lowered = text.lower()
        if lowered in {"true", "false"}:
            config[key] = lowered == "true"
        elif lowered in {"none", "null"}:
            config[key] = None
        else:
            try:
                config[key] = int(text)
            except ValueError:
                try:
                    config[key] = float(text)
                except ValueError:
                    config[key] = text
    return config


# --------------------------------------------------------------------------- #
# version
# --------------------------------------------------------------------------- #
def cmd_version(args: argparse.Namespace) -> int:
    from scanner.engine.config import APP_NAME, APP_VERSION, REPORT_DIR, STORAGE_DIR
    from reporting.generators.base import FORMAT_VERSION, SUPPORTED_FORMATS

    info = {
        "application": APP_NAME,
        "version": APP_VERSION,
        "python": sys.version.split()[0],
        "report_formats": list(SUPPORTED_FORMATS),
        "report_format_version": FORMAT_VERSION,
        "report_dir": str(REPORT_DIR),
        "storage_dir": str(STORAGE_DIR),
        "csv_strategy": "zip bundle: findings.csv + one CSV per data set + README.txt",
    }
    if args.json:
        _emit_json(info)
        return EXIT_OK

    from rich.text import Text

    console = _console()
    console.print(f"[bold]{APP_NAME}[/bold] [cyan]v{APP_VERSION}[/cyan]")
    console.print(f"python        {info['python']}")
    console.print(f"formats       {', '.join(info['report_formats'])}")
    for label, value in (
        ("report dir", info["report_dir"]),
        ("storage dir", info["storage_dir"]),
        ("csv strategy", info["csv_strategy"]),
    ):
        console.print(f"{label:<14}{value}", soft_wrap=True)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# tools
# --------------------------------------------------------------------------- #
FALLBACK_TOOLS: tuple[tuple[str, str], ...] = (
    ("subfinder", "subdomain enumeration"),
    ("httpx", "http probing"),
    ("katana", "crawling"),
    ("nmap", "port scanning"),
    ("amass", "subdomain enumeration"),
    ("assetfinder", "subdomain enumeration"),
    ("findomain", "subdomain enumeration"),
    ("hakrawler", "crawling"),
    ("gospider", "crawling"),
    ("gau", "archive urls"),
    ("waybackurls", "archive urls"),
    ("waymore", "archive urls"),
)


def _detect_tools() -> list[dict[str, Any]]:
    """Prefer the scanner's own inventory; degrade to ``shutil.which``."""
    try:
        from scanner.integrations import detect_tools

        inventory = detect_tools()
        if inventory:
            return [dict(entry, detector="scanner.integrations") for entry in inventory]
        logger.warning("detect_tools returned an empty inventory; falling back to shutil.which")
    except Exception as exc:  # pragma: no cover - integration module optional
        logger.warning("scanner.integrations.detect_tools unavailable: %s", exc)

    import shutil

    rows = []
    for name, purpose in FALLBACK_TOOLS:
        path = shutil.which(name)
        rows.append(
            {
                "name": name,
                "category": purpose,
                "available": bool(path),
                "path": path or "",
                "version": "",
                "notes": "" if path else f"{name} not found on PATH; {purpose} unavailable",
                "detector": "shutil.which",
            }
        )
    return rows


def cmd_tools(args: argparse.Namespace) -> int:
    rows = _detect_tools()
    available = sum(1 for row in rows if row.get("available"))
    payload = {
        "tools": rows,
        "available": available,
        "total": len(rows),
        "detector": rows[0]["detector"] if rows else "none",
    }
    if args.json:
        _emit_json(payload)
        return EXIT_OK

    from rich.table import Table

    console = _console()
    console.print(
        f"[bold]Integration inventory[/bold]  "
        f"[green]{available}[/green]/[bold]{len(rows)}[/bold] available "
        f"[dim](via {payload['detector']})[/dim]"
    )
    table = Table(box=None, pad_edge=False, show_edge=False)
    table.add_column("Tool", style="bold")
    table.add_column("Purpose")
    table.add_column("Status")
    table.add_column("Version")
    path_col = table.add_column("Path" if available == len(rows) else "Path / notes")
    # Space left for the fixed-width columns, so the Path column never has to
    # truncate a multi-byte character itself (rich would split it mid-glyph).
    path_width = max(24, min(72, SHORTEN_PATH_WIDTH))
    for row in rows:
        ok = bool(row.get("available"))
        table.add_row(
            str(row.get("name")),
            _shorten(row.get("category") or "-", 28),
            "[green]available[/green]" if ok else "[yellow]missing[/yellow]",
            str(row.get("version") or "-")[:28],
            _shorten(row.get("path") or row.get("notes") or "-", path_width),
        )
    console.print(table)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# init-db
# --------------------------------------------------------------------------- #
def cmd_init_db(args: argparse.Namespace) -> int:
    from backend.database.session import get_engine, init_db
    from scanner.engine.config import settings

    engine = init_db()
    tables = sorted(engine.dialect.get_table_names(engine.connect()))
    payload = {
        "database": str(get_engine().url),
        "tables": tables,
        "table_count": len(tables),
    }
    if args.json:
        _emit_json(payload)
        return EXIT_OK
    console = _console()
    console.print(f"[bold green]database ready[/bold green] {payload['database']}")
    console.print(f"tables ({payload['table_count']}): {', '.join(tables)}")
    console.print(f"[dim]settings.database_url = {settings.database_url}[/dim]")
    return EXIT_OK


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #
def _phase_line(event: dict[str, Any]):
    from rich.text import Text

    number = event.get("number")
    name = event.get("name") or event.get("phase") or ""
    status = str(event.get("status") or "running")
    duration = event.get("duration")
    findings = event.get("findings")
    prefix = f"[{number:>2}] " if isinstance(number, int) else "     "
    style = STATUS_STYLE.get(status, "white")
    suffix = ""
    if duration is not None:
        suffix += f"  {float(duration):.1f}s"
    if findings is not None:
        suffix += f"  {findings} finding(s)"
    return Text.assemble((prefix, "dim"), (name, "bold"), ("  ", ""), (status, style), (suffix, "dim"))


async def _run_scan(scan_id: str, timeout: float | None, quiet: bool) -> tuple[str, dict[str, Any]]:
    """Start the scan and stream its events until it finishes."""
    from backend.api.websocket.events import bus
    from backend.core.scan_manager import scan_manager

    queue = await bus.subscribe(scan_id)
    console = None if quiet else _console()

    async def _pump() -> None:
        while True:
            event = await queue.get()
            kind = event.get("event")
            if console is None:
                if kind in {"scan_finished", "scan_cancelled"}:
                    return
                continue
            if kind == "scan_started":
                console.print(f"[bold]scan started[/bold] {event.get('target')}")
            elif kind == "phase_started":
                console.print(_phase_line(event))
            elif kind == "phase_finished":
                line = _phase_line(event)
                console.print(line)
                message = (event.get("message") or "").strip()
                if message:
                    console.print(f"       [dim]{_shorten(message, 110)}[/dim]")
                for limitation in event.get("limitations") or []:
                    console.print(f"       [yellow]limitation:[/yellow] [dim]{_shorten(limitation, 100)}[/dim]")
            elif kind == "assets_update":
                assets = event.get("assets") or {}
                if assets:
                    console.print(
                        f"       [dim]assets: {assets.get('hosts', 0)} hosts, "
                        f"{assets.get('endpoints', 0)} endpoints, "
                        f"{assets.get('findings', 0)} findings[/dim]"
                    )
            elif kind == "scan_finished":
                console.print(f"[bold]scan finished[/bold] status={event.get('status')}")
                return

    pump = asyncio.create_task(_pump())
    try:
        await scan_manager.start(scan_id)
        await asyncio.wait_for(scan_manager.wait(scan_id), timeout=timeout)
    finally:
        # Give the pump a moment to drain the terminal event, then stop it.
        try:
            await asyncio.wait_for(pump, timeout=2.0)
        except (asyncio.TimeoutError, asyncio.CancelledError):
            pump.cancel()
            try:
                await pump
            except (asyncio.CancelledError, Exception):
                pass
        await bus.unsubscribe(scan_id, queue)

    db = _db()
    try:
        from backend.models.models import Finding, Scan

        scan = db.get(Scan, scan_id)
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for severity in db.query(Finding.severity).filter(Finding.scan_id == scan_id).all():
            key = (severity[0] or "informational").lower()
            counts[key if key in counts else "informational"] += 1
        summary = dict(scan.summary or {}) if scan else {}
        summary["severity_counts"] = counts
        return (scan.status if scan else "unknown"), summary
    finally:
        db.close()


def cmd_scan(args: argparse.Namespace) -> int:
    from backend.core.scan_manager import scan_manager

    try:
        config = _parse_config(args.config)
    except ValueError as exc:
        _err(str(exc))
        return EXIT_USAGE

    if args.timeout is not None and args.timeout <= 0:
        _err("--timeout must be a positive number of seconds")
        return EXIT_USAGE

    url = (args.url or "").strip()
    if not url:
        _err("--url is required")
        return EXIT_USAGE
    if not url.startswith(("http://", "https://")):
        _err(f"--url must start with http:// or https:// (got {url!r})")
        return EXIT_USAGE

    db = _db()
    try:
        try:
            scan = scan_manager.create_scan(
                db,
                url,
                label=args.label or "",
                authorization_confirmed=True,
                config=config,
                auto_start=False,
            )
            scan_id = scan.id
            target = scan.target_url
            root_domain = scan.root_domain
        except PermissionError as exc:
            _err(str(exc))
            return EXIT_FAILURE
        except Exception as exc:
            _err(f"could not create the scan: {exc}")
            return EXIT_FAILURE
        finally:
            db.close()

        if not args.json:
            _console().print(
                f"[bold]created scan[/bold] [cyan]{scan_id}[/cyan] for {target}"
                + (f" [dim]({len(config)} override(s))[/dim]" if config else "")
            )

        wait = True if args.wait is None else bool(args.wait)
        if not wait:
            payload = {"scan_id": scan_id, "status": "pending", "target": target,
                       "root_domain": root_domain, "wait": False}
            if args.json:
                _emit_json(payload)
            else:
                _console().print("[dim]not started; run `python cli.py scans` then start it[/dim]")
            return EXIT_OK

        try:
            status, summary = asyncio.run(_run_scan(scan_id, args.timeout, quiet=bool(args.json)))
        except asyncio.TimeoutError:
            _err(f"scan {scan_id} exceeded --timeout {args.timeout}s")
            if args.json:
                _emit_json({"scan_id": scan_id, "status": "timeout", "timeout": args.timeout})
            return EXIT_FAILURE
        except KeyboardInterrupt:  # pragma: no cover - interactive
            _err("interrupted")
            return EXIT_FAILURE

        counts = summary.get("severity_counts") or {sev: 0 for sev in SEVERITY_ORDER}
        payload = {
            "scan_id": scan_id,
            "target": target,
            "root_domain": root_domain,
            "status": status,
            "wait": True,
            "duration_seconds": summary.get("duration_seconds"),
            "findings": sum(counts.values()),
            "severity_counts": counts,
            "assets": {
                key: summary.get(key)
                for key in ("hosts", "subdomains", "endpoints", "js_files", "api_routes", "parameters")
                if summary.get(key) is not None
            },
            "limitations": summary.get("limitations") or {},
        }
        payload = _redacted(payload)
        if args.json:
            _emit_json(payload)
            return EXIT_OK if status in {"completed", "partial"} else EXIT_FAILURE

        console = _console()
        console.print()
        console.print(
            f"[bold]result[/bold] status={_status_text(status).plain}  "
            f"findings={payload['findings']}  "
            f"duration={(f'{payload['duration_seconds']:.1f}s' if payload['duration_seconds'] else '-')}"
        )
        from rich.table import Table

        table = Table(box=None, pad_edge=False, show_edge=False, title="findings by severity")
        table.add_column("Severity")
        table.add_column("Count", justify="right")
        for severity in SEVERITY_ORDER:
            table.add_row(_severity_badge(severity), str(counts.get(severity, 0)))
        console.print(table)
        if payload["assets"]:
            console.print(
                "[dim]assets: "
                + ", ".join(f"{key}={value}" for key, value in payload["assets"].items())
                + "[/dim]"
            )
        console.print(f"[dim]next: python cli.py report --scan-id {scan_id} --format html[/dim]")
        return EXIT_OK if status in {"completed", "partial"} else EXIT_FAILURE
    finally:
        try:
            asyncio.run(scan_manager.shutdown())
        except Exception:  # pragma: no cover - already closed loop
            pass


# --------------------------------------------------------------------------- #
# scans
# --------------------------------------------------------------------------- #
def cmd_scans(args: argparse.Namespace) -> int:
    from sqlalchemy import func, select

    from backend.models.models import Finding, Scan

    db = _db()
    try:
        stmt = select(Scan).order_by(Scan.created_at.desc())
        if args.status:
            stmt = stmt.where(Scan.status == args.status)
        limit = max(1, int(args.limit))
        scans = list(db.scalars(stmt.limit(limit)).all())
        total = db.scalar(select(func.count()).select_from(Scan)) or 0
        finding_counts: dict[str, int] = {}
        if scans:
            rows = db.execute(
                select(Finding.scan_id, func.count(Finding.id))
                .where(Finding.scan_id.in_([s.id for s in scans]))
                .group_by(Finding.scan_id)
            ).all()
            finding_counts = {scan_id: count for scan_id, count in rows}
    finally:
        db.close()

    items = _redacted(
        [
            {
                **scan.to_dict(),
                "findings_count": finding_counts.get(scan.id, 0),
            }
            for scan in scans
        ]
    )
    if args.json:
        _emit_json({"items": items, "total": total, "limit": limit,
                    "status_filter": args.status or None})
        return EXIT_OK

    from rich.table import Table

    console = _console()
    if not items:
        console.print("[yellow]no scans found[/yellow]")
        console.print("[dim]create one: python cli.py scan --url https://example.com[/dim]")
        return EXIT_OK

    table = Table(box=None, pad_edge=False, show_edge=False,
                  caption=f"{len(items)} of {total} scan(s)")
    table.add_column("Scan ID", style="cyan", no_wrap=True)
    table.add_column("Target", overflow="fold")
    table.add_column("Label", overflow="fold")
    table.add_column("Status")
    table.add_column("Findings", justify="right")
    table.add_column("Duration", justify="right")
    table.add_column("Created")
    for item in items:
        duration = item.get("duration_seconds")
        table.add_row(
            str(item["id"])[:8],
            _shorten(item["target_url"], 44),
            _shorten(item.get("label") or "-", 22),
            _status_text(item.get("status")),
            str(item["findings_count"]),
            f"{float(duration):.1f}s" if duration else "-",
            str(item.get("created_at") or "-")[:19].replace("T", " "),
        )
    console.print(table)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# show
# --------------------------------------------------------------------------- #
def cmd_show(args: argparse.Namespace) -> int:
    from sqlalchemy import func, select

    from backend.models.models import Endpoint, Finding, Host, Scan, ScanPhase

    db = _db()
    try:
        scan = db.get(Scan, args.scan_id)
        if scan is None:
            _err(f"unknown scan {args.scan_id!r}")
            return EXIT_FAILURE
        phases = list(
            db.scalars(
                select(ScanPhase).where(ScanPhase.scan_id == scan.id).order_by(ScanPhase.number)
            ).all()
        )
        counts = {sev: 0 for sev in SEVERITY_ORDER}
        for (severity,) in db.query(Finding.severity).filter(Finding.scan_id == scan.id).all():
            key = (severity or "informational").lower()
            counts[key if key in counts else "informational"] += 1
        hosts = db.scalar(
            select(func.count()).select_from(Host).where(Host.scan_id == scan.id)
        ) or 0
        endpoints = db.scalar(
            select(func.count()).select_from(Endpoint).where(Endpoint.scan_id == scan.id)
        ) or 0
        payload = {
            **scan.to_dict(),
            "phases": [p.to_dict() for p in phases],
            "counts": {
                "severity": counts,
                "findings": sum(counts.values()),
                "hosts": hosts,
                "endpoints": endpoints,
            },
        }
    finally:
        db.close()

    payload = _redacted(payload)
    if args.json:
        _emit_json(payload)
        return EXIT_OK

    from rich.table import Table

    console = _console()
    console.print(f"[bold]scan[/bold] [cyan]{payload['id']}[/cyan]")
    console.print(f"  target        {payload['target_url']}")
    console.print(f"  label         {payload.get('label') or '-'}")
    console.print(f"  root domain   {payload.get('root_domain') or '-'}")
    console.print(f"  status        {_status_text(payload.get('status')).plain}"
                  f"  progress {payload.get('progress')}%")
    console.print(f"  created       {payload.get('created_at') or '-'}")
    console.print(f"  started       {payload.get('started_at') or '-'}")
    console.print(f"  finished      {payload.get('finished_at') or '-'}")
    duration = payload.get("duration_seconds")
    console.print(f"  duration      {f'{float(duration):.2f}s' if duration else '-'}")
    if payload.get("error"):
        console.print(f"  [red]error[/red]         {payload['error']}")
    console.print(
        f"  assets        {payload['counts']['hosts']} host(s), "
        f"{payload['counts']['endpoints']} endpoint(s), "
        f"{payload['counts']['findings']} finding(s)"
    )
    severity_line = "  severities    " + "  ".join(
        f"{sev}:{payload['counts']['severity'][sev]}" for sev in SEVERITY_ORDER
    )
    console.print(severity_line)

    table = Table(box=None, pad_edge=False, show_edge=False, title="phases")
    table.add_column("#", justify="right", width=3, no_wrap=True)
    table.add_column("Phase", width=34, no_wrap=True)
    table.add_column("Status", width=20, no_wrap=True)
    table.add_column("Time", justify="right", width=7, no_wrap=True)
    table.add_column("Reqs", justify="right", width=6, no_wrap=True)
    table.add_column("Findings", justify="right", width=9, no_wrap=True)
    table.add_column("Message", overflow="ellipsis", no_wrap=True)
    for phase in payload["phases"]:
        duration = phase.get("duration_seconds")
        message = phase.get("message") or "-"
        if phase.get("limitations"):
            message += "  | limits: " + "; ".join(phase["limitations"])
        table.add_row(
            str(phase.get("number")),
            _shorten(phase.get("name"), 33),
            _status_text(phase.get("status")),
            f"{float(duration):.1f}s" if duration else "-",
            str(phase.get("requests_made") or 0),
            str(phase.get("findings_count") or 0),
            _shorten(message, 120),
        )
    console.print(table)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# findings
# --------------------------------------------------------------------------- #
def cmd_findings(args: argparse.Namespace) -> int:
    from sqlalchemy import select

    from backend.models.models import Finding, Scan

    db = _db()
    try:
        if db.get(Scan, args.scan_id) is None:
            _err(f"unknown scan {args.scan_id!r}")
            return EXIT_FAILURE
        stmt = select(Finding).where(Finding.scan_id == args.scan_id)
        if args.severity:
            wanted = args.severity.strip().lower()
            if wanted not in SEVERITY_ORDER:
                _err(f"--severity must be one of {', '.join(SEVERITY_ORDER)}")
                return EXIT_USAGE
            stmt = stmt.where(Finding.severity == wanted)
        if args.search:
            pattern = f"%{args.search.strip()}%"
            stmt = stmt.where(
                Finding.title.ilike(pattern)
                | Finding.description.ilike(pattern)
                | Finding.affected_url.ilike(pattern)
            )
        items = _redacted([f.to_dict() for f in db.scalars(stmt).all()])
    finally:
        db.close()

    rank = {name: index for index, name in enumerate(SEVERITY_ORDER)}
    items.sort(key=lambda f: (rank.get(f["severity"], 9), -float(f.get("confidence") or 0),
                              str(f.get("title") or "").lower()))
    counts = {sev: 0 for sev in SEVERITY_ORDER}
    for item in items:
        key = (item.get("severity") or "informational").lower()
        counts[key if key in counts else "informational"] += 1

    if args.json:
        _emit_json({"scan_id": args.scan_id, "items": items, "total": len(items),
                    "counts": counts, "severity_filter": args.severity or None})
        return EXIT_OK

    from rich.table import Table

    console = _console()
    if not items:
        console.print("[yellow]no findings[/yellow] for this scan"
                      + (f" at severity {args.severity}" if args.severity else ""))
        return EXIT_OK

    table = Table(box=None, pad_edge=False, show_edge=False,
                  caption=f"{len(items)} finding(s)  |  "
                          + "  ".join(f"{sev}:{counts[sev]}" for sev in SEVERITY_ORDER))
    table.add_column("#", justify="right")
    table.add_column("Severity")
    table.add_column("Conf.", justify="right")
    table.add_column("Title", overflow="fold")
    table.add_column("Category", overflow="fold")
    table.add_column("Where", overflow="fold")
    for index, item in enumerate(items, start=1):
        table.add_row(
            str(index),
            _severity_badge(item.get("severity")),
            f"{item.get('confidence_pct', 0)}%",
            _shorten(item.get("title"), 56),
            _shorten(item.get("category"), 22),
            _shorten(item.get("affected_url") or "-", 48),
        )
    console.print(table)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# report
# --------------------------------------------------------------------------- #
def cmd_report(args: argparse.Namespace) -> int:
    from backend.models.models import Scan
    from reporting.generators import SUPPORTED_FORMATS, ReportGenerator

    fmt = (args.format or "").strip().lower()
    if fmt not in SUPPORTED_FORMATS:
        _err(f"--format must be one of {', '.join(SUPPORTED_FORMATS)}")
        return EXIT_USAGE

    db = _db()
    try:
        if db.get(Scan, args.scan_id) is None:
            _err(f"unknown scan {args.scan_id!r}")
            return EXIT_FAILURE
        generator = ReportGenerator(db)
        try:
            report = generator.generate(args.scan_id, fmt)
        except KeyError:
            _err(f"unknown scan {args.scan_id!r}")
            return EXIT_FAILURE
        except ValueError as exc:
            _err(str(exc))
            return EXIT_USAGE
        except Exception as exc:
            logger.exception("report generation failed")
            _err(f"report generation failed: {exc}")
            return EXIT_FAILURE
        payload = {
            "report_id": report.id,
            "scan_id": args.scan_id,
            "format": report.format,
            "filename": report.filename,
            "path": report.path,
            "size_bytes": report.size_bytes,
            "created_at": report.to_dict()["created_at"],
        }
    finally:
        db.close()

    if args.json:
        _emit_json(payload)
    else:
        from rich.text import Text

        console = _console()
        console.print(
            f"[bold green]report written[/bold green] {payload['format']}  "
            f"{_human_bytes(payload['size_bytes'])}"
        )
        console.print(f"  path      {payload['path']}", soft_wrap=True)
        console.print(f"  filename  {payload['filename']}", soft_wrap=True)
        if fmt == "csv":
            console.print(
                "  [dim]csv bundle: findings.csv (primary) + endpoints.csv, hosts.csv, "
                "subdomains.csv, technologies.csv, assets.csv, dns.csv, phases.csv and "
                "README.txt inside the .csv.zip archive[/dim]"
            )

    if args.open:
        path = Path(payload["path"])
        try:
            webbrowser.open(path.resolve().as_uri())
        except Exception as exc:  # pragma: no cover - headless environments
            logger.warning("could not open %s: %s", path, exc)
            if not args.json:
                _err(f"could not open the report automatically ({exc}); path above")
    return EXIT_OK


# --------------------------------------------------------------------------- #
# serve
# --------------------------------------------------------------------------- #
def cmd_serve(args: argparse.Namespace) -> int:
    host = args.host
    port = int(args.port)
    reload = bool(args.reload)
    payload = {"host": host, "port": port, "reload": reload}

    try:
        import main as app_main  # T7-owned entrypoint

        runner = getattr(app_main, "run_server", None)
    except Exception:
        app_main = None  # type: ignore[assignment]
        runner = None

    if callable(runner):
        payload["entrypoint"] = "main.run_server"
        if not args.json:
            _console().print(f"[bold]serving[/bold] via main.run_server on http://{host}:{port}")
        try:
            runner(host=host, port=port, reload=reload)
        except TypeError:  # pragma: no cover - alternative signature
            runner()
        return EXIT_OK

    try:
        import uvicorn
    except Exception as exc:
        _err(f"uvicorn is not installed ({exc}); install requirements.txt")
        return EXIT_FAILURE

    payload["entrypoint"] = "uvicorn"
    if app_main is not None and hasattr(app_main, "app"):
        target = "main:app"
    else:
        target = "main:app"
        logger.info("main.py not importable yet; uvicorn will import main:app at runtime")
    if not args.json:
        _console().print(
            f"[bold]serving[/bold] {target} on http://{host}:{port} "
            f"[dim](reload={'on' if reload else 'off'})[/dim]"
        )
    try:
        uvicorn.run(target, host=host, port=port, reload=reload)
    except KeyboardInterrupt:  # pragma: no cover - interactive
        return EXIT_OK
    except Exception as exc:
        _err(f"server failed to start: {exc}")
        return EXIT_FAILURE
    if args.json:
        _emit_json(payload)
    return EXIT_OK


# --------------------------------------------------------------------------- #
# parser
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    from scanner.engine.config import APP_VERSION

    parser = argparse.ArgumentParser(
        prog="nexus",
        description="Nexus Security Scanner - external attack surface and disclosure assessment.",
        epilog="Exit codes: 0 success, 1 scan/command failure, 2 usage error.",
    )
    parser.add_argument("--version", action="version", version=f"Nexus Security Scanner {APP_VERSION}")
    parser.add_argument("-v", "--verbose", action="store_true", help="debug logging")
    sub = parser.add_subparsers(dest="command", metavar="<command>")

    p = sub.add_parser("version", help="show application and environment versions")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_version)

    p = sub.add_parser("tools", help="integration availability table")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_tools)

    p = sub.add_parser("scan", help="create and run a scan")
    p.add_argument("--url", required=True, help="target URL (http:// or https://)")
    p.add_argument("--label", default="", help="human-readable label for the scan")
    p.add_argument("--wait", dest="wait", action="store_true", default=True,
                   help="wait for completion (default)")
    p.add_argument("--no-wait", dest="wait", action="store_false",
                   help="create the scan without running it")
    p.add_argument("--timeout", type=float, default=900.0,
                   help="seconds to wait for completion (default 900)")
    p.add_argument("--config", action="append", metavar="KEY=VALUE",
                   help="per-scan setting override (repeatable)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_scan)

    p = sub.add_parser("scans", help="list scans")
    p.add_argument("--status", default="", help="filter by status")
    p.add_argument("--limit", type=int, default=20, help="max rows (default 20)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_scans)

    p = sub.add_parser("show", help="scan details and phase statuses")
    p.add_argument("--scan-id", required=True, help="scan id")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("findings", help="list findings for a scan")
    p.add_argument("--scan-id", required=True, help="scan id")
    p.add_argument("--severity", default="", help="critical|high|medium|low|informational")
    p.add_argument("--search", default="", help="substring filter on title/description/url")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_findings)

    p = sub.add_parser("report", help="generate a report (html|pdf|json|csv)")
    p.add_argument("--scan-id", required=True, help="scan id")
    p.add_argument("--format", required=True, default="html",
                   choices=["html", "pdf", "json", "csv"], help="output format")
    p.add_argument("--open", action="store_true", help="open the file when done")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_report)

    p = sub.add_parser("serve", help="run the HTTP API and dashboard")
    p.add_argument("--host", default="0.0.0.0", help="bind address (default 0.0.0.0)")
    p.add_argument("--port", type=int, default=8000, help="port (default 8000)")
    p.add_argument("--reload", action="store_true", help="auto-reload on code changes")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_serve)

    p = sub.add_parser("init-db", help="create tables and apply migrations")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_init_db)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not getattr(args, "command", None):
        parser.print_help()
        return EXIT_OK

    try:
        _bootstrap(verbose=bool(getattr(args, "verbose", False)))
    except Exception as exc:
        _err(f"startup failed: {exc}")
        return EXIT_FAILURE

    try:
        return int(args.func(args))
    except KeyboardInterrupt:  # pragma: no cover - interactive
        _err("interrupted")
        return EXIT_FAILURE
    except SystemExit:
        raise
    except Exception as exc:
        logger.exception("command %s failed", args.command)
        _err(f"{args.command} failed: {exc}")
        return EXIT_FAILURE


if __name__ == "__main__":
    sys.exit(main())
