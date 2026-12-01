"""Subprocess wrappers for optional external security tooling.

Every external binary Nexus knows about (subfinder, httpx, katana, nmap, ...) is
optional: the scanner must degrade gracefully instead of failing when a tool is
missing.  This module therefore provides

* :func:`which` - resolve a binary on ``PATH`` (or an absolute override),
* :func:`run_tool` - bounded async subprocess execution with kill-on-timeout,
* :func:`detect_tools` - availability + best-effort version inventory,
* thin, typed helpers used by the phases (``subfinder_domains``, ``httpx_probe``).

Nothing in here raises for a missing tool or a failing probe; failures are
reported through return values so callers can record an honest *limitation*.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import re
import shutil
import subprocess
from dataclasses import dataclass
from typing import Any, Iterable, Sequence

from scanner.engine.config import Settings

logger = logging.getLogger(__name__)

#: Exit code reported by :func:`run_tool` when the subprocess had to be killed.
TIMEOUT_EXIT_CODE = 124
#: Hard cap on captured stdout/stderr so a chatty tool cannot exhaust memory.
MAX_OUTPUT_BYTES = 4_000_000
#: Version probing never blocks for longer than this.
VERSION_PROBE_TIMEOUT = 3.0

_VERSION_RE = re.compile(r"(\d+\.\d+(?:\.\d+)?(?:[-+~][0-9A-Za-z.\-]+)?)")


@dataclass(frozen=True)
class ToolSpec:
    """Static description of one optional integration."""

    name: str
    category: str
    setting_field: str
    purpose: str
    version_args: tuple[tuple[str, ...], ...] = (("-version",), ("--version",), ("-h",))


TOOL_SPECS: tuple[ToolSpec, ...] = (
    ToolSpec("subfinder", "subdomain_enumeration", "subfinder_path",
             "Passive subdomain enumeration", (("-version",), ("-h",))),
    ToolSpec("httpx", "probing", "httpx_path",
             "HTTP probing (status/title/tech cross-check)", (("-version",), ("-h",))),
    ToolSpec("katana", "crawling", "katana_path",
             "Web crawler for endpoint discovery", (("-version",), ("-h",))),
    ToolSpec("nmap", "port_scanning", "nmap_path",
             "Port and service discovery", (("--version",),)),
    ToolSpec("amass", "subdomain_enumeration", "amass_path",
             "OWASP Amass passive enumeration", (("-version",), ("-h",))),
    ToolSpec("assetfinder", "subdomain_enumeration", "assetfinder_path",
             "Related-domain discovery", (("-h",),)),
    ToolSpec("findomain", "subdomain_enumeration", "findomain_path",
             "Subdomain enumeration aggregator", (("--version",), ("-h",))),
    ToolSpec("hakrawler", "crawling", "hakrawler_path",
             "Fast web endpoint crawler", (("-h",),)),
    ToolSpec("gospider", "crawling", "gospider_path",
             "Web spider / endpoint collector", (("-h",), ("--version",))),
    ToolSpec("gau", "url_archives", "gau_path",
             "Fetch known URLs (AlienVault/Wayback/Common Crawl)", (("--version",), ("-h",))),
    ToolSpec("waybackurls", "url_archives", "waybackurls_path",
             "Wayback Machine URL collection", (("-h",),)),
    ToolSpec("waymore", "url_archives", "waymore_path",
             "Extended archive URL collection", (("--version",), ("-h",))),
)

TOOL_SPEC_BY_NAME: dict[str, ToolSpec] = {spec.name: spec for spec in TOOL_SPECS}


# --------------------------------------------------------------------------- #
# Binary resolution
# --------------------------------------------------------------------------- #


def which(name: str | None) -> str | None:
    """Resolve ``name`` to an executable path (``None`` when unavailable).

    Accepts a bare name (looked up on ``PATH``), an absolute path, a path
    relative to the working directory, or ``~/``-relative paths.
    """
    if not name:
        return None
    candidate = str(name).strip()
    if not candidate:
        return None
    expanded = os.path.expanduser(candidate)
    if os.sep in expanded or (os.altsep and os.altsep in expanded):
        if os.path.isfile(expanded) and os.access(expanded, os.X_OK):
            return expanded
        resolved = shutil.which(expanded)
        return resolved or None
    return shutil.which(expanded)


def tool_path(name: str, settings: Settings | None = None) -> str | None:
    """Resolve a tool by canonical name, honouring its configured override."""
    if settings is not None:
        spec = TOOL_SPEC_BY_NAME.get(name)
        if spec is not None:
            configured = getattr(settings, spec.setting_field, "") or name
            resolved = which(configured)
            if resolved:
                return resolved
    return which(name)


def tool_available(name: str, settings: Settings | None = None) -> bool:
    """True when the named tool can be executed."""
    return tool_path(name, settings) is not None


# --------------------------------------------------------------------------- #
# Execution
# --------------------------------------------------------------------------- #


async def run_tool(
    cmd: Sequence[str],
    timeout: float,
    stdin_data: str | None = None,
) -> tuple[int, str, str]:
    """Run ``cmd`` asynchronously and return ``(exit_code, stdout, stderr)``.

    The child is killed (and reaped) when ``timeout`` elapses; the returned exit
    code is then :data:`TIMEOUT_EXIT_CODE`.  Missing binaries yield exit code
    ``127`` with the OS error in stderr - this function never raises.
    """
    if not cmd:
        return 127, "", "empty command"
    argv = [str(part) for part in cmd]
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv,
            stdin=asyncio.subprocess.PIPE if stdin_data is not None else asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
    except (FileNotFoundError, NotADirectoryError, PermissionError, OSError) as exc:
        logger.debug("run_tool: cannot start %s: %s", argv[0], exc)
        return 127, "", f"{type(exc).__name__}: {exc}"

    payload = None
    if stdin_data is not None:
        payload = stdin_data.encode("utf-8", "replace")

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(payload), timeout=max(0.5, timeout))
    except (asyncio.TimeoutError, TimeoutError):
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(proc.wait(), timeout=5)
        logger.debug("run_tool: %s timed out after %ss", argv[0], timeout)
        return TIMEOUT_EXIT_CODE, "", f"timeout after {timeout}s"
    except asyncio.CancelledError:
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        raise
    except Exception as exc:  # pragma: no cover - defensive
        with contextlib.suppress(ProcessLookupError):
            proc.kill()
        logger.debug("run_tool: %s failed: %s", argv[0], exc)
        return 1, "", f"{type(exc).__name__}: {exc}"

    return (
        proc.returncode if proc.returncode is not None else 0,
        _decode(stdout),
        _decode(stderr),
    )


def _decode(raw: bytes | None) -> str:
    if not raw:
        return ""
    return raw[:MAX_OUTPUT_BYTES].decode("utf-8", "replace")


def _first_line(text: str, limit: int = 160) -> str:
    for line in (text or "").splitlines():
        line = line.strip()
        if line:
            return line[:limit]
    return ""


def _probe_version(path: str, spec: ToolSpec) -> str:
    """Best-effort ``<tool> --version`` probe.  Never raises."""
    for args in spec.version_args:
        try:
            completed = subprocess.run(  # noqa: S603 - fixed argv, no shell
                [path, *args],
                capture_output=True,
                text=True,
                timeout=VERSION_PROBE_TIMEOUT,
                check=False,
            )
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug("version probe failed for %s: %s", path, exc)
            continue
        blob = f"{completed.stdout or ''}\n{completed.stderr or ''}".strip()
        if not blob:
            continue
        line = _first_line(blob)
        match = _VERSION_RE.search(line) or _VERSION_RE.search(blob)
        if match:
            return match.group(1)
        if line and len(line) <= 80:
            return line
    return ""


def detect_tools(settings: Settings | None = None) -> list[dict[str, Any]]:
    """Inventory every optional tool: availability, path, version and notes.

    Returns one dict per tool with the stable keys
    ``{name, category, available, path, version, notes}``.  Never raises.
    """
    settings = settings if settings is not None else Settings()
    inventory: list[dict[str, Any]] = []
    for spec in TOOL_SPECS:
        configured = getattr(settings, spec.setting_field, "") or spec.name
        path = which(configured) or which(spec.name)
        entry: dict[str, Any] = {
            "name": spec.name,
            "category": spec.category,
            "available": bool(path),
            "path": path or "",
            "version": "",
            "notes": "",
        }
        if path:
            entry["version"] = _probe_version(path, spec)
            if not entry["version"]:
                entry["notes"] = "executable found but version probe produced no output"
            elif not entry["version"][:1].isdigit():
                entry["notes"] = f"unparsed version output: {entry['version'][:60]}"
        else:
            entry["notes"] = (
                f"{spec.name} not found (settings.{spec.setting_field}={configured!r}); "
                f"{spec.purpose} unavailable"
            )
        inventory.append(entry)
    return inventory


async def detect_tools_async(settings: Settings | None = None) -> list[dict[str, Any]]:
    """Async wrapper around :func:`detect_tools` (version probes run in a thread)."""
    return await asyncio.to_thread(detect_tools, settings)


# --------------------------------------------------------------------------- #
# Domain enumeration helpers
# --------------------------------------------------------------------------- #

_SAFE_HOST_RE = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9_-]{1,63}(?<!-)(?:\.(?!-)[a-z0-9_-]{1,63}(?<!-))+$")


def _clean_domain_lines(raw: str, domain: str) -> list[str]:
    """Parse newline-delimited host output, keeping ``domain`` and children."""
    domain = (domain or "").strip().lower().strip(".")
    if not domain:
        return []
    found: list[str] = []
    seen: set[str] = set()
    for line in (raw or "").splitlines():
        value = line.strip().lower().strip(".")
        if not value or " " in value:
            continue
        value = value.removeprefix("*.")
        if value != domain and not value.endswith("." + domain):
            continue
        if not _SAFE_HOST_RE.match(value):
            continue
        if value in seen:
            continue
        seen.add(value)
        found.append(value)
    return found


#: Per-tool command templates for passive subdomain enumeration.
def _enum_command(tool: str, path: str, domain: str) -> list[str] | None:
    if tool == "subfinder":
        return [path, "-d", domain, "-silent", "-timeout", "10"]
    if tool == "assetfinder":
        return [path, "--subs-only", domain]
    if tool == "findomain":
        return [path, "-t", domain, "-q"]
    if tool == "amass":
        return [path, "enum", "-passive", "-d", domain, "-timeout", "2", "-silent"]
    return None


async def enumerate_with_binary(
    tool: str,
    domain: str,
    settings: Settings | None = None,
    timeout: float = 45.0,
) -> list[str] | None:
    """Run one enumeration binary.

    Returns the discovered hosts, or ``None`` when the tool is unavailable /
    errored (callers turn that into a limitation).
    """
    settings = settings if settings is not None else Settings()
    path = tool_path(tool, settings)
    if not path:
        logger.debug("enumerate_with_binary: %s unavailable", tool)
        return None
    cmd = _enum_command(tool, path, domain)
    if cmd is None:
        return None
    code, out, err = await run_tool(cmd, timeout=timeout)
    if code == TIMEOUT_EXIT_CODE:
        logger.info("%s timed out after %ss", tool, timeout)
        return None
    if code != 0 and not out.strip():
        logger.info("%s exited %s: %s", tool, code, _first_line(err))
        return None
    return _clean_domain_lines(out, domain)


async def subfinder_domains(
    domain: str, settings: Settings | None = None, timeout: float = 45.0
) -> list[str] | None:
    """Passive subdomains via ``subfinder`` (``None`` when unavailable)."""
    return await enumerate_with_binary("subfinder", domain, settings, timeout)


async def assetfinder_domains(
    domain: str, settings: Settings | None = None, timeout: float = 45.0
) -> list[str] | None:
    return await enumerate_with_binary("assetfinder", domain, settings, timeout)


async def findomain_domains(
    domain: str, settings: Settings | None = None, timeout: float = 60.0
) -> list[str] | None:
    return await enumerate_with_binary("findomain", domain, settings, timeout)


async def amass_domains(
    domain: str, settings: Settings | None = None, timeout: float = 90.0
) -> list[str] | None:
    return await enumerate_with_binary("amass", domain, settings, timeout)


# --------------------------------------------------------------------------- #
# HTTP probing
# --------------------------------------------------------------------------- #


def parse_httpx_jsonl(raw: str) -> list[dict[str, Any]]:
    """Parse ProjectDiscovery ``httpx -json`` output into normalised dicts."""
    results: list[dict[str, Any]] = []
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            logger.debug("httpx: skipping malformed json line: %s", line[:120])
            continue
        if not isinstance(payload, dict):
            continue
        tech = payload.get("tech") or []
        if isinstance(tech, str):
            tech = [tech]
        results.append(
            {
                "url": str(payload.get("url") or payload.get("input") or ""),
                "host": str(payload.get("host") or ""),
                "status_code": payload.get("status_code") or payload.get("status-code"),
                "title": str(payload.get("title") or ""),
                "webserver": str(payload.get("webserver") or ""),
                "technologies": [str(t) for t in tech if t][:20],
                "content_type": str(payload.get("content_type") or payload.get("content-type") or ""),
                "scheme": str(payload.get("scheme") or ""),
            }
        )
    return results


async def httpx_probe(
    urls: Iterable[str],
    settings: Settings | None = None,
    timeout: float = 60.0,
) -> list[dict[str, Any]]:
    """Cross-check host status/title/tech with the ``httpx`` binary.

    Returns ``[]`` when httpx is unavailable so callers can simply continue.
    """
    targets = [u for u in dict.fromkeys(urls) if u][:250]
    if not targets:
        return []
    settings = settings if settings is not None else Settings()
    path = tool_path("httpx", settings)
    if not path:
        logger.debug("httpx_probe: httpx unavailable")
        return []
    per_request = max(2, min(10, int(settings.request_timeout or 10)))
    cmd = [
        path,
        "-silent",
        "-json",
        "-no-color",
        "-timeout",
        str(per_request),
        "-retries",
        "1",
    ]
    code, out, err = await run_tool(cmd, timeout=timeout, stdin_data="\n".join(targets))
    if not out.strip():
        logger.info("httpx probe produced no output (exit %s): %s", code, _first_line(err))
        return []
    return parse_httpx_jsonl(out)


__all__ = [
    "MAX_OUTPUT_BYTES",
    "TIMEOUT_EXIT_CODE",
    "TOOL_SPECS",
    "TOOL_SPEC_BY_NAME",
    "ToolSpec",
    "amass_domains",
    "assetfinder_domains",
    "detect_tools",
    "detect_tools_async",
    "enumerate_with_binary",
    "findomain_domains",
    "httpx_probe",
    "parse_httpx_jsonl",
    "run_tool",
    "subfinder_domains",
    "tool_available",
    "tool_path",
    "which",
]
