"""Reusable wrappers around optional external command-line tooling.

Usage::

    from scanner.integrations import detect_tools, run_tool, which

    inventory = detect_tools(settings)          # [{name, category, available, ...}]
    path = which("subfinder")                   # str | None
    code, out, err = await run_tool([path, "-d", "example.com"], timeout=30)

The package never raises because a tool is missing - every helper degrades to a
``None``/empty result plus a log line so phases can record an honest limitation.
"""

from __future__ import annotations

from scanner.integrations.external import (
    MAX_OUTPUT_BYTES,
    TIMEOUT_EXIT_CODE,
    TOOL_SPECS,
    TOOL_SPEC_BY_NAME,
    ToolSpec,
    amass_domains,
    assetfinder_domains,
    detect_tools,
    detect_tools_async,
    enumerate_with_binary,
    findomain_domains,
    httpx_probe,
    parse_httpx_jsonl,
    run_tool,
    subfinder_domains,
    tool_available,
    tool_path,
    which,
)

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
