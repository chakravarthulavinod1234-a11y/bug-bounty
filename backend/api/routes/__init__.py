"""Route package: one module per resource area of CONTRACTS section 6."""

from __future__ import annotations

from backend.api.routes import (
    assets,
    dashboard,
    deps,
    findings,
    health,
    reports,
    scans,
    scope,
    settings as settings_routes,
    tools,
)

#: Router modules mounted by ``backend.api.app.create_app`` in this order.
ROUTER_MODULES = (
    health,
    scans,
    assets,
    findings,
    dashboard,
    settings_routes,
    tools,
    reports,
    scope,
)

__all__ = [
    "ROUTER_MODULES",
    "assets",
    "dashboard",
    "deps",
    "findings",
    "health",
    "reports",
    "scans",
    "scope",
    "settings_routes",
    "tools",
]
