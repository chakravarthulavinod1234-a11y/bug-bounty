"""Canonical phase registry.

Order, keys and class names are fixed here.  Each phase lives in
``scanner/phases/phaseNN_<key>/phase.py`` and exports class ``PhaseNN<Title>``.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Type

from scanner.engine.base import BasePhase


@dataclass(frozen=True)
class PhaseSpec:
    number: int
    key: str
    name: str
    module: str
    class_name: str
    description: str


PHASE_SPECS: tuple[PhaseSpec, ...] = (
    PhaseSpec(1, "attack_surface", "Attack Surface Enumeration",
              "scanner.phases.phase01_attack_surface.phase", "Phase01AttackSurface",
              "Subdomains, DNS, live hosts, technologies, admin/staging/API surfaces"),
    PhaseSpec(2, "endpoint_discovery", "Endpoint Discovery",
              "scanner.phases.phase02_endpoint_discovery.phase", "Phase02EndpointDiscovery",
              "Recursive crawl, robots/sitemap, API/GraphQL/OpenAPI routes, parameters"),
    PhaseSpec(3, "javascript_analysis", "Deep JavaScript Analysis",
              "scanner.phases.phase03_javascript_analysis.phase", "Phase03JavascriptAnalysis",
              "JS discovery, route/param/endpoint extraction, config & secret hints"),
    PhaseSpec(4, "sensitive_information", "Sensitive Information Discovery",
              "scanner.phases.phase04_sensitive_information.phase", "Phase04SensitiveInformation",
              "Signature-based secret and sensitive-data detection with redaction"),
    PhaseSpec(5, "disclosure_locations", "Common Disclosure Locations",
              "scanner.phases.phase05_disclosure_locations.phase", "Phase05DisclosureLocations",
              "Bounded probing of .env, VCS, backups, CI/CD, docs and debug paths"),
    PhaseSpec(6, "error_disclosure", "Error-Based Information Disclosure",
              "scanner.phases.phase06_error_disclosure.phase", "Phase06ErrorDisclosure",
              "Safe malformed-input probes for stack traces, SQL/ORM paths, debug output"),
    PhaseSpec(7, "auth_disclosure", "Authentication & Authorization Disclosure",
              "scanner.phases.phase07_auth_disclosure.phase", "Phase07AuthDisclosure",
              "Anonymous user data, JWT claims, cookies, role/tenant identifiers"),
    PhaseSpec(8, "header_disclosure", "HTTP Header & Metadata Disclosure",
              "scanner.phases.phase08_header_disclosure.phase", "Phase08HeaderDisclosure",
              "Server/tech banners, debug headers, CORS, CSP, cache and ID headers"),
    PhaseSpec(9, "cloud_storage", "Cloud & Storage Disclosure",
              "scanner.phases.phase09_cloud_storage.phase", "Phase09CloudStorage",
              "S3/Blob/GCS/Firebase/Supabase references and bounded access checks"),
    PhaseSpec(10, "osint", "GitHub & OSINT Disclosure",
              "scanner.phases.phase10_osint.phase", "Phase10Osint",
              "Public code/registry/archive OSINT for the authorised organisation"),
    PhaseSpec(11, "validation", "Validation & Reporting",
              "scanner.phases.phase11_validation.phase", "Phase11Validation",
              "Evidence-backed re-validation, confidence and severity calibration"),
)


def load_phase_classes() -> list[Type[BasePhase]]:
    """Import and instantiate phase classes in canonical order."""
    import importlib

    classes: list[Type[BasePhase]] = []
    for spec in PHASE_SPECS:
        module = importlib.import_module(spec.module)
        cls = getattr(module, spec.class_name)
        if not issubclass(cls, BasePhase):
            raise TypeError(f"{spec.class_name} must subclass BasePhase")
        classes.append(cls)
    return classes


def phase_metadata() -> list[dict]:
    return [
        {"number": s.number, "key": s.key, "name": s.name, "description": s.description}
        for s in PHASE_SPECS
    ]
