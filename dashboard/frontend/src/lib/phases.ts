/**
 * Static phase catalogue used to render pending phases before the API reports
 * them. Mirrors scanner/engine/registry.py; the API (/api/phases) is the source
 * of truth at runtime and overrides every entry here when available.
 */

import type { PhaseMeta } from "./api";

export const PHASE_CATALOGUE: PhaseMeta[] = [
  {
    number: 1,
    key: "attack_surface",
    name: "Attack Surface Enumeration",
    description: "Subdomains, DNS, live hosts, technologies, admin/staging/API surfaces",
  },
  {
    number: 2,
    key: "endpoint_discovery",
    name: "Endpoint Discovery",
    description: "Recursive crawl, robots/sitemap, API/GraphQL/OpenAPI routes, parameters",
  },
  {
    number: 3,
    key: "javascript_analysis",
    name: "Deep JavaScript Analysis",
    description: "JS discovery, route/param/endpoint extraction, config & secret hints",
  },
  {
    number: 4,
    key: "sensitive_information",
    name: "Sensitive Information Discovery",
    description: "Signature-based secret and sensitive-data detection with redaction",
  },
  {
    number: 5,
    key: "disclosure_locations",
    name: "Common Disclosure Locations",
    description: "Bounded probing of .env, VCS, backups, CI/CD, docs and debug paths",
  },
  {
    number: 6,
    key: "error_disclosure",
    name: "Error-Based Information Disclosure",
    description: "Safe malformed-input probes for stack traces, SQL/ORM paths, debug output",
  },
  {
    number: 7,
    key: "auth_disclosure",
    name: "Authentication & Authorization Disclosure",
    description: "Anonymous user data, JWT claims, cookies, role/tenant identifiers",
  },
  {
    number: 8,
    key: "header_disclosure",
    name: "HTTP Header & Metadata Disclosure",
    description: "Server/tech banners, debug headers, CORS, CSP, cache and ID headers",
  },
  {
    number: 9,
    key: "cloud_storage",
    name: "Cloud & Storage Disclosure",
    description: "S3/Blob/GCS/Firebase/Supabase references and bounded access checks",
  },
  {
    number: 10,
    key: "osint",
    name: "GitHub & OSINT Disclosure",
    description: "Public code/registry/archive OSINT for the authorised organisation",
  },
  {
    number: 11,
    key: "validation",
    name: "Validation & Reporting",
    description: "Evidence-backed re-validation, confidence and severity calibration",
  },
];

export const PHASE_KEYS = PHASE_CATALOGUE.map((phase) => phase.key);

export function phaseByKey(key: string | null | undefined): PhaseMeta | undefined {
  if (!key) return undefined;
  return PHASE_CATALOGUE.find((phase) => phase.key === key);
}

export function phaseByNumber(number: number | null | undefined): PhaseMeta | undefined {
  if (number === null || number === undefined) return undefined;
  return PHASE_CATALOGUE.find((phase) => phase.number === number);
}
