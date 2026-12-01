"""Report generators.

Public interface (fixed by ``CONTRACTS.md`` §9 and imported by the API)::

    from reporting.generators import ReportGenerator

    gen = ReportGenerator(db)
    report = gen.generate(scan_id, "pdf")   # -> backend.models.models.Report
    context = gen.build_context(scan_id)    # -> dict for templates/tests
"""

from __future__ import annotations

from reporting.generators.base import (
    FORMAT_VERSION,
    SUPPORTED_FORMATS,
    ReportGenerator,
    build_filename,
    mask_value,
    scrub_obj,
    scrub_text,
)

__all__ = [
    "FORMAT_VERSION",
    "SUPPORTED_FORMATS",
    "ReportGenerator",
    "build_filename",
    "mask_value",
    "scrub_obj",
    "scrub_text",
]
