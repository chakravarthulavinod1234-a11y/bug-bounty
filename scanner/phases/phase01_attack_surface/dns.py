"""DNS resolution helpers used by the attack-surface phase.

Resolution runs inside ``asyncio.to_thread`` with a short lifetime so a slow or
broken resolver can never stall the scan loop.  Every function degrades to an
empty result plus an explanatory message instead of raising.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
from dataclasses import dataclass
from typing import Iterable

logger = logging.getLogger(__name__)

#: Record types collected for the root domain, in reporting order.
RECORD_TYPES: tuple[str, ...] = ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA")

#: Never let a single DNS lookup block the phase for longer than this.
MAX_LOOKUP_TIMEOUT = 5.0


@dataclass(frozen=True)
class DnsAnswer:
    """One resolved record."""

    rtype: str
    value: str
    ttl: int | None = None


def is_ip_literal(value: str | None) -> bool:
    """True when ``value`` is a bare IPv4/IPv6 address (no DNS needed)."""
    if not value:
        return False
    try:
        ipaddress.ip_address(str(value).strip())
        return True
    except ValueError:
        return False


def _rdata_text(rtype: str, rdata: object) -> str:
    """Best-effort textual form of a dnspython rdata object."""
    if rtype == "TXT":
        strings = getattr(rdata, "strings", None)
        if strings:
            try:
                return b"".join(strings).decode("utf-8", "replace")
            except Exception:  # pragma: no cover - defensive
                return str(rdata)
    text = getattr(rdata, "to_text", None)
    if callable(text):
        try:
            value = str(text()).strip()
        except Exception:  # pragma: no cover - defensive
            value = str(rdata)
    else:  # pragma: no cover - defensive
        value = str(rdata)
    if rtype in {"CNAME", "NS"}:
        value = value.rstrip(".")
    return value


def _resolve_sync(name: str, timeout: float) -> tuple[list[DnsAnswer], str | None]:
    """Blocking multi-type lookup; returns ``(answers, error_message)``."""
    try:
        import dns.exception
        import dns.resolver
    except ImportError:  # pragma: no cover - dnspython is a hard requirement
        return [], "dnspython is not installed; DNS records were not resolved"

    try:
        resolver = dns.resolver.Resolver(configure=True)
    except Exception as exc:  # pragma: no cover - environment dependent
        return [], f"DNS resolver could not be initialised ({type(exc).__name__})"
    resolver.lifetime = max(0.5, float(timeout))
    resolver.timeout = max(0.5, float(timeout))

    answers: list[DnsAnswer] = []
    problems: list[str] = []
    nxdomain = False
    for rtype in RECORD_TYPES:
        try:
            answer = resolver.resolve(
                name, rtype, raise_on_no_answer=False, lifetime=max(0.5, float(timeout))
            )
        except dns.resolver.NXDOMAIN:
            nxdomain = True
            break
        except dns.exception.DNSException as exc:
            problems.append(f"{rtype}:{type(exc).__name__}")
            continue
        except Exception as exc:  # pragma: no cover - defensive
            problems.append(f"{rtype}:{type(exc).__name__}")
            continue
        rrset = getattr(answer, "rrset", None)
        if rrset is None:
            continue
        ttl = getattr(rrset, "ttl", None)
        try:
            ttl_value = int(ttl) if ttl is not None else None
        except (TypeError, ValueError):
            ttl_value = None
        for rdata in rrset:
            value = _rdata_text(rtype, rdata)
            if value:
                answers.append(DnsAnswer(rtype=rtype, value=value, ttl=ttl_value))

    if answers:
        return answers, None
    if nxdomain:
        return [], f"domain {name} returned NXDOMAIN"
    if problems:
        return [], f"DNS lookups for {name} failed ({', '.join(problems[:4])})"
    return [], None


async def resolve_records(
    name: str, timeout: float = MAX_LOOKUP_TIMEOUT
) -> tuple[list[DnsAnswer], str | None]:
    """Resolve all :data:`RECORD_TYPES` for ``name`` without blocking the loop."""
    name = (name or "").strip().strip(".")
    if not name:
        return [], "empty DNS name"
    if is_ip_literal(name):
        return [DnsAnswer(rtype="A" if ":" not in name else "AAAA", value=name)], None
    try:
        return await asyncio.to_thread(_resolve_sync, name, min(timeout, MAX_LOOKUP_TIMEOUT))
    except asyncio.CancelledError:
        raise
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug("DNS resolution crashed for %s: %s", name, exc)
        return [], f"DNS resolution error for {name} ({type(exc).__name__})"


def _addresses_sync(host: str, timeout: float) -> list[str]:
    try:
        import dns.resolver
    except ImportError:  # pragma: no cover
        return []
    try:
        resolver = dns.resolver.Resolver(configure=True)
    except Exception:  # pragma: no cover - environment dependent
        return []
    resolver.lifetime = max(0.5, float(timeout))
    resolver.timeout = max(0.5, float(timeout))
    found: list[str] = []
    for rtype in ("A", "AAAA"):
        try:
            answer = resolver.resolve(host, rtype, raise_on_no_answer=False,
                                      lifetime=max(0.5, float(timeout)))
        except Exception:
            continue
        rrset = getattr(answer, "rrset", None)
        if rrset is None:
            continue
        for rdata in rrset:
            value = _rdata_text(rtype, rdata)
            if value and value not in found:
                found.append(value)
    return found


async def resolve_addresses(
    hosts: Iterable[str],
    timeout: float = 3.0,
    concurrency: int = 8,
) -> dict[str, list[str]]:
    """Resolve A/AAAA for several hosts with bounded concurrency."""
    unique = [h for h in dict.fromkeys((x or "").strip().lower() for x in hosts) if h]
    if not unique:
        return {}
    sem = asyncio.Semaphore(max(1, concurrency))

    async def _one(host: str) -> tuple[str, list[str]]:
        if is_ip_literal(host):
            return host, [host]
        async with sem:
            try:
                addresses = await asyncio.to_thread(
                    _addresses_sync, host, min(timeout, MAX_LOOKUP_TIMEOUT)
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:  # pragma: no cover - defensive
                logger.debug("address resolution failed for %s: %s", host, exc)
                addresses = []
        return host, addresses

    results = await asyncio.gather(*(_one(h) for h in unique))
    return dict(results)


__all__ = [
    "DnsAnswer",
    "MAX_LOOKUP_TIMEOUT",
    "RECORD_TYPES",
    "is_ip_literal",
    "resolve_addresses",
    "resolve_records",
]
