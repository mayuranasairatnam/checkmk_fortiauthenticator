#!/usr/bin/env python3
"""
Monitor expiry dates of active user certificates from /api/v1/usercerts/.
"""

import json
import time
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from fnmatch import fnmatchcase
from typing import Any, NamedTuple

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
    render,
)

DAY = 86400.0


class Certificate(NamedTuple):
    """
    Store the service ID, subject, Unix expiry time and original expiry text for diagnostics.

    Input:
        cert_id: Certificate identifier used as the service item.
        subject: Certificate subject, if reported.
        expiry: Unix timestamp in seconds or None for an unreadable date.
        expiry_text: Original expiry text for diagnostics.

    Output:
        Certificate record for discovery and expiry checks.

    """
    cert_id: str
    subject: str
    expiry: float | None
    expiry_text: str


Section = Sequence[Certificate]


def _parse_timestamp(raw: Any) -> float | None:
    """
    Convert ISO 8601 text to Unix seconds, assuming UTC for naive dates. Return None on failure.

    Input:
        raw: ISO 8601 expiry date from the certificate.

    Output:
        Unix timestamp in seconds or None for an invalid date.

    """
    if not isinstance(raw, str) or not raw.strip():
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = f"{text[:-1]}+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.timestamp()


def parse_fortiauthenticator_certs(string_table: StringTable) -> Section | None:
    """
    Return active certificates, possibly an empty list, or None for invalid input.

    Input:
        string_table: Checkmk rows containing the JSON payload.

    Output:
        List of active certificates or None for an invalid payload.

    """
    raw = "".join(line[0] for line in string_table if line)
    if not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    if not isinstance(data, list):
        return None

    certificates = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("status", "")).strip().lower() != "active":
            continue
        expiry_raw = entry.get("expiry")
        certificates.append(
            Certificate(
                cert_id=str(entry.get("cert_id") or entry.get("id") or "unknown"),
                subject=str(entry.get("subject") or ""),
                expiry=_parse_timestamp(expiry_raw),
                expiry_text=str(expiry_raw or "unknown"),
            )
        )
    return certificates


agent_section_fortiauthenticator_certs = AgentSection(
    name="fortiauthenticator_certs",
    parse_function=parse_fortiauthenticator_certs,
)


def discover_fortiauthenticator_certs(params: Mapping[str, Any], section: Section) -> DiscoveryResult:
    """
    Yield one service per active certificate using its certificate ID as the item.

    Input:
        params: Inclusion and exclusion patterns for certificate metadata.
        section: Active user certificates from the agent.

    Output:
        One Checkmk service per available item.

    """
    for cert in section:
        fields = {
            "cert_id": str(cert.cert_id or ""),
            "subject": str(cert.subject or ""),
        }
        if any(
            (
                params.get(f"include_{key}")
                and not any(fnmatchcase(value, pattern) for pattern in params[f"include_{key}"])
            )
            or any(fnmatchcase(value, pattern) for pattern in params.get(f"exclude_{key}", []))
            for key, value in fields.items()
        ):
            continue
        yield Service(item=cert.cert_id)


def check_fortiauthenticator_certs(
    item: str, params: Mapping[str, Any], section: Section
) -> CheckResult:
    """
    Check remaining days against lower thresholds and report UNKNOWN for unreadable expiry dates.

    Input:
        item: Certificate ID selected during discovery.
        params: Lower warning and critical thresholds in days.
        section: Active user certificates from the agent.

    Output:
        Remaining lifetime in days or UNKNOWN if the expiry date is unreadable.

    """
    now = time.time()
    cert = next((cert for cert in section if cert.cert_id == item), None)
    if cert is None:
        return

    if cert.subject:
        yield Result(state=State.OK, summary=f"Subject: {cert.subject}")

    if cert.expiry is None:
        yield Result(
            state=State.UNKNOWN,
            summary=f"No readable expiry date (raw: {cert.expiry_text})",
        )
        return

    remaining_days = (cert.expiry - now) / DAY
    yield from check_levels(
        remaining_days,
        levels_lower=params["expiry"],
        metric_name="fac_cert_expiry_days",
        label="Expires in",
        render_func=lambda days: render.timespan(days * DAY),
    )
    yield Result(state=State.OK, notice=f"Expiry date: {cert.expiry_text}")


check_plugin_fortiauthenticator_certs = CheckPlugin(
    name="fortiauthenticator_certs",
    service_name="FortiAuthenticator Certificate %s",
    discovery_function=discover_fortiauthenticator_certs,
    discovery_ruleset_name="fortiauthenticator_certs_discovery",
    discovery_default_parameters={},
    check_function=check_fortiauthenticator_certs,
    check_default_parameters={"expiry": ("fixed", (30, 14))},
    check_ruleset_name="fortiauthenticator_certs",
)
