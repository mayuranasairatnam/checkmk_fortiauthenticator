#!/usr/bin/env python3
"""
Monitor MAC devices, RADIUS clients and TACACS+ clients using user license limits.
"""

import json
import math
from collections.abc import Mapping
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    CheckPlugin,
    CheckResult,
    DiscoveryResult,
    Metric,
    Result,
    Service,
    State,
    StringTable,
    check_levels,
    render,
)

MAC_DEVICES_PER_USER_LICENSE = 5

SysinfoSection = Mapping[str, Any]


def _parse_count(string_table: StringTable) -> int | None:
    """
    Return a nonnegative integer count, including zero, or None for invalid JSON or counts.

    Input:
        string_table: Checkmk rows containing the JSON payload.

    Output:
        Nonnegative integer or None for a missing or invalid count.

    """
    try:
        data = json.loads("".join(row[0] for row in string_table if row))
    except (ValueError, TypeError):
        return None
    count = data.get("count") if isinstance(data, dict) else None
    return count if type(count) is int and count >= 0 else None


def _user_license_total(section: SysinfoSection | None) -> float:
    """
    Return the licensed user limit or zero if the limit is missing, invalid or nonpositive.

    Input:
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        Positive user limit or zero when unavailable.

    """
    detail = (section or {}).get("users_usage_detail")
    if not isinstance(detail, Mapping):
        return 0
    raw = next((detail[key] for key in ("max", "maximum", "total") if detail.get(key) is not None), None)
    try:
        total = float(raw) if not isinstance(raw, bool) else 0
    except (TypeError, ValueError, OverflowError):
        return 0
    return total if math.isfinite(total) and total > 0 else 0


agent_section_fortiauthenticator_macdevices = AgentSection(
    name="fortiauthenticator_macdevices",
    parse_function=_parse_count,
)


def discover_fortiauthenticator_macdevices(
    section_fortiauthenticator_macdevices: int | None,
    section_fortiauthenticator_license: SysinfoSection | None,
) -> DiscoveryResult:
    """
    Discover MAC Devices whenever a count is available, including zero.

    Input:
        section_fortiauthenticator_macdevices: Number of configured MAC devices, if available.
        section_fortiauthenticator_license: System information containing the licensed user limit, if available.

    Output:
        A Checkmk service when the required data is present.

    """
    if section_fortiauthenticator_macdevices is not None:
        yield Service()


def check_fortiauthenticator_macdevices(
    params: Mapping[str, Any],
    section_fortiauthenticator_macdevices: int | None,
    section_fortiauthenticator_license: SysinfoSection | None,
) -> CheckResult:
    """
    Allow five MAC devices per licensed user. Report only the count without a user limit.

    Input:
        params: Configured upper utilization thresholds.
        section_fortiauthenticator_macdevices: Number of configured MAC devices, if available.
        section_fortiauthenticator_license: System information containing the licensed user limit, if available.

    Output:
        Device count and, when licensed capacity is known, utilization.

    """
    used = section_fortiauthenticator_macdevices
    if used is None:
        return

    user_licenses = _user_license_total(section_fortiauthenticator_license)
    total = user_licenses * MAC_DEVICES_PER_USER_LICENSE

    if not total:
        yield Result(state=State.OK, summary=f"Used: {used:.0f} (no capacity limit reported)")
        yield Metric("fac_license_used", used)
        return

    yield from check_levels(
        used / total * 100.0,
        levels_upper=params["levels"],
        metric_name="fac_license_used_percent",
        label="Usage",
        render_func=render.percent,
        boundaries=(0.0, 100.0),
    )
    yield Result(state=State.OK, summary=f"Used: {used:.0f} of {total:.0f}")
    yield Metric("fac_license_used", used, boundaries=(0.0, total))


check_plugin_fortiauthenticator_macdevices = CheckPlugin(
    name="fortiauthenticator_macdevices",
    sections=["fortiauthenticator_macdevices", "fortiauthenticator_license"],
    service_name="FortiAuthenticator MAC Devices",
    discovery_function=discover_fortiauthenticator_macdevices,
    check_function=check_fortiauthenticator_macdevices,
    check_default_parameters={"levels": ("fixed", (80.0, 90.0))},
    check_ruleset_name="fortiauthenticator_macdevices",
)


def _check_clients(
    params: Mapping[str, Any],
    used: int | None,
    license_section: SysinfoSection | None,
    *,
    label: str,
    count_metric: str,
    usage_metric: str,
) -> CheckResult:
    """
    Use one client per three licensed users, rounded down. Report UNKNOWN if no client fits.

    Input:
        params: Configured upper utilization thresholds.
        used: Configured client count, if available.
        license_section: System information containing the licensed user limit, if available.
        label: Resource name shown in the check summary.
        count_metric: Metric name for the configured client count.
        usage_metric: Metric name for percentage utilization.

    Output:
        Client count and utilization or UNKNOWN if capacity is unavailable.

    """
    if used is None:
        return
    total = math.floor(_user_license_total(license_section) / 3)
    if total <= 0:
        yield Result(state=State.UNKNOWN, summary=f"{used} {label}; user license capacity unavailable or invalid")
        yield Metric(count_metric, used)
        return
    yield from check_levels(
        used / total * 100, levels_upper=params["levels"],
        metric_name=usage_metric, label="Usage",
        render_func=render.percent, boundaries=(0.0, 100.0),
    )
    yield Result(state=State.OK, summary=f"{label}: {used} of {total}")
    yield Metric(count_metric, used, boundaries=(0.0, total))


agent_section_fortiauthenticator_radiusclients = AgentSection(
    name="fortiauthenticator_radiusclients",
    parse_function=_parse_count,
)


def discover_fortiauthenticator_radiusclients(
    section_fortiauthenticator_radiusclients: int | None,
    section_fortiauthenticator_license: Mapping[str, Any] | None,
) -> DiscoveryResult:
    """
    Discover RADIUS Clients when the agent reports a configured client count.

    Input:
        section_fortiauthenticator_radiusclients: Number of configured RADIUS clients, if available.
        section_fortiauthenticator_license: System information containing the licensed user limit, if available.

    Output:
        A Checkmk service when the required data is present.

    """
    if section_fortiauthenticator_radiusclients is not None:
        yield Service()


def check_fortiauthenticator_radiusclients(
    params: Mapping[str, Any],
    section_fortiauthenticator_radiusclients: int | None,
    section_fortiauthenticator_license: Mapping[str, Any] | None,
) -> CheckResult:
    """
    Check configured RADIUS clients against the limit derived from user licenses.

    Input:
        params: Configured upper utilization thresholds.
        section_fortiauthenticator_radiusclients: Number of configured RADIUS clients, if available.
        section_fortiauthenticator_license: System information containing the licensed user limit, if available.

    Output:
        Client count and utilization or UNKNOWN if capacity is unavailable.

    """
    yield from _check_clients(
        params, section_fortiauthenticator_radiusclients, section_fortiauthenticator_license,
        label="RADIUS clients", count_metric="fac_radius_clients", usage_metric="fac_radius_clients_utilization",
    )


check_plugin_fortiauthenticator_radiusclients = CheckPlugin(
    name="fortiauthenticator_radiusclients",
    sections=["fortiauthenticator_radiusclients", "fortiauthenticator_license"],
    service_name="FortiAuthenticator RADIUS Clients",
    discovery_function=discover_fortiauthenticator_radiusclients,
    check_function=check_fortiauthenticator_radiusclients,
    check_default_parameters={"levels": ("fixed", (80.0, 90.0))},
    check_ruleset_name="fortiauthenticator_radiusclients",
)


agent_section_fortiauthenticator_tacacsclients = AgentSection(
    name="fortiauthenticator_tacacsclients",
    parse_function=_parse_count,
)


def discover_fortiauthenticator_tacacsclients(
    section_fortiauthenticator_tacacsclients: int | None,
    section_fortiauthenticator_license: Mapping[str, Any] | None,
) -> DiscoveryResult:
    """
    Discover TACACS Devices when the agent reports a configured client count.

    Input:
        section_fortiauthenticator_tacacsclients: Number of configured TACACS+ clients, if available.
        section_fortiauthenticator_license: System information containing the licensed user limit, if available.

    Output:
        A Checkmk service when the required data is present.

    """
    if section_fortiauthenticator_tacacsclients is not None:
        yield Service()


def check_fortiauthenticator_tacacsclients(
    params: Mapping[str, Any],
    section_fortiauthenticator_tacacsclients: int | None,
    section_fortiauthenticator_license: Mapping[str, Any] | None,
) -> CheckResult:
    """
    Check configured TACACS+ clients against the limit derived from user licenses.

    Input:
        params: Configured upper utilization thresholds.
        section_fortiauthenticator_tacacsclients: Number of configured TACACS+ clients, if available.
        section_fortiauthenticator_license: System information containing the licensed user limit, if available.

    Output:
        Client count and utilization or UNKNOWN if capacity is unavailable.

    """
    yield from _check_clients(
        params, section_fortiauthenticator_tacacsclients, section_fortiauthenticator_license,
        label="TACACS+ clients", count_metric="fac_license_used", usage_metric="fac_license_used_percent",
    )


check_plugin_fortiauthenticator_tacacsclients = CheckPlugin(
    name="fortiauthenticator_tacacsclients",
    sections=["fortiauthenticator_tacacsclients", "fortiauthenticator_license"],
    service_name="FortiAuthenticator TACACS Devices",
    discovery_function=discover_fortiauthenticator_tacacsclients,
    check_function=check_fortiauthenticator_tacacsclients,
    check_default_parameters={"levels": ("fixed", (80.0, 90.0))},
    check_ruleset_name="fortiauthenticator_tacacsclients",
)
