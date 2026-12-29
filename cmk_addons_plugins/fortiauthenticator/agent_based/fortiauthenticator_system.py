#!/usr/bin/env python3
"""
Monitor system identity, licenses, user inventory and resources from /systeminfo/.
"""

import json
import re
from collections.abc import Mapping, Sequence
from typing import Any

from cmk.agent_based.v2 import (
    AgentSection,
    HostLabel,    CheckPlugin,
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

Section = Mapping[str, Any]

DEFAULT_UTILIZATION_PARAMS = {"levels": ("fixed", (80.0, 90.0))}

# Item name -> (field in the API response, keys holding the total, key holding the used value)
TOKEN_ITEMS: Mapping[str, tuple[str, Sequence[str], str]] = {
    "FortiToken Hardware": ("ftk_usage_detail", ("populated", "max", "total"), "used"),
    "FortiToken Mobile": ("ftm_usage_detail", ("populated", "max", "total"), "used"),
}


INVENTORY_ITEMS = {
    **TOKEN_ITEMS,
    "Users": ("users_usage_detail", ("max", "maximum", "total"), "used"),
    "Groups": ("groups_usage_detail", ("max", "maximum", "total"), "used"),
    "FSSO": ("fsso_usage_detail", ("max", "maximum", "total"), "used"),
    "FortiClient SSO Mobility Agent": ("ssoma_usage_detail", ("max", "maximum", "total"), "used"),
}


def parse_fortiauthenticator_license(string_table: StringTable) -> Section | None:
    """
    Extract the first system record from a JSON object, list or objects wrapper.

    Input:
        string_table: Checkmk rows containing the JSON payload.

    Output:
        First nonempty system record or None if unavailable.

    """
    raw = "".join(line[0] for line in string_table if line)
    if not raw.strip():
        return None
    try:
        data = json.loads(raw)
    except ValueError:
        return None
    # The systeminfo endpoint may return the object wrapped in a tastypie list.
    if isinstance(data, dict) and "objects" in data:
        objects = data.get("objects") or []
        data = objects[0] if objects else {}
    elif isinstance(data, list):
        data = data[0] if data else {}
    return data if isinstance(data, dict) and data else None


def host_labels_fortiauthenticator(section):
    """
    Identify FortiAuthenticator hosts using normalized model and system information.

    Input:
        section: Parsed fortiauthenticator_license agent section.

    Output:
        Yields normalized model, deployment, reported or peer-derived HA mode and version labels.

    """
    yield HostLabel("cmk/vendor", "fortinet")
    yield HostLabel("fortinet/product", "fortiauthenticator")
    for key, value in _system_labels(section).items():
        yield HostLabel(key, value)


def _system_labels(section: Section) -> dict[str, str]:
    """
    Normalize system attributes for host labels and the system summary.

    Input:
        section: Parsed FortiAuthenticator system information.

    Output:
        Available model, deployment, HA mode and version labels.

    """
    labels = {}
    firmware = str(section.get("firmware") or "").split()
    if firmware and firmware[0].upper().startswith("FAC"):
        model = firmware.pop(0).upper().removeprefix("FAC").lstrip("-")
        if model and model != "UNKNOWN":
            virtual = "VM" in model
            labels["fortinet/model"] = "FAC-VM" if virtual else "FAC-" + model
            labels["fortinet/deployment"] = "virtual" if virtual else "hardware"
    version = firmware[0] if firmware else section.get("version")
    mode = section.get("ha_mode")
    modes = {"standalone": "standalone", "stand-alone": "standalone", "a-p": "active-passive", "a-a": "active-active",
             "active-passive": "active-passive", "active-active": "active-active"}
    normalized = "-".join(str(mode).lower().split())
    if normalized in modes:
        labels["fortinet/ha_mode"] = modes[normalized]
    else:
        # The systeminfo API exposes ha_sn only for a redundant cluster pair.
        peer = section.get("ha_sn")
        if isinstance(peer, str) and peer.strip().lower() not in ("", "unknown", "none", "n/a", "-"):
            labels["fortinet/ha_mode"] = "active-passive"
    match = re.match(r"[vV]?(\d+(?:\.\d+){1,2})", version.strip()) if isinstance(version, str) else None
    if match:
        labels["fortinet/version"] = match.group(1)
    return labels


agent_section_fortiauthenticator_license = AgentSection(
    host_label_function=host_labels_fortiauthenticator,
    name="fortiauthenticator_license",
    parse_function=parse_fortiauthenticator_license,
)


def _to_float(value: Any) -> float | None:
    """
    Read a numeric prefix, ignoring trailing units. Return None for booleans or missing numbers.

    Input:
        value: Numeric value or text with an optional unit.

    Output:
        Numeric prefix as a float or None if no number can be read.

    """
    if isinstance(value, bool) or value is None:
        return None
    if isinstance(value, (int, float)):
        return float(value)
    # Values may carry a unit suffix, e.g. "74%" or "59768832.0 KB".
    match = re.match(r"[-+]?[0-9]*\.?[0-9]+", str(value).strip())
    if match is None:
        return None
    try:
        return float(match.group())
    except ValueError:
        return None


def _pair(raw: Any, total_keys: Sequence[str], used_key: str) -> tuple[float | None, float | None]:
    """
    Return total and used values from named fields or a two-value sequence, in that order.

    Input:
        raw: Capacity mapping or sequence of total and used values.
        total_keys: Capacity keys in order of preference.
        used_key: Field containing the used amount.

    Output:
        Total and used values, with None for each missing value.

    """
    if isinstance(raw, Mapping):
        total = next(
            (_to_float(raw[key]) for key in total_keys if raw.get(key) is not None),
            None,
        )
        return total, _to_float(raw.get(used_key))
    if isinstance(raw, (list, tuple)) and len(raw) >= 2:
        return _to_float(raw[0]), _to_float(raw[1])
    return None, None


# System identity

def discover_fortiauthenticator_summary(section: Section) -> DiscoveryResult:
    """
    Discover the system summary for a nonempty system information response.

    Input:
        section: Parsed FortiAuthenticator system information.

    Output:
        Yields one unitemized service when data is present.

    """
    if section:
        yield Service()


def check_fortiauthenticator_summary(section: Section) -> CheckResult:
    """
    Report appliance identity and HA status, omitting unavailable hostnames.

    Input:
        section: Parsed FortiAuthenticator system information.

    Output:
        Yields an informational result or UNKNOWN when all identity fields are missing.

    """
    labels = _system_labels(section)
    modes = {"standalone": "Stand Alone", "active-passive": "Active-Passive", "active-active": "Active-Active"}
    values = []
    for field in (
        section.get("hostname") or section.get("host_name"),
        section.get("platform_model") or section.get("model") or labels.get("fortinet/model"),
        section.get("sn"),
        modes.get(labels.get("fortinet/ha_mode", ""), section.get("ha_mode")),
        section.get("ha_sn"),
    ):
        value = field.strip() if isinstance(field, str) else ""
        values.append(value if value.lower() not in ("", "unknown", "none", "n/a", "-") else "unavailable")
    if all(value == "unavailable" for value in values):
        yield Result(state=State.UNKNOWN, summary="System information unavailable")
        return
    hostname, model, serial, mode, peer = values
    summary = f"Platform Model: {model}, SN: {serial}, HA: {mode}"
    details = f"Platform Model: {model}\nSerial Number: {serial}\nHA Mode: {mode}"
    if hostname.lower() != "unavailable":
        summary = f"Hostname: {hostname}, {summary}"
        details = f"Hostname: {hostname}\n{details}"
    if peer != "unavailable":
        summary += f", HA SN: {peer}"
        details += f"\nHA peer serial number: {peer}"
    yield Result(state=State.OK, summary=summary, details=details)


check_plugin_fortiauthenticator_summary = CheckPlugin(
    name="fortiauthenticator_summary",
    sections=["fortiauthenticator_license"],
    service_name="FortiAuthenticator System Summary",
    discovery_function=discover_fortiauthenticator_summary,
    check_function=check_fortiauthenticator_summary,
)


def discover_fortiauthenticator_info(section: Section) -> DiscoveryResult:
    """
    Discover FortiAuthenticator System Version when firmware data is present.

    Input:
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        Yields the FortiAuthenticator System Version service when available.

    """
    if section.get("firmware"):
        yield Service(item="FortiAuthenticator System Version")


def check_fortiauthenticator_info(item: str, section: Section) -> CheckResult:
    """
    Report firmware for the FortiAuthenticator System Version service.

    Input:
        item: Service item selected during discovery.
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        Yields the firmware value or UNKNOWN for missing firmware or obsolete items.

    """
    value = section.get("firmware") if item == "FortiAuthenticator System Version" else None
    if value:
        yield Result(state=State.OK, summary=str(value))
    else:
        yield Result(state=State.UNKNOWN, summary=f"{item} unavailable")


check_plugin_fortiauthenticator_info = CheckPlugin(
    name="fortiauthenticator_info",
    sections=["fortiauthenticator_license"],
    service_name="%s",
    discovery_function=discover_fortiauthenticator_info,
    check_function=check_fortiauthenticator_info,
)


# User inventory


def discover_fortiauthenticator_userinventory(section: Section) -> DiscoveryResult:
    """
    Discover each inventory category with a reported usage count.

    Input:
        section: Parsed FortiAuthenticator system information.

    Output:
        Yields one service per available category, including categories with zero usage.

    """
    for item, (field, keys, used_key) in INVENTORY_ITEMS.items():
        if _pair(section.get(field), keys, used_key)[1] is not None:
            yield Service(item=item)


def check_fortiauthenticator_userinventory(
    item: str, params: Mapping[str, Any], section: Section
) -> CheckResult:
    """
    Evaluate one inventory category independently of other categories.

    Input:
        item: Inventory category selected during discovery.
        params: Upper utilization thresholds for this category in percent.
        section: Parsed FortiAuthenticator system information.

    Output:
        Yields usage, available token counts and threshold results for the selected item.
        Missing usage or an unknown category yields UNKNOWN.

    """
    if item not in INVENTORY_ITEMS:
        yield Result(state=State.UNKNOWN, summary="Unknown inventory category")
        return
    field, keys, used_key = INVENTORY_ITEMS[item]
    total, used = _pair(section.get(field), keys, used_key)
    if used is None:
        yield Result(state=State.UNKNOWN, summary=f"{item}: usage unavailable")
        return
    metric = "fac_" + field.removesuffix("_usage_detail") + "_used"
    label = f"{item} ({used:.0f} of {total:.0f})" if total is not None else item
    if item in TOKEN_ITEMS and total is not None and total >= 0:
        free = max(0, total - used)
        yield Metric(metric.removesuffix("_used") + "_free", free)
        label = f"{item} ({used:.0f} of {total:.0f}, {free:.0f} free)"
        if total == 0:
            yield Result(state=State.OK, summary=label)
            yield Metric(metric, used)
            return
    if total is None or total <= 0:
        yield Result(state=State.OK, summary=f"{item}: {used:.0f} (no capacity limit reported)")
        yield Metric(metric, used)
        return
    yield from check_levels(
        used / total * 100.0,
        levels_upper=params["levels"],
        metric_name=metric + "_percent",
        label=label,
        render_func=render.percent,
        boundaries=(0.0, 100.0),
        notice_only=False,
    )
    yield Metric(metric, used, boundaries=(0.0, total))


check_plugin_fortiauthenticator_userinventory = CheckPlugin(
    name="fortiauthenticator_userinventory",
    sections=["fortiauthenticator_license"],
    service_name="FortiAuthenticator User Inventory %s",
    discovery_function=discover_fortiauthenticator_userinventory,
    check_function=check_fortiauthenticator_userinventory,
    check_default_parameters=DEFAULT_UTILIZATION_PARAMS,
    check_ruleset_name="fortiauthenticator_userinventory",
)


# System resources


def _check_usage(
    params: Mapping[str, Any],
    percentage: float | None,
    detail: Any,
    metric_prefix: str,
    label: str,
) -> CheckResult:
    """
    Calculate utilization from a nonzero total and emit byte metrics when both values exist.

    Input:
        params: Configured upper utilization thresholds.
        percentage: Reported utilization percentage, if available.
        detail: Total and used capacity in KB.
        metric_prefix: Resource prefix for the percentage and byte metrics.
        label: Resource name shown in the check summary.

    Output:
        Utilization result and percentage metric, plus used bytes when available.

    """
    total_kb, used_kb = _pair(detail, ("total",), "used")

    # A nonzero total takes precedence over the rounded API percentage.
    if total_kb:
        percentage = (used_kb or 0.0) / total_kb * 100.0

    if percentage is None:
        return

    yield from check_levels(
        percentage,
        levels_upper=params["levels"],
        metric_name=f"{metric_prefix}_used_percent",
        label=label,
        render_func=render.percent,
        boundaries=(0.0, 100.0),
    )

    if total_kb is None or used_kb is None:
        return

    total_bytes = total_kb * 1024
    used_bytes = used_kb * 1024
    yield Result(
        state=State.OK,
        summary=f"{render.bytes(used_bytes)} of {render.bytes(total_bytes)} used",
    )
    yield Metric(f"{metric_prefix}_used", used_bytes, boundaries=(0.0, total_bytes))


# CPU


def discover_fortiauthenticator_cpu(section: Section) -> DiscoveryResult:
    """
    Discover CPU utilization when the reported percentage is numeric.

    Input:
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        A Checkmk service when the required data is present.

    """
    if _to_float(section.get("cpu")) is not None:
        yield Service()


def check_fortiauthenticator_cpu(params: Mapping[str, Any], section: Section) -> CheckResult:
    """
    Check the reported CPU percentage against the upper thresholds.

    Input:
        params: Configured upper utilization thresholds.
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        CPU utilization metric and threshold result.

    """
    if (util := _to_float(section.get("cpu"))) is None:
        return
    yield from check_levels(
        util,
        levels_upper=params["levels"],
        metric_name="util",
        label="Utilization",
        render_func=render.percent,
        boundaries=(0.0, 100.0),
    )


check_plugin_fortiauthenticator_cpu = CheckPlugin(
    name="fortiauthenticator_cpu",
    sections=["fortiauthenticator_license"],
    service_name="FortiAuthenticator CPU utilization",
    discovery_function=discover_fortiauthenticator_cpu,
    check_function=check_fortiauthenticator_cpu,
    check_default_parameters=DEFAULT_UTILIZATION_PARAMS,
    check_ruleset_name="fortiauthenticator_cpu",
)


# Memory


def discover_fortiauthenticator_memory(section: Section) -> DiscoveryResult:
    """
    Discover memory usage from a percentage or a populated memory detail field.

    Input:
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        A Checkmk service when the required data is present.

    """
    if _to_float(section.get("memory")) is not None or section.get("memory_usage_detail"):
        yield Service()


def check_fortiauthenticator_memory(params: Mapping[str, Any], section: Section) -> CheckResult:
    """
    Check memory utilization and report used bytes when detailed figures are available.

    Input:
        params: Configured upper utilization thresholds.
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        Utilization result and percentage metric, plus used bytes when available.

    """
    yield from _check_usage(
        params,
        _to_float(section.get("memory")),
        section.get("memory_usage_detail"),
        "fac_mem",
        "Memory used",
    )


check_plugin_fortiauthenticator_memory = CheckPlugin(
    name="fortiauthenticator_memory",
    sections=["fortiauthenticator_license"],
    service_name="FortiAuthenticator Memory usage",
    discovery_function=discover_fortiauthenticator_memory,
    check_function=check_fortiauthenticator_memory,
    check_default_parameters=DEFAULT_UTILIZATION_PARAMS,
    check_ruleset_name="fortiauthenticator_memory",
)


# Disk


def discover_fortiauthenticator_disk(section: Section) -> DiscoveryResult:
    """
    Discover disk usage from a percentage or a populated disk detail field.

    Input:
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        A Checkmk service when the required data is present.

    """
    if _to_float(section.get("disk")) is not None or section.get("disk_usage_detail"):
        yield Service()


def check_fortiauthenticator_disk(params: Mapping[str, Any], section: Section) -> CheckResult:
    """
    Check disk utilization and report used bytes when detailed figures are available.

    Input:
        params: Configured upper utilization thresholds.
        section: Parsed system information from /api/v1/systeminfo/.

    Output:
        Utilization result and percentage metric, plus used bytes when available.

    """
    yield from _check_usage(
        params,
        _to_float(section.get("disk")),
        section.get("disk_usage_detail"),
        "fac_disk",
        "Disk used",
    )


check_plugin_fortiauthenticator_disk = CheckPlugin(
    name="fortiauthenticator_disk",
    sections=["fortiauthenticator_license"],
    service_name="FortiAuthenticator Disk usage",
    discovery_function=discover_fortiauthenticator_disk,
    check_function=check_fortiauthenticator_disk,
    check_default_parameters=DEFAULT_UTILIZATION_PARAMS,
    check_ruleset_name="fortiauthenticator_disk",
)
