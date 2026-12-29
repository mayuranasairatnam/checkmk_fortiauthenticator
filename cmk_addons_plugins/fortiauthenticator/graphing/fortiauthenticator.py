#!/usr/bin/env python3
"""
Metric and perf-o-meter definitions for the FortiAuthenticator plugin.
"""

from cmk.graphing.v1 import Title
from cmk.graphing.v1.metrics import (
    AutoPrecision,
    Color,
    DecimalNotation,
    IECNotation,
    Metric,
    StrictPrecision,
    Unit,
)
from cmk.graphing.v1.perfometers import Closed, FocusRange, Open, Perfometer

UNIT_PERCENTAGE = Unit(DecimalNotation("%"), StrictPrecision(2))
UNIT_BYTES = Unit(IECNotation("B"), AutoPrecision(2))
UNIT_COUNT = Unit(DecimalNotation(""), StrictPrecision(0))
UNIT_DAYS = Unit(DecimalNotation("days"), StrictPrecision(1))

metric_fac_mem_used_percent = Metric(
    name="fac_mem_used_percent",
    title=Title("Memory utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.BLUE,
)

metric_fac_mem_used = Metric(
    name="fac_mem_used",
    title=Title("Memory used"),
    unit=UNIT_BYTES,
    color=Color.DARK_BLUE,
)

metric_fac_disk_used_percent = Metric(
    name="fac_disk_used_percent",
    title=Title("Disk utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.GREEN,
)

metric_fac_disk_used = Metric(
    name="fac_disk_used",
    title=Title("Disk used"),
    unit=UNIT_BYTES,
    color=Color.DARK_GREEN,
)

metric_fac_license_used_percent = Metric(
    name="fac_license_used_percent",
    title=Title("Capacity usage"),
    unit=UNIT_PERCENTAGE,
    color=Color.PURPLE,
)

metric_fac_license_used = Metric(
    name="fac_license_used",
    title=Title("Capacity used"),
    unit=UNIT_COUNT,
    color=Color.DARK_PURPLE,
)

metric_fac_radius_clients = Metric(
    name="fac_radius_clients",
    title=Title("RADIUS clients"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)

metric_fac_radius_clients_utilization = Metric(
    name="fac_radius_clients_utilization",
    title=Title("RADIUS client capacity usage"),
    unit=UNIT_PERCENTAGE,
    color=Color.PURPLE,
)

metric_fac_certs_active = Metric(
    name="fac_certs_active",
    title=Title("Active user certificates"),
    unit=UNIT_COUNT,
    color=Color.CYAN,
)

metric_fac_cert_expiry_days = Metric(
    name="fac_cert_expiry_days",
    title=Title("Remaining certificate lifetime"),
    unit=UNIT_DAYS,
    color=Color.ORANGE,
)

perfometer_fac_mem_used_percent = Perfometer(
    name="fac_mem_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_mem_used_percent"],
)

perfometer_fac_disk_used_percent = Perfometer(
    name="fac_disk_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_disk_used_percent"],
)

perfometer_fac_license_used_percent = Perfometer(
    name="fac_license_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_license_used_percent"],
)

perfometer_fac_cert_expiry_days = Perfometer(
    name="fac_cert_expiry_days",
    focus_range=FocusRange(Closed(0), Open(365)),
    segments=["fac_cert_expiry_days"],
)

metric_fac_users_used = Metric(
    name="fac_users_used",
    title=Title("Users used"),
    unit=UNIT_COUNT,
    color=Color.BLUE,
)

metric_fac_users_used_percent = Metric(
    name="fac_users_used_percent",
    title=Title("Users utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.BLUE,
)

metric_fac_groups_used = Metric(
    name="fac_groups_used",
    title=Title("Groups used"),
    unit=UNIT_COUNT,
    color=Color.GREEN,
)

metric_fac_groups_used_percent = Metric(
    name="fac_groups_used_percent",
    title=Title("Groups utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.GREEN,
)

metric_fac_fsso_used = Metric(
    name="fac_fsso_used",
    title=Title("FSSO used"),
    unit=UNIT_COUNT,
    color=Color.PURPLE,
)

metric_fac_fsso_used_percent = Metric(
    name="fac_fsso_used_percent",
    title=Title("FSSO utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.PURPLE,
)

metric_fac_ssoma_used = Metric(
    name="fac_ssoma_used",
    title=Title("FortiClient SSO Mobility Agent used"),
    unit=UNIT_COUNT,
    color=Color.ORANGE,
)

metric_fac_ssoma_used_percent = Metric(
    name="fac_ssoma_used_percent",
    title=Title("FortiClient SSO Mobility Agent utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.ORANGE,
)

metric_fac_ftk_used = Metric(
    name="fac_ftk_used",
    title=Title("FortiToken Hardware used"),
    unit=UNIT_COUNT,
    color=Color.CYAN,
)

metric_fac_ftk_used_percent = Metric(
    name="fac_ftk_used_percent",
    title=Title("FortiToken Hardware utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.CYAN,
)

metric_fac_ftk_free = Metric(
    name="fac_ftk_free",
    title=Title("FortiToken Hardware free"),
    unit=UNIT_COUNT,
    color=Color.CYAN,
)

metric_fac_ftm_used = Metric(
    name="fac_ftm_used",
    title=Title("FortiToken Mobile used"),
    unit=UNIT_COUNT,
    color=Color.DARK_BLUE,
)

metric_fac_ftm_used_percent = Metric(
    name="fac_ftm_used_percent",
    title=Title("FortiToken Mobile utilization"),
    unit=UNIT_PERCENTAGE,
    color=Color.DARK_BLUE,
)

metric_fac_ftm_free = Metric(
    name="fac_ftm_free",
    title=Title("FortiToken Mobile free"),
    unit=UNIT_COUNT,
    color=Color.DARK_BLUE,
)

perfometer_fac_radius_clients_utilization = Perfometer(
    name="fac_radius_clients_utilization",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_radius_clients_utilization"],
)

perfometer_fac_users_used_percent = Perfometer(
    name="fac_users_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_users_used_percent"],
)

perfometer_fac_groups_used_percent = Perfometer(
    name="fac_groups_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_groups_used_percent"],
)

perfometer_fac_fsso_used_percent = Perfometer(
    name="fac_fsso_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_fsso_used_percent"],
)

perfometer_fac_ssoma_used_percent = Perfometer(
    name="fac_ssoma_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_ssoma_used_percent"],
)

perfometer_fac_ftk_used_percent = Perfometer(
    name="fac_ftk_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_ftk_used_percent"],
)

perfometer_fac_ftm_used_percent = Perfometer(
    name="fac_ftm_used_percent",
    focus_range=FocusRange(Closed(0), Closed(100)),
    segments=["fac_ftm_used_percent"],
)
