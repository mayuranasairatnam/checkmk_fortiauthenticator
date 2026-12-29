#!/usr/bin/env python3
"""
Check parameter rulesets for the FortiAuthenticator plugin.
"""

from cmk.rulesets.v1 import Help, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    LevelDirection,
    List,
    Percentage,
    String,
    SimpleLevels,
)
from cmk.rulesets.v1.rule_specs import (
    CheckParameters,
    Topic,
    DiscoveryParameters,
    HostAndItemCondition,
    HostCondition,
)


def _utilization_form(what: Title, warn: float, crit: float) -> Dictionary:
    """
    Build the Checkmk configuration form for utilization.

    Input:
        what: Label for the resource or expiry being configured.
        warn: Default warning threshold.
        crit: Default critical threshold.

    Output:
        Dictionary form specification with defaults and validation rules.

    """
    return Dictionary(
        elements={
            "levels": DictElement(
                required=True,
                parameter_form=SimpleLevels[float](
                    title=what,
                    form_spec_template=Percentage(),
                    level_direction=LevelDirection.UPPER,
                    prefill_fixed_levels=DefaultValue((warn, crit)),
                ),
            ),
        },
    )


rule_spec_fortiauthenticator_cpu = CheckParameters(
    name="fortiauthenticator_cpu",
    title=Title("FortiAuthenticator CPU utilization"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _utilization_form(Title("Levels on CPU utilization"), 80.0, 90.0),
    condition=HostCondition(),
)

rule_spec_fortiauthenticator_memory = CheckParameters(
    name="fortiauthenticator_memory",
    title=Title("FortiAuthenticator memory utilization"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _utilization_form(Title("Levels on memory utilization"), 80.0, 90.0),
    condition=HostCondition(),
)

rule_spec_fortiauthenticator_disk = CheckParameters(
    name="fortiauthenticator_disk",
    title=Title("FortiAuthenticator disk utilization"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _utilization_form(Title("Levels on disk utilization"), 80.0, 90.0),
    condition=HostCondition(),
)

rule_spec_fortiauthenticator_userinventory = CheckParameters(
    name="fortiauthenticator_userinventory",
    title=Title("FortiAuthenticator User Inventory"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _utilization_form(Title("Levels on user, group, SSO and FortiToken usage"), 80.0, 90.0),
    condition=HostAndItemCondition(item_title=Title("Inventory category")),
)

rule_spec_fortiauthenticator_macdevices = CheckParameters(
    name="fortiauthenticator_macdevices",
    title=Title("FortiAuthenticator MAC address devices"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _utilization_form(Title("Levels on MAC device capacity usage"), 80.0, 90.0),
    condition=HostCondition(),
)

rule_spec_fortiauthenticator_tacacsclients = CheckParameters(
    name="fortiauthenticator_tacacsclients",
    title=Title("FortiAuthenticator TACACS+ clients"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _utilization_form(
        Title("Levels on TACACS+ client capacity usage"), 80.0, 90.0
    ),
    condition=HostCondition(),
)

rule_spec_fortiauthenticator_radiusclients = CheckParameters(
    name="fortiauthenticator_radiusclients",
    title=Title("FortiAuthenticator RADIUS clients"),
    topic=Topic.NETWORKING,
    parameter_form=lambda: _utilization_form(
        Title("Levels on RADIUS client capacity usage"), 80.0, 90.0
    ),
    condition=HostCondition(),
)


def _certs_form() -> Dictionary:
    """
    Build the Checkmk configuration form for certificates.

    Input:
        None.

    Output:
        Dictionary form specification with defaults and validation rules.

    """
    return Dictionary(
        help_text=Help(
            "Only user certificates with the status 'Active' are discovered. Each active "
            "certificate becomes its own service which goes WARN/CRIT once its remaining "
            "lifetime falls below the configured number of days."
        ),
        elements={
            "expiry": DictElement(
                required=True,
                parameter_form=SimpleLevels[int](
                    title=Title("Lower levels on remaining lifetime"),
                    form_spec_template=Integer(unit_symbol="days"),
                    level_direction=LevelDirection.LOWER,
                    prefill_fixed_levels=DefaultValue((30, 14)),
                ),
            ),
        },
    )


rule_spec_fortiauthenticator_certs = CheckParameters(
    name="fortiauthenticator_certs",
    title=Title("FortiAuthenticator user certificate expiry"),
    topic=Topic.NETWORKING,
    parameter_form=_certs_form,
    condition=HostAndItemCondition(item_title=Title("Certificate")),
)


def _form_certificate_discovery() -> Dictionary:
    """
    Build discovery filters for certificate metadata.

    Input:
        None.

    Output:
        Dictionary form with optional inclusion and exclusion patterns.

    """
    fields = {
        "cert_id": "Certificate ID",
        "subject": "Subject",
    }
    return Dictionary(elements={
        f"{mode}_{key}": DictElement(parameter_form=List(
            title=Title(f"{mode.capitalize()} by {label.lower()}"),
            help_text=Help("Case-sensitive patterns support * and ?. Exclusions take precedence."),
            element_template=String(),
            editable_order=False,
        ))
        for key, label in fields.items()
        for mode in ("include", "exclude")
    })


rule_spec_fortiauthenticator_certs_discovery = DiscoveryParameters(
    name="fortiauthenticator_certs_discovery",
    title=Title("FortiAuthenticator certificate discovery"),
    topic=Topic.NETWORKING,
    parameter_form=_form_certificate_discovery,
)
