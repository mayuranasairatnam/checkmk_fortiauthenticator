#!/usr/bin/env python3
"""
Configuration ruleset for the FortiAuthenticator special agent.
"""

from cmk.rulesets.v1 import Help, Title
from cmk.rulesets.v1.form_specs import (
    DefaultValue,
    DictElement,
    Dictionary,
    Integer,
    MultipleChoice,
    MultipleChoiceElement,
    Password,
    SingleChoice,
    SingleChoiceElement,
    String,
    migrate_to_password,
    validators,
)
from cmk.rulesets.v1.rule_specs import SpecialAgent, Topic


def _parameter_form() -> Dictionary:
    """
    Build the FAC form with optional widget authentication and TLS verification enabled by default.

    Input:
        None.

    Output:
        Dictionary form specification with defaults and validation rules.

    """
    return Dictionary(
        title=Title("FortiAuthenticator via REST API"),
        help_text=Help(
            "Requests data from the FortiAuthenticator REST API v1 using HTTP basic "
            "authentication. Create a web administrator with REST API access on the "
            "FortiAuthenticator and use its user name together with the generated API key."
        ),
        elements={
            "user": DictElement(
                required=True,
                parameter_form=String(
                    title=Title("User name"),
                    custom_validate=(validators.LengthInRange(min_value=1),),
                ),
            ),
            "password": DictElement(
                required=True,
                parameter_form=Password(
                    title=Title("API key"),
                    help_text=Help("The REST API key generated for the given user."),
                    migrate=migrate_to_password,
                ),
            ),
            "widget_token": DictElement(
                required=False,
                parameter_form=Password(
                    title=Title("System widget bearer token"),
                    help_text=Help("Optional token for hostname lookup when systeminfo omits the hostname. Enter only the token."),
                    migrate=migrate_to_password,
                ),
            ),
            "port": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("TCP port"),
                    prefill=DefaultValue(443),
                    custom_validate=(validators.NetworkPort(),),
                ),
            ),
            "tls": DictElement(parameter_form=SingleChoice(
                title=Title("TLS certificate verification"),
                elements=[
                    SingleChoiceElement(name="verify", title=Title("Verify certificate")),
                    SingleChoiceElement(name="skip", title=Title("Skip certificate verification")),
                ],
                prefill=DefaultValue("verify"),
            )),
            "timeout": DictElement(
                required=False,
                parameter_form=Integer(
                    title=Title("Request timeout"),
                    unit_symbol="seconds",
                    prefill=DefaultValue(30),
                    custom_validate=(validators.NumberInRange(min_value=1),),
                ),
            ),
            "sections": DictElement(
                required=False,
                parameter_form=MultipleChoice(
                    title=Title("Sections to query"),
                    elements=[
                        MultipleChoiceElement(
                            name="systeminfo", title=Title("System information and resources")
                        ),
                        MultipleChoiceElement(
                            name="usercerts", title=Title("User certificates")
                        ),
                        MultipleChoiceElement(
                            name="macdevices", title=Title("MAC address devices")
                        ),
                        MultipleChoiceElement(
                            name="tacacsclients", title=Title("TACACS+ clients")
                        ),
                        MultipleChoiceElement(
                            name="radiusclients", title=Title("RADIUS clients")
                        ),
                    ],
                    prefill=DefaultValue(
                        ["systeminfo", "usercerts", "macdevices", "tacacsclients", "radiusclients"]
                    ),
                ),
            ),
        },
    )


rule_spec_fortiauthenticator = SpecialAgent(
    name="fortiauthenticator",
    title=Title("FortiAuthenticator"),
    topic=Topic.NETWORKING,
    parameter_form=_parameter_form,
)
