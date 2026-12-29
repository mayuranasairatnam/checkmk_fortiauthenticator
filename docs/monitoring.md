# Services, metrics and thresholds

[← README](../README.md) · [Installation](installation.md) · [Authentication](authentication.md) · [Development](development.md)

## Deployment and feature support

The **System information and resources** section supplies system, resource and license data and is also used for device capacity. The other sections collect certificates, MAC devices, RADIUS clients and TACACS+ clients. Disabling a section can remove its associated services; rescan and remove vanished services as appropriate.

## Host labels

Discovery sets `cmk/vendor=fortinet` and `fortinet/product=fortiauthenticator`. Recognized system fields provide `fortinet/model`, `fortinet/deployment`, `fortinet/version` and `fortinet/ha_mode`.

## Monitoring scope and services

The following services are discovered when the necessary data is present:

| Service | Data | Default WARN / CRIT |
| --- | --- | --- |
| FortiAuthenticator System Summary | Optional hostname, platform model, local serial number, HA mode and optional peer serial number | Informational |
| FortiAuthenticator System Version | Firmware version | Informational |
| FortiAuthenticator CPU utilization | System resource utilization | 80 / 90% |
| FortiAuthenticator Memory usage | System resource utilization | 80 / 90% |
| FortiAuthenticator Disk usage | System resource utilization | 80 / 90% |
| FortiAuthenticator User Inventory *item* | Users, Groups, FSSO, FortiClient SSO Mobility Agent, FortiToken Hardware and FortiToken Mobile | 80 / 90% |
| FortiAuthenticator MAC Devices | Configured devices and capacity of five devices per licensed user | 80 / 90% |
| FortiAuthenticator TACACS Devices | Configured TACACS+ client count and derived capacity | 80 / 90% |
| FortiAuthenticator RADIUS Clients | Configured RADIUS client count and derived capacity | 80 / 90% |
| FortiAuthenticator Certificate *item* | Active user certificate and remaining lifetime | 30 / 14 days remaining |

## Rules and defaults

Thresholds can be changed through the corresponding **FortiAuthenticator** check parameter rules. Only user certificates with status `Active` are discovered. Services and measurements depend on the fields returned by the appliance. If the user license limit is unavailable, the used count is shown without a utilization percentage.

**FortiAuthenticator RADIUS Clients** counts configured clients using `/api/v1/radiusclients/`, not connected users or authentication requests. Its capacity is the user license total from `users_usage_detail`, divided by three and rounded down to a whole client. The service reports UNKNOWN if the license capacity is missing or invalid. Enable both **RADIUS clients** and **System information and resources** in the special agent rule. For existing rules with an explicit section selection, add **RADIUS clients**, activate changes and run service discovery.

**FortiAuthenticator TACACS Devices** counts configured TACACS+ clients using `/api/v1/tacplusclients/`. Its derived capacity, rounding, thresholds and missing-license behavior match the RADIUS service. Enable both **TACACS+ clients** and **System information and resources** in the special agent rule. Metric names remain unchanged.

### Token reserve and certificate discovery

**FortiAuthenticator User Inventory** reports free hardware and mobile tokens as
`fac_ftk_free` and `fac_ftm_free`. A populated count of zero gives zero free tokens
without a percentage. Missing limits leave only the used count. Full token usage triggers CRIT only for the affected token service at the default thresholds.

**FortiAuthenticator certificate discovery** accepts case-sensitive patterns
for certificate ID and subject. Use `*` for any sequence and `?` for one
character. Inclusion lists must match for every configured field. Any
exclusion wins. Active certificates remain visible after expiry and when
the date cannot be read.

## Metric units

Resource and capacity utilization use percentages. Memory and disk sizes
are bytes. Inventory and client totals are counts. Certificate lifetime is
measured in days.

## Graphs

Checkmk can graph the individual numeric metrics.

## Perf-O-Meters

The plugin defines Perf-O-Meters for memory, disk, MAC devices, RADIUS clients, TACACS+ devices,
all six User Inventory categories and certificate lifetime. Capacity displays
use a 0–100% scale. When capacity is missing or zero, the inventory service
shows the count without a percentage bar.

## Troubleshooting

If a client count reports UNKNOWN, check the system section and the user license limit. Only active certificates are discovered.

After upgrading, run service discovery. Add the services prefixed with **FortiAuthenticator**, remove the corresponding vanished services and review rules that match service names. Replace **Firmware** with **FortiAuthenticator System Version**. Remove the vanished **Serial number** service. Both serial numbers appear in **FortiAuthenticator System Summary** when available. Configure the [optional widget lookup](authentication.md#optional-hostname-lookup) if systeminfo omits the hostname. The summary hides the hostname if neither source supplies it.

Replace the combined **FortiAuthenticator User Inventory** service and any old License Capacity
services with one **FortiAuthenticator User Inventory** service per reported category.
Update inventory rules matching the old hardware token item to **FortiToken Hardware**. The **FortiAuthenticator User Inventory** rule
can match a specific inventory category. Each service has its own state.
Counts without a positive limit have no percentage. FortiClient usage comes from `ssoma_usage_detail`
and counts SSO Mobility Agent usage only.

The separate services start new graph histories. Counts use `fac_users_used`, `fac_groups_used`,
`fac_fsso_used`, `fac_ssoma_used`, `fac_ftk_used` and `fac_ftm_used`. Each percentage metric adds the suffix `_percent`.
