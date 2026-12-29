# API-based Checkmk Plugin for FortiAuthenticator

[<img src="docs/assets/octicons/download-16.svg" width="16" height="16" alt=""> Download MKP](https://github.com/mayuranasairatnam/checkmk_fortiauthenticator/releases/latest) · [<img src="docs/assets/octicons/book-16.svg" width="16" height="16" alt=""> Installation](#installation)

[<img src="docs/assets/octicons/bug-16.svg" width="16" height="16" alt=""> Report a Bug](https://github.com/mayuranasairatnam/checkmk_fortiauthenticator/issues/new?title=Bug%3A%20) · [<img src="docs/assets/octicons/light-bulb-16.svg" width="16" height="16" alt=""> Request a Feature](https://github.com/mayuranasairatnam/checkmk_fortiauthenticator/issues/new?title=Feature%3A%20) · [<img src="docs/assets/octicons/git-pull-request-16.svg" width="16" height="16" alt=""> Contribute](CONTRIBUTING.md)

---

Author: **Mayuran Asairatnam** · Package: **check_fortiauthenticator** · Version: **1.0.0**

Monitor FortiAuthenticator with a native Checkmk special agent.
The agent runs on the Checkmk server and queries the FortiAuthenticator REST API over HTTPS.

## Monitoring scope

| Service | Monitored data | API endpoint |
| --- | --- | --- |
| FortiAuthenticator System Summary | Optional hostname, platform model, local serial number, HA mode and optional peer serial number | `/systeminfo/` |
| FortiAuthenticator System Version | Firmware version | `/systeminfo/` |
| FortiAuthenticator CPU utilization | Resource utilization | `/systeminfo/` |
| FortiAuthenticator Memory usage | Resource utilization | `/systeminfo/` |
| FortiAuthenticator Disk usage | Resource utilization | `/systeminfo/` |
| FortiAuthenticator User Inventory *item* | Separate services with counts and utilization for users, groups, FSSO, FortiClient SSO Mobility Agent, FortiToken Hardware and FortiToken Mobile | `/systeminfo/` |
| FortiAuthenticator MAC Devices | Configured MAC devices, with a limit of five per licensed user | `/macdevices/` and `/systeminfo/` |
| FortiAuthenticator RADIUS Clients | Configured RADIUS clients and capacity derived from the user license | `/radiusclients/` and `/systeminfo/` |
| FortiAuthenticator TACACS Devices | Configured TACACS+ clients and capacity derived from the user license | `/tacplusclients/` and `/systeminfo/` |
| FortiAuthenticator Certificate | Remaining lifetime of each active user certificate | `/usercerts/` |

The endpoint paths are relative to `/api/v1`. RADIUS and TACACS+ capacity is calculated as one third of the user license total, rounded down. See [monitoring](docs/monitoring.md) for section dependencies and default thresholds.

## Authentication methods

Use HTTP Basic authentication over HTTPS with a REST API administrator’s username and generated API key. Store the key in the Checkmk password store.

## Installation

1. Build the MKP and enable it under **Setup → Maintenance → Extension packages**.
2. Create a FortiAuthenticator web administrator with REST API access and an API key.
3. Set up the host for API integrations and configure the **FortiAuthenticator** special-agent rule.
4. Enter the API username and key, review the connection settings, and select the sections to query.
5. Activate changes and run service discovery.

See [installation](docs/installation.md) for configuration details and instructions for migrating from the legacy package.

If a selected request fails, the agent attempts the remaining requests and reports an error. Check the agent diagnostics before disabling an unavailable section.

## Compatibility and validation

- **Checkmk:** 2.4 and 2.5
- **Requirements:** Python 3 and `requests`.
- **Compatibility:** Available endpoints and fields depend on firmware, configuration and account permissions.
- **Validation:** The plugin includes automated offline tests. The maintainer verified it in Checkmk using a real device or live service.

## Tested environments

| Component | Validation |
| --- | --- |
| FortiAuthenticator | 8.0.2, 8.0.3, 8.0.4, 8.0.5 |
| Checkmk | 2.4, 2.5 |

## Documentation

| Guide | Contents |
| --- | --- |
| [Installation](docs/installation.md) | Install the MKP, configure the host and migrate the former package |
| [Authentication](docs/authentication.md) | API user, key, TLS and connection errors |
| [Monitoring](docs/monitoring.md) | Services, endpoints, dependencies and thresholds |
| [Development](docs/development.md) | Source layout, tests, builds and CI |

## Contributing and license

This project is independently developed and maintained. It is not affiliated with, sponsored by, or endorsed by the vendors of the products it integrates with.

See the [Contributing Guidelines](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md).

Licensed under [GPL-2.0-or-later](LICENSE). Copyright (C) 2026 Mayuran Asairatnam.
The MKP includes the license text. Device and service subscriptions are separate.
This software is provided without warranty.

[GitHub Octicons](https://github.com/primer/octicons) are licensed under [MIT](docs/assets/octicons/LICENSE).
