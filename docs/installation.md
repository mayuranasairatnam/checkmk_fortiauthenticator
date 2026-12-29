# Installation and configuration

[← README](../README.md) · [Authentication](authentication.md) · [Monitoring](monitoring.md) · [Development](development.md)

## Requirements

- Checkmk 2.4 or 2.5 and the Python `requests` package in the site environment.
- HTTPS access from the Checkmk site to the FortiAuthenticator REST API v1.
- A web administrator with REST API access and an API key; see [authentication](authentication.md).

## Install the package

Disable the legacy FortiAuthenticator package first if it is enabled.

Build the package as described in [development](development.md), or obtain an existing build. Upload and enable it in **Setup → Maintenance → Extension packages**, or run as the Checkmk site user, replacing `VERSION` and the path:

```sh
mkp add /path/to/check_fortiauthenticator-VERSION.mkp
mkp enable check_fortiauthenticator VERSION
```

## Configure the host and rule

1. Create a Checkmk host with the FortiAuthenticator's address and select the configured API integration as its data source.
2. Create a **FortiAuthenticator** special agent rule for that host. Enter the username and API key and select the sections to monitor.

## Connection settings

The default port is 443 and the timeout is 30 seconds per request. Use a trusted certificate matching the host address. See [monitoring](monitoring.md) for services and section dependencies.

## Discover and check services

Save the rule, activate changes and run service discovery. Accept the expected services, activate changes again and verify the results against FortiAuthenticator.

## Existing rules and services

The legacy and current packages install the same plug-in paths. Enable only one at a time. Review existing rules and services after migrating. Rescan the host and confirm that services for the selected sections still receive data before removing vanished services.

## TLS certificate verification

The `tls` rule defaults to **Verify certificate** (`verify`). Select
**Skip certificate verification** (`skip`) only on a trusted test network.
