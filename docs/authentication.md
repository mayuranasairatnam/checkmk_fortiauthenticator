# Authentication and API access

[← README](../README.md) · [Installation](installation.md) · [Monitoring](monitoring.md) · [Development](development.md)

## Required account and permissions

Use a FortiAuthenticator web administrator with REST API v1 access.
Grant read access to the endpoints for the sections enabled in the rule.

## Authentication methods

The **FortiAuthenticator** rule uses HTTP Basic authentication over HTTPS.
Enter the administrator's username and generated API key as the password.
Select the key from the Checkmk password store.

## Connection and authentication

The agent connects to the host address on port 443 by default. The request
timeout defaults to 30 seconds. TLS verification is enabled by default. Use a trusted certificate matching the host address.

## API endpoints

The agent requests `/api/v1/systeminfo/`, `/api/v1/usercerts/`, `/api/v1/macdevices/`, `/api/v1/tacplusclients/` and `/api/v1/radiusclients/` according to the selected sections. It retrieves user certificates in pages; the device endpoints supply counts. For RADIUS and TACACS+ clients it reads the response's `meta.total_count` without storing client secrets.

## Error handling and credential protection

Checkmk passes a password-store reference to the special agent, which resolves the API key at runtime. For a standalone invocation, use `--password-stdin` to read the API key from standard input.

Outside debug mode the agent reports query errors on stderr, attempts the
remaining sections and exits unsuccessfully if a query failed. HTTP diagnostics
can contain up to 500 characters of the response body. Redact logs before sharing.

## Troubleshooting

For HTTP 401, verify the username and API key. For HTTP 403, check REST API
access and permissions for the failing endpoint. If only certificate data is
missing, verify that user certificate collection is selected and accessible.
