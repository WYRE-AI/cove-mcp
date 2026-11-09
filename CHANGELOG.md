# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released versions are appended by semantic-release from Conventional Commits.

## [Unreleased]

### Added

- Read-only MCP server for N-able Cove Data Protection (WYREAI-511): stdio and stateless streamable HTTP (Conduit gateway) transports.
- 29 read-tier tools, one per Cove JSON-RPC read method: auth context, device statistics (backup health), devices, backup profiles, customers (list, children, tree, history, ancestors, state, properties, lookup by ID or name), storages and storage nodes, storage statistics, locations, regions, console users and roles, audit actions, statistics columns, custom columns, and products.
- Visa (session token) handling: `Login` with the API user, visa cached per credential tuple, rolled forward from every response, refreshed after 14 minutes, renewed once on error 1701, and single-flight login per credential.
- `cove_device_statistics_list` passes `start_record_number`/`records_count` through unchanged and never pages automatically; `records_count`, `count_limit`, and `children_limit` are capped at 1000.
- Errors keep the Cove error number, JSON-RPC code, message, and `request_id`, with hints for 2100 (bad partner/username/token), 13501 (role does not permit the method), and 1701.

### Security

- Fixed upstream endpoint `https://api.backup.management/jsonapi`; no base-URL setting, header, or field exists, and the URL is re-checked before every request.
- Method allow-list of 29 side-effect-free methods (all `IsConstant` in the official schema); writes, secret-returning methods, and device-password-input methods are refused. No generic method passthrough.
- Device `Password`/`Token`, user and storage-node `Password`, statistics column `I3`/`QW`, and `visa` are redacted from all output. Column I3/QW is also refused in columns, totals, filter, and order_by.
- IDs must be positive 32-bit integers; strings are checked for control characters and length; enums are validated.
- Redirects are never followed (`redirect: "manual"`; any 3xx is an error). Upstream bodies are capped at 4 MiB by default.
- The API token travels only in the `Login` body, never in a header, and is redacted from tool output, tool errors, and logs (env token and per-request gateway token).
- Gateway mode (`AUTH_MODE=gateway`) reads credentials only from `X-Cove-Partner`, `X-Cove-Username`, and `X-Cove-Api-Token`, never from the environment, and the process is locked to gateway mode once the HTTP server starts.
- HTTP transport keeps the fleet contract: `X-Gateway-S2S` verification, fail-closed `CONDUIT_S2S_SECRET` (32+ characters, no placeholders), `X-Conduit-Tool-Tiers` can only narrow the tool set (empty header = zero tools), 1 MiB request cap.
- CI installs dependencies with `npm ci --ignore-scripts`, and checkouts use `persist-credentials: false`.
