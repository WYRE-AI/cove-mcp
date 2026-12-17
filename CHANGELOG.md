# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Released versions are appended by semantic-release from Conventional Commits.

## [Unreleased]

### Changed

- An omitted customer ID (`partner_id`, `parent_partner_id`, `partner_ids`) now defaults to the API user's own customer (the `PartnerId` from Login, with `GetAuthContextFromVisa` as the fallback) instead of being required, so a model no longer guesses one. Audit filters (`cove_audit_actions_list` `partner_id`/`entity_partner_id`) and `cove_user_roles_list` `partner_id` are not defaulted: omitting them sends no customer ID.
- The error 13501 hint now says the role may not permit the method **or** the customer ID or name is wrong or outside the API user's scope.
- `cove_users_list` is described as listing Cove console users, not Microsoft 365 users; `cove_device_statistics_list` says its M365 columns are counts.
- Release images are now signed with cosign keyless signing (Sigstore, GitHub OIDC), by digest. The release workflow pin moves to `WYRE-AI/reusable-workflows@4c8ca03`, and the caller grants `actions: read` where it was missing. See "Verifying the image" in the README.

### Added

- Read-only MCP server for N-able Cove Data Protection (WYREAI-511): stdio and stateless streamable HTTP (Conduit gateway) transports.
- 29 read-tier tools, one per Cove JSON-RPC read method: auth context, device statistics (backup health), devices, backup profiles, customers (list, children, tree, history, ancestors, state, properties, lookup by ID or name), storages and storage nodes, storage statistics, locations, regions, console users and roles, audit actions, statistics columns, custom columns, and products.
- Visa (session token) handling: `Login` with the API user, visa cached per credential tuple, rolled forward from every response, refreshed after 14 minutes, renewed once on error 1701, and single-flight login per credential.
- `cove_device_statistics_list` passes `start_record_number`/`records_count` through and never pages automatically; when omitted they default to 0 and 100. `count_limit` defaults to 100. `records_count`, `count_limit`, and `children_limit` are capped at 1000.
- `external_code_pattern` (`partnerFilter.ExternalCodePattern`) on `cove_partner_children_list` and `cove_partner_tree_get`, and an optional `partner_id` on `cove_user_roles_list`.
- Errors keep the Cove error number, JSON-RPC code, message, and `request_id`, with hints for 2100 (bad partner/username/token), 13501 (role does not permit the method), and 1701.
- README and `server.json` name the role each tool needs: Supporter for everything except the audit log, which needs Administrator.
- `cove_m365_protected_users_list`: the named Microsoft 365 users behind the license counts. Reads `GET https://api.backup.management/c2c/statistics/devices/id/{deviceId}` (integer ID only, visa as a Bearer header, no redirects, bounded body) for one device, or finds a customer's M365 devices first with `EnumerateAccountStatistics` and filter `I59==2`. Read-only; returns only the documented per-user fields (other field names are listed under `unprojected_fields`, values never), and drops any `token` key. Not a JSON-RPC method, so the 29-method allow-list is unchanged.

### Fixed

- `cove_storage_statistics_list` says its sizes are megabytes (`*InMb` fields), not bytes.
- `cove_partner_children_list` no longer claims to list children: without the undocumented `range` Cove may return only `ActualChildCount`, and the description points to `cove_partners_list` and `cove_partner_tree_get`.
- The shared `Login` no longer runs under the cancellation signal of whichever call started it, so cancelling one call cannot fail concurrent calls for the same credential.
- When not even the first list item fits the response cap, the page now carries the start of that item as marked text (`first_item_cut`) with the other top-level fields, instead of an empty `result` with no usable hint.
- The redaction linearity tests no longer fail on slow CI runners: they rely on the 4M/1M time ratio, and the absolute bounds are loose backstops (100k probe under 1 s, 4M under 5 s instead of 100 ms and 500 ms).

### Security


- Bump vite to 7.3.8 (via lockfile refresh) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).
- Fixed upstream endpoint `https://api.backup.management/jsonapi`; no base-URL setting, header, or field exists, and the URL is re-checked before every request.
- Method allow-list of 29 side-effect-free methods (all `IsConstant` in the official schema); writes, secret-returning methods, and device-password-input methods are refused. No generic method passthrough.
- Redaction matches credential-like key names by pattern (`PasswordHash`, `AccessToken`, `SecurityCode`, `PrivateKey`, `TakeoverGuid`, and so on, not only `Password`/`Token`/`visa`), column `I3` under any zero padding and `QW`, and secrets inside JSON-encoded string fields. Column I3/QW (including `I03`) and the `ANY` pseudo-column are refused in columns, totals, filter, and order_by.
- The visa is removed by exact match from vendor error text (JSON-RPC messages and non-2xx bodies), and secret-shaped fields are scrubbed in plain, backslash-escaped, single-quoted, and HTML-escaped form. The text pattern is bounded so long inputs cannot make it quadratic.
- API tokens shorter than 8 characters are refused, so every accepted token can be redacted by exact match.
- IDs must be positive 32-bit integers; strings are checked for control characters and length; enums are validated.
- Redirects are never followed (`redirect: "manual"`; any 3xx is an error). Upstream bodies are capped at 4 MiB by default.
- The API token travels only in the `Login` body, never in a header, and is redacted from tool output, tool errors, and logs (env token and per-request gateway token).
- Gateway mode (`AUTH_MODE=gateway`) reads credentials only from `X-Cove-Partner`, `X-Cove-Username`, and `X-Cove-Api-Token`, never from the environment, and the process is locked to gateway mode once the HTTP server starts.
- HTTP transport keeps the fleet contract: `X-Gateway-S2S` verification, fail-closed `CONDUIT_S2S_SECRET` (32+ characters, no placeholders), `X-Conduit-Tool-Tiers` can only narrow the tool set (empty header = zero tools), 1 MiB request cap.
- CI installs dependencies with `npm ci --ignore-scripts`, and checkouts use `persist-credentials: false`.
- JWT redaction is a single linear scan instead of a backtracking regex that was quadratic on runs such as `-eyJ-eyJ...` (1M characters took about 290 s; 4M now takes under 50 ms). Back-to-back and glued JWTs are fully redacted, including dot-joined tokens whose first signature happens to contain `eyJ`. Each text pattern (Bearer, JWT, secret field) finds its spans on the same text and the union is redacted once, so no pattern can hide another's match: a token that runs on into a following key (`<jwt>.AccessToken = '...'`, `Bearer password='...'`) cannot hide that key's value, and a field whose value holds another quoted key (`password='password='...'`) is caught at every key, not only the first. The field pattern also runs after Bearer redaction, as on main, so the output hides everything main hid. Oversized pages are redacted once as a whole and then fitted to the cap from that redacted text, so a quoted secret value that only closes in a later item (`password='...` then `don't`) stays hidden in a shortened page or `first_item_cut`, where it was previously shown.
- The HTTP transport answers 400 to a request target that is not a valid URL (for example `//h:99999/`) instead of raising an unhandled rejection.
