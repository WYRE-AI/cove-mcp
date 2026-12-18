# Cove MCP Server

A read-only [Model Context Protocol](https://modelcontextprotocol.io) server for [N-able Cove Data Protection](https://developer.n-able.com/n-able-cove/docs/getting-started). It gives an MSP the backup-health and inventory view of their Cove fleet: which devices failed or went stale, how much storage each customer uses, how the customer tree looks, who has console access, and what happened (audit log).

Every tool calls one side-effect-free method of the Cove JSON-RPC API at the fixed endpoint `https://api.backup.management/jsonapi`; the one exception is `cove_m365_protected_users_list`, which also reads one fixed URL shape on the same host (see below). Nothing here can create, change, or delete anything in Cove.

## Tools

| # | Tool | Cove method |
| --- | --- | --- |
| 1 | `cove_auth_context_get` | `GetAuthContextFromVisa` (whoami / connection test) |
| 2 | `cove_device_statistics_list` | `EnumerateAccountStatistics` (backup health by column codes) |
| 3 | `cove_devices_list` | `EnumerateAccounts` (Password and Token redacted) |
| 4 | `cove_device_get` | `GetAccountInfoById` (Password, Token, storage credentials redacted) |
| 5 | `cove_profiles_list` | `EnumerateAccountProfiles` |
| 6 | `cove_profile_get` | `GetAccountProfileInfo` |
| 7 | `cove_partners_list` | `EnumeratePartners` |
| 8 | `cove_partner_children_list` | `EnumerateChildPartners` |
| 9 | `cove_partner_get` | `GetPartnerInfoById` |
| 10 | `cove_partner_get_by_name` | `GetPartnerInfo` |
| 11 | `cove_partner_properties_list` | `EnumeratePartnerProperties` |
| 12 | `cove_partner_state_get` | `GetPartnerState` |
| 13 | `cove_partner_tree_get` | `GetPartnerTree` |
| 14 | `cove_partner_history_list` | `GetPartnerInfoHistory` |
| 15 | `cove_partner_ancestors_list` | `EnumerateAncestorPartners` |
| 16 | `cove_storages_list` | `EnumerateStorages` |
| 17 | `cove_storage_get` | `GetStorageInfo` |
| 18 | `cove_storage_statistics_list` | `EnumerateStorageStatistics` |
| 19 | `cove_storage_nodes_list` | `EnumerateStorageNodes` |
| 20 | `cove_storage_node_get` | `GetStorageNodeInfo` |
| 21 | `cove_storage_nodes_by_device_list` | `EnumerateStorageNodesByAccountId` |
| 22 | `cove_locations_list` | `EnumerateLocations` |
| 23 | `cove_regions_list` | `EnumerateRegions` |
| 24 | `cove_users_list` | `EnumerateUsers` (access review) |
| 25 | `cove_user_roles_list` | `EnumerateUserRoles` |
| 26 | `cove_audit_actions_list` | `EnumerateAuditActions` |
| 27 | `cove_columns_list` | `EnumerateColumns` |
| 28 | `cove_custom_columns_list` | `EnumerateCustomColumns` |
| 29 | `cove_products_list` | `EnumerateProducts` |
| 30 | `cove_m365_protected_users_list` | `GET /c2c/statistics/devices/id/{deviceId}` (the named Microsoft 365 users behind the license counts), optionally after `EnumerateAccountStatistics` with filter `I59==2` to find the customer's M365 devices |

**Microsoft 365 users.** `cove_device_statistics_list` only returns *counts* for an M365 tenant (`TM` billable users, `GM` Exchange, `JM` OneDrive, `D5F20` SharePoint). `cove_m365_protected_users_list` returns the named users (DisplayName, EmailAddress, Billable, Shared, Mailbox/OneDrive/SharePoint status) for one M365 device (`device_id`), or for a customer's M365 devices (`partner_id`, default the API user's own customer; `start_record_number`/`records_count`, at most 25 devices per call, users read four devices at a time). It reads the same per-user table the Cove console shows under the device's Protected Users tab, as N-able's published M365 recipe does; N-able labels that recipe's calls non-public, so the response shape can change. Only those per-user fields are returned (matched case-insensitively); other fields the endpoint sends are named under `unprojected_fields`, never forwarded, and any key containing `token` is dropped. It needs no more than the Supporter role that the other device tools need (not yet confirmed against a live Supporter API user). `cove_users_list` is different: it lists Cove console logins, not M365 users.

**Customer IDs.** Every tool that takes a customer ID (`partner_id`, `parent_partner_id`, `partner_ids`) uses the API user's own customer (the `PartnerId` from its Login result) when the ID is omitted. The exceptions are the audit filters (`cove_audit_actions_list` `partner_id`/`entity_partner_id`) and `cove_user_roles_list` `partner_id`: omitting them sends no customer ID at all, so an omitted audit `partner_id` does not restrict the query to the API user's own customer. Pass an ID only for a child customer taken from `cove_partners_list`; do not guess IDs or names.

The whole catalog is one table in [`src/tools/catalog.ts`](src/tools/catalog.ts). The client sends only methods on the allow-list in [`src/client.ts`](src/client.ts); every one of them is marked `IsConstant` in the official schema (`Schema_23.3.json`). There is no generic "call any method" tool.

**Backup health.** `cove_device_statistics_list` is the main tool. Ask for column codes such as `I1` (device name), `I18` (computer name), `I14` (used storage, bytes), `I78` (active data sources), `D09F00` (last session status), and `D09F09` (last successful session, Unix seconds). `cove_columns_list` lists the codes available to a customer. Column `I3` (legacy `QW`) is the device's plaintext password: it is refused in `columns`, `totals`, `filter`, and `order_by` under any zero padding (`I03`), and redacted if it ever comes back. The `ANY` pseudo-column (match across all columns) is refused too, since it is not documented whether it includes `I3`; filter on a named column such as `I1` instead.

**Pagination.** `cove_device_statistics_list` takes Cove's own `start_record_number` and `records_count` and makes one call per tool call; it never pages automatically. Cove documents no default or maximum for `RecordsCount`, so this server sends `StartRecordNumber=0` and `RecordsCount=100` when they are omitted and caps `RecordsCount` at 1000. The audit feed's `count_limit` defaults to 100 and is capped at 1000; the tree's `children_limit` is capped at 1000. The other list methods have no paging parameters in the Cove API.

**Large results.** When a list is larger than `COVE_MAX_RESPONSE_CHARS`, items are dropped from the end of `result` until it fits; every other field (for example `totalStatistics`) is kept, and the response adds `truncated: true`, `returned_items`, `total_items_in_page`, and a `truncation_hint`.

**Parameters.** Tool arguments are snake_case and map to Cove's case-sensitive names (`partner_id` -> `partnerId`, `records_count` -> `query.RecordsCount`). IDs must be positive 32-bit integers; anything else (`"../1"`, `"1 OR 1"`) is refused before any request. Enums (`selection_mode`, partner `states`/`levels`/`sort_order`, partner `fields`, audit `entity`/`operation`/`result`) are checked against the schema. Timestamps are Unix seconds. Statistics column sizes (for example `I14`) are bytes; `cove_storage_statistics_list` returns megabytes (`TotalStorageInMb`, `UsedStorageInMb`, and so on).

**Errors.** Cove answers errors with HTTP 200 and a JSON-RPC `error`. Tool errors keep the Cove error number, JSON-RPC code, message, and the `request_id` (the JSON-RPC `id` this server sent, which Cove echoes). Known errors get a hint: `2100` (bad partner, username, or token), `13501` (the API user's role may not permit the method, **or** the customer ID or name is wrong or outside the API user's scope: Cove answers both the same way), `1701` (visa rejected even after a fresh login).

## Authentication

Cove has no header or OAuth auth. Create an **API user** in the Cove Management Console under **Management > Users > API Users > Add API user**. Pick the customer, a login name (Cove appends a suffix), and a role. Never use SuperUser, and leave **Security Officer** off. The token is shown only once.

| Role | What works |
| --- | --- |
| **Supporter** (recommended) | Every tool except `cove_audit_actions_list`. The storage-node tools (`cove_storage_nodes_list`, `cove_storage_node_get`, `cove_storage_nodes_by_device_list`) are not yet confirmed against a live Supporter API user. |
| **Administrator** | Also `cove_audit_actions_list`. N-able's user-roles page grants "View user actions logs" only to SuperUser and Administrator, so with any other role the audit tool returns error `13501`. |

The server exchanges the three values for a session token (a "visa") with the `Login` method. The token travels only in that request body. Every later call carries the visa in the body. A visa lasts 15 minutes and each response returns a new one, so the server:

- caches the visa per credential tuple (a SHA-256 of partner, username, and token; tenants never share a visa);
- rolls it forward from every response and logs in again after 14 minutes;
- logs in again and retries once on error `1701`;
- runs at most one `Login` at a time per credential, so concurrent calls do not race; that shared `Login` is bound only by the request timeout, so one cancelled call cannot fail the others waiting on it.

| Mode | Where the API user comes from |
| --- | --- |
| stdio | `COVE_PARTNER`, `COVE_USERNAME`, `COVE_API_TOKEN` |
| HTTP, `AUTH_MODE=env` | The same env vars (startup refuses missing or malformed values) |
| HTTP, `AUTH_MODE=gateway` (container default) | The `X-Cove-Partner`, `X-Cove-Username`, and `X-Cove-Api-Token` headers on each request, **only**. The environment is never read, and the process stays locked to gateway mode once started. A request missing any of the three gets HTTP 401. |

`COVE_PARTNER` must be the full customer name exactly as shown in the console customer list, often with the account email in parentheses. A wrong partner string fails the same way as a wrong token (error 2100).

Every JSON-RPC request is a `POST` to `/jsonapi` with `content-type: application/json`, `accept: application/json`, and `user-agent: cove-mcp/<version>`, and nothing else. The one other request is a `GET` of exactly `https://api.backup.management/c2c/statistics/devices/id/{integer}` (`cove_m365_protected_users_list`), with `accept`, `user-agent`, and `authorization: Bearer <visa>`, no body, and the same no-redirect and response-size rules.

## Tool tiers

All tools are tier `read`, and `read` is the default (`COVE_TOOL_TIERS=read`). Conduit's `X-Conduit-Tool-Tiers` header can only narrow the set, and a present-but-empty (or non-`read`) header exposes zero tools. `cove_users_list` and `cove_audit_actions_list` are access-review and audit data; gate them at a higher tier on the Conduit side if needed.

## Configuration

| Variable | Default | Description |
| --- | --- | --- |
| `COVE_PARTNER` | unset | Customer name of the API user, for stdio and `AUTH_MODE=env`. Ignored in gateway mode. |
| `COVE_USERNAME` | unset | API user login name. Ignored in gateway mode. |
| `COVE_API_TOKEN` | unset | API user token. Ignored in gateway mode. |
| `COVE_TOOL_TIERS` | `read` | Comma-separated tiers. Only `read` is valid. |
| `MCP_TRANSPORT` | `stdio` | `stdio` or `http`. The image sets `http`. |
| `AUTH_MODE` | `env` | `env` or `gateway`. The image sets `gateway`. |
| `MCP_HTTP_HOST` | `127.0.0.1` | HTTP bind address. The image sets `0.0.0.0`. |
| `MCP_HTTP_PORT` | `8080` | HTTP port. |
| `MCP_ALLOWED_HOSTS` | unset | Optional `Host` header allowlist for `/mcp`. |
| `CONDUIT_S2S_SECRET` | unset | Required for HTTP. 32+ characters, not a placeholder (`openssl rand -hex 32`). Never logged. |
| `MCP_ALLOW_INSECURE_DEV` | unset | `1` = local development without S2S; binds 127.0.0.1 only. |
| `COVE_REQUEST_TIMEOUT_MS` | `30000` | Upstream request timeout (max 120000). |
| `COVE_MAX_RESPONSE_CHARS` | `60000` | Tool output cap (redacted first, then measured). |
| `COVE_MAX_UPSTREAM_BYTES` | `4194304` (4 MiB) | Upstream body cap, enforced while streaming (max 128 MiB). |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. Logs go to stderr and are redacted. |

See [`.env.example`](.env.example).

## Running

### stdio

```bash
npm ci --ignore-scripts && npm run build
COVE_PARTNER="Acme Corp (admin@acme.example)" COVE_USERNAME=... COVE_API_TOKEN=... node dist/index.js
```

### HTTP behind the Conduit gateway

```bash
export CONDUIT_S2S_SECRET="$(openssl rand -hex 32)"
docker compose up --build
```

`GET /health` is unauthenticated liveness only and reads no credentials. `POST /mcp` requires a valid `X-Gateway-S2S` header and, in gateway mode, the three `X-Cove-*` headers.

## Security

- Fixed upstream endpoint; no base-URL override exists, and the URL is re-checked before every request.
- Only allow-listed read methods can be sent. Every `Add*`, `Modify*`, `Remove*`, `Set*`, and `Reset*` method, and the secret-returning methods (`GetEncryptionKeyByPassphrase`, `GetAutoLoginUrl`, `GetUserPassport`, `GetAutoDeployCommandLine`, `GetRemoteClientConnectionLocator`, `EnumerateAccountRemoteAccessEndpoints`, `GetAccountInfoByToken`), and the methods that need a device password (`GetAccountInfo`, `GetAccountId`) are refused.
- Redirects are never followed; any 3xx is an error.
- Redaction matches key names by pattern (anything containing `password`, `passphrase`, `token`, `secret`, `visa`, `privatekey`, `securitycode`, `encryptionkey`, `authorization`, `apikey`, `accesskey`, `credential`, `takeoverguid`, or `autologin`, plus column `I3` with any zero padding and `QW`), whatever the value's type. String fields that hold JSON (for example profile data) are parsed and redacted the same way. Vendor error text is also scrubbed of secret-shaped fields in plain, backslash-escaped, single-quoted, and HTML-escaped form.
- The API token and the visa (a 15-minute bearer token for the API user's role) are removed by exact match from vendor error text, and the API token also from output and logs. API tokens shorter than 8 characters are refused. Unexpected internal errors are reported generically.
- HTTP fails closed without a real `CONDUIT_S2S_SECRET`; S2S verification is the fleet's shared `s2s-verify.ts`.
- Only arguments declared in a tool's schema reach the handler.

## Not covered

- `EnumerateChildPartners` takes a `range` (`OptionalRange<size_t>`) whose wire format is not documented, so it is not exposed. The guide's own sample without `range` returns `ActualChildCount` with `Children: null`, so `cove_partner_children_list` is described as a count and points the model at `cove_partners_list` or `cove_partner_tree_get` for the list itself. Use `cove_device_statistics_list` for paged device lists.
- `EnumeratePartnerProperties` is sent with no parameters, as the schema declares. `cove_user_roles_list` takes an optional `partner_id` because the guide sends `partnerId` although the schema declares no parameters; whether Cove uses it is unconfirmed.
- Before this server is unhidden, capture one live response per tool from a sandbox Cove tenant and add each as a redaction regression fixture; the current fixtures follow the official samples only.
- The MSP Billing REST API (Limited Preview) is out of scope.
- The JSON-RPC schema is labelled beta, and Cove documents no rate limits.

## Development

```bash
npm ci --ignore-scripts
npm run build
npm test
npm run lint
npm run lint:destructive
npm run typecheck
npm run smoke
```

Tests mock `fetch`; nothing calls a Cove host. `npm run smoke` starts the built stdio server and checks the 30-tool read-only surface, token validation, and ID validation without any network call.

## Verifying the image

Release images on `ghcr.io/wyre-ai/cove-mcp` are signed with
[cosign](https://docs.sigstore.dev/cosign/overview/) keyless signing (Sigstore,
GitHub OIDC) by the shared
[release workflow](https://github.com/WYRE-AI/reusable-workflows#verifying-the-image).
Releases published before signing was turned on are not signed.

**cosign v3 or later is required.** Images are signed with cosign v3, which uses
the new Sigstore bundle format; cosign v2 does not find the signature.

Resolve the tag to a digest, then verify the digest:

```bash
IMAGE=ghcr.io/wyre-ai/cove-mcp
DIGEST=$(docker buildx imagetools inspect "$IMAGE:latest" --format '{{json .Manifest.Digest}}' | tr -d '"')

cosign verify "$IMAGE@$DIGEST" \
  --certificate-identity-regexp '^https://github\.com/WYRE-AI/reusable-workflows/\.github/workflows/mcp-server-release\.yml@.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-github-workflow-repository WYRE-AI/cove-mcp \
  --certificate-github-workflow-ref refs/heads/main \
  --certificate-github-workflow-trigger push
```

Deploy by the `@sha256:...` digest, not a tag. Each release's workflow summary
prints the digest and this command with the values filled in.

## License

[Apache-2.0](LICENSE)
