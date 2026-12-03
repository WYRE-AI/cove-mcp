/**
 * cove_m365_protected_users_list: the named Microsoft 365 users behind the
 * license counts (TM, GM, JM, D5F20) that EnumerateAccountStatistics returns.
 *
 * Read-only, two upstream calls only:
 * - GET https://api.backup.management/c2c/statistics/devices/id/{deviceId}
 *   for the per-user rows of one M365 device (account), as in N-able's
 *   published "Cove - M365 - User Cleanup Offboarding" recipe;
 * - optionally EnumerateAccountStatistics (a read-only JSON-RPC method)
 *   with the account-type filter I59==2 to find the M365 devices under a
 *   customer first.
 * The management_api and every Modify/Remove call that recipe also makes are
 * deliberately not used. Only documented per-user fields are returned (see
 * USER_FIELDS), any key containing "token" is dropped, and the whole output
 * goes through renderSafe like every other tool.
 */
import { callCove, callC2cDeviceStatistics, boundPartnerId } from '../client.js';
import { ArgumentError, CoveApiError, type CoveCredentials } from '../types.js';
import { idValue, READ_ONLY } from './endpoint.js';
import type { ToolArgs, ToolDef } from './types.js';

/** I59 (account type): 2 = Microsoft 365. */
const M365_FILTER = 'I59==2';
/** Counts that go with each device: TM billable users, GM Exchange, JM OneDrive, D5F20 SharePoint users, D19F21 shared mailboxes, D9F27 offboarded billable. */
const DEVICE_COLUMNS = ['I1', 'I18', 'I59', 'TM', 'GM', 'JM', 'D5F20', 'D19F21', 'D9F27'] as const;
const DEFAULT_DEVICES = 10;
const MAX_DEVICES = 25;
const CONCURRENCY = 4;

const DESCRIPTION =
  'List the Microsoft 365 users protected by Cove backup (the people behind the M365 license counts TM/GM/JM/D5F20 in cove_device_statistics_list): per user DisplayName, EmailAddress, Billable, Shared, and Mailbox/OneDrive/SharePoint protection status. ' +
  'Give device_id (an M365 device from cove_device_statistics_list with filter "I59==2", or the account ID in the Cove console URL) for one tenant, or partner_id (default: the API user\'s own customer) to find that customer\'s M365 devices first and list each one\'s users. ' +
  'Read-only; account tokens are never returned. Large tenants are cut to fit the response limit (use device_id and fewer devices).';

/**
 * Per-user fields this tool returns. The C2C endpoint is non-public and
 * N-able's recipe reads it from PowerShell, which ignores key case, so keys
 * are matched case-insensitively and returned as Cove spelled them. Anything
 * else a row carries is not forwarded: its NAME is listed under
 * `unprojected_fields` (values never), so contract drift is visible without
 * a new field ever reaching the caller unreviewed.
 */
const USER_FIELDS = new Set(['displayname', 'emailaddress', 'billable', 'shared', 'datasources', 'userid']);

function dropTokenKeys(value: unknown, depth = 0): unknown {
  if (depth > 32) return null;
  if (Array.isArray(value)) return value.map((v) => dropTokenKeys(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      if (/token/i.test(key)) continue;
      out[key] = dropTokenKeys(v, depth + 1);
    }
    return out;
  }
  return value;
}

function projectUser(row: unknown, dropped: Set<string>): unknown {
  if (!row || typeof row !== 'object' || Array.isArray(row)) return row;
  const out: Record<string, unknown> = {};
  for (const [key, v] of Object.entries(row as Record<string, unknown>)) {
    if (USER_FIELDS.has(key.toLowerCase())) out[key] = dropTokenKeys(v);
    else dropped.add(key);
  }
  return out;
}

/** The users of one device: the `deviceStatistics` rows from the C2C response, projected onto USER_FIELDS. */
async function usersOf(creds: CoveCredentials, deviceId: number): Promise<{ users: unknown[]; unprojected: string[] }> {
  const body = (await callC2cDeviceStatistics(creds, deviceId)) as Record<string, unknown>;
  const dropped = new Set<string>();
  let rows: unknown[] = [];
  for (const [key, v] of Object.entries(body)) {
    if (key.toLowerCase() === 'devicestatistics' && Array.isArray(v)) rows = v;
    else dropped.add(key);
  }
  const users = rows.map((r) => projectUser(r, dropped));
  return { users, unprojected: [...dropped].filter((k) => !/token/i.test(k)).sort() };
}

/** Flattens EnumerateAccountStatistics' Settings array ([{ "TM": "5" }, ...]) into one object. */
function settingsOf(item: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  if (Array.isArray(item.Settings)) {
    for (const entry of item.Settings) {
      if (entry && typeof entry === 'object' && !Array.isArray(entry)) Object.assign(out, entry);
    }
  }
  return out;
}

async function mapBounded<T, R>(items: readonly T[], limit: number, fn: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  const worker = async () => {
    for (;;) {
      const i = next++;
      if (i >= items.length) return;
      out[i] = await fn(items[i]);
    }
  };
  await Promise.all(Array.from({ length: Math.min(limit, items.length) }, worker));
  return out;
}

function optionalCount(args: ToolArgs, key: string, fallback: number, max: number, minimum: number): number {
  const value = args[key];
  if (value === undefined || value === null) return fallback;
  const n = typeof value === 'string' && /^\s*\d{1,9}\s*$/.test(value) ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isSafeInteger(n) || n < minimum) throw new ArgumentError(`"${key}" must be an integer of at least ${minimum}.`);
  return Math.min(n, max);
}

async function handler(args: ToolArgs, creds: CoveCredentials): Promise<unknown> {
  const hasDevice = args.device_id !== undefined && args.device_id !== null;
  const hasPartner = args.partner_id !== undefined && args.partner_id !== null;
  if (hasDevice && hasPartner) throw new ArgumentError('Give either "device_id" (one M365 device) or "partner_id" (find its M365 devices), not both.');

  if (hasDevice) {
    const deviceId = idValue(args.device_id, 'device_id');
    const { users, unprojected } = await usersOf(creds, deviceId);
    return { device_id: deviceId, user_count: users.length, ...(unprojected.length ? { unprojected_fields: unprojected } : {}), result: users };
  }

  const partnerId = hasPartner ? idValue(args.partner_id, 'partner_id') : await boundPartnerId(creds);
  const start = optionalCount(args, 'start_record_number', 0, 1_000_000, 0);
  const count = optionalCount(args, 'records_count', DEFAULT_DEVICES, MAX_DEVICES, 1);

  const stats = (await callCove(creds, 'EnumerateAccountStatistics', {
    query: { PartnerId: partnerId, Filter: M365_FILTER, SelectionMode: 'Merged', StartRecordNumber: start, RecordsCount: count, Columns: [...DEVICE_COLUMNS] },
  })) as { result?: unknown } | null;
  // Cove should return at most `count` rows; if it over-returns, only the first `count` are read, so the per-call bound holds.
  const rows = (Array.isArray(stats?.result) ? (stats.result as unknown[]) : []).slice(0, count);

  const seen = new Set<number>();
  const devices = rows
    .filter((r): r is Record<string, unknown> => !!r && typeof r === 'object' && !Array.isArray(r))
    .map((r) => ({ accountId: Number(r.AccountId), partnerId: r.PartnerId, counts: settingsOf(r) }))
    .filter((d) => Number.isInteger(d.accountId) && d.accountId >= 1 && d.accountId <= 2_147_483_647)
    .filter((d) => !seen.has(d.accountId) && seen.add(d.accountId));

  const result = await mapBounded(devices, CONCURRENCY, async (d) => {
    try {
      const { users, unprojected } = await usersOf(creds, d.accountId);
      return { device_id: d.accountId, partner_id: d.partnerId, counts: d.counts, user_count: users.length, ...(unprojected.length ? { unprojected_fields: unprojected } : {}), users };
    } catch (err) {
      if (!(err instanceof CoveApiError)) throw err;
      return { device_id: d.accountId, partner_id: d.partnerId, counts: d.counts, error: err.message };
    }
  });

  return {
    partner_id: partnerId,
    start_record_number: start,
    records_count: count,
    devices_returned: result.length,
    ...(result.length === 0 ? { note: 'No Microsoft 365 devices (account type I59==2) found directly under this customer. Try a child customer ID from cove_partners_list.' } : {}),
    ...(rows.length === count ? { next_start_record_number: start + count } : {}),
    result,
  };
}

export const m365ProtectedUsersTool: ToolDef = {
  tier: 'read',
  tool: {
    name: 'cove_m365_protected_users_list',
    description: DESCRIPTION,
    inputSchema: {
      type: 'object',
      properties: {
        device_id: { type: 'integer', minimum: 1, maximum: 2_147_483_647, description: 'M365 device (account) ID. Give this or partner_id, not both.' },
        partner_id: {
          type: 'integer',
          minimum: 1,
          maximum: 2_147_483_647,
          description: "Customer (partner) ID whose M365 devices to find and list. Optional: defaults to the API user's own customer. Not combined with device_id.",
        },
        start_record_number: { type: 'integer', minimum: 0, default: 0, description: 'With partner_id: zero-based offset of the first M365 device to list (default 0).' },
        records_count: {
          type: 'integer',
          minimum: 1,
          maximum: MAX_DEVICES,
          default: DEFAULT_DEVICES,
          description: `With partner_id: how many M365 devices to list users for (1-${MAX_DEVICES}, default ${DEFAULT_DEVICES}).`,
        },
      },
      additionalProperties: false,
    },
    annotations: READ_ONLY,
  },
  handler,
};
