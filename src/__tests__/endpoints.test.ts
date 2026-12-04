import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getDefaultToolset } from '../tools/index.js';
import { clearEnvCredentials, mockCove, setEnvCredentials, textOf } from './helpers.js';

beforeEach(() => setEnvCredentials());
afterEach(() => {
  vi.unstubAllGlobals();
  clearEnvCredentials();
});

/** Calls one tool against the mock and returns the single non-Login JSON-RPC body it sent. */
async function sent(tool: string, args: Record<string, unknown>) {
  const { methodCalls } = mockCove();
  const res = await getDefaultToolset().dispatch(tool, args);
  expect(res.isError, `${tool}: ${textOf(res)}`).toBeFalsy();
  const calls = methodCalls();
  expect(calls).toHaveLength(1);
  return { method: calls[0].body.method, params: calls[0].body.params };
}

/** Every tool, the Cove method it calls, and the exact params for a representative call. */
const CASES: Array<[string, Record<string, unknown>, string, Record<string, unknown>]> = [
  ['cove_auth_context_get', {}, 'GetAuthContextFromVisa', {}],
  [
    'cove_device_statistics_list',
    {
      partner_id: 123456,
      columns: ['I1', 'I14', 'I78', 'D09F00'],
      filter: "I78 =~ '*D01*'",
      excluded_partners: [7, 8],
      selection_mode: 'Merged',
      labels: [3],
      start_record_number: 50,
      records_count: 25,
      order_by: 'I1',
      totals: ['SUM(I14)'],
    },
    'EnumerateAccountStatistics',
    {
      query: {
        PartnerId: 123456,
        Columns: ['I1', 'I14', 'I78', 'D09F00'],
        Filter: "I78 =~ '*D01*'",
        ExcludedPartners: [7, 8],
        SelectionMode: 'Merged',
        Labels: [3],
        StartRecordNumber: 50,
        RecordsCount: 25,
        OrderBy: 'I1',
        Totals: ['SUM(I14)'],
      },
    },
  ],
  ['cove_devices_list', { partner_id: 123456 }, 'EnumerateAccounts', { partnerId: 123456 }],
  ['cove_device_get', { device_id: 72896 }, 'GetAccountInfoById', { accountId: 72896 }],
  ['cove_profiles_list', { partner_id: 1 }, 'EnumerateAccountProfiles', { partnerId: 1 }],
  ['cove_profile_get', { profile_id: 9 }, 'GetAccountProfileInfo', { accountProfileId: 9 }],
  [
    'cove_partners_list',
    { parent_partner_id: 12345, fetch_recursively: true, fields: [0, 1, 3, 4, 5, 8] },
    'EnumeratePartners',
    { parentPartnerId: 12345, fetchRecursively: true, fields: [0, 1, 3, 4, 5, 8] },
  ],
  [
    'cove_partner_children_list',
    { partner_id: 12345, fields: [0, 5], states: ['InProduction', 'InTrial'], name_pattern: 'Zeus', levels: ['EndCustomer'], sort_order: 'ByName' },
    'EnumerateChildPartners',
    { partnerId: 12345, fields: [0, 5], partnerFilter: { States: ['InProduction', 'InTrial'], NamePattern: 'Zeus', Levels: ['EndCustomer'], SortOrder: 'ByName' } },
  ],
  ['cove_partner_get', { partner_id: 12345 }, 'GetPartnerInfoById', { partnerId: 12345 }],
  ['cove_partner_get_by_name', { name: 'Zeus & Sons' }, 'GetPartnerInfo', { name: 'Zeus & Sons' }],
  ['cove_partner_properties_list', {}, 'EnumeratePartnerProperties', {}],
  ['cove_partner_state_get', { partner_id: 123456 }, 'GetPartnerState', { partnerId: 123456 }],
  [
    'cove_partner_tree_get',
    { partner_id: 123456, fields: [0], filter: 'Acme', children_limit: 50, levels: ['Reseller'] },
    'GetPartnerTree',
    { partnerId: 123456, fields: [0], filter: 'Acme', childrenLimit: 50, partnerFilter: { Levels: ['Reseller'] } },
  ],
  ['cove_partner_history_list', { partner_id: 123456, fields: [0, 20] }, 'GetPartnerInfoHistory', { partnerId: 123456, fields: [0, 20] }],
  ['cove_partner_ancestors_list', { partner_id: 123456 }, 'EnumerateAncestorPartners', { partnerId: 123456 }],
  ['cove_storages_list', { partner_id: 123456 }, 'EnumerateStorages', { partnerId: 123456 }],
  ['cove_storage_get', { storage_id: 100 }, 'GetStorageInfo', { storageId: 100 }],
  ['cove_storage_statistics_list', { partner_id: 123456 }, 'EnumerateStorageStatistics', { partnerId: 123456 }],
  ['cove_storage_nodes_list', { storage_id: 100 }, 'EnumerateStorageNodes', { storageId: 100 }],
  ['cove_storage_node_get', { storage_node_id: 100 }, 'GetStorageNodeInfo', { storageNodeId: 100 }],
  ['cove_storage_nodes_by_device_list', { device_ids: [135791, 135792] }, 'EnumerateStorageNodesByAccountId', { accounts: [135791, 135792] }],
  ['cove_locations_list', {}, 'EnumerateLocations', {}],
  ['cove_regions_list', {}, 'EnumerateRegions', {}],
  ['cove_users_list', { partner_ids: [123456] }, 'EnumerateUsers', { partnerIds: [123456] }],
  ['cove_user_roles_list', {}, 'EnumerateUserRoles', {}],
  [
    'cove_audit_actions_list',
    { from: 1730000000, to: 1730086400, count_limit: 200, include_all_sub_partners: true, reverse_order: true, partner_id: 5, user_id: 6, entity: 'Account', operation: 'Delete', result: 'Succeeded' },
    'EnumerateAuditActions',
    {
      actionInfo: { PartnerId: 5, UserId: 6, Entity: 'Account', Operation: 'Delete', Result: 'Succeeded' },
      from: 1730000000,
      to: 1730086400,
      countLimit: 200,
      includeAllSubPartners: true,
      reverseOrder: true,
    },
  ],
  ['cove_columns_list', { partner_id: 123456 }, 'EnumerateColumns', { partnerId: 123456 }],
  ['cove_custom_columns_list', { partner_id: 123456 }, 'EnumerateCustomColumns', { partnerId: 123456 }],
  ['cove_products_list', { partner_id: 123456, current_partner_only: false }, 'EnumerateProducts', { partnerId: 123456, currentPartnerOnly: false }],
];

describe('every tool sends the documented method and params', () => {
  it('covers all 29 JSON-RPC tools (cove_m365_protected_users_list has its own tests in m365.test.ts)', () => {
    expect(new Set(CASES.map((c) => c[0]))).toEqual(new Set(getDefaultToolset().tools.map((t) => t.name).filter((n) => n !== 'cove_m365_protected_users_list')));
  });

  it.each(CASES)('%s', async (tool, args, method, params) => {
    expect(await sent(tool, args)).toEqual({ method, params });
  });

  it('the audit feed always sends an actionInfo struct, even with no filters', async () => {
    expect(await sent('cove_audit_actions_list', { from: 0, to: 10 })).toEqual({ method: 'EnumerateAuditActions', params: { actionInfo: {}, from: 0, to: 10, countLimit: 100 } });
  });

  it('accepts IDs given as digit strings', async () => {
    expect((await sent('cove_partner_get', { partner_id: '12345' })).params).toEqual({ partnerId: 12345 });
  });
});

describe('pagination is passed through, never automatic', () => {
  it('sends start_record_number/records_count exactly and makes one call', async () => {
    const { params } = await sent('cove_device_statistics_list', { partner_id: 1, start_record_number: 1000, records_count: 100 });
    expect(params).toEqual({ query: { PartnerId: 1, StartRecordNumber: 1000, RecordsCount: 100 } });
  });

  it('caps records_count at 1000, count_limit at 1000 and children_limit at 1000', async () => {
    expect((await sent('cove_device_statistics_list', { partner_id: 1, records_count: 50_000 })).params).toEqual({ query: { PartnerId: 1, StartRecordNumber: 0, RecordsCount: 1000 } });
    expect((await sent('cove_audit_actions_list', { from: 0, to: 1, count_limit: 99_999 })).params).toMatchObject({ countLimit: 1000 });
    expect((await sent('cove_partner_tree_get', { partner_id: 1, children_limit: 5000 })).params).toMatchObject({ childrenLimit: 1000 });
  });
});

describe('arrays are sent as JSON arrays of integers', () => {
  it('de-duplicates ID sets and keeps order', async () => {
    expect((await sent('cove_users_list', { partner_ids: [3, 1, 3, '2'] })).params).toEqual({ partnerIds: [3, 1, 2] });
  });
});

describe('argument validation (no upstream call on failure)', () => {
  async function refused(tool: string, args: Record<string, unknown>, why: RegExp) {
    const { calls } = mockCove();
    const res = await getDefaultToolset().dispatch(tool, args);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(why);
    expect(calls).toHaveLength(0);
  }

  it.each(['../1', '1/2', '..', '%2e%2e', '1%2F2', '1 OR 1=1', '12a', '-1', '0', '1.5', '2147483648', '', ' ', '\u0000'])(
    'rejects partner_id %j',
    async (value) => {
      await refused('cove_partner_get', { partner_id: value }, /Invalid "partner_id": must be a positive integer ID/);
    },
  );

  it.each([[-5], [1.5], [0], [Number.NaN], [{}], [[1]], [true]])('rejects device_id %j', async (value) => {
    await refused('cove_device_get', { device_id: value }, /Invalid "device_id"/);
  });

  it('rejects a bad ID inside an ID array', async () => {
    await refused('cove_users_list', { partner_ids: [1, '../2'] }, /partner_ids\[1\]/);
    await refused('cove_users_list', { partner_ids: [] }, /at least one ID/);
    await refused('cove_users_list', { partner_ids: Array.from({ length: 101 }, (_, i) => i + 1) }, /at most 100/);
  });

  it('requires required params', async () => {
    await refused('cove_storage_get', {}, /"storage_id" is required/);
    await refused('cove_audit_actions_list', { from: 0 }, /"to" is required/);
  });

  it('validates enums', async () => {
    await refused('cove_device_statistics_list', { partner_id: 1, selection_mode: 'merged' }, /must be one of: Merged, PerInstallation/);
    await refused('cove_partner_children_list', { partner_id: 1, states: ['Undefined'] }, /states\[0\]/);
    await refused('cove_partners_list', { parent_partner_id: 1, fields: [2] }, /fields\[0\]/);
    await refused('cove_audit_actions_list', { from: 0, to: 1, operation: 'Nuke' }, /operation/);
  });

  it('rejects malformed column codes and control characters in strings', async () => {
    await refused('cove_device_statistics_list', { partner_id: 1, columns: ['I1;DROP'] }, /invalid format/);
    await refused('cove_device_statistics_list', { partner_id: 1, filter: "I1 =~ 'a'\n" }, /control characters/);
    await refused('cove_partner_get_by_name', { name: 'x'.repeat(1001) }, /too long/);
  });

  it.each([
    { columns: ['I1', 'I3'] },
    { columns: ['qw'] },
    { filter: "I3 =~ 'a*'" },
    { order_by: 'I3' },
    { totals: ['COUNT(I3)'] },
  ])('refuses the device password column I3/QW: %j', async (extra) => {
    await refused('cove_device_statistics_list', { partner_id: 1, ...extra }, /I3\/QW \(device password\)/);
  });

  it('does not mistake other columns containing "I3" for the password column', async () => {
    expect((await sent('cove_device_statistics_list', { partner_id: 1, columns: ['I32', 'D01F03'] })).params).toEqual({
      query: { PartnerId: 1, Columns: ['I32', 'D01F03'], StartRecordNumber: 0, RecordsCount: 100 },
    });
  });

  it('rejects non-boolean booleans', async () => {
    await refused('cove_partners_list', { parent_partner_id: 1, fetch_recursively: 'yes' }, /true or false/);
  });
});
