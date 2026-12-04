import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { getDefaultToolset } from '../tools/index.js';
import { ALL_TOOL_DEFS } from '../tools/index.js';
import { clearEnvCredentials, jsonResponse, loginRoute, mockCove, resultRoute, rpcError, rpcResult, setEnvCredentials, textOf, type Route } from './helpers.js';

beforeEach(() => setEnvCredentials());
afterEach(() => {
  vi.unstubAllGlobals();
  clearEnvCredentials();
});

const run = (tool: string, args: Record<string, unknown> = {}) => getDefaultToolset().dispatch(tool, args);

describe('an omitted customer ID defaults to the API user\'s own customer (bound PartnerId)', () => {
  it.each([
    ['cove_partner_get', {}, 'GetPartnerInfoById', { partnerId: 100 }],
    ['cove_devices_list', {}, 'EnumerateAccounts', { partnerId: 100 }],
    ['cove_columns_list', {}, 'EnumerateColumns', { partnerId: 100 }],
    ['cove_products_list', {}, 'EnumerateProducts', { partnerId: 100 }],
    ['cove_partners_list', {}, 'EnumeratePartners', { parentPartnerId: 100 }],
    ['cove_partners_list', { fetch_recursively: true }, 'EnumeratePartners', { parentPartnerId: 100, fetchRecursively: true }],
    ['cove_users_list', {}, 'EnumerateUsers', { partnerIds: [100] }],
    ['cove_device_statistics_list', { columns: ['I1'] }, 'EnumerateAccountStatistics', { query: { PartnerId: 100, Columns: ['I1'], StartRecordNumber: 0, RecordsCount: 100 } }],
  ])('%s %j', async (tool, args, method, params) => {
    const { methodCalls } = mockCove();
    const res = await run(tool, args);
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(methodCalls().map((c) => [c.body.method, c.body.params])).toEqual([[method, params]]);
  });

  it('takes the ID from the Login result, so one Login serves the lookup and every later call', async () => {
    const { calls } = mockCove();
    await run('cove_partner_get');
    await run('cove_devices_list');
    expect(calls.filter((c) => c.body.method === 'Login')).toHaveLength(1);
    expect(calls.some((c) => c.body.method === 'GetAuthContextFromVisa')).toBe(false);
  });

  it('an explicit ID always wins and needs no lookup', async () => {
    const { calls } = mockCove();
    await run('cove_partner_get', { partner_id: 7 });
    await run('cove_users_list', { partner_ids: [7, 8] });
    await run('cove_partners_list', { parent_partner_id: 9 });
    expect(calls.filter((c) => c.body.method !== 'Login').map((c) => c.body.params)).toEqual([{ partnerId: 7 }, { partnerIds: [7, 8] }, { parentPartnerId: 9 }]);
  });

  it('still rejects a bad explicit ID instead of replacing it with the default', async () => {
    const { fetchMock } = mockCove();
    const res = await run('cove_partner_get', { partner_id: '../1' });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/partner_id/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('falls back to GetAuthContextFromVisa when Login carries no PartnerId', async () => {
    const noPartner: Route = (call) => (call.body.method === 'Login' ? jsonResponse({ id: call.body.id, jsonrpc: '2.0', result: { result: { Id: 1 } }, visa: 'visa-1' }) : undefined);
    const auth: Route = (call) => (call.body.method === 'GetAuthContextFromVisa' ? rpcResult(call, { PartnerId: 321 }) : undefined);
    const { methodCalls } = mockCove([noPartner, auth, resultRoute()]);
    const res = await run('cove_partner_get');
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(methodCalls().map((c) => [c.body.method, c.body.params])).toEqual([['GetAuthContextFromVisa', {}], ['GetPartnerInfoById', { partnerId: 321 }]]);
  });

  it('asks for an explicit ID when the API user\'s own customer cannot be determined', async () => {
    const noPartner: Route = (call) => (call.body.method === 'Login' ? jsonResponse({ id: call.body.id, jsonrpc: '2.0', result: { result: {} }, visa: 'visa-1' }) : undefined);
    const { methodCalls } = mockCove([noPartner, resultRoute(() => ({}))]);
    const res = await run('cove_partner_get');
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/Could not determine the API user's own customer ID/);
    expect(methodCalls().map((c) => c.body.method)).toEqual(['GetAuthContextFromVisa']);
  });

  it('does not invent a default for audit-log filters, which are optional by meaning', async () => {
    const { methodCalls } = mockCove();
    await run('cove_audit_actions_list', { from: 0, to: 10 });
    expect(methodCalls()[0].body.params).toEqual({ actionInfo: {}, from: 0, to: 10, countLimit: 100 });
  });

  it('no longer marks any customer ID as required, and says what the default is', () => {
    for (const name of ['cove_partner_get', 'cove_devices_list', 'cove_partners_list', 'cove_users_list', 'cove_device_statistics_list']) {
      const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === name)!.tool;
      expect(tool.inputSchema.required ?? [], name).not.toContain('partner_id');
      expect(tool.inputSchema.required ?? [], name).not.toContain('parent_partner_id');
      expect(tool.inputSchema.required ?? [], name).not.toContain('partner_ids');
      const props = tool.inputSchema.properties as Record<string, { description?: string }>;
      const idProp = props.partner_id ?? props.parent_partner_id ?? props.partner_ids;
      expect(idProp.description, name).toMatch(/API user's own customer/);
    }
  });
});

describe('13501 hint', () => {
  it('names both causes: role, or a wrong/out-of-scope partner', async () => {
    mockCove([loginRoute(), (call) => (call.body.method !== 'Login' ? rpcError(call, 13501, 'Operation failed because of security reasons') : undefined)]);
    const text = textOf(await run('cove_partner_state_get', { partner_id: 123456 }));
    expect(text).toMatch(/13501.*GetPartnerState.*role may not permit this method, or the customer \(partner\) ID or name is wrong or outside this API user's scope/s);
    expect(text).toMatch(/cove_auth_context_get/);
  });
});

describe('tool descriptions', () => {
  const description = (name: string) => ALL_TOOL_DEFS.find((d) => d.tool.name === name)!.tool.description ?? '';

  it('cove_users_list says it lists console users, not M365 users, and points to the M365 tool', () => {
    expect(description('cove_users_list')).toMatch(/management-console users/);
    expect(description('cove_users_list')).toMatch(/NOT Microsoft 365/);
    expect(description('cove_users_list')).toMatch(/cove_m365_protected_users_list/);
  });

  it('cove_device_statistics_list says the M365 columns are counts and points to the M365 tool', () => {
    expect(description('cove_device_statistics_list')).toMatch(/COUNTS only.*cove_m365_protected_users_list/s);
  });
});
