import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { c2cDeviceUrl } from '../client.js';
import { getDefaultToolset } from '../tools/index.js';
import { VERSION } from '../version.js';
import {
  clearEnvCredentials,
  jsonResponse,
  loginRoute,
  mockCove,
  rpcError,
  rpcResult,
  setEnvCredentials,
  textOf,
  type RecordedCall,
  type Route,
} from './helpers.js';

const TOOL = 'cove_m365_protected_users_list';
const C2C = (id: number) => `https://api.backup.management/c2c/statistics/devices/id/${id}`;

beforeEach(() => setEnvCredentials());
afterEach(() => {
  vi.unstubAllGlobals();
  clearEnvCredentials();
});

const USERS = [
  { DisplayName: 'Ada Lovelace', EmailAddress: 'ada@client.example', Billable: 'Billable', shared: ['FALSE'], datasources: { status: ['protected', 'protected', 'unprotected'] }, UserId: 'u-1' },
  { DisplayName: 'Shared Inbox', EmailAddress: 'shared@client.example', Billable: '', shared: ['TRUE'], datasources: { status: ['protected', 'unprotected', 'unprotected'] }, UserId: 'u-2' },
];

/** Answers GETs under /c2c/ with the handler; everything else falls through to the next route. */
function c2c(handler: (call: RecordedCall) => Response): Route {
  return (call) => (call.url.pathname.startsWith('/c2c/') ? handler(call) : undefined);
}

/** EnumerateAccountStatistics answers with the given device rows. */
function statsRoute(rows: Array<{ id: number; counts?: Record<string, string> }>, partnerId = 100): Route {
  return (call) =>
    call.body.method === 'EnumerateAccountStatistics'
      ? rpcResult(call, rows.map((r) => ({ AccountId: r.id, PartnerId: partnerId, Settings: Object.entries({ I59: '2', ...(r.counts ?? {}) }).map(([k, v]) => ({ [k]: v })) })))
      : undefined;
}

const parse = (text: string) => JSON.parse(text) as Record<string, any>;

describe('one device (device_id)', () => {
  it('GETs exactly the fixed C2C URL with the visa as a Bearer header and returns the users', async () => {
    const { calls } = mockCove([loginRoute(), c2c(() => jsonResponse({ deviceStatistics: USERS }))]);
    const res = await getDefaultToolset().dispatch(TOOL, { device_id: 72896 });
    expect(res.isError, textOf(res)).toBeFalsy();

    const gets = calls.filter((c) => c.httpMethod === 'GET');
    expect(gets).toHaveLength(1);
    expect(gets[0].url.href).toBe(C2C(72896));
    expect(gets[0].redirect).toBe('manual');
    expect(gets[0].rawBody).toBe('');
    expect(gets[0].headers).toEqual({ accept: 'application/json', 'user-agent': `cove-mcp/${VERSION}`, authorization: 'Bearer visa-1' });
    // Login is the only POST; no other JSON-RPC method ran.
    expect(calls.filter((c) => c.httpMethod === 'POST').map((c) => c.body.method)).toEqual(['Login']);

    const out = parse(textOf(res));
    expect(out.device_id).toBe(72896);
    expect(out.user_count).toBe(2);
    expect(out.result.map((u: any) => u.EmailAddress)).toEqual(['ada@client.example', 'shared@client.example']);
    expect(out.result[0].datasources.status).toEqual(['protected', 'protected', 'unprotected']);
  });

  it('never returns an account token, at any depth, whatever its casing', async () => {
    const leaky = [{ ...USERS[0], AccountToken: 'not-a-real-secret-aaaa', datasources: { Token: 'not-a-real-secret-bbbb', keep: 'ok', deep: [{ accountToken: 'not-a-real-secret-eeee', status: 'ok2' }] } }];
    mockCove([loginRoute(), c2c(() => jsonResponse({ deviceStatistics: leaky, accountToken: 'not-a-real-secret-cccc' }))]);
    const text = textOf(await getDefaultToolset().dispatch(TOOL, { device_id: 5 }));
    expect(text).not.toMatch(/not-a-real-secret/);
    expect(text).not.toMatch(/token/i);
    expect(text).toContain('"keep":"ok"');
    expect(text).toContain('"status":"ok2"');
    expect(text).toContain('ada@client.example');
  });

  it('returns only the documented per-user fields; any other field is listed by name, never by value', async () => {
    const rows = [{ ...USERS[0], LicenseKey: 'not-a-real-value-1', Notes: { x: 'not-a-real-value-2' } }];
    mockCove([loginRoute(), c2c(() => jsonResponse({ deviceStatistics: rows, summary: { total: 1 }, Token: 'not-a-real-secret-dddd' }))]);
    const text = textOf(await getDefaultToolset().dispatch(TOOL, { device_id: 5 }));
    expect(text).not.toMatch(/not-a-real/);
    const out = parse(text);
    expect(out.unprojected_fields).toEqual(['LicenseKey', 'Notes', 'summary']);
    expect(Object.keys(out.result[0]).sort()).toEqual(['Billable', 'DisplayName', 'EmailAddress', 'UserId', 'datasources', 'shared']);
  });

  it('matches field names and the deviceStatistics key case-insensitively and keeps Cove\'s spelling', async () => {
    const camel = [{ displayName: 'Grace Hopper', emailAddress: 'grace@client.example', billable: 'Billable', userId: 'u-9', shared: ['FALSE'], datasources: { status: ['protected'] } }];
    mockCove([loginRoute(), c2c(() => jsonResponse({ DeviceStatistics: camel }))]);
    const out = parse(textOf(await getDefaultToolset().dispatch(TOOL, { device_id: 5 })));
    expect(out.user_count).toBe(1);
    expect(out.unprojected_fields).toBeUndefined();
    expect(out.result[0]).toMatchObject({ displayName: 'Grace Hopper', emailAddress: 'grace@client.example', userId: 'u-9' });
  });

  it('a response without a device list yields no users and names what it did carry', async () => {
    mockCove([loginRoute(), c2c(() => jsonResponse({ somethingNew: [1, 2] }))]);
    const out = parse(textOf(await getDefaultToolset().dispatch(TOOL, { device_id: 5 })));
    expect(out).toMatchObject({ user_count: 0, result: [], unprojected_fields: ['somethingNew'] });
  });

  it.each(['../1', '1/../2', '0', '-3', '1.5', 'abc', '99999999999', '72896?x=1'])('refuses device_id %j before any request', async (device_id) => {
    const { fetchMock } = mockCove();
    const res = await getDefaultToolset().dispatch(TOOL, { device_id });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/device_id/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('refuses device_id together with partner_id, before any request', async () => {
    const { fetchMock } = mockCove();
    const res = await getDefaultToolset().dispatch(TOOL, { device_id: 1, partner_id: 2 });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/either "device_id".*or "partner_id"/);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('does not follow a redirect from the C2C host', async () => {
    const { calls } = mockCove([loginRoute(), c2c(() => new Response(null, { status: 302, headers: { location: 'https://evil.example.net/steal' } }))]);
    const res = await getDefaultToolset().dispatch(TOOL, { device_id: 5 });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/redirect.*refusing/);
    expect(calls.every((c) => c.url.origin === 'https://api.backup.management')).toBe(true);
  });

  it('removes the visa from vendor error text', async () => {
    mockCove([loginRoute(), c2c(() => new Response('denied for Bearer visa-1 (visa-1)', { status: 403 }))]);
    const res = await getDefaultToolset().dispatch(TOOL, { device_id: 5 });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 403/);
    expect(textOf(res)).not.toContain('visa-1');
  });

  it('logs in again once on a 401 and retries with the new visa', async () => {
    let gets = 0;
    const { calls } = mockCove([loginRoute(), c2c(() => (++gets === 1 ? new Response('expired', { status: 401 }) : jsonResponse({ deviceStatistics: USERS })))]);
    const res = await getDefaultToolset().dispatch(TOOL, { device_id: 5 });
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls.filter((c) => c.httpMethod === 'GET').map((c) => c.headers.authorization)).toEqual(['Bearer visa-1', 'Bearer visa-2']);
    expect(calls.filter((c) => c.body.method === 'Login')).toHaveLength(2);
  });

  it('gives up after one retry when the 401 persists', async () => {
    const { calls } = mockCove([loginRoute(), c2c(() => new Response('no', { status: 401 }))]);
    const res = await getDefaultToolset().dispatch(TOOL, { device_id: 5 });
    expect(res.isError).toBe(true);
    expect(calls.filter((c) => c.httpMethod === 'GET')).toHaveLength(2);
  });

  it('is read-only annotated and offers no way to name a method, URL, or token', () => {
    const tool = getDefaultToolset().tools.find((t) => t.name === TOOL)!;
    expect(tool.annotations).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    expect(Object.keys(tool.inputSchema.properties ?? {}).sort()).toEqual(['device_id', 'partner_id', 'records_count', 'start_record_number']);
    expect(tool.inputSchema.additionalProperties).toBe(false);
    expect(tool.inputSchema.required).toBeUndefined();
  });
});

describe("a customer's M365 devices (partner_id, or the API user's own)", () => {
  it('defaults to the bound PartnerId, filters I59==2, then reads each device once', async () => {
    const { calls } = mockCove([loginRoute(), statsRoute([{ id: 11, counts: { TM: '2', GM: '2' } }, { id: 12 }]), c2c((call) => jsonResponse({ deviceStatistics: USERS.slice(0, call.url.pathname.endsWith('/11') ? 2 : 1) }))]);
    const res = await getDefaultToolset().dispatch(TOOL, {});
    expect(res.isError, textOf(res)).toBeFalsy();

    const stats = calls.find((c) => c.body.method === 'EnumerateAccountStatistics')!;
    expect(stats.body.params).toEqual({
      query: {
        PartnerId: 100,
        Filter: 'I59==2',
        SelectionMode: 'Merged',
        StartRecordNumber: 0,
        RecordsCount: 10,
        Columns: ['I1', 'I18', 'I59', 'TM', 'GM', 'JM', 'D5F20', 'D19F21', 'D9F27'],
      },
    });
    expect(calls.filter((c) => c.httpMethod === 'GET').map((c) => c.url.href).sort()).toEqual([C2C(11), C2C(12)]);

    const out = parse(textOf(res));
    expect(out).toMatchObject({ partner_id: 100, devices_returned: 2 });
    expect(out.result.map((d: any) => [d.device_id, d.user_count])).toEqual([
      [11, 2],
      [12, 1],
    ]);
    expect(out.result[0].counts).toMatchObject({ I59: '2', TM: '2', GM: '2' });
  });

  it('uses an explicit partner_id and does not look up the bound one', async () => {
    const { calls } = mockCove([loginRoute(), statsRoute([]), c2c(() => jsonResponse({ deviceStatistics: [] }))]);
    const out = parse(textOf(await getDefaultToolset().dispatch(TOOL, { partner_id: 555, start_record_number: 10, records_count: 3 })));
    const stats = calls.find((c) => c.body.method === 'EnumerateAccountStatistics')!;
    expect(stats.body.params).toMatchObject({ query: { PartnerId: 555, StartRecordNumber: 10, RecordsCount: 3 } });
    expect(calls.some((c) => c.body.method === 'GetAuthContextFromVisa')).toBe(false);
    expect(out.note).toMatch(/No Microsoft 365 devices/);
    expect(out.result).toEqual([]);
  });

  it('caps records_count at 25 and suggests the next page when the page is full', async () => {
    const rows = Array.from({ length: 25 }, (_, i) => ({ id: i + 1 }));
    const { calls } = mockCove([loginRoute(), statsRoute(rows), c2c(() => jsonResponse({ deviceStatistics: [] }))]);
    const out = parse(textOf(await getDefaultToolset().dispatch(TOOL, { records_count: 9999 })));
    expect(calls.find((c) => c.body.method === 'EnumerateAccountStatistics')!.body.params).toMatchObject({ query: { RecordsCount: 25 } });
    expect(out.next_start_record_number).toBe(25);
  });

  it('reads at most records_count devices and each device once, even if Cove over-returns or repeats rows', async () => {
    const rows = [{ id: 1 }, { id: 1 }, { id: 2 }, { id: 3 }, { id: 4 }];
    const { calls } = mockCove([loginRoute(), statsRoute(rows), c2c(() => jsonResponse({ deviceStatistics: [] }))]);
    const out = parse(textOf(await getDefaultToolset().dispatch(TOOL, { records_count: 3 })));
    expect(calls.filter((c) => c.httpMethod === 'GET').map((c) => c.url.href).sort()).toEqual([C2C(1), C2C(2)]);
    expect(out.devices_returned).toBe(2);
    expect(out.next_start_record_number).toBe(3);
  });

  it('offers the next page whenever Cove returned a full page, even if some rows were unusable', async () => {
    mockCove([
      loginRoute(),
      (call) => (call.body.method === 'EnumerateAccountStatistics' ? rpcResult(call, [{ AccountId: 0 }, { AccountId: 51 }]) : undefined),
      c2c(() => jsonResponse({ deviceStatistics: [] })),
    ]);
    const out = parse(textOf(await getDefaultToolset().dispatch(TOOL, { records_count: 2 })));
    expect(out.devices_returned).toBe(1);
    expect(out.next_start_record_number).toBe(2);
  });

  it('reports a failing device in place and still returns the others', async () => {
    mockCove([loginRoute(), statsRoute([{ id: 21 }, { id: 22 }]), c2c((call) => (call.url.pathname.endsWith('/21') ? new Response('nope', { status: 404 }) : jsonResponse({ deviceStatistics: USERS })))]);
    const res = await getDefaultToolset().dispatch(TOOL, {});
    expect(res.isError, textOf(res)).toBeFalsy();
    const out = parse(textOf(res));
    expect(out.result[0]).toMatchObject({ device_id: 21 });
    expect(out.result[0].error).toMatch(/HTTP 404/);
    expect(out.result[1]).toMatchObject({ device_id: 22, user_count: 2 });
  });

  it('skips rows without a usable AccountId instead of building a URL from them', async () => {
    const { calls } = mockCove([
      loginRoute(),
      (call) => (call.body.method === 'EnumerateAccountStatistics' ? rpcResult(call, [{ AccountId: '../1' }, { AccountId: 0 }, { AccountId: 31 }, {}]) : undefined),
      c2c(() => jsonResponse({ deviceStatistics: [] })),
    ]);
    await getDefaultToolset().dispatch(TOOL, {});
    expect(calls.filter((c) => c.httpMethod === 'GET').map((c) => c.url.href)).toEqual([C2C(31)]);
  });

  it('surfaces a Cove refusal from the device search as a tool error with the widened 13501 hint', async () => {
    mockCove([loginRoute(), (call) => (call.body.method === 'EnumerateAccountStatistics' ? rpcError(call, 13501, 'Operation failed because of security reasons') : undefined)]);
    const res = await getDefaultToolset().dispatch(TOOL, { partner_id: 1 });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/13501.*role may not permit.*wrong or outside/s);
  });

  it('only ever calls the two fixed Cove URL shapes', async () => {
    const { calls } = mockCove([loginRoute(), statsRoute([{ id: 41 }]), c2c(() => jsonResponse({ deviceStatistics: USERS }))]);
    await getDefaultToolset().dispatch(TOOL, {});
    for (const c of calls) {
      expect(c.url.origin).toBe('https://api.backup.management');
      expect(c.httpMethod === 'POST' ? c.url.pathname : c.url.pathname.replace(/\d+$/, 'N')).toMatch(/^(\/jsonapi|\/c2c\/statistics\/devices\/id\/N)$/);
      expect(c.url.search).toBe('');
    }
  });
});

describe('c2cDeviceUrl', () => {
  it('builds the one allowed URL from an integer', () => {
    expect(c2cDeviceUrl(1).href).toBe(C2C(1));
    expect(c2cDeviceUrl(2_147_483_647).href).toBe(C2C(2_147_483_647));
  });

  it.each([0, -1, 1.5, Number.NaN, Number.POSITIVE_INFINITY, 2_147_483_648, '7' as unknown as number, null as unknown as number])('refuses %j', (value) => {
    expect(() => c2cDeviceUrl(value)).toThrow(/Invalid device ID/);
  });
});
