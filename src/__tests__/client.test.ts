import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { InMemoryTransport } from '@modelcontextprotocol/sdk/inMemory.js';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { callCove, resolveCredentials, runWithCredentials, VISA_TTL_MS } from '../client.js';
import { lockGatewayMode, resetGatewayLock } from '../config.js';
import { createServer } from '../server.js';
import { getDefaultToolset } from '../tools/index.js';
import { ArgumentError } from '../types.js';
import { logger } from '../utils/logger.js';
import { VERSION } from '../version.js';
import {
  always,
  clearEnvCredentials,
  COVE_URL,
  FAKE_API_TOKEN,
  FAKE_CREDS,
  FAKE_ENV_API_TOKEN,
  FAKE_PARTNER,
  FAKE_USERNAME,
  jsonResponse,
  loginRoute,
  mockCove,
  resultRoute,
  rpcError,
  rpcResult,
  setEnvCredentials,
  textOf,
  type Route,
} from './helpers.js';

const STATE = 'cove_partner_state_get';
const stateArgs = { partner_id: 123456 };

let logSpy: ReturnType<typeof vi.spyOn>;
const logged = () => logSpy.mock.calls.map((c) => c.map(String).join(' ')).join('\n');

beforeEach(() => {
  setEnvCredentials();
  process.env.LOG_LEVEL = 'debug';
  logSpy = vi.spyOn(console, 'error').mockImplementation(() => {});
});
afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  resetGatewayLock();
  clearEnvCredentials();
  delete process.env.AUTH_MODE;
  process.env.LOG_LEVEL = 'error';
});

describe('upstream request contract', () => {
  it('sends exactly content-type, accept, user-agent; POST to the fixed URL; redirect: manual; no credential header', async () => {
    const { calls } = mockCove();
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(calls).toHaveLength(2);
    for (const call of calls) {
      expect(call.url.href).toBe(COVE_URL);
      expect(call.httpMethod).toBe('POST');
      expect(call.redirect).toBe('manual');
      expect(call.headers).toEqual({ 'content-type': 'application/json', accept: 'application/json', 'user-agent': `cove-mcp/${VERSION}` });
    }
  });

  it('Login carries partner, username and the API token as password; nothing else', async () => {
    const { calls } = mockCove();
    await getDefaultToolset().dispatch(STATE, stateArgs);
    const login = calls[0].body;
    expect(login).toEqual({ jsonrpc: '2.0', method: 'Login', params: { partner: FAKE_PARTNER, username: FAKE_USERNAME, password: FAKE_API_TOKEN }, id: login.id });
    expect(login.id).toMatch(/^cove-mcp-[0-9a-f-]{36}$/);
  });

  it('method calls carry the visa in the body and never the token', async () => {
    const { calls } = mockCove();
    await getDefaultToolset().dispatch(STATE, stateArgs);
    const call = calls[1];
    expect(call.body).toEqual({ jsonrpc: '2.0', visa: 'visa-1', method: 'GetPartnerState', params: { partnerId: 123456 }, id: call.body.id });
    expect(call.rawBody).not.toContain(FAKE_API_TOKEN);
  });

  it('reports the package version in user-agent', () => {
    expect(VERSION).toMatch(/^\d+\.\d+\.\d+/);
  });
});

describe('visa session', () => {
  it('logs in once and reuses the visa, rolling it forward from each response', async () => {
    const { calls } = mockCove();
    const ts = getDefaultToolset();
    await ts.dispatch(STATE, stateArgs);
    await ts.dispatch('cove_regions_list', {});
    await ts.dispatch(STATE, stateArgs);
    expect(calls.map((c) => c.body.method)).toEqual(['Login', 'GetPartnerState', 'EnumerateRegions', 'GetPartnerState']);
    expect(calls.map((c) => c.body.visa)).toEqual([undefined, 'visa-1', 'rolled-GetPartnerState', 'rolled-EnumerateRegions']);
  });

  it('logs in again once the visa is 14 minutes old (Cove expires it at 15)', async () => {
    const { calls } = mockCove();
    const now = Date.now();
    const clock = vi.spyOn(Date, 'now').mockReturnValue(now);
    const ts = getDefaultToolset();
    await ts.dispatch(STATE, stateArgs);
    clock.mockReturnValue(now + VISA_TTL_MS - 1);
    await ts.dispatch(STATE, stateArgs);
    clock.mockReturnValue(now + 2 * VISA_TTL_MS);
    await ts.dispatch(STATE, stateArgs);
    expect(calls.map((c) => c.body.method)).toEqual(['Login', 'GetPartnerState', 'GetPartnerState', 'Login', 'GetPartnerState']);
    expect(calls[4].body.visa).toBe('visa-2');
  });

  it('on error 1701 (visa invalid) logs in again and retries once', async () => {
    let rejected = false;
    const reject1701: Route = (call) => {
      if (call.body.method === 'GetPartnerState' && !rejected) {
        rejected = true;
        return rpcError(call, 1701, 'Visa is inconsistent/corrupted.');
      }
      return undefined;
    };
    const { calls } = mockCove([loginRoute(), reject1701, resultRoute(() => 'InProduction')]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError, textOf(res)).toBeFalsy();
    expect(JSON.parse(textOf(res))).toEqual({ result: 'InProduction' });
    expect(calls.map((c) => [c.body.method, c.body.visa])).toEqual([
      ['Login', undefined],
      ['GetPartnerState', 'visa-1'],
      ['Login', undefined],
      ['GetPartnerState', 'visa-2'],
    ]);
  });

  it('a second 1701 after re-login is a clear error, not a loop', async () => {
    const { calls } = mockCove([loginRoute(), always((call) => rpcError(call, 1701, 'Visa is inconsistent/corrupted.'))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/1701/);
    expect(textOf(res)).toMatch(/rejected even after logging in again/);
    expect(calls).toHaveLength(4);
  });

  it('concurrent calls for one tenant share a single Login', async () => {
    const slowLogin: Route = async (call) => {
      if (call.body.method !== 'Login') return undefined;
      await new Promise((r) => setTimeout(r, 20));
      return jsonResponse({ id: call.body.id, jsonrpc: '2.0', result: { result: {} }, visa: 'visa-shared' });
    };
    const { calls } = mockCove([slowLogin, resultRoute()]);
    const ts = getDefaultToolset();
    const results = await Promise.all(Array.from({ length: 8 }, () => ts.dispatch(STATE, stateArgs)));
    expect(results.every((r) => !r.isError)).toBe(true);
    expect(calls.filter((c) => c.body.method === 'Login')).toHaveLength(1);
    expect(calls.filter((c) => c.body.method === 'GetPartnerState').every((c) => c.body.visa === 'visa-shared')).toBe(true);
  });

  it('different credential tuples never share a visa', async () => {
    const byToken: Route = (call) =>
      call.body.method === 'Login'
        ? jsonResponse({ id: call.body.id, jsonrpc: '2.0', result: { result: {} }, visa: `visa-for-${String(call.body.params?.password)}` })
        : undefined;
    const { calls } = mockCove([byToken, always((call) => rpcResult(call, call.body.visa, call.body.visa))]);
    const a = await callCove({ ...FAKE_CREDS, apiToken: 'token-tenant-a' }, 'GetPartnerState', { partnerId: 1 });
    const b = await callCove({ ...FAKE_CREDS, apiToken: 'token-tenant-b' }, 'GetPartnerState', { partnerId: 1 });
    const c = await callCove({ ...FAKE_CREDS, partner: 'Other Partner', apiToken: 'token-tenant-a' }, 'GetPartnerState', { partnerId: 1 });
    expect(a).toEqual({ result: 'visa-for-token-tenant-a' });
    expect(b).toEqual({ result: 'visa-for-token-tenant-b' });
    expect(c).toEqual({ result: 'visa-for-token-tenant-a' });
    expect(calls.filter((x) => x.body.method === 'Login')).toHaveLength(3);
  });

  it('a Login that returns no visa is an error', async () => {
    mockCove([always((call) => jsonResponse({ id: call.body.id, jsonrpc: '2.0', result: { result: {} } }))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/no usable visa/);
  });
});

describe('read-only method allow-list', () => {
  it.each(['AddPartner', 'ModifyAccount', 'ModifyAccountsBatch', 'RemoveAccount', 'RemovePartner', 'SetPartnerState', 'ResetPassword', 'GetEncryptionKeyByPassphrase', 'GetAutoLoginUrl', 'GetUserPassport', 'GetAccountInfo', 'GetAccountId', 'Login', 'getPartnerState'])(
    'refuses %s before any request',
    async (method) => {
      const { calls } = mockCove();
      await expect(callCove(FAKE_CREDS, method, {})).rejects.toBeInstanceOf(ArgumentError);
      expect(calls).toHaveLength(0);
    },
  );
});

describe('credential validation', () => {
  it.each([
    ['token with a newline', { apiToken: 'abc\r\nX-Injected: 1' }, /invalid characters/],
    ['token with a space', { apiToken: 'abc def' }, /invalid characters/],
    ['partner with a control character', { partner: 'Acme\u0000' }, /control characters/],
    ['empty username', { username: '  ' }, /username/],
  ])('rejects %s without calling upstream', async (_label, override, why) => {
    const { calls } = mockCove();
    const res = await runWithCredentials({ ...FAKE_CREDS, ...override }, () => getDefaultToolset().dispatch(STATE, stateArgs));
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(why);
    expect(textOf(res)).not.toContain('X-Injected');
    expect(calls).toHaveLength(0);
  });

  it('reports missing env credentials clearly in stdio mode', async () => {
    clearEnvCredentials();
    const { calls } = mockCove();
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/COVE_PARTNER, COVE_USERNAME, and COVE_API_TOKEN/);
    expect(calls).toHaveLength(0);
  });
});

describe('redirects', () => {
  it.each([301, 302, 303, 307, 308])('refuses HTTP %i and never follows Location', async (status) => {
    const { calls } = mockCove([always(() => new Response(null, { status, headers: { location: 'https://evil.example.net/steal' } }))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(new RegExp(`redirect \\(HTTP ${status}\\)`));
    expect(calls).toHaveLength(1);
    expect(calls[0].url.hostname).toBe('api.backup.management');
  });
});

describe('error mapping', () => {
  it('a bad Login (2100) says how to fix partner/username/token and includes the request id', async () => {
    const { calls } = mockCove([always((call) => rpcError(call, 2100, 'Unknown partner/username or bad password'))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    const text = textOf(res);
    expect(text).toMatch(/Cove API error 2100 \(JSON-RPC -32603\) on Login/);
    expect(text).toMatch(/full customer name exactly as shown/);
    expect(text).toContain('Unknown partner/username or bad password');
    expect(text).toContain(`(request_id: ${calls[0].body.id})`);
  });

  it('13501 explains the role may not permit the method', async () => {
    const { calls } = mockCove([loginRoute(), always((call) => rpcError(call, 13501, 'Operation failed because of security reasons'))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(textOf(res)).toMatch(/13501.*GetPartnerState.*role may not permit/);
    expect(textOf(res)).toContain(`(request_id: ${calls[1].body.id})`);
  });

  it('an unknown JSON-RPC error keeps code, data, message and request id', async () => {
    mockCove([loginRoute(), always((call) => rpcError(call, 4242, 'Partner not found', -32000))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(textOf(res)).toMatch(/^Error: Cove API error 4242 \(JSON-RPC -32000\) on GetPartnerState\. Partner not found \(request_id: cove-mcp-/);
  });

  it.each([
    [500, /HTTP 500/],
    [502, /HTTP 502/],
    [401, /access denied/],
  ])('HTTP %i surfaces status, body and the upstream request id header', async (status, re) => {
    mockCove([always(() => new Response('<html>upstream says no</html>', { status, headers: { 'x-request-id': 'req-hdr-1' } }))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(re);
    expect(textOf(res)).toContain('upstream says no');
    expect(textOf(res)).toContain('(request_id: req-hdr-1)');
  });

  it('includes Retry-After on 429', async () => {
    mockCove([always(() => new Response('slow down', { status: 429, headers: { 'retry-after': '17' } }))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(textOf(res)).toMatch(/rate limited/);
    expect(textOf(res)).toMatch(/Retry after 17s/);
  });

  it('a non-JSON 200 body is an error', async () => {
    mockCove([loginRoute(), always(() => new Response('not json', { status: 200 }))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(textOf(res)).toMatch(/non-JSON body for GetPartnerState/);
  });

  it('maps a network failure to a clear error', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('fetch failed'); }));
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/could not reach/i);
  });

  it('refuses an oversized upstream body', async () => {
    process.env.COVE_MAX_UPSTREAM_BYTES = '1024';
    try {
      mockCove([loginRoute(), always((call) => rpcResult(call, 'x'.repeat(4096)))]);
      const res = await getDefaultToolset().dispatch(STATE, stateArgs);
      expect(res.isError).toBe(true);
      expect(textOf(res)).toMatch(/exceeded 1024 bytes/);
    } finally {
      delete process.env.COVE_MAX_UPSTREAM_BYTES;
    }
  });
});

describe('the API token never leaks', () => {
  it('is redacted when Cove echoes it in an error message, and absent from logs', async () => {
    mockCove([always((call) => rpcError(call, 2100, `bad password ${FAKE_API_TOKEN}`))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_API_TOKEN);
    expect(textOf(res)).toContain('[REDACTED]');
    expect(logged()).not.toContain(FAKE_API_TOKEN);
  });

  it('is redacted from successful output that happens to contain it', async () => {
    mockCove([loginRoute(), resultRoute(() => ({ note: `token=${FAKE_API_TOKEN}` }))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(textOf(res)).not.toContain(FAKE_API_TOKEN);
  });

  it('a gateway (header) token is redacted from errors and logs too', async () => {
    const GATEWAY_TOKEN = 'gw-token-only-in-header-Zx81';
    lockGatewayMode();
    clearEnvCredentials();
    mockCove([always((call) => jsonResponse({ id: call.body.id, error: { code: -32603, data: 9, message: `boom ${GATEWAY_TOKEN}` } }))]);
    const res = await runWithCredentials({ ...FAKE_CREDS, apiToken: GATEWAY_TOKEN }, () => getDefaultToolset().dispatch(STATE, stateArgs));
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(GATEWAY_TOKEN);
    expect(logged()).not.toContain(GATEWAY_TOKEN);
  });

  it('the logger redacts the per-request gateway token by exact match', () => {
    const SHORT = 'gwtk9';
    lockGatewayMode();
    clearEnvCredentials();
    runWithCredentials({ ...FAKE_CREDS, apiToken: SHORT }, () => {
      logger.warn(`message with ${SHORT}`, { echoed: SHORT });
    });
    expect(logSpy).toHaveBeenCalled();
    expect(logged()).not.toContain(SHORT);
    expect(logged()).toContain('[REDACTED]');
  });

  it('an unexpected internal error never echoes raw error text', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new Error(`socket closed for ${FAKE_API_TOKEN}`); }));
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).not.toContain(FAKE_API_TOKEN);
    expect(logged()).not.toContain(FAKE_API_TOKEN);
  });

  it('nothing logged during a full successful call contains the token or a visa', async () => {
    mockCove();
    await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(logSpy).toHaveBeenCalled();
    expect(logged()).not.toContain(FAKE_API_TOKEN);
    expect(logged()).not.toMatch(/visa-1|rolled-/);
  });

  it('the visa never appears in tool output', async () => {
    mockCove();
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(textOf(res)).not.toMatch(/visa-1|rolled-/);
  });
});

describe('credential source', () => {
  it('stdio/env mode reads COVE_PARTNER, COVE_USERNAME, COVE_API_TOKEN', () => {
    expect(resolveCredentials()).toEqual(FAKE_CREDS);
  });

  it('gateway mode never falls back to the environment', async () => {
    setEnvCredentials(FAKE_ENV_API_TOKEN);
    process.env.AUTH_MODE = 'gateway';
    expect(() => resolveCredentials()).toThrow(/X-Cove-Partner, X-Cove-Username, and X-Cove-Api-Token/);
    const { calls } = mockCove();
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(calls).toHaveLength(0);
  });

  it('gateway mode uses the per-request credentials, not env', async () => {
    setEnvCredentials(FAKE_ENV_API_TOKEN);
    lockGatewayMode();
    const { calls } = mockCove();
    const res = await runWithCredentials(FAKE_CREDS, () => getDefaultToolset().dispatch(STATE, stateArgs));
    expect(res.isError).toBeFalsy();
    expect(calls[0].body.params).toMatchObject({ password: FAKE_API_TOKEN });
    expect(JSON.stringify(calls)).not.toContain(FAKE_ENV_API_TOKEN);
  });
});

describe('end to end over MCP (mocked upstream)', () => {
  it('tools/list returns 29 read-only tools and tools/call round-trips a statistics read', async () => {
    const { calls } = mockCove([
      loginRoute(),
      (call) =>
        call.body.method === 'EnumerateAccountStatistics'
          ? rpcResult(
              call,
              [{ AccountId: 654321, Flags: ['AutoDeployed'], PartnerId: 123456, Settings: [{ I1: 'device-1' }, { I14: '586755749630' }, { I78: 'D01D02' }] }],
              'visa-2',
              { totalStatistics: null },
            )
          : undefined,
    ]);
    const server = createServer(getDefaultToolset());
    const [clientSide, serverSide] = InMemoryTransport.createLinkedPair();
    await server.connect(serverSide);
    const client = new Client({ name: 'e2e', version: '0.0.0' });
    await client.connect(clientSide);
    try {
      const { tools } = await client.listTools();
      expect(tools).toHaveLength(29);
      expect(tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)).toBe(true);

      const result = (await client.callTool({
        name: 'cove_device_statistics_list',
        arguments: { partner_id: 123456, columns: ['I1', 'I14', 'I78'], start_record_number: 0, records_count: 1 },
      })) as { isError?: boolean; content: Array<{ type: string; text: string }> };
      expect(result.isError).toBeFalsy();
      const body = JSON.parse(result.content[0].text);
      expect(body.result[0]).toMatchObject({ AccountId: 654321, Settings: [{ I1: 'device-1' }, { I14: '586755749630' }, { I78: 'D01D02' }] });
      expect(body).toHaveProperty('totalStatistics', null);
      expect(calls.map((c) => c.body.method)).toEqual(['Login', 'EnumerateAccountStatistics']);
      expect(calls[1].body.params).toEqual({ query: { PartnerId: 123456, Columns: ['I1', 'I14', 'I78'], StartRecordNumber: 0, RecordsCount: 1 } });
    } finally {
      await client.close();
      await server.close();
    }
  });
});
