import { createHmac } from 'node:crypto';
import type { Server } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { resolveCredentials } from '../client.js';
import { isGatewayMode, resetGatewayLock } from '../config.js';
import { resolveHttpConfig, s2sSecretProblem, startHttpServer, StartupError, type HttpConfig } from '../http.js';
import { resetToolsets } from '../tools/index.js';
import { FAKE_API_TOKEN, FAKE_ENV_API_TOKEN, FAKE_PARTNER, FAKE_S2S_SECRET, FAKE_USERNAME, jsonResponse } from './helpers.js';

const ENV_KEYS = [
  'AUTH_MODE',
  'CONDUIT_S2S_SECRET',
  'MCP_ALLOW_INSECURE_DEV',
  'MCP_HTTP_HOST',
  'MCP_HTTP_PORT',
  'MCP_ALLOWED_HOSTS',
  'COVE_PARTNER',
  'COVE_USERNAME',
  'COVE_API_TOKEN',
  'COVE_TOOL_TIERS',
];
const saved = new Map(ENV_KEYS.map((k) => [k, process.env[k]]));
const servers: Server[] = [];
const realFetch = globalThis.fetch;

beforeEach(() => {
  for (const k of ENV_KEYS) delete process.env[k];
});
afterEach(async () => {
  vi.unstubAllGlobals();
  resetGatewayLock();
  resetToolsets();
  await Promise.all(servers.splice(0).map((s) => new Promise((r) => s.close(r))));
});
afterAll(() => {
  for (const [k, v] of saved) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

function mint(secret: string, t = Math.floor(Date.now() / 1000)): string {
  return `t=${t},v1=${createHmac('sha256', secret).update(`t=${t}`).digest('hex')}`;
}

async function listen(overrides: Partial<HttpConfig> = {}): Promise<number> {
  const config: HttpConfig = { s2sSecret: FAKE_S2S_SECRET, host: '127.0.0.1', port: 0, authMode: 'gateway', allowedHosts: null, ...overrides };
  const server = await startHttpServer(config);
  servers.push(server);
  return (server.address() as AddressInfo).port;
}

const listTools = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' });
const callState = JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'cove_partner_state_get', arguments: { partner_id: 123456 } } });

const gatewayHeaders = { 'x-cove-partner': FAKE_PARTNER, 'x-cove-username': FAKE_USERNAME, 'x-cove-api-token': FAKE_API_TOKEN };
const ENV_CREDS = { COVE_PARTNER: 'Env Partner', COVE_USERNAME: 'env-user', COVE_API_TOKEN: FAKE_ENV_API_TOKEN };

function post(port: number, body: string, headers: Record<string, string> = {}, path = '/mcp') {
  return realFetch(`http://127.0.0.1:${port}${path}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json, text/event-stream', ...headers },
    body,
  });
}

interface Upstream {
  method: string;
  login?: Record<string, unknown>;
  visa?: string;
  headers: Record<string, string>;
}

/** Loopback traffic goes to the real fetch (the server under test); Cove traffic is recorded and mocked. Login answers a visa derived from the token. */
function stubCoveOnly(result: (token: string) => unknown = () => 'InProduction') {
  const upstream: Upstream[] = [];
  const tokenByVisa = new Map<string, string>();
  vi.stubGlobal(
    'fetch',
    vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
      const url = new URL(String(input));
      if (url.hostname === '127.0.0.1') return realFetch(input, init);
      const body = JSON.parse(String(init?.body)) as { method: string; params: Record<string, unknown>; visa?: string; id: string };
      const headers: Record<string, string> = {};
      new Headers(init?.headers).forEach((v, k) => (headers[k] = v));
      upstream.push({ method: body.method, login: body.method === 'Login' ? body.params : undefined, visa: body.visa, headers });
      // Random delay so concurrent requests interleave and any shared-credential bug shows up as a mismatch.
      await new Promise((r) => setTimeout(r, Math.random() * 20));
      if (body.method === 'Login') {
        const visa = `visa-${String(body.params.password)}`;
        tokenByVisa.set(visa, String(body.params.password));
        return jsonResponse({ id: body.id, jsonrpc: '2.0', result: { result: {} }, visa });
      }
      const token = tokenByVisa.get(body.visa ?? '') ?? 'UNKNOWN';
      return jsonResponse({ id: body.id, jsonrpc: '2.0', result: { result: result(token) }, visa: body.visa });
    }),
  );
  return upstream;
}

type RpcResult = { result: { tools?: Array<{ name: string }>; content?: Array<{ text: string }>; isError?: boolean } };

describe('resolveHttpConfig (startup fails closed)', () => {
  it('refuses an empty S2S secret (the container default)', () => {
    // Mirrors the Dockerfile ENV with no CONDUIT_S2S_SECRET supplied.
    expect(() =>
      resolveHttpConfig({ MCP_TRANSPORT: 'http', MCP_HTTP_PORT: '8080', MCP_HTTP_HOST: '0.0.0.0', AUTH_MODE: 'gateway', COVE_TOOL_TIERS: 'read' }),
    ).toThrow(/CONDUIT_S2S_SECRET is empty/);
  });

  it.each([
    ['changeme', /placeholder/],
    ['replace-with-a-real-secret-0123456789abcdef', /placeholder/],
    ['unknown', /shorter than 32/],
    ['short-but-random-Xy7', /shorter than 32/],
    ['a'.repeat(64), /repeated/],
    ['abcd'.repeat(10), /repeated/],
  ])('refuses weak secret %j', (secret, why) => {
    expect(s2sSecretProblem(secret)).toMatch(why);
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: secret, AUTH_MODE: 'gateway' })).toThrow(StartupError);
  });

  it('accepts a strong secret and defaults to 127.0.0.1:8080', () => {
    expect(resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gateway' })).toMatchObject({
      host: '127.0.0.1',
      port: 8080,
      authMode: 'gateway',
      allowedHosts: null,
    });
  });

  it('insecure dev mode always binds loopback and still refuses a placeholder', () => {
    expect(resolveHttpConfig({ MCP_ALLOW_INSECURE_DEV: '1', MCP_HTTP_HOST: '0.0.0.0', AUTH_MODE: 'gateway' })).toMatchObject({ host: '127.0.0.1', s2sSecret: '' });
    expect(() => resolveHttpConfig({ MCP_ALLOW_INSECURE_DEV: '1', CONDUIT_S2S_SECRET: 'changeme' })).toThrow(StartupError);
  });

  it('env mode requires all three COVE_* credentials', () => {
    const base = { CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'env' };
    expect(() => resolveHttpConfig(base)).toThrow(/COVE_PARTNER, COVE_USERNAME, COVE_API_TOKEN/);
    expect(() => resolveHttpConfig({ ...base, COVE_PARTNER: 'p', COVE_USERNAME: 'u' })).toThrow(/requires COVE_API_TOKEN/);
    expect(() => resolveHttpConfig({ ...base, ...ENV_CREDS, COVE_API_TOKEN: 'has space' })).toThrow(/invalid characters/);
    expect(() => resolveHttpConfig({ ...base, ...ENV_CREDS })).not.toThrow();
  });

  it('a startup error never echoes the token', () => {
    try {
      resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'env', ...ENV_CREDS, COVE_API_TOKEN: 'secret token value' });
      expect.unreachable();
    } catch (err) {
      expect((err as Error).message).not.toContain('secret token value');
    }
  });

  it('rejects unknown AUTH_MODE', () => {
    expect(() => resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: 'gatway' })).toThrow(/AUTH_MODE/);
  });

  it.each([' gateway', 'GATEWAY', '\tGateway\n'])('padded/cased AUTH_MODE %j is gateway at startup and per request', (raw) => {
    expect(resolveHttpConfig({ CONDUIT_S2S_SECRET: FAKE_S2S_SECRET, AUTH_MODE: raw }).authMode).toBe('gateway');
    process.env.AUTH_MODE = raw;
    Object.assign(process.env, ENV_CREDS);
    expect(isGatewayMode()).toBe(true);
    expect(() => resolveCredentials()).toThrow(/X-Cove-Partner/);
  });

  it('an unparseable AUTH_MODE at request time fails closed (treated as gateway)', () => {
    process.env.AUTH_MODE = 'gatway';
    Object.assign(process.env, ENV_CREDS);
    expect(() => resolveCredentials()).toThrow(/X-Cove-Partner/);
  });
});

describe('HTTP transport', () => {
  it('/health is open and reveals no credentials', async () => {
    Object.assign(process.env, ENV_CREDS);
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/health`);
    expect(res.status).toBe(200);
    const body = await res.text();
    expect(JSON.parse(body)).toMatchObject({ status: 'ok', mode: 'gateway' });
    expect(body).not.toContain(FAKE_ENV_API_TOKEN);
  });

  it('answers 400 to a request target that is not a valid URL and keeps serving', async () => {
    const port = await listen();
    const raw = await new Promise<string>((resolve, reject) => {
      const socket = connect(port, '127.0.0.1', () => socket.end('GET //h:99999/ HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n'));
      let data = '';
      socket.setEncoding('utf8');
      socket.on('data', (chunk) => (data += chunk));
      socket.on('end', () => resolve(data));
      socket.on('error', reject);
    });
    expect(raw).toMatch(/^HTTP\/1\.1 400 /);
    expect((await realFetch(`http://127.0.0.1:${port}/health`)).status).toBe(200);
  });

  it('rejects /mcp without a valid S2S header', async () => {
    const port = await listen();
    expect((await post(port, listTools, gatewayHeaders)).status).toBe(401);
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint('wrong-secret-wrong-secret-wrong-secret') })).status).toBe(401);
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET, Math.floor(Date.now() / 1000) - 3600) })).status).toBe(401);
  });

  it('enforces MCP_ALLOWED_HOSTS', async () => {
    const port = await listen({ allowedHosts: new Set(['cove-mcp.internal']) });
    expect((await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) })).status).toBe(403);
  });

  it('rejects bodies over 1 MiB with 413', async () => {
    const port = await listen();
    const big = JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list', params: { pad: 'x'.repeat(1024 * 1024) } });
    // The server answers 413 and drops the socket; the client may see the 413 or an EPIPE/reset mid-upload.
    const outcome = await post(port, big, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) }).then(
      (res) => res.status,
      (err: Error & { cause?: { code?: string } }) => err.cause?.code,
    );
    expect([413, 'EPIPE', 'ECONNRESET']).toContain(outcome);
  });

  it('rejects non-POST methods', async () => {
    const port = await listen();
    const res = await realFetch(`http://127.0.0.1:${port}/mcp`, { method: 'GET', headers: { 'x-gateway-s2s': mint(FAKE_S2S_SECRET) } });
    expect(res.status).toBe(405);
  });

  it.each([
    ['all headers missing', {}],
    ['partner missing', { 'x-cove-username': FAKE_USERNAME, 'x-cove-api-token': FAKE_API_TOKEN }],
    ['username missing', { 'x-cove-partner': FAKE_PARTNER, 'x-cove-api-token': FAKE_API_TOKEN }],
    ['token missing', { 'x-cove-partner': FAKE_PARTNER, 'x-cove-username': FAKE_USERNAME }],
    ['token blank', { ...gatewayHeaders, 'x-cove-api-token': '   ' }],
  ])('gateway mode answers 401 when %s, even with COVE_* set in env', async (_label, headers) => {
    Object.assign(process.env, ENV_CREDS);
    const upstream = stubCoveOnly();
    const port = await listen();
    const res = await post(port, callState, { ...headers, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
    expect(res.status).toBe(401);
    expect(await res.text()).toMatch(/X-Cove-Partner, X-Cove-Username, and X-Cove-Api-Token/);
    expect(upstream).toEqual([]);
  });

  it('gateway mode logs in with the header credentials only and ignores env', async () => {
    process.env.AUTH_MODE = 'gateway';
    Object.assign(process.env, ENV_CREDS);
    const upstream = stubCoveOnly();
    const port = await listen();
    const headers = { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) };

    const list = (await (await post(port, listTools, headers)).json()) as RpcResult;
    expect(list.result.tools).toHaveLength(29);

    const call = (await (await post(port, callState, headers)).json()) as RpcResult;
    expect(call.result.isError).toBeFalsy();
    expect(JSON.parse(call.result.content![0].text)).toEqual({ result: 'InProduction' });
    expect(upstream.map((u) => u.method)).toEqual(['Login', 'GetPartnerState']);
    expect(upstream[0].login).toEqual({ partner: FAKE_PARTNER, username: FAKE_USERNAME, password: FAKE_API_TOKEN });
    expect(JSON.stringify(upstream)).not.toContain(FAKE_ENV_API_TOKEN);
    // No credential ever travels in an upstream header.
    expect(upstream.every((u) => !JSON.stringify(u.headers).includes(FAKE_API_TOKEN))).toBe(true);
  });

  it('concurrent calls with different tenant credentials each reach Cove with their own session', async () => {
    const tenants = Array.from({ length: 12 }, (_, i) => ({ token: `tenant-token-${i}-Ab9`, answer: `Tenant ${i}` }));
    const answerByToken = new Map(tenants.map((t) => [t.token, t.answer]));
    const upstream = stubCoveOnly((token) => answerByToken.get(token) ?? 'UNKNOWN');
    const port = await listen();

    const results = await Promise.all(
      tenants.map(async (t) => {
        const res = await post(port, callState, { ...gatewayHeaders, 'x-cove-api-token': t.token, 'x-gateway-s2s': mint(FAKE_S2S_SECRET) });
        return (await res.json()) as RpcResult;
      }),
    );

    results.forEach((r, i) => {
      expect(r.result.isError).toBeFalsy();
      expect(JSON.parse(r.result.content![0].text).result).toBe(tenants[i].answer);
    });
    expect(upstream.filter((u) => u.method === 'Login').map((u) => u.login?.password).sort()).toEqual(tenants.map((t) => t.token).sort());
  });

  it('gateway mode refuses a malformed header token with a clear tool error and no upstream call', async () => {
    const upstream = stubCoveOnly();
    const port = await listen();
    const res = (await (await post(port, callState, { ...gatewayHeaders, 'x-cove-api-token': 'bad token', 'x-gateway-s2s': mint(FAKE_S2S_SECRET) })).json()) as RpcResult;
    expect(res.result.isError).toBe(true);
    expect(res.result.content?.[0].text).toMatch(/invalid characters/);
    expect(res.result.content?.[0].text).not.toContain('bad token');
    expect(upstream).toEqual([]);
  });

  it('starting in gateway mode locks the process out of env credentials', async () => {
    await listen();
    Object.assign(process.env, ENV_CREDS);
    expect(() => resolveCredentials()).toThrow(/X-Cove-Partner/);
  });

  describe('X-Conduit-Tool-Tiers (reduce-only)', () => {
    async function listWith(port: number, extra: Record<string, string>): Promise<string[]> {
      const res = await post(port, listTools, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET), ...extra });
      expect(res.status).toBe(200);
      return ((await res.json()) as RpcResult).result.tools!.map((t) => t.name);
    }

    it('absent header or "read" exposes all 29 read tools', async () => {
      const port = await listen();
      expect(await listWith(port, {})).toHaveLength(29);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'read' })).toHaveLength(29);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'READ, write, admin' })).toHaveLength(29);
    });

    it('an empty or non-read header exposes zero tools and blocks calls', async () => {
      const upstream = stubCoveOnly();
      const port = await listen();
      expect(await listWith(port, { 'x-conduit-tool-tiers': '' })).toEqual([]);
      expect(await listWith(port, { 'x-conduit-tool-tiers': 'write,admin' })).toEqual([]);
      const res = (await (await post(port, callState, { ...gatewayHeaders, 'x-gateway-s2s': mint(FAKE_S2S_SECRET), 'x-conduit-tool-tiers': '' })).json()) as RpcResult;
      expect(res.result.isError).toBe(true);
      expect(res.result.content?.[0].text).toBe('Error: Unknown tool: cove_partner_state_get');
      expect(upstream).toEqual([]);
    });
  });
});
