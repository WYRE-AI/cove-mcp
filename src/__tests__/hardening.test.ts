/**
 * Regression tests for the pre-unhide security review: pattern-based
 * redaction, visa redaction in vendor error text, the statistics password
 * guard, paging defaults, tool descriptions, and the shared Login.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { runWithCredentials } from '../client.js';
import { redactText, redactValue, REDACTED, renderSafe } from '../redact.js';
import { getDefaultToolset } from '../tools/index.js';
import { always, clearEnvCredentials, FAKE_CREDS, jsonResponse, mockCove, rpcError, setEnvCredentials, textOf, type Route } from './helpers.js';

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
  clearEnvCredentials();
  process.env.LOG_LEVEL = 'error';
});

describe('redaction matches key patterns, not only exact names', () => {
  it('redacts credential-like keys under any spelling', () => {
    const input = {
      Name: 'keep-me',
      PasswordHash: 'h-1',
      SecurityCode: 's-1',
      InstallationToken: 't-1',
      AccessToken: 'a-1',
      PrivateKey: 'k-1',
      EncryptionKey: 'e-1',
      api_key: 'ak-1',
      ClientSecret: 'cs-1',
      ReinstallationPassphrase: 'rp-1',
      TakeoverGuid: 'tg-1',
    };
    const out = redactValue(input) as Record<string, unknown>;
    expect(out.Name).toBe('keep-me');
    for (const key of Object.keys(input).filter((k) => k !== 'Name')) expect(out[key], key).toBe(REDACTED);
  });

  it('redacts the password column under zero-padded codes, keeping other columns', () => {
    expect(redactValue({ Settings: [{ I03: 'pw' }, { i003: 'pw' }, { Qw: 'pw' }, { I32: 'x' }, { I1: 'pc' }, { D01F03: 'y' }] })).toEqual({
      Settings: [{ I03: REDACTED }, { i003: REDACTED }, { Qw: REDACTED }, { I32: 'x' }, { I1: 'pc' }, { D01F03: 'y' }],
    });
  });

  it('redacts secrets inside JSON-encoded string fields', () => {
    const blob = JSON.stringify({ NetworkShare: { Path: '\\\\nas\\backup', Password: 'nested-pw-1' } });
    const text = renderSafe({ result: { Id: 9, ProfileData: blob } }, 10_000);
    expect(text).not.toContain('nested-pw-1');
    expect(JSON.parse(JSON.parse(text).result.ProfileData)).toEqual({ NetworkShare: { Path: '\\\\nas\\backup', Password: REDACTED } });
  });

  it('leaves non-JSON strings that merely start with a brace untouched', () => {
    expect(redactValue({ Note: '{not json' })).toEqual({ Note: '{not json' });
  });

  it.each([
    ['plain JSON', '{"visa":"V-secret-1"}'],
    ['backslash-escaped JSON', '{\\"visa\\":\\"V-secret-1\\"}'],
    ['HTML-escaped JSON', '{&quot;visa&quot;:&quot;V-secret-1&quot;}'],
    ['single-quoted', "{'visa': 'V-secret-1'}"],
    ['a pattern key', '{"PasswordHash":"V-secret-1"}'],
    ['a zero-padded column', '{"I03":"V-secret-1"}'],
  ])('redactText removes a secret echoed as %s', (_label, text) => {
    const out = redactText(`error near ${text} end`);
    expect(out).not.toContain('V-secret-1');
    expect(out).toContain(REDACTED);
  });

  it('redactText keeps ordinary fields', () => {
    expect(redactText('{"Name":"x","I32":"y"}')).toBe('{"Name":"x","I32":"y"}');
  });

  it('redactText stays linear on a long run of key-like text', () => {
    const started = Date.now();
    redactText('token'.repeat(100_000));
    expect(Date.now() - started).toBeLessThan(1000);
  });
});

describe('the visa never leaks through vendor error text', () => {
  const VISA = 'VISA-only-in-session-Qp71Lm';
  const login: Route = (call) => (call.body.method === 'Login' ? jsonResponse({ id: call.body.id, jsonrpc: '2.0', result: { result: {} }, visa: VISA }) : undefined);

  it.each([
    ['raw', `session ${VISA} rejected`],
    ['HTML-escaped', `&quot;visa&quot;:&quot;${VISA}&quot;`],
    ['single-quoted', `{'visa': '${VISA}'}`],
    ['backslash-escaped', `{\\"visa\\":\\"${VISA}\\"}`],
  ])('a JSON-RPC error message echoing the visa (%s) is redacted', async (_label, message) => {
    mockCove([login, always((call) => rpcError(call, 4242, message))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/4242/);
    expect(textOf(res)).not.toContain(VISA);
    expect(logged()).not.toContain(VISA);
  });

  it.each([
    ['raw', `echo: visa=${VISA}`],
    ['HTML-escaped', `<pre>&quot;visa&quot;:&quot;${VISA}&quot;</pre>`],
  ])('a non-2xx body echoing the visa (%s) is redacted', async (_label, body) => {
    mockCove([login, always(() => new Response(body, { status: 502 }))]);
    const res = await getDefaultToolset().dispatch(STATE, stateArgs);
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/HTTP 502/);
    expect(textOf(res)).not.toContain(VISA);
  });
});

describe('the shared Login is independent of any one caller', () => {
  it('cancelling the request that triggered Login does not fail the other waiters', async () => {
    const aborted = () => new DOMException('aborted', 'AbortError');
    vi.stubGlobal(
      'fetch',
      vi.fn(async (_input: unknown, init?: RequestInit) => {
        const body = JSON.parse(String(init?.body));
        if (body.method === 'Login') {
          await new Promise((r) => setTimeout(r, 40));
          if (init?.signal?.aborted) throw aborted();
          return jsonResponse({ id: body.id, jsonrpc: '2.0', result: { result: {} }, visa: 'visa-shared' });
        }
        if (init?.signal?.aborted) throw aborted();
        return jsonResponse({ id: body.id, jsonrpc: '2.0', result: { result: 'InProduction' }, visa: 'visa-next' });
      }),
    );
    const ts = getDefaultToolset();
    const controller = new AbortController();
    const first = ts.dispatch(STATE, stateArgs, controller.signal);
    const second = ts.dispatch(STATE, stateArgs);
    setTimeout(() => controller.abort(), 5);
    const [, b] = await Promise.all([first, second]);
    expect(b.isError, textOf(b)).toBeFalsy();
  });
});

describe('API token length', () => {
  it('rejects a token too short to be redacted reliably, without calling upstream', async () => {
    const { calls } = mockCove();
    const res = await runWithCredentials({ ...FAKE_CREDS, apiToken: 'tok1234' }, () => getDefaultToolset().dispatch(STATE, stateArgs));
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(/too short/);
    expect(textOf(res)).not.toContain('tok1234');
    expect(calls).toHaveLength(0);
  });
});

describe('statistics guard, paging defaults, descriptions, extra params', () => {
  const tool = (name: string) => {
    const t = getDefaultToolset().tools.find((x) => x.name === name);
    if (!t) throw new Error(`no tool ${name}`);
    return t;
  };

  async function sent(name: string, args: Record<string, unknown>) {
    const { methodCalls } = mockCove();
    const res = await getDefaultToolset().dispatch(name, args);
    expect(res.isError, `${name}: ${textOf(res)}`).toBeFalsy();
    return methodCalls()[0].body.params;
  }

  async function refused(args: Record<string, unknown>, why: RegExp) {
    const { calls } = mockCove();
    const res = await getDefaultToolset().dispatch('cove_device_statistics_list', { partner_id: 1, ...args });
    expect(res.isError).toBe(true);
    expect(textOf(res)).toMatch(why);
    expect(calls).toHaveLength(0);
  }

  it.each([{ columns: ['I03'] }, { columns: ['i003'] }, { totals: ['SUM(I03)'] }, { filter: "I03 =~ 'a*'" }, { order_by: 'i03' }])(
    'refuses zero-padded password column codes: %j',
    async (extra) => {
      await refused(extra, /I3\/QW \(device password\)/);
    },
  );

  it.each([{ filter: "ANY =~ 'a*'" }, { filter: "I1 == 'x' AND any =~ 'p*'" }, { order_by: 'ANY' }])('refuses the ANY pseudo-column: %j', async (extra) => {
    await refused(extra, /ANY/);
  });

  it('does not advertise the ANY pseudo-column', () => {
    expect(JSON.stringify(tool('cove_device_statistics_list'))).not.toMatch(/ANY =~/);
  });

  it('sends explicit paging defaults when omitted', async () => {
    expect(await sent('cove_device_statistics_list', { partner_id: 1 })).toEqual({ query: { PartnerId: 1, StartRecordNumber: 0, RecordsCount: 100 } });
    expect(await sent('cove_audit_actions_list', { from: 0, to: 1 })).toMatchObject({ countLimit: 100 });
  });

  it('states storage statistics sizes are megabytes', () => {
    const d = tool('cove_storage_statistics_list').description ?? '';
    expect(d).toMatch(/megabytes/i);
    expect(d).not.toMatch(/Sizes are bytes/);
  });

  it('says cove_partner_children_list may return only the count, and where to get the list', () => {
    const d = tool('cove_partner_children_list').description ?? '';
    expect(d).toMatch(/ActualChildCount/);
    expect(d).toMatch(/cove_partners_list/);
  });

  it('names the role the audit log needs', () => {
    expect(tool('cove_audit_actions_list').description).toMatch(/Administrator/);
  });

  it('passes external_code_pattern and the user roles partner_id', async () => {
    expect(await sent('cove_partner_children_list', { partner_id: 1, external_code_pattern: 'PSA-42' })).toEqual({
      partnerId: 1,
      partnerFilter: { ExternalCodePattern: 'PSA-42' },
    });
    expect(await sent('cove_user_roles_list', { partner_id: 7 })).toEqual({ partnerId: 7 });
  });
});
