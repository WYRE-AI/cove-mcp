import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { maxUpstreamBytes } from '../config.js';
import { redactText, redactValue, REDACTED, renderSafe } from '../redact.js';
import { getDefaultToolset } from '../tools/index.js';
import { clearEnvCredentials, FAKE_API_TOKEN, loginRoute, mockCove, rpcResult, setEnvCredentials, textOf, type Route } from './helpers.js';

/** Shapes taken from the official EnumerateAccounts / GetAccountInfoById / EnumerateUsers samples (values are fake). */
const DEVICE = {
  CreationTime: 1543482480,
  Id: 135792,
  Name: 'Testpc1',
  PartnerId: 123456,
  Password: 'fake-device-password-111',
  Token: 'fake-install-token-9814bf0b',
  Type: 'BackupManager',
};
const HOME_NODE = { Id: 2345678, CommonInfo: { Host: 'hostname:port', Name: 'storageName', Password: '*****', User: '*****', StorageId: 1234567 } };
const USER = { EmailAddress: 'user1@demodomain.example', Flags: ['SecurityOfficer'], Id: 765432, Password: null, RoleId: 1 };

describe('redaction', () => {
  it('removes device Password and installation Token from AccountInfo, keeping everything else', () => {
    expect(redactValue({ result: [DEVICE] })).toEqual({ result: [{ ...DEVICE, Password: REDACTED, Token: REDACTED }] });
  });

  it('removes storage node credentials and leaves null user passwords as null', () => {
    expect(redactValue({ homeNodeInfo: HOME_NODE, result: USER })).toEqual({
      homeNodeInfo: { ...HOME_NODE, CommonInfo: { ...HOME_NODE.CommonInfo, Password: REDACTED } },
      result: USER,
    });
  });

  it('redacts non-string secret values too, and the visa, and column I3/QW', () => {
    expect(redactValue({ Password: 12345, visa: 'abc', Settings: [{ I1: 'pc' }, { I3: 'pw' }, { QW: 'pw' }] })).toEqual({
      Password: REDACTED,
      visa: REDACTED,
      Settings: [{ I1: 'pc' }, { I3: REDACTED }, { QW: REDACTED }],
    });
  });

  it('removes known secrets and secrets echoed as JSON text', () => {
    expect(redactText(`a ${FAKE_API_TOKEN} b`, [FAKE_API_TOKEN])).toBe(`a ${REDACTED} b`);
    expect(redactText('{"visa":"v-123","Password":"p","Name":"x"}')).toBe(`{"visa":"${REDACTED}","Password":"${REDACTED}","Name":"x"}`);
    expect(redactText('Authorization: Bearer abc.def-ghi')).toBe(`Authorization: ${REDACTED}`);
  });

  it('serializes tool output compactly', () => {
    expect(renderSafe({ result: [{ Id: 1 }] }, 10_000)).toBe('{"result":[{"Id":1}]}');
  });

  it('caps upstream bodies at 4 MiB by default', () => {
    delete process.env.COVE_MAX_UPSTREAM_BYTES;
    expect(maxUpstreamBytes()).toBe(4 * 1024 * 1024);
  });

  it('redacts before truncating so a token cannot survive as a prefix', () => {
    const out = renderSafe(`${'x'.repeat(10)}${FAKE_API_TOKEN}`, 30, [FAKE_API_TOKEN]);
    expect(out).not.toContain(FAKE_API_TOKEN.slice(0, 12));
  });
});

describe('device secrets never reach tool output', () => {
  beforeEach(() => setEnvCredentials());
  afterEach(() => {
    vi.unstubAllGlobals();
    clearEnvCredentials();
  });

  const route = (method: string, result: unknown, extra: Record<string, unknown> = {}): Route => (call) =>
    call.body.method === method ? rpcResult(call, result, 'visa-x', extra) : undefined;

  it('cove_devices_list strips Password and Token', async () => {
    mockCove([loginRoute(), route('EnumerateAccounts', [DEVICE, { ...DEVICE, Id: 2 }])]);
    const text = textOf(await getDefaultToolset().dispatch('cove_devices_list', { partner_id: 123456 }));
    expect(text).not.toContain(DEVICE.Password);
    expect(text).not.toContain(DEVICE.Token);
    expect(JSON.parse(text).result[0]).toMatchObject({ Name: 'Testpc1', Password: REDACTED, Token: REDACTED });
  });

  it('cove_device_get strips Password, Token and the home node storage password', async () => {
    mockCove([loginRoute(), route('GetAccountInfoById', DEVICE, { homeNodeInfo: { ...HOME_NODE, CommonInfo: { ...HOME_NODE.CommonInfo, Password: 'real-node-pw' } } })]);
    const text = textOf(await getDefaultToolset().dispatch('cove_device_get', { device_id: 135792 }));
    for (const secret of [DEVICE.Password, DEVICE.Token, 'real-node-pw']) expect(text).not.toContain(secret);
    expect(JSON.parse(text).homeNodeInfo.Id).toBe(2345678);
  });
});
