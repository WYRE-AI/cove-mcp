import { describe, expect, it } from 'vitest';
import { READ_METHODS } from '../client.js';
import { DEFAULT_TIERS, narrowTiers, parseToolTiers } from '../config.js';
import { methodTool } from '../tools/endpoint.js';
import { ALL_TOOL_DEFS, buildToolset, pickDeclaredArgs } from '../tools/index.js';
import { textOf } from './helpers.js';

/** Methods the research marked as never-expose (secrets, device-password input, or writes). */
const FORBIDDEN = [
  'GetEncryptionKeyByPassphrase',
  'GetAutoLoginUrl',
  'GetUserPassport',
  'GetAutoDeployCommandLine',
  'GetRemoteClientConnectionLocator',
  'EnumerateAccountRemoteAccessEndpoints',
  'GetAccountInfoByToken',
  'GetAccountInfo',
  'GetAccountId',
  'RegeneratePartnerUid',
  'SendUserInvitation',
  'AddRootJob',
  'ModifyAccountsBatch',
];

describe('tool tiers', () => {
  it('exposes exactly 30 tools, all read tier, all read-only annotated', () => {
    expect(ALL_TOOL_DEFS).toHaveLength(30);
    for (const d of ALL_TOOL_DEFS) {
      expect(d.tier, d.tool.name).toBe('read');
      expect(d.tool.annotations, d.tool.name).toMatchObject({ readOnlyHint: true, destructiveHint: false });
    }
  });

  it('names are unique and cove_-prefixed', () => {
    const names = ALL_TOOL_DEFS.map((d) => d.tool.name);
    expect(new Set(names).size).toBe(names.length);
    for (const n of names) expect(n).toMatch(/^cove_[a-z0-9_]+$/);
  });

  it('every input schema forbids extra properties', () => {
    for (const d of ALL_TOOL_DEFS) expect(d.tool.inputSchema, d.tool.name).toMatchObject({ type: 'object', additionalProperties: false });
  });

  it('defaults to read', () => {
    expect([...DEFAULT_TIERS]).toEqual(['read']);
    expect([...parseToolTiers(undefined)]).toEqual(['read']);
    expect([...parseToolTiers('  ')]).toEqual(['read']);
    expect(buildToolset(parseToolTiers(undefined)).tools).toHaveLength(30);
  });

  it('rejects unknown tier names loudly', () => {
    expect(() => parseToolTiers('read,write')).toThrow(/Invalid COVE_TOOL_TIERS/);
  });

  it('the tier header can only narrow; empty narrows to nothing', () => {
    const configured = parseToolTiers('read');
    expect([...narrowTiers(configured, undefined)]).toEqual(['read']);
    expect([...narrowTiers(configured, 'read,admin')]).toEqual(['read']);
    expect([...narrowTiers(configured, '')]).toEqual([]);
    expect([...narrowTiers(configured, 'write')]).toEqual([]);
    expect(buildToolset(narrowTiers(configured, '')).tools).toEqual([]);
  });

  it('a tool outside the enabled tiers is indistinguishable from an unknown one', async () => {
    const res = await buildToolset(new Set()).dispatch('cove_partners_list', {});
    expect(res.isError).toBe(true);
    expect(textOf(res)).toBe('Error: Unknown tool: cove_partners_list');
  });
});

describe('method allow-list', () => {
  it('has 29 methods, none of them a mutator or secret-returning method', () => {
    expect(READ_METHODS.size).toBe(29);
    for (const m of READ_METHODS) {
      expect(m, m).toMatch(/^(Get|Enumerate)[A-Za-z]+$/);
      expect(FORBIDDEN, m).not.toContain(m);
    }
  });

  it('no tool can be built for a method outside the allow-list', () => {
    expect(() => methodTool({ name: 'cove_x', description: 'x', method: 'RemoveAccount' })).toThrow(/not on the read-only allow-list/);
  });

  it('there is no generic call-any-method tool', () => {
    for (const d of ALL_TOOL_DEFS) {
      expect(Object.keys(d.tool.inputSchema.properties ?? {}), d.tool.name).not.toContain('method');
    }
  });

  it('device tools state that passwords and tokens are redacted', () => {
    for (const name of ['cove_devices_list', 'cove_device_get']) {
      const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === name)!.tool;
      expect(tool.description, name).toMatch(/redacted/);
    }
  });
});

describe('argument forwarding', () => {
  it('drops undeclared arguments before the handler runs', () => {
    const tool = ALL_TOOL_DEFS.find((d) => d.tool.name === 'cove_partner_get')!.tool;
    expect(pickDeclaredArgs(tool, { partner_id: 1, baseUrl: 'https://evil.example.net', method: 'RemovePartner' })).toEqual({ partner_id: 1 });
    expect(pickDeclaredArgs(tool, ['nope'])).toEqual({});
  });
});
