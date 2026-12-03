#!/usr/bin/env node
// Spawns the built stdio server (dist/index.js) and checks the tool surface
// plus credential and argument handling. Makes no network call: the upstream
// host is fixed, so the only tool calls made here are ones the server must
// refuse before any request (a malformed API token, a traversal-shaped ID).
// Upstream round-trips are covered by the mocked tests in src/__tests__.
// Usage: npm run build && npm run smoke
import { Client } from '@modelcontextprotocol/sdk/client/index.js';
import { StdioClientTransport } from '@modelcontextprotocol/sdk/client/stdio.js';

const BAD_TOKEN = 'smoke token with spaces 0000';

const EXPECTED = [
  'cove_audit_actions_list',
  'cove_auth_context_get',
  'cove_columns_list',
  'cove_custom_columns_list',
  'cove_device_get',
  'cove_device_statistics_list',
  'cove_devices_list',
  'cove_locations_list',
  'cove_m365_protected_users_list',
  'cove_partner_ancestors_list',
  'cove_partner_children_list',
  'cove_partner_get',
  'cove_partner_get_by_name',
  'cove_partner_history_list',
  'cove_partner_properties_list',
  'cove_partner_state_get',
  'cove_partner_tree_get',
  'cove_partners_list',
  'cove_products_list',
  'cove_profile_get',
  'cove_profiles_list',
  'cove_regions_list',
  'cove_storage_get',
  'cove_storage_node_get',
  'cove_storage_nodes_by_device_list',
  'cove_storage_nodes_list',
  'cove_storage_statistics_list',
  'cove_storages_list',
  'cove_user_roles_list',
  'cove_users_list',
];

function fail(message) {
  console.error(`smoke-stdio: FAIL - ${message}`);
  process.exitCode = 1;
}

const transport = new StdioClientTransport({
  command: process.execPath,
  args: ['dist/index.js'],
  env: { PATH: process.env.PATH ?? '', LOG_LEVEL: 'error', COVE_PARTNER: 'Smoke Partner', COVE_USERNAME: 'smoke-user', COVE_API_TOKEN: BAD_TOKEN },
});
const client = new Client({ name: 'smoke', version: '0.0.0' });

try {
  await client.connect(transport);
  const { tools } = await client.listTools();
  const names = tools.map((t) => t.name).sort();
  if (tools.length !== EXPECTED.length) fail(`expected ${EXPECTED.length} tools, got ${tools.length}`);
  if (JSON.stringify(names) !== JSON.stringify(EXPECTED)) fail(`tool names differ: ${names.join(', ')}`);
  if (!tools.every((t) => t.annotations?.readOnlyHint === true && t.annotations?.destructiveHint === false)) fail('a tool is not annotated read-only');

  const refused = await client.callTool({ name: 'cove_auth_context_get', arguments: {} });
  const text = refused.content?.[0]?.text ?? '';
  if (!refused.isError || !/invalid characters/.test(text)) fail(`malformed token was not refused: ${text.slice(0, 200)}`);
  if (text.includes(BAD_TOKEN)) fail('token leaked into tool output');

  const traversal = await client.callTool({ name: 'cove_partner_get', arguments: { partner_id: '../1' } });
  if (!traversal.isError || !/partner_id/.test(traversal.content?.[0]?.text ?? '')) fail('traversal-shaped ID was not refused');

  const unknown = await client.callTool({ name: 'cove_partner_remove', arguments: {} });
  if (!unknown.isError) fail('unknown tool did not error');

  if (!process.exitCode) console.log(`smoke-stdio: OK (${tools.length} read-only tools; malformed token and traversal ID refused without a network call)`);
} catch (err) {
  fail(err instanceof Error ? err.message : String(err));
} finally {
  await client.close().catch(() => {});
}
