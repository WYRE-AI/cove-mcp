import { vi } from 'vitest';
import type { CallToolResult } from '../tools/types.js';
import type { CoveCredentials } from '../types.js';

/**
 * Every fake credential used by the test suite lives here. .gitleaks.toml
 * allowlists these exact strings and nothing broader.
 */
export const FAKE_PARTNER = 'Contoso MSP (ops@contoso.example)';
export const FAKE_USERNAME = 'api-reader-7f3a';
export const FAKE_API_TOKEN = 'cove-test-token-not-real-7Hq2Lw9Zr4Kx8Mv3';
export const FAKE_ENV_API_TOKEN = 'cove-env-token-must-not-be-used-0000';
export const FAKE_S2S_SECRET = 'test-s2s-7Hq2Lw9Zr4Kx8Mv3Nb6Pc1Td5Fg0Yj';

export const FAKE_CREDS: CoveCredentials = { partner: FAKE_PARTNER, username: FAKE_USERNAME, apiToken: FAKE_API_TOKEN };

export const COVE_URL = 'https://api.backup.management/jsonapi';

/** Sets the stdio/env-mode credentials. */
export function setEnvCredentials(apiToken = FAKE_API_TOKEN): void {
  process.env.COVE_PARTNER = FAKE_PARTNER;
  process.env.COVE_USERNAME = FAKE_USERNAME;
  process.env.COVE_API_TOKEN = apiToken;
}

export function clearEnvCredentials(): void {
  for (const k of ['COVE_PARTNER', 'COVE_USERNAME', 'COVE_API_TOKEN']) delete process.env[k];
}

export function textOf(result: CallToolResult): string {
  const block = result.content?.[0];
  if (!block || block.type !== 'text') throw new Error(`Expected text content, got ${JSON.stringify(block)}`);
  return block.text;
}

export function jsonResponse(body: unknown, status = 200, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ...headers } });
}

export interface RpcBody {
  jsonrpc?: string;
  method: string;
  params?: Record<string, unknown>;
  visa?: string;
  id?: string;
}

export interface RecordedCall {
  httpMethod: string;
  url: URL;
  headers: Record<string, string>;
  redirect: RequestRedirect | undefined;
  rawBody: string;
  body: RpcBody;
}

/** A successful JSON-RPC envelope as Cove sends it: the value under result.result, a fresh visa at top level. */
export function rpcResult(call: RecordedCall, result: unknown, visa = 'visa-next', extra: Record<string, unknown> = {}): Response {
  return jsonResponse({ id: call.body.id, jsonrpc: '2.0', result: { result, ...extra }, visa });
}

/** A JSON-RPC error envelope (HTTP 200), e.g. data 1701 = visa invalid. */
export function rpcError(call: RecordedCall, data: number, message: string, code = -32603): Response {
  return jsonResponse({ id: call.body.id, jsonrpc: '2.0', error: { code, data, message } });
}

export type Route = (call: RecordedCall) => Response | undefined | Promise<Response | undefined>;

/** Answers Login with a fixed visa (visa-1, visa-2, ... per login). */
export function loginRoute(): Route {
  let n = 0;
  return (call) => (call.body.method === 'Login' ? jsonResponse({ id: call.body.id, jsonrpc: '2.0', result: { result: { Id: 1, PartnerId: 100, Password: null } }, visa: `visa-${++n}` }) : undefined);
}

/** Answers every non-Login method with the given result. */
export function resultRoute(result: (call: RecordedCall) => unknown = () => []): Route {
  return (call) => (call.body.method !== 'Login' ? rpcResult(call, result(call), `rolled-${call.body.method}`) : undefined);
}

/**
 * Stubs globalThis.fetch as the Cove API. Unmatched requests answer 599 so a
 * wrong request fails the test loudly instead of looking like a vendor error.
 */
export function mockCove(routes: Route[] = [loginRoute(), resultRoute()]) {
  const calls: RecordedCall[] = [];
  const fetchMock = vi.fn(async (input: string | URL | Request, init?: RequestInit) => {
    const url = new URL(String(input));
    const headers: Record<string, string> = {};
    new Headers(init?.headers).forEach((value, key) => {
      headers[key] = value;
    });
    const rawBody = typeof init?.body === 'string' ? init.body : '';
    const call: RecordedCall = { httpMethod: init?.method ?? 'GET', url, headers, redirect: init?.redirect, rawBody, body: rawBody ? JSON.parse(rawBody) : {} };
    calls.push(call);
    for (const route of routes) {
      const response = await route(call);
      if (response) return response;
    }
    return new Response(`unmatched ${call.body.method}`, { status: 599 });
  });
  vi.stubGlobal('fetch', fetchMock);
  return { calls, fetchMock, methodCalls: () => calls.filter((c) => c.body.method !== 'Login') };
}

/** Answers every request with the given response factory. */
export function always(respond: (call: RecordedCall) => Response): Route {
  return (call) => respond(call);
}
