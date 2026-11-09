/**
 * The only path to the Cove JSON-RPC API. The endpoint is a compile-time
 * constant (never tenant-supplied), so there is no base-URL, host-allowlist,
 * or DNS-pinning layer; what remains is the request contract:
 * - POST to exactly https://api.backup.management/jsonapi, fixed headers,
 *   redirect: "manual" and every 3xx is an error;
 * - only allow-listed, side-effect-free method names can be sent;
 * - credentials travel only in the Login body; later calls carry the visa
 *   (session token) in the body, never in a header;
 * - response bodies are bounded while streaming;
 * - errors keep the HTTP status or JSON-RPC code, Cove error number,
 *   message, and the request id.
 *
 * Visa lifecycle (developer.n-able.com/n-able-cove/docs/authorization.md):
 * a visa stays valid for 15 minutes and every response returns a new one.
 * Visas are cached per credential tuple (never shared across tenants), rolled
 * forward on every response, refreshed before 15 minutes pass, and renewed
 * once on error 1701 ("Visa is inconsistent/corrupted"). Login is
 * single-flight per credential so concurrent calls never race on it.
 */
import { AsyncLocalStorage } from 'node:async_hooks';
import { createHash, randomUUID } from 'node:crypto';
import { validateCredentials } from './auth.js';
import { API_TOKEN_ENV, isGatewayMode, maxUpstreamBytes, PARTNER_ENV, requestTimeoutMs, USERNAME_ENV } from './config.js';
import { redactText } from './redact.js';
import { ArgumentError, CoveApiError, CredentialError, type CoveCredentials } from './types.js';
import { VERSION } from './version.js';

export const COVE_ORIGIN = 'https://api.backup.management';
export const COVE_PATH = '/jsonapi';
export const COVE_API_URL = `${COVE_ORIGIN}${COVE_PATH}`;

/**
 * Every Cove method this server may send besides Login. All are marked
 * IsConstant (no side effects) in the official schema (Schema_23.3.json).
 * Anything else, including every Add/Modify/Remove/Set/Reset method and the
 * secret-returning methods, is refused before any request.
 */
export const READ_METHODS: ReadonlySet<string> = new Set([
  'GetAuthContextFromVisa',
  'EnumerateAccountStatistics',
  'EnumerateAccounts',
  'GetAccountInfoById',
  'EnumerateAccountProfiles',
  'GetAccountProfileInfo',
  'EnumeratePartners',
  'EnumerateChildPartners',
  'GetPartnerInfoById',
  'GetPartnerInfo',
  'EnumeratePartnerProperties',
  'GetPartnerState',
  'GetPartnerTree',
  'GetPartnerInfoHistory',
  'EnumerateAncestorPartners',
  'EnumerateStorages',
  'GetStorageInfo',
  'EnumerateStorageStatistics',
  'EnumerateStorageNodes',
  'GetStorageNodeInfo',
  'EnumerateStorageNodesByAccountId',
  'EnumerateLocations',
  'EnumerateRegions',
  'EnumerateUsers',
  'EnumerateUserRoles',
  'EnumerateAuditActions',
  'EnumerateColumns',
  'EnumerateCustomColumns',
  'EnumerateProducts',
]);

/** Cove error numbers (JSON-RPC `error.data`) with a known meaning. */
export const VISA_INVALID = 1701;
const BAD_LOGIN = 2100;
const SECURITY_REFUSED = 13501;

/** Visas live 15 minutes; refresh a minute early so a slow call never carries an expired one. */
export const VISA_TTL_MS = 14 * 60 * 1000;
const MAX_SESSIONS = 500;
const MAX_VISA_LENGTH = 8192;

const credentialStore = new AsyncLocalStorage<CoveCredentials>();
const callerSignal = new AsyncLocalStorage<AbortSignal>();

/** Runs fn with per-request credentials (gateway mode: from the X-Cove-* headers). */
export function runWithCredentials<T>(creds: CoveCredentials, fn: () => T): T {
  return credentialStore.run(creds, fn);
}

/** The per-request (gateway) API token in scope, if any. Used by the logger to redact it exactly. */
export function scopedApiToken(): string | undefined {
  return credentialStore.getStore()?.apiToken.trim() || undefined;
}

/** Per-request credentials if in scope; otherwise COVE_* env vars, except in gateway mode, which never reads env. */
export function resolveCredentials(): CoveCredentials {
  const scoped = credentialStore.getStore();
  if (scoped) return scoped;
  if (isGatewayMode()) {
    throw new CredentialError('No Cove credentials on this request. Gateway mode requires the X-Cove-Partner, X-Cove-Username, and X-Cove-Api-Token headers.');
  }
  const partner = process.env[PARTNER_ENV]?.trim();
  const username = process.env[USERNAME_ENV]?.trim();
  const apiToken = process.env[API_TOKEN_ENV]?.trim();
  if (!partner || !username || !apiToken) {
    throw new CredentialError(`No Cove credentials configured. Set ${PARTNER_ENV}, ${USERNAME_ENV}, and ${API_TOKEN_ENV}.`);
  }
  return { partner, username, apiToken };
}

/** Runs fn with the MCP request's cancellation signal, so upstream calls abort when the client cancels or disconnects. */
export function runWithAbortSignal<T>(signal: AbortSignal | undefined, fn: () => T): T {
  return signal ? callerSignal.run(signal, fn) : fn();
}

function requestSignal(): AbortSignal {
  const timeout = AbortSignal.timeout(requestTimeoutMs());
  const caller = callerSignal.getStore();
  return caller ? AbortSignal.any([timeout, caller]) : timeout;
}

// ---- sessions (visa cache) --------------------------------------------------

interface Session {
  visa?: string;
  issuedAt: number;
  login?: Promise<string>;
}

const sessions = new Map<string, Session>();

/** Test-only. */
export function resetSessions(): void {
  sessions.clear();
}

/** The cache key is a hash of the whole credential tuple, so the token is never a map key and tenants never share a visa. */
function sessionKey(c: CoveCredentials): string {
  return createHash('sha256').update(JSON.stringify([c.partner, c.username, c.apiToken])).digest('hex');
}

function sessionFor(c: CoveCredentials): Session {
  const key = sessionKey(c);
  let session = sessions.get(key);
  if (session) {
    sessions.delete(key); // re-insert: Map order doubles as LRU order
  } else {
    session = { issuedAt: 0 };
    if (sessions.size >= MAX_SESSIONS) sessions.delete(sessions.keys().next().value as string);
  }
  sessions.set(key, session);
  return session;
}

function roll(session: Session, visa: unknown): void {
  if (typeof visa === 'string' && visa.length > 0 && visa.length <= MAX_VISA_LENGTH) {
    session.visa = visa;
    session.issuedAt = Date.now();
  }
}

/**
 * A fresh visa for this session: the cached one if under 14 minutes old, else
 * one Login shared by every concurrent caller. The shared Login runs outside
 * any caller's cancellation signal (only the timeout applies), so one
 * cancelled request cannot fail the others waiting on it.
 */
function currentVisa(session: Session, c: CoveCredentials): Promise<string> {
  if (session.visa && Date.now() - session.issuedAt < VISA_TTL_MS) return Promise.resolve(session.visa);
  session.login ??= callerSignal
    .exit(() => login(c))
    .then((visa) => {
      roll(session, visa);
      return visa;
    })
    .finally(() => {
      session.login = undefined;
    });
  return session.login;
}

// ---- JSON-RPC ---------------------------------------------------------------

interface Envelope {
  result?: unknown;
  error?: { code?: unknown; message?: unknown; data?: unknown };
  visa?: unknown;
}

async function login(c: CoveCredentials): Promise<string> {
  const id = newRequestId();
  const secrets = [c.apiToken];
  const env = await post({ jsonrpc: '2.0', method: 'Login', params: { partner: c.partner, username: c.username, password: c.apiToken }, id }, 'Login', id, secrets);
  if (env.error) throw rpcError(env.error, 'Login', id, [...secrets, stringOrUndefined(env.visa)]);
  if (typeof env.visa !== 'string' || env.visa.length === 0 || env.visa.length > MAX_VISA_LENGTH) {
    throw new CoveApiError(`Cove Login succeeded but returned no usable visa (request_id: ${id}).`, undefined, id);
  }
  return env.visa;
}

/**
 * Calls one allow-listed read method with the tenant's visa and returns the
 * JSON-RPC `result` (Cove nests the return value under `result.result`, with
 * any output parameters such as totalStatistics beside it).
 */
export async function callCove(creds: CoveCredentials, method: string, params: Record<string, unknown> = {}): Promise<unknown> {
  if (!READ_METHODS.has(method)) throw new ArgumentError(`Refusing to call Cove method "${method}": not on the read-only allow-list.`);
  const c = validateCredentials(creds);
  const session = sessionFor(c);

  const invoke = async (visa: string) => {
    const id = newRequestId();
    // The visa is a bearer token for the API user's full role, so it is redacted from any vendor text that echoes it.
    const env = await post({ jsonrpc: '2.0', visa, method, params, id }, method, id, [visa]);
    roll(session, env.visa);
    if (env.error) throw rpcError(env.error, method, id, [visa, stringOrUndefined(env.visa)]);
    return env.result ?? null;
  };

  try {
    return await invoke(await currentVisa(session, c));
  } catch (err) {
    if (!(err instanceof CoveApiError) || err.data !== VISA_INVALID) throw err;
    // The visa was rejected (expired early or revoked): log in again once and retry.
    session.visa = undefined;
    return invoke(await currentVisa(session, c));
  }
}

function newRequestId(): string {
  return `cove-mcp-${randomUUID()}`;
}

function stringOrUndefined(value: unknown): string | undefined {
  return typeof value === 'string' ? value : undefined;
}

/** Secrets sent with or returned by one request (API token, visa), removed by exact match from vendor error text. */
type Secrets = readonly (string | undefined)[];

/** The fixed endpoint, re-checked so no future change can point a request anywhere else. */
export function endpointUrl(): URL {
  const url = new URL(COVE_PATH, COVE_ORIGIN);
  if (url.origin !== COVE_ORIGIN || url.pathname !== COVE_PATH || url.search || url.href !== COVE_API_URL) {
    throw new ArgumentError('Refusing to call a URL outside the Cove JSON-RPC API.');
  }
  return url;
}

async function post(body: Record<string, unknown>, method: string, requestId: string, secrets: Secrets): Promise<Envelope> {
  const headers: Record<string, string> = {
    'content-type': 'application/json',
    accept: 'application/json',
    'user-agent': `cove-mcp/${VERSION}`,
  };

  let res: Response;
  try {
    res = await fetch(endpointUrl(), { method: 'POST', headers, body: JSON.stringify(body), redirect: 'manual', signal: requestSignal() });
  } catch (err) {
    const aborted = err instanceof Error && (err.name === 'TimeoutError' || err.name === 'AbortError');
    throw new CoveApiError(
      aborted ? `The Cove API request timed out or was cancelled (method: ${method}).` : `Could not reach the Cove API (network error, method: ${method}).`,
      undefined,
      requestId,
    );
  }

  if ((res.status >= 300 && res.status < 400) || res.type === 'opaqueredirect') {
    await res.body?.cancel().catch(() => undefined);
    throw new CoveApiError(`Cove API answered ${method} with a redirect (HTTP ${res.status}); refusing to follow it.`, res.status, requestId);
  }
  if (!res.ok) throw await httpError(res, method, requestId, secrets);

  const text = await readBoundedText(res, maxUpstreamBytes());
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new CoveApiError(`Cove API returned a non-JSON body for ${method} (request_id: ${requestId}).`, res.status, requestId);
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new CoveApiError(`Cove API returned an unexpected body for ${method} (request_id: ${requestId}).`, res.status, requestId);
  }
  return parsed as Envelope;
}

const MAX_VENDOR_MESSAGE = 1000;

/** Vendor text is redacted (known secrets and secret-shaped fields) before it is cut, so no secret survives as a prefix. */
function vendorText(text: string, secrets: Secrets): string {
  return redactText(text, secrets).slice(0, MAX_VENDOR_MESSAGE);
}

function rpcError(error: NonNullable<Envelope['error']>, method: string, requestId: string, secrets: Secrets): CoveApiError {
  const code = typeof error.code === 'number' ? error.code : undefined;
  const data = typeof error.data === 'number' ? error.data : undefined;
  const message = typeof error.message === 'string' ? vendorText(error.message, secrets) : undefined;
  const hint =
    data === BAD_LOGIN
      ? ': unknown partner/username or bad API token. The partner must be the full customer name exactly as shown in the Cove console customer list, the username is the API user login name, and the token is that API user\'s token'
      : data === VISA_INVALID
        ? ': the session (visa) was rejected even after logging in again'
        : data === SECURITY_REFUSED
          ? ": operation refused for security reasons; the API user's role may not permit this method"
          : '';
  const parts = [
    `Cove API error${data !== undefined ? ` ${data}` : ''}${code !== undefined ? ` (JSON-RPC ${code})` : ''} on ${method}${hint}.`,
    message,
    `(request_id: ${requestId})`,
  ];
  return new CoveApiError(parts.filter(Boolean).join(' '), undefined, requestId, code, data);
}

async function httpError(res: Response, method: string, requestId: string, secrets: Secrets): Promise<CoveApiError> {
  const body = await readBoundedText(res, 64 * 1024).catch(() => '');
  const headerId = res.headers.get('x-request-id') ?? res.headers.get('request-id') ?? undefined;
  const status = res.status;
  const hint = status === 401 || status === 403 ? ': access denied' : status === 429 ? ': rate limited' : '';
  const retryAfter = status === 429 ? Number.parseInt(res.headers.get('retry-after') ?? '', 10) : Number.NaN;
  const parts = [
    `Cove API error (HTTP ${status}) on ${method}${hint}.`,
    body.trim() ? vendorText(body.trim(), secrets) : undefined,
    Number.isFinite(retryAfter) ? `Retry after ${retryAfter}s.` : undefined,
    `(request_id: ${headerId ?? requestId})`,
  ];
  return new CoveApiError(parts.filter(Boolean).join(' '), status, headerId ?? requestId);
}

/** Reads a response body as text, cancelling the stream as soon as it exceeds maxBytes. */
async function readBoundedText(res: Response, maxBytes: number): Promise<string> {
  const tooLarge = () => new CoveApiError(`Cove API response exceeded ${maxBytes} bytes; narrow the query with records_count, a filter, or a child partner.`);
  const declared = Number.parseInt(res.headers.get('content-length') ?? '', 10);
  if (Number.isFinite(declared) && declared > maxBytes) {
    await res.body?.cancel().catch(() => undefined);
    throw tooLarge();
  }
  if (!res.body) return '';
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw tooLarge();
    }
    chunks.push(value);
  }
  return Buffer.concat(chunks).toString('utf8');
}
