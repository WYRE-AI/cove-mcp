/**
 * Builds a read-only tool from a declarative description of one Cove JSON-RPC
 * method, so every tool validates and sends parameters the same way:
 * - tool arguments are snake_case; `wire` is the exact (case-sensitive) Cove
 *   parameter name, with dots for struct fields (`query.PartnerId`);
 * - IDs must be positive 32-bit integers (a number or a string of digits),
 *   so nothing like "../1" or "1 OR 1" ever reaches Cove;
 * - integers above `maximum` are capped, enums are checked, strings reject
 *   control characters, arrays are bounded;
 * - the method name must be on the client's read-only allow-list.
 */
import type { Tool, ToolAnnotations } from '@modelcontextprotocol/sdk/types.js';
import { boundPartnerId, callCove, READ_METHODS } from '../client.js';
import { ArgumentError, type CoveCredentials } from '../types.js';
import type { ToolArgs, ToolDef } from './types.js';

export const READ_ONLY: ToolAnnotations = { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true };

type Common = {
  description: string;
  wire: string;
  required?: boolean;
  /** Customer (partner) ID parameters only: when omitted, the API user's own customer (its bound PartnerId) is sent. */
  defaultsToBoundPartner?: boolean;
};

export type Param =
  | (Common & { type: 'id' })
  | (Common & { type: 'integer'; minimum: number; maximum?: number; /** Sent when the argument is omitted. */ default?: number })
  | (Common & { type: 'timestamp' })
  | (Common & { type: 'string'; enum?: readonly string[] })
  | (Common & { type: 'boolean' })
  | (Common & { type: 'id_array' })
  | (Common & { type: 'int_enum_array'; enum: readonly number[] })
  | (Common & { type: 'string_array'; enum?: readonly string[]; pattern?: RegExp });

export interface Method {
  name: string;
  description: string;
  /** Cove method name, case-sensitive. */
  method: string;
  params?: Record<string, Param>;
  /** Values always sent, e.g. an empty struct the method expects. Tool arguments are merged on top. */
  fixed?: Record<string, unknown>;
}

const MAX_ID = 2_147_483_647;
const MAX_STRING = 1000;
const MAX_ARRAY_ITEMS = 100;
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f]/;

function schemaFor(p: Param): Record<string, unknown> {
  const description = p.description;
  switch (p.type) {
    case 'id':
      return { type: 'integer', minimum: 1, maximum: MAX_ID, description };
    case 'integer':
      return {
        type: 'integer',
        minimum: p.minimum,
        ...(p.maximum !== undefined ? { maximum: p.maximum } : {}),
        ...(p.default !== undefined ? { default: p.default } : {}),
        description,
      };
    case 'timestamp':
      return { type: 'integer', minimum: 0, description };
    case 'string':
      return { type: 'string', description, ...(p.enum ? { enum: [...p.enum] } : { maxLength: MAX_STRING }) };
    case 'boolean':
      return { type: 'boolean', description };
    case 'id_array':
      return { type: 'array', description, minItems: 1, maxItems: MAX_ARRAY_ITEMS, items: { type: 'integer', minimum: 1, maximum: MAX_ID } };
    case 'int_enum_array':
      return { type: 'array', description, maxItems: MAX_ARRAY_ITEMS, items: { type: 'integer', enum: [...p.enum] } };
    case 'string_array':
      return {
        type: 'array',
        description,
        maxItems: MAX_ARRAY_ITEMS,
        items: p.enum ? { type: 'string', enum: [...p.enum] } : { type: 'string', maxLength: MAX_STRING, ...(p.pattern ? { pattern: p.pattern.source } : {}) },
      };
  }
}

/** A positive 32-bit integer ID from a number or a string of digits; anything else is rejected, never coerced. */
export function idValue(value: unknown, key: string): number {
  const n = typeof value === 'string' && /^\s*\d{1,10}\s*$/.test(value) ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isInteger(n) || n < 1 || n > MAX_ID) {
    throw new ArgumentError(`Invalid "${key}": must be a positive integer ID (1-${MAX_ID}).`);
  }
  return n;
}

function intValue(value: unknown, key: string, minimum: number): number {
  const n = typeof value === 'string' && /^\s*-?\d{1,15}\s*$/.test(value) ? Number(value) : value;
  if (typeof n !== 'number' || !Number.isSafeInteger(n)) throw new ArgumentError(`"${key}" must be an integer.`);
  if (n < minimum) throw new ArgumentError(`"${key}" must be at least ${minimum}.`);
  return n;
}

function stringValue(value: unknown, key: string, allowed?: readonly string[], pattern?: RegExp): string {
  if (typeof value !== 'string' || value.trim() === '') throw new ArgumentError(`"${key}" must be a non-empty string.`);
  if (CONTROL.test(value)) throw new ArgumentError(`"${key}" must not contain control characters.`);
  const s = value.trim();
  if (s.length > MAX_STRING) throw new ArgumentError(`"${key}" is too long (max ${MAX_STRING}).`);
  if (allowed && !allowed.includes(s)) throw new ArgumentError(`"${key}" must be one of: ${allowed.join(', ')}.`);
  if (pattern && !pattern.test(s)) throw new ArgumentError(`"${key}" has an invalid format.`);
  return s;
}

function arrayValue(value: unknown, key: string): unknown[] {
  if (!Array.isArray(value)) throw new ArgumentError(`"${key}" must be an array.`);
  if (value.length > MAX_ARRAY_ITEMS) throw new ArgumentError(`"${key}" accepts at most ${MAX_ARRAY_ITEMS} values.`);
  return value;
}

function wireValue(key: string, p: Param, value: unknown): unknown {
  switch (p.type) {
    case 'id':
      return idValue(value, key);
    case 'integer': {
      const n = intValue(value, key, p.minimum);
      return p.maximum !== undefined ? Math.min(n, p.maximum) : n;
    }
    case 'timestamp':
      return intValue(value, key, 0);
    case 'string':
      return stringValue(value, key, p.enum);
    case 'boolean':
      if (typeof value !== 'boolean') throw new ArgumentError(`"${key}" must be true or false.`);
      return value;
    case 'id_array': {
      const ids = arrayValue(value, key).map((v, i) => idValue(v, `${key}[${i}]`));
      if (ids.length === 0) throw new ArgumentError(`"${key}" must contain at least one ID.`);
      return [...new Set(ids)];
    }
    case 'int_enum_array':
      return arrayValue(value, key).map((v, i) => {
        if (typeof v !== 'number' || !p.enum.includes(v)) throw new ArgumentError(`"${key}[${i}]" must be one of: ${p.enum.join(', ')}.`);
        return v;
      });
    case 'string_array':
      return arrayValue(value, key).map((v, i) => stringValue(v, `${key}[${i}]`, p.enum, p.pattern));
  }
}

/** Sets `a.b.c` on target, creating plain objects on the way. */
function setPath(target: Record<string, unknown>, path: string, value: unknown): void {
  const parts = path.split('.');
  let node = target;
  for (const part of parts.slice(0, -1)) {
    const next = node[part];
    if (!next || typeof next !== 'object' || Array.isArray(next)) node[part] = {};
    node = node[part] as Record<string, unknown>;
  }
  node[parts[parts.length - 1]] = value;
}

/** Builds the JSON-RPC params object for a call. Exported for tests. */
export function buildParams(spec: Method, args: ToolArgs): Record<string, unknown> {
  const out = structuredClone(spec.fixed ?? {}) as Record<string, unknown>;
  for (const [key, p] of Object.entries(spec.params ?? {})) {
    const value = args[key] ?? (p.type === 'integer' ? p.default : undefined);
    if (value === undefined || value === null) {
      if (p.required) throw new ArgumentError(`"${key}" is required.`);
      continue;
    }
    setPath(out, p.wire, wireValue(key, p, value));
  }
  return out;
}

/** Fills every omitted customer-ID parameter that defaults to the API user's own customer. Looks the ID up at most once. */
async function withBoundPartnerDefaults(params: Record<string, Param>, args: ToolArgs, creds: CoveCredentials): Promise<ToolArgs> {
  const missing = Object.entries(params).filter(([key, p]) => p.defaultsToBoundPartner && (args[key] === undefined || args[key] === null));
  if (missing.length === 0) return args;
  const bound = await boundPartnerId(creds);
  const filled: ToolArgs = { ...args };
  for (const [key, p] of missing) filled[key] = p.type === 'id_array' ? [bound] : bound;
  return filled;
}

export function methodTool(spec: Method): ToolDef {
  if (!READ_METHODS.has(spec.method)) throw new Error(`${spec.name}: Cove method ${spec.method} is not on the read-only allow-list.`);
  const params = spec.params ?? {};
  const properties: Record<string, object> = {};
  for (const [key, p] of Object.entries(params)) properties[key] = schemaFor(p);
  const required = Object.entries(params)
    .filter(([, p]) => p.required)
    .map(([key]) => key);

  const tool: Tool = {
    name: spec.name,
    description: spec.description,
    inputSchema: { type: 'object', properties, ...(required.length ? { required } : {}), additionalProperties: false },
    annotations: READ_ONLY,
  };

  return {
    tier: 'read',
    tool,
    handler: async (args: ToolArgs, creds) => callCove(creds, spec.method, buildParams(spec, await withBoundPartnerDefaults(params, args, creds))),
  };
}
