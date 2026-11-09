/**
 * Output hygiene for anything returned to the model or written to logs.
 * Order matters: redact first, then truncate, so a secret straddling the
 * truncation boundary can never survive as a partial prefix.
 *
 * Cove read responses carry plaintext secrets: AccountInfo (EnumerateAccounts,
 * GetAccountInfoById) returns each device's `Password` and installation
 * `Token`, UserInfo has `Password`, storage node `CommonInfo` has `Password`,
 * statistics column I3 (legacy QW) is the device password, and every JSON-RPC
 * envelope has a `visa` (session token). Keys are matched by pattern, not
 * exact name, so `PasswordHash`, `AccessToken`, `SecurityCode` and the like
 * are caught too, and JSON-encoded string fields (profile data) are parsed and
 * redacted the same way. Any non-empty value under a matching key is
 * replaced, whatever its type. Secrets known for the request (the API token,
 * the visa) are also removed by exact match.
 */

export const REDACTED = '[REDACTED]';

/** A key holds a credential if, lower-cased with `_`, `-` and spaces removed, it contains one of these. */
const SENSITIVE_KEY_PART =
  /pass(?:word|phrase)|token|secret|visa|privatekey|securitycode|encryptionkey|authorization|apikey|accesskey|credential|takeoverguid|autologin/;

/** Statistics column code for the device password: I3 with any zero padding (I03), or legacy QW. */
const PASSWORD_COLUMN = /^(?:i0*3|qw)$/;

function isSensitiveKey(key: string): boolean {
  const k = key.toLowerCase().replace(/[\s_-]/g, '');
  return SENSITIVE_KEY_PART.test(k) || PASSWORD_COLUMN.test(k);
}

/** A string holding a JSON object or array is parsed, redacted, and re-serialized; anything else is returned as is. */
function redactJsonString(s: string, depth: number): string {
  const t = s.trim();
  if (!t.startsWith('{') && !t.startsWith('[')) return s;
  try {
    return JSON.stringify(redactValue(JSON.parse(t), depth + 1));
  } catch {
    return s;
  }
}

/** Recursively replaces values under credential-named keys. Returns a new value; the input is not mutated. */
export function redactValue(value: unknown, depth = 0): unknown {
  if (depth > 64) return REDACTED;
  if (typeof value === 'string') return redactJsonString(value, depth);
  if (Array.isArray(value)) return value.map((v) => redactValue(v, depth + 1));
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {};
    for (const [key, v] of Object.entries(value as Record<string, unknown>)) {
      out[key] = isSensitiveKey(key) && v !== null && v !== undefined && v !== '' ? REDACTED : redactValue(v, depth + 1);
    }
    return out;
  }
  return value;
}

const TEXT_PATTERNS: RegExp[] = [
  /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g,
];

/** A quote as it appears in echoed text: `"`, `\"` (escaped JSON), `'`, or `&quot;` (HTML). */
const QUOTE = String.raw`(?:\\?"|'|&quot;)`;

/**
 * A credential-named key echoed with a quoted value inside a message, e.g.
 * `"visa":"..."`, `{\"Password\":\"...\"}`, `'visa': '...'`, `&quot;I03&quot;:&quot;...&quot;`.
 * Group 1 is the key and separator, group 2 the value's opening quote. The
 * key affixes are bounded so a long run of word characters cannot make the
 * match quadratic.
 */
const SECRET_TEXT_FIELD = new RegExp(
  String.raw`((?<![\w-])${QUOTE}?(?:[\w-]{0,32}(?:${SENSITIVE_KEY_PART.source})[\w-]{0,32}|I0*3|QW)${QUOTE}?\s*[:=]\s*)(\\?"|'|&quot;)(?:(?!\2).)*?\2`,
  'gi',
);

/** Pattern-based redaction plus exact removal of any secrets known for this request. */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  for (const pattern of TEXT_PATTERNS) out = out.replace(pattern, REDACTED);
  return out.replace(SECRET_TEXT_FIELD, `$1$2${REDACTED}$2`);
}

export function truncate(text: string, maxChars: number): string {
  if (text.length <= maxChars) return text;
  const omitted = text.length - maxChars;
  return `${text.slice(0, maxChars)}\n\n[truncated: ${omitted} more characters omitted. Narrow the query with records_count, a filter, or a smaller partner.]`;
}

/** Cove returns lists under `result` (the JSON-RPC result's own `result` field), with output params beside it. */
type Page = Record<string, unknown> & { result: unknown[] };

function isPage(value: unknown): value is Page {
  return !!value && typeof value === 'object' && !Array.isArray(value) && Array.isArray((value as Page).result);
}

/**
 * Fits a list under the cap by dropping `result` items from the end while
 * keeping every other top-level field (e.g. totalStatistics). Returns
 * undefined when even an empty `result` does not fit.
 */
function shrinkPage(page: Page, maxChars: number, render: (v: unknown) => string): string | undefined {
  const total = page.result.length;
  const build = (n: number) =>
    render({
      ...page,
      result: page.result.slice(0, n),
      truncated: true,
      returned_items: n,
      total_items_in_page: total,
      truncation_hint:
        `Only the first ${n} of ${total} items fit in the response. ` +
        'Where the tool supports start_record_number/records_count, page with a smaller records_count; otherwise narrow the query (a child partner, a filter).',
    });
  if (build(0).length > maxChars) return undefined;
  // Output length only grows with n, so binary-search the largest n that fits.
  let lo = 0;
  let hi = total - 1;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (build(mid).length <= maxChars) lo = mid;
    else hi = mid - 1;
  }
  return build(lo);
}

/**
 * Serializes, redacts, then fits the cap. The single exit path for tool
 * output. Length is measured on the redacted text. An oversized list is
 * shrunk structurally (other fields kept); anything else is cut as text.
 */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  if (typeof value === 'string') return truncate(redactText(value, knownSecrets), maxChars);
  const render = (v: unknown) => redactText(JSON.stringify(v) ?? 'null', knownSecrets);
  const redacted = redactValue(value);
  const text = render(redacted);
  if (text.length <= maxChars) return text;
  return (isPage(redacted) && shrinkPage(redacted, maxChars, render)) || truncate(text, maxChars);
}
