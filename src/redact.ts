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
 *
 * Every text pass is linear in the input length: redaction runs on vendor-
 * and caller-controlled text (notes columns, error bodies up to the upstream
 * cap), where a backtracking pattern would be a denial of service.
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

const DOT = 0x2e;

/** Base64url characters plus ".": [A-Za-z0-9_.-]. */
function isTokenChar(c: number): boolean {
  return (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) || (c >= 0x30 && c <= 0x39) || c === 0x5f || c === 0x2d || c === DOT;
}

/** Index of the first "eyJ" inside text[from, to), or -1. Never looks past `to`. */
function findEyJ(text: string, from: number, to: number): number {
  for (let i = from; i + 3 <= to; i++) {
    if (text.charCodeAt(i) === 0x65 && text.charCodeAt(i + 1) === 0x79 && text.charCodeAt(i + 2) === 0x4a) return i;
  }
  return -1;
}

/**
 * Redacts JWT-shaped tokens: three consecutive dot-separated segments of
 * [A-Za-z0-9_-], each at least 8 characters, the first counted from an "eyJ".
 * No word boundary is needed, so a token glued to other text still matches;
 * the text before its "eyJ" is kept. Back-to-back tokens are covered too: every
 * segment is tried as a header, so a token whose "eyJ" is glued onto (or sits
 * inside) a segment already matched is found, and a match starting inside
 * text already redacted just extends the redaction.
 *
 * One forward pass, O(n): each maximal run of [A-Za-z0-9_.-] is scanned once
 * to record its segment bounds, then walked by segment index, each segment
 * searched for "eyJ" exactly once and only within itself; untouched text is
 * copied in slices. The regex this replaces
 * (\beyJ[...]{8,}\.[...]{8,}\.[...]{8,}\b) retried from every "eyJ" of a
 * long run such as "-eyJ-eyJ...", which is quadratic.
 */
function redactJwts(text: string): string {
  const out: string[] = [];
  let copied = 0; // text[0, copied) is already in `out`
  let i = 0;
  while (i < text.length) {
    if (!isTokenChar(text.charCodeAt(i))) {
      i++;
      continue;
    }
    const starts: number[] = [];
    const ends: number[] = [];
    let start = i;
    for (; i < text.length && isTokenChar(text.charCodeAt(i)); i++) {
      if (text.charCodeAt(i) === DOT) {
        starts.push(start);
        ends.push(i);
        start = i + 1;
      }
    }
    starts.push(start);
    ends.push(i);
    // Every segment is tried as a header, including those inside a match:
    // skipping ahead after a match would miss a token whose header sits in
    // the payload or signature just matched and that reaches further.
    for (let k = 0; k + 2 < starts.length; k++) {
      const at = findEyJ(text, starts[k], ends[k]);
      if (at >= 0 && ends[k] - at >= 11 && ends[k + 1] - starts[k + 1] >= 8 && ends[k + 2] - starts[k + 2] >= 8) {
        if (at >= copied) out.push(text.slice(copied, at), REDACTED);
        copied = ends[k + 2];
      }
    }
  }
  out.push(text.slice(copied));
  return out.join('');
}

const BEARER = /\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi;

/** A quote as it appears in echoed text: `"`, `\"` (escaped JSON), `'`, or `&quot;` (HTML). */
const QUOTE = String.raw`(?:\\?"|'|&quot;)`;

/**
 * A credential-named key echoed with a quoted value inside a message, e.g.
 * `"visa":"..."`, `{\"Password\":\"...\"}`, `'visa': '...'`, `&quot;I03&quot;:&quot;...&quot;`.
 * Group 1 is the key and separator, group 2 the value's opening quote. The
 * key affixes are bounded so a long run of word characters cannot make the
 * match quadratic, and a match only starts where a key can start.
 */
const SECRET_TEXT_FIELD = new RegExp(
  String.raw`((?<![\w-])${QUOTE}?(?:[\w-]{0,32}(?:${SENSITIVE_KEY_PART.source})[\w-]{0,32}|I0*3|QW)${QUOTE}?\s*[:=]\s*)(\\?"|'|&quot;)(?:(?!\2).)*?\2`,
  'gi',
);

/**
 * Pattern-based redaction plus exact removal of any secrets known for this
 * request. Secret fields go first: that pass keeps the key and replaces only
 * the quoted value, so the token passes still see every token, while a token
 * match that runs on over a following key (`<jwt>.AccessToken = '...'`) can
 * no longer hide that key's value.
 */
export function redactText(text: string, knownSecrets: readonly (string | undefined)[] = []): string {
  let out = text;
  for (const secret of knownSecrets) {
    if (secret && secret.length >= 4) out = out.split(secret).join(REDACTED);
  }
  out = out.replace(SECRET_TEXT_FIELD, `$1$2${REDACTED}$2`);
  return redactJwts(out.replace(BEARER, REDACTED));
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

/** Largest n in [0, hi] for which fits(n) holds, by binary search; fits(0) is assumed. */
function largestFitting(hi: number, fits: (n: number) => boolean): number {
  let lo = 0;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (fits(mid)) lo = mid;
    else hi = mid - 1;
  }
  return lo;
}

/**
 * Fits a list under the cap by dropping `result` items from the end while
 * keeping every other top-level field (e.g. totalStatistics). If not even the
 * first item fits, it is returned cut as text under `first_item_cut`, so the
 * page is never silently empty. Returns undefined when even an empty
 * `result` does not fit.
 *
 * `page` is the parse of the whole response text after redaction, so every
 * field and item here is already redacted in the context of the full text.
 * Nothing is redacted again piece by piece: a quoted secret that opens in one
 * item and closes in a later one (`password='...` then `don't`) is only
 * caught on the whole text. The other fields and each item are serialized
 * once; the binary search only joins those slices. `result` is written last.
 */
function shrinkPage(page: Page, maxChars: number): string | undefined {
  const total = page.result.length;
  const fields = JSON.stringify({ ...page, result: undefined }).slice(1, -1);
  const items = page.result.map((v) => JSON.stringify(v));
  const render = (meta: Record<string, unknown>, n: number) =>
    `{${fields ? `${fields},` : ''}${JSON.stringify({ truncated: true, returned_items: n, total_items_in_page: total, ...meta }).slice(1, -1)},"result":[${items.slice(0, n).join(',')}]}`;
  const build = (n: number) =>
    render(
      {
        truncation_hint:
          `Only the first ${n} of ${total} items fit in the response. ` +
          'Where the tool supports start_record_number/records_count, page with a smaller records_count; otherwise narrow the query (a child partner, a filter).',
      },
      n,
    );
  if (build(0).length > maxChars) return undefined;
  // Output length only grows with n.
  const n = largestFitting(total - 1, (m) => build(m).length <= maxChars);
  if (n > 0 || total === 0) return build(n);

  const cut = (chars: number) =>
    render(
      {
        truncation_hint:
          `The first of ${total} items alone exceeds the ${maxChars}-character limit, so first_item_cut holds the start of its redacted JSON, cut short (not parseable). ` +
          'Narrow the query (fewer columns, a filter, a child partner) to get whole items.',
        first_item_cut: items[0].slice(0, chars),
      },
      0,
    );
  if (cut(0).length > maxChars) return undefined;
  return cut(largestFitting(Math.min(items[0].length, maxChars), (c) => cut(c).length <= maxChars));
}

function parseOrUndefined(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

/**
 * Serializes, redacts, then fits the cap. The single exit path for tool
 * output. Length is measured on the redacted text. The whole text is redacted
 * once, before anything is cut, so the output never shows what that pass hid.
 * An oversized list is shrunk structurally (other fields kept) from the parse
 * of that redacted text; if redaction left it unparseable, or it is not a
 * list, it is cut as text.
 */
export function renderSafe(value: unknown, maxChars: number, knownSecrets: readonly (string | undefined)[] = []): string {
  if (typeof value === 'string') return truncate(redactText(value, knownSecrets), maxChars);
  const text = redactText(JSON.stringify(redactValue(value)) ?? 'null', knownSecrets);
  if (text.length <= maxChars) return text;
  const page = parseOrUndefined(text);
  return (isPage(page) && shrinkPage(page, maxChars)) || truncate(text, maxChars);
}
