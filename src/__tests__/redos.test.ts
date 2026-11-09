import { describe, expect, it } from 'vitest';
import { REDACTED, redactText, renderSafe } from '../redact.js';

/**
 * Redaction runs on caller- and vendor-controlled text (notes columns, error
 * bodies up to the 4 MiB upstream cap), so it must stay linear in the input
 * length. Each case is probed small first, so a quadratic implementation
 * fails in seconds instead of hanging the suite for minutes.
 *
 * The real check is the 4M/1M time ratio. The absolute bounds are only
 * backstops against catastrophic (seconds-long) runs and are kept loose,
 * because shared CI runners are often several times slower than a laptop.
 */
const PROBE = 100_000;
const SMALL = 1_000_000;
const LARGE = 4_000_000;

function bestMs(fn: () => unknown, runs = 3): number {
  let best = Infinity;
  for (let i = 0; i < runs; i++) {
    const t0 = performance.now();
    fn();
    best = Math.min(best, performance.now() - t0);
  }
  return best;
}

function expectLinear(make: (n: number) => string, run: (s: string) => unknown): void {
  // The old quadratic regex took about 290 s on 1M chars, so about 3 s on 100k.
  expect(bestMs(() => run(make(PROBE)), 1), 'probe at 100k chars').toBeLessThan(1_000);
  const small = make(SMALL);
  const large = make(LARGE);
  const t1 = bestMs(() => run(small));
  const t4 = bestMs(() => run(large));
  expect(t4, '4M chars').toBeLessThan(5_000);
  // Linear work is ~4x; floor t1 so timer noise on a fast run cannot fail the ratio.
  expect(t4 / Math.max(t1, 5), `time(4M)/time(1M) = ${t4.toFixed(1)}/${t1.toFixed(1)}`).toBeLessThan(8);
}

const repeat = (unit: string) => (n: number) => unit.repeat(Math.ceil(n / unit.length));

describe('redaction is linear on adversarial input', () => {
  it.each([
    ['-eyJ', repeat('-eyJ')],
    ['eyJ', repeat('eyJ')],
    ['chained JWT-shaped segments', repeat('eyJaaaaaaaa.')],
    ['glued JWTs', repeat('eyJaaaaaaaa.bbbbbbbb.cccccccc')],
    ['eyJ with short segments', repeat('eyJaaaaaaaa.b.')],
    ['Bearer', repeat('Bearer ')],
    ['token=', repeat('token=')],
    ['"Password":', repeat('"Password":')],
    ['unterminated quoted value', repeat("visa:'x ")],
    ['nested quoted keys', repeat("password='")],
    ['Bearer before a key', repeat('Bearer password=')],
    ['key then whitespace', (n: number) => `token${' '.repeat(n)}`],
    ['I000', (n: number) => `I${'0'.repeat(n)}`],
  ])('redactText on %s', (_name, make) => {
    expectLinear(make, (s) => redactText(s));
  });

  it('renderSafe on a capped page whose items carry -eyJ runs', () => {
    const page = (n: number) => JSON.stringify({ result: Array.from({ length: 200 }, (_, i) => ({ Id: i, note: '-eyJ'.repeat(Math.ceil(n / 800)) })) });
    expectLinear(page, (s) => renderSafe(JSON.parse(s), 50_000));
  });

  it('renderSafe on a single oversized -eyJ item', () => {
    expectLinear(
      (n) => JSON.stringify({ result: [{ Id: 1, note: '-eyJ'.repeat(Math.ceil(n / 4)) }], totalStatistics: { x: 1 } }),
      (s) => renderSafe(JSON.parse(s), 50_000),
    );
  });
});

const JWT = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U';
const JWT2 = 'eyJ0eXAiOiJKV1QifQ.eyJ1c2VyIjoic2Vjb25kLXRva2VuIn0.c2lnbmF0dXJlLW9mLXRoZS1zZWNvbmQ';

function expectNoJwtPart(out: string, ...jwts: string[]): void {
  for (const jwt of jwts) for (const part of jwt.split('.')) expect(out).not.toContain(part);
}

describe('JWT redaction', () => {
  it('redacts a JWT and keeps the text around it', () => {
    expect(redactText(`token ${JWT} end`)).toBe(`token ${REDACTED} end`);
    expect(redactText(`{"id_token":"x","note":"${JWT}"}`)).toContain(`"note":"${REDACTED}"`);
  });

  it('redacts a JWT glued to preceding text or segments', () => {
    expectNoJwtPart(redactText(`prefix${JWT}`), JWT);
    expectNoJwtPart(redactText(`a.b.${JWT}`), JWT);
    expectNoJwtPart(redactText(`eyJshort.${JWT}`), JWT);
  });

  it('redacts back-to-back JWTs, glued or dot-joined', () => {
    for (const text of [`${JWT}${JWT2}`, `${JWT}.${JWT2}`, `${JWT}-${JWT2}`, `${JWT} ${JWT2}`, `${JWT}${JWT2}${JWT}`]) {
      const out = redactText(text);
      expectNoJwtPart(out, JWT, JWT2);
      expect(out).toContain(REDACTED);
    }
  });

  it('redacts a dot-joined JWT when the first signature contains "eyJ"', () => {
    // The first signature has "eyJ" followed by 11+ characters, so a match also
    // starts inside it; that match must not hide the second token's signature.
    const sigWithEyJ = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.ZsPq79q4M2M5-IkJZK5YRn1eyJ2pSTxRo0HU9JvT1xg';
    expectNoJwtPart(redactText(`${sigWithEyJ}.${JWT2}`), sigWithEyJ, JWT2);
  });

  it('still redacts a secret field whose key directly follows a JWT', () => {
    // The JWT pass may extend over a following 8+-character segment; that
    // must not hide the key from the secret-field pass.
    for (const text of [`${JWT}.AccessToken = 'hunter22'`, `${JWT}.${JWT2}.PasswordHash:"hunter22"`]) {
      expect(redactText(text)).not.toContain('hunter22');
    }
  });

  it('leaves ordinary text alone', () => {
    for (const text of [
      'version 1.2.3 released',
      'a.b.c and eyJ alone',
      'eyJshort.abcdefgh.abcdefgh',
      'eyJabcdefgh.short.abcdefgh',
      'host.example.com/path?x=1',
      '-eyJ'.repeat(1000),
    ]) {
      expect(redactText(text)).toBe(text);
    }
  });

  it('still redacts the repo-specific secret shapes', () => {
    expect(redactText('{"visa":"v-123","Password":"p","Name":"x"}')).toBe(`{"visa":"${REDACTED}","Password":"${REDACTED}","Name":"x"}`);
    expect(redactText(String.raw`{\"Password\":\"p\"}`)).toBe(String.raw`{\"Password\":\"${REDACTED}\"}`);
    expect(redactText(`'I03': 'pw'`)).toBe(`'I03': '${REDACTED}'`);
    expect(redactText('Authorization: Bearer abc.def-ghi')).toBe(`Authorization: ${REDACTED}`);
  });
});

/**
 * Reference for the JWT scanner: every "eyJ" with at least 11 characters to
 * the end of its segment, followed by two segments of at least 8, covers
 * text from the "eyJ" to the end of the third segment. Quadratic and only
 * for small fuzz inputs.
 */
function jwtSpans(text: string): [number, number][] {
  const spans: [number, number][] = [];
  for (const run of text.matchAll(/[A-Za-z0-9_.-]+/g)) {
    const segs: [number, number][] = [];
    let at = run.index;
    for (const seg of run[0].split('.')) {
      segs.push([at, at + seg.length]);
      at += seg.length + 1;
    }
    for (let k = 0; k + 2 < segs.length; k++) {
      if (segs[k + 1][1] - segs[k + 1][0] < 8 || segs[k + 2][1] - segs[k + 2][0] < 8) continue;
      for (let p = text.indexOf('eyJ', segs[k][0]); p >= 0 && segs[k][1] - p >= 11; p = text.indexOf('eyJ', p + 1)) {
        spans.push([p, segs[k + 2][1]]);
      }
    }
  }
  return spans.sort((a, b) => a[0] - b[0]);
}

function oracleRedactJwts(text: string): string {
  const out: string[] = [];
  let copied = 0;
  for (const [start, end] of jwtSpans(text)) {
    if (start >= copied) out.push(text.slice(copied, start), REDACTED);
    copied = Math.max(copied, end);
  }
  out.push(text.slice(copied));
  return out.join('');
}

/** Deterministic PRNG (mulberry32) so a failing fuzz case is reproducible. */
function prng(seed: number): () => number {
  return () => {
    seed = (seed + 0x6d2b79f5) | 0;
    let t = Math.imul(seed ^ (seed >>> 15), 1 | seed);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/** Short strings dense in "eyJ", dots and 8+-character segments. No whitespace or quotes, so only the JWT pass applies. */
function fuzzCases(count: number, seed: number): string[] {
  const rand = prng(seed);
  const parts = ['eyJ', 'eyJ', 'a', 'Z9', '_', '-', '.', 'abcdefgh.', '~'];
  return Array.from({ length: count }, () => {
    let s = '';
    for (let n = 5 + Math.floor(rand() * 40); n > 0; n--) s += parts[Math.floor(rand() * parts.length)];
    return s;
  });
}

describe('JWT redaction coverage (fuzz)', () => {
  const cases = fuzzCases(30_000, 0xc0ffee);

  it('matches the exact-coverage oracle', () => {
    const differing = cases.filter((s) => redactText(s) !== oracleRedactJwts(s));
    expect(differing.slice(0, 5), `${differing.length} of ${cases.length} differ`).toEqual([]);
  });

  it('covers everything the regex on main redacted', () => {
    // The pattern this scanner replaced (quadratic, so only run on short inputs).
    const mainJwt = /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
    const missed = cases.filter((s) => {
      const covered = new Uint8Array(s.length);
      for (const [start, end] of jwtSpans(s)) covered.fill(1, start, end);
      return [...s.matchAll(mainJwt)].some((m) => covered.subarray(m.index, m.index + m[0].length).includes(0));
    });
    expect(missed.slice(0, 5), `${missed.length} of ${cases.length} miss a main match`).toEqual([]);
  });
});

/** redactText as it was on main (regex-based; quadratic, so only for short inputs). */
function mainRedactText(text: string): string {
  const quote = String.raw`(?:\\?"|'|&quot;)`;
  const key = String.raw`[\w-]{0,32}(?:pass(?:word|phrase)|token|secret|visa|privatekey|securitycode|encryptionkey|authorization|apikey|accesskey|credential|takeoverguid|autologin)[\w-]{0,32}|I0*3|QW`;
  const field = new RegExp(String.raw`((?<![\w-])${quote}?(?:${key})${quote}?\s*[:=]\s*)(\\?"|'|&quot;)(?:(?!\2).)*?\2`, 'gi');
  return text
    .replace(/\bBearer\s+[A-Za-z0-9._~+/-]+=*/gi, REDACTED)
    .replace(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g, REDACTED)
    .replace(field, `$1$2${REDACTED}$2`);
}

describe('redaction coverage versus main (differential fuzz)', () => {
  it('hides every planted secret that main hid', () => {
    const rand = prng(0x5ec7e7);
    const pick = <T,>(xs: readonly T[]) => xs[Math.floor(rand() * xs.length)];
    const b64 = (n: number) => Array.from({ length: n }, () => pick([...'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'])).join('');
    const value = () => `v${b64(12)}`;
    // A JWT whose signature sometimes carries "eyJ" plus 11+ characters (the shape that once leaked).
    const jwt = () => `eyJ${b64(20)}.eyJ${b64(30)}.${rand() < 0.3 ? `${b64(5)}eyJ${b64(20)}` : b64(43)}`;
    const fragments: (() => [string, string[]])[] = [
      () => { const t = jwt(); return [t, t.split('.')]; },
      () => { const v = value(); return [`Bearer ${v}`, [v]]; },
      () => { const v = value(); return [`{"Password":"${v}"}`, [v]]; },
      () => { const v = value(); return [String.raw`\"visa\":\"${v}\"`, [v]]; },
      () => { const v = value(); return [`AccessToken = '${v}'`, [v]]; },
      () => { const v = value(); return [`&quot;I03&quot;:&quot;${v}&quot;`, [v]]; },
      () => [`note${b64(8)}`, []],
    ];
    const seps = ['', '.', '-', ' ', '"', ',', '\n'];
    const leaks: string[] = [];
    for (let i = 0; i < 20_000; i++) {
      let text = '';
      const secrets: string[] = [];
      for (let n = 1 + Math.floor(rand() * 4); n > 0; n--) {
        const [t, s] = pick(fragments)();
        text += t + pick(seps);
        secrets.push(...s);
      }
      const before = mainRedactText(text);
      const after = redactText(text);
      if (secrets.some((s) => !before.includes(s) && after.includes(s))) leaks.push(text);
    }
    expect(leaks.slice(0, 5), `${leaks.length} inputs leak a secret main hid`).toEqual([]);
  });
});

describe('no pass hides another pass match', () => {
  // A token match that runs on over a key, and a field match that stops at a
  // quote nested inside its value, each once hid the real value from the other pass.
  it.each([
    ["Bearer password='password='Summer2024x'", 'Summer2024x'],
    ['Bearer visa:"QW":"Summer2024x"', 'Summer2024x'],
    ["Authorization: Bearer token='apikey='Summer2024x' rejected", 'Summer2024x'],
    ["eyJZPnrtapL.GzjkXW5p.password='password='SECRET'", 'SECRET'],
    ["xeyJaaaaaaaa.bbbbbbbb.ccccccccpassword='x Bearer\nabc Summer2024x'", 'Summer2024x'],
  ])('redactText(%j)', (text, secret) => {
    expect(mainRedactText(text)).not.toContain(secret);
    expect(redactText(text)).not.toContain(secret);
  });

  it('renderSafe on a page item and on a plain object', () => {
    expect(renderSafe({ result: [{ Id: 1, note: "Bearer password='password='Summer2024x'" }] }, 5000)).not.toContain('Summer2024x');
    expect(renderSafe({ note: 'Bearer visa:"QW":"Summer2024x"' }, 5000)).not.toContain('Summer2024x');
  });

  it('redacts a superset of what main redacted on a fixed corpus', () => {
    // Every combination of a token-ish prefix, a (possibly nested) secret field
    // and a tail. No word may show up in the output more often than on main.
    const prefixes = ['', 'x ', 'Bearer ', 'Bearer\n', 'Authorization: Bearer ', 'eyJZPnrtapL.GzjkXW5p.', 'xeyJaaaaaaaa.bbbbbbbb.cccccccc', `${JWT}.`, JWT, 'note-'];
    const fields = [
      "password='Summer2024x'",
      "password='password='Summer2024x'",
      "token='apikey='Summer2024x'",
      'visa:"QW":"Summer2024x"',
      'visa:&quot;QW&quot;:&quot;Summer2024x&quot;',
      String.raw`\"Password\":\"Summer2024x\"`,
      '"Password":"Summer2024x"',
      "AccessToken = 'Summer2024x'",
      "password='x Bearer\nabc Summer2024x'",
      "password='Summer2024x",
      "'I03': 'Summer2024x'",
    ];
    const tails = ['', " don't", ' rejected', `.${JWT2}`, '"'];
    const words = (s: string) => s.match(/[A-Za-z0-9]{3,}/g) ?? [];
    const count = (s: string, w: string) => s.split(w).length - 1;
    const leaks: string[] = [];
    for (const p of prefixes) {
      for (const f of fields) {
        for (const t of tails) {
          const text = p + f + t;
          const before = mainRedactText(text);
          const after = redactText(text);
          if (words(text).some((w) => !REDACTED.includes(w) && count(after, w) > count(before, w))) leaks.push(text);
        }
      }
    }
    expect(leaks, `${leaks.length} of ${prefixes.length * fields.length * tails.length} inputs show a word more often than main`).toEqual([]);
  });
});
