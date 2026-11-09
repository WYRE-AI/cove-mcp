import { describe, expect, it } from 'vitest';
import { REDACTED, redactText, renderSafe } from '../redact.js';

/**
 * Redaction runs on caller- and vendor-controlled text (notes columns, error
 * bodies up to the 4 MiB upstream cap), so it must stay linear in the input
 * length. Each case is probed small first, so a quadratic implementation
 * fails in seconds instead of hanging the suite for minutes.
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
  expect(bestMs(() => run(make(PROBE)), 1), 'probe at 100k chars').toBeLessThan(100);
  const small = make(SMALL);
  const large = make(LARGE);
  const t1 = bestMs(() => run(small));
  const t4 = bestMs(() => run(large));
  expect(t4, '4M chars').toBeLessThan(500);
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
