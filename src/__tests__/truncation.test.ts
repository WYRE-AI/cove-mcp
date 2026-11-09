import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { renderSafe } from '../redact.js';
import { getDefaultToolset } from '../tools/index.js';
import { clearEnvCredentials, FAKE_API_TOKEN, loginRoute, mockCove, rpcResult, setEnvCredentials, textOf } from './helpers.js';

const CAP = 2_000;

/** A statistics page: devices under `result`, output params (totalStatistics) beside it. */
function statsPage(n: number) {
  const result = Array.from({ length: n }, (_, i) => ({ AccountId: i, PartnerId: 1, Flags: null, Settings: [{ I1: `device-${i}` }, { I14: '123456789' }] }));
  return { result, totalStatistics: { 'SUM(I14)': '999' } };
}

describe('truncation keeps the list shape', () => {
  it('shrinks result and keeps other top-level fields', () => {
    const body = statsPage(200);
    const out = renderSafe(body, CAP);
    expect(out.length).toBeLessThanOrEqual(CAP);
    const parsed = JSON.parse(out);
    expect(parsed).toMatchObject({ totalStatistics: { 'SUM(I14)': '999' }, truncated: true, total_items_in_page: 200 });
    expect(parsed.returned_items).toBeGreaterThan(0);
    expect(parsed.returned_items).toBeLessThan(200);
    expect(parsed.result).toEqual(body.result.slice(0, parsed.returned_items));
    expect(parsed.truncation_hint).toMatch(/records_count/);
  });

  it('fits as many items as the cap allows (one more would not fit)', () => {
    const body = statsPage(200);
    const parsed = JSON.parse(renderSafe(body, CAP));
    const oneMore = { ...parsed, result: body.result.slice(0, parsed.returned_items + 1), returned_items: parsed.returned_items + 1 };
    expect(JSON.stringify(oneMore).length).toBeGreaterThan(CAP);
  });

  it('leaves lists under the cap unchanged', () => {
    const body = statsPage(3);
    expect(renderSafe(body, CAP)).toBe(JSON.stringify(body));
  });

  it('redacts before measuring, so secrets in items never reach the output', () => {
    const body = { result: Array.from({ length: 100 }, (_, i) => ({ Id: i, note: `leaked ${FAKE_API_TOKEN}` })) };
    const out = renderSafe(body, CAP, [FAKE_API_TOKEN]);
    expect(out).not.toContain(FAKE_API_TOKEN);
    expect(JSON.parse(out)).toMatchObject({ truncated: true });
  });

  it('cuts the first item as marked text when even one item exceeds the cap, keeping the other fields', () => {
    const body = { result: [{ Id: 7, note: `"quoted" ${'x'.repeat(CAP * 2)} ${FAKE_API_TOKEN}` }, { Id: 8 }], totalStatistics: { 'SUM(I14)': '999' } };
    const out = renderSafe(body, CAP, [FAKE_API_TOKEN]);
    expect(out.length).toBeLessThanOrEqual(CAP);
    expect(out).not.toContain(FAKE_API_TOKEN.slice(0, 12));
    const parsed = JSON.parse(out);
    expect(parsed).toMatchObject({ totalStatistics: { 'SUM(I14)': '999' }, truncated: true, returned_items: 0, total_items_in_page: 2, result: [] });
    expect(parsed.first_item_cut).toMatch(/^\{"Id":7,"note":"\\"quoted\\" x+$/);
    expect(parsed.truncation_hint).toMatch(/first_item_cut/);
  });

  describe('a secret quote that closes in a later item stays hidden when the page is shrunk', () => {
    // Whole-text redaction hides "Summer2024x": the quoted value runs from the
    // "'" after password= to the apostrophe in "don't". Redacting each item on
    // its own would see an unclosed quote and leave the value in place.
    it.each([
      ['a sliced result', { result: [{ Id: 1, note: "password='Summer2024x" }, { Id: 2, note: "don't" }, { Id: 3, note: 'x'.repeat(5000) }] }, 600],
      ['first_item_cut', { result: [{ Id: 1, note: "password='Summer2024x", big: 'x'.repeat(5000) }, { Id: 2, note: "don't", big: 'x'.repeat(5000) }] }, CAP],
      // Main leaked this one too: its one-item slice no longer holds the closing quote.
      ['a one-item slice', { result: [{ Id: 1, note: "password='Summer2024x" }, { Id: 2, note: `don't ${'x'.repeat(5000)}` }] }, CAP],
    ])('%s', (_name, body, cap) => {
      const out = renderSafe(body, cap);
      expect(out.length).toBeLessThanOrEqual(cap);
      expect(out).not.toContain('Summer2024x');
    });
  });

  it('string-truncates output with no result array', () => {
    const out = renderSafe({ result: { Id: 1, blob: 'x'.repeat(CAP * 2) } }, CAP);
    expect(out).toMatch(/\[truncated: \d+ more characters omitted/);
  });
});

describe('truncation through a tool call', () => {
  beforeEach(() => {
    setEnvCredentials();
    process.env.COVE_MAX_RESPONSE_CHARS = String(CAP);
  });
  afterEach(() => {
    vi.unstubAllGlobals();
    clearEnvCredentials();
    delete process.env.COVE_MAX_RESPONSE_CHARS;
  });

  it('a large statistics page is shrunk and keeps totalStatistics', async () => {
    const page = statsPage(500);
    mockCove([loginRoute(), (call) => (call.body.method !== 'Login' ? rpcResult(call, page.result, 'v', { totalStatistics: page.totalStatistics }) : undefined)]);
    const res = await getDefaultToolset().dispatch('cove_device_statistics_list', { partner_id: 1, records_count: 500 });
    expect(res.isError).toBeFalsy();
    const parsed = JSON.parse(textOf(res));
    expect(parsed).toMatchObject({ truncated: true, total_items_in_page: 500, totalStatistics: { 'SUM(I14)': '999' } });
  });
});
