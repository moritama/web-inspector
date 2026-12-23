/**
 * Web Technology & Security Inspector
 * Permissions-Policy の string の項目を URL・origin として確かめる受け入れテスト（H8・§4.2）
 * (tests/permissions-policy-string-origin.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.4/design/T03.md
 *
 * - string は URL として解釈でき、その origin が opaque でないときだけ有効（§4.2 の表のすべての行）
 * - 値そのものが string（指定全体が無視）と、Inner List の中の string（項目だけ無視）の両方
 * - `"self"` のときだけ、案内に self を引用符なしで書く説明を足す（断定しない）
 * - 重さは info / info のまま。SEC-PERM-01〜03・05 の判定、要確認の件数とバッジは変わらない
 * - token は今までどおり `*`・`self` だけが有効
 *
 * 文言は一字一句ではなく、v1.8.3 で決めた語句（指定全体・既定の許可・項目だけ）と、`"self"` の案内の核だけを確かめる。
 */

import { describe, expect, it, vi } from 'vitest';
import { executeInspection } from '../src/background/service-worker';
import { checkHttpHeaders } from '../src/security/headers';
import { isRequiresAttention } from '../src/shared/security-status';
import type { DomSignals, InspectionReport, SecurityCheckResult } from '../src/shared/types';

const URL_HTTPS = 'https://pp.example.test/';
const ORIGIN_A = 'https://a.example.test';

/** Permissions-Policy 以外を推奨どおりにそろえたヘッダー */
const BASE_HEADERS: Record<string, string[]> = {
  'strict-transport-security': ['max-age=31536000; includeSubDomains'],
  'content-security-policy': ["default-src 'self'; frame-ancestors 'none'"],
  'x-frame-options': ['DENY'],
  'x-content-type-options': ['nosniff'],
  'referrer-policy': ['strict-origin-when-cross-origin'],
  'cross-origin-opener-policy': ['same-origin'],
};

const runPP = (lines: string[] | undefined): SecurityCheckResult[] => {
  const headers: Record<string, string[]> = { ...BASE_HEADERS };
  if (lines) headers['permissions-policy'] = lines;
  return checkHttpHeaders(headers, URL_HTTPS, true);
};

const byId = (checks: SecurityCheckResult[], id: string): SecurityCheckResult[] =>
  checks.filter((c) => c.checkId === id);

const permIds = (checks: SecurityCheckResult[]): string[] =>
  checks
    .filter((c) => c.checkId.startsWith('SEC-PERM-'))
    .map((c) => c.checkId)
    .sort();

/** SEC-PERM-04 が 1 件だけ、info / info で、根拠がそろっていることを確かめる */
function expectPerm04(checks: SecurityCheckResult[]): SecurityCheckResult {
  const found = byId(checks, 'SEC-PERM-04');
  expect(found.length, `SEC-PERM-04 が 1 件ではありません（${found.length} 件）`).toBe(1);
  const c = found[0];
  expect(c.status).toBe('info');
  expect(c.severity).toBe('info');
  expect(c.name).toBe('Permissions-Policy');
  expect(c.category).toBe('http-headers');
  expect(c.scope).toBe(URL_HTTPS);
  expect(c.observed.length).toBeGreaterThan(0);
  expect(c.description.length).toBeGreaterThan(0);
  expect(c.recommendation.length).toBeGreaterThan(0);
  expect(isRequiresAttention(c)).toBe(false);
  return c;
}

const evidenceText = (c: SecurityCheckResult): string => `${c.observed} ${c.description}`;

/** v1.8.3 の SEC-PERM-04 の 2 つの文面を見分ける語句（v1.8.3 の設計メモ「仕様の解釈」と同じ） */
const WHOLE_IGNORED = ['指定全体', '既定の許可'];
const ITEM_IGNORED = '項目だけ';

/** `"self"` の案内（H8）。二重引用符で囲んだ self を示す */
const QUOTED_SELF = '"self"';

// ---------------------------------------------------------------------------
// 前提（外部の事実）: WHATWG URL の origin
// ---------------------------------------------------------------------------

describe('前提: 実行環境の URL は WHATWG URL Standard の origin を返す（設計メモ「外部の事実」）', () => {
  it('https の URL の origin はスキーム・ホスト・ポートで、パスを含まない', () => {
    expect(new URL(`${ORIGIN_A}/path`).origin).toBe(ORIGIN_A);
  });

  it('data: の URL の origin は opaque（直列化すると "null"）', () => {
    expect(new URL('data:text/plain,x').origin).toBe('null');
  });

  it('ホストに * を含む https の URL（既存の陰性 https://*.example.test）は解釈でき、origin は opaque でない', () => {
    expect(new URL('https://*.example.test').origin).not.toBe('null');
  });
});

// ---------------------------------------------------------------------------
// §4.2 の表: 出る行
// ---------------------------------------------------------------------------

// v1.8.5 T01（H1・H4）: "*" は SEC-PERM-02 に移した。リストの項目がすべて無効な値（"self" だけなど）は
// 「すべて無効」の文面になるので下の describe に分けた（tests/permissions-policy-chrome-behavior.test.ts）
describe('H8: SEC-PERM-04 — Inner List の中の string が URL として解釈できない・origin が opaque（リストの一部だけが無効）', () => {
  it.each([
    ['camera=(self "self")', 'self（token）は有効、"self" の項目だけ無視'],
    [`camera=("self" "${ORIGIN_A}")`, '正しいオリジンは有効、"self" の項目だけ無視'],
    ['camera=(self "a.example.test")', 'self（token）は有効、スキームの無い項目だけ無視'],
    ['camera=(self "data:text/plain,x")', 'self（token）は有効、opaque な origin の項目だけ無視'],
  ])('陽性: %j（%s）は SEC-PERM-04 が info / info で 1 件、文面は「項目だけ」で「指定全体」とは書かない', (value) => {
    const checks = runPP([value]);
    const c = expectPerm04(checks);
    expect(evidenceText(c)).toContain('camera');
    expect(c.description).toContain(ITEM_IGNORED);
    expect(c.description).not.toContain(WHOLE_IGNORED[0]);
  });
});

describe('H8・v1.8.5 H4: SEC-PERM-04 — Inner List の string がすべて URL として解釈できない・origin が opaque（すべて無効）', () => {
  it.each([
    ['camera=("self")', '"self"（URL にならない）'],
    ['camera=("a.example.test")', 'スキームが無く URL にならない'],
    ['camera=("*.example.test")', 'スキームが無く URL にならない'],
    ['camera=("data:text/plain,x")', 'opaque な origin'],
  ])('陽性: %j（%s）は SEC-PERM-04 が info / info で 1 件、「指定全体」とは書かず、「残りの項目で許可が決まります」とも書かない', (value) => {
    const checks = runPP([value]);
    const c = expectPerm04(checks);
    expect(evidenceText(c)).toContain('camera');
    expect(c.description).not.toContain(WHOLE_IGNORED[0]);
    expect(c.description).not.toContain('残りの項目で許可が決まります');
  });
});

describe('H8: SEC-PERM-04 — 値そのものが string で、URL として解釈できない（指定全体が無視）', () => {
  it.each([
    ['camera="self"', '"self"'],
    ['camera="a.example.test"', 'スキームが無い'],
    ['camera="data:text/plain,x"', 'opaque な origin'],
  ])('陽性: %j（%s）は SEC-PERM-04 が info / info で 1 件、文面は「指定全体が無視・既定の許可のまま」', (value) => {
    const checks = runPP([value]);
    const c = expectPerm04(checks);
    expect(evidenceText(c)).toContain('camera');
    for (const phrase of WHOLE_IGNORED) expect(c.description).toContain(phrase);
    expect(c.description).not.toContain(ITEM_IGNORED);
  });
});

describe('H8: 引用符の無いオリジン（token）は今までどおり SEC-PERM-04（指定全体）', () => {
  it(`陽性: camera=${ORIGIN_A} は SEC-PERM-04（指定全体が無視）`, () => {
    const c = expectPerm04(runPP([`camera=${ORIGIN_A}`]));
    for (const phrase of WHOLE_IGNORED) expect(c.description).toContain(phrase);
  });
});

// ---------------------------------------------------------------------------
// §4.2 の表: 出ない行
// ---------------------------------------------------------------------------

describe('H8: SEC-PERM-04 — 陰性（URL として解釈でき、origin が opaque でない string）', () => {
  it.each([
    `camera=("${ORIGIN_A}")`,
    `camera=("${ORIGIN_A}/path")`,
    `camera=(self "${ORIGIN_A}")`,
    `camera="${ORIGIN_A}"`,
    `camera="${ORIGIN_A}/path"`,
    `camera=("${ORIGIN_A}" "https://b.example.test")`,
    `camera=("${ORIGIN_A}:8443")`,
    'geolocation=(self "https://*.example.test")',
    `camera=(self;foo=1 "${ORIGIN_A}";bar)`,
  ])('陰性: %j では SEC-PERM-04 が出ない', (value) => {
    expect(byId(runPP([value]), 'SEC-PERM-04')).toEqual([]);
  });

  it.each(['camera=()', 'camera=self', 'camera=(self)', 'geolocation=(), camera=(), microphone=()'])(
    '陰性: token の self と空のリストは今までどおり有効（%j）',
    (value) => {
      expect(byId(runPP([value]), 'SEC-PERM-04')).toEqual([]);
    }
  );
});

// ---------------------------------------------------------------------------
// `"self"` の案内（H8。該当するときだけ）
// ---------------------------------------------------------------------------

describe('H8: `"self"` の案内は、"self" という string があるときだけ出る', () => {
  it.each(['camera=("self")', 'camera="self"', 'camera=(self "self")', `camera=("self" "${ORIGIN_A}")`])(
    '陽性: %j では案内（recommendation）に "self" と、self を引用符なしで書く説明がある',
    (value) => {
      const c = expectPerm04(runPP([value]));
      expect(c.recommendation).toContain(QUOTED_SELF);
      expect(c.recommendation).toContain('引用符');
    }
  );

  it('断定しない: "self" の案内を含む文面に「可能性」がある（§4.2「無視される可能性があります」）', () => {
    const c = expectPerm04(runPP(['camera=("self")']));
    expect(`${c.description} ${c.recommendation}`).toContain('可能性');
  });
});

// ---------------------------------------------------------------------------
// 断定しない（§4.2・K3）: "self" の案内が付かない値でも、説明（description）が断定しない
// ---------------------------------------------------------------------------

describe('H8: SEC-PERM-04 の説明は、どの値でも「無視される可能性」と書き、断定しない（§4.2・K3）', () => {
  it.each([
    ['camera=("a.example.test")', 'すべて無効'],
    ['camera=("data:text/plain,x")', 'すべて無効'],
    ['camera=(self "a.example.test")', '項目だけ'],
    ['camera="a.example.test"', '指定全体'],
    [`camera=${ORIGIN_A}`, '指定全体（引用符の無いオリジンの token。今までどおり出る値）'],
    ['camera=("self")', '項目だけ（"self"）'],
    ['camera="self"', '指定全体（"self"）'],
  ])('陽性: %j（%s）の説明（description）に「可能性」がある', (value) => {
    const c = expectPerm04(runPP([value]));
    expect(c.description).toContain('可能性');
  });

  it.each([
    ['camera="a.example.test"', '指定全体'],
    ['camera=("a.example.test")', '項目だけ'],
    [`camera="a.example.test", microphone=("a.example.test")`, '指定全体と項目だけの混在'],
  ])('陰性: %j（%s）の説明に、無視すると断定する「無視します」「無視し、」が無い', (value) => {
    const c = expectPerm04(runPP([value]));
    expect(c.description).not.toContain('無視します');
    expect(c.description).not.toContain('無視し、');
  });
});

describe('H8: `"self"` の案内は、"self" という string があるときだけ出る（陰性）', () => {

  it.each([
    'camera=("a.example.test")',
    'camera=("data:text/plain,x")',
    `camera=${ORIGIN_A}`,
    'camera=none',
    `camera=(${ORIGIN_A})`,
  ])('陰性: "self" の無い %j では、SEC-PERM-04 は出るが案内に "self" の説明が無い', (value) => {
    const c = expectPerm04(runPP([value]));
    expect(c.recommendation).not.toContain(QUOTED_SELF);
    // v1.8.3 からの推奨（オリジンは二重引用符で囲む・camera=()）は残る
    expect(c.recommendation).toContain('二重引用符');
    expect(c.recommendation).toContain('camera=()');
  });
});

// ---------------------------------------------------------------------------
// 候補が複数
// ---------------------------------------------------------------------------

describe('H8: SEC-PERM-04 — 候補が複数', () => {
  it('複数の機能の string が無視されても 1 件にまとまり、根拠にすべての機能名がある。有効な機能は入らない', () => {
    const checks = runPP([
      `camera=("self"), microphone=("a.example.test"), geolocation="a.example.test", usb=("data:text/plain,x"), payment=(self "${ORIGIN_A}")`,
    ]);
    const c = expectPerm04(checks);
    const text = evidenceText(c);
    for (const f of ['camera', 'microphone', 'geolocation', 'usb']) expect(text, f).toContain(f);
    expect(c.observed).not.toContain('payment');
  });

  it('指定全体の無視（値そのものが string）と項目だけの無視（Inner List）が混ざると、1 件の説明に両方の文面がある', () => {
    // microphone はリストの一部だけが無効（self は有効）。すべて無効の ("a.example.test") だと「項目だけ」の文面にならない（H4）
    const c = expectPerm04(runPP(['camera="self", microphone=(self "a.example.test")']));
    for (const phrase of WHOLE_IGNORED) expect(c.description).toContain(phrase);
    expect(c.description).toContain(ITEM_IGNORED);
    expect(c.description).toContain('camera');
    expect(c.description).toContain('microphone');
  });

  it('同じリストに無視される string が 2 つあっても 1 件', () => {
    const c = expectPerm04(runPP(['camera=("self" "a.example.test")']));
    expect(evidenceText(c)).toContain('camera');
  });

  it('複数行のヘッダーにまたがっても 1 件で、"self" の案内は 1 つの指摘の中にある', () => {
    const c = expectPerm04(runPP(['camera=("self")', 'microphone=("self")']));
    expect(evidenceText(c)).toContain('camera');
    expect(evidenceText(c)).toContain('microphone');
    expect(c.recommendation).toContain(QUOTED_SELF);
  });

  it('確認ページと同じ値: camera は該当し、self と正しいオリジンの microphone は該当しない', () => {
    const c = expectPerm04(runPP([`camera=("self"), microphone=(self "${ORIGIN_A}")`]));
    expect(c.observed).toContain('camera');
    expect(c.observed).not.toContain('microphone');
  });

  it('同じ機能が繰り返されたら後の値で判定する', () => {
    expect(byId(runPP([`camera=("self"), camera=("${ORIGIN_A}")`]), 'SEC-PERM-04')).toEqual([]);
    expect(byId(runPP([`camera=("${ORIGIN_A}"), camera=("self")`]), 'SEC-PERM-04').length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// SEC-PERM-01〜03・05 の判定は変わらない
// ---------------------------------------------------------------------------

describe('H8: SEC-PERM-01〜03・05 の判定は変わらない', () => {
  it.each([
    'camera=("self")',
    'camera="self"',
    'camera=("a.example.test")',
    'camera=("data:text/plain,x")',
    'camera=(self "self")',
  ])('%j では SEC-PERM-04 だけが出る（01・02・03・05 は出ない）', (value) => {
    expect(permIds(runPP([value]))).toEqual(['SEC-PERM-04']);
  });

  it.each([
    `camera=("${ORIGIN_A}")`,
    `camera=("${ORIGIN_A}/path")`,
    `camera=(self "${ORIGIN_A}")`,
  ])('%j では Permissions-Policy の指摘が 1 件も無い', (value) => {
    expect(permIds(runPP([value]))).toEqual([]);
  });

  // v1.8.5 T01（H1）: Chrome では "*" という string も * と同じく、すべてのオリジンに許可になる。SEC-PERM-02 にし、04 は出さない
  it('"*" という string も token の * と同じく SEC-PERM-02 になり、SEC-PERM-04 は出ない（v1.8.5 H1）', () => {
    for (const v of ['camera=("*")', 'camera="*"', 'camera=*', 'camera=(*)']) {
      expect(byId(runPP([v]), 'SEC-PERM-02').length, v).toBe(1);
      expect(byId(runPP([v]), 'SEC-PERM-04'), v).toEqual([]);
    }
  });

  it('* を含むリストは今までどおり SEC-PERM-02 で、04 にはしない', () => {
    const checks = runPP(['camera=(* "self")']);
    expect(byId(checks, 'SEC-PERM-02').length).toBe(1);
    expect(byId(checks, 'SEC-PERM-04')).toEqual([]);
  });

  it('SEC-PERM-05（一覧に無い機能名）と SEC-PERM-04（"self"）は同時に出てよい（ID ごとに 1 件）', () => {
    const checks = runPP(['interest-cohort=(), camera=("self")']);
    expect(byId(checks, 'SEC-PERM-05').length).toBe(1);
    expect(byId(checks, 'SEC-PERM-04').length).toBe(1);
  });

  it('ヘッダーが無いときは今までどおり SEC-PERM-01 だけ', () => {
    expect(permIds(runPP(undefined))).toEqual(['SEC-PERM-01']);
  });
});

// ---------------------------------------------------------------------------
// 要確認の件数とバッジ（H8: info のまま、増やさない）
// ---------------------------------------------------------------------------

function emptyDom(url: string): DomSignals {
  return {
    url,
    title: 'Permissions-Policy string test',
    metaTags: [],
    scriptUrls: [],
    linkUrls: [],
    domMarkers: [],
    htmlSnippets: [],
    mixedContent: [],
    cookiesFromDocument: [],
    cssAssets: [],
  } as unknown as DomSignals;
}

async function inspect(permissionsPolicy: string[], updateBadge: (count: number, isWarning: boolean, tabId: number) => void): Promise<InspectionReport> {
  const url = URL_HTTPS;
  const headers: Record<string, string[]> = { ...BASE_HEADERS, 'permissions-policy': permissionsPolicy };
  return executeInspection({
    tab: { id: 804, url },
    fetchDomSignals: vi.fn().mockResolvedValue(emptyDom(url)),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url, headers, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge,
  });
}

describe('H8: "self" などの string で SEC-PERM-04 が出ても、要確認の件数とバッジは変わらない', () => {
  it('要確認の件数・LOW 以上の件数・バッジの引数が、正しい書き方のときと同じ', async () => {
    const cleanBadge = vi.fn();
    const dirtyBadge = vi.fn();
    const clean = await inspect([`camera=(self "${ORIGIN_A}"), microphone=()`], cleanBadge);
    const dirty = await inspect(['camera=("self"), microphone="data:text/plain,x"'], dirtyBadge);

    const found = dirty.securityChecks.filter((c) => c.checkId === 'SEC-PERM-04');
    expect(found.length).toBe(1);
    expect(found[0].status).toBe('info');
    expect(found[0].severity).toBe('info');
    expect(isRequiresAttention(found[0])).toBe(false);
    expect(clean.securityChecks.some((c) => c.checkId === 'SEC-PERM-04')).toBe(false);

    expect(dirty.summary.requiresAttentionCount).toBe(clean.summary.requiresAttentionCount);
    for (const sev of ['critical', 'high', 'medium', 'low'] as const) {
      expect(dirty.summary.securityFindings[sev], sev).toBe(clean.summary.securityFindings[sev]);
    }
    expect(cleanBadge).toHaveBeenCalledTimes(1);
    expect(dirtyBadge).toHaveBeenCalledTimes(1);
    expect(dirtyBadge.mock.calls[0]).toEqual(cleanBadge.mock.calls[0]);
  });
});
