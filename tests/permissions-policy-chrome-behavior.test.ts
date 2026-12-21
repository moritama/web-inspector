/**
 * Web Technology & Security Inspector
 * Permissions-Policy の判定と説明を Chrome の挙動に合わせる受け入れテスト（H1〜H4・§3.1）
 * (tests/permissions-policy-chrome-behavior.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.5/design/T01.md
 *
 * - H1: 二重引用符の "*" は * と同じ（強い権限なら SEC-PERM-02、SEC-PERM-04 は出さない）
 * - H2: "https:"・"https://*"・"https://*:*" も SEC-PERM-02（文面は「https のすべてのオリジン」）。"http:" と "https:" が両方なら * と同じ
 * - H3: ポート・サブドメインのワイルドカード、パス付きは有効（04 を出さない）。parseOrigin の意味は変えない
 * - H4: 値全体の形が違うときは、W3C の仕様と Chrome で結果が違うことが分かる文面。括弧のリストの項目がすべて無効なら、許可が残らず無効になる文面
 * - SEC-PERM-01・03・05 の判定、要確認の件数とバッジの数え方、Reporting-Endpoints の判定は変わらない
 *
 * 文言は一字一句ではなく、設計メモ「仕様の解釈」で決めた語句（指示書の趣旨の核）だけを確かめる。
 */

import { describe, expect, it, vi } from 'vitest';
import { executeInspection } from '../src/background/service-worker';
import { parseReportingEndpoints } from '../src/security/csp-extras';
import { checkHttpHeaders } from '../src/security/headers';
import { isRequiresAttention } from '../src/shared/security-status';
import { parseOrigin } from '../src/shared/url-origin';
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

const runPP = (lines: string[] | undefined, isHttps = true): SecurityCheckResult[] => {
  const headers: Record<string, string[]> = { ...BASE_HEADERS };
  if (lines) headers['permissions-policy'] = lines;
  return checkHttpHeaders(headers, URL_HTTPS, isHttps);
};

const byId = (checks: SecurityCheckResult[], id: string): SecurityCheckResult[] =>
  checks.filter((c) => c.checkId === id);

const has = (checks: SecurityCheckResult[], id: string): boolean => byId(checks, id).length > 0;

const permIds = (checks: SecurityCheckResult[]): string[] =>
  checks
    .filter((c) => c.checkId.startsWith('SEC-PERM-'))
    .map((c) => c.checkId)
    .sort();

/** SEC-PERM-02 が 1 件だけ、warning / low で出ていることを確かめる */
function expectPerm02(checks: SecurityCheckResult[]): SecurityCheckResult {
  const found = byId(checks, 'SEC-PERM-02');
  expect(found.length, `SEC-PERM-02 が 1 件ではありません（${found.length} 件）`).toBe(1);
  const c = found[0];
  expect(c.status).toBe('warning');
  expect(c.severity).toBe('low');
  expect(c.name).toBe('Permissions-Policy');
  expect(c.category).toBe('http-headers');
  expect(c.recommendation.length).toBeGreaterThan(0);
  return c;
}

/** SEC-PERM-04 が 1 件だけ、info / info で出ていることを確かめる */
function expectPerm04(checks: SecurityCheckResult[]): SecurityCheckResult {
  const found = byId(checks, 'SEC-PERM-04');
  expect(found.length, `SEC-PERM-04 が 1 件ではありません（${found.length} 件）`).toBe(1);
  const c = found[0];
  expect(c.status).toBe('info');
  expect(c.severity).toBe('info');
  expect(c.name).toBe('Permissions-Policy');
  expect(isRequiresAttention(c)).toBe(false);
  expect(c.observed.length).toBeGreaterThan(0);
  expect(c.recommendation.length).toBeGreaterThan(0);
  return c;
}

/** SEC-PERM-02 の文面: すべてのオリジン（*）の語句（v1.8.0 からの語句） */
const STAR_PHRASE = 'すべてのオリジン（*）';
/** SEC-PERM-02 の文面: https のすべてのオリジンの語句（H2） */
const HTTPS_PHRASE = 'https のすべてのオリジン';

/** H4: 値全体の形が違うときの文面の語句（設計メモ「仕様の解釈」） */
const WHOLE_H4_PHRASES = ['W3C', 'Chrome', '指定全体', '既定の許可', '自サイト', '無効', '可能性'];
/** H4: 括弧のリストの項目がすべて無効のときの文面の語句 */
const ALL_ITEMS_PHRASES = ['自サイト', '無効', '可能性'];
/** 今の「項目だけ」の文面（v1.8.3 から変えない） */
const SOME_ITEMS_PHRASES = ['項目だけ', '残りの項目'];
/** 「すべて無効」のときに書いてはいけない、今の項目だけの文面の結び */
const REMAINING_DECIDES = '残りの項目で許可が決まります';

// ---------------------------------------------------------------------------
// §3.1 の表（C36 と同じ）: 02・04 の有無
// ---------------------------------------------------------------------------

/** [ヘッダーの値, SEC-PERM-02 が出るか, SEC-PERM-04 が出るか] */
const TABLE_3_1: ReadonlyArray<readonly [string, boolean, boolean]> = [
  ['camera=*', true, false],
  ['camera=(*)', true, false],
  ['camera="*"', true, false],
  ['camera=("*")', true, false],
  ['camera=("*" self)', true, false],
  ['camera=("https:")', true, false],
  ['camera=("https://*")', true, false],
  ['camera=("https://*:*")', true, false],
  ['camera="https:"', true, false],
  ['camera=("http:" "https:")', true, false],
  [`camera=("${ORIGIN_A}:*")`, false, false],
  ['camera=("https://*.example.test")', false, false],
  [`camera=("${ORIGIN_A}/path")`, false, false],
  [`camera=(self "${ORIGIN_A}")`, false, false],
  ['camera=self', false, false],
  ['camera=()', false, false],
  ['camera=none', false, true],
  ['camera="self"', false, true],
  ['camera=1', false, true],
  [`camera=${ORIGIN_A}`, false, true],
  ['camera=("self")', false, true],
  ['camera=("a.example.test")', false, true],
  ['camera=(none self)', false, true],
  ['camera=(self "self")', false, true],
  ['camera=("*.example.test")', false, true],
  ['camera=("data:text/plain,x")', false, true],
  ['fullscreen="*"', false, false],
  ['fullscreen=("https:")', false, false],
];

describe('§3.1 の表: すべての行で SEC-PERM-02・04 の有無が表どおり', () => {
  it.each(TABLE_3_1.map(([v, p02, p04]) => [v, p02 ? '出る' : '出ない', p04 ? '出る' : '出ない', p02, p04] as const))(
    '%j → SEC-PERM-02 は%s、SEC-PERM-04 は%s',
    (value, _l02, _l04, p02, p04) => {
      const checks = runPP([value]);
      expect(has(checks, 'SEC-PERM-02'), `${value}: SEC-PERM-02`).toBe(p02);
      expect(has(checks, 'SEC-PERM-04'), `${value}: SEC-PERM-04`).toBe(p04);
      // 01・03・05 はどの行でも出ない（ヘッダーがあり、構文は正しく、機能名は一覧にある）
      expect(permIds(checks).filter((id) => !['SEC-PERM-02', 'SEC-PERM-04'].includes(id)), value).toEqual([]);
    }
  );

  it.each(TABLE_3_1.map(([v, p02, p04]) => [v, p02, p04] as const))(
    'http のページでも同じ: %j（ページのスキームで 02・04 の判定を変えない）',
    (value, p02, p04) => {
      const checks = runPP([value], false);
      expect(has(checks, 'SEC-PERM-02'), `${value}: SEC-PERM-02`).toBe(p02);
      expect(has(checks, 'SEC-PERM-04'), `${value}: SEC-PERM-04`).toBe(p04);
    }
  );
});

// ---------------------------------------------------------------------------
// H1: 二重引用符の "*"
// ---------------------------------------------------------------------------

describe('H1: 二重引用符の "*" は * と同じ', () => {
  it.each(['camera="*"', 'camera=("*")', 'camera=("*" self)', `camera=("*" "${ORIGIN_A}")`])(
    '陽性: %j は SEC-PERM-02 が warning / low で 1 件、文面は「すべてのオリジン（*）」で、SEC-PERM-04 は出ない',
    (value) => {
      const checks = runPP([value]);
      const c = expectPerm02(checks);
      expect(c.description).toContain('camera');
      expect(c.description).toContain(STAR_PHRASE);
      expect(c.description).not.toContain(HTTPS_PHRASE);
      expect(has(checks, 'SEC-PERM-04')).toBe(false);
    }
  );

  it.each(['microphone', 'geolocation', 'payment', 'usb', 'hid', 'serial', 'bluetooth', 'display-capture'])(
    '陽性: 強い権限 %s でも "*"（値そのもの・括弧のリスト）で SEC-PERM-02',
    (feature) => {
      for (const value of [`${feature}="*"`, `${feature}=("*")`]) {
        const c = expectPerm02(runPP([value]));
        expect(c.description, value).toContain(feature);
      }
    }
  );

  it.each(['fullscreen="*"', 'fullscreen=("*")', 'autoplay=("*" self)', 'picture-in-picture="*"'])(
    '陰性: 強い権限でない %j では SEC-PERM-02 も SEC-PERM-04 も出ない',
    (value) => {
      const checks = runPP([value]);
      expect(has(checks, 'SEC-PERM-02')).toBe(false);
      expect(has(checks, 'SEC-PERM-04')).toBe(false);
    }
  );

  it('陰性: "*" を含まない string だけのリスト（"self" と正しいオリジン）は SEC-PERM-02 にならない', () => {
    expect(has(runPP([`camera=("self" "${ORIGIN_A}")`]), 'SEC-PERM-02')).toBe(false);
    expect(has(runPP(['camera="*.example.test"']), 'SEC-PERM-02')).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// H2: https のすべてのオリジン
// ---------------------------------------------------------------------------

describe('H2: https のすべてのオリジンに許可する書き方', () => {
  it.each(['camera=("https:")', 'camera=("https://*")', 'camera=("https://*:*")', 'camera="https:"', 'camera="https://*"', 'camera="https://*:*"', 'camera=(self "https:")'])(
    '陽性: %j は SEC-PERM-02 が warning / low で 1 件、文面は「https のすべてのオリジン」で「すべてのオリジン（*）」ではない。SEC-PERM-04 は出ない',
    (value) => {
      const checks = runPP([value]);
      const c = expectPerm02(checks);
      expect(c.description).toContain('camera');
      expect(c.description).toContain(HTTPS_PHRASE);
      expect(c.description).not.toContain(STAR_PHRASE);
      expect(has(checks, 'SEC-PERM-04')).toBe(false);
    }
  );

  it.each(['camera=("http:" "https:")', 'camera=("https:" "http:")', 'camera=(self "http:" "https:")'])(
    '陽性: "http:" と "https:" が両方ある %j は * と同じ文面（すべてのオリジン（*））',
    (value) => {
      const checks = runPP([value]);
      const c = expectPerm02(checks);
      expect(c.description).toContain(STAR_PHRASE);
      expect(c.description).not.toContain(HTTPS_PHRASE);
      expect(has(checks, 'SEC-PERM-04')).toBe(false);
    }
  );

  it.each([
    `camera=("${ORIGIN_A}:*")`,
    'camera=("https://*.example.test")',
    `camera=("${ORIGIN_A}/path")`,
    `camera="${ORIGIN_A}"`,
    'camera=("https://*.example.test:*")',
  ])('陰性: 特定のオリジン（ワイルドカードを含む）だけの %j は SEC-PERM-02 にならない', (value) => {
    expect(has(runPP([value]), 'SEC-PERM-02')).toBe(false);
  });

  it('陰性: 強い権限でない fullscreen=("https:") は SEC-PERM-02 も SEC-PERM-04 も出ない', () => {
    const checks = runPP(['fullscreen=("https:")']);
    expect(permIds(checks)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// SEC-PERM-02: 候補が複数（機能ごとの区別）
// ---------------------------------------------------------------------------

describe('SEC-PERM-02: 候補が複数（* と https を機能ごとに分けて書く。§3.1）', () => {
  it('camera, microphone が *、geolocation が https のとき、1 件の文面で「camera, microphone → すべてのオリジン（*）」「geolocation → https のすべてのオリジン」の順に書く', () => {
    const c = expectPerm02(runPP(['camera=("*"), microphone=*, geolocation=("https:")']));
    const d = c.description;
    for (const s of ['camera', 'microphone', 'geolocation', STAR_PHRASE, HTTPS_PHRASE]) expect(d, s).toContain(s);
    const iStar = d.indexOf(STAR_PHRASE);
    const iHttps = d.indexOf(HTTPS_PHRASE);
    expect(d.indexOf('camera')).toBeLessThan(iStar);
    expect(d.indexOf('microphone')).toBeLessThan(iStar);
    expect(iStar).toBeLessThan(d.indexOf('geolocation'));
    expect(d.indexOf('geolocation')).toBeLessThan(iHttps);
  });

  it('https だけが複数（geolocation, usb）のとき、1 件で両方の名前と「https のすべてのオリジン」があり、「すべてのオリジン（*）」は無い', () => {
    const c = expectPerm02(runPP(['geolocation=("https:"), usb="https://*", fullscreen=*']));
    expect(c.description).toContain('geolocation');
    expect(c.description).toContain('usb');
    expect(c.description).not.toContain('fullscreen');
    expect(c.description).toContain(HTTPS_PHRASE);
    expect(c.description).not.toContain(STAR_PHRASE);
  });

  it('* だけが複数（token と string が混在）のとき、1 件で「https のすべてのオリジン」は無い', () => {
    const c = expectPerm02(runPP(['camera=*, hid="*", serial=("*" self)']));
    for (const f of ['camera', 'hid', 'serial']) expect(c.description, f).toContain(f);
    expect(c.description).toContain(STAR_PHRASE);
    expect(c.description).not.toContain(HTTPS_PHRASE);
  });

  it('複数行のヘッダーにまたがっても 1 件（camera は 1 行目、geolocation は 2 行目）', () => {
    const c = expectPerm02(runPP(['camera=("*")', 'geolocation=("https:")']));
    expect(c.description).toContain(STAR_PHRASE);
    expect(c.description).toContain(HTTPS_PHRASE);
  });

  it('同じ機能が繰り返されたら後の値で判定する', () => {
    expect(has(runPP(['camera="*", camera=()']), 'SEC-PERM-02')).toBe(false);
    expect(has(runPP(['camera=(), camera=("https:")']), 'SEC-PERM-02')).toBe(true);
    const c = expectPerm02(runPP(['camera=("https:"), camera=("*")']));
    expect(c.description).toContain(STAR_PHRASE);
    expect(c.description).not.toContain(HTTPS_PHRASE);
  });
});

// ---------------------------------------------------------------------------
// H3: Chrome が有効とみなす項目
// ---------------------------------------------------------------------------

describe('H3: ポート・サブドメインのワイルドカード、パス付きは有効（SEC-PERM-04 を出さない）', () => {
  it.each([
    `camera=("${ORIGIN_A}:*")`,
    'camera=("https://*.example.test")',
    `camera=("${ORIGIN_A}/path")`,
    'camera=("https://*.example.test:*")',
    `camera=(self "${ORIGIN_A}:*" "https://*.example.test")`,
    `camera="${ORIGIN_A}:*"`,
    'microphone=("https://a.example.test:*"), geolocation=("https://*.example.test")',
  ])('陰性: %j では Permissions-Policy の指摘が 1 件も無い', (value) => {
    expect(permIds(runPP([value]))).toEqual([]);
  });

  it.each([
    ['camera=("a.example.test")', 'スキームが無い'],
    ['camera=("*.example.test")', 'スキームが無いサブドメインのワイルドカード'],
    ['camera=("data:text/plain,x")', 'opaque なオリジン'],
    ['camera=("self")', '"self"'],
  ])('陽性: %j（%s）は今までどおり SEC-PERM-04', (value) => {
    expectPerm04(runPP([value]));
  });

  it('parseOrigin（Reporting-Endpoints でも使う）の意味は変えない: ポートの * や https: は今までどおり null', () => {
    expect(parseOrigin(`${ORIGIN_A}:*`)).toBeNull();
    expect(parseOrigin('https:')).toBeNull();
    expect(parseOrigin('https://*:*')).toBeNull();
    expect(parseOrigin('a.example.test')).toBeNull();
    expect(parseOrigin('data:text/plain,x')).toBeNull();
    expect(parseOrigin('self')).toBeNull();
    expect(parseOrigin(`${ORIGIN_A}/path`)).toBe(ORIGIN_A);
    expect(parseOrigin(`${ORIGIN_A}:8443/x`)).toBe(`${ORIGIN_A}:8443`);
  });

  it('Reporting-Endpoints の判定は変わらない: 絶対 URL でない値（ポートの *・https: だけ）はキーに入らない', () => {
    const keys = [...parseReportingEndpoints([`a="${ORIGIN_A}/rep", b="${ORIGIN_A}:*/rep", c="https:", d=1`])].sort();
    expect(keys).toEqual(['a']);
  });
});

// ---------------------------------------------------------------------------
// H4: 値全体の形が違うときの説明
// ---------------------------------------------------------------------------

describe('H4: 値全体の形が違うときは、W3C の仕様と Chrome で結果が違うことが分かる文面', () => {
  it.each([
    ['camera=none', 'none（token）'],
    [`camera=${ORIGIN_A}`, '引用符の無いオリジン'],
    ['camera="self"', '"self"（値そのものが string）'],
    ['camera=1', 'integer'],
    ['camera=?0', 'boolean'],
    ['camera="a.example.test"', 'スキームの無い string'],
  ])('陽性: %j（%s）は SEC-PERM-04 が 1 件で、文面に W3C・Chrome・指定全体・既定の許可・自サイト・無効・可能性がある', (value) => {
    const c = expectPerm04(runPP([value]));
    expect(`${c.observed} ${c.description}`).toContain('camera');
    for (const p of WHOLE_H4_PHRASES) expect(c.description, p).toContain(p);
  });

  it('陽性: 確認した Chrome の版が文面にある（「Chrome」の後に版の数字）', () => {
    const c = expectPerm04(runPP(['camera=none']));
    expect(c.description).toMatch(/Chrome\s*\d+/);
  });

  it('陰性: 確かめていない Firefox・Safari については書かない', () => {
    const c = expectPerm04(runPP(['camera=none, microphone=("self"), geolocation=(self none)']));
    expect(`${c.description} ${c.recommendation}`).not.toContain('Firefox');
    expect(`${c.description} ${c.recommendation}`).not.toContain('Safari');
  });

  it('陰性: 無視すると断定する「無視します」「無視し、」が無い（K3）', () => {
    const c = expectPerm04(runPP(['camera=none']));
    expect(c.description).not.toContain('無視します');
    expect(c.description).not.toContain('無視し、');
  });

  it('案内（recommendation）は今のまま（正しい書き方の例: 二重引用符・camera=()）', () => {
    const c = expectPerm04(runPP(['camera=none']));
    expect(c.recommendation).toContain('二重引用符');
    expect(c.recommendation).toContain('camera=()');
  });

  it('値全体の形が違うときの文面は、項目だけの文面（項目だけ・残りの項目）を含まない', () => {
    const c = expectPerm04(runPP(['camera=none']));
    expect(c.description).not.toContain(REMAINING_DECIDES);
  });
});

describe('H4: 括弧のリストの項目がすべて無効なら、許可が残らず無効になる文面', () => {
  it.each([
    ['camera=("self")', '"self" だけ'],
    ['camera=("a.example.test")', 'スキームの無い string だけ'],
    [`camera=(${ORIGIN_A})`, '引用符の無いオリジンだけ'],
    ['camera=("*.example.test")', 'スキームの無いワイルドカードだけ'],
    ['camera=("data:text/plain,x")', 'opaque なオリジンだけ'],
    ['camera=(none "self" 1)', '無効な項目が 3 つ'],
  ])('陽性: %j（%s）は SEC-PERM-04 が 1 件で、文面に自サイト・無効・可能性があり、「残りの項目で許可が決まります」「指定全体」は無い', (value) => {
    const c = expectPerm04(runPP([value]));
    expect(`${c.observed} ${c.description}`).toContain('camera');
    for (const p of ALL_ITEMS_PHRASES) expect(c.description, p).toContain(p);
    expect(c.description).not.toContain(REMAINING_DECIDES);
    expect(c.description).not.toContain('指定全体');
  });

  it('"self" だけのリストでは、今までどおり案内に self を引用符なしで書く説明がある', () => {
    const c = expectPerm04(runPP(['camera=("self")']));
    expect(c.recommendation).toContain('"self"');
    expect(c.recommendation).toContain('引用符');
  });
});

describe('H4: 括弧のリストの一部だけ無効なら、今の「項目だけ」の文面のまま', () => {
  it.each([
    ['camera=(none self)', 'none と self'],
    ['camera=(self "self")', 'self と "self"'],
    [`camera=(self ${ORIGIN_A})`, 'self と引用符の無いオリジン'],
    [`camera=("${ORIGIN_A}" "a.example.test")`, '正しいオリジンとスキームの無い string'],
  ])('陽性: %j（%s）は SEC-PERM-04 が 1 件で、文面に「項目だけ」「残りの項目」があり、「指定全体」は無い', (value) => {
    const c = expectPerm04(runPP([value]));
    for (const p of SOME_ITEMS_PHRASES) expect(c.description, p).toContain(p);
    expect(c.description).not.toContain('指定全体');
  });
});

describe('H4: SEC-PERM-04 — 候補が複数', () => {
  it('値全体・すべて無効・一部だけ無効が混ざっても 1 件で、3 つの文面と 3 つの機能名がある。有効な機能は入らない', () => {
    const c = expectPerm04(
      runPP([`camera=none, microphone=("self"), geolocation=(self none), payment=(self "${ORIGIN_A}:*")`])
    );
    for (const f of ['camera', 'microphone', 'geolocation']) expect(c.observed, f).toContain(f);
    expect(c.observed).not.toContain('payment');
    // 各分類の文面は機能名で始まる。microphone はすべて無効の文面にしか出ないので、連結し忘れを見分けられる
    for (const f of ['camera', 'microphone', 'geolocation']) expect(c.description, f).toContain(f);
    expect(c.description).not.toContain('payment');
    for (const p of ['W3C', 'Chrome', '指定全体', '既定の許可']) expect(c.description, p).toContain(p);
    for (const p of SOME_ITEMS_PHRASES) expect(c.description, p).toContain(p);
    expect(c.description).toContain('自サイト');
  });

  it('すべて無効のリストが 2 つの機能にあっても 1 件で、両方の名前がある', () => {
    const c = expectPerm04(runPP(['camera=("self"), microphone=("a.example.test")']));
    expect(c.observed).toContain('camera');
    expect(c.observed).toContain('microphone');
    expect(c.description).not.toContain(REMAINING_DECIDES);
  });

  it('SEC-PERM-02（"*"・"https:"）と SEC-PERM-04（none）は同時に出てよく、04 の根拠に 02 の機能は入らない', () => {
    const checks = runPP(['camera=("*"), geolocation=("https:"), usb=none']);
    const c02 = expectPerm02(checks);
    expect(c02.description).toContain('camera');
    expect(c02.description).toContain('geolocation');
    expect(c02.description).not.toContain('usb');
    const c04 = expectPerm04(checks);
    expect(c04.observed).toContain('usb');
    expect(c04.observed).not.toContain('camera');
    expect(c04.observed).not.toContain('geolocation');
  });
});

// ---------------------------------------------------------------------------
// SEC-PERM-01・03・05 の判定は変わらない
// ---------------------------------------------------------------------------

describe('SEC-PERM-01・03・05 の判定は変わらない', () => {
  it('ヘッダーが無いときは SEC-PERM-01 だけ', () => {
    expect(permIds(runPP(undefined))).toEqual(['SEC-PERM-01']);
  });

  it('構文エラーなら、"*" や "https:" があっても SEC-PERM-03 だけ（02・04 は出さない）', () => {
    expect(permIds(runPP(['camera=("*"), Camera=()']))).toEqual(['SEC-PERM-03']);
    expect(permIds(runPP(['geolocation=("https:"),']))).toEqual(['SEC-PERM-03']);
    expect(permIds(runPP(["camera=('*')"]))).toEqual(['SEC-PERM-03']);
  });

  it('一覧に無い機能名（SEC-PERM-05）と "*"（SEC-PERM-02）は同時に出る', () => {
    expect(permIds(runPP(['interest-cohort=(), camera=("*")']))).toEqual(['SEC-PERM-02', 'SEC-PERM-05']);
  });

  it('一覧に無い機能名に "*" や "https:" を書いても SEC-PERM-02 にはならず、SEC-PERM-05 だけ', () => {
    expect(permIds(runPP(['not-a-real-feature="*", interest-cohort=("https:")']))).toEqual(['SEC-PERM-05']);
  });
});

// ---------------------------------------------------------------------------
// 要確認の件数とバッジ（02 が出る分は今までどおり数える）・未観測（SPEC-01）
// ---------------------------------------------------------------------------

function emptyDom(url: string): DomSignals {
  return {
    url,
    title: 'Permissions-Policy Chrome behavior test',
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

async function inspect(
  permissionsPolicy: string[],
  opts: { cache?: 'observed' | 'none'; updateBadge?: (count: number, isWarning: boolean, tabId: number) => void } = {}
): Promise<InspectionReport> {
  const url = URL_HTTPS;
  const headers: Record<string, string[]> = { ...BASE_HEADERS, 'permissions-policy': permissionsPolicy };
  return executeInspection({
    tab: { id: 805, url },
    fetchDomSignals: vi.fn().mockResolvedValue(emptyDom(url)),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue(opts.cache === 'none' ? undefined : { url, headers, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    ...(opts.updateBadge ? { updateBadge: opts.updateBadge } : {}),
  });
}

describe('要確認の件数とバッジ: "*"・"https:" の SEC-PERM-02 は、token の * と同じように数える', () => {
  it.each([['camera=("*")'], ['camera="*"'], ['camera=("https:")']])(
    '%j の要確認の件数・LOW の件数・バッジの引数が camera=* と同じで、正しい書き方より 1 件多い',
    async (value) => {
      const tokenBadge = vi.fn();
      const quotedBadge = vi.fn();
      const token = await inspect(['camera=*'], { updateBadge: tokenBadge });
      const quoted = await inspect([value], { updateBadge: quotedBadge });
      const clean = await inspect([`camera=(self "${ORIGIN_A}")`]);

      const c = quoted.securityChecks.filter((x) => x.checkId === 'SEC-PERM-02');
      expect(c.length).toBe(1);
      expect(isRequiresAttention(c[0])).toBe(true);
      expect(quoted.summary.requiresAttentionCount).toBe(token.summary.requiresAttentionCount);
      for (const sev of ['critical', 'high', 'medium', 'low'] as const) {
        expect(quoted.summary.securityFindings[sev], sev).toBe(token.summary.securityFindings[sev]);
      }
      expect(quoted.summary.requiresAttentionCount).toBe(clean.summary.requiresAttentionCount + 1);
      expect(quotedBadge.mock.calls[0]).toEqual(tokenBadge.mock.calls[0]);
    }
  );

  it('SEC-PERM-04 は H4 の文面になっても info / info のままで、要確認の件数を増やさない', async () => {
    const clean = await inspect([`camera=(self "${ORIGIN_A}")`]);
    const dirty = await inspect(['camera=none, microphone=("self")']);
    expect(dirty.securityChecks.some((x) => x.checkId === 'SEC-PERM-04')).toBe(true);
    expect(dirty.summary.requiresAttentionCount).toBe(clean.summary.requiresAttentionCount);
  });

  it('ヘッダーを観測できないときは "*" でも SEC-PERM-02 を warning で出さず、要確認の件数は 0（SPEC-01）', async () => {
    const report = await inspect(['camera=("*"), geolocation=("https:")'], { cache: 'none' });
    for (const c of report.securityChecks.filter((x) => x.checkId.startsWith('SEC-PERM-'))) {
      expect(c.status, c.checkId).not.toBe('warning');
    }
    expect(report.summary.requiresAttentionCount).toBe(0);
  });
});
