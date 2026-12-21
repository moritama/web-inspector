/**
 * Web Technology & Security Inspector
 * v1.8.3 T03 F1: Permissions-Policy の新しい判定と案内・強い権限の受け入れテスト
 * (tests/permissions-policy-findings.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.3/design/T03.md
 *
 * - SEC-PERM-04: 無視される許可の項目がある（指定全体が無視 / 項目だけ無視 で文面が違う）（H3・H4・§3.2）
 * - SEC-PERM-05: 廃止された機能名か、一覧に無い機能名（Proposed・Experimental は指摘しない）（H4・§3.3）
 * - SEC-PERM-02: 強い権限は 9 つ（H5）
 * - SEC-PERM-03: 判定と重さは変えず、案内だけを見つかった書き方に合わせる（H4・§3.2）
 * - 新しい指摘は info / info で、要確認の件数とバッジを増やさない（H4）
 * - 複数該当は ID ごとに 1 件（§3.2）
 *
 * 文言は一字一句ではなく、設計メモ「仕様の解釈」で決めた語句（指示書の趣旨の核）だけを確かめる。
 */

import { describe, expect, it, vi } from 'vitest';
import { executeInspection, HEADER_DEPENDENT_CHECK_PREFIXES } from '../src/background/service-worker';
import { generateMarkdownReport } from '../src/export/markdown';
import { checkHttpHeaders, SECURITY_HEADER_NAMES } from '../src/security/headers';
import { generateFindingIdFromCheck } from '../src/shared/identity';
import {
  PERMISSIONS_POLICY_FEATURES,
  PERMISSIONS_POLICY_FEATURES_CHECKED_AT,
  PERMISSIONS_POLICY_FEATURES_SOURCE_URL,
} from '../src/shared/permissions-policy-features';
import { isRequiresAttention } from '../src/shared/security-status';
import { migrateFindingException } from '../src/storage/exceptions';
import type { DomSignals, FindingException, InspectionReport, SecurityCheckResult } from '../src/shared/types';
// @ts-expect-error -- Node ESM スクリプト (.mjs) の直接インポート
import { lintReportPair as rawLintReportPair } from '../scripts/report-lint.mjs';

const lintReportPair = rawLintReportPair as (
  report: unknown,
  markdown: string,
  options?: { includePending?: boolean }
) => { ok: boolean; violations: unknown[] };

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

/** 1 件だけ出ていて、info / info・項目名 Permissions-Policy・根拠がそろっていることを確かめる */
function expectInfoFinding(checks: SecurityCheckResult[], id: 'SEC-PERM-03' | 'SEC-PERM-04' | 'SEC-PERM-05'): SecurityCheckResult {
  const found = byId(checks, id);
  expect(found.length, `${id} が 1 件ではありません（${found.length} 件）`).toBe(1);
  const c = found[0];
  expect(c.status).toBe('info');
  expect(c.severity).toBe('info');
  expect(c.name).toBe('Permissions-Policy');
  expect(c.category).toBe('http-headers');
  expect(c.scope).toBe(URL_HTTPS);
  expect(typeof c.observed).toBe('string');
  expect(c.observed.length).toBeGreaterThan(0);
  expect(c.description.length).toBeGreaterThan(0);
  expect(c.recommendation.length).toBeGreaterThan(0);
  expect(Array.isArray(c.referenceUrls) && c.referenceUrls.length > 0).toBe(true);
  for (const u of c.referenceUrls || []) expect(u.startsWith('https://'), u).toBe(true);
  return c;
}

/** 根拠（観測値・説明）に機能名が出ているか */
const evidenceText = (c: SecurityCheckResult): string => `${c.observed} ${c.description}`;

/** SEC-PERM-04 の 2 つの文面を見分ける語句（設計メモ「仕様の解釈」） */
const WHOLE_IGNORED = ['指定全体', '既定の許可'];
const ITEM_IGNORED = '項目だけ';

/** SEC-PERM-03 の案内を見分ける語句（設計メモ「仕様の解釈」。案内は recommendation に入れる） */
const GUIDE = {
  singleQuote: '単引用符',
  featurePolicy: '機能ごとに',
  uppercase: '小文字',
  comma: '余分なカンマ',
} as const;
const ALL_GUIDES = Object.values(GUIDE);

// ---------------------------------------------------------------------------
// SEC-PERM-04: 無視される許可の項目（§3.2 の表）
// ---------------------------------------------------------------------------

describe('v1.8.3 T03: SEC-PERM-04 — 指定全体が無視される値', () => {
  it.each([
    [`camera=${ORIGIN_A}`, '引用符の無いオリジン（token）'],
    ['camera=none', 'none（token）'],
    ['camera=src', 'src（token）'],
    ['camera=?0', 'boolean'],
    ['camera=123', 'integer'],
  ])('陽性: %j（%s）は SEC-PERM-04 が info / info で 1 件、文面は「指定全体が無視・既定の許可のまま」', (value) => {
    const checks = runPP([value]);
    const c = expectInfoFinding(checks, 'SEC-PERM-04');
    expect(evidenceText(c)).toContain('camera');
    for (const phrase of WHOLE_IGNORED) expect(c.description).toContain(phrase);
    expect(c.description).not.toContain(ITEM_IGNORED);
    // 推奨: オリジンは二重引用符で括弧のリストに、無効にするなら camera=()
    expect(c.recommendation).toContain('二重引用符');
    expect(c.recommendation).toContain('camera=()');
    // 構文は正しいので SEC-PERM-03 は出ない。ヘッダーがあるので SEC-PERM-01 も出ない
    expect(permIds(checks)).toEqual(['SEC-PERM-04']);
  });
});

describe('v1.8.3 T03: SEC-PERM-04 — その項目だけが無視される値', () => {
  // v1.8.5 T01（H4）: 項目がすべて無効なリスト（camera=(https://…) だけ）は「すべて無効」の文面に分けたので、
  // 有効な項目と並べた値に替えた（tests/permissions-policy-chrome-behavior.test.ts）
  it.each([
    [`camera=("${ORIGIN_A}" ${ORIGIN_A})`, '括弧の中の引用符の無いオリジン（正しいオリジンと並ぶ）'],
    [`camera=(self ${ORIGIN_A})`, 'self と引用符の無いオリジン'],
    ['camera=(self none)', '括弧の中の none'],
    ['camera=(self 1)', '括弧の中の integer'],
  ])('陽性: %j（%s）は SEC-PERM-04 が info / info で 1 件、文面は「項目だけが無視」で「指定全体」とは書かない', (value) => {
    const checks = runPP([value]);
    const c = expectInfoFinding(checks, 'SEC-PERM-04');
    expect(evidenceText(c)).toContain('camera');
    expect(c.description).toContain(ITEM_IGNORED);
    expect(c.description).not.toContain(WHOLE_IGNORED[0]);
    expect(c.recommendation).toContain('二重引用符');
    expect(permIds(checks)).toEqual(['SEC-PERM-04']);
  });

  it('前 2 つ（指定全体）と 3 つ目（項目だけ）で説明の文面が違う（受け入れ条件）', () => {
    const whole1 = expectInfoFinding(runPP([`camera=${ORIGIN_A}`]), 'SEC-PERM-04');
    const whole2 = expectInfoFinding(runPP(['camera=none']), 'SEC-PERM-04');
    const item = expectInfoFinding(runPP([`camera=(self ${ORIGIN_A})`]), 'SEC-PERM-04');
    expect(item.description).not.toBe(whole1.description);
    expect(item.description).not.toBe(whole2.description);
  });
});

describe('v1.8.3 T03: SEC-PERM-04 — 陰性（ブラウザが受け付ける書き方）', () => {
  it.each([
    'camera=()',
    'camera=self',
    'camera=(self)',
    `camera=(self "${ORIGIN_A}")`,
    `camera=("${ORIGIN_A}")`,
    `camera="${ORIGIN_A}"`,
    'camera=self;report-to=main',
    'camera=(self);report-to=main',
    `camera=(self;foo=1 "${ORIGIN_A}";bar)`,
    'geolocation=(), camera=(), microphone=()',
    // v1.8.3 の設計では string の中身を判定しなかった。H8 から string は URL・origin として確かめる
    // （スキームの無い "*.example.test" は陽性に移した。tests/permissions-policy-string-origin.test.ts）
    'geolocation=(self "https://*.example.test")',
  ])('陰性: %j では SEC-PERM-04 が出ない', (value) => {
    expect(byId(runPP([value]), 'SEC-PERM-04')).toEqual([]);
  });

  it.each(['camera=*', 'camera=(*)', 'camera=(self *)', `camera=(* ${ORIGIN_A})`])(
    '陰性: * を含む %j は SEC-PERM-04 ではなく SEC-PERM-02（すべてのオリジンで有効）',
    (value) => {
      const checks = runPP([value]);
      expect(byId(checks, 'SEC-PERM-04')).toEqual([]);
      expect(byId(checks, 'SEC-PERM-02').length).toBe(1);
    }
  );
});

describe('v1.8.3 T03: SEC-PERM-04 — 候補が複数', () => {
  it('複数の機能が該当しても 1 件にまとまり、根拠にすべての機能名がある', () => {
    const checks = runPP([`camera=none, microphone=${ORIGIN_A}, geolocation=(${ORIGIN_A}), usb=()`]);
    const c = expectInfoFinding(checks, 'SEC-PERM-04');
    const text = evidenceText(c);
    for (const f of ['camera', 'microphone', 'geolocation']) expect(text).toContain(f);
    // 正しく書かれた usb は該当しない
    expect(c.observed).not.toContain('usb');
  });

  it('指定全体の無視と項目だけの無視が混ざると、1 件の説明に両方の文面がある', () => {
    // v1.8.5 T01（H4）: geolocation=(https://…) だけでは「すべて無効」になるので、self と並べた値に替えた
    const c = expectInfoFinding(runPP([`camera=none, geolocation=(self ${ORIGIN_A})`]), 'SEC-PERM-04');
    for (const phrase of WHOLE_IGNORED) expect(c.description).toContain(phrase);
    expect(c.description).toContain(ITEM_IGNORED);
  });

  it('複数行のヘッダーにまたがっても 1 件', () => {
    const c = expectInfoFinding(runPP(['camera=none', `microphone=(${ORIGIN_A})`]), 'SEC-PERM-04');
    expect(evidenceText(c)).toContain('camera');
    expect(evidenceText(c)).toContain('microphone');
  });

  it('同じ機能が繰り返されたら後の値で判定する（ブラウザと同じ）', () => {
    expect(byId(runPP(['camera=none, camera=()']), 'SEC-PERM-04')).toEqual([]);
    expect(byId(runPP(['camera=none', 'camera=()']), 'SEC-PERM-04')).toEqual([]);
    expect(byId(runPP(['camera=(), camera=none']), 'SEC-PERM-04').length).toBe(1);
  });

  it('SEC-PERM-02 と SEC-PERM-04 は同時に出てよい（別の ID。ID ごとに 1 件）', () => {
    const checks = runPP([`camera=*, microphone=none, geolocation=${ORIGIN_A}, usb=*`]);
    expect(byId(checks, 'SEC-PERM-02').length).toBe(1);
    expect(byId(checks, 'SEC-PERM-04').length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// SEC-PERM-05: 廃止された機能名・一覧に無い機能名（§3.3）
// ---------------------------------------------------------------------------

describe('v1.8.3 T03: SEC-PERM-05 — 廃止された機能名・一覧に無い機能名', () => {
  it('陽性: interest-cohort=()（一覧に無い）は info / info で 1 件。「ブラウザが認識しない可能性」と書き、一覧の確認日を含める', () => {
    const checks = runPP(['interest-cohort=()']);
    const c = expectInfoFinding(checks, 'SEC-PERM-05');
    expect(evidenceText(c)).toContain('interest-cohort');
    expect(c.description).toContain('ブラウザが認識しない可能性');
    expect(c.description).toContain(PERMISSIONS_POLICY_FEATURES_CHECKED_AT);
    expect(permIds(checks)).toEqual(['SEC-PERM-05']);
  });

  const retiredNames: string[] = [...PERMISSIONS_POLICY_FEATURES.retired];
  it.each(retiredNames.map((n): [string] => [n]))(
    '陽性: %s=()（Retired）は info / info で 1 件。「廃止」と書き、一覧の確認日を含める',
    (name: string) => {
      const checks = runPP([`${name}=()`]);
      const c = expectInfoFinding(checks, 'SEC-PERM-05');
      expect(evidenceText(c)).toContain(name);
      expect(c.description).toContain('廃止');
      expect(c.description).toContain(PERMISSIONS_POLICY_FEATURES_CHECKED_AT);
      expect(permIds(checks)).toEqual(['SEC-PERM-05']);
    }
  );

  it('陽性: 参考資料に機能名の一覧（出典）がある', () => {
    const c = expectInfoFinding(runPP(['interest-cohort=()']), 'SEC-PERM-05');
    expect(c.referenceUrls).toContain(PERMISSIONS_POLICY_FEATURES_SOURCE_URL);
  });

  it('断定しない: 一覧に無い名前を「無効な機能名」「存在しない」と書かない（H4・K3）', () => {
    const c = expectInfoFinding(runPP(['interest-cohort=(), not-a-real-feature=()']), 'SEC-PERM-05');
    for (const s of ['無効な機能名', '存在しない', '存在しません']) {
      expect(c.description, s).not.toContain(s);
      expect(c.recommendation, s).not.toContain(s);
    }
  });

  it.each([
    ['clipboard-read=()', 'Proposed'],
    ['haptics=()', 'Proposed'],
    ['browsing-topics=()', 'Experimental'],
    ['unload=()', 'Experimental'],
    ['camera=()', 'Standardized'],
    ['publickey-credentials-remote-client-data-json=()', 'Standardized'],
  ])('陰性: %j（%s）では SEC-PERM-05 が出ない', (value) => {
    expect(byId(runPP([value]), 'SEC-PERM-05')).toEqual([]);
  });

  it.each(['standardized', 'proposed', 'experimental'] as const)(
    '陰性: %s の機能名をすべて並べても SEC-PERM-05 が出ない',
    (category) => {
      const value = PERMISSIONS_POLICY_FEATURES[category].map((n: string) => `${n}=()`).join(', ');
      expect(byId(runPP([value]), 'SEC-PERM-05')).toEqual([]);
    }
  );

  it('候補が複数: 廃止と一覧に無い名前が混ざっても 1 件にまとまり、すべての名前と両方の文面がある', () => {
    const checks = runPP(['document-domain=(), window-placement=(), interest-cohort=(), camera=(), not-a-real-feature=self']);
    const c = expectInfoFinding(checks, 'SEC-PERM-05');
    const text = evidenceText(c);
    for (const n of ['document-domain', 'window-placement', 'interest-cohort', 'not-a-real-feature']) {
      expect(text).toContain(n);
    }
    expect(c.observed).not.toContain('camera');
    expect(c.description).toContain('廃止');
    expect(c.description).toContain('ブラウザが認識しない可能性');
  });

  it('確認ページと同じ document-domain=(), interest-cohort=() は 1 件に 2 つの名前', () => {
    const c = expectInfoFinding(runPP(['document-domain=(), interest-cohort=()']), 'SEC-PERM-05');
    expect(evidenceText(c)).toContain('document-domain');
    expect(evidenceText(c)).toContain('interest-cohort');
  });

  it('SEC-PERM-04 と SEC-PERM-05 は同時に出てよい（ID ごとに 1 件）', () => {
    const checks = runPP([`interest-cohort=(), document-domain=(), camera=none, microphone=(${ORIGIN_A})`]);
    expect(byId(checks, 'SEC-PERM-04').length).toBe(1);
    expect(byId(checks, 'SEC-PERM-05').length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// SEC-PERM-02: 強い権限は 9 つ（H5）
// ---------------------------------------------------------------------------

const POWERFUL = ['camera', 'microphone', 'geolocation', 'payment', 'usb', 'hid', 'serial', 'bluetooth', 'display-capture'];

describe('v1.8.3 T03: SEC-PERM-02 — 強い権限は 9 つ（H5）', () => {
  it.each(POWERFUL.flatMap((f) => [[`${f}=*`, f], [`${f}=(*)`, f]]))(
    '陽性: %j は SEC-PERM-02 が warning / low で 1 件、根拠に権限名がある',
    (value, feature) => {
      const checks = runPP([value]);
      const found = byId(checks, 'SEC-PERM-02');
      expect(found.length).toBe(1);
      expect(found[0].status).toBe('warning');
      expect(found[0].severity).toBe('low');
      expect(found[0].name).toBe('Permissions-Policy');
      expect(evidenceText(found[0])).toContain(feature);
    }
  );

  it('受け入れ条件の hid=* と display-capture=(*) を同時に書くと 1 件にまとまり、両方の名前がある', () => {
    const checks = runPP(['hid=*, display-capture=(*)']);
    const found = byId(checks, 'SEC-PERM-02');
    expect(found.length).toBe(1);
    expect(evidenceText(found[0])).toContain('hid');
    expect(evidenceText(found[0])).toContain('display-capture');
  });

  it('9 つすべてを * で許可しても 1 件で、すべての名前がある', () => {
    const checks = runPP([POWERFUL.map((f) => `${f}=*`).join(', ')]);
    const found = byId(checks, 'SEC-PERM-02');
    expect(found.length).toBe(1);
    for (const f of POWERFUL) expect(evidenceText(found[0])).toContain(f);
  });

  it('文面は「端末や画面に触れる権限」の趣旨で、「カメラ・マイク・位置情報等」と書かない', () => {
    const c = byId(runPP(['hid=*']), 'SEC-PERM-02')[0];
    expect(`${c.description} ${c.recommendation}`).toContain('端末や画面');
    expect(`${c.description} ${c.recommendation}`).not.toContain('カメラ・マイク・位置情報等');
  });

  it.each([
    'fullscreen=*',
    'clipboard-read=*',
    'autoplay=(*)',
    'hid=self',
    'serial=()',
    `bluetooth=(self "${ORIGIN_A}")`,
    'display-capture=(self)',
  ])('陰性: %j では SEC-PERM-02 が出ない', (value) => {
    expect(byId(runPP([value]), 'SEC-PERM-02')).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// SEC-PERM-03: 案内の出し分け（判定と重さは変えない）
// ---------------------------------------------------------------------------

describe('v1.8.3 T03: SEC-PERM-03 — 見つかった書き方に合わせた案内', () => {
  const expectGuides = (value: string, expected: string[]): SecurityCheckResult => {
    const checks = runPP([value]);
    const c = expectInfoFinding(checks, 'SEC-PERM-03');
    // 判定は今までどおり: 構文エラーなら SEC-PERM-03 だけ（02・04・05 は出さない）
    expect(permIds(checks)).toEqual(['SEC-PERM-03']);
    expect(c.observed).toBe(value);
    for (const g of expected) expect(c.recommendation, `${value}: 「${g}」の案内がありません`).toContain(g);
    for (const g of ALL_GUIDES.filter((x) => !expected.includes(x))) {
      expect(c.recommendation, `${value}: 当てはまらない「${g}」の案内があります`).not.toContain(g);
    }
    return c;
  };

  it("陽性: camera=('self') は単引用符の案内（CSP と違い self は引用符なし、オリジンは二重引用符）", () => {
    const c = expectGuides("camera=('self')", [GUIDE.singleQuote]);
    expect(c.recommendation).toContain('CSP');
    expect(c.recommendation).toContain('二重引用符');
  });

  it(`陽性: camera=('self' '${ORIGIN_A}') も単引用符の案内`, () => {
    expectGuides(`camera=('self' '${ORIGIN_A}')`, [GUIDE.singleQuote]);
  });

  it.each(['camera=(); microphone=()', 'camera *; microphone *'])(
    '陽性: %j は旧 Feature-Policy の書き方の案内（機能ごとに = と , で区切る）',
    (value) => {
      const c = expectGuides(value, [GUIDE.featurePolicy]);
      expect(c.recommendation).toContain('Feature-Policy');
    }
  );

  it.each(['Camera=()', 'camera=(), Microphone=()'])('陽性: %j は大文字のキーの案内（機能名は小文字だけ）', (value) => {
    expectGuides(value, [GUIDE.uppercase]);
  });

  it.each(['camera=(),', 'camera=(), , microphone=()', 'geolocation=(),'])(
    '陽性: %j は末尾・連続のカンマの案内（ヘッダー全体が無効）',
    (value) => {
      expectGuides(value, [GUIDE.comma]);
    }
  );

  it("候補が複数: camera 'none'; microphone 'none' は単引用符と Feature-Policy の両方の案内", () => {
    expectGuides("camera 'none'; microphone 'none'", [GUIDE.singleQuote, GUIDE.featurePolicy]);
  });

  it('候補が複数: Camera=(), microphone=(), は大文字とカンマの両方の案内', () => {
    expectGuides('Camera=(), microphone=(),', [GUIDE.uppercase, GUIDE.comma]);
  });

  it.each(['geolocation=(self', 'camera=1-2.3.', 'camera=:!!!:'])(
    '陰性: 当てはまる書き方が無い %j は今の一般的な案内のまま（個別の案内を付けない）',
    (value) => {
      const c = expectGuides(value, []);
      expect(c.recommendation).toContain('Dictionary');
    }
  );

  it('陰性: 構文が正しい値では SEC-PERM-03 が出ない', () => {
    for (const v of ['camera=()', 'camera=self', `camera=(self "${ORIGIN_A}")`, 'camera=self;report-to=main']) {
      expect(byId(runPP([v]), 'SEC-PERM-03'), v).toEqual([]);
    }
  });

  it('構文エラーなら、無視される項目や一覧に無い名前があっても SEC-PERM-03 だけ（ヘッダー全体が無視される）', () => {
    expect(permIds(runPP(['interest-cohort=(), camera=none, Camera=()']))).toEqual(['SEC-PERM-03']);
    expect(permIds(runPP(["document-domain=(), camera=('self')"]))).toEqual(['SEC-PERM-03']);
  });
});

// ---------------------------------------------------------------------------
// SEC-PERM-01 と陰性の総合
// ---------------------------------------------------------------------------

describe('v1.8.3 T03: ヘッダーが無いとき・正しい書き方だけのとき', () => {
  it('ヘッダーが無いときは SEC-PERM-01 だけ（04・05 は出ない）', () => {
    expect(permIds(runPP(undefined))).toEqual(['SEC-PERM-01']);
  });

  it.each([
    `camera=(self "${ORIGIN_A}")`,
    'camera=self',
    'camera=()',
    'geolocation=(), camera=(), microphone=(), clipboard-read=(), browsing-topics=()',
    `camera=(self "${ORIGIN_A}"), microphone=(), geolocation=self, fullscreen=*`,
  ])('正しい書き方だけの %j では Permissions-Policy の指摘が 1 件も出ない', (value) => {
    expect(permIds(runPP([value]))).toEqual([]);
  });

  it('読むヘッダーを増やさない（Feature-Policy・Permissions-Policy-Report-Only は読まない。§1）', () => {
    expect(SECURITY_HEADER_NAMES).not.toContain('feature-policy');
    expect(SECURITY_HEADER_NAMES).not.toContain('permissions-policy-report-only');
    const headers = { ...BASE_HEADERS, 'feature-policy': ["camera 'none'"], 'permissions-policy-report-only': ['camera=none'] };
    expect(permIds(checkHttpHeaders(headers, URL_HTTPS, true))).toEqual(['SEC-PERM-01']);
  });

  it('SEC-PERM-04・05 の接頭辞は HEADER_DEPENDENT_CHECK_PREFIXES にある（SPEC-01）', () => {
    for (const id of ['SEC-PERM-04', 'SEC-PERM-05']) {
      expect(HEADER_DEPENDENT_CHECK_PREFIXES.some((p) => id.startsWith(p)), id).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// 要確認の件数とバッジ（H4）・未観測（SPEC-01）・許容設定・レポート
// ---------------------------------------------------------------------------

function emptyDom(url: string): DomSignals {
  return {
    url,
    title: 'Permissions-Policy test',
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

interface InspectOpts {
  permissionsPolicy?: string[];
  cache?: 'observed' | 'none' | 'other-origin';
  exceptions?: FindingException[];
  updateBadge?: (count: number, isWarning: boolean, tabId: number) => void;
}

async function inspect(opts: InspectOpts): Promise<InspectionReport> {
  const url = URL_HTTPS;
  const cache = opts.cache ?? 'observed';
  const headers: Record<string, string[]> = { ...BASE_HEADERS };
  if (opts.permissionsPolicy) headers['permissions-policy'] = opts.permissionsPolicy;
  return executeInspection({
    tab: { id: 703, url },
    fetchDomSignals: vi.fn().mockResolvedValue(emptyDom(url)),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue(
      cache === 'none'
        ? undefined
        : { url: cache === 'other-origin' ? 'https://other.example.test/' : url, headers, observed: true }
    ),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue(opts.exceptions || []),
    saveReport: vi.fn().mockResolvedValue(undefined),
    ...(opts.updateBadge ? { updateBadge: opts.updateBadge } : {}),
  });
}

/** 04・05 が両方出るヘッダー（確認ページの値を合わせたもの） */
const PP_NEW_FINDINGS = [`camera=${ORIGIN_A}, document-domain=(), interest-cohort=(), microphone=(${ORIGIN_A})`];
/** 正しい書き方だけのヘッダー */
const PP_CLEAN = [`camera=(self "${ORIGIN_A}"), microphone=(), geolocation=()`];

describe('v1.8.3 T03: 新しい指摘は要確認の件数とバッジを増やさない（H4）', () => {
  it('SEC-PERM-04・05 が出ても、要確認の件数・LOW 以上の件数・バッジの引数が、正しい書き方のときと同じ', async () => {
    const cleanBadge = vi.fn();
    const dirtyBadge = vi.fn();
    const clean = await inspect({ permissionsPolicy: PP_CLEAN, updateBadge: cleanBadge });
    const dirty = await inspect({ permissionsPolicy: PP_NEW_FINDINGS, updateBadge: dirtyBadge });

    for (const id of ['SEC-PERM-04', 'SEC-PERM-05']) {
      const found = dirty.securityChecks.filter((c) => c.checkId === id);
      expect(found.length, id).toBe(1);
      expect(found[0].status, id).toBe('info');
      expect(found[0].severity, id).toBe('info');
      expect(isRequiresAttention(found[0]), id).toBe(false);
    }
    expect(dirty.summary.requiresAttentionCount).toBe(clean.summary.requiresAttentionCount);
    for (const sev of ['critical', 'high', 'medium', 'low'] as const) {
      expect(dirty.summary.securityFindings[sev], sev).toBe(clean.summary.securityFindings[sev]);
    }
    expect(cleanBadge).toHaveBeenCalledTimes(1);
    expect(dirtyBadge).toHaveBeenCalledTimes(1);
    expect(dirtyBadge.mock.calls[0]).toEqual(cleanBadge.mock.calls[0]);
  });

  it("SEC-PERM-03 の案内が変わっても info / info のままで、要確認の件数を増やさない（camera=('self')）", async () => {
    const clean = await inspect({ permissionsPolicy: PP_CLEAN });
    const csp = await inspect({ permissionsPolicy: ["camera=('self')"] });
    const c = csp.securityChecks.find((x) => x.checkId === 'SEC-PERM-03');
    expect(c?.status).toBe('info');
    expect(c?.severity).toBe('info');
    expect(csp.summary.requiresAttentionCount).toBe(clean.summary.requiresAttentionCount);
  });
});

describe('v1.8.3 T03: ヘッダーを観測できないときは新しい指摘を出さない（SPEC-01）', () => {
  it.each(['none', 'other-origin'] as const)('キャッシュ %s: SEC-PERM-04・05 は unknown 以外で出ず、要確認の件数は 0', async (cache) => {
    const report = await inspect({ permissionsPolicy: PP_NEW_FINDINGS, cache });
    const fresh = report.securityChecks.filter((c) => c.checkId === 'SEC-PERM-04' || c.checkId === 'SEC-PERM-05');
    for (const c of fresh) expect(c.status, c.checkId).toBe('unknown');
    expect(report.summary.requiresAttentionCount).toBe(0);
  });
});

describe('v1.8.3 T03: 許容設定（src/storage/exceptions.ts）', () => {
  it.each(['SEC-PERM-04', 'SEC-PERM-05'])('%s は checkId とオリジンの許容設定で許容済みになる', async (id) => {
    const ex: FindingException = {
      id: `ex-${id}`,
      findingId: generateFindingIdFromCheck(id, URL_HTTPS),
      checkId: id,
      targetUrl: URL_HTTPS,
      status: 'accepted',
      reason: 'テストの許容設定',
      createdAt: new Date(0).toISOString(),
    };
    const report = await inspect({ permissionsPolicy: PP_NEW_FINDINGS, exceptions: [ex] });
    const c = report.securityChecks.find((x) => x.checkId === id);
    expect(c?.exceptionStatus).toBe('accepted');
    // もう一方の新しい ID には効かない
    const other = id === 'SEC-PERM-04' ? 'SEC-PERM-05' : 'SEC-PERM-04';
    expect(report.securityChecks.find((x) => x.checkId === other)?.exceptionStatus).not.toBe('accepted');
  });

  it('旧形式（項目名「Permissions-Policy」で保存）の許容設定は、今までどおり SEC-PERM-01 に移行する（04・05 を足しても一意に決まる）', () => {
    const legacy: FindingException = {
      id: 'legacy-pp',
      findingId: 'Permissions-Policy',
      targetUrl: URL_HTTPS,
      status: 'accepted',
      reason: '旧形式',
      createdAt: new Date(0).toISOString(),
    };
    const { migrated } = migrateFindingException(legacy);
    expect(migrated.checkId).toBe('SEC-PERM-01');
    expect(migrated.findingId).toBe(generateFindingIdFromCheck('SEC-PERM-01', URL_HTTPS));
  });
});

describe('v1.8.3 T03: レポートと Markdown', () => {
  it.each([
    ['04・05', PP_NEW_FINDINGS],
    ['03 の単引用符', ["camera=('self')"]],
    ['02・04', [`camera=*, hid=*, microphone=none`]],
  ])('%s を含むレポートと Markdown が整合性チェッカーを通り、Markdown に項目がある', async (_label, pp) => {
    const report = await inspect({ permissionsPolicy: pp as string[] });
    const md = generateMarkdownReport(report);
    const perm = report.securityChecks.filter((c) => c.checkId.startsWith('SEC-PERM-'));
    expect(perm.length).toBeGreaterThan(0);
    for (const c of perm) expect(md).toContain(c.name);
    const lint = lintReportPair(report, md, { includePending: true });
    expect(lint.violations).toEqual([]);
    expect(lint.ok).toBe(true);
  });
});
