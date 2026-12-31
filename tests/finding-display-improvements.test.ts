// @vitest-environment happy-dom
/**
 * T05（今回の版）: 表示の改善（D。指示書 H9・§6 T05）
 *
 * 設計メモ: docs/dev/v1.8.8/design/T05.md
 *
 * - 照合は合成の DB（固定 DB に、catalog.json のキーと aliases で合成の記録を足したもの）で行う。同梱 DB は読まない。
 *   記録の ID は架空（GHSA-t05…・CVE-2099-…）。版はどれも技術の版（拡張の版ではない）。
 * - 調査の全体は、合成のページを happy-dom に入れて content-script の extractDomSignals で集め、
 *   executeInspection（本物の検出エンジンと既定のルール）に通す。実行時の変数は fetchRuntimeVersions の戻り値で渡す。
 * - 既知の脆弱性の指摘の「名前のほか」（checkId・observed・description・recommendation・findingId など）は、
 *   T05 の設計の時点（名前を短くする前）の実装で記録した tests/fixtures/cve-finding-baseline.json と比べる。
 *
 * 確かめること（受け入れ条件）
 *   1. 指摘名: 1〜3 件は今までどおり全部、4 件以上は「(ID1, ID2, ID3 ほか n 件)」。並びは今の照合の順。findingId は変わらない。
 *      KEV の ID の列挙（observed・description）は変えない。ID の全件は Markdown の §6 と詳細画面で見られる
 *   2. §13: SEC-CVE- の指摘は推奨対応を全文で出す。ほかの指摘は今までどおり最初の 1 文
 *   3. 注記: axios・Next.js に該当があるとき、findingNote を Markdown の §6 に製品ごとに 1 回。該当が無ければ出さない
 *   4. ポップアップ: 前後の空白を除いて題名と要約が同じなら、要約を出さない。違えば今までどおり
 *   5. 保存済みの古いレポート（名前に ID が全部入っている）は、名前を書き換えない
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { executeInspection } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import { AdvisoryDatabase, setTestAdvisoryDatabase } from '../src/detection/advisory';
import { ADVISORY_PRODUCT_POLICIES } from '../src/detection/advisory-product-policy';
import { escapeMarkdownTableCell, generateMarkdownReport } from '../src/export/markdown';
import { exportReportToCsv } from '../src/export/csv';
import { exportReportToJson } from '../src/export/json';
import { renderSecurityCheckRowHtml, renderSecurityModalHtml, renderTechModalHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml } from '../src/dashboard/render';
import { enforceReportStorageLimits } from '../src/storage/history';
import { generateLegacyFindingIdFromCheck } from '../src/shared/identity';
import type {
  DetectedTechnology,
  FindingException,
  InspectionReport,
  SecurityAdvisory,
  SecurityCheckResult,
} from '../src/shared/types';
// @ts-expect-error -- Node ESM スクリプト (.mjs) の直接インポート
import { lintReportPair as rawLintReportPair } from '../scripts/report-lint.mjs';
import { REPO_ROOT } from './helpers/release-version';
import { FIXTURE_ADVISORY_DB } from './setup/advisory-db';

const lintReportPair = rawLintReportPair as (
  report: unknown,
  markdown: string,
  options?: { includePending?: boolean }
) => { ok: boolean; violations: unknown[] };

// ---------------------------------------------------------------------------
// catalog.json（製品のキーと aliases）
// ---------------------------------------------------------------------------

interface CatalogProduct {
  aliases: string[];
}
const CATALOG = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'data', 'advisories', 'catalog.json'), 'utf-8')
) as { products: Record<string, CatalogProduct> };

// ---------------------------------------------------------------------------
// 合成の DB
// ---------------------------------------------------------------------------

type Sev = 'critical' | 'high' | 'medium' | 'low';

interface Rec {
  id: string;
  range: string;
  severity: Sev;
  cvss: number | null;
  kev?: boolean;
  fixed?: string;
  fixStatus?: 'fixed' | 'partial' | 'none' | 'unknown';
  title?: string;
  summary?: string;
}

function toEntry(r: Rec): Record<string, unknown> {
  return {
    range: r.range,
    cve: r.id,
    ...(r.id.startsWith('GHSA-') ? { ghsa: r.id } : {}),
    severity: r.severity,
    cvssScore: r.cvss,
    title: r.title ?? `Fictional issue ${r.id}`,
    ...(r.summary ? { summary: r.summary } : {}),
    fixedVersion: r.fixed ?? null,
    fixStatus: r.fixStatus ?? (r.fixed ? 'fixed' : 'unknown'),
    kev: Boolean(r.kev),
    advisoryUrl: r.id.startsWith('CVE-')
      ? `https://nvd.nist.gov/vuln/detail/${r.id}`
      : `https://github.com/advisories/${r.id}`,
    scoreSource: typeof r.cvss === 'number' ? 'nvd@nist.gov (Primary)' : 'GHSA severity (no CVSS v3)',
    origin: 'auto',
    sources: ['osv'],
  };
}

/** 固定 DB に、catalog.json のキーと aliases で合成の製品を足す（eol は空） */
function makeDb(libs: Record<string, Rec[]>): AdvisoryDatabase {
  const libraries: Record<string, unknown> = { ...FIXTURE_ADVISORY_DB.libraries };
  for (const [key, recs] of Object.entries(libs)) {
    const product = CATALOG.products[key];
    if (!product) throw new Error(`catalog.json に ${key} がありません`);
    libraries[key] = { aliases: product.aliases, versions: recs.map(toEntry), eol: [] };
  }
  return {
    ...FIXTURE_ADVISORY_DB,
    generatedAt: new Date().toISOString(),
    libraries,
  } as unknown as AdvisoryDatabase;
}

const pad = (i: number): string => String(i).padStart(4, '0');

/** Next.js: 5 件該当（4 件以上の形。名前は 3 件＋「ほか 2 件」） */
const NEXT_RECS: Rec[] = Array.from({ length: 5 }, (_, i) => ({
  id: `GHSA-t05n-${pad(i + 1)}-nnnn`,
  range: '>= 15.0.0, < 15.1.9',
  severity: 'high' as const,
  cvss: 7.5,
  fixed: '15.1.9',
}));

/** TinyMCE: 3 件該当。1 件は一部の系列だけ修正（推奨対応が 2 文になり、2 文目に修正版が出る） */
const TINYMCE_FIXED = '5.10.9';
const TINYMCE_RECS: Rec[] = [
  { id: 'CVE-2099-75101', range: '< 5.10.9', severity: 'medium', cvss: 6.1, fixed: TINYMCE_FIXED, fixStatus: 'partial' },
  { id: 'CVE-2099-75102', range: '< 5.10.9', severity: 'medium', cvss: 5.4, fixed: TINYMCE_FIXED },
  { id: 'CVE-2099-75103', range: '< 5.10.9', severity: 'medium', cvss: 4.3, fixed: TINYMCE_FIXED },
];

/** axios: 変数 1.6.0 に KEV の 4 件、URL の 0.21.1 に 1 件（候補が複数・インスタンスが 2 つ） */
const AXIOS_KEV_RECS: Rec[] = Array.from({ length: 4 }, (_, i) => ({
  id: `CVE-2099-7520${i + 1}`,
  range: '>= 1.0.0, < 1.20.0',
  severity: 'high' as const,
  cvss: 8.1,
  fixed: '1.20.0',
  kev: true,
}));
const AXIOS_OLD_REC: Rec = { id: 'CVE-2099-75205', range: '< 0.21.2', severity: 'medium', cvss: 5.9, fixed: '0.21.2' };

/** jQuery UI: ちょうど 4 件（境界。3 件＋「ほか 1 件」） */
const JQUI_RECS: Rec[] = Array.from({ length: 4 }, (_, i) => ({
  id: `GHSA-t05u-${pad(i + 1)}-uuuu`,
  range: '< 1.13.0',
  severity: 'medium' as const,
  cvss: 6.1,
  fixed: '1.13.0',
}));

/** Handlebars: ちょうど 3 件（境界。全部） */
const HBS_RECS: Rec[] = Array.from({ length: 3 }, (_, i) => ({
  id: `GHSA-t05h-${pad(i + 1)}-hhhh`,
  range: '< 4.7.7',
  severity: 'medium' as const,
  cvss: 5.3,
  fixed: '4.7.7',
}));

/** Chart.js: 2 件 */
const CHART_RECS: Rec[] = Array.from({ length: 2 }, (_, i) => ({
  id: `GHSA-t05c-${pad(i + 1)}-cccc`,
  range: '< 4.4.2',
  severity: 'low' as const,
  cvss: 3.1,
  fixed: '4.4.2',
}));

/** DOMPurify: 1 件 */
const PURIFY_RECS: Rec[] = [{ id: 'CVE-2099-75301', range: '< 2.0.18', severity: 'medium', cvss: 6.1, fixed: '2.0.18' }];

const ALL_DB = (): AdvisoryDatabase =>
  makeDb({
    nextjs: NEXT_RECS,
    tinymce: TINYMCE_RECS,
    axios: [...AXIOS_KEV_RECS, AXIOS_OLD_REC],
    'jquery-ui': JQUI_RECS,
    handlebars: HBS_RECS,
    chartjs: CHART_RECS,
    dompurify: PURIFY_RECS,
  });

// ---------------------------------------------------------------------------
// 調査の全体（executeInspection）
// ---------------------------------------------------------------------------

const PAGE_URL = 'https://findings.example.test/';
const CDN = 'https://cdn.example.test';

interface PageSpec {
  scripts?: string[];
  runtime?: Record<string, string>;
}

/** 合成のページ: 1 件・2 件・3 件・4 件・5 件該当の製品と、2 つの版の axios */
const ALL_PAGE: PageSpec = {
  runtime: {
    nextjs: '15.1.8',
    tinymce: '5.10.0',
    axios: '1.6.0',
    'jquery-ui': '1.12.1',
    handlebars: '4.7.6',
    chartjs: '4.4.1',
    dompurify: '2.0.17',
  },
  scripts: [`${CDN}/npm/axios@0.21.1/dist/axios.min.js`],
};

const escapeAttr = (s: string): string => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;');

async function inspect(
  spec: PageSpec,
  db: AdvisoryDatabase,
  exceptions: FindingException[] = []
): Promise<InspectionReport> {
  const scripts = (spec.scripts ?? [])
    .map((s) => `<script type="text/plain" src="${escapeAttr(s)}"></script>`)
    .join('');
  document.documentElement.innerHTML = `<head><title>findings</title></head><body><main></main>${scripts}</body>`;
  const dom = extractDomSignals(PAGE_URL);
  setTestAdvisoryDatabase(db);
  return executeInspection({
    tab: { id: 4705, url: PAGE_URL },
    fetchDomSignals: async () => dom,
    fetchRuntimeVersions: async () => ({ versions: { ...(spec.runtime ?? {}) }, frameworkMarkers: [] }),
    getCachedHeaders: async () => ({ url: PAGE_URL, headers: {}, observed: true }),
    getInspectedCookies: async () => [],
    getAllFindingExceptions: async () => exceptions,
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
  });
}

const cveChecks = (report: InspectionReport): SecurityCheckResult[] =>
  report.securityChecks.filter((c) => c.checkId.startsWith('SEC-CVE-'));

function techOf(report: InspectionReport, name: string): DetectedTechnology {
  const t = report.technologies.find((x) => x.technology === name);
  expect(t, `${name} が検出されません（${report.technologies.map((x) => x.technology).join(', ')}）`).toBeDefined();
  return t!;
}

/** Markdown の節（見出し「## n.」から次の「## n+1.」の前まで） */
function mdSection(md: string, n: number): string {
  const start = md.indexOf(`\n## ${n}. `);
  expect(start, `## ${n}. が無い`).toBeGreaterThanOrEqual(0);
  const end = md.indexOf(`\n## ${n + 1}. `, start + 1);
  return end > start ? md.slice(start, end) : md.slice(start);
}

const countOf = (text: string, needle: string): number => text.split(needle).length - 1;

// ---------------------------------------------------------------------------
// 記録（T05 の設計の時点の実装で記録したもの）
// ---------------------------------------------------------------------------

type BaselineCheck = Pick<
  SecurityCheckResult,
  | 'checkId'
  | 'category'
  | 'name'
  | 'status'
  | 'severity'
  | 'observed'
  | 'description'
  | 'recommendation'
  | 'referenceUrls'
  | 'scope'
  | 'findingId'
>;

const BASELINE_FILE = path.join(REPO_ROOT, 'tests', 'fixtures', 'cve-finding-baseline.json');
const BASELINE = JSON.parse(fs.readFileSync(BASELINE_FILE, 'utf-8')) as { pageUrl: string; checks: BaselineCheck[] };

const pick = (c: SecurityCheckResult): BaselineCheck => ({
  checkId: c.checkId,
  category: c.category,
  name: c.name,
  status: c.status,
  severity: c.severity,
  observed: c.observed,
  description: c.description,
  recommendation: c.recommendation,
  referenceUrls: c.referenceUrls,
  scope: c.scope,
  findingId: c.findingId,
});

/** 記録の名前の最後のかっこの中の ID（今の照合の順） */
function baselineIds(name: string): string[] {
  const m = name.match(/\(([^()]*)\)$/);
  expect(m, `記録の名前の形が違う: ${name}`).not.toBeNull();
  return m![1].split(', ');
}

/** 受け入れ条件の形: 1〜3 件は全部、4 件以上は「(ID1, ID2, ID3 ほか n 件)」（n = 総数 − 3） */
function expectedName(baselineName: string): string {
  const ids = baselineIds(baselineName);
  const inner = ids.length <= 3 ? ids.join(', ') : `${ids.slice(0, 3).join(', ')} ほか ${ids.length - 3} 件`;
  return baselineName.replace(/\(([^()]*)\)$/, `(${inner})`);
}

const originalConsoleError = console.error;
beforeEach(() => {
  console.error = (...args: unknown[]) => {
    const first = args[0];
    const msg =
      first && typeof first === 'object' && 'message' in (first as Record<string, unknown>)
        ? String((first as Record<string, unknown>).message)
        : String(first ?? '');
    if (/loading is disabled/i.test(msg)) return;
    originalConsoleError(...args);
  };
});
afterEach(() => {
  console.error = originalConsoleError;
  setTestAdvisoryDatabase(FIXTURE_ADVISORY_DB);
});

// ===========================================================================
// 0. 前提
// ===========================================================================

describe('T05 前提: 合成のページの照合と記録', () => {
  it('記録のページの URL はこのテストのページと同じ（findingId はオリジンで変わる）', () => {
    expect(BASELINE.pageUrl).toBe(PAGE_URL);
  });

  it('記録には 1 件・2 件・3 件・4 件・5 件の指摘と、2 つの版の axios の指摘がある（候補が複数）', () => {
    const counts = BASELINE.checks.map((c) => baselineIds(c.name).length).sort((a, b) => a - b);
    for (const n of [1, 2, 3, 4, 5]) expect(counts, `${n} 件の指摘`).toContain(n);
    expect(BASELINE.checks.filter((c) => c.checkId.startsWith('SEC-CVE-AXIOS'))).toHaveLength(2);
  });

  it('調査すると、記録と同じ checkId の既知の脆弱性の指摘が同じ数だけ出る', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    expect(cveChecks(report).map((c) => c.checkId).sort()).toEqual(BASELINE.checks.map((c) => c.checkId).sort());
  });
});

// ===========================================================================
// 1. 指摘名（H9・§6 T05）
// ===========================================================================

describe('T05 指摘名: 1〜3 件は今までどおり全部、4 件以上は「(ID1, ID2, ID3 ほか n 件)」', () => {
  it.each(BASELINE.checks.map((c) => [c.checkId, baselineIds(c.name).length, c] as const))(
    '%s（%s 件）: 名前が受け入れ条件の形',
    async (checkId, _n, base) => {
      const report = await inspect(ALL_PAGE, ALL_DB());
      const c = cveChecks(report).find((x) => x.checkId === checkId);
      expect(c, checkId).toBeDefined();
      expect(c!.name).toBe(expectedName(base.name));
    }
  );

  it('陰性: 1〜3 件の指摘の名前は、記録（今の名前）と一字一句同じ', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const small = BASELINE.checks.filter((b) => baselineIds(b.name).length <= 3);
    expect(small.length).toBeGreaterThanOrEqual(3);
    for (const b of small) {
      expect(cveChecks(report).find((x) => x.checkId === b.checkId)?.name, b.checkId).toBe(b.name);
    }
  });

  it('境界: ちょうど 4 件（jQuery UI）は 3 件＋「ほか 1 件」（4 − 3 = 1）、5 件（Next.js）は「ほか 2 件」（5 − 3 = 2）', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const jqBase = BASELINE.checks.find((b) => b.checkId.startsWith('SEC-CVE-JQUERY UI'))!;
    const jqIds = baselineIds(jqBase.name);
    expect(jqIds).toHaveLength(JQUI_RECS.length);
    const jq = cveChecks(report).find((c) => c.checkId === jqBase.checkId);
    expect(jq?.name).toBe(`jQuery UI 既知脆弱性 (${jqIds.slice(0, 3).join(', ')} ほか 1 件)`);

    const nextBase = BASELINE.checks.find((b) => b.checkId.startsWith('SEC-CVE-NEXT.JS'))!;
    const nextIds = baselineIds(nextBase.name);
    expect(nextIds).toHaveLength(NEXT_RECS.length);
    const next = cveChecks(report).find((c) => c.checkId === nextBase.checkId);
    expect(next?.name).toBe(`Next.js 既知脆弱性 (${nextIds.slice(0, 3).join(', ')} ほか 2 件)`);
  });

  it('並び: 名前の 3 件は今の照合の順の先頭 3 件（記録の名前の順）で、4 件目以降の ID は名前に入らない', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    for (const b of BASELINE.checks.filter((x) => baselineIds(x.name).length >= 4)) {
      const c = cveChecks(report).find((x) => x.checkId === b.checkId)!;
      const ids = baselineIds(b.name);
      let last = -1;
      for (const id of ids.slice(0, 3)) {
        const at = c.name.indexOf(id);
        expect(at, `${b.checkId}: ${id}`).toBeGreaterThan(last);
        last = at;
      }
      for (const id of ids.slice(3)) expect(c.name, `${b.checkId}: ${id}`).not.toContain(id);
    }
  });

  it('候補が複数: 2 つの版の axios は、版ごとの名前（1.6.0 は 4 件で短く、0.21.1 は 1 件で全部）', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const ax = cveChecks(report).filter((c) => c.checkId.startsWith('SEC-CVE-AXIOS'));
    expect(ax).toHaveLength(2);
    const v16 = ax.find((c) => c.name.includes('(1.6.0)'));
    const v021 = ax.find((c) => c.name.includes('(0.21.1)'));
    const v16Ids = baselineIds(BASELINE.checks.find((b) => b.name.includes('(1.6.0)'))!.name);
    expect(new Set(v16Ids)).toEqual(new Set(AXIOS_KEV_RECS.map((r) => r.id)));
    expect(v16?.name).toBe(`Axios (1.6.0) 既知脆弱性 (${v16Ids.slice(0, 3).join(', ')} ほか 1 件)`);
    expect(v021?.name).toBe(`Axios (0.21.1) 既知脆弱性 (${AXIOS_OLD_REC.id})`);
  });

  it('名前のほか（checkId・category・status・severity・observed・description・recommendation・referenceUrls・scope・findingId）は記録と同じ', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    for (const b of BASELINE.checks) {
      const c = cveChecks(report).find((x) => x.checkId === b.checkId);
      expect(c, b.checkId).toBeDefined();
      const { name: _n1, ...got } = pick(c!);
      const { name: _n2, ...want } = b;
      expect(got, b.checkId).toEqual(want);
    }
  });

  it('findingId は変わらない（記録と同じ。4 件以上の指摘を含む）', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const got = new Map(cveChecks(report).map((c) => [c.checkId, c.findingId]));
    for (const b of BASELINE.checks) expect(got.get(b.checkId), b.checkId).toBe(b.findingId);
  });

  it('KEV の ID の列挙は変えない: axios 1.6.0 の observed と description に KEV の 4 件がすべて並ぶ（名前は短くても）', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const c = cveChecks(report).find((x) => x.name.includes('(1.6.0)'))!;
    for (const r of AXIOS_KEV_RECS) {
      expect(c.observed, r.id).toContain(r.id);
      expect(c.description, r.id).toContain(r.id);
    }
    const base = BASELINE.checks.find((b) => b.name.includes('(1.6.0)'))!;
    expect(c.observed).toContain(`CISA KEV: ${baselineIds(base.name).join(', ')}`);
  });

  it('許容・除外: 記録の findingId で登録した許容が、名前の短い指摘にも当たる', async () => {
    const next = BASELINE.checks.find((b) => b.checkId.startsWith('SEC-CVE-NEXT.JS'))!;
    const ex: FindingException = {
      id: '00000000-0000-4000-8000-000000000501',
      findingId: next.findingId!,
      checkId: next.checkId,
      targetUrl: PAGE_URL,
      status: 'accepted',
      reason: 'T05 のテスト',
      createdAt: new Date(0).toISOString(),
    };
    const report = await inspect(ALL_PAGE, ALL_DB(), [ex]);
    const c = cveChecks(report).find((x) => x.checkId === next.checkId)!;
    expect(c.exceptionStatus).toBe('accepted');
  });

  it('許容・除外: 旧形式（v1.6.6 以前。名前から作った ID）で登録した許容が、名前を短くした後も当たる', async () => {
    for (const b of BASELINE.checks.filter((x) => baselineIds(x.name).length >= 4)) {
      const ex: FindingException = {
        id: '00000000-0000-4000-8000-000000000502',
        findingId: generateLegacyFindingIdFromCheck(b.checkId, PAGE_URL, b.name),
        targetUrl: PAGE_URL,
        status: 'false-positive',
        reason: 'T05 のテスト（旧形式）',
        createdAt: new Date(0).toISOString(),
      };
      const report = await inspect(ALL_PAGE, ALL_DB(), [ex]);
      const c = cveChecks(report).find((x) => x.checkId === b.checkId)!;
      expect(c.exceptionStatus, b.checkId).toBe('false-positive');
    }
  });

  it('ID の全件は Markdown の §6 と詳細画面（ポップアップの技術の詳細・ダッシュボードの技術の詳細）で見られる', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const md = generateMarkdownReport(report);
    const sec6 = mdSection(md, 6);
    const products: Array<[string, Rec[]]> = [
      ['Next.js', NEXT_RECS],
      ['jQuery UI', JQUI_RECS],
      ['Axios', AXIOS_KEV_RECS],
    ];
    for (const [name, recs] of products) {
      const tech = techOf(report, name);
      const modal = renderTechModalHtml(tech);
      const dash = renderFullTechnologiesHtml([tech], report.coverage, []);
      for (const r of recs) {
        expect(sec6, `§6: ${name} ${r.id}`).toContain(r.id);
        expect(modal, `ポップアップ: ${name} ${r.id}`).toContain(r.id);
        expect(dash, `ダッシュボード: ${name} ${r.id}`).toContain(r.id);
      }
    }
  });

  it('Markdown の §5 は短い名前で、レポートの整合性チェッカー（reports:lint）が通る', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const md = generateMarkdownReport(report);
    const sec5 = mdSection(md, 5);
    for (const c of cveChecks(report)) expect(sec5, c.checkId).toContain(escapeMarkdownTableCell(c.name));
    const lint = lintReportPair(report, md, { includePending: true });
    expect(lint.violations).toEqual([]);
    expect(lint.ok).toBe(true);
  });
});

// ===========================================================================
// 2. §13 の推奨対応
// ===========================================================================

/** §13 の、指摘名の行（「- **名前**: …」） */
function roadmapLine(md: string, name: string): string {
  const sec13 = mdSection(md, 13);
  const head = `- **${escapeMarkdownTableCell(name)}**: `;
  const lines = sec13.split('\n').filter((l) => l.trim().startsWith(head));
  expect(lines, `§13 に ${name} の行が無い`).toHaveLength(1);
  return lines[0].trim();
}

describe('T05 §13: SEC-CVE- の指摘は推奨対応を全文で出す', () => {
  it('前提: TinyMCE の指摘の推奨対応は 2 文以上で、修正版は 1 文目より後にある', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const c = cveChecks(report).find((x) => x.checkId.startsWith('SEC-CVE-TINYMCE'))!;
    const first = c.recommendation.indexOf('。');
    expect(first).toBeGreaterThan(0);
    expect(c.recommendation.length).toBeGreaterThan(first + 1);
    expect(c.recommendation.indexOf(TINYMCE_FIXED)).toBeGreaterThan(first);
  });

  it('陽性: TinyMCE の行に推奨対応の全文（修正版を含む）が出る', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const md = generateMarkdownReport(report);
    const c = cveChecks(report).find((x) => x.checkId.startsWith('SEC-CVE-TINYMCE'))!;
    const line = roadmapLine(md, c.name);
    expect(line).toBe(`- **${escapeMarkdownTableCell(c.name)}**: ${escapeMarkdownTableCell(c.recommendation.trim())}`);
    expect(line).toContain(TINYMCE_FIXED);
  });

  it('陽性: すべての SEC-CVE- の指摘（要確認の axios を含む）の行が、推奨対応の全文', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const md = generateMarkdownReport(report);
    const checks = cveChecks(report);
    expect(checks.some((c) => c.status === 'warning')).toBe(true);
    for (const c of checks) {
      expect(roadmapLine(md, c.name), c.checkId).toBe(
        `- **${escapeMarkdownTableCell(c.name)}**: ${escapeMarkdownTableCell(c.recommendation.trim())}`
      );
    }
  });

  it('全文にしても、レポートの整合性チェッカー（§13 の行の形・重大度の段）が通る', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const md = generateMarkdownReport(report);
    const lint = lintReportPair(report, md, { includePending: true });
    expect(lint.violations).toEqual([]);
  });

  describe('合成のレポート（指摘を直接置く）', () => {
    const base = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'display-outputs', 'cve-mixed.report.json'), 'utf-8')
    ) as InspectionReport;

    const check = (over: Partial<SecurityCheckResult> & Pick<SecurityCheckResult, 'checkId' | 'name'>): SecurityCheckResult => ({
      category: 'library-security',
      status: 'warning',
      severity: 'medium',
      observed: '観測値',
      description: '説明です。',
      recommendation: '一文目です。二文目です。',
      referenceUrls: [],
      scope: base.url,
      ...over,
    });

    const reportWith = (checks: SecurityCheckResult[]): InspectionReport => ({ ...base, securityChecks: checks });

    it('陽性: SEC-CVE- の 2 文の推奨対応は 2 文とも出る', () => {
      const c = check({ checkId: 'SEC-CVE-FOO', name: 'Foo 既知脆弱性 (CVE-2099-75401)', status: 'fail', severity: 'high', recommendation: '修正版に更新してください。修正版は配布元の告知で確かめてください。' });
      const line = roadmapLine(generateMarkdownReport(reportWith([c])), c.name);
      expect(line).toContain('修正版に更新してください。修正版は配布元の告知で確かめてください。');
    });

    it('陽性: SEC-CVE- の推奨対応に改行があっても 1 行に出る（改行は空白にする）', () => {
      const c = check({ checkId: 'SEC-CVE-BAR', name: 'Bar 既知脆弱性 (CVE-2099-75402)', recommendation: '一行目です。\n二行目です。' });
      const md = generateMarkdownReport(reportWith([c]));
      const line = roadmapLine(md, c.name);
      expect(line).toContain('一行目です。');
      expect(line).toContain('二行目です。');
      expect(line).not.toContain('\n');
    });

    it('陰性: ほかの指摘（SEC-EOL-・ヘッダー）は今までどおり最初の 1 文だけ', () => {
      const eol = check({ checkId: 'SEC-EOL-FOO', name: 'Foo サポート終了 (EOL)', recommendation: 'EOLの一文目です。EOLの二文目です。' });
      const hdr = check({ checkId: 'SEC-XCTO-01', category: 'http-headers', name: 'X-Content-Type-Options', severity: 'low', recommendation: 'ヘッダーの一文目です。ヘッダーの二文目です。' });
      const cve = check({ checkId: 'SEC-CVE-FOO', name: 'Foo 既知脆弱性 (CVE-2099-75401)', recommendation: 'CVEの一文目です。CVEの二文目です。' });
      const md = generateMarkdownReport(reportWith([eol, hdr, cve]));
      expect(roadmapLine(md, eol.name)).toBe(`- **${eol.name}**: EOLの一文目です。`);
      expect(roadmapLine(md, hdr.name)).toBe(`- **${hdr.name}**: ヘッダーの一文目です。`);
      expect(roadmapLine(md, cve.name)).toBe(`- **${cve.name}**: CVEの一文目です。CVEの二文目です。`);
    });

    it('陰性: checkId が SEC-CVE- で始まらない指摘（名前に「既知脆弱性」があっても）は最初の 1 文だけ', () => {
      const wp = check({ checkId: 'SEC-WP-PLUGIN-CVE', name: 'WordPress プラグインの既知の脆弱性（要確認）', severity: 'low', recommendation: 'WPの一文目です。WPの二文目です。' });
      const md = generateMarkdownReport(reportWith([wp]));
      expect(roadmapLine(md, wp.name)).toBe(`- **${wp.name}**: WPの一文目です。`);
    });

    it('陰性: 許容済みの SEC-CVE- の指摘は今までどおり §13 に出ない', () => {
      const c = check({ checkId: 'SEC-CVE-BAZ', name: 'Baz 既知脆弱性 (CVE-2099-75403)', exceptionStatus: 'accepted' });
      const sec13 = mdSection(generateMarkdownReport(reportWith([c])), 13);
      expect(sec13).not.toContain(c.name);
    });
  });
});

// ===========================================================================
// 3. axios・Next.js の注記（Markdown の §6）
// ===========================================================================

const AXIOS_NOTE = ADVISORY_PRODUCT_POLICIES.axios?.findingNote ?? '';
const NEXT_NOTE = ADVISORY_PRODUCT_POLICIES.nextjs?.findingNote ?? '';

describe('T05 注記: axios・Next.js に該当があるとき、findingNote を Markdown の §6 に製品ごとに 1 回', () => {
  it('前提: axios と Next.js の注記がある（advisory-product-policy.ts）', () => {
    expect(AXIOS_NOTE.length).toBeGreaterThan(0);
    expect(NEXT_NOTE.length).toBeGreaterThan(0);
    expect(AXIOS_NOTE).not.toBe(NEXT_NOTE);
  });

  it('陽性（候補が複数）: axios（2 つの版とも該当）と Next.js がどちらも該当 → §6 に axios の注記 1 回・Next.js の注記 1 回', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    expect(cveChecks(report).filter((c) => c.checkId.startsWith('SEC-CVE-AXIOS'))).toHaveLength(2);
    const sec6 = mdSection(generateMarkdownReport(report), 6);
    expect(countOf(sec6, AXIOS_NOTE)).toBe(1);
    expect(countOf(sec6, NEXT_NOTE)).toBe(1);
  });

  it('陽性: axios だけ該当 → axios の注記 1 回、Next.js の注記は出ない', async () => {
    const report = await inspect({ runtime: { axios: '1.6.0' } }, makeDb({ axios: AXIOS_KEV_RECS }));
    const md = generateMarkdownReport(report);
    expect(countOf(mdSection(md, 6), AXIOS_NOTE)).toBe(1);
    expect(countOf(md, NEXT_NOTE)).toBe(0);
  });

  it('陽性: Next.js だけ該当 → Next.js の注記 1 回、axios の注記は出ない', async () => {
    const report = await inspect({ runtime: { nextjs: '15.1.8' } }, makeDb({ nextjs: NEXT_RECS }));
    const md = generateMarkdownReport(report);
    expect(countOf(mdSection(md, 6), NEXT_NOTE)).toBe(1);
    expect(countOf(md, AXIOS_NOTE)).toBe(0);
  });

  it('陰性: axios・Next.js を検出しても該当が無い（版が範囲の外）→ どちらの注記も出ない', async () => {
    const report = await inspect(
      { runtime: { axios: '1.30.0', nextjs: '15.2.0', 'jquery-ui': '1.12.1' } },
      makeDb({ axios: AXIOS_KEV_RECS, nextjs: NEXT_RECS, 'jquery-ui': JQUI_RECS })
    );
    techOf(report, 'Axios');
    techOf(report, 'Next.js');
    expect(cveChecks(report).some((c) => c.checkId.startsWith('SEC-CVE-JQUERY UI'))).toBe(true);
    const md = generateMarkdownReport(report);
    expect(countOf(md, AXIOS_NOTE)).toBe(0);
    expect(countOf(md, NEXT_NOTE)).toBe(0);
  });

  it('陰性: 版不明の axios（URL に版が無い）→ 注記は出ない', async () => {
    const report = await inspect({ scripts: ['https://findings.example.test/js/axios.min.js'] }, makeDb({ axios: AXIOS_KEV_RECS }));
    techOf(report, 'Axios');
    expect(countOf(generateMarkdownReport(report), AXIOS_NOTE)).toBe(0);
  });

  it('陰性: axios・Next.js の無いページ（ほかの製品だけ該当）→ どちらの注記も出ない', async () => {
    const report = await inspect({ runtime: { 'jquery-ui': '1.12.1' } }, makeDb({ 'jquery-ui': JQUI_RECS }));
    const md = generateMarkdownReport(report);
    expect(countOf(md, AXIOS_NOTE)).toBe(0);
    expect(countOf(md, NEXT_NOTE)).toBe(0);
  });

  it('陰性: 保存済みのレポート（tests/fixtures の全体比較のもの）には注記が出ない', () => {
    const base = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'display-outputs', 'cve-mixed.report.json'), 'utf-8')
    ) as InspectionReport;
    const md = generateMarkdownReport(base);
    expect(countOf(md, AXIOS_NOTE)).toBe(0);
    expect(countOf(md, NEXT_NOTE)).toBe(0);
  });

  it('注記があっても、レポートの整合性チェッカーが通る', async () => {
    const report = await inspect(ALL_PAGE, ALL_DB());
    const md = generateMarkdownReport(report);
    const lint = lintReportPair(report, md, { includePending: true });
    expect(lint.violations).toEqual([]);
  });
});

// ===========================================================================
// 4. ポップアップ: 題名と要約が同じなら要約を出さない
// ===========================================================================

function advisory(id: string, title: string, summary: string): SecurityAdvisory {
  return {
    id,
    title,
    summary,
    severity: 'medium',
    affectedRange: '< 9.0.0',
    fixedVersion: '9.0.0',
    referenceUrls: [],
  } as SecurityAdvisory;
}

function techWith(advisories: SecurityAdvisory[]): DetectedTechnology {
  return {
    technology: 'jQuery',
    category: 'js-library',
    version: '1.12.4',
    confidence: 90,
    confidenceLevel: 'high',
    evidence: [],
    detectionMethod: 'direct',
    advisories,
    advisoryMatchStatus: 'Potentially Affected',
    offlineMatchStatus: 'Matched',
  } as unknown as DetectedTechnology;
}

/** 技術の詳細を DOM にして、ID ごとの advisory-card を返す */
function cardsOf(tech: DetectedTechnology): Map<string, Element> {
  const container = document.createElement('div');
  container.innerHTML = renderTechModalHtml(tech);
  const map = new Map<string, Element>();
  for (const card of Array.from(container.querySelectorAll('.advisory-card'))) {
    const id = card.querySelector('strong')?.textContent?.trim() ?? '';
    map.set(id, card);
  }
  return map;
}

/** カードの中で、文字が text（前後の空白を除く）と同じ div の数 */
const divsWithText = (card: Element, text: string): number =>
  Array.from(card.querySelectorAll('div')).filter((d) => (d.textContent ?? '').trim() === text.trim()).length;

describe('T05 ポップアップ: 前後の空白を除いて題名と要約が同じなら、要約を出さない', () => {
  it('陽性: 題名と要約が同じ → 題名だけ（その文の div は 1 つ）', () => {
    const cards = cardsOf(techWith([advisory('CVE-2099-75501', 'Same text here', 'Same text here')]));
    const card = cards.get('CVE-2099-75501')!;
    expect(card).toBeDefined();
    expect(divsWithText(card, 'Same text here')).toBe(1);
  });

  it('陽性: 前後の空白・改行だけが違う → 要約を出さない', () => {
    const cards = cardsOf(
      techWith([
        advisory('CVE-2099-75502', 'Padded text', '  Padded text \n'),
        advisory('CVE-2099-75503', ' Padded title ', 'Padded title'),
      ])
    );
    expect(divsWithText(cards.get('CVE-2099-75502')!, 'Padded text')).toBe(1);
    expect(divsWithText(cards.get('CVE-2099-75503')!, 'Padded title')).toBe(1);
  });

  it('陰性: 題名と要約が違う → 今までどおり両方を出す', () => {
    const cards = cardsOf(techWith([advisory('CVE-2099-75504', 'Short title', 'A longer summary that differs.')]));
    const card = cards.get('CVE-2099-75504')!;
    expect(divsWithText(card, 'Short title')).toBe(1);
    expect(divsWithText(card, 'A longer summary that differs.')).toBe(1);
  });

  it('陰性: 大文字と小文字だけが違う → 同じとみなさず、両方を出す', () => {
    const card = cardsOf(techWith([advisory('CVE-2099-75505', 'Case Text', 'case text')])).get('CVE-2099-75505')!;
    expect(divsWithText(card, 'Case Text')).toBe(1);
    expect(divsWithText(card, 'case text')).toBe(1);
  });

  it('候補が複数: 同じものと違うものが混ざる → 違うものだけ要約を出し、どのカードにも題名がある', () => {
    const cards = cardsOf(
      techWith([
        advisory('CVE-2099-75511', 'Dup one', 'Dup one'),
        advisory('CVE-2099-75512', 'Title two', 'Summary two'),
        advisory('CVE-2099-75513', 'Dup three', 'Dup three'),
      ])
    );
    expect(divsWithText(cards.get('CVE-2099-75511')!, 'Dup one')).toBe(1);
    expect(divsWithText(cards.get('CVE-2099-75512')!, 'Title two')).toBe(1);
    expect(divsWithText(cards.get('CVE-2099-75512')!, 'Summary two')).toBe(1);
    expect(divsWithText(cards.get('CVE-2099-75513')!, 'Dup three')).toBe(1);
  });

  it('「ほか n 件」の折りたたみの中のカードにも同じ決まりを使う（7 件、上位 5 件＋ほか 2 件）', () => {
    const advs = Array.from({ length: 7 }, (_, i) => advisory(`CVE-2099-7552${i}`, `Same ${i}`, i % 2 === 0 ? `Same ${i}` : `Other ${i}`));
    const container = document.createElement('div');
    container.innerHTML = renderTechModalHtml(techWith(advs));
    const more = Array.from(container.querySelectorAll('details.advisory-more .advisory-card'));
    expect(more).toHaveLength(2);
    for (const card of Array.from(container.querySelectorAll('.advisory-card'))) {
      const id = card.querySelector('strong')?.textContent?.trim() ?? '';
      const i = Number(id.slice(-1));
      expect(divsWithText(card, `Same ${i}`), id).toBe(1);
      expect(divsWithText(card, `Other ${i}`), id).toBe(i % 2 === 0 ? 0 : 1);
    }
  });

  it('エスケープ: 題名と要約が同じ悪意のある値でも、タグにならない（要約を出さないときも出すときも）', () => {
    const evil = '<img src=x onerror=alert(1)>';
    const container = document.createElement('div');
    container.innerHTML = renderTechModalHtml(
      techWith([advisory('CVE-2099-75531', evil, evil), advisory('CVE-2099-75532', 'Title', evil)])
    );
    expect(container.querySelectorAll('img')).toHaveLength(0);
    expect(container.querySelectorAll('script')).toHaveLength(0);
  });

  it('ダッシュボードの技術の詳細は変えない（もともと要約を出していない。題名は出る）', () => {
    const tech = techWith([advisory('CVE-2099-75541', 'Dash title', 'Dash title')]);
    const html = renderFullTechnologiesHtml([tech], undefined as unknown as InspectionReport['coverage'], []);
    expect(html).toContain('Dash title');
  });
});

// ===========================================================================
// 5. 保存済みの古いレポート（名前に ID が全部入っている）
// ===========================================================================

describe('T05 保存済みの古いレポート: 名前を書き換えない', () => {
  const base = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'display-outputs', 'cve-mixed.report.json'), 'utf-8')
  ) as InspectionReport;
  const LONG_IDS = Array.from({ length: 6 }, (_, i) => `CVE-2099-7560${i + 1}`);
  const LONG_NAME = `jQuery 既知脆弱性 (${LONG_IDS.join(', ')})`;
  const oldCheck: SecurityCheckResult = {
    checkId: 'SEC-CVE-JQUERY',
    category: 'library-security',
    name: LONG_NAME,
    status: 'fail',
    severity: 'medium',
    observed: 'バージョン 1.12.4 に該当する既知脆弱性 6 件 (重大度: MEDIUM)',
    description: '保存済みの説明です。',
    recommendation: '修正済みバージョン（v3.5.0 以上）への速やかなアップデートを推奨します。',
    referenceUrls: [],
    scope: base.url,
    findingId: 'find_t05_saved_report',
  };
  const oldReport = (): InspectionReport => ({ ...base, securityChecks: [{ ...oldCheck }] });

  it('Markdown: §5 と §13 に、保存済みの名前（ID 6 件）がそのまま出る', () => {
    const md = generateMarkdownReport(oldReport());
    expect(mdSection(md, 5)).toContain(LONG_NAME);
    expect(mdSection(md, 13)).toContain(`- **${LONG_NAME}**: `);
    expect(md).not.toMatch(/ほか 3 件\)/);
  });

  it('JSON・CSV: 保存済みの名前がそのまま出る', () => {
    const json = JSON.parse(exportReportToJson(oldReport())) as InspectionReport;
    expect(json.securityChecks.find((c) => c.checkId === 'SEC-CVE-JQUERY')?.name).toBe(LONG_NAME);
    expect(exportReportToCsv(oldReport())).toContain(LONG_NAME);
  });

  it('ポップアップ: 指摘の一覧の行に保存済みの名前がそのまま出て、詳細の描画も例外なく作れる', () => {
    const div = document.createElement('div');
    div.innerHTML = renderSecurityCheckRowHtml(oldReport().securityChecks[0]);
    expect(div.textContent).toContain(LONG_NAME);
    expect(() => renderSecurityModalHtml(oldReport().securityChecks[0])).not.toThrow();
  });

  it('履歴: 保存の形にしても名前を書き換えない', () => {
    const limited = enforceReportStorageLimits(oldReport());
    expect(limited.securityChecks.find((c) => c.checkId === 'SEC-CVE-JQUERY')?.name).toBe(LONG_NAME);
  });

  it('入力のレポートを書き換えない（表示と書き出しの後も名前は同じ）', () => {
    const r = oldReport();
    generateMarkdownReport(r);
    exportReportToJson(r);
    exportReportToCsv(r);
    expect(r.securityChecks[0].name).toBe(LONG_NAME);
  });
});
