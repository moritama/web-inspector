// @vitest-environment happy-dom
/**
 * T04（今回の版）: JS ライブラリの照合と表示（指示書 H5・H7・H8・§5.2〜§5.4・§6 T04）
 *
 * 設計メモ: docs/dev/v1.8.7/design/T04.md
 *
 * - 照合は合成の DB（固定 DB に、catalog.json のキーと aliases で合成の記録を足したもの）で行う。同梱 DB は読まない。
 *   記録の ID は架空（GHSA-t04…・CVE-2099-…）。
 * - 調査の全体は、合成のページを happy-dom に入れて content-script の extractDomSignals で集め、
 *   executeInspection（本物の検出エンジンと既定のルール）に通す。実行時の変数は fetchRuntimeVersions の戻り値で渡す。
 * - 版はどれも技術の版（拡張の版ではない）。
 *
 * 確かめること（受け入れ条件）
 *   1. §5.2 の表（CKEditor 4 の -lts）。CKEditor 以外の製品で、変更の前後の判定が同じ（version-matcher の判定のまま）
 *   2. axios: 状態（Needs Review）・指摘の重大度（low）・文面。ほかの製品の指摘の重大度は変わらない（陰性）
 *   3. 版不明の技術で「該当なし」「安全」と出ない。CVE の件数に入らない
 *   4. 照合した製品の数（収録件数）・出典（取得元）の表示が実際と合う
 *   5. 39 件該当の合成レポートで、上位 5 件＋「ほか 34 件」、512 KiB 以内（Next.js の注記を含む）
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { executeInspection } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import { AdvisoryDatabase, matchOfflineAdvisories, setTestAdvisoryDatabase } from '../src/detection/advisory';
import { satisfiesVersionRange } from '../src/security/version-matcher';
import { resolveTechAdvisoryDisplayInfo } from '../src/shared/advisory-display';
import { renderTechModalHtml, renderTechRowHtml } from '../src/popup/render';
import {
  renderFullTechnologiesHtml,
  renderLibrarySecurityTableHtml,
  renderOverviewLibrarySecHtml,
} from '../src/dashboard/render';
import { estimateJsonByteSize, MAX_SINGLE_REPORT_BYTES } from '../src/storage/history';
import type { DetectedTechnology, InspectionReport, SecurityCheckResult } from '../src/shared/types';
// @ts-expect-error scripts/advisories/build-db.mjs は型定義を持たない .mjs モジュール
import { stripRangeSuffix as stripRangeSuffixUntyped } from '../scripts/advisories/build-db.mjs';
import { buildDisplayOutputs } from './helpers/display-outputs';
import { REPO_ROOT } from './helpers/release-version';
import { FIXTURE_ADVISORY_DB } from './setup/advisory-db';

// ---------------------------------------------------------------------------
// catalog.json（製品のキーと aliases。照合の名前の対応は catalog のとおりに合成する）
// ---------------------------------------------------------------------------

interface CatalogProduct {
  aliases: string[];
  rangeVersionSuffix?: string;
}
const CATALOG = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'data', 'advisories', 'catalog.json'), 'utf-8')
) as { products: Record<string, CatalogProduct> };

/** §5.1 の表: 照合する 13 製品（catalog.json のキー → 技術の表示名） */
const MATCHED_PRODUCTS: ReadonlyArray<readonly [string, string]> = [
  ['nextjs', 'Next.js'],
  ['axios', 'Axios'],
  ['tinymce', 'TinyMCE'],
  ['ckeditor4', 'CKEditor 4'],
  ['datatables', 'DataTables'],
  ['chartjs', 'Chart.js'],
  ['jquery-ui', 'jQuery UI'],
  ['jquery-validation', 'jQuery Validation'],
  ['handlebars', 'Handlebars'],
  ['dompurify', 'DOMPurify'],
  ['underscore', 'Underscore.js'],
  ['select2', 'Select2'],
  ['swiper', 'Swiper'],
];

// ---------------------------------------------------------------------------
// 合成の DB
// ---------------------------------------------------------------------------

type Sev = 'critical' | 'high' | 'medium' | 'low';
const NO_SCORE_SOURCE = 'GHSA severity (no CVSS v3)';

interface Rec {
  id: string;
  range: string;
  severity: Sev;
  /** null は点数なし */
  cvss: number | null;
  kev?: boolean;
  fixed?: string;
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
    fixStatus: r.fixed ? 'fixed' : 'unknown',
    kev: Boolean(r.kev),
    advisoryUrl: r.id.startsWith('CVE-')
      ? `https://nvd.nist.gov/vuln/detail/${r.id}`
      : `https://github.com/advisories/${r.id}`,
    scoreSource: typeof r.cvss === 'number' ? 'nvd@nist.gov (Primary)' : NO_SCORE_SOURCE,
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

// ---------------------------------------------------------------------------
// 調査の全体（executeInspection）
// ---------------------------------------------------------------------------

const PAGE_URL = 'https://libs.example.test/';
const HOST = 'https://libs.example.test';
const CDN = 'https://cdn.example.test';

interface PageSpec {
  scripts?: string[];
  body?: string;
  runtime?: Record<string, string>;
}

const escapeAttr = (s: string): string => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;');

interface Inspected {
  report: InspectionReport;
  saved: InspectionReport | undefined;
}

async function inspect(spec: PageSpec, db: AdvisoryDatabase): Promise<Inspected> {
  const scripts = (spec.scripts ?? [])
    .map((s) => `<script type="text/plain" src="${escapeAttr(s)}"></script>`)
    .join('');
  document.documentElement.innerHTML = `<head><title>libs</title></head><body><main>${spec.body ?? ''}</main>${scripts}</body>`;
  const dom = extractDomSignals(PAGE_URL);
  const saveReport = vi.fn().mockResolvedValue(undefined);
  setTestAdvisoryDatabase(db);
  const report = await executeInspection({
    tab: { id: 4704, url: PAGE_URL },
    fetchDomSignals: async () => dom,
    fetchRuntimeVersions: async () => ({ versions: { ...(spec.runtime ?? {}) }, frameworkMarkers: [] }),
    getCachedHeaders: async () => ({ url: PAGE_URL, headers: {}, observed: true }),
    getInspectedCookies: async () => [],
    getAllFindingExceptions: async () => [],
    saveReport,
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
  });
  const saved = saveReport.mock.calls[0]?.[0] as InspectionReport | undefined;
  return { report, saved };
}

function techOf(report: InspectionReport, name: string): DetectedTechnology {
  const t = report.technologies.find((x) => x.technology === name);
  expect(t, `${name} が検出されません（${report.technologies.map((x) => x.technology).join(', ')}）`).toBeDefined();
  return t!;
}

/** その技術の既知の脆弱性の指摘（今の ID の付け方: SEC-CVE-<技術名の大文字>、2 つ目以降の版は -<版> が付く） */
function cveFindingsOf(report: InspectionReport, name: string): SecurityCheckResult[] {
  const base = `SEC-CVE-${name.toUpperCase()}`;
  return report.securityChecks.filter((c) => c.checkId === base || c.checkId.startsWith(`${base}-`));
}

const findingText = (c: SecurityCheckResult): string =>
  [c.name, c.observed, c.description, c.recommendation].join('\n');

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
// 1. §5.2 CKEditor 4 の -lts（H7）
// ===========================================================================

const LTS_SUFFIX = CATALOG.products.ckeditor4?.rangeVersionSuffix ?? '';

/** §5.2 の表（検出した版 / 元の範囲（GitHub のデータ） / 該当するか） */
const LTS_TABLE: ReadonlyArray<readonly [string, string, boolean]> = [
  ['4.16.0', '< 4.24.0-lts', true],
  ['4.24.0-lts', '< 4.24.0-lts', false],
  ['4.24.0-lts', '< 4.25.0', true],
  ['4.25.0-lts', '< 4.25.0', false],
];

const stripRangeSuffix = stripRangeSuffixUntyped as (range: string, suffix?: string) => string;

/** 元の範囲を、準備のコミットの build-db と同じ処理（stripRangeSuffix）で DB の範囲にする */
const dbRange = (original: string): string => stripRangeSuffix(original, LTS_SUFFIX);

function ckeditorDb(ranges: string[]): AdvisoryDatabase {
  return makeDb({
    ckeditor4: ranges.map((r, i) => ({
      id: `GHSA-t04c-${String(i + 1).padStart(4, '0')}-cccc`,
      range: dbRange(r),
      severity: 'medium' as const,
      cvss: 5.4,
      fixed: r.replace(/^.*<\s*/, ''),
    })),
  });
}

describe('T04 §5.2: CKEditor 4 の -lts（検出した版の末尾の -lts を正式版の印として比べる）', () => {
  it('前提: catalog.json の ckeditor4 に範囲の印（-lts）があり、DB の範囲からは除かれる（準備のコミット）', () => {
    expect(LTS_SUFFIX).toBe('-lts');
    expect(dbRange('< 4.24.0-lts')).toBe('< 4.24.0');
    expect(dbRange('< 4.25.0')).toBe('< 4.25.0');
  });

  it.each(LTS_TABLE)('§5.2 の表: 検出した版 %s と元の範囲「%s」→ 該当 %s', (ver, range, want) => {
    const r = matchOfflineAdvisories('CKEditor 4', ver, ckeditorDb([range]));
    expect(r.advisories.length > 0, `${ver} / ${range}`).toBe(want);
    expect(r.matchStatus).toBe(want ? 'Potentially Affected' : 'Not Affected');
    // 画面に出す版は元のまま（-lts を残す）
    expect(r.version).toBe(ver);
  });

  it('候補が複数: §5.2 の範囲がすべて同じ製品にあるとき、版ごとに該当する範囲だけが当たる', () => {
    const ranges = Array.from(new Set(LTS_TABLE.map(([, r]) => r)));
    const db = ckeditorDb(ranges);
    const idOf = (range: string): string => `GHSA-t04c-${String(ranges.indexOf(range) + 1).padStart(4, '0')}-cccc`;
    for (const ver of Array.from(new Set(LTS_TABLE.map(([v]) => v)))) {
      const got = new Set(matchOfflineAdvisories('CKEditor 4', ver, db).advisories.map((a) => a.id));
      for (const range of ranges) {
        const want = satisfiesVersionRange(ver.replace(/-lts$/, ''), dbRange(range));
        expect(got.has(idOf(range)), `${ver} / ${range}`).toBe(want);
      }
    }
    // 表の行の結果そのもの（上の式の確かめ）
    const at = (ver: string) => new Set(matchOfflineAdvisories('CKEditor 4', ver, db).advisories.map((a) => a.id));
    expect(at('4.24.0-lts').has(idOf('< 4.24.0-lts'))).toBe(false);
    expect(at('4.24.0-lts').has(idOf('< 4.25.0'))).toBe(true);
    expect(at('4.25.0-lts').size).toBe(0);
    expect(at('4.16.0').size).toBe(2);
  });

  it('修正版の表示は DB の値（-lts 付き）のまま、影響範囲は DB の範囲のまま', () => {
    const r = matchOfflineAdvisories('CKEditor 4', '4.16.0', ckeditorDb(['< 4.24.0-lts']));
    expect(r.advisories).toHaveLength(1);
    expect(r.advisories[0].fixedVersion).toBe('4.24.0-lts');
    expect(r.advisories[0].affectedRange).toBe('< 4.24.0');
  });

  it('調査の全体: 公式 CDN の 4.25.1-lts は「< 4.25.1」（元は < 4.25.1-lts）に当たらず、「< 4.26.0」に当たる。表示の版は 4.25.1-lts のまま', async () => {
    const { report } = await inspect(
      { scripts: ['https://cdn.ckeditor.com/4.25.1-lts/standard/ckeditor.js'] },
      ckeditorDb(['< 4.25.1-lts', '>= 4.0.0, < 4.26.0'])
    );
    const ck = techOf(report, 'CKEditor 4');
    expect(ck.version).toBe('4.25.1-lts');
    const ids = (ck.advisories ?? []).map((a) => a.id);
    expect(ids).toEqual(['GHSA-t04c-0002-cccc']);
    expect(renderTechRowHtml(ck)).toContain('4.25.1-lts');
    expect(renderTechModalHtml(ck)).toContain('4.25.1-lts');
  });
});

describe('T04 §5.2・H7: CKEditor 以外の製品は、変更の前後で判定が同じ（陰性）', () => {
  it('§5.2 の表の最後の行: Next.js の 16.6.0-canary.24 は「>= 16.0.0, < 16.5.3」に該当しない（変わらない）', () => {
    const db = makeDb({ nextjs: [{ id: 'GHSA-t04x-0001-xxxx', range: '>= 16.0.0, < 16.5.3', severity: 'high', cvss: 7.5 }] });
    const r = matchOfflineAdvisories('Next.js', '16.6.0-canary.24', db);
    expect(r.advisories).toEqual([]);
    expect(r.matchStatus).toBe('Not Affected');
    expect(r.version).toBe('16.6.0-canary.24');
  });

  it('version-matcher の判定は変えない（§5.2 で確かめた今の動き。-lts はプレリリースとして扱う）', () => {
    // CKEditor 4 の誤りの元になった判定。version-matcher の側では直さない（直すのは照合の関数の中で CKEditor 4 だけ）
    expect(satisfiesVersionRange('4.25.0-lts', '< 4.25.0')).toBe(true);
    expect(satisfiesVersionRange('4.24.0-lts', '< 4.25.0')).toBe(true);
    expect(satisfiesVersionRange('16.6.0-canary.24', '>= 16.0.0, < 16.5.3')).toBe(false);
    expect(satisfiesVersionRange('3.5.0-lts', '< 3.5.0')).toBe(true);
  });

  /** プレリリースの付いた版と範囲の組（CKEditor 4 では結果が変わる形を含む） */
  const VERSIONS = ['4.25.0-lts', '4.24.0-lts', '3.5.0-lts', '16.6.0-canary.24', '1.0.0-beta.1', '2.1.0', '4.16.0'];
  const RANGES = ['< 4.25.0', '< 4.24.0', '< 3.5.0', '>= 16.0.0, < 16.5.3', '< 1.0.0', '>= 1.0.0-beta.0, < 1.0.0', '>= 2.0.0, < 2.1.1', '< 4.24.0-lts'];
  const OTHER_PRODUCTS = MATCHED_PRODUCTS.filter(([key]) => key !== 'ckeditor4');

  it.each(OTHER_PRODUCTS)('%s（%s）: 該当する記録は、version-matcher の判定（satisfiesVersionRange）とちょうど同じ', (key, name) => {
    const recs: Rec[] = RANGES.map((range, i) => ({
      id: `GHSA-t04o-${String(i + 1).padStart(4, '0')}-oooo`,
      range,
      severity: 'medium',
      cvss: 5.4,
    }));
    const db = makeDb({ [key]: recs });
    for (const ver of VERSIONS) {
      const got = matchOfflineAdvisories(name, ver, db).advisories.map((a) => a.id).sort();
      const want = recs.filter((r) => satisfiesVersionRange(ver, r.range)).map((r) => r.id).sort();
      expect(got, `${name} ${ver}`).toEqual(want);
    }
  });

  it('jQuery（固定 DB の製品）でも、-lts の付いた版はプレリリースのまま比べる（CKEditor 4 の扱いを広げない）', () => {
    const db = makeDb({});
    const libs = db.libraries as unknown as Record<string, { aliases: string[]; versions: Array<Record<string, unknown>>; eol: unknown[] }>;
    libs.jquery = { ...libs.jquery, versions: [toEntry({ id: 'GHSA-t04j-0001-jjjj', range: '< 3.5.0', severity: 'medium', cvss: 6.1 })] };
    expect(matchOfflineAdvisories('jQuery', '3.5.0-lts', db).advisories.map((a) => a.id)).toEqual(['GHSA-t04j-0001-jjjj']);
  });
});

// ===========================================================================
// 2. axios（H8・§5.3）とほかの製品の陰性
// ===========================================================================

const AX_HIGH: Rec = { id: 'CVE-2099-74001', range: '>= 1.0.0, < 1.20.0', severity: 'high', cvss: 8.1, fixed: '1.20.0' };
const AX_UNSCORED_CRITICAL: Rec = { id: 'GHSA-t04a-0002-aaaa', range: '>= 1.0.0, < 1.20.0', severity: 'critical', cvss: null, fixed: '1.20.0' };
const AX_OLD: Rec = { id: 'CVE-2099-74003', range: '< 0.21.2', severity: 'medium', cvss: 5.9, fixed: '0.21.2' };
const AX_KEV: Rec = { id: 'CVE-2099-74004', range: '>= 1.0.0, < 1.20.0', severity: 'critical', cvss: 9.8, fixed: '1.20.0', kev: true };

const axiosDb = (recs: Rec[] = [AX_HIGH, AX_UNSCORED_CRITICAL, AX_OLD]): AdvisoryDatabase => makeDb({ axios: recs });

/** axios の注記（§5.3 の趣旨: Node.js で動くときだけ影響するものを含む・ブラウザでの影響は記録ごとに確かめる） */
const expectAxiosNote = (text: string): void => {
  expect(text).toMatch(/Node\.js/);
  expect(text).toMatch(/ブラウザ/);
};

describe('T04 §5.3 axios: 照合の状態は Needs Review、文面は「要確認 n 件」', () => {
  it('陽性: 該当が 2 件のとき、matchStatus は Needs Review で、advisories に内訳が入り、文面は「要確認 2 件」', () => {
    const r = matchOfflineAdvisories('Axios', '1.6.0', axiosDb());
    expect(r.matchStatus).toBe('Needs Review');
    expect(r.advisories.map((a) => a.id).sort()).toEqual([AX_HIGH.id, AX_UNSCORED_CRITICAL.id].sort());
    expect(r.advisoryStatusLabel).toMatch(/要確認\s*2\s*件/);
    expect(r.advisoryStatusLabel ?? '').not.toMatch(/既知脆弱性あり|該当なし|安全/);
  });

  it('内訳の各記録の重大度と CVSS は元のまま（書き換えない。点数の無い記録は null のまま）', () => {
    const r = matchOfflineAdvisories('Axios', '1.6.0', axiosDb());
    const high = r.advisories.find((a) => a.id === AX_HIGH.id)!;
    const crit = r.advisories.find((a) => a.id === AX_UNSCORED_CRITICAL.id)!;
    expect(high.severity).toBe('high');
    expect(high.cvssScore).toBe(8.1);
    expect(crit.severity).toBe('critical');
    expect(crit.cvssScore).toBeNull();
    expect(r.maxCvss).toBe(8.1);
  });

  it('陰性: 該当が 0 件の版は、今までどおり Not Affected（要確認にしない）', () => {
    const r = matchOfflineAdvisories('Axios', '1.30.0', axiosDb());
    expect(r.advisories).toEqual([]);
    expect(r.matchStatus).toBe('Not Affected');
  });

  it('陰性: 版不明は今までどおり（照合しない。advisories は空）', () => {
    const r = matchOfflineAdvisories('Axios', null, axiosDb());
    expect(r.advisories).toEqual([]);
    expect(r.matchStatus).toBe('Needs Review');
    // 「要確認 n 件」（該当の件数）は、該当があるときだけの文面。版不明は今の「要確認（バージョン未特定・…）」のまま
    expect(r.advisoryStatusLabel ?? '').not.toMatch(/要確認\s*\d+\s*件/);
  });

  it('陰性（ほかの製品）: jQuery UI は今までどおり Potentially Affected・「既知脆弱性あり」', () => {
    const db = makeDb({ 'jquery-ui': [{ id: 'CVE-2099-74101', range: '< 1.13.0', severity: 'medium', cvss: 6.1, fixed: '1.13.0' }] });
    const r = matchOfflineAdvisories('jQuery UI', '1.12.1', db);
    expect(r.matchStatus).toBe('Potentially Affected');
    expect(r.advisoryStatusLabel).toMatch(/既知脆弱性あり/);
  });
});

describe('T04 §5.3 axios: 指摘は 1 つの版につき 1 件、warning / low', () => {
  it('陽性: 変数 1.6.0 で、Axios の指摘が 1 件、status は warning、重大度は low、文面に Node.js の注記と「要確認」がある', async () => {
    const { report } = await inspect({ runtime: { axios: '1.6.0' } }, axiosDb());
    const tech = techOf(report, 'Axios');
    expect(tech.advisoryMatchStatus).toBe('Needs Review');
    const fs1 = cveFindingsOf(report, 'Axios');
    expect(fs1).toHaveLength(1);
    expect(fs1[0].status).toBe('warning');
    expect(fs1[0].severity).toBe('low');
    expectAxiosNote(fs1[0].description);
    expect(findingText(fs1[0])).toMatch(/要確認|Needs Review/);
  });

  it('陽性: 内訳に critical や high があっても、指摘の重大度は low のまま', async () => {
    const { report } = await inspect({ runtime: { axios: '1.6.0' } }, axiosDb([AX_UNSCORED_CRITICAL, AX_HIGH]));
    const f = cveFindingsOf(report, 'Axios');
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe('low');
    // 内訳の重大度は元のまま
    const advs = techOf(report, 'Axios').advisories ?? [];
    expect(advs.find((a) => a.id === AX_UNSCORED_CRITICAL.id)?.severity).toBe('critical');
    expect(advs.find((a) => a.id === AX_HIGH.id)?.severity).toBe('high');
  });

  it('陽性: KEV に載った記録があっても low のまま。KEV の印は出す（指摘の文面とポップアップ）', async () => {
    const { report } = await inspect({ runtime: { axios: '1.6.0' } }, axiosDb([AX_KEV, AX_HIGH]));
    const f = cveFindingsOf(report, 'Axios');
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe('low');
    expect(f[0].status).toBe('warning');
    expect(findingText(f[0])).toMatch(/KEV/);
    const tech = techOf(report, 'Axios');
    expect(tech.advisories?.find((a) => a.id === AX_KEV.id)?.kev).toBe(true);
    expect(renderTechModalHtml(tech)).toContain('悪用確認済み（CISA KEV）');
  });

  it('候補が複数: 変数 1.6.0 と URL の 0.21.1 がどちらも該当するとき、指摘は版ごとに 1 件ずつ（計 2 件）で、どちらも warning / low', async () => {
    const { report } = await inspect(
      { runtime: { axios: '1.6.0' }, scripts: [`${CDN}/npm/axios@0.21.1/dist/axios.min.js`] },
      axiosDb()
    );
    const tech = techOf(report, 'Axios');
    expect(new Set((tech.instances ?? []).map((i) => i.version))).toEqual(new Set(['0.21.1', '1.6.0']));
    const f = cveFindingsOf(report, 'Axios');
    expect(f).toHaveLength(2);
    for (const c of f) {
      expect(c.status, c.checkId).toBe('warning');
      expect(c.severity, c.checkId).toBe('low');
      expectAxiosNote(c.description);
    }
    expect(new Set(f.map((c) => c.findingId)).size).toBe(2);
  });

  it('候補が複数: 該当しない古い版（URL の 0.27.2）と該当する版（変数 1.6.0）が同じページにあるとき、指摘は 1 件で、技術の状態は Needs Review', async () => {
    const { report } = await inspect(
      { runtime: { axios: '1.6.0' }, scripts: [`${CDN}/npm/axios@0.27.2/dist/axios.min.js`] },
      axiosDb()
    );
    const tech = techOf(report, 'Axios');
    expect(new Set((tech.instances ?? []).map((i) => i.version))).toEqual(new Set(['0.27.2', '1.6.0']));
    expect(cveFindingsOf(report, 'Axios')).toHaveLength(1);
    expect(tech.advisoryMatchStatus).toBe('Needs Review');
    const label = resolveTechAdvisoryDisplayInfo(tech).statusLabel;
    expect(label).toMatch(/要確認/);
    expect(label).not.toMatch(/該当なし|安全/);
  });

  it('陰性: 該当の無い版（1.30.0）では Axios の指摘を出さない', async () => {
    const { report } = await inspect({ runtime: { axios: '1.30.0' } }, axiosDb());
    expect(techOf(report, 'Axios').advisoryMatchStatus).toBe('Not Affected');
    expect(cveFindingsOf(report, 'Axios')).toHaveLength(0);
  });
});

describe('T04 §5.3 axios の表示: 「要確認 n 件」、内訳の重大度と CVSS は元のまま', () => {
  it('ポップアップの詳細・表示用の文面（Markdown・CSV・JSON が使う）が「要確認 2 件」で、「既知脆弱性あり」と出ない', async () => {
    const { report } = await inspect({ runtime: { axios: '1.6.0' } }, axiosDb());
    const tech = techOf(report, 'Axios');
    const label = resolveTechAdvisoryDisplayInfo(tech).statusLabel;
    expect(label).toMatch(/要確認\s*2\s*件/);
    expect(label).not.toMatch(/既知脆弱性あり/);
    const modal = renderTechModalHtml(tech);
    expect(modal).toMatch(/要確認\s*2\s*件/);
    expect(modal).not.toMatch(/既知脆弱性あり/);
    // 内訳: 重大度と CVSS は元のまま（点数の無い記録は「CVSS なし（重大度 緊急）」、ある記録は CVSS 8.1）
    expect(modal).toContain(AX_HIGH.id);
    expect(modal).toContain(AX_UNSCORED_CRITICAL.id);
    expect(modal).toContain('CVSS 8.1');
    expect(modal).toContain('CVSS なし（重大度 緊急）');
    const md = buildDisplayOutputs(report).md;
    expect(md).toMatch(/要確認\s*2\s*件/);
  });

  it('ポップアップの一覧の行とダッシュボードの概要: Axios は「要確認 3 件」で、CVE のバッジと CVSS を出さない', async () => {
    const { report } = await inspect({ runtime: { axios: '1.6.0' } }, axiosDb([AX_HIGH, AX_UNSCORED_CRITICAL, AX_KEV]));
    const tech = techOf(report, 'Axios');
    for (const html of [renderTechRowHtml(tech), renderOverviewLibrarySecHtml([tech])]) {
      expect(html).toContain('要確認 3 件');
      expect(html).toContain('badge-medium');
      expect(html).toContain('悪用確認済み（CISA KEV）');
      expect(html).not.toMatch(/badge-cve|CVE\s*\d+\s*件|CVSS/);
    }
  });

  it('陰性: jQuery UI の一覧の行とダッシュボードの概要は、今までどおり CVE のバッジ', async () => {
    const db = makeDb({ 'jquery-ui': [{ id: 'CVE-2099-74601', range: '< 1.13.0', severity: 'high', cvss: 7.1 }] });
    const { report } = await inspect({ runtime: { 'jquery-ui': '1.12.1' } }, db);
    const tech = techOf(report, 'jQuery UI');
    expect(renderTechRowHtml(tech)).toMatch(/badge-cve">CVE CVSS/);
    const overview = renderOverviewLibrarySecHtml([tech]);
    expect(overview).toContain('CVE 1件');
    expect(overview).toContain('badge-cve');
    expect(overview).not.toContain('要確認 1 件');
  });

  it('ダッシュボード（ライブラリのセキュリティの表）: Axios の行に「要確認」が出て、「該当なし」「安全」と出ない', async () => {
    const { report } = await inspect({ runtime: { axios: '1.6.0' } }, axiosDb());
    const html = renderLibrarySecurityTableHtml([techOf(report, 'Axios')]);
    expect(html).toMatch(/要確認/);
    expect(html).not.toMatch(/該当なし|安全/);
  });
});

describe('T04 §5.3・K3: ほかの製品の指摘の重大度は変わらない（陰性）', () => {
  const JQUI_HIGH: Rec = { id: 'CVE-2099-74201', range: '< 1.13.0', severity: 'high', cvss: 7.1, fixed: '1.13.0' };
  const JQUI_MEDIUM: Rec = { id: 'CVE-2099-74202', range: '< 1.13.0', severity: 'medium', cvss: 6.1, fixed: '1.13.0' };
  const JQUI_KEV: Rec = { id: 'CVE-2099-74203', range: '< 1.13.0', severity: 'medium', cvss: 6.1, fixed: '1.13.0', kev: true };

  it('jQuery UI 1.12.1（変数）: 指摘は fail、重大度は記録の最大（high）。axios の注記は付かない', async () => {
    const { report } = await inspect({ runtime: { 'jquery-ui': '1.12.1' } }, makeDb({ 'jquery-ui': [JQUI_HIGH, JQUI_MEDIUM] }));
    expect(techOf(report, 'jQuery UI').advisoryMatchStatus).toBe('Potentially Affected');
    const f = cveFindingsOf(report, 'jQuery UI');
    expect(f).toHaveLength(1);
    expect(f[0].status).toBe('fail');
    expect(f[0].severity).toBe('high');
    expect(f[0].description).not.toMatch(/Node\.js/);
  });

  it('jQuery UI: KEV の記録があれば、今までどおり critical', async () => {
    const { report } = await inspect({ runtime: { 'jquery-ui': '1.12.1' } }, makeDb({ 'jquery-ui': [JQUI_KEV] }));
    const f = cveFindingsOf(report, 'jQuery UI');
    expect(f).toHaveLength(1);
    expect(f[0].severity).toBe('critical');
  });

  it('候補が複数: Axios と jQuery UI が同じページにあるとき、Axios だけが low、jQuery UI は high のまま', async () => {
    const db = makeDb({ axios: [AX_HIGH], 'jquery-ui': [JQUI_HIGH] });
    const { report } = await inspect({ runtime: { axios: '1.6.0', 'jquery-ui': '1.12.1' } }, db);
    const ax = cveFindingsOf(report, 'Axios');
    const ui = cveFindingsOf(report, 'jQuery UI');
    expect(ax).toHaveLength(1);
    expect(ui).toHaveLength(1);
    expect(ax[0].severity).toBe('low');
    expect(ax[0].status).toBe('warning');
    expect(ui[0].severity).toBe('high');
    expect(ui[0].status).toBe('fail');
  });

  it.each(MATCHED_PRODUCTS.filter(([k]) => k !== 'axios'))('%s（%s）: 該当があれば Potentially Affected（要確認にするのは axios だけ）', (key, name) => {
    const db = makeDb({ [key]: [{ id: 'CVE-2099-74301', range: '< 99.0.0', severity: 'high', cvss: 7.5 }] });
    const r = matchOfflineAdvisories(name, '2.1.0', db);
    expect(r.advisories).toHaveLength(1);
    expect(r.matchStatus).toBe('Potentially Affected');
  });
});

// ===========================================================================
// 3. 版不明（H5）: 「該当なし」「安全」と出ない。CVE の件数に入らない
// ===========================================================================

/** 版の分からない形の手がかり（T03 の /js-libraries-unknown と同じ形。ホストは example.test） */
const UNKNOWN_SPECS: ReadonlyArray<readonly [string, PageSpec]> = [
  ['Next.js', { scripts: [`${HOST}/_next/static/chunks/main-0123abcd4567ef89.js`] }],
  ['Axios', { scripts: [`${HOST}/js/axios.min.js`] }],
  ['TinyMCE', { scripts: [`${HOST}/js/tinymce/tinymce.min.js`] }],
  ['CKEditor 4', { body: '<div id="cke_editor1" class="cke_1 cke cke_reset cke_chrome cke_editor_editor1 cke_ltr"></div>' }],
  ['DataTables', { scripts: [`${HOST}/js/jquery.dataTables.min.js`] }],
  ['Chart.js', { scripts: [`${HOST}/js/chart.umd.min.js`] }],
  ['jQuery UI', { scripts: [`${HOST}/js/jquery-ui.min.js`] }],
  ['jQuery Validation', { scripts: [`${HOST}/js/jquery.validate.min.js`] }],
  ['Handlebars', { scripts: [`${HOST}/js/handlebars.min.js`] }],
  ['DOMPurify', { scripts: [`${HOST}/js/purify.min.js`] }],
  ['Underscore.js', { scripts: [`${HOST}/js/underscore-min.js`] }],
  ['Select2', { scripts: [`${HOST}/theme/js/select2.min.js?ver=6.8.1`] }],
  ['Swiper', { scripts: [`${CDN}/npm/swiper@11/swiper-bundle.min.js`] }],
];

/** 13 製品すべてに、どの版にも当たる記録（版が取れていれば必ず該当する） */
const allProductsDb = (): AdvisoryDatabase =>
  makeDb(
    Object.fromEntries(
      MATCHED_PRODUCTS.map(([key], i) => [
        key,
        [{ id: `CVE-2099-75${String(i).padStart(3, '0')}`, range: '>= 0.0.0', severity: 'high' as const, cvss: 7.5 }],
      ])
    )
  );

const FORBIDDEN_FOR_UNKNOWN = /該当なし|安全/;

/** その技術に関する出力（ポップアップの行と詳細、ダッシュボードの 2 つの表、表示用の文面、Markdown・CSV の該当行、JSON の技術） */
function outputsForTech(report: InspectionReport, tech: DetectedTechnology): Record<string, string> {
  const outs = buildDisplayOutputs({ ...report, technologies: [tech] });
  const linesWith = (text: string): string =>
    text
      .split('\n')
      .filter((l) => l.includes(tech.technology))
      .join('\n');
  const json = JSON.parse(outs.json) as InspectionReport;
  const jsonTech = json.technologies.find((t) => t.technology === tech.technology);
  return {
    popupRow: renderTechRowHtml(tech),
    popupModal: renderTechModalHtml(tech),
    dashboardLibraryTable: renderLibrarySecurityTableHtml([tech]),
    dashboardTechnologies: renderFullTechnologiesHtml([tech], report.coverage, []),
    statusLabel: resolveTechAdvisoryDisplayInfo(tech).statusLabel,
    markdown: linesWith(outs.md),
    csv: linesWith(outs.csv),
    json: JSON.stringify({ advisoryMatchStatus: jsonTech?.advisoryMatchStatus, advisoryStatusLabel: jsonTech?.advisoryStatusLabel }),
  };
}

describe('T04 H5: 版が取れないときは照合しない。「該当なし」「安全」と出ない。CVE の件数に入らない', () => {
  it.each(UNKNOWN_SPECS)('%s（版不明）: 照合しない（advisories は空）、Not Affected にしない、指摘を出さない', async (name, spec) => {
    const { report } = await inspect(spec, allProductsDb());
    const tech = techOf(report, name);
    expect(tech.version ?? null).toBeNull();
    expect(tech.advisories ?? []).toEqual([]);
    expect(tech.advisoryMatchStatus).not.toBe('Not Affected');
    expect(cveFindingsOf(report, name)).toHaveLength(0);
    expect(report.summary.librarySecurity?.vulnerableLibraryCount ?? 0).toBe(0);
  });

  it.each(UNKNOWN_SPECS)('%s（版不明）: 画面と出力に「該当なし」「安全」と出ない。CVE のバッジが出ない', async (name, spec) => {
    const { report } = await inspect(spec, allProductsDb());
    const tech = techOf(report, name);
    for (const [where, text] of Object.entries(outputsForTech(report, tech))) {
      expect(text, `${name} の ${where}`).not.toMatch(FORBIDDEN_FOR_UNKNOWN);
    }
    expect(renderTechRowHtml(tech)).not.toMatch(/badge-cve|CVE\s*\d+\s*件|CVSS/);
  });

  it('候補が複数: 13 製品の版不明の手がかりが同じページにあるとき、どれも照合せず、CVE の件数は 0', async () => {
    const spec: PageSpec = {
      scripts: UNKNOWN_SPECS.flatMap(([, s]) => s.scripts ?? []),
      body: UNKNOWN_SPECS.map(([, s]) => s.body ?? '').join(''),
    };
    const { report } = await inspect(spec, allProductsDb());
    for (const [name] of UNKNOWN_SPECS) {
      const tech = techOf(report, name);
      expect(tech.advisories ?? [], name).toEqual([]);
      expect(tech.advisoryMatchStatus, name).not.toBe('Not Affected');
      expect(cveFindingsOf(report, name), name).toHaveLength(0);
      expect(resolveTechAdvisoryDisplayInfo(tech).statusLabel, name).not.toMatch(FORBIDDEN_FOR_UNKNOWN);
    }
    expect(report.summary.librarySecurity?.vulnerableLibraryCount ?? 0).toBe(0);
    expect(report.securityChecks.filter((c) => c.checkId.startsWith('SEC-CVE-'))).toEqual([]);
  });

  it('対照（陽性）: 同じ DB で版が取れれば該当し、CVE の件数に入る（上の陰性が DB の作り方のせいでないことの確かめ）', async () => {
    const { report } = await inspect({ runtime: { 'jquery-ui': '1.12.1' } }, allProductsDb());
    expect(techOf(report, 'jQuery UI').advisories?.length).toBe(1);
    expect(report.summary.librarySecurity?.vulnerableLibraryCount).toBe(1);
  });
});

// ===========================================================================
// 4. 照合した製品の数（収録件数）・出典（取得元）の表示が実際と合う
// ===========================================================================

describe('T04: 照合した製品の数・出典の表示が実際と合う', () => {
  /** 製品ごとに件数を変えた DB（i 番目の製品は i + 1 件。どの記録も版 2.1.0 には当たらない） */
  const countsDb = (): AdvisoryDatabase =>
    makeDb(
      Object.fromEntries(
        MATCHED_PRODUCTS.map(([key], i) => [
          key,
          Array.from({ length: i + 1 }, (_, j) => ({
            id: `GHSA-t04k-${String(i).padStart(2, '0')}${String(j).padStart(2, '0')}-kkkk`,
            range: '< 0.0.1',
            severity: 'medium' as const,
            cvss: 5.0 + j / 10,
          })),
        ])
      )
    );

  it.each(MATCHED_PRODUCTS.map(([k, n], i) => [k, n, i + 1] as const))(
    '%s（%s）: 収録件数は DB のその製品の件数（%i 件）、取得元は OSV',
    (_key, name, count) => {
      const r = matchOfflineAdvisories(name, '2.1.0', countsDb());
      expect(r.productAdvisoryCount).toBe(count);
      expect(r.productSources).toEqual(['OSV']);
      expect(r.matchStatus).toBe('Not Affected');
    }
  );

  it.each(MATCHED_PRODUCTS.map(([k, n], i) => [k, n, i + 1] as const))(
    '%s（%s）: 版不明のときも、収録件数（%i 件）と取得元の表示が DB と合う',
    (_key, name, count) => {
      const r = matchOfflineAdvisories(name, null, countsDb());
      expect(r.productAdvisoryCount).toBe(count);
      expect(r.productSources).toEqual(['OSV']);
      expect(r.advisoryStatusLabel).toContain(`収録 ${count} 件`);
      expect(r.advisoryStatusLabel).toContain('OSV');
    }
  );

  it('ポップアップの詳細: 該当のある Axios（要確認）と jQuery UI のどちらも、収録件数と取得元が DB と合う', async () => {
    const db = makeDb({
      axios: [AX_HIGH, AX_UNSCORED_CRITICAL, AX_OLD],
      'jquery-ui': [
        { id: 'CVE-2099-74401', range: '< 1.13.0', severity: 'medium', cvss: 6.1 },
        { id: 'CVE-2099-74402', range: '< 1.10.0', severity: 'medium', cvss: 6.1 },
      ],
    });
    const { report } = await inspect({ runtime: { axios: '1.6.0', 'jquery-ui': '1.12.1' } }, db);
    const ax = techOf(report, 'Axios');
    const ui = techOf(report, 'jQuery UI');
    expect(ax.productAdvisoryCount).toBe(3);
    expect(ui.productAdvisoryCount).toBe(2);
    expect(renderTechModalHtml(ax)).toMatch(/収録 3 件・取得元: OSV/);
    expect(renderTechModalHtml(ui)).toMatch(/収録 2 件・取得元: OSV/);
  });

  it('陰性: 照合しない技術（CKEditor 5・jQuery Migrate・CKEditor）は、13 製品が DB にあっても収録 0 件で照合しない', () => {
    const db = countsDb();
    for (const name of ['CKEditor 5', 'jQuery Migrate', 'CKEditor']) {
      const r = matchOfflineAdvisories(name, '4.16.0', db);
      expect(r.productAdvisoryCount, name).toBe(0);
      expect(r.advisories, name).toEqual([]);
      expect(r.matchStatus, name).toBe('No Data');
    }
  });
});

// ===========================================================================
// 5. Next.js（§5.4）: 注記、39 件該当で上位 5 件＋「ほか 34 件」、512 KiB 以内
// ===========================================================================

const NEXT_VERSION = '15.1.8';
const NEXT_TOTAL = 39;
const NEXT_TOP = 5;
const LONG_SUMMARY = 'A fictional advisory summary used to estimate the stored report size. '.repeat(22); // 約 1,500 文字
const LONG_TITLE = 'Fictional Next.js issue in a server feature with a long descriptive title for size estimation '.repeat(2);

/** 39 件。先頭 5 件は KEV なしの critical（点数 9.9〜9.5）で、並べ替えの上位 5 件になる。残りは medium / low（点数ありとなし） */
function nextRecords(): Rec[] {
  return Array.from({ length: NEXT_TOTAL }, (_, i) => {
    const id = `GHSA-t04n-${String(i + 1).padStart(4, '0')}-nnnn`;
    const base = { id, range: '>= 15.0.0, < 15.1.9', fixed: '15.1.9', title: `${LONG_TITLE}${i + 1}`, summary: LONG_SUMMARY };
    if (i < NEXT_TOP) return { ...base, severity: 'critical' as const, cvss: Number((9.9 - i / 10).toFixed(1)) };
    if (i % 3 === 0) return { ...base, severity: 'low' as const, cvss: null };
    if (i % 3 === 1) return { ...base, severity: 'medium' as const, cvss: 5.3 };
    return { ...base, severity: 'medium' as const, cvss: null };
  });
}

/** Next.js の注記（§5.4 の趣旨: 使っている機能や設定、ホスティング側の対策によっては影響しないものがある） */
const expectNextNote = (text: string): void => {
  expect(text).toMatch(/設定/);
  expect(text).toMatch(/ホスティング/);
  expect(text).toMatch(/影響しない/);
};

describe('T04 §5.4 Next.js: 通常の照合と、指摘の注記', () => {
  it('陽性: 該当があれば Potentially Affected、指摘は fail で重大度は記録の最大、description に注記がある', async () => {
    const { report } = await inspect({ runtime: { nextjs: NEXT_VERSION } }, makeDb({ nextjs: nextRecords() }));
    const next = techOf(report, 'Next.js');
    expect(next.advisoryMatchStatus).toBe('Potentially Affected');
    const f = cveFindingsOf(report, 'Next.js');
    expect(f).toHaveLength(1);
    expect(f[0].status).toBe('fail');
    expect(f[0].severity).toBe('critical');
    expectNextNote(f[0].description);
    expect(f[0].description).not.toMatch(/Node\.js で動くときだけ/);
  });

  it('陰性: ほかの製品（jQuery UI）と Axios の指摘には Next.js の注記が付かない', async () => {
    const db = makeDb({ axios: [AX_HIGH], 'jquery-ui': [{ id: 'CVE-2099-74501', range: '< 1.13.0', severity: 'high', cvss: 7.1 }] });
    const { report } = await inspect({ runtime: { axios: '1.6.0', 'jquery-ui': '1.12.1' } }, db);
    for (const name of ['Axios', 'jQuery UI']) {
      const f = cveFindingsOf(report, name);
      expect(f, name).toHaveLength(1);
      expect(f[0].description, name).not.toMatch(/ホスティング/);
    }
  });
});

describe('T04 §5.4・§6 T04: 39 件該当の合成レポートで、上位 5 件＋「ほか 34 件」、512 KiB 以内', () => {
  const REST = NEXT_TOTAL - NEXT_TOP; // 39 - 5 = 34

  it(`照合の結果は ${NEXT_TOTAL} 件で、並べ替えの上位 ${NEXT_TOP} 件は critical の 5 件`, () => {
    const r = matchOfflineAdvisories('Next.js', NEXT_VERSION, makeDb({ nextjs: nextRecords() }));
    expect(r.advisories).toHaveLength(NEXT_TOTAL);
    expect(r.advisories.slice(0, NEXT_TOP).map((a) => a.id)).toEqual(nextRecords().slice(0, NEXT_TOP).map((x) => x.id));
  });

  /** 上位 5 件の ID は「ほか 34 件」より前にあり、残りの ID は「ほか 34 件」より前に無い */
  function expectTopAndRest(html: string, where: string): void {
    const marker = html.indexOf(`ほか ${REST} 件`);
    expect(marker, `${where} に「ほか ${REST} 件」が無い`).toBeGreaterThanOrEqual(0);
    const recs = nextRecords();
    for (const r of recs.slice(0, NEXT_TOP)) {
      const at = html.indexOf(r.id);
      expect(at, `${where}: 上位の ${r.id}`).toBeGreaterThanOrEqual(0);
      expect(at, `${where}: 上位の ${r.id}`).toBeLessThan(marker);
    }
    for (const r of recs.slice(NEXT_TOP)) {
      const at = html.indexOf(r.id);
      expect(at === -1 || at > marker, `${where}: 残りの ${r.id} が「ほか ${REST} 件」より前にある`).toBe(true);
    }
  }

  it('ポップアップの詳細: 上位 5 件と「ほか 34 件」、該当の総数 39 件', async () => {
    const { report } = await inspect({ runtime: { nextjs: NEXT_VERSION } }, makeDb({ nextjs: nextRecords() }));
    const modal = renderTechModalHtml(techOf(report, 'Next.js'));
    expectTopAndRest(modal, 'ポップアップの詳細');
    expect(modal).toMatch(new RegExp(`${NEXT_TOTAL}\\s*件`));
  });

  it('ダッシュボード（技術の一覧とライブラリのセキュリティの表）: 上位 5 件と「ほか 34 件」', async () => {
    const { report } = await inspect({ runtime: { nextjs: NEXT_VERSION } }, makeDb({ nextjs: nextRecords() }));
    const next = techOf(report, 'Next.js');
    expectTopAndRest(renderFullTechnologiesHtml([next], report.coverage, []), 'ダッシュボードの技術の一覧');
    expectTopAndRest(renderLibrarySecurityTableHtml([next]), 'ダッシュボードのライブラリのセキュリティの表');
  });

  it(`履歴に保存するレポートは ${MAX_SINGLE_REPORT_BYTES} バイト（512 KiB）以内で、39 件の内訳を落とさない`, async () => {
    const { report, saved } = await inspect({ runtime: { nextjs: NEXT_VERSION } }, makeDb({ nextjs: nextRecords() }));
    expect(MAX_SINGLE_REPORT_BYTES).toBe(512 * 1024);
    const target = saved ?? report;
    expect(estimateJsonByteSize(target)).toBeLessThanOrEqual(MAX_SINGLE_REPORT_BYTES);
    const next = target.technologies.find((t) => t.technology === 'Next.js');
    expect(next?.advisories).toHaveLength(NEXT_TOTAL);
  });

  it('§5.4 の canary: 16.6.0-canary.24（変数）は「>= 16.0.0, < 16.5.3」に当たらず、指摘を出さない', async () => {
    const db = makeDb({ nextjs: [{ id: 'GHSA-t04x-0002-xxxx', range: '>= 16.0.0, < 16.5.3', severity: 'high', cvss: 7.5 }] });
    const { report } = await inspect({ runtime: { nextjs: '16.6.0-canary.24' } }, db);
    const next = techOf(report, 'Next.js');
    expect(next.version).toBe('16.6.0-canary.24');
    expect(next.advisories ?? []).toEqual([]);
    expect(cveFindingsOf(report, 'Next.js')).toHaveLength(0);
  });
});
