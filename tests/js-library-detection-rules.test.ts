// @vitest-environment happy-dom
/**
 * T03（今回の版）: JS ライブラリの検出ルールの追加と、CKEditor 4・5 の分離（指示書 H6・H9・§4.2・§4.3・§5.1）
 *
 * 設計メモ: docs/dev/v1.8.7/design/T03.md
 *
 * - 合成のページ（ホストは example.test と公開 CDN）を happy-dom に入れ、content-script の extractDomSignals で集め、
 *   executeInspection（調査の統括。本物の検出エンジンと既定のルール）に通して、report.technologies を見る。
 *   script は type="text/plain"（読み込まれない）で置く。content-script は script[src] を type に関係なく集める。
 * - 実行時の変数は、ページの inline script を偽のページで実行し、本物の fetchRuntimeVersions で読む（tests/helpers/page-runtime.ts）。
 * - 照合は固定 DB（setupFiles）か、固定 DB に合成の記録を足したもの。同梱 DB は読まない。
 * 版はどれも技術の版（拡張の版ではない）。
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { executeInspection } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import { AdvisoryDatabase, setTestAdvisoryDatabase } from '../src/detection/advisory';
import { ALL_TECHNOLOGY_RULES } from '../src/detection/rules';
import type { DetectedTechnology } from '../src/shared/types';
import { readRuntimeVersionsFromScripts } from './helpers/page-runtime';
import { REPO_ROOT } from './helpers/release-version';
import { FIXTURE_ADVISORY_DB } from './setup/advisory-db';

const PAGE_URL = 'https://libs.example.test/';
const HOST = 'https://libs.example.test';

interface PageSpec {
  /** script[src]（type="text/plain" で置く） */
  scripts?: string[];
  /** link[rel=stylesheet][href] */
  styles?: string[];
  /** meta generator の content */
  generator?: string;
  /** body の HTML（DOM の手がかり） */
  body?: string;
  /** 実行時の変数を定義する inline script（偽のページで実行し、fetchRuntimeVersions で読む） */
  runtime?: string;
}

const escapeAttr = (s: string): string => s.replace(/&/g, '&amp;').replace(/"/g, '&quot;');

function pageHtml(spec: PageSpec): string {
  const head = [
    '<title>libs</title>',
    spec.generator ? `<meta name="generator" content="${escapeAttr(spec.generator)}">` : '',
    ...(spec.styles ?? []).map((h) => `<link rel="stylesheet" href="${escapeAttr(h)}">`),
  ].join('');
  const scripts = (spec.scripts ?? []).map((s) => `<script type="text/plain" src="${escapeAttr(s)}"></script>`).join('');
  return `<head>${head}</head><body><main>${spec.body ?? ''}</main>${scripts}</body>`;
}

async function inspect(spec: PageSpec): Promise<DetectedTechnology[]> {
  document.documentElement.innerHTML = pageHtml(spec);
  const dom = extractDomSignals(PAGE_URL);
  const runtime = spec.runtime
    ? (await readRuntimeVersionsFromScripts([spec.runtime])).result
    : { versions: {}, frameworkMarkers: [] };
  const report = await executeInspection({
    tab: { id: 4703, url: PAGE_URL },
    fetchDomSignals: async () => dom,
    fetchRuntimeVersions: async () => runtime,
    getCachedHeaders: async () => ({ url: PAGE_URL, headers: {}, observed: true }),
    getInspectedCookies: async () => [],
    getAllFindingExceptions: async () => [],
    saveReport: async () => {},
    hasWebRequestPermission: true,
  });
  return report.technologies;
}

const find = (techs: DetectedTechnology[], name: string) => techs.find((t) => t.technology === name);
const names = (techs: DetectedTechnology[]) => techs.map((t) => t.technology);

/** 検出したすべての版（instances の版。文字列だけ・重複なし・昇順） */
const versionsOf = (tech: DetectedTechnology | undefined): string[] =>
  Array.from(
    new Set((tech?.instances ?? []).map((i) => i.version).filter((v): v is string => typeof v === 'string'))
  ).sort();

/** その技術が出ていれば、指定の版を持たないこと（出ていなくてもよい） */
function expectNoVersion(techs: DetectedTechnology[], name: string, version: string): void {
  const tech = find(techs, name);
  if (tech) {
    expect(versionsOf(tech), `${name} に版 ${version} が付いています`).not.toContain(version);
    expect(tech.version ?? null).not.toBe(version);
  }
}

/** その技術が出て、版が無いこと（版不明） */
function expectDetectedWithoutVersion(techs: DetectedTechnology[], name: string): void {
  const tech = find(techs, name);
  expect(tech, `${name} が検出されません（${names(techs).join(', ')}）`).toBeDefined();
  expect(tech?.version ?? null).toBeNull();
  expect(versionsOf(tech)).toEqual([]);
}

/** その技術が出て、版がちょうど versions であること */
function expectVersions(techs: DetectedTechnology[], name: string, versions: string[]): void {
  const tech = find(techs, name);
  expect(tech, `${name} が検出されません（${names(techs).join(', ')}）`).toBeDefined();
  expect(versionsOf(tech)).toEqual([...versions].sort());
  expect(versions).toContain(tech?.version);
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
  document.documentElement.innerHTML = '<head></head><body></body>';
});

// ---------------------------------------------------------------------------
// §5.1 ID・表示名・catalog
// ---------------------------------------------------------------------------

/** 指示書 §5.1 の表（T03 で足す・分ける技術）。catalogKey が null は「検出だけ」 */
const SPEC_5_1 = [
  { id: 'ckeditor4', name: 'CKEditor 4', catalogKey: 'ckeditor4' },
  { id: 'ckeditor5', name: 'CKEditor 5', catalogKey: null },
  { id: 'jquery-ui', name: 'jQuery UI', catalogKey: 'jquery-ui' },
  { id: 'jquery-migrate', name: 'jQuery Migrate', catalogKey: null },
  { id: 'jquery-validation', name: 'jQuery Validation', catalogKey: 'jquery-validation' },
  { id: 'handlebars', name: 'Handlebars', catalogKey: 'handlebars' },
  { id: 'dompurify', name: 'DOMPurify', catalogKey: 'dompurify' },
  { id: 'underscore', name: 'Underscore.js', catalogKey: 'underscore' },
  { id: 'select2', name: 'Select2', catalogKey: 'select2' },
  { id: 'swiper', name: 'Swiper', catalogKey: 'swiper' },
] as const;

interface CatalogJson {
  products: Record<string, { aliases?: string[] }>;
}
const catalog = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'data', 'advisories', 'catalog.json'), 'utf-8')
) as CatalogJson;
/** catalog のキーと aliases（小文字）から、名前で引ける製品キーを返す */
function catalogKeysFor(name: string): string[] {
  const n = name.toLowerCase().trim();
  return Object.entries(catalog.products)
    .filter(([key, p]) => key.toLowerCase() === n || (p.aliases ?? []).some((a) => a.toLowerCase() === n))
    .map(([key]) => key);
}

describe('T03 §5.1: 技術の ID・表示名と、catalog の対応', () => {
  it.each(SPEC_5_1)('$id: ルールがあり、表示名は「$name」', ({ id, name }) => {
    const rule = ALL_TECHNOLOGY_RULES.find((r) => r.id === id);
    expect(rule, `ID ${id} のルールがありません`).toBeDefined();
    expect(rule?.name).toBe(name);
    expect(rule?.signals.length ?? 0).toBeGreaterThan(0);
  });

  it('ID はルール全体で重複しない', () => {
    const ids = ALL_TECHNOLOGY_RULES.map((r) => r.id);
    expect(new Set(ids).size).toBe(ids.length);
  });

  it.each(SPEC_5_1.filter((s) => s.catalogKey !== null))(
    '$name: 表示名の小文字が catalog.json の $catalogKey の aliases にある（今の aliases の仕組みで照合できる）',
    ({ name, catalogKey }) => {
      expect(catalogKeysFor(name)).toEqual([catalogKey]);
    }
  );

  it.each([
    ['CKEditor 5', 'H6: 5 は検出だけ。4 のデータで照合しない'],
    ['jQuery Migrate', 'H9: 検出と版の表示だけ'],
    ['CKEditor', '§5.1: 4 か 5 か分からないものは照合しない'],
  ])('%s: catalog のどの製品の名前にも当たらない（%s。陰性）', (name) => {
    expect(catalogKeysFor(name)).toEqual([]);
  });

  it('「CKEditor」（ID ckeditor）のルールは残る（4 か 5 か分からないとき用。§5.1）', () => {
    const rule = ALL_TECHNOLOGY_RULES.find((r) => r.id === 'ckeditor');
    expect(rule?.name).toBe('CKEditor');
  });

  it('§4.1 の実行時の版のキーのうち T03 で足す技術のキーは、どれも同じ ID のルールがある', () => {
    for (const key of ['ckeditor4', 'jquery-ui', 'jquery-migrate', 'handlebars', 'dompurify', 'underscore']) {
      expect(ALL_TECHNOLOGY_RULES.some((r) => r.id === key), `ID ${key} のルールがありません`).toBe(true);
    }
  });
});

// ---------------------------------------------------------------------------
// CKEditor 4・5・不明の 3 通り（H6・§5.1）
// ---------------------------------------------------------------------------

const CKE4_DOM = '<div id="cke_editor1" class="cke_1 cke cke_reset cke_chrome cke_editor_editor1 cke_ltr"></div>';
const CKE5_DOM = '<div class="ck ck-reset ck-editor ck-rounded-corners" role="application"></div>';
/** CKEditor 4 の版の変数の形（§4.3） */
const CKE4_RUNTIME = 'window.CKEDITOR = { version: "4.16.0 (Standard)" };';

describe('T03 H6・§5.1: CKEditor 4 と判定する（4 系の版の URL・変数 CKEDITOR・.cke）', () => {
  it.each([
    ['CKEditor 4 の公式 CDN', 'https://cdn.ckeditor.com/4.22.1/standard/ckeditor.js', '4.22.1'],
    ['CKEditor 4 の公式 CDN（LTS の版）', 'https://cdn.ckeditor.com/4.25.1-lts/standard-all/ckeditor.js', '4.25.1-lts'],
    ['cdnjs（ライブラリ名 ckeditor は 4 系）', 'https://cdnjs.cloudflare.com/ajax/libs/ckeditor/4.22.1/ckeditor.js', '4.22.1'],
    ['jsDelivr（パッケージ ckeditor4）', 'https://cdn.jsdelivr.net/npm/ckeditor4@4.22.1/ckeditor.js', '4.22.1'],
  ])('%s: %s → CKEditor 4 の %s。「CKEditor」と CKEditor 5 は出ない', async (_label, url, version) => {
    const techs = await inspect({ scripts: [url] });
    expectVersions(techs, 'CKEditor 4', [version]);
    expect(names(techs)).not.toContain('CKEditor');
    expect(names(techs)).not.toContain('CKEditor 5');
  });

  it('§4.3: 変数 CKEDITOR.version = "4.16.0 (Standard)" → CKEditor 4 の 4.16.0（runtime の根拠・重み 100）', async () => {
    const techs = await inspect({ runtime: CKE4_RUNTIME });
    expectVersions(techs, 'CKEditor 4', ['4.16.0']);
    const tech = find(techs, 'CKEditor 4');
    expect(tech?.evidence.some((e) => e.type === 'runtime' && e.value === '4.16.0' && e.weight === 100)).toBe(true);
    expect(names(techs)).not.toContain('CKEditor');
  });

  it('変数 CKEDITOR があれば、版の無い ckeditor.js も CKEditor 4 にまとまる（「CKEditor」は出ない）', async () => {
    const techs = await inspect({ runtime: CKE4_RUNTIME, scripts: [`${HOST}/vendor/ckeditor/ckeditor.js`] });
    expectVersions(techs, 'CKEditor 4', ['4.16.0']);
    expect(names(techs)).not.toContain('CKEditor');
    expect(names(techs)).not.toContain('CKEditor 5');
  });

  it('DOM の .cke（cke_* のクラス）だけ → CKEditor 4、版不明（照合しない）', async () => {
    const techs = await inspect({ body: CKE4_DOM });
    expectDetectedWithoutVersion(techs, 'CKEditor 4');
    expect(find(techs, 'CKEditor 4')?.advisories ?? []).toEqual([]);
    expect(names(techs)).not.toContain('CKEditor');
    expect(names(techs)).not.toContain('CKEditor 5');
  });

  it('H4: 変数 4.16.0 と URL 4.22.1 → CKEditor 4 の 2 つの版（候補が複数）', async () => {
    const techs = await inspect({ runtime: CKE4_RUNTIME, scripts: ['https://cdn.ckeditor.com/4.22.1/standard/ckeditor.js'] });
    expectVersions(techs, 'CKEditor 4', ['4.16.0', '4.22.1']);
  });
});

describe('T03 H6・§5.1: CKEditor 5 と判定する（.ck-editor・/ckeditor5/）。検出だけ', () => {
  it('DOM の .ck-editor だけ → CKEditor 5。CKEditor 4 と「CKEditor」は出ない', async () => {
    const techs = await inspect({ body: CKE5_DOM });
    expect(find(techs, 'CKEditor 5')).toBeDefined();
    expect(names(techs)).not.toContain('CKEditor 4');
    expect(names(techs)).not.toContain('CKEditor');
  });

  it.each([
    ['公式 CDN（クラシックのビルド。ファイル名は ckeditor.js）', 'https://cdn.ckeditor.com/ckeditor5/41.0.0/classic/ckeditor.js'],
    ['公式 CDN（UMD のビルド）', 'https://cdn.ckeditor.com/ckeditor5/43.0.0/ckeditor5.umd.js'],
    ['自サイトの /ckeditor5/ の下', `${HOST}/assets/ckeditor5/build/ckeditor.js`],
  ])('URL の /ckeditor5/（%s）→ CKEditor 5。CKEditor 4 と「CKEditor」は出ない', async (_label, url) => {
    const techs = await inspect({ scripts: [url] });
    expect(find(techs, 'CKEditor 5'), `CKEditor 5 が検出されません（${names(techs).join(', ')}）`).toBeDefined();
    expect(names(techs)).not.toContain('CKEditor 4');
    expect(names(techs)).not.toContain('CKEditor');
  });
});

describe('T03 §5.1: どちらか分からないときは「CKEditor」（ID ckeditor）、版不明', () => {
  it('版の無い ckeditor.js だけ → 「CKEditor」、版不明。CKEditor 4・5 は出ない', async () => {
    const techs = await inspect({ scripts: [`${HOST}/vendor/ckeditor/ckeditor.js`] });
    expectDetectedWithoutVersion(techs, 'CKEditor');
    expect(find(techs, 'CKEditor')?.advisories ?? []).toEqual([]);
    expect(names(techs)).not.toContain('CKEditor 4');
    expect(names(techs)).not.toContain('CKEditor 5');
  });

  it('配布元の形ではない自サイトのパスの版の形（/ckeditor/4.16.0/ckeditor.js）は版にしない（H3。陰性）', async () => {
    const techs = await inspect({ scripts: [`${HOST}/ckeditor/4.16.0/ckeditor.js`] });
    expectNoVersion(techs, 'CKEditor 4', '4.16.0');
    expectNoVersion(techs, 'CKEditor', '4.16.0');
    // 配布元の形ではないので 4 系とも決められない → 4 か 5 か分からない「CKEditor」（版不明）のまま（§5.1）
    expectDetectedWithoutVersion(techs, 'CKEditor');
    expect(names(techs)).not.toContain('CKEditor 4');
    expect(names(techs)).not.toContain('CKEditor 5');
  });
});

describe('T03 H6: CKEditor の候補が複数のとき', () => {
  it('.cke と .ck-editor が同じページにある → CKEditor 4 と CKEditor 5 の両方。「CKEditor」は出ない', async () => {
    const techs = await inspect({ body: CKE4_DOM + CKE5_DOM });
    expect(find(techs, 'CKEditor 4')).toBeDefined();
    expect(find(techs, 'CKEditor 5')).toBeDefined();
    expect(names(techs)).not.toContain('CKEditor');
  });

  it('CKEditor 5 の URL（/ckeditor5/）と、版の無い ckeditor.js → CKEditor 5 だけ（4 にしない）', async () => {
    const techs = await inspect({
      scripts: ['https://cdn.ckeditor.com/ckeditor5/41.0.0/classic/ckeditor.js', `${HOST}/vendor/ckeditor/ckeditor.js`],
    });
    expect(find(techs, 'CKEditor 5')).toBeDefined();
    expect(names(techs)).not.toContain('CKEditor 4');
    expect(names(techs)).not.toContain('CKEditor');
  });
});

describe('T03 H6: CKEditor 5 を CKEditor 4 のデータで照合しない（固定 DB に CKEditor 4 の合成の記録を足す）', () => {
  /** 固定 DB ＋ catalog の ckeditor4 の aliases を持つ合成の記録（どの版にも当たる範囲） */
  const dbWithCkeditor4 = (): AdvisoryDatabase => {
    const aliases = catalog.products.ckeditor4?.aliases ?? [];
    return {
      ...FIXTURE_ADVISORY_DB,
      libraries: {
        ...FIXTURE_ADVISORY_DB.libraries,
        ckeditor4: {
          aliases,
          versions: [
            {
              range: '< 99.0.0',
              cve: 'GHSA-t03x-test-0001',
              cvssScore: 6.1,
              severity: 'medium',
              title: 'Synthetic advisory for CKEditor 4 (T03 test)',
              fixedVersion: '99.0.0',
              fixStatus: 'fixed',
              advisoryUrl: 'https://github.com/advisories/GHSA-t03x-test-0001',
              scoreSource: 'GHSA (CVSS v3.1 vector)',
              origin: 'auto',
              sources: ['osv'],
            },
          ],
        },
      },
    } as unknown as AdvisoryDatabase;
  };

  beforeEach(() => {
    setTestAdvisoryDatabase(dbWithCkeditor4());
  });

  it('陽性の対照: CKEditor 4（変数 4.16.0）は合成の記録に当たる（表示名から catalog の ckeditor4 を引ける）', async () => {
    const techs = await inspect({ runtime: CKE4_RUNTIME });
    expect((find(techs, 'CKEditor 4')?.advisories ?? []).length).toBeGreaterThan(0);
  });

  it('CKEditor 5（.ck-editor と /ckeditor5/41.0.0/）は当たらない', async () => {
    const techs = await inspect({ body: CKE5_DOM, scripts: ['https://cdn.ckeditor.com/ckeditor5/41.0.0/classic/ckeditor.js'] });
    const tech = find(techs, 'CKEditor 5');
    expect(tech).toBeDefined();
    expect(tech?.advisories ?? []).toEqual([]);
    expect(tech?.advisoryMatchStatus).not.toBe('Potentially Affected');
  });

  it('「CKEditor」（版の無い ckeditor.js）は当たらない', async () => {
    const techs = await inspect({ scripts: [`${HOST}/vendor/ckeditor/ckeditor.js`] });
    const tech = find(techs, 'CKEditor');
    expect(tech).toBeDefined();
    expect(tech?.advisories ?? []).toEqual([]);
    expect(tech?.advisoryMatchStatus).not.toBe('Potentially Affected');
  });

  it('4 と 5 が同じページ: CKEditor 4 だけが当たり、CKEditor 5 は当たらない（候補が複数）', async () => {
    const techs = await inspect({ runtime: CKE4_RUNTIME, body: CKE4_DOM + CKE5_DOM });
    expect((find(techs, 'CKEditor 4')?.advisories ?? []).length).toBeGreaterThan(0);
    expect(find(techs, 'CKEditor 5')?.advisories ?? []).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 各技術の陽性（§4.2 の配布元の形）
// ---------------------------------------------------------------------------

describe('T03 §4.2・§5.1: 配布元の決まった形の URL から版を取る（陽性）', () => {
  it.each([
    // jQuery UI
    ['jQuery UI', 'https://cdnjs.cloudflare.com/ajax/libs/jqueryui/1.13.2/jquery-ui.min.js', '1.13.2'],
    ['jQuery UI', 'https://code.jquery.com/ui/1.13.2/jquery-ui.min.js', '1.13.2'],
    ['jQuery UI', 'https://cdn.jsdelivr.net/npm/jquery-ui@1.13.2/dist/jquery-ui.min.js', '1.13.2'],
    ['jQuery UI', `${HOST}/js/jquery-ui-1.12.1.min.js`, '1.12.1'],
    // jQuery Migrate
    ['jQuery Migrate', 'https://code.jquery.com/jquery-migrate-3.4.1.min.js', '3.4.1'],
    ['jQuery Migrate', 'https://cdnjs.cloudflare.com/ajax/libs/jquery-migrate/3.4.1/jquery-migrate.min.js', '3.4.1'],
    ['jQuery Migrate', 'https://cdn.jsdelivr.net/npm/jquery-migrate@3.4.1/dist/jquery-migrate.min.js', '3.4.1'],
    ['jQuery Migrate', `${HOST}/js/jquery-migrate-1.4.1.js`, '1.4.1'],
    // jQuery Validation
    ['jQuery Validation', 'https://cdnjs.cloudflare.com/ajax/libs/jquery-validate/1.19.5/jquery.validate.min.js', '1.19.5'],
    ['jQuery Validation', 'https://cdn.jsdelivr.net/npm/jquery-validation@1.19.5/dist/jquery.validate.min.js', '1.19.5'],
    ['jQuery Validation', 'https://unpkg.com/jquery-validation@1.19.5/dist/jquery.validate.min.js', '1.19.5'],
    // Handlebars
    ['Handlebars', 'https://cdn.jsdelivr.net/npm/handlebars@4.7.8/dist/handlebars.min.js', '4.7.8'],
    ['Handlebars', 'https://cdn.jsdelivr.net/npm/handlebars@4.7.8/dist/handlebars.runtime.min.js', '4.7.8'],
    ['Handlebars', 'https://cdnjs.cloudflare.com/ajax/libs/handlebars.js/4.7.8/handlebars.min.js', '4.7.8'],
    // DOMPurify
    ['DOMPurify', 'https://cdn.jsdelivr.net/npm/dompurify@3.0.6/dist/purify.min.js', '3.0.6'],
    ['DOMPurify', 'https://cdnjs.cloudflare.com/ajax/libs/dompurify/3.0.6/purify.min.js', '3.0.6'],
    // Underscore.js
    ['Underscore.js', 'https://cdn.jsdelivr.net/npm/underscore@1.13.6/underscore-umd-min.js', '1.13.6'],
    ['Underscore.js', 'https://cdnjs.cloudflare.com/ajax/libs/underscore.js/1.13.6/underscore-min.js', '1.13.6'],
    // Select2
    ['Select2', 'https://cdn.jsdelivr.net/npm/select2@4.0.13/dist/js/select2.min.js', '4.0.13'],
    ['Select2', 'https://cdn.jsdelivr.net/npm/select2@4.0.13/dist/js/select2.full.min.js', '4.0.13'],
    ['Select2', 'https://cdnjs.cloudflare.com/ajax/libs/select2/4.0.13/js/select2.min.js', '4.0.13'],
    ['Select2', 'https://cdn.jsdelivr.net/npm/select2@4.1.0-rc.0/dist/js/select2.min.js', '4.1.0-rc.0'],
    // Swiper
    ['Swiper', 'https://cdn.jsdelivr.net/npm/swiper@6.8.4/swiper-bundle.min.js', '6.8.4'],
    ['Swiper', 'https://unpkg.com/swiper@8.4.5/swiper-bundle.min.js', '8.4.5'],
    ['Swiper', 'https://cdnjs.cloudflare.com/ajax/libs/Swiper/8.4.5/swiper-bundle.min.js', '8.4.5'],
    ['Swiper', 'https://cdn.jsdelivr.net/npm/swiper@11.1.4/swiper-element-bundle.min.js', '11.1.4'],
  ])('%s: %s → %s', async (name, url, version) => {
    const techs = await inspect({ scripts: [url] });
    expectVersions(techs, name, [version]);
    const tech = find(techs, name);
    // 根拠の値に版が付き、版の出どころは script の URL
    expect(tech?.evidence.some((e) => e.type === 'script-url' && e.value.includes(`(v${version})`))).toBe(true);
    expect(tech?.confidence ?? 0).toBeGreaterThanOrEqual(50);
  });

  it('§4.3: /npm/select2@4.0.13/dist/js/select2.min.js（ホスト example.test）→ Select2 4.0.13', async () => {
    const techs = await inspect({ scripts: [`${HOST}/npm/select2@4.0.13/dist/js/select2.min.js`] });
    expectVersions(techs, 'Select2', ['4.0.13']);
  });
});

describe('T03 §5.1: 配布元の形ではないファイル名だけでも検出する（版不明。§7.1 の実サイトの形）', () => {
  it.each([
    ['jQuery UI', `${HOST}/js/jquery-ui.min.js`],
    ['jQuery Migrate', `${HOST}/js/jquery-migrate.min.js`],
    ['jQuery Validation', `${HOST}/js/jquery.validate.min.js`],
    ['Handlebars', `${HOST}/js/handlebars.min.js`],
    ['DOMPurify', `${HOST}/js/purify.min.js`],
    ['Underscore.js', `${HOST}/js/underscore-min.js`],
    ['Select2', `${HOST}/js/select2.min.js`],
    ['Swiper', `${HOST}/js/swiper-bundle.min.js`],
  ])('%s: %s → 検出し、版不明', async (name, url) => {
    const techs = await inspect({ scripts: [url] });
    expectDetectedWithoutVersion(techs, name);
    expect(find(techs, name)?.confidence ?? 0).toBeGreaterThanOrEqual(50);
  });
});

// ---------------------------------------------------------------------------
// §4.2 の境界（陰性）
// ---------------------------------------------------------------------------

describe('T03 §4.2: メジャーだけ・メジャーとマイナーだけの指定は版にしない（陰性）', () => {
  it.each([
    ['Swiper', 'https://cdn.jsdelivr.net/npm/swiper@11/swiper-bundle.min.js', '§4.3 の例'],
    ['Swiper', 'https://cdn.jsdelivr.net/npm/swiper@11.1/swiper-bundle.min.js', 'メジャーとマイナーだけ'],
    ['Select2', 'https://cdn.jsdelivr.net/npm/select2@4.0/dist/js/select2.min.js', 'メジャーとマイナーだけ'],
    ['jQuery UI', 'https://cdn.jsdelivr.net/npm/jquery-ui@1.13/dist/jquery-ui.min.js', 'メジャーとマイナーだけ'],
    ['jQuery Migrate', 'https://cdn.jsdelivr.net/npm/jquery-migrate@3/dist/jquery-migrate.min.js', 'メジャーだけ'],
    ['jQuery Validation', 'https://cdn.jsdelivr.net/npm/jquery-validation@1/dist/jquery.validate.min.js', 'メジャーだけ'],
    ['Handlebars', 'https://cdn.jsdelivr.net/npm/handlebars@4/dist/handlebars.min.js', 'メジャーだけ'],
    ['DOMPurify', 'https://cdn.jsdelivr.net/npm/dompurify@3.0/dist/purify.min.js', 'メジャーとマイナーだけ'],
    ['Underscore.js', 'https://cdn.jsdelivr.net/npm/underscore@1/underscore-umd-min.js', 'メジャーだけ'],
  ])('%s: %s は検出しても版不明（%s）', async (name, url) => {
    const techs = await inspect({ scripts: [url] });
    expectDetectedWithoutVersion(techs, name);
  });
});

describe('T03 H3・§4.2: ?ver= は使わない（/wp-includes/js/ の下の例外を除く。陰性）', () => {
  it.each([
    ['Select2', `${HOST}/theme/js/select2.min.js?ver=6.8.1`, '§4.3 の例'],
    ['jQuery UI', `${HOST}/wp-content/plugins/sample-plugin/js/jquery-ui.min.js?ver=1.13.2`, 'プラグインの下'],
    ['jQuery Migrate', `${HOST}/wp-content/themes/sample-theme/js/jquery-migrate.min.js?ver=3.4.1`, 'テーマの下'],
    ['Underscore.js', `${HOST}/js/underscore-min.js?ver=1.13.6`, '自サイトの任意のパス'],
    ['Handlebars', `${HOST}/js/handlebars.min.js?ver=4.7.8`, '自サイトの任意のパス'],
    ['DOMPurify', `${HOST}/js/purify.min.js?ver=3.0.6`, '自サイトの任意のパス'],
    ['jQuery Validation', `${HOST}/js/jquery.validate.min.js?ver=1.19.5`, '自サイトの任意のパス'],
    ['Swiper', `${HOST}/wp-content/plugins/sample-plugin/lib/swiper.min.js?ver=11.0.5`, 'プラグインの下'],
    // WordPress 同梱と同じファイル名でも、/wp-includes/js/ の外なら ?ver= は使わない
    ['Underscore.js', `${HOST}/wp-content/themes/sample-theme/js/underscore.min.js?ver=1.13.7`, 'テーマの下。同梱と同じ underscore.min.js'],
    ['Underscore.js', `${HOST}/wp-content/plugins/sample-plugin/js/underscore.min.js?ver=1.13.7`, 'プラグインの下。同梱と同じ underscore.min.js'],
    ['jQuery Migrate', `${HOST}/wp-content/plugins/sample-plugin/js/jquery/jquery-migrate.min.js?ver=3.4.1`, 'プラグインの下。同梱と同じ jquery/jquery-migrate.min.js'],
  ])('%s: %s は検出しても版不明（%s）', async (name, url) => {
    const techs = await inspect({ scripts: [url] });
    expectDetectedWithoutVersion(techs, name);
  });

  it.each([
    ['プラグインの下', `${HOST}/wp-content/plugins/sample-plugin/js/jquery/ui/core.min.js?ver=1.13.3`],
    ['テーマの下', `${HOST}/wp-content/themes/sample-theme/js/jquery/ui/datepicker.min.js?ver=1.13.3`],
  ])('jQuery UI: WordPress 同梱と同じ形の jquery/ui/*.js でも、%s（%s）の ?ver= は版にしない', async (_label, url) => {
    const techs = await inspect({ scripts: [url] });
    expectNoVersion(techs, 'jQuery UI', '1.13.3');
  });
});

describe('T03 H3・§4.2: 配布元の決まった形ではない自サイトの版付きのディレクトリからは版を取らない（陰性）', () => {
  it.each([
    ['jQuery UI', `${HOST}/vendor/jquery-ui-1.12.1/jquery-ui.min.js`],
    ['jQuery Migrate', `${HOST}/vendor/jquery-migrate-3.4.1/jquery-migrate.min.js`],
    ['jQuery Validation', `${HOST}/vendor/jquery-validation/1.19.5/jquery.validate.min.js`],
    ['Handlebars', `${HOST}/vendor/handlebars/4.7.8/handlebars.min.js`],
    ['DOMPurify', `${HOST}/vendor/dompurify/3.0.6/purify.min.js`],
    ['Underscore.js', `${HOST}/vendor/underscore/1.13.6/underscore-min.js`],
    ['Select2', `${HOST}/vendor/select2/4.0.13/select2.min.js`],
    ['Swiper', `${HOST}/vendor/swiper/6.8.4/swiper-bundle.min.js`],
  ])('%s: %s は検出しても版不明', async (name, url) => {
    const techs = await inspect({ scripts: [url] });
    expectDetectedWithoutVersion(techs, name);
  });
});

describe('T03 §4.2: 名前の境界（別のパッケージの版を、その技術の版にしない。陰性）', () => {
  it('jquery.validate.unobtrusive.js（cdnjs・jsDelivr）の版 4.0.0 を jQuery Validation の版にしない', async () => {
    const techs = await inspect({
      scripts: [
        'https://cdnjs.cloudflare.com/ajax/libs/jquery-validation-unobtrusive/4.0.0/jquery.validate.unobtrusive.min.js',
        'https://cdn.jsdelivr.net/npm/jquery-validation-unobtrusive@4.0.0/dist/jquery.validate.unobtrusive.min.js',
      ],
    });
    expectNoVersion(techs, 'jQuery Validation', '4.0.0');
  });

  it('本体（1.19.5）と unobtrusive（4.0.0）と additional-methods が両方あるとき、jQuery Validation の版は本体の 1 つだけ（候補が複数）', async () => {
    const techs = await inspect({
      scripts: [
        'https://cdn.jsdelivr.net/npm/jquery-validation@1.19.5/dist/jquery.validate.min.js',
        'https://cdn.jsdelivr.net/npm/jquery-validation@1.19.5/dist/additional-methods.min.js',
        'https://cdn.jsdelivr.net/npm/jquery-validation-unobtrusive@4.0.0/dist/jquery.validate.unobtrusive.min.js',
      ],
    });
    expectVersions(techs, 'jQuery Validation', ['1.19.5']);
  });

  it.each([
    ['jsDelivr', 'https://cdn.jsdelivr.net/npm/underscore.string@3.3.6/dist/underscore.string.min.js'],
    ['cdnjs', 'https://cdnjs.cloudflare.com/ajax/libs/underscore.string/3.3.6/underscore.string.min.js'],
    ['自サイト', `${HOST}/js/underscore.string.js`],
  ])('underscore.string.js（%s）だけでは Underscore.js にしない', async (_label, url) => {
    const techs = await inspect({ scripts: [url] });
    expect(names(techs)).not.toContain('Underscore.js');
  });

  it('Underscore（1.13.6）と underscore.string（3.3.6）が両方あるとき、Underscore.js の版は 1.13.6 だけ（候補が複数）', async () => {
    const techs = await inspect({
      scripts: [
        'https://cdn.jsdelivr.net/npm/underscore@1.13.6/underscore-umd-min.js',
        'https://cdn.jsdelivr.net/npm/underscore.string@3.3.6/dist/underscore.string.min.js',
      ],
    });
    expectVersions(techs, 'Underscore.js', ['1.13.6']);
  });

  it('Lodash の URL（lodash.min.js）では Underscore.js を出さない', async () => {
    const techs = await inspect({ scripts: ['https://cdn.jsdelivr.net/npm/lodash@4.17.21/lodash.min.js'] });
    expect(names(techs)).not.toContain('Underscore.js');
  });

  it('jquery-ui-touch-punch の版（0.2.3）を jQuery UI の版にしない', async () => {
    const techs = await inspect({
      scripts: ['https://cdn.jsdelivr.net/npm/jquery-ui-touch-punch@0.2.3/jquery.ui.touch-punch.min.js'],
    });
    expectNoVersion(techs, 'jQuery UI', '0.2.3');
  });

  it('handlebars-intl の版（1.1.2）を Handlebars の版にしない', async () => {
    const techs = await inspect({ scripts: ['https://cdn.jsdelivr.net/npm/handlebars-intl@1.1.2/dist/handlebars-intl.min.js'] });
    expectNoVersion(techs, 'Handlebars', '1.1.2');
  });

  it('isomorphic-dompurify の版（2.3.0）を DOMPurify の版にしない', async () => {
    const techs = await inspect({ scripts: ['https://cdn.jsdelivr.net/npm/isomorphic-dompurify@2.3.0/dist/browser.js'] });
    expectNoVersion(techs, 'DOMPurify', '2.3.0');
  });

  it('jQuery Migrate・jQuery UI の版を jQuery 本体の版にしない（jquery-migrate-3.4.1.min.js・jquery-ui-1.12.1.min.js）', async () => {
    const techs = await inspect({
      scripts: ['https://code.jquery.com/jquery-migrate-3.4.1.min.js', `${HOST}/js/jquery-ui-1.12.1.min.js`],
    });
    expectNoVersion(techs, 'jQuery', '3.4.1');
    expectNoVersion(techs, 'jQuery', '1.12.1');
    expectVersions(techs, 'jQuery Migrate', ['3.4.1']);
    expectVersions(techs, 'jQuery UI', ['1.12.1']);
  });

  it.each([
    ['jQuery Migrate', `${HOST}/js/my-jquery-migrate-1.2.3.min.js`, '1.2.3'],
    ['jQuery UI', `${HOST}/js/my-jquery-ui-1.10.4.min.js`, '1.10.4'],
    ['Select2', 'https://cdn.jsdelivr.net/npm/vue-select2@0.2.6/dist/vue-select2.js', '0.2.6'],
    ['Swiper', 'https://cdn.jsdelivr.net/npm/vue-awesome-swiper@4.1.1/dist/vue-awesome-swiper.js', '4.1.1'],
  ])('%s: 名前の前に別の語が付いた別のパッケージ（%s）の版 %s を、その技術の版にしない', async (name, url, version) => {
    const techs = await inspect({ scripts: [url] });
    expectNoVersion(techs, name, version);
  });

  it('select2-bootstrap-5-theme（1.3.0）の CSS と JS では Select2 の版にしない', async () => {
    const techs = await inspect({
      styles: ['https://cdn.jsdelivr.net/npm/select2-bootstrap-5-theme@1.3.0/dist/select2-bootstrap-5-theme.min.css'],
      scripts: ['https://cdn.jsdelivr.net/npm/select2-bootstrap-5-theme@1.3.0/dist/select2-bootstrap-5-theme.js'],
    });
    expectNoVersion(techs, 'Select2', '1.3.0');
  });

  it('本体と、名前の似た別のパッケージが同じページにあるとき、版は本体の 1 つだけ（jQuery Migrate・jQuery UI・Select2・Swiper。候補が複数）', async () => {
    const techs = await inspect({
      styles: ['https://cdn.jsdelivr.net/npm/select2-bootstrap-5-theme@1.3.0/dist/select2-bootstrap-5-theme.min.css'],
      scripts: [
        'https://code.jquery.com/jquery-migrate-3.4.1.min.js',
        `${HOST}/js/my-jquery-migrate-1.2.3.min.js`,
        'https://code.jquery.com/ui/1.13.2/jquery-ui.min.js',
        `${HOST}/js/my-jquery-ui-1.10.4.min.js`,
        'https://cdn.jsdelivr.net/npm/select2@4.0.13/dist/js/select2.min.js',
        'https://cdn.jsdelivr.net/npm/vue-select2@0.2.6/dist/vue-select2.js',
        'https://cdn.jsdelivr.net/npm/swiper@6.8.4/swiper-bundle.min.js',
        'https://cdn.jsdelivr.net/npm/vue-awesome-swiper@4.1.1/dist/vue-awesome-swiper.js',
      ],
    });
    expectVersions(techs, 'jQuery Migrate', ['3.4.1']);
    expectVersions(techs, 'jQuery UI', ['1.13.2']);
    expectVersions(techs, 'Select2', ['4.0.13']);
    expectVersions(techs, 'Swiper', ['6.8.4']);
  });

  it('CKEditor 5 の版（/ckeditor5/41.0.0/）を CKEditor 4 の版にしない', async () => {
    const techs = await inspect({ scripts: ['https://cdn.ckeditor.com/ckeditor5/41.0.0/classic/ckeditor.js'] });
    expectNoVersion(techs, 'CKEditor 4', '41.0.0');
    expectNoVersion(techs, 'CKEditor', '41.0.0');
  });
});

// ---------------------------------------------------------------------------
// §4.2 の例外: /wp-includes/js/ の下の jQuery UI・jQuery Migrate・Underscore の ?ver=
// ---------------------------------------------------------------------------

describe('T03 H3・§4.2: /wp-includes/js/ の下の ?ver= は、jQuery UI・jQuery Migrate・Underscore の版にする', () => {
  it('§4.3: /wp-includes/js/jquery/ui/core.min.js?ver=1.13.3 → jQuery UI 1.13.3', async () => {
    const techs = await inspect({ scripts: [`${HOST}/wp-includes/js/jquery/ui/core.min.js?ver=1.13.3`] });
    expectVersions(techs, 'jQuery UI', ['1.13.3']);
  });

  it('jQuery UI の複数の部品（core・mouse・datepicker）が同じ版 → 版は 1 つ（候補が複数）', async () => {
    const techs = await inspect({
      scripts: [
        `${HOST}/wp-includes/js/jquery/ui/core.min.js?ver=1.13.3`,
        `${HOST}/wp-includes/js/jquery/ui/mouse.min.js?ver=1.13.3`,
        `${HOST}/wp-includes/js/jquery/ui/datepicker.min.js?ver=1.13.3`,
      ],
    });
    expectVersions(techs, 'jQuery UI', ['1.13.3']);
  });

  it('/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.4.1 → jQuery Migrate 3.4.1', async () => {
    const techs = await inspect({ scripts: [`${HOST}/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.4.1`] });
    expectVersions(techs, 'jQuery Migrate', ['3.4.1']);
  });

  it('/wp-includes/js/underscore.min.js?ver=1.13.7 → Underscore.js 1.13.7', async () => {
    const techs = await inspect({ scripts: [`${HOST}/wp-includes/js/underscore.min.js?ver=1.13.7`] });
    expectVersions(techs, 'Underscore.js', ['1.13.7']);
  });

  it('WordPress 本体の版（meta generator 6.8.1）と違う ?ver= は使う（陽性。WordPress と同じページ）', async () => {
    const techs = await inspect({
      generator: 'WordPress 6.8.1',
      scripts: [
        `${HOST}/wp-includes/js/jquery/ui/core.min.js?ver=1.13.3`,
        `${HOST}/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.4.1`,
        `${HOST}/wp-includes/js/underscore.min.js?ver=1.13.7`,
      ],
    });
    expect(find(techs, 'WordPress')?.version).toBe('6.8.1');
    expectVersions(techs, 'jQuery UI', ['1.13.3']);
    expectVersions(techs, 'jQuery Migrate', ['3.4.1']);
    expectVersions(techs, 'Underscore.js', ['1.13.7']);
  });

  it('?ver= が WordPress 本体の版（meta generator 6.8.1）と同じなら使わない（陰性）', async () => {
    const techs = await inspect({
      generator: 'WordPress 6.8.1',
      scripts: [
        `${HOST}/wp-includes/js/jquery/ui/core.min.js?ver=6.8.1`,
        `${HOST}/wp-includes/js/jquery/jquery-migrate.min.js?ver=6.8.1`,
        `${HOST}/wp-includes/js/underscore.min.js?ver=6.8.1`,
      ],
    });
    expect(find(techs, 'WordPress')?.version).toBe('6.8.1');
    expectDetectedWithoutVersion(techs, 'jQuery UI');
    expectDetectedWithoutVersion(techs, 'jQuery Migrate');
    expectDetectedWithoutVersion(techs, 'Underscore.js');
  });

  it('WordPress 本体の版が generator でなくコアの CSS の ?ver= から決まるときも、同じ値は使わない（陰性）', async () => {
    const techs = await inspect({
      styles: [`${HOST}/wp-includes/css/dist/block-library/style.min.css?ver=6.8.1`],
      scripts: [`${HOST}/wp-includes/js/underscore.min.js?ver=6.8.1`],
    });
    expect(find(techs, 'WordPress')?.version).toBe('6.8.1');
    expectDetectedWithoutVersion(techs, 'Underscore.js');
  });

  it.each([
    ['jQuery UI', `${HOST}/wp-includes/js/jquery/ui/core.min.js?ver=1.13`, 'メジャーとマイナーだけ'],
    ['jQuery Migrate', `${HOST}/wp-includes/js/jquery/jquery-migrate.min.js?ver=3.4`, 'メジャーとマイナーだけ'],
    ['Underscore.js', `${HOST}/wp-includes/js/underscore.min.js?ver=6.8`, 'WordPress 本体のような 2 つの数'],
  ])('%s: /wp-includes/js/ の下でも %s は版にしない（%s。陰性）', async (name, url) => {
    const techs = await inspect({ scripts: [url] });
    expectDetectedWithoutVersion(techs, name);
  });

  it('/wp-includes/js/ の下でも、ほかの技術（Select2・Swiper）の ?ver= は使わない（陰性）', async () => {
    const techs = await inspect({
      scripts: [`${HOST}/wp-includes/js/select2.min.js?ver=4.0.13`, `${HOST}/wp-includes/js/swiper.min.js?ver=6.8.4`],
    });
    expectNoVersion(techs, 'Select2', '4.0.13');
    expectNoVersion(techs, 'Swiper', '6.8.4');
  });
});

// ---------------------------------------------------------------------------
// §5.1 CSS のファイル名は補助の手がかり（単独で 50% 未満）
// ---------------------------------------------------------------------------

describe('T03 §5.1: CSS のファイル名は補助の手がかり（単独で 50% 未満）', () => {
  it.each([
    ['jQuery UI', `${HOST}/css/jquery-ui.min.css`],
    ['jQuery UI', 'https://code.jquery.com/ui/1.13.2/themes/base/jquery-ui.css'],
    ['Select2', `${HOST}/css/select2.min.css`],
    ['Swiper', `${HOST}/css/swiper-bundle.min.css`],
    ['Swiper', `${HOST}/css/swiper.css`],
  ])('%s: CSS（%s）だけでは一覧に出ない', async (name, href) => {
    const techs = await inspect({ styles: [href] });
    expect(names(techs)).not.toContain(name);
  });

  it.each([
    ['jQuery UI', `${HOST}/css/jquery-ui.min.css`, `${HOST}/js/jquery-ui.min.js`],
    ['Select2', `${HOST}/css/select2.min.css`, `${HOST}/js/select2.min.js`],
    ['Swiper', `${HOST}/css/swiper-bundle.min.css`, `${HOST}/js/swiper-bundle.min.js`],
  ])('%s: script と一緒なら検出され、CSS の根拠は重み 50 未満で残る', async (name, href, src) => {
    const techs = await inspect({ styles: [href], scripts: [src] });
    const tech = find(techs, name);
    expect(tech, `${name} が検出されません`).toBeDefined();
    const cssEvidence = (tech?.evidence ?? []).filter((e) => e.type === 'css-url');
    expect(cssEvidence.length, `${name} に CSS の根拠がありません`).toBeGreaterThan(0);
    for (const e of cssEvidence) {
      expect(e.weight ?? 0).toBeLessThan(50);
    }
  });
});

// ---------------------------------------------------------------------------
// §4.3 の残りの行（実行時の変数。本物の fetchRuntimeVersions と既定のルール）
// ---------------------------------------------------------------------------

describe('T03 §4.3: 実行時の変数の行（既定のルールで）', () => {
  it('変数 jQuery.ui.version = "1.12.1"、URL は /js/jquery-ui.min.js → jQuery UI 1.12.1', async () => {
    const techs = await inspect({
      runtime: 'window.jQuery = function () {}; jQuery.fn = { jquery: "3.7.1" }; jQuery.ui = { version: "1.12.1" };',
      scripts: [`${HOST}/js/jquery-ui.min.js`],
    });
    expectVersions(techs, 'jQuery UI', ['1.12.1']);
    const tech = find(techs, 'jQuery UI');
    expect(tech?.evidence.some((e) => e.type === 'runtime' && e.value === '1.12.1' && e.weight === 100)).toBe(true);
    expect(tech?.evidence.some((e) => e.type === 'script-url')).toBe(true);
  });

  it('H4: 変数 1.13.2 と URL 1.12.1 の jQuery UI → 2 つの版（候補が複数）', async () => {
    const techs = await inspect({
      runtime: 'window.jQuery = function () {}; jQuery.fn = { jquery: "3.7.1" }; jQuery.ui = { version: "1.13.2" };',
      scripts: ['https://code.jquery.com/ui/1.12.1/jquery-ui.min.js'],
    });
    expectVersions(techs, 'jQuery UI', ['1.12.1', '1.13.2']);
    const tech = find(techs, 'jQuery UI');
    expect(tech?.instances?.find((i) => i.version === '1.13.2')?.evidence.some((e) => e.type === 'runtime')).toBe(true);
    expect(tech?.instances?.find((i) => i.version === '1.12.1')?.evidence.some((e) => e.type === 'script-url')).toBe(true);
  });

  it('_.VERSION = "1.13.7"、_.cloneDeep なし → Underscore.js 1.13.7。Lodash は出ない', async () => {
    const techs = await inspect({ runtime: 'window._ = function () {}; _.VERSION = "1.13.7"; _.map = function () {};' });
    expectVersions(techs, 'Underscore.js', ['1.13.7']);
    expect(names(techs)).not.toContain('Lodash');
  });

  it('_.VERSION = "4.17.21"、_.cloneDeep あり → Lodash 4.17.21。Underscore.js は出ない', async () => {
    const techs = await inspect({ runtime: 'window._ = function () {}; _.VERSION = "4.17.21"; _.cloneDeep = function () {};' });
    expectVersions(techs, 'Lodash', ['4.17.21']);
    expect(names(techs)).not.toContain('Underscore.js');
  });

  it.each([
    ['jQuery Migrate', 'window.jQuery = function () {}; jQuery.fn = { jquery: "3.7.1" }; jQuery.migrateVersion = "3.4.1";', '3.4.1'],
    ['Handlebars', 'window.Handlebars = { VERSION: "4.7.7" };', '4.7.7'],
    ['DOMPurify', 'window.DOMPurify = function () {}; DOMPurify.version = "3.0.6";', '3.0.6'],
  ])('%s: 変数だけで検出され、版は %s（既定のルール）', async (name, runtime, version) => {
    const techs = await inspect({ runtime });
    expectVersions(techs, name, [version]);
  });

  it('jQuery の変数だけ（ui・migrateVersion なし）では jQuery UI・jQuery Migrate を出さない（陰性）', async () => {
    const techs = await inspect({ runtime: 'window.jQuery = function () {}; jQuery.fn = { jquery: "3.7.1" };' });
    expect(find(techs, 'jQuery')?.version).toBe('3.7.1');
    expect(names(techs)).not.toContain('jQuery UI');
    expect(names(techs)).not.toContain('jQuery Migrate');
  });

  it('11 の技術の変数がすべてあるページで、それぞれの技術がそれぞれの版で出る（候補が複数）', async () => {
    const runtime = [
      'window.next = { version: "15.1.8" };',
      'window.axios = function () {}; axios.VERSION = "1.6.0";',
      'window.tinymce = { majorVersion: "5", minorVersion: "10.0" };',
      'window.CKEDITOR = { version: "4.16.0 (Standard)" };',
      'window.DataTable = function () {}; DataTable.version = "1.13.6";',
      'window.Chart = function () {}; Chart.version = "4.4.1";',
      'window.jQuery = function () {}; jQuery.fn = { jquery: "3.7.1" }; jQuery.ui = { version: "1.12.1" }; jQuery.migrateVersion = "3.4.1";',
      'window.Handlebars = { VERSION: "4.7.7" };',
      'window.DOMPurify = function () {}; DOMPurify.version = "2.0.17";',
      'window._ = function () {}; _.VERSION = "1.12.0";',
    ].join('\n');
    const techs = await inspect({ runtime });
    const expected: Array<[string, string]> = [
      ['Next.js', '15.1.8'],
      ['Axios', '1.6.0'],
      ['TinyMCE', '5.10.0'],
      ['CKEditor 4', '4.16.0'],
      ['DataTables', '1.13.6'],
      ['Chart.js', '4.4.1'],
      ['jQuery', '3.7.1'],
      ['jQuery UI', '1.12.1'],
      ['jQuery Migrate', '3.4.1'],
      ['Handlebars', '4.7.7'],
      ['DOMPurify', '2.0.17'],
      ['Underscore.js', '1.12.0'],
    ];
    for (const [name, version] of expected) {
      expectVersions(techs, name, [version]);
    }
    expect(names(techs)).not.toContain('Lodash');
    expect(names(techs)).not.toContain('CKEditor');
  });
});
