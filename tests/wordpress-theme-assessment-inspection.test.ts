/**
 * Web Technology & Security Inspector
 * 調査の統括（executeInspection）での、WordPress のテーマの照合とデータの読み込み（v1.8.8 タスク T03。指示書 H6・§5.1）
 * (tests/wordpress-theme-assessment-inspection.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T03.md
 *
 * - データの読み込みは InspectionDependencies.loadWordPressThemeData?: () => Promise<unknown>（名前と形は固定）。
 *   WordPress を検出し、テーマが 1 つ以上あるときだけ呼ぶ。プラグインが無くても呼ぶ。渡さなければ照合しない
 * - 片方のデータが読めなくても、もう片方の照合は続け、その結果は変わらない
 * - 順番: style.css の読み取り → resolveWordPressThemes → 照合。結果は WpExtensionInfo.assessment
 * - wpAdvisoryData は、どちらかが読めれば付ける（プラグインが読めればプラグインのデータの値、読めなければテーマのデータの値）
 * - WordPress 本体の CVE の件数・最大 CVSS に足さない。SEC-WP-PLUGIN-CVE はテーマを数えない
 * - 読み込みの関数 createWordPressThemeDataLoader（src/detection/wordpress-data-loader.ts）は、
 *   chrome.runtime.getURL('data/wordpress-themes.json') の URL だけを fetch する（パッケージの中のファイル）
 *
 * データは合成（tests/helpers/wp-theme-data.ts）だけを使い、偽の fetch で渡す（ネットワークに出ない）。
 * WordPress 本体の照合は固定 DB（setupFiles）。ホストは *.example.test、版・CVE・slug はすべて合成の値。
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import * as loaderModule from '../src/detection/wordpress-data-loader';
import type { DetectedTechnology, DomSignals, InspectionReport, WpExtensionInfo } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';
import { canonicalThemeText, id22, mkPluginData, mkThemeData, uuid, type Rec } from './helpers/wp-theme-data';

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

const H = 'https://wp-theme-assess.example.test';
const PAGE_URL = `${H}/`;
const P = (slug: string, rest: string): string => `${H}/wp-content/plugins/${slug}/${rest}`;
const T = (slug: string, rest: string): string => `${H}/wp-content/themes/${slug}/${rest}`;

/** 固定 DB で既知の脆弱性に当たる WordPress 本体の版（固定 DB の wordpress の範囲 >= 5.8, < 5.8.3 の中） */
const CORE_VERSION = '5.8.2';

const EXT_ORIGIN = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
const THEME_DATA_PATH = 'data/wordpress-themes.json';
const PLUGIN_DATA_PATH = 'data/wordpress-plugins.json';

type Range = [string, 0 | 1, string, 0 | 1];
const ALL: Range = ['*', 1, '*', 1];
const R = (n: number, cve: string | 0, cvss: number, ranges: Range[], patched: string[] = [], info: 0 | 1 = 0): Rec => [id22(uuid(n)), cve, cvss, ranges, patched, info];

/** テーマのデータ（合成） */
const THEME_ROWS: Record<string, Rec[]> = {
  'old-parent': [R(1, '2026-20001', 7.5, [['*', 1, '2.0.0', 1]], ['2.0.1'])],
  'kid-theme': [R(2, '2026-20002', 5.4, [['*', 1, '1.0.0', 1]], ['1.0.1'])],
  'all-ver-theme': [R(3, '2026-20003', 6.1, [ALL])],
  'shared-slug': [R(7, '2026-20007', 6.5, [['*', 1, '5.0.0', 1]], ['5.0.1'])],
};
/** プラグインのデータ（合成。shared-slug と old-parent にテーマと別の記録） */
const PLUGIN_ROWS: Record<string, Rec[]> = {
  'shared-slug': [R(8, '2026-20008', 9.8, [['*', 1, '5.0.0', 1]], ['5.0.1'])],
  'old-parent': [R(9, '2026-20009', 8.1, [ALL])],
  'alpha-plug': [R(10, '2026-20010', 6.3, [['*', 1, '3.0.0', 1]], ['3.0.1'])],
};
/** 取得日時はプラグインとテーマで別の値（どちらの値が wpAdvisoryData に入ったか見分ける）。日付の直書きを避けて組み立てる */
const PLUGIN_FETCHED_AT = new Date(Date.UTC(2000, 0, 2, 3, 4, 5)).toISOString();
const THEME_FETCHED_AT = new Date(Date.UTC(2000, 0, 9, 3, 4, 5)).toISOString();
const themeData = () => mkThemeData(THEME_ROWS, { fetchedAt: THEME_FETCHED_AT });
const pluginData = () => mkPluginData(PLUGIN_ROWS, { fetchedAt: PLUGIN_FETCHED_AT });

const baseDom = (): DomSignals => ({
  url: PAGE_URL,
  title: 'WP theme assess',
  metaTags: [],
  scriptUrls: [],
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: [],
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
});

const wpDom = (options: { scripts?: string[]; links?: Array<[string, string]>; snippets?: string[] } = {}): DomSignals => ({
  ...baseDom(),
  metaTags: [{ name: 'generator', content: `WordPress ${CORE_VERSION}` }],
  scriptUrls: options.scripts ?? [],
  linkUrls: (options.links ?? []).map(([rel, href]) => ({ rel, href })),
  htmlSnippets: options.snippets ?? [],
});

/** テーマだけ（プラグインが 0）: old-parent 1.5.0（古い版の記録に当たる） */
const themeOnlyDom = (): DomSignals => wpDom({ scripts: [T('old-parent', 'js/a.js?ver=1.5.0')] });
/** プラグインだけ（テーマが 0） */
const pluginOnlyDom = (): DomSignals => wpDom({ scripts: [P('alpha-plug', 'js/a.js?ver=2.0.0')] });
/** 両方: プラグイン alpha-plug 2.0.0・テーマ old-parent 1.5.0 */
const bothDom = (): DomSignals => wpDom({ scripts: [P('alpha-plug', 'js/a.js?ver=2.0.0'), T('old-parent', 'js/a.js?ver=1.5.0')] });
/** WordPress ではないページ */
const nonWpDom = (): DomSignals => ({ ...baseDom(), scriptUrls: [`${H}/assets/themes/old-parent/a.js?ver=1.5.0`, `${H}/assets/app.js`] });

function deps(dom: DomSignals, extra: Partial<InspectionDependencies> = {}): InspectionDependencies {
  return {
    tab: { id: 83, url: PAGE_URL },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url: PAGE_URL, headers: { server: ['nginx'] }, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
    ...extra,
  };
}

/** loadWordPressThemeData を渡す（実装の前は型に無いので、型を外して渡す） */
const withThemeLoader = (load: () => Promise<unknown>, extra: Partial<InspectionDependencies> = {}): Partial<InspectionDependencies> =>
  ({ ...extra, loadWordPressThemeData: load }) as unknown as Partial<InspectionDependencies>;

function wordpressOf(report: InspectionReport): DetectedTechnology {
  const t = report.technologies.find((x) => x.technology === 'WordPress');
  if (!t) throw new Error('WordPress が検出されていません');
  return t;
}
const byName = (list: WpExtensionInfo[] | undefined, slug: string): WpExtensionInfo => {
  const hits = (list ?? []).filter((p) => p.name.toLowerCase() === slug.toLowerCase());
  expect(hits.length, `${slug} がちょうど 1 件あること`).toBe(1);
  return hits[0];
};
const themeOf = (r: InspectionReport, slug: string) => byName(wordpressOf(r).wpThemes, slug);
const pluginOf = (r: InspectionReport, slug: string) => byName(wordpressOf(r).wpPlugins, slug);
const matchedIds = (x: WpExtensionInfo): string[] => (x.assessment?.matched ?? []).map((m) => m.id);

/** 実行ごとに変わる項目（id・inspectedAt・durationMs）を除く */
function stable(report: InspectionReport): Record<string, unknown> {
  const r = JSON.parse(JSON.stringify(report)) as Record<string, unknown>;
  delete r.id;
  delete r.inspectedAt;
  delete r.durationMs;
  return r;
}
/** テーマの assessment を除いたレポート（テーマの照合の有無のほかが同じかを比べる） */
function withoutThemeAssessment(report: InspectionReport): Record<string, unknown> {
  const r = stable(report) as unknown as InspectionReport;
  for (const t of r.technologies) for (const th of t.wpThemes ?? []) delete (th as unknown as Record<string, unknown>).assessment;
  return r as unknown as Record<string, unknown>;
}
/** プラグインの assessment を除いたレポート */
function withoutPluginAssessment(report: InspectionReport): Record<string, unknown> {
  const r = stable(report) as unknown as InspectionReport;
  for (const t of r.technologies) for (const p of t.wpPlugins ?? []) delete (p as unknown as Record<string, unknown>).assessment;
  return r as unknown as Record<string, unknown>;
}

const okResponse = (body: string): Response => new Response(body, { status: 200, headers: { 'content-type': 'application/json' } });
function fakeFetch(respond: (url: string) => Response | Promise<Response>) {
  const urls: string[] = [];
  const fn = vi.fn(async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    urls.push(url);
    return respond(url);
  });
  return { fn: fn as unknown as typeof fetch, urls, mock: fn };
}
const getUrl = vi.fn((p: string) => `${EXT_ORIGIN}/${p}`);

/** グローバルの fetch を、呼ばれたら失敗するものにする（テストからネットワークに出ない） */
const globalFetch = vi.fn(async (..._args: unknown[]): Promise<Response> => {
  throw new Error('グローバルの fetch が呼ばれました（テストからネットワークに出てはいけません）');
});
function guardGlobalFetch(): void {
  globalFetch.mockClear();
  vi.stubGlobal('fetch', globalFetch);
}

type ThemeLoaderFactory = (options?: { fetchImpl?: typeof fetch; getUrl?: (p: string) => string }) => () => Promise<unknown>;
const createThemeLoader: ThemeLoaderFactory = (options) => {
  const fn = (loaderModule as unknown as { createWordPressThemeDataLoader?: ThemeLoaderFactory }).createWordPressThemeDataLoader;
  if (typeof fn !== 'function') throw new Error('createWordPressThemeDataLoader が src/detection/wordpress-data-loader.ts から export されていません');
  return fn(options);
};

afterEach(() => {
  vi.unstubAllGlobals();
  getUrl.mockClear();
});

// ---------------------------------------------------------------------------
// 読み込む条件
// ---------------------------------------------------------------------------

describe('§5.1: テーマのデータを読むのは、WordPress を検出し、テーマが 1 つ以上あるときだけ（プラグインが無くても読む）', () => {
  it('プラグインが 0 でテーマがあるサイト: テーマのデータを 1 回読み、プラグインのデータは読まない。テーマが照合される', async () => {
    guardGlobalFetch();
    const loadTheme = vi.fn().mockResolvedValue(themeData());
    const loadPlugin = vi.fn().mockResolvedValue(pluginData());
    const report = await executeInspection(deps(themeOnlyDom(), withThemeLoader(loadTheme, { loadWordPressPluginData: loadPlugin })));
    expect(loadTheme).toHaveBeenCalledTimes(1);
    expect(loadPlugin).not.toHaveBeenCalled();
    expect(wordpressOf(report).wpPlugins ?? []).toEqual([]);
    const t = themeOf(report, 'old-parent');
    expect(t.assessment?.status).toBe('needs-review');
    expect(matchedIds(t)).toEqual([uuid(1)]);
    expect(globalFetch).not.toHaveBeenCalled();
  });

  it('テーマが 2 つ（親と子）でも、読み込みは 1 回', async () => {
    const loadTheme = vi.fn().mockResolvedValue(themeData());
    const dom = wpDom({ scripts: [T('old-parent', 'js/a.js?ver=1.5.0'), T('kid-theme', 'js/b.js?ver=1.0.0')], snippets: ['wp-theme-old-parent wp-child-theme-kid-theme'] });
    const report = await executeInspection(deps(dom, withThemeLoader(loadTheme)));
    expect(loadTheme).toHaveBeenCalledTimes(1);
    expect(themeOf(report, 'old-parent').assessment).toBeDefined();
    expect(themeOf(report, 'kid-theme').assessment).toBeDefined();
  });

  it('WordPress ではないページでは呼ばない（陰性）', async () => {
    const loadTheme = vi.fn().mockResolvedValue(themeData());
    const report = await executeInspection(deps(nonWpDom(), withThemeLoader(loadTheme)));
    expect(report.technologies.some((t) => t.technology === 'WordPress')).toBe(false);
    expect(loadTheme).not.toHaveBeenCalled();
  });

  it('WordPress でもテーマが無い（プラグインだけ）ページでは呼ばない（陰性）', async () => {
    const loadTheme = vi.fn().mockResolvedValue(themeData());
    const report = await executeInspection(deps(pluginOnlyDom(), withThemeLoader(loadTheme, { loadWordPressPluginData: async () => pluginData() })));
    expect(wordpressOf(report).wpThemes ?? []).toEqual([]);
    expect(loadTheme).not.toHaveBeenCalled();
  });

  it('読み込みの関数を渡さない呼び出し元では照合せず、テーマに assessment を足さない（プラグインの読み込みを渡しても同じ）', async () => {
    const report = await executeInspection(deps(bothDom(), { loadWordPressPluginData: async () => pluginData() }));
    const themes = wordpressOf(report).wpThemes ?? [];
    expect(themes.length).toBeGreaterThan(0);
    for (const t of themes) expect(Object.prototype.hasOwnProperty.call(t, 'assessment'), t.name).toBe(false);
  });

  it('プラグインが 0 でテーマが読めたとき、wpAdvisoryData にテーマのデータの fetchedAt と notice が入る', async () => {
    const d = themeData();
    const report = await executeInspection(deps(themeOnlyDom(), withThemeLoader(async () => d)));
    expect(wordpressOf(report).wpAdvisoryData).toEqual({ fetchedAt: d.fetchedAt, notice: d.notice });
  });
});

// ---------------------------------------------------------------------------
// 片方のデータだけ読めないとき、もう片方の結果が変わらない
// ---------------------------------------------------------------------------

describe('片方のデータだけ読めないとき、もう片方の結果が変わらない', () => {
  const themeFailures: Array<[string, () => Promise<unknown>]> = [
    ['例外', async () => { throw new Error('theme load failed'); }],
    ['null', async () => null],
    ['plugins.json の形', async () => pluginData()],
    ['schemaVersion の違い', async () => ({ ...themeData(), schemaVersion: 2 })],
  ];

  it.each(themeFailures)('テーマのデータが読めない（%s）: テーマはすべて unavailable、プラグインの結果・wpAdvisoryData・ほかの結果はテーマの読み込みを渡さないときと同じ', async (_label, load) => {
    const baseline = await executeInspection(deps(bothDom(), { loadWordPressPluginData: async () => pluginData() }));
    const report = await executeInspection(deps(bothDom(), withThemeLoader(load, { loadWordPressPluginData: async () => pluginData() })));
    const themes = wordpressOf(report).wpThemes ?? [];
    expect(themes.length).toBeGreaterThan(0);
    for (const t of themes) {
      expect(t.assessment?.status, t.name).toBe('unavailable');
      expect(t.assessment?.matched, t.name).toEqual([]);
    }
    // 前提: プラグインは照合されている
    expect(pluginOf(report, 'alpha-plug').assessment?.status).toBe('needs-review');
    expect(wordpressOf(report).wpPlugins).toEqual(wordpressOf(baseline).wpPlugins);
    expect(wordpressOf(report).wpAdvisoryData).toEqual({ fetchedAt: PLUGIN_FETCHED_AT, notice: pluginData().notice });
    expect(withoutThemeAssessment(report)).toEqual(withoutThemeAssessment(baseline));
  });

  const pluginFailures: Array<[string, () => Promise<unknown>]> = [
    ['例外', async () => { throw new Error('plugin load failed'); }],
    ['null', async () => null],
    ['themes.json の形', async () => themeData()],
  ];

  it.each(pluginFailures)('プラグインのデータが読めない（%s）: プラグインはすべて unavailable、テーマの結果は両方読めたときと同じ。wpAdvisoryData はテーマのデータの値', async (_label, load) => {
    const both = await executeInspection(deps(bothDom(), withThemeLoader(async () => themeData(), { loadWordPressPluginData: async () => pluginData() })));
    const report = await executeInspection(deps(bothDom(), withThemeLoader(async () => themeData(), { loadWordPressPluginData: load })));
    for (const p of wordpressOf(report).wpPlugins ?? []) expect(p.assessment?.status, p.name).toBe('unavailable');
    // 前提: テーマは照合されている
    expect(themeOf(report, 'old-parent').assessment?.status).toBe('needs-review');
    expect(wordpressOf(report).wpThemes).toEqual(wordpressOf(both).wpThemes);
    expect(wordpressOf(report).wpAdvisoryData).toEqual({ fetchedAt: THEME_FETCHED_AT, notice: themeData().notice });
  });

  it('プラグインのデータが読めないとき、ほかの結果（プラグインの照合のほか）はテーマの照合の結果を含めて、両方読めたときと同じ', async () => {
    const both = await executeInspection(deps(bothDom(), withThemeLoader(async () => themeData(), { loadWordPressPluginData: async () => pluginData() })));
    const report = await executeInspection(
      deps(bothDom(), withThemeLoader(async () => themeData(), { loadWordPressPluginData: async () => { throw new Error('x'); } }))
    );
    const a = withoutPluginAssessment(report) as unknown as InspectionReport;
    const b = withoutPluginAssessment(both) as unknown as InspectionReport;
    // wpAdvisoryData（どちらのデータの値か）と、プラグインの指摘（SEC-WP-PLUGIN-CVE）の有無は違ってよい
    for (const r of [a, b]) {
      for (const t of r.technologies) delete (t as unknown as Record<string, unknown>).wpAdvisoryData;
      r.securityChecks = r.securityChecks.filter((c) => c.checkId !== 'SEC-WP-PLUGIN-CVE');
      delete (r as unknown as Record<string, unknown>).summary;
    }
    expect(a.technologies).toEqual(b.technologies);
  });

  it('両方とも読めないとき: プラグインもテーマも unavailable、wpAdvisoryData は無い、調査は成功する', async () => {
    const report = await executeInspection(
      deps(bothDom(), withThemeLoader(async () => { throw new Error('t'); }, { loadWordPressPluginData: async () => null }))
    );
    const wp = wordpressOf(report);
    for (const x of [...(wp.wpPlugins ?? []), ...(wp.wpThemes ?? [])]) expect(x.assessment?.status, x.name).toBe('unavailable');
    expect(wp.wpAdvisoryData).toBeUndefined();
  });

  it('両方とも読めたとき: wpAdvisoryData はどちらかのデータの値（fetchedAt と notice）', async () => {
    const report = await executeInspection(deps(bothDom(), withThemeLoader(async () => themeData(), { loadWordPressPluginData: async () => pluginData() })));
    const info = wordpressOf(report).wpAdvisoryData;
    expect([PLUGIN_FETCHED_AT, THEME_FETCHED_AT]).toContain(info?.fetchedAt);
    expect(info?.notice).toEqual(pluginData().notice);
  });
});

// ---------------------------------------------------------------------------
// 同じ slug のプラグインとテーマ（取り違えない）
// ---------------------------------------------------------------------------

describe('同じ slug のプラグインとテーマで、データを取り違えない', () => {
  it('プラグイン shared-slug にはプラグインの記録だけ、テーマ shared-slug にはテーマの記録だけが入る', async () => {
    const dom = wpDom({ scripts: [P('shared-slug', 'js/p.js?ver=4.0.0'), T('shared-slug', 'js/t.js?ver=4.0.0')] });
    const report = await executeInspection(deps(dom, withThemeLoader(async () => themeData(), { loadWordPressPluginData: async () => pluginData() })));
    expect(matchedIds(pluginOf(report, 'shared-slug'))).toEqual([uuid(8)]);
    expect(matchedIds(themeOf(report, 'shared-slug'))).toEqual([uuid(7)]);
  });

  it('データの読み込みの関数を入れ替えて渡しても（テーマにプラグインのデータ）、照合しない（unavailable）', async () => {
    const dom = wpDom({ scripts: [P('shared-slug', 'js/p.js?ver=4.0.0'), T('shared-slug', 'js/t.js?ver=4.0.0')] });
    const report = await executeInspection(deps(dom, withThemeLoader(async () => pluginData(), { loadWordPressPluginData: async () => themeData() })));
    expect(pluginOf(report, 'shared-slug').assessment?.status).toBe('unavailable');
    expect(themeOf(report, 'shared-slug').assessment?.status).toBe('unavailable');
  });

  it('テーマの該当は、プラグインの指摘 SEC-WP-PLUGIN-CVE に数えない（テーマだけのサイトでプラグインの指摘が出ない）', async () => {
    const report = await executeInspection(deps(themeOnlyDom(), withThemeLoader(async () => themeData(), { loadWordPressPluginData: async () => pluginData() })));
    expect(themeOf(report, 'old-parent').assessment?.status).toBe('needs-review');
    expect(report.securityChecks.filter((c) => c.checkId === 'SEC-WP-PLUGIN-CVE')).toEqual([]);
  });

  it('プラグインだけのサイトでは、テーマの読み込みを渡しても、プラグインの照合・SEC-WP-PLUGIN-CVE・レポートが渡さないときと同じ', async () => {
    const before = await executeInspection(deps(pluginOnlyDom(), { loadWordPressPluginData: async () => pluginData() }));
    const after = await executeInspection(deps(pluginOnlyDom(), withThemeLoader(async () => themeData(), { loadWordPressPluginData: async () => pluginData() })));
    const pick = (r: InspectionReport) => r.securityChecks.filter((c) => c.checkId === 'SEC-WP-PLUGIN-CVE');
    expect(pick(before).length).toBe(1);
    expect(pick(after)).toEqual(pick(before));
    expect(stable(after)).toEqual(stable(before));
  });
});

// ---------------------------------------------------------------------------
// 順番: style.css の読み取り → resolveWordPressThemes → 照合（規則 4 を含む）
// ---------------------------------------------------------------------------

describe('§5.1 の順番: style.css の読み取り → resolveWordPressThemes → 照合', () => {
  type StyleHeader = { slug: string; version: string | null; template: string | null };
  const reader = (headers: StyleHeader[]) => vi.fn(async (_tabId: number, _urls: string[]) => headers);
  const withReader = (fn: (tabId: number, urls: string[]) => Promise<StyleHeader[]>, extra: Partial<InspectionDependencies>) =>
    ({ ...extra, fetchThemeStyleHeaders: fn }) as unknown as Partial<InspectionDependencies>;

  /** 親 old-parent と子 kid-theme の style.css が ?ver=1.0.0（親の ?ver= が子の版と同じ） */
  const parentChildDom = (snippets: string[] = []) =>
    wpDom({
      links: [
        ['stylesheet', T('old-parent', 'style.css?ver=1.0.0')],
        ['stylesheet', T('kid-theme', 'style.css?ver=1.0.0')],
      ],
      snippets,
    });

  it('前提（陽性の対照）: テーマが 1 つで ?ver=1.0.0 なら、その版で古い版の記録に当たる', async () => {
    const dom = wpDom({ links: [['stylesheet', T('old-parent', 'style.css?ver=1.0.0')]] });
    const report = await executeInspection(deps(dom, withThemeLoader(async () => themeData())));
    expect(themeOf(report, 'old-parent').assessment?.status).toBe('needs-review');
    expect(matchedIds(themeOf(report, 'old-parent'))).toEqual([uuid(1)]);
  });

  it('規則 4 で版不明になった親テーマ（class で親子が分かり、?ver= が子の版と同じ）は、古い版の脆弱性に当たらない', async () => {
    const report = await executeInspection(deps(parentChildDom(['wp-theme-old-parent wp-child-theme-kid-theme']), withThemeLoader(async () => themeData())));
    const parent = themeOf(report, 'old-parent');
    expect(parent.versionStatus).toBe('unknown');
    expect(parent.assessment?.status).toBe('version-unknown');
    expect(parent.assessment?.matchedCount).toBe(0);
    expect(matchedIds(parent)).not.toContain(uuid(1));
    const child = themeOf(report, 'kid-theme');
    expect(child.parentTheme).toBe('old-parent');
    expect(child.assessment?.status).toBe('needs-review');
    expect(matchedIds(child)).toEqual([uuid(2)]);
  });

  it('規則 4（親子が分からず同じ版が 2 つ）でも、どちらも古い版の脆弱性に当たらない', async () => {
    const report = await executeInspection(deps(parentChildDom(), withThemeLoader(async () => themeData())));
    for (const slug of ['old-parent', 'kid-theme']) {
      expect(themeOf(report, slug).assessment?.status, slug).toBe('version-unknown');
      expect(themeOf(report, slug).assessment?.matchedCount, slug).toBe(0);
    }
  });

  it('style.css の版が読めたら、その版で照合する（親 4.2.1 → no-match、子 1.0.0 → 子の記録）', async () => {
    const read = reader([
      { slug: 'old-parent', version: '4.2.1', template: null },
      { slug: 'kid-theme', version: '1.0.0', template: 'old-parent' },
    ]);
    const report = await executeInspection(deps(parentChildDom(), withReader(read, withThemeLoader(async () => themeData()))));
    expect(read).toHaveBeenCalledTimes(1);
    const parent = themeOf(report, 'old-parent');
    expect(parent.versionSource).toBe('style-css');
    expect(parent.version).toBe('4.2.1');
    expect(parent.assessment?.status).toBe('no-match');
    expect(themeOf(report, 'kid-theme').assessment?.status).toBe('needs-review');
  });

  it('style.css の Template で足された親（URL に出ない）も照合する（全版対象の記録だけ）', async () => {
    const dom = wpDom({ links: [['stylesheet', T('kid-theme', 'style.css?ver=1.2.0')]] });
    const read = reader([{ slug: 'kid-theme', version: '1.2.0', template: 'all-ver-theme' }]);
    const report = await executeInspection(deps(dom, withReader(read, withThemeLoader(async () => themeData()))));
    const parent = themeOf(report, 'all-ver-theme');
    expect(parent.assessment?.status).toBe('version-unknown');
    expect(matchedIds(parent)).toEqual([uuid(3)]);
    expect(themeOf(report, 'kid-theme').assessment?.status).toBe('no-match');
  });

  it('style.css の読み取りが例外でも、テーマは照合される（調査は続く）', async () => {
    const dom = wpDom({ links: [['stylesheet', T('old-parent', 'style.css?ver=1.5.0')]] });
    const read = vi.fn(async () => {
      throw new Error('read failed');
    });
    const report = await executeInspection(deps(dom, withReader(read, withThemeLoader(async () => themeData()))));
    expect(themeOf(report, 'old-parent').assessment?.status).toBe('needs-review');
  });
});

// ---------------------------------------------------------------------------
// H6: WordPress 本体の CVE の件数・最大 CVSS に足さない
// ---------------------------------------------------------------------------

describe('H6: WordPress 本体の advisories・maxCvss・件数が、テーマの照合の前後で変わらない', () => {
  it('本体の照合の結果・SEC-CVE- の指摘・脆弱なライブラリの数が同じで、テーマの CVE が本体に混ざらない', async () => {
    const before = await executeInspection(deps(themeOnlyDom()));
    const after = await executeInspection(deps(themeOnlyDom(), withThemeLoader(async () => themeData())));
    const b = wordpressOf(before);
    const a = wordpressOf(after);
    // 前提: 固定 DB で本体に既知の脆弱性が当たり、テーマにも該当がある
    expect(b.version).toBe(CORE_VERSION);
    expect((b.advisories ?? []).length).toBeGreaterThan(0);
    expect(themeOf(after, 'old-parent').assessment?.status).toBe('needs-review');

    expect(a.advisories).toEqual(b.advisories);
    expect(a.maxCvss).toEqual(b.maxCvss);
    expect(a.advisoryMatchStatus).toEqual(b.advisoryMatchStatus);
    expect(a.productAdvisoryCount).toEqual(b.productAdvisoryCount);
    expect(after.summary.librarySecurity).toEqual(before.summary.librarySecurity);
    const cveChecks = (r: InspectionReport) => r.securityChecks.filter((c) => c.checkId.startsWith('SEC-CVE-'));
    expect(cveChecks(after)).toEqual(cveChecks(before));
    expect(JSON.stringify(a.advisories ?? [])).not.toContain('CVE-2026-20001');
    expect(JSON.stringify(cveChecks(after))).not.toContain('CVE-2026-20001');
  });
});

// ---------------------------------------------------------------------------
// 読み込みの関数（パッケージの中の URL だけ）
// ---------------------------------------------------------------------------

describe('createWordPressThemeDataLoader: パッケージの中の data/wordpress-themes.json だけを読む', () => {
  const THEME_TEXT = canonicalThemeText(themeData());

  it('getUrl に data/wordpress-themes.json を渡し、その URL だけを fetch して JSON を返す', async () => {
    const ff = fakeFetch(() => okResponse(THEME_TEXT));
    const load = createThemeLoader({ fetchImpl: ff.fn, getUrl });
    const data = await load();
    expect(getUrl).toHaveBeenCalledWith(THEME_DATA_PATH);
    expect(ff.urls).toEqual([`${EXT_ORIGIN}/${THEME_DATA_PATH}`]);
    expect(data).toEqual(JSON.parse(THEME_TEXT));
  });

  it('プラグインの読み込みの関数とは別のファイルを読む（プラグインの関数は今までどおり data/wordpress-plugins.json）', async () => {
    const ff = fakeFetch((u) => okResponse(u.endsWith(THEME_DATA_PATH) ? THEME_TEXT : JSON.stringify(pluginData())));
    await createThemeLoader({ fetchImpl: ff.fn, getUrl })();
    await loaderModule.createWordPressPluginDataLoader({ fetchImpl: ff.fn, getUrl })();
    expect(ff.urls).toEqual([`${EXT_ORIGIN}/${THEME_DATA_PATH}`, `${EXT_ORIGIN}/${PLUGIN_DATA_PATH}`]);
  });

  it('getUrl を渡さなければ chrome.runtime.getURL を使う（呼んだ時点の chrome を見る）', async () => {
    const chromeGetUrl = vi.fn((p: string) => `${EXT_ORIGIN}/${p}`);
    vi.stubGlobal('chrome', { runtime: { getURL: chromeGetUrl } });
    const ff = fakeFetch(() => okResponse(THEME_TEXT));
    await createThemeLoader({ fetchImpl: ff.fn })();
    expect(chromeGetUrl).toHaveBeenCalledWith(THEME_DATA_PATH);
    expect(ff.urls).toEqual([`${EXT_ORIGIN}/${THEME_DATA_PATH}`]);
  });

  it('404・壊れた JSON・fetch の例外では、拒否された Promise になる（調査の側で unavailable にする）', async () => {
    const cases: Array<() => Response | Promise<Response>> = [
      () => new Response('not found', { status: 404 }),
      () => okResponse('{"schemaVersion": 1, "themes": {'),
      () => {
        throw new TypeError('Failed to fetch');
      },
    ];
    for (const respond of cases) {
      const ff = fakeFetch(respond);
      await expect(createThemeLoader({ fetchImpl: ff.fn, getUrl })()).rejects.toBeTruthy();
    }
  });

  it('chrome.runtime.getURL が無い環境では fetch せず、拒否された Promise になる', async () => {
    vi.stubGlobal('chrome', undefined);
    const ff = fakeFetch(() => okResponse(THEME_TEXT));
    await expect(createThemeLoader({ fetchImpl: ff.fn })()).rejects.toBeTruthy();
    expect(ff.mock).not.toHaveBeenCalled();
  });

  it('偽の fetch の 404 経由: テーマはすべて unavailable で、テーマの照合のほかは読み込みを渡さないときと同じ', async () => {
    guardGlobalFetch();
    const ff = fakeFetch(() => new Response('not found', { status: 404 }));
    const report = await executeInspection(deps(themeOnlyDom(), withThemeLoader(createThemeLoader({ fetchImpl: ff.fn, getUrl }))));
    for (const t of wordpressOf(report).wpThemes ?? []) expect(t.assessment?.status, t.name).toBe('unavailable');
    expect(wordpressOf(report).wpAdvisoryData).toBeUndefined();
    expect(ff.urls).toEqual([`${EXT_ORIGIN}/${THEME_DATA_PATH}`]);
    expect(globalFetch).not.toHaveBeenCalled();
    const baseline = await executeInspection(deps(themeOnlyDom()));
    expect(withoutThemeAssessment(report)).toEqual(withoutThemeAssessment(baseline));
  });

  it('偽の fetch で読めたとき（陽性の対照）: 照合され、wpAdvisoryData が入る', async () => {
    guardGlobalFetch();
    const ff = fakeFetch(() => okResponse(THEME_TEXT));
    const report = await executeInspection(deps(themeOnlyDom(), withThemeLoader(createThemeLoader({ fetchImpl: ff.fn, getUrl }))));
    expect(themeOf(report, 'old-parent').assessment?.status).toBe('needs-review');
    expect(wordpressOf(report).wpAdvisoryData?.fetchedAt).toBe(THEME_FETCHED_AT);
    expect(globalFetch).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// 静的な確認（service worker が渡し、データを import しない）
// ---------------------------------------------------------------------------

describe('§5.1: 読み込みの場所（ソースの静的な確認）', () => {
  const read = (rel: string): string => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
  const stripComments = (src: string): string => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');

  it('InspectionDependencies に省略可の loadWordPressThemeData?: () => Promise<unknown> がある', () => {
    const src = stripComments(read('src/background/service-worker.ts'));
    expect(src).toMatch(/loadWordPressThemeData\?\s*:\s*\(\s*\)\s*=>\s*Promise<unknown>/);
  });

  it('runInspection で読み込みの関数を渡し、テーマのデータを import しない（動的な import() も使わない）', () => {
    const src = stripComments(read('src/background/service-worker.ts'));
    const start = src.indexOf('async function runInspection');
    expect(start).toBeGreaterThanOrEqual(0);
    const body = src.slice(start, src.indexOf('\n}\n', start));
    expect(body).toMatch(/\bloadWordPressThemeData\s*(:|,|\})/);
    expect(src).not.toMatch(/import[^;]*wordpress-themes\.json/);
    expect(src).not.toMatch(/import[^;]*themes\.json/);
    expect(src).not.toMatch(/\bimport\s*\(/);
  });

  it('読み込みの関数のファイルに外部の URL が無く、テーマのデータのパスがある', () => {
    const raw = read('src/detection/wordpress-data-loader.ts');
    expect(raw).not.toMatch(/https?:\/\//);
    expect(stripComments(raw)).toContain(THEME_DATA_PATH);
  });

  it('popup・dashboard・書き出しは、テーマのデータを import しない', () => {
    for (const d of ['src/popup', 'src/dashboard', 'src/export']) {
      const abs = path.join(REPO_ROOT, d);
      if (!fs.existsSync(abs)) continue;
      for (const f of fs.readdirSync(abs, { recursive: true }) as string[]) {
        if (!/\.(ts|tsx|js|mjs)$/.test(f)) continue;
        const src = fs.readFileSync(path.join(abs, f), 'utf-8');
        expect(src, `${d}/${f}`).not.toMatch(/wordpress-themes\.json/);
        expect(src, `${d}/${f}`).not.toMatch(/advisories\/wordpress\/themes/);
      }
    }
  });
});
