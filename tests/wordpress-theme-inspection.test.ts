/**
 * Web Technology & Security Inspector
 * 調査の統括（executeInspection）での、テーマの style.css の読み取りと版・親子の決め方（タスク T01。指示書 H1〜H4・§3.1・§3.3）
 * (tests/wordpress-theme-inspection.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T01.md
 *
 * - 読み取りは InspectionDependencies.fetchThemeStyleHeaders?: (tabId, urls) => Promise<Array<{ slug, version, template }>>（名前と形は固定）
 * - 対象の URL: link の rel に stylesheet を含み、ページと同じオリジンで、パスが /wp-content/themes/<slug>/style.css で終わるもの。重複を除いて最大 5 つ
 * - WordPress を検出し、対象が 1 つ以上あるときだけ呼ぶ
 * - 読み取りの失敗・例外でもレポートができる。渡さないときの結果は、§3.3 の規則 4 のほかは今と同じ
 * - レポート・履歴・書き出しに style.css の本文（目印の文字列）が残らない
 * ホストは *.example.test。版はどれも合成のテーマ・プラグインの版。
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractWordPressExtensions } from '../src/detection/engine';
import { exportReportToCsv } from '../src/export/csv';
import { exportReportToJson } from '../src/export/json';
import { generateMarkdownReport } from '../src/export/markdown';
import type { DetectedTechnology, DomSignals, InspectionReport, WpExtensionInfo } from '../src/shared/types';
import { cssResponse, withFakeThemePage, type PageRespond } from './helpers/theme-style-page';

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

const H = 'https://wp-theme.example.test';
const PAGE_URL = `${H}/`;
const TAB_ID = 7301;
/** WordPress 本体の版（合成。テーマの版と重ならない値） */
const CORE_VERSION = '6.8.1';
const THEME_CSS = (slug: string): string => `${H}/wp-content/themes/${slug}/style.css`;

type StyleHeader = { slug: string; version: string | null; template: string | null };
type FetchThemeStyleHeaders = (tabId: number, urls: string[]) => Promise<StyleHeader[]>;

const baseDom = (): DomSignals => ({
  url: PAGE_URL,
  title: 'WP themes',
  metaTags: [],
  scriptUrls: [],
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: [],
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
});

/** WordPress 本体（generator）＋ link（rel, href）＋ class（htmlSnippets）＋ script */
const wpDom = (
  links: Array<[string, string]>,
  options: { snippets?: string[]; scripts?: string[]; generator?: boolean } = {}
): DomSignals => ({
  ...baseDom(),
  metaTags: options.generator === false ? [] : [{ name: 'generator', content: `WordPress ${CORE_VERSION}` }],
  linkUrls: links.map(([rel, href]) => ({ rel, href })),
  htmlSnippets: options.snippets ?? [],
  scriptUrls: options.scripts ?? [],
});

function deps(dom: DomSignals, extra: Partial<InspectionDependencies> = {}): InspectionDependencies {
  return {
    tab: { id: TAB_ID, url: PAGE_URL },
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

/** 偽の読み取り。呼ばれた tabId と URL を記録し、決めた結果を返す */
function fakeReader(result: StyleHeader[] | ((urls: string[]) => StyleHeader[]) = []) {
  const calls: Array<{ tabId: number; urls: string[] }> = [];
  const fn = vi.fn(async (tabId: number, urls: string[]) => {
    calls.push({ tabId, urls: [...urls] });
    return typeof result === 'function' ? result(urls) : result;
  });
  return { fn: fn as unknown as FetchThemeStyleHeaders, calls, mock: fn };
}

const withReader = (fn: FetchThemeStyleHeaders): Partial<InspectionDependencies> =>
  ({ fetchThemeStyleHeaders: fn }) as unknown as Partial<InspectionDependencies>;

function wordpressOf(report: InspectionReport): DetectedTechnology {
  const t = report.technologies.find((x) => x.technology === 'WordPress');
  if (!t) throw new Error('WordPress が検出されていません');
  return t;
}

function themeOf(report: InspectionReport, slug: string): WpExtensionInfo {
  const hits = (wordpressOf(report).wpThemes ?? []).filter((t) => t.name.toLowerCase() === slug.toLowerCase());
  expect(hits.length, `${slug} がちょうど 1 件あること`).toBe(1);
  return hits[0];
}

/** 実行ごとに変わる項目を除いたレポート */
function stable(report: InspectionReport): unknown {
  const r = JSON.parse(JSON.stringify(report)) as Record<string, unknown>;
  delete r.id;
  delete r.inspectedAt;
  delete r.durationMs;
  return r;
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// 対象の URL（§3.1）
// ---------------------------------------------------------------------------

describe('§3.1: 読み取りの対象の URL', () => {
  it('同じオリジンの /wp-content/themes/x/style.css?ver=1 は対象（URL は href のまま、タブの ID と一緒に渡す）', async () => {
    const target = `${THEME_CSS('x')}?ver=1`;
    const r = fakeReader();
    await executeInspection(deps(wpDom([['stylesheet', target]]), withReader(r.fn)));
    expect(r.calls.length).toBe(1);
    expect(r.calls[0].tabId).toBe(TAB_ID);
    expect(r.calls[0].urls).toEqual([target]);
  });

  it('別オリジン・別のスキーム・/themes/x/css/style.css・/themes/x/blocks/b/style.css・/plugins/x/style.css・style.min.css・rel が stylesheet でないものは対象外（陰性）', async () => {
    const target = `${THEME_CSS('x')}?ver=1`;
    const r = fakeReader();
    await executeInspection(
      deps(
        wpDom([
          ['stylesheet', target],
          ['stylesheet', 'https://cdn.example.test/wp-content/themes/y/style.css?ver=1'],
          ['stylesheet', 'http://wp-theme.example.test/wp-content/themes/z/style.css?ver=1'],
          ['stylesheet', `${H}/wp-content/themes/x/css/style.css?ver=1`],
          ['stylesheet', `${H}/wp-content/themes/x/blocks/b/style.css?ver=1`],
          ['stylesheet', `${H}/wp-content/plugins/x/style.css?ver=1`],
          ['stylesheet', `${H}/wp-content/themes/w/style.min.css?ver=1`],
          ['preload', `${H}/wp-content/themes/v/style.css?ver=1`],
        ]),
        withReader(r.fn)
      )
    );
    expect(r.calls.length).toBe(1);
    expect(r.calls[0].urls).toEqual([target]);
  });

  it('サブディレクトリの WordPress（/blog/wp-content/themes/x/style.css）も対象', async () => {
    const target = `${H}/blog/wp-content/themes/x/style.css?ver=1`;
    const r = fakeReader();
    await executeInspection(deps(wpDom([['stylesheet', target]]), withReader(r.fn)));
    expect(r.calls[0]?.urls).toEqual([target]);
  });

  it('相対の href はページの URL で絶対の URL にして渡す（クエリはそのまま）', async () => {
    const r = fakeReader();
    await executeInspection(deps(wpDom([['stylesheet', '/wp-content/themes/x/style.css?ver=1&a=b']]), withReader(r.fn)));
    expect(r.calls[0]?.urls).toEqual([`${H}/wp-content/themes/x/style.css?ver=1&a=b`]);
  });

  it('同じ URL が 2 回あれば 1 回だけ渡す（候補が複数）', async () => {
    const target = `${THEME_CSS('x')}?ver=1`;
    const r = fakeReader();
    await executeInspection(deps(wpDom([['stylesheet', target], ['stylesheet', target]]), withReader(r.fn)));
    expect(r.calls[0]?.urls).toEqual([target]);
  });

  it('親と子の 2 つがあれば両方を 1 回の呼び出しで渡す（候補が複数）', async () => {
    const p = `${THEME_CSS('p')}?ver=1.0.0`;
    const c = `${THEME_CSS('c')}?ver=1.0.0`;
    const r = fakeReader();
    await executeInspection(deps(wpDom([['stylesheet', p], ['stylesheet', c]]), withReader(r.fn)));
    expect(r.calls.length).toBe(1);
    expect([...r.calls[0].urls].sort()).toEqual([p, c].sort());
  });

  it('対象が 6 つあれば 5 つまで（重複なし・どれも対象の URL）', async () => {
    const six = ['t1', 't2', 't3', 't4', 't5', 't6'].map((s) => `${THEME_CSS(s)}?ver=1`);
    const r = fakeReader();
    await executeInspection(deps(wpDom(six.map((u) => ['stylesheet', u] as [string, string])), withReader(r.fn)));
    expect(r.calls.length).toBe(1);
    const urls = r.calls[0].urls;
    expect(urls.length).toBe(5);
    expect(new Set(urls).size).toBe(5);
    for (const u of urls) expect(six).toContain(u);
  });
});

describe('§3.1: 呼ばないページ（陰性）', () => {
  it('WordPress でないページでは呼ばない', async () => {
    const r = fakeReader();
    const report = await executeInspection(
      deps(wpDom([['stylesheet', `${H}/assets/style.css?ver=1`]], { generator: false, scripts: [`${H}/assets/app.js`] }), withReader(r.fn))
    );
    expect(report.technologies.some((t) => t.technology === 'WordPress')).toBe(false);
    expect(r.mock).not.toHaveBeenCalled();
  });

  it('WordPress でも、テーマの style.css の link が無ければ呼ばない（テーマは script だけ）', async () => {
    const r = fakeReader();
    const report = await executeInspection(
      deps(wpDom([], { scripts: [`${H}/wp-content/themes/x/js/app.js?ver=2.1.0`] }), withReader(r.fn))
    );
    expect((wordpressOf(report).wpThemes ?? []).length).toBe(1);
    expect(r.mock).not.toHaveBeenCalled();
  });

  it('WordPress でも、対象が別オリジンだけなら呼ばない', async () => {
    const r = fakeReader();
    await executeInspection(
      deps(wpDom([['stylesheet', 'https://cdn.example.test/wp-content/themes/y/style.css?ver=1']]), withReader(r.fn))
    );
    expect(r.mock).not.toHaveBeenCalled();
  });

  it('WordPress でテーマも無いページでは呼ばない', async () => {
    const r = fakeReader();
    await executeInspection(deps(wpDom([]), withReader(r.fn)));
    expect(r.mock).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// 読み取りの結果を使う（§3.3。表の行 1・2 を調査の統括で）
// ---------------------------------------------------------------------------

describe('§3.3: 調査の統括で、読み取りと class を使う', () => {
  const p = `${THEME_CSS('p')}?ver=1.0.0`;
  const c = `${THEME_CSS('c')}?ver=1.0.0`;

  it('表の行 1: style.css が両方読めた → p 4.2.1、c 1.0.0（親 p）、出どころは style-css', async () => {
    const r = fakeReader([
      { slug: 'p', version: '4.2.1', template: null },
      { slug: 'c', version: '1.0.0', template: 'p' },
    ]);
    const report = await executeInspection(deps(wpDom([['stylesheet', p], ['stylesheet', c]]), withReader(r.fn)));
    expect(themeOf(report, 'p').version).toBe('4.2.1');
    expect(themeOf(report, 'p').versionSource).toBe('style-css');
    expect(themeOf(report, 'c').version).toBe('1.0.0');
    expect(themeOf(report, 'c').versionSource).toBe('style-css');
    expect(themeOf(report, 'c').parentTheme).toBe('p');
  });

  it('表の行 2: 読めない。htmlSnippets の class（body の class を空白で区切る）に wp-theme-p wp-child-theme-c → p 版不明、c 1.0.0（親 p）', async () => {
    const r = fakeReader([]);
    const report = await executeInspection(
      deps(wpDom([['stylesheet', p], ['stylesheet', c]], { snippets: ['home page-template wp-theme-p wp-child-theme-c', 'wp-site-blocks'] }), withReader(r.fn))
    );
    expect(themeOf(report, 'p').versionStatus).toBe('unknown');
    expect(themeOf(report, 'p').version ?? null).toBeNull();
    expect(themeOf(report, 'c').version).toBe('1.0.0');
    expect(themeOf(report, 'c').versionSource).toBe('asset-ver');
    expect(themeOf(report, 'c').parentTheme).toBe('p');
  });

  it('読み取りの結果は、WordPress 本体の版・プラグインの結果を変えない', async () => {
    const dom = wpDom([['stylesheet', p], ['stylesheet', c]], { scripts: [`${H}/wp-content/plugins/alpha-forms/js/f.js?ver=2.2.0`] });
    const withRead = await executeInspection(
      deps(dom, withReader(fakeReader([{ slug: 'p', version: '4.2.1', template: null }, { slug: 'c', version: '1.0.0', template: 'p' }]).fn))
    );
    const without = await executeInspection(deps(wpDom([['stylesheet', p], ['stylesheet', c]], { scripts: [`${H}/wp-content/plugins/alpha-forms/js/f.js?ver=2.2.0`] })));
    expect(wordpressOf(withRead).version).toBe(wordpressOf(without).version);
    expect(wordpressOf(withRead).wpPlugins).toEqual(wordpressOf(without).wpPlugins);
    expect(wordpressOf(withRead).advisories).toEqual(wordpressOf(without).advisories);
  });
});

// ---------------------------------------------------------------------------
// 失敗・例外・渡さないとき（§3.1・§6 T01）
// ---------------------------------------------------------------------------

describe('§3.1: 読み取りの失敗・例外でもレポートができる', () => {
  const p = `${THEME_CSS('p')}?ver=1.0.0`;
  const c = `${THEME_CSS('c')}?ver=1.0.0`;
  const dom = () => wpDom([['stylesheet', p], ['stylesheet', c]], { snippets: ['wp-theme-p wp-child-theme-c'] });

  const failing: Array<[string, () => FetchThemeStyleHeaders]> = [
    ['拒否（Promise.reject）', () => (async () => Promise.reject(new Error('read failed'))) as FetchThemeStyleHeaders],
    [
      '同期の例外',
      () =>
        (() => {
          throw new Error('sync throw');
        }) as unknown as FetchThemeStyleHeaders,
    ],
    ['null を返す', () => (async () => null) as unknown as FetchThemeStyleHeaders],
    ['配列でない値を返す', () => (async () => ({ slug: 'p', version: '9.9.9' })) as unknown as FetchThemeStyleHeaders],
  ];

  it.each(failing)('%s → レポートができ、読み取りなし（空の配列）と同じ結果になる', async (_label, make) => {
    const failed = await executeInspection(deps(dom(), withReader(make())));
    const empty = await executeInspection(deps(dom(), withReader(fakeReader([]).fn)));
    expect(failed.technologies.length).toBeGreaterThan(0);
    expect(stable(failed)).toEqual(stable(empty));
    expect(themeOf(failed, 'p').version ?? null).toBeNull();
    expect(themeOf(failed, 'c').version).toBe('1.0.0');
  });

  it('読み取りなし（空の配列）と、fetchThemeStyleHeaders を渡さないときの結果は同じ', async () => {
    const empty = await executeInspection(deps(dom(), withReader(fakeReader([]).fn)));
    const none = await executeInspection(deps(dom()));
    expect(stable(none)).toEqual(stable(empty));
  });

  it('読み取りの失敗で、エラー・警告を画面に出さない（collectionErrors・partial を増やさない）', async () => {
    const failed = await executeInspection(deps(dom(), withReader((async () => Promise.reject(new Error('READ-FAILED-MARKER'))) as FetchThemeStyleHeaders)));
    const none = await executeInspection(deps(dom()));
    expect(JSON.stringify(failed)).not.toContain('READ-FAILED-MARKER');
    expect(JSON.stringify(failed.coverage ?? null)).toBe(JSON.stringify(none.coverage ?? null));
  });
});

describe('§6 T01: fetchThemeStyleHeaders を渡さないときは、§3.3 の規則 4 のほかは今と同じ', () => {
  it('テーマが 1 つ（?ver= の推定）とプラグイン: 版・状態・候補は今と同じ（版があれば versionSource は asset-ver）', async () => {
    const dom = wpDom([['stylesheet', `${THEME_CSS('solo')}?ver=2.1.0`]], {
      scripts: [
        `${H}/wp-content/plugins/alpha-forms/js/f.js?ver=2.2.0`,
        `${H}/wp-content/plugins/beta-gallery/js/g.js?ver=1.0.0`,
        `${H}/wp-content/plugins/beta-gallery/js/h.js?ver=1.1.0`,
      ],
    });
    const now = extractWordPressExtensions(dom, CORE_VERSION);
    const report = await executeInspection(deps(dom));
    const wp = wordpressOf(report);
    expect(wp.wpPlugins).toEqual(now.wpPlugins);
    const themes = wp.wpThemes ?? [];
    expect(themes.length).toBe(now.wpThemes.length);
    for (const before of now.wpThemes) {
      const after = themeOf(report, before.name);
      const { versionSource, ...rest } = after;
      expect(rest).toEqual(before);
      expect(versionSource).toBe(before.version ? 'asset-ver' : undefined);
      expect(after.parentTheme).toBeUndefined();
    }
  });

  it('版不明で候補のあるテーマも、今と同じ（候補を残す）', async () => {
    const dom = wpDom([], { scripts: [`${H}/wp-content/themes/multi/js/a.js?ver=1.0.0`, `${H}/wp-content/themes/multi/js/b.js?ver=1.1.0`] });
    const now = extractWordPressExtensions(dom, CORE_VERSION);
    const report = await executeInspection(deps(dom));
    expect(now.wpThemes.length).toBe(1);
    expect(now.wpThemes[0].versionCandidates?.length).toBe(2);
    const t = themeOf(report, 'multi');
    expect(t.versionStatus).toBe('unknown');
    expect([...(t.versionCandidates ?? [])].sort()).toEqual([...(now.wpThemes[0].versionCandidates ?? [])].sort());
  });

  it('規則 4 だけは効く: 親子が分からず 2 つのテーマが同じ版 → 両方版不明（今は両方その版）', async () => {
    const dom = wpDom([
      ['stylesheet', `${THEME_CSS('a')}?ver=1.0.0`],
      ['stylesheet', `${THEME_CSS('b')}?ver=1.0.0`],
    ]);
    const now = extractWordPressExtensions(dom, CORE_VERSION);
    expect(now.wpThemes.every((t) => t.version === '1.0.0')).toBe(true);
    const report = await executeInspection(deps(dom));
    for (const slug of ['a', 'b']) {
      expect(themeOf(report, slug).versionStatus).toBe('unknown');
      expect(themeOf(report, slug).version ?? null).toBeNull();
    }
  });
});

// ---------------------------------------------------------------------------
// 本文を残さない（§3.1・§6 T01）: 本物の読み取りを偽のページで動かす
// ---------------------------------------------------------------------------

describe('§6 T01: レポート・履歴・書き出しに style.css の本文（目印の文字列）が残らない', () => {
  const MARKER = 'WPI-STYLE-BODY-MARKER-7301';
  const p = `${THEME_CSS('p')}?ver=1.0.0`;
  const c = `${THEME_CSS('c')}?ver=1.0.0`;
  const respond: PageRespond = (url) => {
    if (url === p) return cssResponse(`/*\nTheme Name: ${MARKER} Parent\nDescription: ${MARKER}\nVersion: 4.2.1\n*/\n.${MARKER}{color:red}`);
    if (url === c) return cssResponse(`/*\nTheme Name: ${MARKER} Child\nTemplate: p\nVersion: 1.0.0\nAuthor: ${MARKER}\n*/`);
    return Promise.reject(new TypeError('Failed to fetch'));
  };

  it('本物の fetchThemeStyleHeaders で読み、版は使われ、本文はどこにも残らない', async () => {
    const saveReport = vi.fn().mockResolvedValue(undefined);
    const run = await withFakeThemePage(respond, H, (reader) =>
      executeInspection(deps(wpDom([['stylesheet', p], ['stylesheet', c]]), { saveReport, ...withReader(reader) }))
    );
    expect(run.error).toBeNull();
    const report = run.value as InspectionReport;
    // 陽性の対照: style.css の版が使われた
    expect(themeOf(report, 'p').version).toBe('4.2.1');
    expect(themeOf(report, 'p').versionSource).toBe('style-css');
    expect(themeOf(report, 'c').parentTheme).toBe('p');
    expect(run.serviceWorkerFetchCount).toBe(0);

    const outputs: Array<[string, string]> = [
      ['report', JSON.stringify(report)],
      ['history(saveReport)', JSON.stringify(saveReport.mock.calls)],
      ['markdown', generateMarkdownReport(report)],
      ['csv', exportReportToCsv(report)],
      ['json', exportReportToJson(report)],
    ];
    expect(saveReport).toHaveBeenCalled();
    for (const [name, text] of outputs) {
      expect(text, name).not.toContain(MARKER);
    }
  });
});
