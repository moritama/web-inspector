/**
 * Web Technology & Security Inspector
 * 調査の統括（executeInspection）での、WordPress のプラグインの照合とデータの読み込み（タスク T03。指示書 H8・H10・§5.2）
 * (tests/wordpress-plugin-inspection.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T03.md
 *
 * - データの読み込みは InspectionDependencies.loadWordPressPluginData（差し替えられる形）。
 *   WordPress を検出し、プラグインが 1 つ以上あるときだけ呼ぶ（無いページでは呼ばない）
 * - 読み込みの失敗（404・壊れた JSON・schemaVersion の違い・例外）で、すべて unavailable。ほかの調査の結果は変わらない
 * - WordPress 本体の advisories・maxCvss・advisoryMatchStatus・CVE の件数は、照合の前後で変わらない（H10）
 * - WordPress の技術に wpAdvisoryData: { fetchedAt, notice } を足す（読み込めなかったときは無し）。テーマは照合しない
 * - 読み込みの関数 createWordPressPluginDataLoader（src/detection/wordpress-data-loader.ts）は、
 *   chrome.runtime.getURL('data/wordpress-plugins.json') の URL だけを fetch する（パッケージの中のファイル。外部へ通信しない）
 *
 * データは固定データ tests/fixtures/wordpress/plugins.fixture.json だけを使い、偽の fetch で渡す（ネットワークに出ない）。
 * WordPress 本体の照合は固定 DB（setupFiles）。ホストは *.example.test、版はすべて合成の値。
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { createWordPressPluginDataLoader } from '../src/detection/wordpress-data-loader';
import type { DetectedTechnology, DomSignals, InspectionReport } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

const H = 'https://wp-assess.example.test';
const PAGE_URL = `${H}/`;
const P = (slug: string, rest: string): string => `${H}/wp-content/plugins/${slug}/${rest}`;
const T = (slug: string, rest: string): string => `${H}/wp-content/themes/${slug}/${rest}`;

const FIXTURE_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const FIXTURE_TEXT = fs.readFileSync(FIXTURE_PATH, 'utf-8');
const fixtureData = (): Record<string, unknown> => JSON.parse(FIXTURE_TEXT) as Record<string, unknown>;

/** 固定 DB で既知の脆弱性に当たる WordPress 本体の版（固定 DB の wordpress の範囲 >= 5.8, < 5.8.3 の中） */
const CORE_VERSION = '5.8.2';

/** 拡張機能の ID の形の合成の値（パッケージの中の URL） */
const EXT_ORIGIN = 'chrome-extension://abcdefghijklmnopabcdefghijklmnop';
const DATA_PATH = 'data/wordpress-plugins.json';

const baseDom = (): DomSignals => ({
  url: PAGE_URL,
  title: 'WP assess',
  metaTags: [],
  scriptUrls: [],
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: [],
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
});

/** WordPress 本体（generator）＋プラグイン 4 つ（要確認・版不明（全版対象）・収録なし・大文字の slug）＋テーマ 1 つ */
const wpDomWithPlugins = (): DomSignals => ({
  ...baseDom(),
  metaTags: [{ name: 'generator', content: `WordPress ${CORE_VERSION}` }],
  scriptUrls: [
    P('Alpha-Forms', 'js/form.js?ver=2.2.0'),
    P('gamma-seo', 'js/seo.js'),
    P('omega-unlisted', 'js/x.js?ver=1.0.0'),
    P('beta-gallery', 'js/g.js?ver=2.0.5'),
    T('zeta-theme', 'js/t.js?ver=3.2.0'),
  ],
});

/** WordPress 本体だけ（プラグインもテーマも無い） */
const wpDomWithoutPlugins = (): DomSignals => ({
  ...baseDom(),
  metaTags: [{ name: 'generator', content: `WordPress ${CORE_VERSION}` }],
});

/** WordPress 本体とテーマだけ（プラグインが無い） */
const wpDomThemeOnly = (): DomSignals => ({
  ...baseDom(),
  metaTags: [{ name: 'generator', content: `WordPress ${CORE_VERSION}` }],
  scriptUrls: [T('zeta-theme', 'js/t.js?ver=3.2.0')],
});

/** WordPress ではないページ（/wp-content/ の形でない plugins の URL を含む） */
const nonWpDom = (): DomSignals => ({
  ...baseDom(),
  scriptUrls: [`${H}/assets/plugins/alpha-forms/js/form.js?ver=2.2.0`, `${H}/assets/app.js`],
});

function deps(dom: DomSignals, extra: Partial<InspectionDependencies> = {}): InspectionDependencies {
  return {
    tab: { id: 61, url: PAGE_URL },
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

function wordpressOf(report: InspectionReport): DetectedTechnology {
  const t = report.technologies.find((x) => x.technology === 'WordPress');
  if (!t) throw new Error('WordPress が検出されていません');
  return t;
}

const pluginByName = (t: DetectedTechnology, slug: string) => {
  const hits = (t.wpPlugins ?? []).filter((p) => p.name.toLowerCase() === slug.toLowerCase());
  expect(hits.length, `${slug} がちょうど 1 件あること`).toBe(1);
  return hits[0];
};

/** 偽の fetch の応答 */
const okResponse = (body: string): Response => new Response(body, { status: 200, headers: { 'content-type': 'application/json' } });

/** 偽の fetch。呼ばれた URL を記録する */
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

/** 照合とデータに関係する項目（wpPlugins の assessment・wpAdvisoryData）と、実行ごとに変わる項目を除いたレポート */
function withoutAssessment(report: InspectionReport): unknown {
  const r = JSON.parse(JSON.stringify(report)) as InspectionReport;
  delete (r as unknown as Record<string, unknown>).id;
  delete (r as unknown as Record<string, unknown>).inspectedAt;
  for (const t of r.technologies) {
    delete (t as unknown as Record<string, unknown>).wpAdvisoryData;
    for (const p of t.wpPlugins ?? []) delete (p as unknown as Record<string, unknown>).assessment;
  }
  return r;
}

/** fetch がネットワークに出ないよう、グローバルの fetch を呼ばれたら失敗するものにする */
const globalFetch = vi.fn(async (..._args: unknown[]): Promise<Response> => {
  throw new Error('グローバルの fetch が呼ばれました（テストからネットワークに出てはいけません）');
});
function guardGlobalFetch(): void {
  globalFetch.mockClear();
  vi.stubGlobal('fetch', globalFetch);
}

afterEach(() => {
  vi.unstubAllGlobals();
  getUrl.mockClear();
});

// ---------------------------------------------------------------------------
// 読み込む条件（H8: 必要なときだけ）
// ---------------------------------------------------------------------------

describe('H8: データを読むのは WordPress を検出し、プラグインが 1 つ以上あるときだけ', () => {
  it('WordPress とプラグインがあれば、読み込みの関数を 1 回呼ぶ', async () => {
    guardGlobalFetch();
    const load = vi.fn().mockResolvedValue(fixtureData());
    await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: load }));
    expect(load).toHaveBeenCalledTimes(1);
    expect(globalFetch).not.toHaveBeenCalled();
  });

  it('WordPress ではないページでは呼ばない（陰性）', async () => {
    guardGlobalFetch();
    const load = vi.fn().mockResolvedValue(fixtureData());
    const report = await executeInspection(deps(nonWpDom(), { loadWordPressPluginData: load }));
    expect(report.technologies.some((t) => t.technology === 'WordPress')).toBe(false);
    expect(load).not.toHaveBeenCalled();
    expect(globalFetch).not.toHaveBeenCalled();
  });

  it('WordPress でもプラグインが無いページでは呼ばない（陰性）', async () => {
    guardGlobalFetch();
    const load = vi.fn().mockResolvedValue(fixtureData());
    const report = await executeInspection(deps(wpDomWithoutPlugins(), { loadWordPressPluginData: load }));
    expect(wordpressOf(report).wpPlugins ?? []).toEqual([]);
    expect(load).not.toHaveBeenCalled();
    expect(wordpressOf(report).wpAdvisoryData).toBeUndefined();
  });

  it('テーマだけのページでも呼ばない（テーマは照合しない。陰性）', async () => {
    const load = vi.fn().mockResolvedValue(fixtureData());
    const report = await executeInspection(deps(wpDomThemeOnly(), { loadWordPressPluginData: load }));
    expect((wordpressOf(report).wpThemes ?? []).length).toBeGreaterThan(0);
    expect(load).not.toHaveBeenCalled();
  });

  it('読み込みの関数を渡さない呼び出し元（今までのテストなど）では照合せず、assessment を足さない', async () => {
    guardGlobalFetch();
    const report = await executeInspection(deps(wpDomWithPlugins()));
    const wp = wordpressOf(report);
    expect((wp.wpPlugins ?? []).length).toBeGreaterThan(0);
    for (const p of wp.wpPlugins ?? []) expect(p.assessment, p.name).toBeUndefined();
    expect(wp.wpAdvisoryData).toBeUndefined();
    expect(globalFetch).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// 照合の結果がレポートに入る（§5.2）
// ---------------------------------------------------------------------------

describe('§5.2: 照合の結果をプラグインごとに入れる', () => {
  it('要確認・版不明（全版対象）・収録なし・大文字の slug が、それぞれの状態になる', async () => {
    const report = await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: async () => fixtureData() }));
    const wp = wordpressOf(report);

    const alpha = pluginByName(wp, 'alpha-forms');
    expect(alpha.name).toBe('Alpha-Forms');
    expect(alpha.assessment?.status).toBe('needs-review');
    expect(alpha.assessment?.matchedCount).toBe(1);
    expect(alpha.assessment?.matched.map((m) => m.cve)).toEqual(['CVE-2026-10001']);

    const gamma = pluginByName(wp, 'gamma-seo');
    expect(gamma.versionStatus).toBe('unknown');
    expect(gamma.assessment?.status).toBe('version-unknown');
    expect(gamma.assessment?.matchedCount).toBe(1);
    expect(gamma.assessment?.matched[0].allVersions).toBe(true);

    expect(pluginByName(wp, 'omega-unlisted').assessment?.status).toBe('not-covered');

    const beta = pluginByName(wp, 'beta-gallery');
    expect(beta.assessment?.status).toBe('needs-review');
    expect(beta.assessment?.matched.map((m) => m.cve)).toEqual(['CVE-2026-10009']);
  });

  it('WordPress の技術に wpAdvisoryData（fetchedAt と notice）が入る', async () => {
    const data = fixtureData();
    const report = await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: async () => data }));
    const wp = wordpressOf(report);
    expect(wp.wpAdvisoryData).toEqual({ fetchedAt: data.fetchedAt, notice: data.notice });
  });

  it('テーマには assessment を付けない', async () => {
    const report = await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: async () => fixtureData() }));
    const themes = wordpressOf(report).wpThemes ?? [];
    expect(themes.length).toBeGreaterThan(0);
    for (const t of themes) expect(Object.prototype.hasOwnProperty.call(t, 'assessment'), t.name).toBe(false);
  });

  it('WordPress 以外の技術には wpAdvisoryData を付けない', async () => {
    const report = await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: async () => fixtureData() }));
    for (const t of report.technologies) {
      if (t.technology === 'WordPress') continue;
      expect(t.wpAdvisoryData, t.technology).toBeUndefined();
    }
  });
});

// ---------------------------------------------------------------------------
// H10: WordPress 本体の照合は変わらない
// ---------------------------------------------------------------------------

describe('H10: WordPress 本体の advisories・maxCvss・件数が、照合の前後で変わらない', () => {
  it('本体の照合の結果・SEC-CVE-WORDPRESS の指摘・脆弱なライブラリの数が同じで、プラグインの CVE が本体に混ざらない', async () => {
    const before = await executeInspection(deps(wpDomWithPlugins()));
    const after = await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: async () => fixtureData() }));
    const b = wordpressOf(before);
    const a = wordpressOf(after);

    // 前提: 固定 DB で本体に既知の脆弱性が当たっている（照合が空どうしの比較にならない）
    expect(b.version).toBe(CORE_VERSION);
    expect((b.advisories ?? []).length).toBeGreaterThan(0);

    expect(a.advisories).toEqual(b.advisories);
    expect(a.maxCvss).toEqual(b.maxCvss);
    expect(a.advisoryMatchStatus).toEqual(b.advisoryMatchStatus);
    expect(a.instances).toEqual(b.instances);
    expect(a.productAdvisoryCount).toEqual(b.productAdvisoryCount);
    expect(after.summary.librarySecurity).toEqual(before.summary.librarySecurity);

    const cveChecks = (r: InspectionReport) => r.securityChecks.filter((c) => c.checkId.startsWith('SEC-CVE-'));
    expect(cveChecks(after)).toEqual(cveChecks(before));

    const ids = (a.advisories ?? []).map((x) => x.id);
    for (const pluginCve of ['CVE-2026-10001', 'CVE-2026-10009', 'CVE-2024-30003']) {
      expect(ids).not.toContain(pluginCve);
      expect(JSON.stringify(after.securityChecks.filter((c) => c.checkId.startsWith('SEC-CVE-')))).not.toContain(pluginCve);
    }
  });
});

// ---------------------------------------------------------------------------
// 読み込みの失敗（§5.2「すべて unavailable にし、調査そのものは続ける」）
// ---------------------------------------------------------------------------

describe('読み込みの失敗で unavailable になり、ほかの調査の結果は変わらない', () => {
  const brokenData = (): Record<string, unknown> => ({ ...fixtureData(), schemaVersion: 2 });

  const failures: Array<{ label: string; respond: () => Response }> = [
    { label: '404', respond: () => new Response('not found', { status: 404 }) },
    { label: '壊れた JSON', respond: () => okResponse(FIXTURE_TEXT.slice(0, Math.floor(FIXTURE_TEXT.length / 2))) },
    { label: 'schemaVersion の違い', respond: () => okResponse(JSON.stringify(brokenData())) },
    { label: '空の本文', respond: () => okResponse('') },
  ];

  for (const f of failures) {
    it(`${f.label}: 読み込みの関数（偽の fetch）経由で、すべて unavailable・wpAdvisoryData なし・調査は成功`, async () => {
      guardGlobalFetch();
      const ff = fakeFetch(() => f.respond());
      const loader = createWordPressPluginDataLoader({ fetchImpl: ff.fn, getUrl });
      const report = await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: loader }));
      const wp = wordpressOf(report);
      expect((wp.wpPlugins ?? []).length).toBeGreaterThan(0);
      for (const p of wp.wpPlugins ?? []) {
        expect(p.assessment?.status, p.name).toBe('unavailable');
        expect(p.assessment?.matched, p.name).toEqual([]);
      }
      expect(wp.wpAdvisoryData).toBeUndefined();
      expect(ff.urls).toEqual([`${EXT_ORIGIN}/${DATA_PATH}`]);
      expect(globalFetch).not.toHaveBeenCalled();

      // ほかの調査の結果（照合の項目を除いたレポート）は、読み込みの関数を渡さないときと同じ
      const baseline = await executeInspection(deps(wpDomWithPlugins()));
      expect(withoutAssessment(report)).toEqual(withoutAssessment(baseline));
    });
  }

  it('読み込みの関数が例外を投げても、すべて unavailable で調査は成功する', async () => {
    const report = await executeInspection(
      deps(wpDomWithPlugins(), {
        loadWordPressPluginData: async () => {
          throw new Error('load failed');
        },
      })
    );
    for (const p of wordpressOf(report).wpPlugins ?? []) expect(p.assessment?.status, p.name).toBe('unavailable');
    const baseline = await executeInspection(deps(wpDomWithPlugins()));
    expect(withoutAssessment(report)).toEqual(withoutAssessment(baseline));
  });

  it('読み込みの関数が null を返したときも unavailable', async () => {
    const report = await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: async () => null }));
    for (const p of wordpressOf(report).wpPlugins ?? []) expect(p.assessment?.status, p.name).toBe('unavailable');
    expect(wordpressOf(report).wpAdvisoryData).toBeUndefined();
  });

  it('読み込めたとき（陽性の対照）: 偽の fetch 経由で照合され、wpAdvisoryData が入る', async () => {
    guardGlobalFetch();
    const ff = fakeFetch(() => okResponse(FIXTURE_TEXT));
    const loader = createWordPressPluginDataLoader({ fetchImpl: ff.fn, getUrl });
    const report = await executeInspection(deps(wpDomWithPlugins(), { loadWordPressPluginData: loader }));
    const wp = wordpressOf(report);
    expect(pluginByName(wp, 'alpha-forms').assessment?.status).toBe('needs-review');
    expect(wp.wpAdvisoryData?.fetchedAt).toBe(fixtureData().fetchedAt);
    expect(globalFetch).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// 読み込みの関数（パッケージの中の URL だけ）
// ---------------------------------------------------------------------------

describe('createWordPressPluginDataLoader: パッケージの中のファイルだけを読む', () => {
  it('getUrl に data/wordpress-plugins.json を渡し、その URL だけを fetch して JSON を返す', async () => {
    const ff = fakeFetch(() => okResponse(FIXTURE_TEXT));
    const load = createWordPressPluginDataLoader({ fetchImpl: ff.fn, getUrl });
    const data = await load();
    expect(getUrl).toHaveBeenCalledWith(DATA_PATH);
    expect(ff.urls).toEqual([`${EXT_ORIGIN}/${DATA_PATH}`]);
    expect(data).toEqual(fixtureData());
  });

  it('getUrl を渡さなければ chrome.runtime.getURL を使う（呼んだ時点の chrome を見る）', async () => {
    const chromeGetUrl = vi.fn((p: string) => `${EXT_ORIGIN}/${p}`);
    vi.stubGlobal('chrome', { runtime: { getURL: chromeGetUrl } });
    const ff = fakeFetch(() => okResponse(FIXTURE_TEXT));
    const load = createWordPressPluginDataLoader({ fetchImpl: ff.fn });
    await load();
    expect(chromeGetUrl).toHaveBeenCalledWith(DATA_PATH);
    expect(ff.urls).toEqual([`${EXT_ORIGIN}/${DATA_PATH}`]);
  });

  it('fetchImpl を渡さなければグローバルの fetch を使い、URL はパッケージの中だけ', async () => {
    const urls: string[] = [];
    vi.stubGlobal(
      'fetch',
      vi.fn(async (input: RequestInfo | URL) => {
        urls.push(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url);
        return okResponse(FIXTURE_TEXT);
      })
    );
    vi.stubGlobal('chrome', { runtime: { getURL: (p: string) => `${EXT_ORIGIN}/${p}` } });
    const load = createWordPressPluginDataLoader();
    await load();
    expect(urls).toEqual([`${EXT_ORIGIN}/${DATA_PATH}`]);
    for (const u of urls) expect(u.startsWith(`${EXT_ORIGIN}/`)).toBe(true);
  });

  it('404・壊れた JSON・fetch の例外では、拒否された Promise になる（調査の側で unavailable にする）', async () => {
    const cases: Array<() => Response | Promise<Response>> = [
      () => new Response('not found', { status: 404 }),
      () => okResponse('{"schemaVersion": 1, "plugins": {'),
      () => {
        throw new TypeError('Failed to fetch');
      },
    ];
    for (const respond of cases) {
      const ff = fakeFetch(respond);
      const load = createWordPressPluginDataLoader({ fetchImpl: ff.fn, getUrl });
      await expect(load()).rejects.toBeTruthy();
    }
  });

  it('chrome.runtime.getURL が無い環境（拡張の外）では fetch せず、拒否された Promise になる', async () => {
    vi.stubGlobal('chrome', undefined);
    const ff = fakeFetch(() => okResponse(FIXTURE_TEXT));
    const load = createWordPressPluginDataLoader({ fetchImpl: ff.fn });
    await expect(load()).rejects.toBeTruthy();
    expect(ff.mock).not.toHaveBeenCalled();
  });
});

// ---------------------------------------------------------------------------
// 静的な確認（H8: service worker だけが、パッケージの中の URL で読む）
// ---------------------------------------------------------------------------

describe('H8: 読み込みの場所と URL（ソースの静的な確認）', () => {
  const read = (rel: string): string => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
  /**
   * ソースからコメント（/* … *\/ と、行頭か空白の後の // …）を除く。コードの書き方の確認だけに使い、
   * 説明のコメント（「動的 import() は使えない」など）で落ちないようにする（テストレビューの指摘で採用）。
   * 文字列の中の // は、前が空白でなければ残る（'https://…' など）
   */
  const stripComments = (src: string): string => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');

  it('読み込みの関数のファイルに外部の URL が無く、chrome.runtime.getURL とデータのパスがある', () => {
    const raw = read('src/detection/wordpress-data-loader.ts');
    // 外部の URL はコメントの中にも書かない（設計メモのとおり、コメントを除かずに確かめる）
    expect(raw).not.toMatch(/https?:\/\//);
    const src = stripComments(raw);
    // chrome.runtime.getURL（?. の書き方も許す）
    expect(src).toMatch(/chrome\s*\??\.\s*runtime\s*\??\.\s*getURL/);
    expect(src).toContain(DATA_PATH);
    expect(src).not.toMatch(/\bimport\s*\(/);
  });

  it('service worker は runInspection で読み込みの関数を渡し、データを import しない（動的な import() も使わない）', () => {
    const src = stripComments(read('src/background/service-worker.ts'));
    const start = src.indexOf('async function runInspection');
    expect(start).toBeGreaterThanOrEqual(0);
    const body = src.slice(start, src.indexOf('\n}\n', start));
    // `loadWordPressPluginData: …` と、省略の書き方 `{ …, loadWordPressPluginData }` の両方を許す
    expect(body).toMatch(/\bloadWordPressPluginData\s*(:|,|\})/);
    expect(src).not.toMatch(/import[^;]*wordpress-plugins\.json/);
    expect(src).not.toMatch(/import[^;]*plugins\.fixture\.json/);
    expect(src).not.toMatch(/\bimport\s*\(/);
  });

  it('静的な確認は、コメントの中の import() や省略の書き方で結果が変わらない（確認の部品の自己テスト）', () => {
    const sample = [
      '// service worker では動的 import() を使えないため fetch で読む',
      '/* import("x") も使わない */',
      'const u = getUrl(\'https://example.test/a\');',
      'executeInspection({ tabId, loadWordPressPluginData });',
    ].join('\n');
    const s = stripComments(sample);
    expect(s).not.toMatch(/\bimport\s*\(/);
    expect(s).toContain('https://example.test/a');
    expect(s).toMatch(/\bloadWordPressPluginData\s*(:|,|\})/);
    // 陰性: コメントの外の import() は残る
    expect(stripComments('const m = await import(\'./x\');')).toMatch(/\bimport\s*\(/);
    // 陰性: 名前を渡していないだけ（型の注記など）の行は当たらない
    expect('loadWordPressPluginData?: () => Promise<unknown>;').not.toMatch(/\bloadWordPressPluginData\s*(:|,|\})/);
  });

  it('検出エンジン（detect は同期のまま）は、照合と読み込みのモジュールを import しない', () => {
    const src = read('src/detection/engine.ts');
    expect(src).not.toMatch(/from\s+['"][^'"]*wordpress-advisory['"]/);
    expect(src).not.toMatch(/from\s+['"][^'"]*wordpress-data-loader['"]/);
  });

  it('popup・dashboard・書き出しは、読み込みの関数とデータを import しない', () => {
    const dirs = ['src/popup', 'src/dashboard', 'src/export'];
    for (const d of dirs) {
      const abs = path.join(REPO_ROOT, d);
      if (!fs.existsSync(abs)) continue;
      for (const f of fs.readdirSync(abs, { recursive: true }) as string[]) {
        if (!/\.(ts|tsx|js|mjs)$/.test(f)) continue;
        const src = fs.readFileSync(path.join(abs, f), 'utf-8');
        expect(src, `${d}/${f}`).not.toMatch(/wordpress-data-loader/);
        expect(src, `${d}/${f}`).not.toMatch(/wordpress-plugins\.json/);
      }
    }
  });
});
