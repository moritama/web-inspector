/**
 * Web Technology & Security Inspector
 * WordPress のテーマの指摘 SEC-WP-THEME-CVE と、プラグインの指摘 SEC-WP-PLUGIN-CVE が変わらないこと
 * （v1.8.8 タスク T04。指示書 H7・§5.3・§6 T04・K3）
 * (tests/wp-theme-finding.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T04.md
 *
 * - 該当（matchedCount 1 以上）のあるテーマが 1 つ以上あれば、サイトで 1 件（category library-security・warning・low）
 * - プラグインだけ・テーマだけ・両方の 3 通りで、指摘（SEC-WP-PLUGIN-CVE と SEC-WP-THEME-CVE の合計）が 1 件・1 件・2 件
 * - 文面・並び・findingId の作り方は SEC-WP-PLUGIN-CVE と同じ形（テーマの slug と版の組で決まり、並び順に左右されない）
 * - プラグインだけのサイトで、SEC-WP-PLUGIN-CVE の文面と findingId が起点の版と同じ
 *   （tests/fixtures/wordpress/plugin-finding-baseline.json。T04 の設計の時点で、テーマの指摘を足す前の実装から記録した）
 * - テーマが加わっても、SEC-WP-PLUGIN-CVE は変わらない（テーマを数えない）。SEC-WP-THEME-CVE はプラグインを数えない
 * - 文面に「安全」「該当なし」「脆弱性があります」が無い
 *
 * データは、プラグインは固定データ tests/fixtures/wordpress/plugins.fixture.json、テーマは合成（tests/helpers/wp-theme-data.ts）。
 * 読み込みの関数で渡す（ネットワークには出ない）。ホストは *.example.test、版・CVE・slug はすべて合成の値。
 */
import { describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import {
  executeInspection,
  HEADER_DEPENDENT_CHECK_PREFIXES,
  InspectionDependencies,
} from '../src/background/service-worker';
import type { DomSignals, FindingException, InspectionReport, SecurityCheckResult } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';
import { id22, mkThemeData, uuid, type Rec } from './helpers/wp-theme-data';

const THEME_CHECK = 'SEC-WP-THEME-CVE';
const PLUGIN_CHECK = 'SEC-WP-PLUGIN-CVE';

const BASELINE_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugin-finding-baseline.json');
interface BaselineFinding {
  checkId: string;
  category: string;
  name: string;
  status: string;
  severity: string;
  observed: string;
  description: string;
  recommendation: string;
  referenceUrls: string[];
  scope: string;
  findingId: string;
}
const BASELINE = JSON.parse(fs.readFileSync(BASELINE_PATH, 'utf-8')) as {
  pageUrl: string;
  pluginUrls: string[];
  sevenSlugs: string[];
  fourPlugins: BaselineFinding;
  sevenPlugins: BaselineFinding;
};

/** 記録と同じページの URL（findingId はオリジンで変わるため、記録と同じものを使う） */
const PAGE_URL = BASELINE.pageUrl;
const H = PAGE_URL.replace(/\/$/, '');
const P = (slug: string, rest: string): string => `${H}/wp-content/plugins/${slug}/${rest}`;
const T = (slug: string, rest: string): string => `${H}/wp-content/themes/${slug}/${rest}`;

const PLUGIN_FIXTURE_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const pluginFixture = (): Record<string, unknown> => JSON.parse(fs.readFileSync(PLUGIN_FIXTURE_PATH, 'utf-8')) as Record<string, unknown>;
const loadPluginFixture = async (): Promise<unknown> => pluginFixture();
/** 記録と同じ 7 つの合成のプラグイン（全版対象の記録） */
const sevenPluginData = (): Record<string, unknown> => {
  const plugins: Record<string, unknown[]> = {};
  BASELINE.sevenSlugs.forEach((slug, i) => {
    plugins[slug] = [[`${'A'.repeat(20)}${'BCDEFGH'[i]}A`, `2099-${i + 1}`, 5, [['*', 1, '*', 1]], [], 0]];
  });
  return { ...pluginFixture(), plugins, pluginCount: BASELINE.sevenSlugs.length, recordCount: BASELINE.sevenSlugs.length };
};

type Range = [string, 0 | 1, string, 0 | 1];
const ALL: Range = ['*', 1, '*', 1];
const R = (n: number, cvss: number, ranges: Range[], patched: string[] = []): Rec => [id22(uuid(n)), `2026-${30000 + n}`, cvss, ranges, patched, 0];

/**
 * テーマのデータ（合成）:
 * - old-parent: 2.0.0 以下（1.5.0 は該当、3.0.0 は該当しない）
 * - kid-theme: 1.0.0 以下
 * - all-ver-theme: 全版対象（版不明でも該当）
 * - alpha-forms: プラグインと同じ slug のテーマ（プラグインの記録と別）。1.2.0 は該当
 * - wpi-t1〜wpi-t7: 全版対象（7 つ）
 */
const SEVEN_THEMES = ['wpi-t1', 'wpi-t2', 'wpi-t3', 'wpi-t4', 'wpi-t5', 'wpi-t6', 'wpi-t7'];
const THEME_ROWS: Record<string, Rec[]> = {
  'old-parent': [R(1, 7.5, [['*', 1, '2.0.0', 1]], ['2.0.1'])],
  'kid-theme': [R(2, 5.4, [['*', 1, '1.0.0', 1]], ['1.0.1'])],
  'all-ver-theme': [R(3, 6.1, [ALL])],
  'alpha-forms': [R(4, 6.5, [['*', 1, '5.0.0', 1]], ['5.0.1'])],
  ...Object.fromEntries(SEVEN_THEMES.map((s, i) => [s, [R(10 + i, 5, [ALL])]])),
};
const themeData = () => mkThemeData(THEME_ROWS);
const loadThemeData = async (): Promise<unknown> => themeData();

const wpDom = (scriptUrls: string[], snippets: string[] = []): DomSignals => ({
  url: PAGE_URL,
  title: 'WP theme finding',
  metaTags: [{ name: 'generator', content: 'WordPress 5.8.2' }],
  scriptUrls,
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: snippets,
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
});

/**
 * テーマだけのサイト（プラグイン 0）:
 * - old-parent 1.5.0 → needs-review 1 件
 * - all-ver-theme（?ver= なし）→ version-unknown、全版対象 1 件
 * - unlisted-theme 1.0.0 → not-covered
 * 該当のあるテーマ 2 個・該当の総数 1 + 1 = 2 件
 */
const THEME_URLS = [T('old-parent', 'js/a.js?ver=1.5.0'), T('all-ver-theme', 'js/b.js'), T('unlisted-theme', 'js/c.js?ver=1.0.0')];
const themeOnlyDom = (): DomSignals => wpDom(THEME_URLS);
const themeOnlyReversed = (): DomSignals => wpDom([...THEME_URLS].reverse());
/** old-parent の版だけを変える（1.8.0 でも同じ 1 件に当たる。slug と版の組だけが変わる） */
const themeOnlyOtherVersion = (): DomSignals => wpDom(THEME_URLS.map((u) => (u.includes('old-parent') ? T('old-parent', 'js/a.js?ver=1.8.0') : u)));
/** 該当するテーマを 1 つ足す（kid-theme 0.9.0） */
const themeOnlyPlus = (): DomSignals => wpDom([...THEME_URLS, T('kid-theme', 'js/k.js?ver=0.9.0')]);
/** プラグインだけのサイト（記録と同じ 4 つのプラグイン） */
const pluginOnlyDom = (): DomSignals => wpDom(BASELINE.pluginUrls);
/** 両方 */
const bothDom = (): DomSignals => wpDom([...BASELINE.pluginUrls, ...THEME_URLS]);
/** 該当の無いテーマだけ（old-parent 3.0.0 → no-match、kid-theme 版不明 → 全版対象なしで 0 件、unlisted-theme → not-covered） */
const themeNoMatchDom = (): DomSignals => wpDom([T('old-parent', 'js/a.js?ver=3.0.0'), T('kid-theme', 'js/k.js'), T('unlisted-theme', 'js/c.js?ver=1.0.0')]);
const sevenThemesDom = (): DomSignals => wpDom(SEVEN_THEMES.map((s) => T(s, 'js/a.js')));

interface RunOptions {
  plugins?: () => Promise<unknown>;
  themes?: () => Promise<unknown>;
  exceptions?: FindingException[];
  headersObserved?: boolean;
}

async function run(dom: DomSignals, opts: RunOptions = {}): Promise<{ report: InspectionReport; badge: ReturnType<typeof vi.fn> }> {
  const badge = vi.fn();
  const deps = {
    tab: { id: 74, url: PAGE_URL },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi
      .fn()
      .mockResolvedValue(opts.headersObserved === false ? null : { url: PAGE_URL, headers: { server: ['nginx'] }, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue(opts.exceptions ?? []),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: badge,
    hasWebRequestPermission: true,
    ...(opts.plugins ? { loadWordPressPluginData: opts.plugins } : {}),
    ...(opts.themes ? { loadWordPressThemeData: opts.themes } : {}),
  } as unknown as InspectionDependencies;
  const report = await executeInspection(deps);
  return { report, badge };
}

const findingsOf = (r: InspectionReport, id: string): SecurityCheckResult[] => r.securityChecks.filter((c) => c.checkId === id);
const wpFindingCount = (r: InspectionReport): number => findingsOf(r, THEME_CHECK).length + findingsOf(r, PLUGIN_CHECK).length;

function onlyTheme(r: InspectionReport): SecurityCheckResult {
  const f = findingsOf(r, THEME_CHECK);
  expect(f.length, `${THEME_CHECK} がちょうど 1 件`).toBe(1);
  return f[0];
}
function onlyPlugin(r: InspectionReport): SecurityCheckResult {
  const f = findingsOf(r, PLUGIN_CHECK);
  expect(f.length, `${PLUGIN_CHECK} がちょうど 1 件`).toBe(1);
  return f[0];
}

/** 記録と比べる項目 */
const pickFinding = (c: SecurityCheckResult): BaselineFinding => ({
  checkId: c.checkId,
  category: c.category,
  name: c.name,
  status: c.status,
  severity: c.severity,
  observed: c.observed,
  description: c.description,
  recommendation: c.recommendation,
  referenceUrls: c.referenceUrls,
  scope: c.scope as string,
  findingId: c.findingId as string,
});

const lastBadgeCount = (badge: ReturnType<typeof vi.fn>): number => {
  expect(badge).toHaveBeenCalled();
  return badge.mock.calls[badge.mock.calls.length - 1][0] as number;
};

const nospace = (s: string): string => s.replace(/\s+/g, '');
const BANNED_WORDS = ['安全', '該当なし', '脆弱性があります'] as const;

// ---------------------------------------------------------------------------
// 前提: テーマの照合の結果（T03 の実装。指摘の期待値の土台）
// ---------------------------------------------------------------------------

describe('前提: 合成のデータでのテーマの照合の結果（T03）', () => {
  const statusOf = (r: InspectionReport, slug: string): [string | undefined, number | undefined] => {
    const t = (r.technologies.find((x) => x.technology === 'WordPress')?.wpThemes ?? []).find((x) => x.name.toLowerCase() === slug);
    return [t?.assessment?.status, t?.assessment?.matchedCount];
  };

  it('テーマだけのサイト: old-parent 要確認 1 件、all-ver-theme 版不明 1 件、unlisted-theme 収録なし', async () => {
    const { report } = await run(themeOnlyDom(), { themes: loadThemeData });
    expect(statusOf(report, 'old-parent')).toEqual(['needs-review', 1]);
    expect(statusOf(report, 'all-ver-theme')).toEqual(['version-unknown', 1]);
    expect(statusOf(report, 'unlisted-theme')).toEqual(['not-covered', 0]);
  });

  it('7 つのテーマ: すべて版不明で 1 件ずつ', async () => {
    const { report } = await run(sevenThemesDom(), { themes: loadThemeData });
    for (const s of SEVEN_THEMES) expect(statusOf(report, s), s).toEqual(['version-unknown', 1]);
  });

  it('親子（class あり）: old-parent 1.5.0 と kid-theme 0.9.0 が 1 件ずつ', async () => {
    const dom = wpDom([T('old-parent', 'js/a.js?ver=1.5.0'), T('kid-theme', 'js/k.js?ver=0.9.0')], ['wp-theme-old-parent wp-child-theme-kid-theme']);
    const { report } = await run(dom, { themes: loadThemeData });
    expect(statusOf(report, 'old-parent')).toEqual(['needs-review', 1]);
    expect(statusOf(report, 'kid-theme')).toEqual(['needs-review', 1]);
  });
});

// ---------------------------------------------------------------------------
// 3 通り: プラグインだけ・テーマだけ・両方
// ---------------------------------------------------------------------------

describe('§6 T04: プラグインだけ・テーマだけ・両方の 3 通りで、指摘が 1 件・1 件・2 件', () => {
  it('プラグインだけ: SEC-WP-PLUGIN-CVE が 1 件、SEC-WP-THEME-CVE は無い（テーマの読み込みを渡しても）', async () => {
    const { report } = await run(pluginOnlyDom(), { plugins: loadPluginFixture, themes: loadThemeData });
    expect(findingsOf(report, PLUGIN_CHECK).length).toBe(1);
    expect(findingsOf(report, THEME_CHECK)).toEqual([]);
    expect(wpFindingCount(report)).toBe(1);
  });

  it('テーマだけ: SEC-WP-THEME-CVE が 1 件、SEC-WP-PLUGIN-CVE は無い', async () => {
    const { report } = await run(themeOnlyDom(), { plugins: loadPluginFixture, themes: loadThemeData });
    expect(findingsOf(report, THEME_CHECK).length).toBe(1);
    expect(findingsOf(report, PLUGIN_CHECK)).toEqual([]);
    expect(wpFindingCount(report)).toBe(1);
  });

  it('両方: SEC-WP-PLUGIN-CVE と SEC-WP-THEME-CVE が 1 件ずつ（合計 2 件）', async () => {
    const { report } = await run(bothDom(), { plugins: loadPluginFixture, themes: loadThemeData });
    expect(findingsOf(report, PLUGIN_CHECK).length).toBe(1);
    expect(findingsOf(report, THEME_CHECK).length).toBe(1);
    expect(wpFindingCount(report)).toBe(2);
  });

  it('要確認の件数・low の件数・バッジ: 照合しないときより、テーマだけは 1、両方は 2 だけ多い', async () => {
    const baseTheme = await run(themeOnlyDom());
    const theme = await run(themeOnlyDom(), { plugins: loadPluginFixture, themes: loadThemeData });
    expect(theme.report.summary.requiresAttentionCount).toBe(baseTheme.report.summary.requiresAttentionCount + 1);
    expect(theme.report.summary.securityFindings.low).toBe(baseTheme.report.summary.securityFindings.low + 1);
    expect(lastBadgeCount(theme.badge)).toBe(lastBadgeCount(baseTheme.badge) + 1);

    const baseBoth = await run(bothDom());
    const both = await run(bothDom(), { plugins: loadPluginFixture, themes: loadThemeData });
    expect(both.report.summary.requiresAttentionCount).toBe(baseBoth.report.summary.requiresAttentionCount + 2);
    expect(both.report.summary.securityFindings.low).toBe(baseBoth.report.summary.securityFindings.low + 2);
    expect(lastBadgeCount(both.badge)).toBe(lastBadgeCount(baseBoth.badge) + 2);
  });

  it('並び: 両方あるとき、SEC-WP-THEME-CVE は SEC-WP-PLUGIN-CVE のすぐ後', async () => {
    const { report } = await run(bothDom(), { plugins: loadPluginFixture, themes: loadThemeData });
    const ids = report.securityChecks.map((c) => c.checkId);
    expect(ids.indexOf(THEME_CHECK)).toBe(ids.indexOf(PLUGIN_CHECK) + 1);
  });
});

// ---------------------------------------------------------------------------
// SEC-WP-PLUGIN-CVE が起点の版と同じ（K3・H7）
// ---------------------------------------------------------------------------

describe('H7・K3: プラグインだけのサイトで、SEC-WP-PLUGIN-CVE の文面と findingId が起点の版と同じ', () => {
  it('前提: 記録は SEC-WP-PLUGIN-CVE で、findingId を持つ', () => {
    for (const b of [BASELINE.fourPlugins, BASELINE.sevenPlugins]) {
      expect(b.checkId).toBe(PLUGIN_CHECK);
      expect(b.findingId.length).toBeGreaterThan(0);
    }
  });

  it('4 つのプラグイン（該当 3 個）: 記録と同じ（テーマの読み込みを渡さない）', async () => {
    const { report } = await run(pluginOnlyDom(), { plugins: loadPluginFixture });
    expect(pickFinding(onlyPlugin(report))).toEqual(BASELINE.fourPlugins);
  });

  it('4 つのプラグイン: テーマの読み込みを渡しても、記録と同じ', async () => {
    const { report } = await run(pluginOnlyDom(), { plugins: loadPluginFixture, themes: loadThemeData });
    expect(pickFinding(onlyPlugin(report))).toEqual(BASELINE.fourPlugins);
  });

  it('7 つのプラグイン（「ほか 2 個」）: 記録と同じ', async () => {
    const { report } = await run(wpDom(BASELINE.sevenSlugs.map((s) => P(s, 'js/a.js'))), { plugins: async () => sevenPluginData() });
    expect(pickFinding(onlyPlugin(report))).toEqual(BASELINE.sevenPlugins);
  });

  it('テーマにも該当があるサイトでも、SEC-WP-PLUGIN-CVE は記録と同じ（テーマを数えない）', async () => {
    const { report } = await run(bothDom(), { plugins: loadPluginFixture, themes: loadThemeData });
    expect(pickFinding(onlyPlugin(report))).toEqual(BASELINE.fourPlugins);
  });
});

// ---------------------------------------------------------------------------
// SEC-WP-THEME-CVE の中身
// ---------------------------------------------------------------------------

describe('§5.3 SEC-WP-THEME-CVE: 中身（SEC-WP-PLUGIN-CVE と同じ形）', () => {
  it('category library-security・warning・low・findingId あり。名前はテーマの要確認（プラグインと書かない）', async () => {
    const { report } = await run(themeOnlyDom(), { themes: loadThemeData });
    const f = onlyTheme(report);
    expect(f.category).toBe('library-security');
    expect(f.status).toBe('warning');
    expect(f.severity).toBe('low');
    expect(typeof f.findingId).toBe('string');
    expect((f.findingId ?? '').length).toBeGreaterThan(0);
    expect(f.name).toContain('WordPress');
    expect(f.name).toContain('テーマ');
    expect(f.name).toContain('要確認');
    expect(f.name).not.toContain('プラグイン');
    expect(f.scope).toBe(PAGE_URL);
  });

  it('observed: 該当のあるテーマの数（2 個）・該当の総数（2 件）・テーマごとの版と件数。該当の無いテーマは並べない', async () => {
    const { report } = await run(themeOnlyDom(), { themes: loadThemeData });
    const o = onlyTheme(report).observed;
    expect(nospace(o)).toMatch(/2個/);
    expect(nospace(o)).toMatch(/2件/);
    expect(o).toContain('old-parent');
    expect(o).toContain('1.5.0');
    expect(o).toContain('all-ver-theme');
    expect(o).toContain('版不明');
    expect(o).not.toContain('unlisted-theme');
    expect(o).not.toContain('プラグイン');
  });

  it('observed: テーマが 6 つ以上なら最大 5 つを並べ、ほかは「ほか n 個」（7 − 5 = 2）', async () => {
    const { report } = await run(sevenThemesDom(), { themes: loadThemeData });
    const o = onlyTheme(report).observed;
    expect(SEVEN_THEMES.filter((s) => o.includes(s)).length).toBe(5);
    expect(nospace(o)).toContain('ほか2個');
    expect(nospace(o)).toMatch(/7個/);
    expect(nospace(o)).toMatch(/7件/);
  });

  // テストレビューの指摘で追加: observed のテーマの並びは、プラグインと同じ「名前の小文字の昇順」（設計メモ「仕様の解釈 3」）
  it('observed: テーマは名前の小文字の昇順に並ぶ（all-ver-theme が old-parent より先。読み込みの順を逆にしても同じ）', async () => {
    for (const dom of [themeOnlyDom(), themeOnlyReversed()]) {
      const o = onlyTheme((await run(dom, { themes: loadThemeData })).report).observed;
      expect(o.indexOf('all-ver-theme')).toBeGreaterThanOrEqual(0);
      expect(o.indexOf('all-ver-theme')).toBeLessThan(o.indexOf('old-parent'));
    }
  });

  it('observed: 読み込みの順が逆でも、昇順の先頭 5 つ（wpi-t1〜wpi-t5）を昇順に並べ、wpi-t6・wpi-t7 は並べない', async () => {
    const reversed = wpDom([...SEVEN_THEMES].reverse().map((s) => T(s, 'js/a.js')));
    const o = onlyTheme((await run(reversed, { themes: loadThemeData })).report).observed;
    const shown = SEVEN_THEMES.slice(0, 5);
    const positions = shown.map((s) => o.indexOf(s));
    for (const [i, p] of positions.entries()) expect(p, shown[i]).toBeGreaterThanOrEqual(0);
    expect([...positions].sort((a, b) => a - b)).toEqual(positions);
    expect(o).not.toContain('wpi-t6');
    expect(o).not.toContain('wpi-t7');
    expect(nospace(o)).toContain('ほか2個');
  });

  it('observed: 大文字を含む名前も小文字で比べて並べる（Zeta-Theme より alpha-forms が先）', async () => {
    const dom = wpDom([T('Zeta-Theme', 'js/z.js'), T('alpha-forms', 'js/a.js?ver=1.2.0')]);
    const data = mkThemeData({ ...THEME_ROWS, 'zeta-theme': [R(40, 5, [ALL])] });
    const { report } = await run(dom, { themes: async () => data });
    const themes = report.technologies.find((x) => x.technology === 'WordPress')?.wpThemes ?? [];
    // 前提: 2 つとも該当がある（照合は T03 の実装。slug の大文字小文字の扱いが違えば前提の行で落ちる）
    const matched = themes.filter((t) => (t.assessment?.matchedCount ?? 0) > 0).map((t) => t.name.toLowerCase());
    expect(matched.sort()).toEqual(['alpha-forms', 'zeta-theme']);
    const o = onlyTheme(report).observed;
    const zeta = o.toLowerCase().indexOf('zeta-theme');
    expect(o.indexOf('alpha-forms')).toBeGreaterThanOrEqual(0);
    expect(zeta).toBeGreaterThan(o.indexOf('alpha-forms'));
  });

  it('テーマが 5 つ以下なら「ほか」を出さない（陰性）', async () => {
    const { report } = await run(themeOnlyDom(), { themes: loadThemeData });
    expect(nospace(onlyTheme(report).observed)).not.toMatch(/ほか\d+個/);
  });

  it('description は推定にもとづく判定で断定できないこと、recommendation は管理画面でテーマの版を確かめ修正版以上に更新すること', async () => {
    const { report } = await run(themeOnlyDom(), { themes: loadThemeData });
    const f = onlyTheme(report);
    expect(f.description).toContain('推定');
    expect(f.description).toContain('断定');
    expect(f.description).toContain('テーマ');
    expect(f.recommendation).toContain('管理画面');
    expect(f.recommendation).toContain('テーマ');
    expect(f.recommendation).toContain('修正版');
  });

  it('description・recommendation・observed に、テーマの注意文（WP_THEME_VERSION_CAUTION）をそのまま入れない（レポートで 1 回だけにするため）', async () => {
    const mod = (await import(/* @vite-ignore */ path.join(REPO_ROOT, 'src', 'shared', 'wp-plugin-display.ts'))) as { WP_THEME_VERSION_CAUTION?: unknown };
    expect(typeof mod.WP_THEME_VERSION_CAUTION, 'WP_THEME_VERSION_CAUTION を export していません').toBe('string');
    const caution = mod.WP_THEME_VERSION_CAUTION as string;
    const { report } = await run(themeOnlyDom(), { themes: loadThemeData });
    const f = onlyTheme(report);
    for (const field of [f.description, f.recommendation, f.observed]) expect(field).not.toContain(caution);
  });

  it('name・observed・description・recommendation に「安全」「該当なし」「脆弱性があります」が無い', async () => {
    for (const dom of [themeOnlyDom(), sevenThemesDom()]) {
      const { report } = await run(dom, { themes: loadThemeData });
      const f = onlyTheme(report);
      for (const field of [f.name, f.observed, f.description, f.recommendation]) {
        for (const w of BANNED_WORDS) expect(field, w).not.toContain(w);
      }
    }
  });

  it('版不明でも全版対象の記録に当たれば出る（all-ver-theme だけのサイト）', async () => {
    const { report } = await run(wpDom([T('all-ver-theme', 'js/b.js')]), { themes: loadThemeData });
    expect(onlyTheme(report).severity).toBe('low');
  });

  it('親と子の両方に該当があれば、1 件の指摘に両方を数える（候補が複数）', async () => {
    const dom = wpDom([T('old-parent', 'js/a.js?ver=1.5.0'), T('kid-theme', 'js/k.js?ver=0.9.0')], ['wp-theme-old-parent wp-child-theme-kid-theme']);
    const { report } = await run(dom, { themes: loadThemeData });
    const f = onlyTheme(report);
    expect(nospace(f.observed)).toMatch(/2個/);
    expect(f.observed).toContain('old-parent');
    expect(f.observed).toContain('kid-theme');
  });

  it('同じ slug のプラグインとテーマ: プラグインの指摘はプラグインの該当だけ、テーマの指摘はテーマの該当だけを数える', async () => {
    const dom = wpDom([P('alpha-forms', 'js/form.js?ver=1.2.0'), T('alpha-forms', 'js/t.js?ver=1.2.0')]);
    const { report } = await run(dom, { plugins: loadPluginFixture, themes: loadThemeData });
    // プラグイン alpha-forms 1.2.0 は固定データで 2 件、テーマ alpha-forms 1.2.0 は合成のデータで 1 件
    expect(nospace(onlyPlugin(report).observed)).toMatch(/2件/);
    expect(nospace(onlyTheme(report).observed)).toMatch(/1件/);
    expect(nospace(onlyTheme(report).observed)).toMatch(/1個/);
    expect(onlyTheme(report).findingId).not.toBe(onlyPlugin(report).findingId);
  });
});

// ---------------------------------------------------------------------------
// 陰性
// ---------------------------------------------------------------------------

describe('§5.3 陰性: 該当の無いテーマ・読み込めなかった・渡さない・WordPress でないページでは出ない', () => {
  it('該当なし・版不明（全版対象の該当なし）・収録なしだけのサイト: 出ない。要確認の件数・バッジが照合しないときと同じ', async () => {
    const base = await run(themeNoMatchDom());
    const { report, badge } = await run(themeNoMatchDom(), { themes: loadThemeData });
    const statuses = (report.technologies.find((t) => t.technology === 'WordPress')?.wpThemes ?? []).map((t) => t.assessment?.status).sort();
    expect(statuses).toEqual(['no-match', 'not-covered', 'version-unknown']);
    expect(findingsOf(report, THEME_CHECK)).toEqual([]);
    expect(report.summary.requiresAttentionCount).toBe(base.report.summary.requiresAttentionCount);
    expect(report.summary.securityFindings).toEqual(base.report.summary.securityFindings);
    expect(lastBadgeCount(badge)).toBe(lastBadgeCount(base.badge));
  });

  it('テーマのデータを読み込めなかった（すべて unavailable）: 出ない', async () => {
    const base = await run(themeOnlyDom());
    const { report } = await run(themeOnlyDom(), {
      themes: async () => {
        throw new Error('load failed');
      },
    });
    expect(findingsOf(report, THEME_CHECK)).toEqual([]);
    expect(report.summary.requiresAttentionCount).toBe(base.report.summary.requiresAttentionCount);
  });

  it('テーマの読み込みにプラグインのデータを渡した（形が違う）: 出ない', async () => {
    const { report } = await run(themeOnlyDom(), { themes: loadPluginFixture });
    expect(findingsOf(report, THEME_CHECK)).toEqual([]);
  });

  it('読み込みの関数を渡さない呼び出し元（照合しない）: 出ない', async () => {
    const { report } = await run(themeOnlyDom(), { plugins: loadPluginFixture });
    expect(findingsOf(report, THEME_CHECK)).toEqual([]);
  });

  it('WordPress でないページ: 出ない', async () => {
    const dom = wpDom([`${H}/assets/themes/old-parent/a.js?ver=1.5.0`]);
    dom.metaTags = [];
    const { report } = await run(dom, { themes: loadThemeData });
    expect(findingsOf(report, THEME_CHECK)).toEqual([]);
  });

  it('プラグインの該当だけのサイトでは、SEC-WP-THEME-CVE を出さない（テーマが該当なしでも）', async () => {
    const { report } = await run(wpDom([...BASELINE.pluginUrls, T('old-parent', 'js/a.js?ver=3.0.0')]), { plugins: loadPluginFixture, themes: loadThemeData });
    expect(findingsOf(report, THEME_CHECK)).toEqual([]);
    expect(findingsOf(report, PLUGIN_CHECK).length).toBe(1);
  });
});

// ---------------------------------------------------------------------------
// findingId
// ---------------------------------------------------------------------------

describe('§5.3: SEC-WP-THEME-CVE の findingId は slug と版の組で決まり、並び順に左右されない', () => {
  const idOf = async (dom: DomSignals): Promise<string> => onlyTheme((await run(dom, { themes: loadThemeData })).report).findingId ?? '';

  it('テーマの並び順を入れ替えても同じ', async () => {
    expect(await idOf(themeOnlyReversed())).toBe(await idOf(themeOnlyDom()));
  });

  it('同じページを 2 回調べても同じ（決定的）', async () => {
    expect(await idOf(themeOnlyDom())).toBe(await idOf(themeOnlyDom()));
  });

  it('該当するテーマの版が変わると変わる', async () => {
    expect(await idOf(themeOnlyOtherVersion())).not.toBe(await idOf(themeOnlyDom()));
  });

  it('該当するテーマが増えると変わる', async () => {
    expect(await idOf(themeOnlyPlus())).not.toBe(await idOf(themeOnlyDom()));
  });

  it('許容した後に別のテーマが該当したら、もう一度出る。テーマの許容はプラグインの指摘に当たらない', async () => {
    const id = await idOf(themeOnlyDom());
    const exception = (findingId: string): FindingException => ({
      id: 'ex-wp-theme-1',
      findingId,
      status: 'accepted',
      reason: 'テストの許容',
      createdAt: new Date().toISOString(),
    });

    const same = await run(themeOnlyDom(), { themes: loadThemeData, exceptions: [exception(id)] });
    expect(onlyTheme(same.report).exceptionStatus).toBe('accepted');

    const plus = await run(themeOnlyPlus(), { themes: loadThemeData, exceptions: [exception(id)] });
    expect(onlyTheme(plus.report).exceptionStatus).not.toBe('accepted');

    const both = await run(bothDom(), { plugins: loadPluginFixture, themes: loadThemeData, exceptions: [exception(id)] });
    expect(onlyPlugin(both.report).exceptionStatus).not.toBe('accepted');
  });

  it('プラグインの指摘を許容しても、テーマの指摘には当たらない（記録の findingId で許容）', async () => {
    const ex: FindingException = {
      id: 'ex-wp-plugin-1',
      findingId: BASELINE.fourPlugins.findingId,
      status: 'accepted',
      reason: 'テストの許容',
      createdAt: new Date().toISOString(),
    };
    const { report } = await run(bothDom(), { plugins: loadPluginFixture, themes: loadThemeData, exceptions: [ex] });
    expect(onlyPlugin(report).exceptionStatus).toBe('accepted');
    expect(onlyTheme(report).exceptionStatus).not.toBe('accepted');
  });
});

// ---------------------------------------------------------------------------
// ヘッダーに依存しない
// ---------------------------------------------------------------------------

describe('SEC-WP-THEME-CVE はヘッダーに依存しない', () => {
  it('HEADER_DEPENDENT_CHECK_PREFIXES のどれにも当たらない', () => {
    expect(HEADER_DEPENDENT_CHECK_PREFIXES.some((p) => THEME_CHECK.startsWith(p))).toBe(false);
  });

  it('ヘッダーを観測できなかったときも warning のまま（unknown にしない）', async () => {
    const { report } = await run(themeOnlyDom(), { themes: loadThemeData, headersObserved: false });
    const f = onlyTheme(report);
    expect(f.status).toBe('warning');
    expect(f.severity).toBe('low');
  });
});
