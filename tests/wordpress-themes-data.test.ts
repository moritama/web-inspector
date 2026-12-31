/**
 * v1.8.8 T02（H5・H8、指示書 §4）: WordPress のテーマの脆弱性データ（themes.json）の生成・検証と、範囲・修正版の並べ替え
 *
 * scripts/advisories/wordpress-plugins.mjs の公開 API（設計メモ docs/dev/v1.8.8/design/T02.md「実装の方針」）:
 *   - buildWordPressThemeData(feed, { fetchedAt }) → { data, text, stats }（名前は固定。戻り値はプラグインと同じ形。失敗は例外）
 *   - checkWordPressThemeDataText(text) → { ok, errors }（名前は固定）
 *   - 今ある export（buildWordPressPluginData・checkWordPressPluginDataText・runWordPressPlugins・fetchWordfenceFeed など）は名前と戻り値を変えない
 *   - CLI: --themes-output <ファイル> を足す。--output だけのときはテーマを読み書きしない。既定はリポジトリの
 *     data/advisories/wordpress/plugins.json と themes.json（スクリプトの置き場所から決める）
 *
 * テストは合成のフィード（tests/helpers/wp-theme-data.ts）だけを使い、同梱の data/advisories/wordpress/ を読まない。
 * 既定の出力先を確かめるテストは、scripts/advisories/ を os.tmpdir() の一時フォルダに写して実行する（fs.realpathSync で解決してから渡す）。
 * 取得は偽の fetch で行い、ネットワークに出ない（globalThis.fetch も呼ばれたら失敗にする）。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';
import {
  canonicalPluginText,
  canonicalThemeText,
  feedOf,
  FETCHED_AT,
  id22,
  NOTICE,
  rec,
  RECORD_URL,
  sha256,
  shuffledFeed,
  sw,
  uuid,
  type PluginData,
  type Rec,
  type ThemeData,
} from './helpers/wp-theme-data';

const SCRIPT = path.join(REPO_ROOT, 'scripts', 'advisories', 'wordpress-plugins.mjs');
const ADVISORIES_DIR = path.join(REPO_ROOT, 'scripts', 'advisories');
const PRODUCTION_URL = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production';
/** API キーの目印。出力・例外・ファイルに出てはいけない */
const KEY_MARKER = 'WFKEY-THEME-MARKER-3f9a1c7e-must-never-appear';

interface BuildResult<D> {
  data: D;
  text: string;
  stats: { excludedSlugCount: number; recordCount: number } & Record<string, number>;
}
interface Deps {
  env?: Record<string, string | undefined>;
  fetchImpl?: (url: string, init?: RequestInit) => Promise<Response>;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  timeoutMs?: number;
}
interface WpModule {
  buildWordPressPluginData: (feed: unknown, options: { fetchedAt: string }) => BuildResult<PluginData>;
  checkWordPressPluginDataText: (text: string) => { ok: boolean; errors: string[] };
  buildWordPressThemeData: (feed: unknown, options: { fetchedAt: string }) => BuildResult<ThemeData>;
  checkWordPressThemeDataText: (text: string) => { ok: boolean; errors: string[] };
  runWordPressPlugins: (argv: string[], deps?: Deps) => Promise<number>;
}

async function loadModule(): Promise<WpModule> {
  expect(fs.existsSync(SCRIPT), 'scripts/advisories/wordpress-plugins.mjs がありません').toBe(true);
  const mod = (await import(/* @vite-ignore */ SCRIPT)) as Partial<WpModule> & Record<string, unknown>;
  for (const name of [
    'buildWordPressPluginData',
    'checkWordPressPluginDataText',
    'buildWordPressThemeData',
    'checkWordPressThemeDataText',
    'runWordPressPlugins',
    'fetchWordfenceFeed',
    'uuidToId22',
    'id22ToUuid',
  ]) {
    expect(typeof mod[name], `${name} が export されていません`).toBe('function');
  }
  return mod as unknown as WpModule;
}

const tempDirs: string[] = [];
function makeTemp(prefix = 'wp-themes-'): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

let realFetchCalls = 0;
beforeEach(() => {
  realFetchCalls = 0;
  vi.stubGlobal('fetch', async () => {
    realFetchCalls += 1;
    throw new Error('テストから本物の fetch が呼ばれました');
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  expect(realFetchCalls, '本物の fetch が呼ばれました（fetchImpl の差し替えが効いていません）').toBe(0);
});

/** 標準出力・標準エラー・console の出力をすべて集める */
function captureOutput(): { text: () => string; restore: () => void } {
  const chunks: string[] = [];
  const push = (...args: unknown[]) => {
    chunks.push(args.map((a) => (a instanceof Error ? `${a.message}\n${a.stack ?? ''}` : typeof a === 'string' ? a : JSON.stringify(a) ?? String(a))).join(' '));
  };
  const spies = [
    vi.spyOn(process.stdout, 'write').mockImplementation((c: unknown) => {
      push(String(c));
      return true;
    }),
    vi.spyOn(process.stderr, 'write').mockImplementation((c: unknown) => {
      push(String(c));
      return true;
    }),
    vi.spyOn(console, 'log').mockImplementation(push),
    vi.spyOn(console, 'info').mockImplementation(push),
    vi.spyOn(console, 'warn').mockImplementation(push),
    vi.spyOn(console, 'error').mockImplementation(push),
    vi.spyOn(console, 'debug').mockImplementation(push),
  ];
  return { text: () => chunks.join('\n'), restore: () => spies.forEach((s) => s.mockRestore()) };
}

async function quietly<T>(fn: () => Promise<T>): Promise<{ value: T; output: string }> {
  const cap = captureOutput();
  try {
    const value = await fn();
    return { value, output: cap.text() };
  } finally {
    cap.restore();
  }
}

function writeJson(dir: string, name: string, value: unknown): string {
  const p = path.join(dir, name);
  fs.writeFileSync(p, typeof value === 'string' ? value : JSON.stringify(value, null, 2));
  return p;
}

const noSleep = async () => {};

/* ------------------------------------------------------------------ */
/* 合成のフィード                                                       */
/* ------------------------------------------------------------------ */

/** 版の昇順に並べたときの期待値（H8）: '*' が最初、数字の部分は数として比べる（2.9 < 2.10 < 10.0） */
const R_UNSORTED: Array<[string, boolean, string, boolean]> = [
  ['10.0', true, '10.2', true],
  ['*', true, '1.9', true],
  ['2.0', true, '2.10', true],
  ['2.0', true, '2.9', true],
];
const R_SORTED: Array<[string, 0 | 1, string, 0 | 1]> = [
  ['*', 1, '1.9', 1],
  ['2.0', 1, '2.9', 1],
  ['2.0', 1, '2.10', 1],
  ['10.0', 1, '10.2', 1],
];
const P_UNSORTED = ['10.3', '2.11', '2.0'];
const P_SORTED = ['2.0', '2.11', '10.3'];

/**
 * plugin だけ・theme だけ・両方を持つ記録・同じ slug の plugin と theme・不正な slug・本体・並べ替えが要る範囲を持つフィード。
 *   r1  plugin alpha-forms
 *   r2  theme  delta-theme
 *   r3  plugin shared-kit ＋ theme beta-theme（両方を持つ記録）
 *   r4  plugin same-name
 *   r5  theme  same-name（同じ slug のテーマ）
 *   r6  plugin same-name ＋ theme same-name（1 つの記録の中で同じ slug）
 *   r7  theme  URL の slug（不正。除く）＋ theme Gamma-Theme（小文字にまとめる）
 *   r8  core   wordpress（どちらにも入らない）
 *   r9  theme  zeta-theme（範囲と修正版の順番がばらばら）
 *   r10 plugin zeta-plugin（同じくばらばら。informational・CVE なし・CVSS なし）
 *   r11 theme  eta-theme（版が同じで「含む」だけが違う 2 つの範囲）
 */
function mixedFeed(): Record<string, Record<string, unknown>> {
  return feedOf([
    rec(1, [sw('plugin', 'alpha-forms', [['*', true, '2.3.0', true]], ['2.3.1'])]),
    rec(2, [sw('theme', 'delta-theme', [['*', true, '1.0.0', true]], ['1.0.1'])]),
    rec(3, [sw('plugin', 'shared-kit', [['1.0.0', true, '1.4.0', false]], ['1.4.0']), sw('theme', 'beta-theme', [['2.0.0', true, '2.2.0', true]], ['2.2.1'])]),
    rec(4, [sw('plugin', 'same-name', [['*', true, '3.0.0', true]], ['3.0.1'])]),
    rec(5, [sw('theme', 'same-name', [['*', true, '5.0.0', true]], ['5.0.1'])]),
    rec(6, [sw('plugin', 'same-name', [['0.1.0', true, '0.2.0', true]], ['0.2.1']), sw('theme', 'same-name', [['7.0.0', true, '7.1.0', false]], ['7.1.0'])]),
    rec(7, [sw('theme', 'https://themes.example.test/bad', [['*', true, '1.0.0', true]], []), sw('theme', 'Gamma-Theme', [['*', true, '1.2.0', true]], ['1.2.1'])]),
    rec(8, [sw('core', 'wordpress', [['*', true, '6.0.0', true]], ['6.0.1'])]),
    rec(9, [sw('theme', 'zeta-theme', R_UNSORTED, P_UNSORTED)]),
    rec(10, [sw('plugin', 'zeta-plugin', R_UNSORTED, P_UNSORTED)], { informational: true, cve: null, cvss: null }),
    rec(11, [sw('theme', 'eta-theme', [['3.0', true, '3.1', true], ['3.0', false, '3.1', true]], ['3.2'])]),
  ]);
}

const THEME_SLUGS = ['beta-theme', 'delta-theme', 'eta-theme', 'gamma-theme', 'same-name', 'zeta-theme'];
const PLUGIN_SLUGS = ['alpha-forms', 'same-name', 'shared-kit', 'zeta-plugin'];

/** plugin だけのフィード */
const pluginOnlyFeed = () => feedOf([rec(1, [sw('plugin', 'alpha-forms', [['*', true, '2.3.0', true]], ['2.3.1'])])]);
/** theme だけのフィード */
const themeOnlyFeed = () => feedOf([rec(2, [sw('theme', 'delta-theme', [['*', true, '1.0.0', true]], ['1.0.1'])])]);

/**
 * 失敗させる実行で使う、前回と違う取得日時（前回の FETCHED_AT の 1 日後）。
 * 成功する側のファイルを先に書き換えてから失敗する実装では、取得日時が変わるので必ずバイト列が前回と食い違う（テストレビューの指摘 1）。
 */
const FETCHED_AT_NEXT = new Date(Date.parse(FETCHED_AT) + 24 * 60 * 60 * 1000).toISOString();

/** プラグインの記録 nPlugins 件と、テーマの記録 nThemes 件だけを持つフィード（前回の 80% の検証用） */
function countFeed(nPlugins: number, nThemes: number): Record<string, Record<string, unknown>> {
  const recs: Array<Record<string, unknown>> = [];
  for (let i = 0; i < nPlugins; i++) recs.push(rec(100 + i, [sw('plugin', `p-${String(i).padStart(3, '0')}`, [['*', true, '1.0.0', true]], ['1.0.1'])]));
  for (let i = 0; i < nThemes; i++) recs.push(rec(500 + i, [sw('theme', `t-${String(i).padStart(3, '0')}`, [['*', true, '1.0.0', true]], ['1.0.1'])]));
  return feedOf(recs);
}

/* ------------------------------------------------------------------ */
/* 1. buildWordPressThemeData: themes.json の形                         */
/* ------------------------------------------------------------------ */

describe('T02 H5・§4: buildWordPressThemeData で themes.json の形ができる', () => {
  it('上位のキーが schemaVersion・fetchedAt・themeCount・recordCount・digest・notice・themes の順で、件数・digest・notice が中身と合うこと', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const { data, text } = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT });
    const parsed = JSON.parse(text) as ThemeData;
    expect(parsed).toEqual(data);
    expect(Object.keys(parsed)).toEqual(['schemaVersion', 'fetchedAt', 'themeCount', 'recordCount', 'digest', 'notice', 'themes']);
    expect(parsed).not.toHaveProperty('plugins');
    expect(parsed).not.toHaveProperty('pluginCount');
    expect(parsed.schemaVersion).toBe(1);
    expect(parsed.fetchedAt).toBe(FETCHED_AT);
    expect(parsed.themeCount).toBe(Object.keys(parsed.themes).length);
    expect(parsed.recordCount).toBe(Object.values(parsed.themes).reduce((n, r) => n + r.length, 0));
    expect(parsed.digest).toBe(sha256(JSON.stringify(parsed.themes)));
    expect(parsed.notice).toEqual(NOTICE);
    expect(parsed.notice.recordUrl).toBe(RECORD_URL);
  });

  it('theme の software だけを選び、plugin・core・不正な slug を除き、大文字の slug を小文字にまとめること', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const { data, stats } = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT });
    expect(Object.keys(data.themes)).toEqual(THEME_SLUGS);
    for (const pluginOnly of ['alpha-forms', 'shared-kit', 'zeta-plugin', 'wordpress']) {
      expect(Object.keys(data.themes), pluginOnly).not.toContain(pluginOnly);
    }
    expect(Object.keys(data.themes).some((s) => s.includes('/') || s.includes(':'))).toBe(false);
    expect(stats.excludedSlugCount).toBe(1);
    expect(stats.recordCount).toBe(7);
    expect(data.themeCount).toBe(6);
    expect(data.recordCount).toBe(7);
  });

  it('記録のタプルはプラグインと同じ形（id は 22 文字・CVE は CVE- を除く・CVSS・範囲・修正版・informational）', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const { data } = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT });
    expect(data.themes['delta-theme']).toEqual([[id22(uuid(2)), '2026-20002', 5.3, [['*', 1, '1.0.0', 1]], ['1.0.1'], 0]]);
    expect(data.themes['gamma-theme']).toEqual([[id22(uuid(7)), '2026-20007', 5.3, [['*', 1, '1.2.0', 1]], ['1.2.1'], 0]]);
    for (const recs of Object.values(data.themes)) {
      for (const r of recs) expect(r[0]).toMatch(/^[A-Za-z0-9_-]{22}$/);
    }
  });

  it('両方を持つ記録: plugin の部分はプラグインに、theme の部分はテーマに、それぞれの範囲で入ること', async () => {
    const { buildWordPressThemeData, buildWordPressPluginData } = await loadModule();
    const themes = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).data.themes;
    const plugins = buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).data.plugins;
    expect(Object.keys(plugins)).toEqual(PLUGIN_SLUGS);
    expect(themes['beta-theme']).toEqual([[id22(uuid(3)), '2026-20003', 5.3, [['2.0.0', 1, '2.2.0', 1]], ['2.2.1'], 0]]);
    expect(plugins['shared-kit']).toEqual([[id22(uuid(3)), '2026-20003', 5.3, [['1.0.0', 1, '1.4.0', 0]], ['1.4.0'], 0]]);
    expect(themes).not.toHaveProperty('shared-kit');
    expect(plugins).not.toHaveProperty('beta-theme');
  });

  it('候補が複数: 同じ slug のプラグインとテーマを取り違えないこと（別の記録・同じ記録の中の両方）', async () => {
    const { buildWordPressThemeData, buildWordPressPluginData } = await loadModule();
    const themes = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).data.themes;
    const plugins = buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).data.plugins;
    const byId = (recs: Rec[]) => Object.fromEntries(recs.map((r) => [r[0], r[3]]));
    expect(byId(themes['same-name'])).toEqual({
      [id22(uuid(5))]: [['*', 1, '5.0.0', 1]],
      [id22(uuid(6))]: [['7.0.0', 1, '7.1.0', 0]],
    });
    expect(byId(plugins['same-name'])).toEqual({
      [id22(uuid(4))]: [['*', 1, '3.0.0', 1]],
      [id22(uuid(6))]: [['0.1.0', 1, '0.2.0', 1]],
    });
  });

  it('theme だけのフィード: テーマは作れ、プラグインは 0 件の失敗（例外）になること', async () => {
    const { buildWordPressThemeData, buildWordPressPluginData } = await loadModule();
    const { data } = buildWordPressThemeData(themeOnlyFeed(), { fetchedAt: FETCHED_AT });
    expect(Object.keys(data.themes)).toEqual(['delta-theme']);
    expect(() => buildWordPressPluginData(themeOnlyFeed(), { fetchedAt: FETCHED_AT })).toThrow();
  });

  it('plugin だけのフィード: プラグインは作れ、テーマは 0 件の失敗（例外）になること（陰性: 空の themes.json を作らない）', async () => {
    const { buildWordPressThemeData, buildWordPressPluginData } = await loadModule();
    expect(Object.keys(buildWordPressPluginData(pluginOnlyFeed(), { fetchedAt: FETCHED_AT }).data.plugins)).toEqual(['alpha-forms']);
    expect(() => buildWordPressThemeData(pluginOnlyFeed(), { fetchedAt: FETCHED_AT })).toThrow();
  });

  it('プラグインと同じ検証: テーマの記録の CVSS が範囲外・id が UUID でない・copyrights が無いと例外になること', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const bad: Array<[string, () => unknown]> = [
      ['CVSS が 10 を超える', () => feedOf([rec(2, [sw('theme', 'delta-theme', [['*', true, '1.0.0', true]], [])], { cvss: { vector: '', score: 10.1, rating: 'Critical' } })])],
      ['id が UUID でない', () => feedOf([rec(2, [sw('theme', 'delta-theme', [['*', true, '1.0.0', true]], [])], { id: 'not-a-uuid' })])],
      ['copyrights が無い', () => feedOf([rec(2, [sw('theme', 'delta-theme', [['*', true, '1.0.0', true]], [])], { copyrights: undefined })])],
    ];
    for (const [label, make] of bad) {
      expect(() => buildWordPressThemeData(make(), { fetchedAt: FETCHED_AT }), label).toThrow();
    }
  });

  it('記録の文章（title・description・remediation・researchers）を持たないこと（陰性）', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const { text } = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT });
    for (const marker of ['FIXTURE-TITLE-TEXT', 'FIXTURE-DESCRIPTION-TEXT', 'FIXTURE-REMEDIATION-TEXT', 'FIXTURE-RESEARCHER-NAME']) {
      expect(text).not.toContain(marker);
    }
  });

  it('1 slug 1 行の書式で、プラグインと同じ書き方（canonicalThemeText と同じバイト列）であること', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const { data, text } = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT });
    expect(text).toBe(canonicalThemeText(data));
    const lines = text.split('\n');
    for (const slug of Object.keys(data.themes)) {
      expect(lines.filter((l) => l.startsWith(`${JSON.stringify(slug)}:`)), slug).toHaveLength(1);
    }
  });

  it('slug の順に並び、各 slug の記録は id の順に並ぶこと', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const { data } = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT });
    const slugs = Object.keys(data.themes);
    expect(slugs).toEqual([...slugs].sort());
    for (const [slug, recs] of Object.entries(data.themes)) {
      const ids = recs.map((r) => r[0]);
      expect(ids, slug).toEqual([...ids].sort());
    }
  });
});

/* ------------------------------------------------------------------ */
/* 2. H8: 範囲と修正版の並べ替え（プラグインにも効く）                  */
/* ------------------------------------------------------------------ */

describe('T02 H8: 範囲と修正版を版の昇順に並べる（* が最初、数字の部分は数として比べる）', () => {
  it('テーマ: 範囲は from の版の昇順（同じ from なら to の版の昇順）、修正版は版の昇順', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const { data } = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT });
    const [r] = data.themes['zeta-theme'];
    expect(r[3]).toEqual(R_SORTED);
    expect(r[4]).toEqual(P_SORTED);
  });

  it('プラグイン: 同じ決まりで並ぶこと（informational・CVE なし・CVSS なしはそのまま）', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { data } = buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT });
    expect(data.plugins['zeta-plugin']).toEqual([[id22(uuid(10)), 0, 0, R_SORTED, P_SORTED, 1]]);
  });

  it('入力の順番（記録・software・範囲のキー・修正版）を入れ替えても、テーマとプラグインの出力が 1 バイトも変わらないこと', async () => {
    const { buildWordPressThemeData, buildWordPressPluginData } = await loadModule();
    const a = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).text;
    const b = buildWordPressThemeData(shuffledFeed(mixedFeed()), { fetchedAt: FETCHED_AT }).text;
    expect(b).toBe(a);
    const pa = buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).text;
    const pb = buildWordPressPluginData(shuffledFeed(mixedFeed()), { fetchedAt: FETCHED_AT }).text;
    expect(pb).toBe(pa);
  });

  it('版が同じで「含む」だけが違う 2 つの範囲も、入力の順番によらず同じ並びになり、どちらも残ること', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const a = buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).data.themes['eta-theme'][0][3];
    const b = buildWordPressThemeData(shuffledFeed(mixedFeed()), { fetchedAt: FETCHED_AT }).data.themes['eta-theme'][0][3];
    expect(a).toEqual(b);
    expect(a).toHaveLength(2);
    expect(a).toEqual(expect.arrayContaining([['3.0', 1, '3.1', 1], ['3.0', 0, '3.1', 1]]));
  });

  it('並べ替えのほかに、プラグインの記録の内容が変わらないこと（範囲・修正版を先に並べたフィードと同じバイト列）', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const presorted = feedOf([
      rec(1, [sw('plugin', 'alpha-forms', [['*', true, '2.3.0', true]], ['2.3.1'])]),
      rec(10, [sw('plugin', 'zeta-plugin', R_SORTED.map(([f, fi, t, ti]) => [f, fi === 1, t, ti === 1] as [string, boolean, string, boolean]), P_SORTED)], {
        informational: true,
        cve: null,
        cvss: null,
      }),
    ]);
    const unsorted = feedOf([
      rec(1, [sw('plugin', 'alpha-forms', [['*', true, '2.3.0', true]], ['2.3.1'])]),
      rec(10, [sw('plugin', 'zeta-plugin', R_UNSORTED, P_UNSORTED)], { informational: true, cve: null, cvss: null }),
    ]);
    expect(buildWordPressPluginData(unsorted, { fetchedAt: FETCHED_AT }).text).toBe(buildWordPressPluginData(presorted, { fetchedAt: FETCHED_AT }).text);
  });

  it('同じ記録の同じ slug が software に 2 回あるとき、範囲と修正版は重ねずにまとめ、並べること', async () => {
    const { buildWordPressThemeData } = await loadModule();
    const feed = feedOf([
      rec(20, [
        sw('theme', 'dup-theme', [['2.0', true, '2.1', true]], ['2.2']),
        sw('theme', 'dup-theme', [['1.0', true, '1.1', true], ['2.0', true, '2.1', true]], ['1.2', '2.2']),
      ]),
    ]);
    const [r] = buildWordPressThemeData(feed, { fetchedAt: FETCHED_AT }).data.themes['dup-theme'];
    expect(r[3]).toEqual([['1.0', 1, '1.1', 1], ['2.0', 1, '2.1', 1]]);
    expect(r[4]).toEqual(['1.2', '2.2']);
  });
});

/* ------------------------------------------------------------------ */
/* 3. checkWordPressThemeDataText                                      */
/* ------------------------------------------------------------------ */

describe('T02 §4: checkWordPressThemeDataText（themes.json の検証）', () => {
  async function built(): Promise<{ mod: WpModule; text: string; data: ThemeData }> {
    const mod = await loadModule();
    const { text, data } = mod.buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT });
    return { mod, text, data };
  }

  it('作ったものは合格すること（陽性）', async () => {
    const { mod, text } = await built();
    const r = mod.checkWordPressThemeDataText(text);
    expect(r.errors).toEqual([]);
    expect(r.ok).toBe(true);
  });

  it('プラグインの検証とテーマの検証を取り違えないこと（plugins.json はテーマの検証に、themes.json はプラグインの検証に不合格）', async () => {
    const { mod, text } = await built();
    const pluginText = mod.buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).text;
    expect(mod.checkWordPressPluginDataText(pluginText).ok).toBe(true);
    expect(mod.checkWordPressThemeDataText(pluginText).ok).toBe(false);
    expect(mod.checkWordPressPluginDataText(text).ok).toBe(false);
  });

  it('digest・themeCount・recordCount が中身と合わないと不合格（書式は 1 slug 1 行のまま）', async () => {
    const { mod, data } = await built();
    expect(mod.checkWordPressThemeDataText(canonicalThemeText({ ...data, digest: '0'.repeat(64) })).ok).toBe(false);
    expect(mod.checkWordPressThemeDataText(canonicalThemeText({ ...data, themeCount: data.themeCount + 1 })).ok).toBe(false);
    expect(mod.checkWordPressThemeDataText(canonicalThemeText({ ...data, recordCount: data.recordCount + 1 })).ok).toBe(false);
  });

  it('slug・記録の並び順が違うと不合格（digest を合わせ直す）', async () => {
    const { mod, data } = await built();
    const revSlugs = Object.fromEntries(Object.keys(data.themes).reverse().map((s) => [s, data.themes[s]]));
    expect(mod.checkWordPressThemeDataText(canonicalThemeText({ ...data, themes: revSlugs, digest: sha256(JSON.stringify(revSlugs)) })).ok).toBe(false);
    const revRecs = { ...data.themes, 'same-name': [...data.themes['same-name']].reverse() };
    expect(mod.checkWordPressThemeDataText(canonicalThemeText({ ...data, themes: revRecs, digest: sha256(JSON.stringify(revRecs)) })).ok).toBe(false);
  });

  it('notice の文が空・recordUrl が違う・schemaVersion が違う・JSON でないと不合格', async () => {
    const { mod, data } = await built();
    expect(mod.checkWordPressThemeDataText(canonicalThemeText({ ...data, notice: { ...data.notice, defiant: { ...data.notice.defiant, license: '' } } })).ok).toBe(false);
    expect(mod.checkWordPressThemeDataText(canonicalThemeText({ ...data, notice: { ...data.notice, recordUrl: 'https://wordfence.example.test/{id}' } })).ok).toBe(false);
    expect(mod.checkWordPressThemeDataText(canonicalThemeText({ ...data, schemaVersion: 2 })).ok).toBe(false);
    expect(mod.checkWordPressThemeDataText('{').ok).toBe(false);
  });

  it('書式だけが違う（1 行の JSON）と不合格', async () => {
    const { mod, data } = await built();
    expect(mod.checkWordPressThemeDataText(`${JSON.stringify(data)}\n`).ok).toBe(false);
  });

  it('T02 の時点の plugins.json（範囲・修正版をまだ並べ替えていない）も、プラグインの検証に合格すること', async () => {
    const mod = await loadModule();
    const data = mod.buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).data;
    const unsortedPlugins = {
      ...data.plugins,
      'zeta-plugin': data.plugins['zeta-plugin'].map((r) => [r[0], r[1], r[2], [...r[3]].reverse(), [...r[4]].reverse(), r[5]] as Rec),
    };
    const old: PluginData = { ...data, plugins: unsortedPlugins, digest: sha256(JSON.stringify(unsortedPlugins)) };
    const r = mod.checkWordPressPluginDataText(canonicalPluginText(old));
    expect(r.errors).toEqual([]);
    expect(r.ok).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/* 4. CLI（関数で呼ぶ。出力先は一時フォルダ）                            */
/* ------------------------------------------------------------------ */

describe('T02 §4: --input で両方を作る（--output と --themes-output）', () => {
  it('両方のファイルを作り、それぞれの検証に合格し、取得日時が同じで、2 回目も同じバイト列（終了コード 0）', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const input = writeJson(dir, 'feed.json', mixedFeed());
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    const args = ['--input', input, '--fetched-at', FETCHED_AT, '--output', out, '--themes-output', themesOut];
    const first = await quietly(() => mod.runWordPressPlugins(args, { env: {} }));
    expect(first.value, first.output).toBe(0);
    const p1 = fs.readFileSync(out);
    const t1 = fs.readFileSync(themesOut);
    expect(mod.checkWordPressPluginDataText(p1.toString('utf-8')).ok).toBe(true);
    expect(mod.checkWordPressThemeDataText(t1.toString('utf-8')).ok).toBe(true);
    expect((JSON.parse(t1.toString('utf-8')) as ThemeData).fetchedAt).toBe((JSON.parse(p1.toString('utf-8')) as PluginData).fetchedAt);
    expect(t1.toString('utf-8')).toBe(mod.buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);

    const second = await quietly(() => mod.runWordPressPlugins(args, { env: {} }));
    expect(second.value, second.output).toBe(0);
    expect(fs.readFileSync(out).equals(p1)).toBe(true);
    expect(fs.readFileSync(themesOut).equals(t1)).toBe(true);
  });

  it('--output だけのときは、テーマを読み書きしないこと（出力先のフォルダに themes.json ができない）', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const input = writeJson(dir, 'feed.json', mixedFeed());
    const out = path.join(dir, 'plugins.json');
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out], { env: {} }));
    expect(r.value, r.output).toBe(0);
    expect(fs.readdirSync(dir).sort()).toEqual(['feed.json', 'plugins.json']);
  });

  it('--output だけのときは、テーマの記録が 0 件のフィード（plugin だけ）でも今までどおり成功すること', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const input = writeJson(dir, 'feed.json', pluginOnlyFeed());
    const out = path.join(dir, 'plugins.json');
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out], { env: {} }));
    expect(r.value, r.output).toBe(0);
    expect(fs.existsSync(out)).toBe(true);
  });
});

describe('T02 §4: 片方の生成・検証の失敗で、両方のファイルが 1 バイトも変わらない', () => {
  /** 前回の両方のファイルを置いた出力先（countFeed(10, 10) から作る） */
  async function withPrevious(): Promise<{ mod: WpModule; dir: string; out: string; themesOut: string; pBefore: Buffer; tBefore: Buffer }> {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    const input = writeJson(dir, 'prev-feed.json', countFeed(10, 10));
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(0);
    fs.rmSync(input);
    return { mod, dir, out, themesOut, pBefore: fs.readFileSync(out), tBefore: fs.readFileSync(themesOut) };
  }

  const badThemeCvss = () => {
    const f = countFeed(10, 10);
    const k = uuid(500);
    f[k] = { ...f[k], cvss: { vector: '', score: 11, rating: 'Critical' } };
    return f;
  };
  const badPluginCvss = () => {
    const f = countFeed(10, 10);
    const k = uuid(100);
    f[k] = { ...f[k], cvss: { vector: '', score: -1, rating: 'None' } };
    return f;
  };

  const cases: Array<[string, () => unknown]> = [
    ['テーマの記録の CVSS が範囲外（テーマだけが失敗）', badThemeCvss],
    ['プラグインの記録の CVSS が範囲外（プラグインだけが失敗）', badPluginCvss],
    ['テーマの記録が 0 件（plugin だけのフィード）', () => countFeed(10, 0)],
    ['プラグインの記録が 0 件（theme だけのフィード）', () => countFeed(0, 10)],
    ['テーマの記録が前回の 80% 未満（10 → 7）', () => countFeed(10, 7)],
    ['プラグインの記録が前回の 80% 未満（10 → 7）', () => countFeed(7, 10)],
    ['JSON として読めない', () => '{ "broken": '],
  ];

  it.each(cases)('%s → 終了コード 2、両方とも前のファイルのまま、一時ファイルが残らない', async (_label, makeInput) => {
    const { mod, dir, out, themesOut, pBefore, tBefore } = await withPrevious();
    const input = writeJson(dir, 'feed.json', makeInput());
    // 前回と違う取得日時で実行する（成功する側を先に書き換えたら、必ずバイト列が食い違う）
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT_NEXT, '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(2);
    expect(fs.readFileSync(out).equals(pBefore), 'plugins.json が変わりました').toBe(true);
    expect(fs.readFileSync(themesOut).equals(tBefore), 'themes.json が変わりました').toBe(true);
    expect(fs.readdirSync(dir).sort(), '一時ファイルが残っています').toEqual(['feed.json', 'plugins.json', 'themes.json']);
  });

  // 前回 10 件 × 80% = 8 件。8 件は合格（8 は 8 未満ではない）、7 件は失敗。プラグインとテーマで別々に見る
  it('前回の 80% の決まりは、それぞれの件数で見ること（プラグイン 10 → 10、テーマ 10 → 8 は合格）', async () => {
    const { mod, dir, out, themesOut } = await withPrevious();
    const input = writeJson(dir, 'feed.json', countFeed(10, 8));
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(0);
    expect((JSON.parse(fs.readFileSync(themesOut, 'utf-8')) as ThemeData).recordCount).toBe(8);
    expect((JSON.parse(fs.readFileSync(out, 'utf-8')) as PluginData).recordCount).toBe(10);
  });

  it('テーマの件数が多く減っても、プラグインの件数だけでは判定しないこと（プラグイン 10 → 8 は合格、テーマ 10 → 10）', async () => {
    const { mod, dir, out, themesOut } = await withPrevious();
    const input = writeJson(dir, 'feed.json', countFeed(8, 10));
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(0);
  });

  it('前回の themes.json が無いとき（初めて）: プラグインがあれば作り、テーマの 80% の判定はしないこと', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    const prev = writeJson(dir, 'prev.json', countFeed(10, 0));
    expect((await quietly(() => mod.runWordPressPlugins(['--input', prev, '--fetched-at', FETCHED_AT, '--output', out], { env: {} }))).value).toBe(0);
    expect(fs.existsSync(themesOut)).toBe(false);
    const input = writeJson(dir, 'feed.json', countFeed(10, 1));
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(0);
    expect(mod.checkWordPressThemeDataText(fs.readFileSync(themesOut, 'utf-8')).ok).toBe(true);
  });

  it('前回の plugins.json があり themes.json が無いときに失敗したら、終了コード 2 で、plugins.json はそのまま、themes.json は作らない', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    const prev = writeJson(dir, 'prev.json', countFeed(10, 0));
    expect((await quietly(() => mod.runWordPressPlugins(['--input', prev, '--fetched-at', FETCHED_AT, '--output', out], { env: {} }))).value).toBe(0);
    const before = fs.readFileSync(out);
    // プラグインの件数も変え（10 → 11）、取得日時も前回と違えて、plugins.json を先に書き換えたら必ず食い違うようにする
    const input = writeJson(dir, 'feed.json', countFeed(11, 0));
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT_NEXT, '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(2);
    expect(fs.readFileSync(out).equals(before)).toBe(true);
    expect(fs.existsSync(themesOut)).toBe(false);
  });

  it('前回のファイルがどちらも無いときに失敗したら、終了コード 1 で、どちらも作らない', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    const input = writeJson(dir, 'feed.json', countFeed(5, 0));
    const r = await quietly(() => mod.runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(1);
    expect(fs.existsSync(out)).toBe(false);
    expect(fs.existsSync(themesOut)).toBe(false);
  });
});

describe('T02 §4: --check で 2 つのファイルを見る', () => {
  async function files(): Promise<{ mod: WpModule; dir: string; out: string; themesOut: string }> {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    fs.writeFileSync(out, mod.buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);
    fs.writeFileSync(themesOut, mod.buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);
    return { mod, dir, out, themesOut };
  }

  it('両方が正しければ 0', async () => {
    const { mod, out, themesOut } = await files();
    const r = await quietly(() => mod.runWordPressPlugins(['--check', '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(0);
  });

  it('themes.json が壊れていれば 1（plugins.json が正しくても）', async () => {
    const { mod, out, themesOut } = await files();
    const data = JSON.parse(fs.readFileSync(themesOut, 'utf-8')) as ThemeData;
    fs.writeFileSync(themesOut, canonicalThemeText({ ...data, digest: '0'.repeat(64) }));
    const r = await quietly(() => mod.runWordPressPlugins(['--check', '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(1);
  });

  it('plugins.json が壊れていれば 1（themes.json が正しくても）', async () => {
    const { mod, out, themesOut } = await files();
    fs.writeFileSync(out, '{');
    const r = await quietly(() => mod.runWordPressPlugins(['--check', '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(1);
  });

  // v1.8.8 T03（§4「T03 で失敗にする」）: T02 では警告で合格だったものを、失敗（1）に切り替えた。設計メモ T03「期待値を変えた既存テスト」
  it('T03: themes.json が無いときは不合格（1）にし、理由に themes.json かテーマの語があること', async () => {
    const { mod, out, themesOut } = await files();
    fs.rmSync(themesOut);
    const r = await quietly(() => mod.runWordPressPlugins(['--check', '--output', out, '--themes-output', themesOut], { env: {} }));
    expect(r.value, r.output).toBe(1);
    expect(r.output).toMatch(/themes\.json|テーマ/);
  });

  it('--check --output だけのときは、今までどおり plugins.json だけを見ること（隣の壊れた themes.json を見ない）', async () => {
    const { mod, out, themesOut } = await files();
    fs.writeFileSync(themesOut, '{');
    const r = await quietly(() => mod.runWordPressPlugins(['--check', '--output', out], { env: {} }));
    expect(r.value, r.output).toBe(0);
  });
});

/* ------------------------------------------------------------------ */
/* 5. --fetch（偽の fetch）と API キー                                  */
/* ------------------------------------------------------------------ */

describe('T02 §4・K3: --fetch でテーマも作る。通信は 1 回、API キーを出さない', () => {
  const ok = (feed: unknown) => new Response(JSON.stringify(feed), { status: 200, headers: { 'content-type': 'application/json' } });
  /** 本文（記録の題名・説明）にキーの目印を含むフィード。生成物にも出力にも出てはいけない */
  const feedWithKeyInText = () => {
    const f = mixedFeed();
    for (const r of Object.values(f)) {
      r.title = `title ${KEY_MARKER}`;
      r.description = `desc ${KEY_MARKER}`;
    }
    return f;
  };

  it('production の URL を 1 回だけ取得し、両方のファイルを取得の時刻で作ること。出力とファイルにキーが無いこと', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    const calls: Array<{ url: string; auth: string | null }> = [];
    const fetchImpl = vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url: String(url), auth: new Headers(init?.headers).get('authorization') });
      return ok(feedWithKeyInText());
    });
    const r = await quietly(() =>
      mod.runWordPressPlugins(['--fetch', '--output', out, '--themes-output', themesOut], {
        env: { WORDFENCE_API_KEY: KEY_MARKER },
        fetchImpl,
        sleep: noSleep,
        now: () => new Date(FETCHED_AT),
      })
    );
    expect(r.value, r.output).toBe(0);
    expect(calls).toEqual([{ url: PRODUCTION_URL, auth: `Bearer ${KEY_MARKER}` }]);
    const themes = JSON.parse(fs.readFileSync(themesOut, 'utf-8')) as ThemeData;
    expect(themes.fetchedAt).toBe(FETCHED_AT);
    expect((JSON.parse(fs.readFileSync(out, 'utf-8')) as PluginData).fetchedAt).toBe(FETCHED_AT);
    expect(r.output).not.toContain(KEY_MARKER);
    expect(fs.readFileSync(out, 'utf-8')).not.toContain(KEY_MARKER);
    expect(fs.readFileSync(themesOut, 'utf-8')).not.toContain(KEY_MARKER);
  });

  it('取得したフィードのテーマの検証に失敗したら、終了コード 2 で両方そのまま、キーを出さないこと', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    fs.writeFileSync(out, mod.buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);
    fs.writeFileSync(themesOut, mod.buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);
    const pBefore = fs.readFileSync(out);
    const tBefore = fs.readFileSync(themesOut);
    const bad = feedWithKeyInText();
    bad[uuid(2)] = { ...bad[uuid(2)], cvss: { vector: KEY_MARKER, score: 99, rating: KEY_MARKER } };
    const fetchImpl = vi.fn(async () => ok(bad));
    const r = await quietly(() =>
      mod.runWordPressPlugins(['--fetch', '--output', out, '--themes-output', themesOut], {
        env: { WORDFENCE_API_KEY: KEY_MARKER },
        fetchImpl,
        sleep: noSleep,
        // 前回と違う取得の時刻（plugins.json を先に書き換えたら、必ずバイト列が食い違う）
        now: () => new Date(FETCHED_AT_NEXT),
      })
    );
    expect(r.value).toBe(2);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fs.readFileSync(out).equals(pBefore)).toBe(true);
    expect(fs.readFileSync(themesOut).equals(tBefore)).toBe(true);
    expect(r.output).not.toContain(KEY_MARKER);
  });

  it('401 は再試行せず、終了コード 2 で両方そのまま、キーを出さないこと（応答の本文にキーがあっても）', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    fs.writeFileSync(out, mod.buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);
    fs.writeFileSync(themesOut, mod.buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);
    const pBefore = fs.readFileSync(out);
    const tBefore = fs.readFileSync(themesOut);
    const fetchImpl = vi.fn(async () => new Response(`invalid key ${KEY_MARKER}`, { status: 401 }));
    const r = await quietly(() =>
      mod.runWordPressPlugins(['--fetch', '--output', out, '--themes-output', themesOut], {
        env: { WORDFENCE_API_KEY: KEY_MARKER },
        fetchImpl,
        sleep: noSleep,
        now: () => new Date(FETCHED_AT),
      })
    );
    expect(r.value).toBe(2);
    expect(fetchImpl).toHaveBeenCalledTimes(1);
    expect(fs.readFileSync(out).equals(pBefore)).toBe(true);
    expect(fs.readFileSync(themesOut).equals(tBefore)).toBe(true);
    expect(r.output).not.toContain(KEY_MARKER);
  });

  it('fetch が例外（文にキーを含む）を投げても、例外を外に投げず、キーを出さず、終了コード 2', async () => {
    const mod = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const themesOut = path.join(dir, 'themes.json');
    fs.writeFileSync(out, mod.buildWordPressPluginData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);
    fs.writeFileSync(themesOut, mod.buildWordPressThemeData(mixedFeed(), { fetchedAt: FETCHED_AT }).text);
    const pBefore = fs.readFileSync(out);
    const tBefore = fs.readFileSync(themesOut);
    const fetchImpl = vi.fn(async () => {
      throw new Error(`connect failed (Authorization: Bearer ${KEY_MARKER})`);
    });
    let thrown: unknown = null;
    let r: { value: number; output: string } | null = null;
    try {
      r = await quietly(() =>
        mod.runWordPressPlugins(['--fetch', '--output', out, '--themes-output', themesOut], {
          env: { WORDFENCE_API_KEY: KEY_MARKER },
          fetchImpl,
          sleep: noSleep,
          now: () => new Date(FETCHED_AT),
        })
      );
    } catch (e) {
      thrown = e;
    }
    expect(thrown).toBeNull();
    expect(r?.value).toBe(2);
    expect(r?.output ?? '').not.toContain(KEY_MARKER);
    expect(fs.readFileSync(out).equals(pBefore)).toBe(true);
    expect(fs.readFileSync(themesOut).equals(tBefore)).toBe(true);
  });
});

/* ------------------------------------------------------------------ */
/* 6. 既定の出力先（scripts/advisories/ を一時フォルダに写して実行）      */
/* ------------------------------------------------------------------ */

describe('T02 §4: 既定の出力先（data/advisories/wordpress/plugins.json と themes.json）', () => {
  /** 一時フォルダに scripts/advisories/ を写す（リポジトリの data/ には触れない） */
  function makeLayout(): { root: string; script: string; pluginsPath: string; themesPath: string } {
    const root = makeTemp('wp-themes-layout-');
    fs.cpSync(ADVISORIES_DIR, path.join(root, 'scripts', 'advisories'), { recursive: true });
    const script = fs.realpathSync(path.join(root, 'scripts', 'advisories', 'wordpress-plugins.mjs'));
    const wpDir = path.join(root, 'data', 'advisories', 'wordpress');
    return { root, script, pluginsPath: path.join(wpDir, 'plugins.json'), themesPath: path.join(wpDir, 'themes.json') };
  }
  function run(script: string, root: string, args: string[]): { status: number | null; output: string } {
    const r = spawnSync(process.execPath, [script, ...args], { cwd: root, encoding: 'utf-8', env: { PATH: process.env.PATH ?? '' } });
    return { status: r.status, output: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
  }

  it('前提: 写したスクリプトは一時フォルダの中にある（リポジトリの外）', () => {
    const { script } = makeLayout();
    expect(script.startsWith(fs.realpathSync(REPO_ROOT) + path.sep)).toBe(false);
  });

  it('引数の出力先なし（--input・--fetched-at だけ）: 既定の 2 つのファイルを作り、--check（引数なし）が通ること', () => {
    const { root, script, pluginsPath, themesPath } = makeLayout();
    const input = writeJson(root, 'feed.json', mixedFeed());
    const a = run(script, root, ['--input', input, '--fetched-at', FETCHED_AT]);
    expect(a.status, a.output).toBe(0);
    expect(fs.existsSync(pluginsPath)).toBe(true);
    expect(fs.existsSync(themesPath)).toBe(true);
    const c = run(script, root, ['--check']);
    expect(c.status, c.output).toBe(0);
  });

  it('--output だけの実行では、既定の themes.json もできないこと', () => {
    const { root, script, themesPath } = makeLayout();
    const input = writeJson(root, 'feed.json', mixedFeed());
    const out = path.join(root, 'elsewhere', 'plugins.json');
    fs.mkdirSync(path.dirname(out), { recursive: true });
    const a = run(script, root, ['--input', input, '--fetched-at', FETCHED_AT, '--output', out]);
    expect(a.status, a.output).toBe(0);
    expect(fs.existsSync(out)).toBe(true);
    expect(fs.existsSync(themesPath)).toBe(false);
    expect(fs.readdirSync(path.dirname(out))).toEqual(['plugins.json']);
  });

  // v1.8.8 T03（§4「T03 で失敗にする」）: themes.json が無いときを、T02 の合格（警告）から不合格（1）に切り替えた
  it('T03: --check（引数なし）は、plugins.json が正しくても themes.json が無ければ不合格（1）。themes.json が壊れていても不合格', () => {
    const { root, script, pluginsPath, themesPath } = makeLayout();
    const input = writeJson(root, 'feed.json', mixedFeed());
    expect(run(script, root, ['--input', input, '--fetched-at', FETCHED_AT]).status).toBe(0);
    fs.rmSync(themesPath);
    const missing = run(script, root, ['--check']);
    expect(missing.status, missing.output).toBe(1);
    expect(missing.output).toMatch(/themes\.json|テーマ/);
    fs.writeFileSync(themesPath, '{');
    const broken = run(script, root, ['--check']);
    expect(broken.status, broken.output).toBe(1);
    expect(fs.existsSync(pluginsPath)).toBe(true);
  });

  it('既定の出力先で片方が失敗したら、既定の 2 つのファイルが変わらない（終了コード 2）', () => {
    const { root, script, pluginsPath, themesPath } = makeLayout();
    const good = writeJson(root, 'feed.json', countFeed(10, 10));
    expect(run(script, root, ['--input', good, '--fetched-at', FETCHED_AT]).status).toBe(0);
    const pBefore = fs.readFileSync(pluginsPath);
    const tBefore = fs.readFileSync(themesPath);
    // テーマだけが 80% 未満で失敗する。取得日時を前回と違えて、plugins.json を先に書き換えたら必ず食い違うようにする
    const bad = writeJson(root, 'bad.json', countFeed(10, 7));
    const r = run(script, root, ['--input', bad, '--fetched-at', FETCHED_AT_NEXT]);
    expect(r.status, r.output).toBe(2);
    expect(fs.readFileSync(pluginsPath).equals(pBefore)).toBe(true);
    expect(fs.readFileSync(themesPath).equals(tBefore)).toBe(true);
    expect(fs.readdirSync(path.dirname(pluginsPath)).sort()).toEqual(['plugins.json', 'themes.json']);
  });
});
