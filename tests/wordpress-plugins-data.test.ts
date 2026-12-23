/**
 * v1.8.6 T02（B・H4・H5・H7、指示書 §4.1・§4.2）: WordPress のプラグインの脆弱性データの生成・検証・取得
 *
 * scripts/advisories/wordpress-plugins.mjs の公開 API（設計メモ docs/dev/v1.8.6/design/T02.md「実装の方針」）:
 *   - uuidToId22(uuid) / id22ToUuid(id22)
 *   - buildWordPressPluginData(feed, { fetchedAt }) → { data, text, stats: { excludedSlugCount, pluginCount, recordCount } }（検証に失敗したら例外）
 *   - checkWordPressPluginDataText(text) → { ok, errors }
 *   - runWordPressPlugins(argv, deps) → Promise<終了コード>（deps: env・fetchImpl・sleep・now・timeoutMs）
 *   - WORDFENCE_PRODUCTION_URL
 * テストは tests/fixtures/wordpress/ の小さなデータだけを使い、data/advisories/wordpress/plugins.json を読まない。
 * 取得は偽の fetch で行い、ネットワークに出ない（globalThis.fetch も呼ばれたら失敗にする）。
 * 一時ディレクトリは os.tmpdir() に作り、fs.realpathSync で解決してから渡す。
 */
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';

const SCRIPT = path.join(REPO_ROOT, 'scripts', 'advisories', 'wordpress-plugins.mjs');
const FEED_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'feed-small.json');
const PLUGINS_FIXTURE_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const FETCHED_AT = '2000-01-02T03:04:05.000Z';
const PRODUCTION_URL = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production';
const RECORD_URL = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/{id}';
/** API キーの目印。成功・HTTP エラー・例外のどれでも、出力とファイルに出てはいけない */
const KEY_MARKER = 'WFKEY-MARKER-7c1e9b2d-0a4f-must-never-appear';

type Rec = [string, string | 0, number, Array<[string, 0 | 1, string, 0 | 1]>, string[], 0 | 1];
interface WpData {
  schemaVersion: number;
  fetchedAt: string;
  pluginCount: number;
  recordCount: number;
  digest: string;
  notice: {
    recordUrl: string;
    defiant: { notice: string; license: string; licenseUrl: string };
    mitre: { notice: string; license: string; licenseUrl: string };
  };
  plugins: Record<string, Rec[]>;
}
interface BuildResult {
  data: WpData;
  text: string;
  stats: { excludedSlugCount: number; pluginCount: number; recordCount: number };
}
interface Deps {
  env?: Record<string, string | undefined>;
  fetchImpl?: (url: string, init?: RequestInit) => Promise<Response>;
  sleep?: (ms: number) => Promise<void>;
  now?: () => Date;
  timeoutMs?: number;
}
interface WpModule {
  uuidToId22: (uuid: string) => string;
  id22ToUuid: (id: string) => string;
  buildWordPressPluginData: (feed: unknown, options: { fetchedAt: string }) => BuildResult;
  checkWordPressPluginDataText: (text: string) => { ok: boolean; errors: string[] };
  runWordPressPlugins: (argv: string[], deps?: Deps) => Promise<number>;
  WORDFENCE_PRODUCTION_URL: string;
}

type FetchFeed = (options: { apiKey: string; fetchImpl: typeof fetch; timeoutMs?: number; sleep?: (ms: number) => Promise<void>; maxRetries?: number }) => Promise<unknown>;

/**
 * 設計メモの serialize の書式（1 slug 1 行）でテキストを作る。--check の陰性のテストで、
 * 書式は正しいまま調べたい項目だけを壊したテキストを作るために使う（書式の違いだけで不合格になる偽陽性を防ぐ）。
 * 固定データと同じバイト列になることを、下の「書式の写し」のテストで確かめる。
 */
function canonicalText(d: WpData): string {
  const slugs = Object.keys(d.plugins);
  return [
    '{',
    `"schemaVersion": ${JSON.stringify(d.schemaVersion)},`,
    `"fetchedAt": ${JSON.stringify(d.fetchedAt)},`,
    `"pluginCount": ${JSON.stringify(d.pluginCount)},`,
    `"recordCount": ${JSON.stringify(d.recordCount)},`,
    `"digest": ${JSON.stringify(d.digest)},`,
    `"notice": ${JSON.stringify(d.notice)},`,
    '"plugins": {',
    ...slugs.map((s, i) => `${JSON.stringify(s)}: ${JSON.stringify(d.plugins[s])}${i < slugs.length - 1 ? ',' : ''}`),
    '}',
    '}',
  ].join('\n') + '\n';
}

async function loadModule(): Promise<WpModule> {
  expect(fs.existsSync(SCRIPT), 'scripts/advisories/wordpress-plugins.mjs がありません').toBe(true);
  const mod = (await import(/* @vite-ignore */ SCRIPT)) as Partial<WpModule>;
  for (const name of ['uuidToId22', 'id22ToUuid', 'buildWordPressPluginData', 'checkWordPressPluginDataText', 'runWordPressPlugins'] as const) {
    expect(typeof mod[name], `${name} が export されていません`).toBe('function');
  }
  return mod as WpModule;
}

const tempDirs: string[] = [];
function makeTemp(prefix = 'wp-plugins-'): string {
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

function readFeed(): Record<string, Record<string, unknown>> {
  return JSON.parse(fs.readFileSync(FEED_PATH, 'utf-8'));
}
function id22(uuid: string): string {
  return Buffer.from(uuid.replace(/-/g, ''), 'hex').toString('base64url');
}
const sha256 = (s: string) => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

const U = {
  r1: '0b3c1e2a-4d5f-4a6b-8c7d-9e0f1a2b3c4d',
  r2: '1a2b3c4d-5e6f-4a7b-8c9d-0e1f2a3b4c5d',
  r3: '2b3c4d5e-6f70-4182-93a4-b5c6d7e8f901',
  r4: '3c4d5e6f-7081-4293-a4b5-c6d7e8f90a1b',
  r5: '4d5e6f70-8192-43a4-b5c6-d7e8f90a1b2c',
  r9: '8192a3b4-c5d6-47e8-b90a-1b2c3d4e5f60',
};

/** n 件のプラグインの記録だけを持つ、合成のフィード（記録の数の 80% の検証用） */
function makeFeed(n: number): Record<string, unknown> {
  const feed: Record<string, unknown> = {};
  const base = readFeed()[U.r1];
  for (let i = 0; i < n; i++) {
    const uuid = `00000000-0000-4000-8000-${String(i + 1).padStart(12, '0')}`;
    feed[uuid] = {
      ...base,
      id: uuid,
      software: [
        {
          type: 'plugin',
          name: `Synthetic ${i}`,
          slug: `synthetic-${String(i).padStart(3, '0')}`,
          affected_versions: { '* - 1.0.0': { from_version: '*', from_inclusive: true, to_version: '1.0.0', to_inclusive: true } },
          patched: true,
          patched_versions: ['1.0.1'],
        },
      ],
    };
  }
  return feed;
}

function writeJson(dir: string, name: string, value: unknown): string {
  const p = path.join(dir, name);
  fs.writeFileSync(p, typeof value === 'string' ? value : JSON.stringify(value, null, 2));
  return p;
}

/** 前回のファイル（固定の plugins.fixture.json の写し）を置いた出力先 */
function outputWithPrevious(dir: string): { out: string; before: Buffer } {
  const out = path.join(dir, 'plugins.json');
  fs.copyFileSync(PLUGINS_FIXTURE_PATH, out);
  return { out, before: fs.readFileSync(out) };
}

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
  return {
    text: () => chunks.join('\n'),
    restore: () => spies.forEach((s) => s.mockRestore()),
  };
}

/** 本物の fetch が呼ばれたら失敗にする（テストからネットワークに出ない） */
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

const noSleep = async () => {};

describe('T02 H5: UUID ↔ 22 文字', () => {
  it.each([U.r1, U.r3, U.r9, '00000000-0000-0000-0000-000000000000', 'ffffffff-ffff-ffff-ffff-ffffffffffff'])('%s → 22 文字 → 元の UUID', async (uuid) => {
    const { uuidToId22, id22ToUuid } = await loadModule();
    const short = uuidToId22(uuid);
    expect(short).toMatch(/^[A-Za-z0-9_-]{22}$/);
    expect(short).toBe(id22(uuid));
    expect(id22ToUuid(short)).toBe(uuid);
  });

  it('大文字の UUID も同じ 22 文字になり、戻すと小文字の UUID になること', async () => {
    const { uuidToId22, id22ToUuid } = await loadModule();
    expect(uuidToId22(U.r9.toUpperCase())).toBe(id22(U.r9));
    expect(id22ToUuid(uuidToId22(U.r9.toUpperCase()))).toBe(U.r9);
  });

  it('UUID でない値は例外にすること（陰性）', async () => {
    const { uuidToId22 } = await loadModule();
    for (const bad of ['not-a-uuid', '', '0b3c1e2a4d5f4a6b8c7d9e0f1a2b3c4d00', '0b3c1e2a-4d5f-4a6b-8c7d-9e0f1a2b3c4g']) {
      expect(() => uuidToId22(bad), bad).toThrow();
    }
  });
});

describe('T02 §4.1: 小さなフィードから plugins.json の形ができる', () => {
  it('上位のキーがこの順で、件数・digest・notice が §4.1 のとおり', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { data, text } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    const parsed = JSON.parse(text) as WpData;
    expect(parsed).toEqual(data);
    expect(Object.keys(parsed)).toEqual(['schemaVersion', 'fetchedAt', 'pluginCount', 'recordCount', 'digest', 'notice', 'plugins']);
    expect(parsed.schemaVersion).toBe(1);
    expect(new Date(parsed.fetchedAt).toISOString()).toBe(FETCHED_AT);
    expect(parsed.pluginCount).toBe(Object.keys(parsed.plugins).length);
    expect(parsed.recordCount).toBe(Object.values(parsed.plugins).reduce((n, r) => n + r.length, 0));
    expect(parsed.digest).toBe(sha256(JSON.stringify(parsed.plugins)));
    expect(parsed.notice.recordUrl).toBe(RECORD_URL);
  });

  it('プラグインだけを残し、テーマ・本体・URL の slug を除き、大文字の slug を小文字にまとめること', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { data, stats } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    expect(Object.keys(data.plugins)).toEqual(['alpha-forms', 'beta-gallery', 'gamma-seo', 'zeta-cache']);
    expect(Object.keys(data.plugins)).not.toContain('delta-theme');
    expect(Object.keys(data.plugins)).not.toContain('wordpress');
    expect(Object.keys(data.plugins).some((s) => s.includes('/') || s.includes(':'))).toBe(false);
    expect(stats.excludedSlugCount).toBe(1);
    expect(stats.pluginCount).toBe(4);
    expect(stats.recordCount).toBe(7);
  });

  it('記録の中身: id は 22 文字、CVE は CVE- を除く（無ければ 0）、CVSS は数値（無ければ 0）、範囲、修正版、informational', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { data } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    const byId = (slug: string, uuid: string) => data.plugins[slug].find((r) => r[0] === id22(uuid));

    expect(byId('alpha-forms', U.r1)).toEqual([id22(U.r1), '2026-10001', 6.1, [['*', 1, '2.3.0', 1]], ['2.3.1'], 0]);
    // CVE なし・CVSS なし・修正版なし
    expect(byId('alpha-forms', U.r2)).toEqual([id22(U.r2), 0, 0, [['1.0.0', 1, '1.4.2', 1]], [], 0]);
    // 全版対象（* から *）
    expect(byId('gamma-seo', U.r4)).toEqual([id22(U.r4), '2024-30003', 5.3, [['*', 1, '*', 1]], [], 0]);
    // informational
    expect(byId('gamma-seo', U.r5)?.[5]).toBe(1);
    expect(byId('gamma-seo', U.r5)?.[1]).toBe(0);
    expect(byId('gamma-seo', U.r5)?.[2]).toBe(0);
  });

  it('範囲が 2 つの記録は 2 つの範囲を持ち、含む・含まないが 1・0 で入ること（範囲と修正版の順番は問わない）', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { data } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    const rec = data.plugins['beta-gallery'].find((r) => r[0] === id22(U.r3));
    expect(rec).toBeDefined();
    const [, cve, cvss, ranges, patched, info] = rec as Rec;
    expect(cve).toBe('2025-20002');
    expect(cvss).toBe(8.8);
    expect(info).toBe(0);
    expect(ranges).toHaveLength(2);
    expect(ranges).toEqual(
      expect.arrayContaining([
        ['1.0.0', 1, '1.2.9', 1],
        ['2.0.0', 1, '2.0.5', 0],
      ])
    );
    expect([...patched].sort()).toEqual(['1.3.0', '2.0.5']);
  });

  it('候補が複数: 1 つの記録が 2 つのプラグインに当たるときは、両方の slug にそれぞれの範囲で入り、大文字の slug（Beta-Gallery）とまとまること', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { data } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    expect(data.plugins['beta-gallery'].map((r) => r[0]).sort()).toEqual([id22(U.r3), id22(U.r9)].sort());
    expect(data.plugins['beta-gallery'].find((r) => r[0] === id22(U.r9))?.[3]).toEqual([['*', 1, '2.1.0', 0]]);
    expect(data.plugins['zeta-cache']).toEqual([[id22(U.r9), '2026-10009', 4.3, [['0.9.0', 0, '0.9.4', 1]], ['0.9.5'], 0]]);
  });

  it('slug の順に並び、各 slug の記録は id（22 文字）の順に並ぶこと', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { data } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    const slugs = Object.keys(data.plugins);
    expect(slugs).toEqual([...slugs].sort());
    for (const [slug, recs] of Object.entries(data.plugins)) {
      const ids = recs.map((r) => r[0]);
      expect(ids, slug).toEqual([...ids].sort());
      expect(new Set(ids).size, `${slug} に同じ id が 2 回あります`).toBe(ids.length);
    }
  });

  it('notice は copyrights の文をそのまま写すこと（Defiant と MITRE。自分で書かない）', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const feed = readFeed();
    const { data } = buildWordPressPluginData(feed, { fetchedAt: FETCHED_AT });
    const cr = feed[U.r1].copyrights as Record<string, Record<string, string>>;
    expect(data.notice.defiant).toEqual({ notice: cr.defiant.notice, license: cr.defiant.license, licenseUrl: cr.defiant.license_url });
    expect(data.notice.mitre).toEqual({ notice: cr.mitre.notice, license: cr.mitre.license, licenseUrl: cr.mitre.license_url });
  });

  it('記録の文章（title・description・remediation・researchers）を持たないこと（陰性）', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { text } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    for (const marker of ['FIXTURE-TITLE-TEXT', 'FIXTURE-DESCRIPTION-TEXT', 'FIXTURE-REMEDIATION-TEXT', 'FIXTURE-RESEARCHER-NAME', 'FIXTURE-CWE-TEXT']) {
      expect(text).not.toContain(marker);
    }
  });

  it('H4: 1 slug を 1 行で書くこと（各 slug の行だけで、その slug の記録が読める）', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const { data, text } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    expect(text.endsWith('\n')).toBe(true);
    const lines = text.split('\n');
    for (const slug of Object.keys(data.plugins)) {
      const hits = lines.filter((l) => l.includes(`${JSON.stringify(slug)}:`));
      expect(hits, slug).toHaveLength(1);
      const line = hits[0].trim().replace(/,$/, '');
      expect(JSON.parse(`{${line}}`)[slug]).toEqual(data.plugins[slug]);
    }
  });

  it('2 回作っても同じバイト列になり、フィードの記録の順番を入れ替えても同じになること', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const a = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT }).text;
    const b = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT }).text;
    expect(b).toBe(a);
    const feed = readFeed();
    const reversed = Object.fromEntries(Object.entries(feed).reverse());
    expect(buildWordPressPluginData(reversed, { fetchedAt: FETCHED_AT }).text).toBe(a);
  });

  it('作ったものは --check の検査（checkWordPressPluginDataText）に合格すること', async () => {
    const { buildWordPressPluginData, checkWordPressPluginDataText } = await loadModule();
    const { text } = buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    const r = checkWordPressPluginDataText(text);
    expect(r.errors).toEqual([]);
    expect(r.ok).toBe(true);
  });
});

describe('T02 §4.2: --input（手元のフィードから作る）', () => {
  it('--input と --fetched-at で書き出し、2 回目も同じバイト列（終了コード 0）', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const cap = captureOutput();
    try {
      expect(await runWordPressPlugins(['--input', FEED_PATH, '--fetched-at', FETCHED_AT, '--output', out], { env: {} })).toBe(0);
      const first = fs.readFileSync(out);
      expect(await runWordPressPlugins(['--input', FEED_PATH, '--fetched-at', FETCHED_AT, '--output', out], { env: {} })).toBe(0);
      expect(fs.readFileSync(out).equals(first)).toBe(true);
      expect(new Date((JSON.parse(first.toString('utf-8')) as WpData).fetchedAt).toISOString()).toBe(FETCHED_AT);
    } finally {
      cap.restore();
    }
  });

  it('--fetched-at が無い・日時でないときは失敗にし、実行した時刻で代えない（ファイルを作らない）', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const cap = captureOutput();
    try {
      expect(await runWordPressPlugins(['--input', FEED_PATH, '--output', out], { env: {} })).not.toBe(0);
      expect(await runWordPressPlugins(['--input', FEED_PATH, '--fetched-at', 'yesterday', '--output', out], { env: {} })).not.toBe(0);
    } finally {
      cap.restore();
    }
    expect(fs.existsSync(out)).toBe(false);
  });
});

describe('T02 §4.2: 検証の失敗ごとに、前回のファイルが変わらない（終了コード 2）', () => {
  const feedWith = (mutate: (feed: Record<string, Record<string, unknown>>) => void) => {
    const feed = readFeed();
    mutate(feed);
    return feed;
  };
  const cases: Array<[string, () => unknown]> = [
    ['JSON として読めない', () => '{ "broken": '],
    ['記録が 0 件（空のフィード）', () => ({})],
    ['プラグインの記録が 0 件（テーマと本体だけ）', () => feedWith((f) => Object.keys(f).forEach((k) => { if (!['5e6f7081-92a3-44b5-86d7-e8f90a1b2c3d', '6f708192-a3b4-45c6-97e8-f90a1b2c3d4e'].includes(k)) delete f[k]; }))],
    ['CVSS が 10 を超える', () => feedWith((f) => { f[U.r1].cvss = { vector: '', score: 10.1, rating: 'Critical' }; })],
    ['CVSS が負', () => feedWith((f) => { f[U.r1].cvss = { vector: '', score: -0.1, rating: 'None' }; })],
    ['id が UUID でない', () => feedWith((f) => { f[U.r1].id = 'not-a-uuid'; })],
    ['copyrights がどの記録にも無い（notice が空）', () => feedWith((f) => Object.values(f).forEach((r) => { delete r.copyrights; }))],
    ['Defiant の notice が空', () => feedWith((f) => Object.values(f).forEach((r) => { ((r.copyrights as Record<string, Record<string, string>>).defiant).notice = ''; }))],
    ['MITRE の文がどの記録にも無い', () => feedWith((f) => Object.values(f).forEach((r) => { delete (r.copyrights as Record<string, unknown>).mitre; }))],
    ['記録によって許諾文が違う', () => feedWith((f) => { ((f[U.r3].copyrights as Record<string, Record<string, string>>).defiant).license = 'A DIFFERENT LICENSE TEXT'; })],
  ];

  it.each(cases)('%s', async (_name, makeInput) => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const input = writeJson(dir, 'feed.json', makeInput());
    const { out, before } = outputWithPrevious(dir);
    const cap = captureOutput();
    let code: number;
    try {
      code = await runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out], { env: {} });
    } finally {
      cap.restore();
    }
    expect(code).toBe(2);
    expect(fs.readFileSync(out).equals(before), '前回のファイルが変わりました').toBe(true);
    expect(fs.readdirSync(dir).sort(), '一時ファイルが残っています').toEqual(['feed.json', 'plugins.json']);
  });

  it('前回のファイルが無いときに検証に失敗したら終了コード 1 で、ファイルを作らない', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const input = writeJson(dir, 'feed.json', '{ "broken": ');
    const out = path.join(dir, 'plugins.json');
    const cap = captureOutput();
    let code: number;
    try {
      code = await runWordPressPlugins(['--input', input, '--fetched-at', FETCHED_AT, '--output', out], { env: {} });
    } finally {
      cap.restore();
    }
    expect(code).toBe(1);
    expect(fs.existsSync(out)).toBe(false);
  });

  it('CVSS がちょうど 0 と 10 なら合格すること（陰性: 境界を除きすぎない）', async () => {
    const { buildWordPressPluginData } = await loadModule();
    const feed = readFeed();
    feed[U.r1].cvss = { vector: '', score: 10, rating: 'Critical' };
    feed[U.r3].cvss = { vector: '', score: 0, rating: 'None' };
    const { data } = buildWordPressPluginData(feed, { fetchedAt: FETCHED_AT });
    expect(data.plugins['alpha-forms'].find((r) => r[0] === id22(U.r1))?.[2]).toBe(10);
  });

  it('記録の数が前回の 80% 未満なら失敗、80% 以上なら書き換える（前回 10 件 → 7 件は失敗、8 件は合格）', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const cap = captureOutput();
    try {
      expect(await runWordPressPlugins(['--input', writeJson(dir, 'f10.json', makeFeed(10)), '--fetched-at', FETCHED_AT, '--output', out], { env: {} })).toBe(0);
      expect((JSON.parse(fs.readFileSync(out, 'utf-8')) as WpData).recordCount).toBe(10);
      const before = fs.readFileSync(out);

      expect(await runWordPressPlugins(['--input', writeJson(dir, 'f7.json', makeFeed(7)), '--fetched-at', FETCHED_AT, '--output', out], { env: {} })).toBe(2);
      expect(fs.readFileSync(out).equals(before)).toBe(true);

      expect(await runWordPressPlugins(['--input', writeJson(dir, 'f8.json', makeFeed(8)), '--fetched-at', FETCHED_AT, '--output', out], { env: {} })).toBe(0);
      expect((JSON.parse(fs.readFileSync(out, 'utf-8')) as WpData).recordCount).toBe(8);
    } finally {
      cap.restore();
    }
  });
});

describe('T02 §4.2: --check（コミット済みのファイルを確かめる）', () => {
  async function built(): Promise<{ mod: WpModule; text: string; data: WpData }> {
    const mod = await loadModule();
    const { text, data } = mod.buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT });
    return { mod, text, data };
  }

  it('digest が違うと不合格', async () => {
    const { mod, text, data } = await built();
    const bad = text.replace(data.digest, data.digest.replace(/^./, (c) => (c === '0' ? '1' : '0')));
    expect(mod.checkWordPressPluginDataText(bad).ok).toBe(false);
  });

  it('pluginCount・recordCount が中身と合わないと不合格', async () => {
    const { mod, text, data } = await built();
    expect(mod.checkWordPressPluginDataText(text.replace(`"pluginCount": ${data.pluginCount}`, `"pluginCount": ${data.pluginCount + 1}`).replace(`"pluginCount":${data.pluginCount}`, `"pluginCount":${data.pluginCount + 1}`)).ok).toBe(false);
    expect(mod.checkWordPressPluginDataText(text.replace(`"recordCount": ${data.recordCount}`, `"recordCount": ${data.recordCount + 1}`).replace(`"recordCount":${data.recordCount}`, `"recordCount":${data.recordCount + 1}`)).ok).toBe(false);
  });

  it('書式の写し（canonicalText）は、作ったテキストと固定データの両方と同じバイト列であること（下の陰性のテストの前提）', async () => {
    const { mod, text, data } = await built();
    expect(canonicalText(data)).toBe(text);
    const fixtureText = fs.readFileSync(PLUGINS_FIXTURE_PATH, 'utf-8');
    expect(canonicalText(JSON.parse(fixtureText))).toBe(fixtureText);
    expect(mod.checkWordPressPluginDataText(canonicalText(data)).ok).toBe(true);
  });

  it('slug の並び順が違うと不合格（digest を合わせ直し、書式は 1 slug 1 行のまま）', async () => {
    const { mod, data } = await built();
    const slugs = Object.keys(data.plugins).reverse();
    const plugins = Object.fromEntries(slugs.map((s) => [s, data.plugins[s]]));
    const tampered = { ...data, plugins, digest: sha256(JSON.stringify(plugins)) };
    const r = mod.checkWordPressPluginDataText(canonicalText(tampered));
    expect(r.ok).toBe(false);
    expect(r.errors.length).toBeGreaterThan(0);
  });

  it('記録の並び順が違うと不合格（digest を合わせ直し、書式は 1 slug 1 行のまま）', async () => {
    const { mod, data } = await built();
    const plugins = { ...data.plugins, 'alpha-forms': [...data.plugins['alpha-forms']].reverse() };
    const tampered = { ...data, plugins, digest: sha256(JSON.stringify(plugins)) };
    const r = mod.checkWordPressPluginDataText(canonicalText(tampered));
    expect(r.ok).toBe(false);
    expect(r.errors.length).toBeGreaterThan(0);
  });

  it('notice の文が空・recordUrl が違うと不合格（書式は 1 slug 1 行のまま）', async () => {
    const { mod, data } = await built();
    const empty = { ...data, notice: { ...data.notice, defiant: { ...data.notice.defiant, license: '' } } };
    expect(mod.checkWordPressPluginDataText(canonicalText(empty)).ok).toBe(false);
    const noMitre = { ...data, notice: { ...data.notice, mitre: { ...data.notice.mitre, notice: '' } } };
    expect(mod.checkWordPressPluginDataText(canonicalText(noMitre)).ok).toBe(false);
    const noLicenseUrl = { ...data, notice: { ...data.notice, mitre: { ...data.notice.mitre, licenseUrl: '' } } };
    expect(mod.checkWordPressPluginDataText(canonicalText(noLicenseUrl)).ok).toBe(false);
    const url = { ...data, notice: { ...data.notice, recordUrl: 'https://wordfence.example.test/{id}' } };
    expect(mod.checkWordPressPluginDataText(canonicalText(url)).ok).toBe(false);
  });

  it('JSON として読めない・schemaVersion が違うと不合格（schemaVersion は書式は 1 slug 1 行のまま）', async () => {
    const { mod, data } = await built();
    expect(mod.checkWordPressPluginDataText('{').ok).toBe(false);
    expect(mod.checkWordPressPluginDataText(canonicalText({ ...data, schemaVersion: 2 })).ok).toBe(false);
  });

  it('書式だけが違う（中身は正しいが 1 行の JSON）と不合格（H4: 1 slug 1 行の書式を確かめる）', async () => {
    const { mod, data } = await built();
    expect(mod.checkWordPressPluginDataText(`${JSON.stringify(data)}\n`).ok).toBe(false);
  });

  it('CLI: 合格なら終了コード 0、改ざんしたファイル・無いファイルは 1', async () => {
    const { mod, text, data } = await built();
    const dir = makeTemp();
    const good = writeJson(dir, 'good.json', text);
    const bad = writeJson(dir, 'bad.json', text.replace(data.digest, '0'.repeat(64)));
    const cap = captureOutput();
    try {
      expect(await mod.runWordPressPlugins(['--check', '--output', good], { env: {} })).toBe(0);
      expect(await mod.runWordPressPlugins(['--check', '--output', bad], { env: {} })).toBe(1);
      expect(await mod.runWordPressPlugins(['--check', '--output', path.join(dir, 'missing.json')], { env: {} })).toBe(1);
    } finally {
      cap.restore();
    }
  });
});

describe('T02 §4.2・H7: --fetch（偽の fetch で確かめる）', () => {
  const feedText = () => fs.readFileSync(FEED_PATH, 'utf-8');
  const ok = () => new Response(feedText(), { status: 200, headers: { 'content-type': 'application/json' } });

  it('production の URL を Authorization: Bearer <キー> で取得し、取得した時刻を fetchedAt にして書き出すこと', async () => {
    const { runWordPressPlugins, WORDFENCE_PRODUCTION_URL } = await loadModule();
    expect(WORDFENCE_PRODUCTION_URL).toBe(PRODUCTION_URL);
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const calls: Array<{ url: string; auth: string | null }> = [];
    const fetchImpl = vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url: String(url), auth: new Headers(init?.headers).get('authorization') });
      return ok();
    });
    const cap = captureOutput();
    let code: number;
    try {
      code = await runWordPressPlugins(['--fetch', '--output', out], {
        env: { WORDFENCE_API_KEY: KEY_MARKER },
        fetchImpl,
        sleep: noSleep,
        now: () => new Date(FETCHED_AT),
      });
    } finally {
      cap.restore();
    }
    expect(code).toBe(0);
    expect(calls).toEqual([{ url: PRODUCTION_URL, auth: `Bearer ${KEY_MARKER}` }]);
    const data = JSON.parse(fs.readFileSync(out, 'utf-8')) as WpData;
    expect(new Date(data.fetchedAt).toISOString()).toBe(FETCHED_AT);
    expect(data.pluginCount).toBeGreaterThan(0);
    // キーの漏れ（陰性）: 成功
    expect(cap.text()).not.toContain(KEY_MARKER);
    expect(fs.readFileSync(out, 'utf-8')).not.toContain(KEY_MARKER);
  });

  it('キーが無いときは取得せず、前回のファイルを変えずに終了コード 2。環境変数の名前を出すこと', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const { out, before } = outputWithPrevious(dir);
    const fetchImpl = vi.fn(async () => ok());
    const cap = captureOutput();
    let code: number;
    try {
      code = await runWordPressPlugins(['--fetch', '--output', out], { env: {}, fetchImpl, sleep: noSleep, now: () => new Date(FETCHED_AT) });
    } finally {
      cap.restore();
    }
    expect(code).toBe(2);
    expect(fetchImpl).not.toHaveBeenCalled();
    expect(fs.readFileSync(out).equals(before)).toBe(true);
    expect(cap.text()).toContain('WORDFENCE_API_KEY');
  });

  it('キーが無く、前回のファイルも無いときは終了コード 1', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const cap = captureOutput();
    try {
      expect(await runWordPressPlugins(['--fetch', '--output', out], { env: {}, fetchImpl: vi.fn(async () => ok()), sleep: noSleep })).toBe(1);
    } finally {
      cap.restore();
    }
    expect(fs.existsSync(out)).toBe(false);
  });

  it('429 と 5xx は間隔を空けて再試行し、その後の 200 で成功すること', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const statuses = [429, 503];
    const fetchImpl = vi.fn(async () => {
      const s = statuses.shift();
      return s ? new Response(`busy (key ${KEY_MARKER})`, { status: s }) : ok();
    });
    const sleep = vi.fn(async (_ms: number) => {});
    const cap = captureOutput();
    let code: number;
    try {
      code = await runWordPressPlugins(['--fetch', '--output', out], { env: { WORDFENCE_API_KEY: KEY_MARKER }, fetchImpl, sleep, now: () => new Date(FETCHED_AT) });
    } finally {
      cap.restore();
    }
    expect(code).toBe(0);
    expect(fetchImpl).toHaveBeenCalledTimes(3);
    expect(sleep.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(sleep.mock.calls.every(([ms]) => typeof ms === 'number' && ms > 0)).toBe(true);
    // キーの漏れ（陰性）: 再試行（途中の応答の本文にキーがあっても、再試行のログ・出力・ファイルに出さない）
    expect(cap.text()).not.toContain(KEY_MARKER);
    expect(fs.readFileSync(out, 'utf-8')).not.toContain(KEY_MARKER);
  });

  it('fetchWordfenceFeed が投げるエラー文（message・stack・cause）にキーが入らないこと（HTTP エラー・再試行の使い切り・例外・JSON でない本文）', async () => {
    const mod = (await loadModule()) as WpModule & { fetchWordfenceFeed?: FetchFeed };
    expect(typeof mod.fetchWordfenceFeed, 'fetchWordfenceFeed が export されていません').toBe('function');
    const fetchFeed = mod.fetchWordfenceFeed as FetchFeed;
    const cases: Array<[string, () => Promise<Response>]> = [
      ['401', async () => new Response(`invalid key ${KEY_MARKER}`, { status: 401 })],
      ['404', async () => new Response(`not found ${KEY_MARKER}`, { status: 404 })],
      ['503 が続く', async () => new Response(`upstream error for ${KEY_MARKER}`, { status: 503 })],
      [
        '例外',
        async () => {
          throw new Error(`connect failed (Authorization: Bearer ${KEY_MARKER})`);
        },
      ],
      ['200 で JSON でない', async () => new Response(`${KEY_MARKER} is not json`, { status: 200 })],
    ];
    for (const [label, impl] of cases) {
      const cap = captureOutput();
      let thrown: unknown = null;
      try {
        await fetchFeed({ apiKey: KEY_MARKER, fetchImpl: vi.fn(impl) as unknown as typeof fetch, sleep: noSleep, timeoutMs: 1000 });
      } catch (e) {
        thrown = e;
      } finally {
        cap.restore();
      }
      expect(thrown, `${label}: 失敗を例外で知らせること`).toBeInstanceOf(Error);
      const err = thrown as Error & { cause?: unknown };
      const causeText = err.cause instanceof Error ? `${err.cause.message}\n${err.cause.stack ?? ''}` : String(err.cause ?? '');
      expect(err.message, label).not.toContain(KEY_MARKER);
      expect(String(err.stack ?? ''), label).not.toContain(KEY_MARKER);
      expect(causeText, label).not.toContain(KEY_MARKER);
      expect(JSON.stringify(err, Object.getOwnPropertyNames(err)) ?? '', label).not.toContain(KEY_MARKER);
      expect(cap.text(), label).not.toContain(KEY_MARKER);
    }
  });

  it('5xx が続くときは最大 3 回の再試行で諦め、前回のファイルを変えずに終了コード 2', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const { out, before } = outputWithPrevious(dir);
    const fetchImpl = vi.fn(async () => new Response(`upstream error for ${KEY_MARKER}`, { status: 503 }));
    const cap = captureOutput();
    let code: number;
    try {
      code = await runWordPressPlugins(['--fetch', '--output', out], { env: { WORDFENCE_API_KEY: KEY_MARKER }, fetchImpl, sleep: noSleep, now: () => new Date(FETCHED_AT) });
    } finally {
      cap.restore();
    }
    expect(code).toBe(2);
    expect(fetchImpl.mock.calls.length).toBeGreaterThanOrEqual(2);
    expect(fetchImpl.mock.calls.length).toBeLessThanOrEqual(4);
    expect(fs.readFileSync(out).equals(before)).toBe(true);
    // キーの漏れ（陰性）: HTTP エラー（応答の本文にキーがあっても出さない）
    expect(cap.text()).not.toContain(KEY_MARKER);
  });

  it('401・404 は再試行せず、前回のファイルを変えずに終了コード 2（キーを出さない）', async () => {
    const { runWordPressPlugins } = await loadModule();
    for (const status of [401, 404]) {
      const dir = makeTemp();
      const { out, before } = outputWithPrevious(dir);
      const fetchImpl = vi.fn(async () => new Response(`invalid key ${KEY_MARKER}`, { status }));
      const cap = captureOutput();
      let code: number;
      try {
        code = await runWordPressPlugins(['--fetch', '--output', out], { env: { WORDFENCE_API_KEY: KEY_MARKER }, fetchImpl, sleep: noSleep, now: () => new Date(FETCHED_AT) });
      } finally {
        cap.restore();
      }
      expect(code, String(status)).toBe(2);
      expect(fetchImpl).toHaveBeenCalledTimes(1);
      expect(fs.readFileSync(out).equals(before)).toBe(true);
      expect(cap.text()).not.toContain(KEY_MARKER);
    }
  });

  it('fetch が例外を投げても（例外の文にキーがあっても）キーを出さず、終了コード 2', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const { out, before } = outputWithPrevious(dir);
    const fetchImpl = vi.fn(async () => {
      throw new Error(`connect failed (Authorization: Bearer ${KEY_MARKER})`);
    });
    const cap = captureOutput();
    let code: number | undefined;
    let thrown: unknown = null;
    try {
      code = await runWordPressPlugins(['--fetch', '--output', out], { env: { WORDFENCE_API_KEY: KEY_MARKER }, fetchImpl, sleep: noSleep, now: () => new Date(FETCHED_AT) });
    } catch (e) {
      thrown = e;
    } finally {
      cap.restore();
    }
    expect(thrown, '例外を外に投げないこと').toBeNull();
    expect(code).toBe(2);
    expect(fs.readFileSync(out).equals(before)).toBe(true);
    expect(cap.text()).not.toContain(KEY_MARKER);
    expect(fs.readFileSync(out, 'utf-8')).not.toContain(KEY_MARKER);
  });

  it('200 で JSON として読めない本文（本文にキーがある）でも、キーを出さずに終了コード 2', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const { out, before } = outputWithPrevious(dir);
    const fetchImpl = vi.fn(async () => new Response(`${KEY_MARKER} is not json`, { status: 200 }));
    const cap = captureOutput();
    let code: number;
    try {
      code = await runWordPressPlugins(['--fetch', '--output', out], { env: { WORDFENCE_API_KEY: KEY_MARKER }, fetchImpl, sleep: noSleep, now: () => new Date(FETCHED_AT) });
    } finally {
      cap.restore();
    }
    expect(code).toBe(2);
    expect(fs.readFileSync(out).equals(before)).toBe(true);
    expect(cap.text()).not.toContain(KEY_MARKER);
  });

  it('応答が返らないときは時間の上限で打ち切り、終了コード 2', async () => {
    const { runWordPressPlugins } = await loadModule();
    const dir = makeTemp();
    const { out, before } = outputWithPrevious(dir);
    const fetchImpl = vi.fn(
      (_url: string, init?: RequestInit) =>
        new Promise<Response>((_resolve, reject) => {
          init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
        })
    );
    const cap = captureOutput();
    let code: number;
    try {
      code = await runWordPressPlugins(['--fetch', '--output', out], {
        env: { WORDFENCE_API_KEY: KEY_MARKER },
        fetchImpl,
        sleep: noSleep,
        now: () => new Date(FETCHED_AT),
        timeoutMs: 50,
      });
    } finally {
      cap.restore();
    }
    expect(code).toBe(2);
    expect(fs.readFileSync(out).equals(before)).toBe(true);
    expect(cap.text()).not.toContain(KEY_MARKER);
  }, 20_000);
});

describe('T02 §4.2: コマンドとして実行する', () => {
  function runCli(args: string[]): { status: number | null; output: string } {
    const script = fs.realpathSync(SCRIPT);
    const r = spawnSync(process.execPath, [script, ...args], { cwd: REPO_ROOT, encoding: 'utf-8', env: { PATH: process.env.PATH ?? '' } });
    return { status: r.status, output: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
  }

  it('--input で作り、2 回作っても同じバイト列、--check が通る（終了コード 0）', () => {
    expect(fs.existsSync(SCRIPT), 'scripts/advisories/wordpress-plugins.mjs がありません').toBe(true);
    const dir = makeTemp();
    const out = path.join(dir, 'plugins.json');
    const a = runCli(['--input', FEED_PATH, '--fetched-at', FETCHED_AT, '--output', out]);
    expect(a.status, a.output).toBe(0);
    const first = fs.readFileSync(out);
    const b = runCli(['--input', FEED_PATH, '--fetched-at', FETCHED_AT, '--output', out]);
    expect(b.status, b.output).toBe(0);
    expect(fs.readFileSync(out).equals(first)).toBe(true);
    const c = runCli(['--check', '--output', out]);
    expect(c.status, c.output).toBe(0);
  });

  it('検証の失敗: 前回があれば 2、無ければ 1', () => {
    expect(fs.existsSync(SCRIPT), 'scripts/advisories/wordpress-plugins.mjs がありません').toBe(true);
    const dir = makeTemp();
    const input = writeJson(dir, 'feed.json', '{');
    const { out, before } = outputWithPrevious(dir);
    expect(runCli(['--input', input, '--fetched-at', FETCHED_AT, '--output', out]).status).toBe(2);
    expect(fs.readFileSync(out).equals(before)).toBe(true);
    const fresh = path.join(dir, 'fresh.json');
    expect(runCli(['--input', input, '--fetched-at', FETCHED_AT, '--output', fresh]).status).toBe(1);
    expect(fs.existsSync(fresh)).toBe(false);
  });
});

describe('T02: テスト用の固定データ（tests/fixtures/wordpress/plugins.fixture.json）', () => {
  it('固定データは §4.1 の形で、--check の検査に合格すること（ビルドのテストで使う）', async () => {
    const { checkWordPressPluginDataText } = await loadModule();
    const r = checkWordPressPluginDataText(fs.readFileSync(PLUGINS_FIXTURE_PATH, 'utf-8'));
    expect(r.errors).toEqual([]);
    expect(r.ok).toBe(true);
  });

  it('固定データは小さなフィードから作ったものと同じバイト列であること（生成の形と固定データの形がそろっている）', async () => {
    const { buildWordPressPluginData } = await loadModule();
    expect(buildWordPressPluginData(readFeed(), { fetchedAt: FETCHED_AT }).text).toBe(fs.readFileSync(PLUGINS_FIXTURE_PATH, 'utf-8'));
  });
});
