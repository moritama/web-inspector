/**
 * v1.8.8 T02（§4）: テーマの脆弱性データの差分・分類と、PR の本文・週次の更新
 *
 * scripts/advisories/diff-wordpress.mjs の公開 API（設計メモ docs/dev/v1.8.8/design/T02.md「実装の方針」）:
 *   - diffWordPressThemeData(base, head, { baseBytes, headBytes, fetchFailed }) → diffWordPressData と同じ形（themes を見る）
 *   - renderWordPressThemeDiffMarkdown(diff) → string（見出しと slug の行が「テーマ」。プラグインの節と別の行）
 *   - 今の diffWordPressData・renderWordPressDiffMarkdown・mergeClassification は変えない
 * scripts/advisories/diff-db.mjs の CLI に --wp-theme-base・--wp-theme-head を足す（分類はプラグイン・DB と合わせて大きいほう）。
 * データはテストの中で組み立てる（同梱の data/advisories/wordpress/ に頼らない）。
 */
import { afterEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { readPackageVersion, REPO_ROOT } from './helpers/release-version';
import { mkPluginData, mkThemeData, NOTICE, tuple, type Rec } from './helpers/wp-theme-data';
// @ts-expect-error scripts/release/classify-release.mjs は型定義を持たない .mjs モジュール
import { classifyRelease } from '../scripts/release/classify-release.mjs';

const DIFF_WP = path.join(REPO_ROOT, 'scripts', 'advisories', 'diff-wordpress.mjs');
const DIFF_DB = path.join(REPO_ROOT, 'scripts', 'advisories', 'diff-db.mjs');
const FIXTURE_DB = path.join(REPO_ROOT, 'tests', 'fixtures', 'advisory-db.fixture.json');
const UPDATE_YML = path.join(REPO_ROOT, '.github', 'workflows', 'advisory-db-update.yml');

type Classification = 'none' | 'minor' | 'major';
interface WpDiff {
  classification: Classification;
  reasonsMajor: string[];
  slugs: { added: number; removed: number };
  records: { added: number; removed: number; changed: number };
  patchedChanged: number;
  size: { before: number | null; after: number | null };
}
type DiffFn = (base: unknown, head: unknown, options?: { baseBytes?: number; headBytes?: number; fetchFailed?: boolean }) => WpDiff;
interface DiffModule {
  diffWordPressData: DiffFn;
  renderWordPressDiffMarkdown: (d: WpDiff) => string;
  diffWordPressThemeData: DiffFn;
  renderWordPressThemeDiffMarkdown: (d: WpDiff) => string;
  mergeClassification: (a: Classification, b: Classification) => Classification;
}

async function loadModule(): Promise<DiffModule> {
  expect(fs.existsSync(DIFF_WP), 'scripts/advisories/diff-wordpress.mjs がありません').toBe(true);
  const mod = (await import(/* @vite-ignore */ DIFF_WP)) as Partial<DiffModule>;
  for (const name of ['diffWordPressData', 'renderWordPressDiffMarkdown', 'diffWordPressThemeData', 'renderWordPressThemeDiffMarkdown', 'mergeClassification'] as const) {
    expect(typeof mod[name], `${name} が export されていません`).toBe('function');
  }
  return mod as DiffModule;
}

const tempDirs: string[] = [];
function makeTemp(): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'wp-theme-diff-')));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

function nThemes(n: number): Record<string, Rec[]> {
  const out: Record<string, Rec[]> = {};
  for (let i = 0; i < n; i++) out[`theme-${String(i).padStart(3, '0')}`] = [tuple(i)];
  return out;
}

describe('T02 §4: diffWordPressThemeData（テーマの差。決まりはプラグインと同じ）', () => {
  it('取得日時だけが違えば none（陰性）', async () => {
    const { diffWordPressThemeData } = await loadModule();
    const d = diffWordPressThemeData(mkThemeData(nThemes(5)), mkThemeData(nThemes(5), { fetchedAt: '2000-01-09T03:04:05.000Z' }), { baseBytes: 1000, headBytes: 1000 });
    expect(d.classification).toBe('none');
    expect(d.reasonsMajor).toEqual([]);
  });

  it('themes の slug・記録の追加・削除・変更、修正版の変更を数えること（件数がすべて違う差）', async () => {
    const { diffWordPressThemeData } = await loadModule();
    // base: theme-000〜009。head: theme-000・001 を削除（slug 2・記録 2）、new-000〜002 を追加（slug 3・記録 3）、
    // theme-005 に記録 1 件追加、theme-006・007 の CVSS を変更、theme-008 の修正版を変更 → 記録の追加 4・削除 2・変更 3・修正版 1
    const base = nThemes(10);
    const head: Record<string, Rec[]> = { ...base };
    delete head['theme-000'];
    delete head['theme-001'];
    for (let i = 0; i < 3; i++) head[`new-${String(i).padStart(3, '0')}`] = [tuple(100 + i)];
    head['theme-005'] = [tuple(5), tuple(200)];
    head['theme-006'] = [tuple(6, ['1.0.1'], 9)];
    head['theme-007'] = [tuple(7, ['1.0.1'], 9)];
    head['theme-008'] = [tuple(8, ['2.0.0'])];
    const d = diffWordPressThemeData(mkThemeData(base), mkThemeData(head), { baseBytes: 1000, headBytes: 1100 });
    expect(d.classification).toBe('minor');
    expect(d.slugs).toEqual({ added: 3, removed: 2 });
    expect(d.records).toEqual({ added: 4, removed: 2, changed: 3 });
    expect(d.patchedChanged).toBe(1);
    expect(d.size).toEqual({ before: 1000, after: 1100 });
  });

  it('plugins.json の形（plugins のキー）は数えないこと（テーマの差は themes だけを見る）', async () => {
    const { diffWordPressThemeData } = await loadModule();
    const base = mkThemeData({ a: [tuple(1)] });
    const head = { ...mkThemeData({ a: [tuple(1)] }), plugins: { other: [tuple(9)] } };
    const d = diffWordPressThemeData(base, head, { baseBytes: 1000, headBytes: 1000 });
    expect(d.slugs).toEqual({ added: 0, removed: 0 });
    expect(d.records).toEqual({ added: 0, removed: 0, changed: 0 });
  });

  it('前の themes.json が無い（初めて）: 落ちず、すべてを追加として数え、minor にすること（プラグインと同じ決まり）', async () => {
    const { diffWordPressThemeData } = await loadModule();
    const head = mkThemeData(nThemes(4));
    const d = diffWordPressThemeData(null, head, { headBytes: 900 });
    expect(d.classification).toBe('minor');
    expect(d.slugs.added).toBe(4);
    expect(d.records.added).toBe(4);
    expect(d.records.removed).toBe(0);
  });

  // 100 件 × 95% = 95 件。94 件は 5% を超える減少で major、95 件は major にしない（プラグインと同じ）
  it('記録が 5% を超えて減ったら major（100 → 94）。ちょうど 5%（100 → 95）は minor', async () => {
    const { diffWordPressThemeData } = await loadModule();
    const base = mkThemeData(nThemes(100));
    const keep = (n: number) => mkThemeData(Object.fromEntries(Object.entries(nThemes(100)).slice(0, n)));
    expect(diffWordPressThemeData(base, keep(94), { baseBytes: 10000, headBytes: 9400 }).classification).toBe('major');
    expect(diffWordPressThemeData(base, keep(95), { baseBytes: 10000, headBytes: 9500 }).classification).toBe('minor');
  });

  it('notice・schemaVersion の変更、取得の失敗は major', async () => {
    const { diffWordPressThemeData } = await loadModule();
    const base = mkThemeData({ a: [tuple(1)] });
    const notice = mkThemeData({ a: [tuple(1)] }, { notice: { ...NOTICE, defiant: { ...NOTICE.defiant, license: 'NEW LICENSE' } } });
    expect(diffWordPressThemeData(base, notice, { baseBytes: 1000, headBytes: 1000 }).classification).toBe('major');
    expect(diffWordPressThemeData(base, mkThemeData({ a: [tuple(1)] }, { schemaVersion: 2 }), { baseBytes: 1000, headBytes: 1000 }).classification).toBe('major');
    expect(diffWordPressThemeData(base, base, { baseBytes: 1000, headBytes: 1000, fetchFailed: true }).classification).toBe('major');
  });

  it('プラグインの差（diffWordPressData）は今までどおり plugins を見ること（themes.json を渡しても記録を数えない）', async () => {
    const { diffWordPressData } = await loadModule();
    const d = diffWordPressData(mkPluginData({ a: [tuple(1)] }), mkPluginData({ a: [tuple(1)], b: [tuple(2)] }), { baseBytes: 1000, headBytes: 1000 });
    expect(d.slugs).toEqual({ added: 1, removed: 0 });
    const t = diffWordPressData(mkPluginData({ a: [tuple(1)] }), { ...mkPluginData({ a: [tuple(1)] }), themes: { z: [tuple(5)] } }, { baseBytes: 1000, headBytes: 1000 });
    expect(t.records).toEqual({ added: 0, removed: 0, changed: 0 });
  });
});

describe('T02 §4: テーマの差の Markdown（PR の本文）', () => {
  it('見出しと slug の行が「テーマ」で、プラグインの見出しと違うこと。件数と大きさが入ること', async () => {
    const { diffWordPressThemeData, renderWordPressThemeDiffMarkdown, diffWordPressData, renderWordPressDiffMarkdown } = await loadModule();
    const d = diffWordPressThemeData(mkThemeData({ a: [tuple(1)] }), mkThemeData({ a: [tuple(1)], b: [tuple(2)], c: [tuple(3)] }), { baseBytes: 123457, headBytes: 134568 });
    const md = renderWordPressThemeDiffMarkdown(d);
    const heading = md.split('\n').find((l) => /^#{2,4}\s/.test(l)) ?? '';
    expect(heading).toMatch(/テーマ/);
    expect(heading).not.toMatch(/プラグイン/);
    expect(md).toMatch(/テーマ[^\n]*slug|slug[^\n]*テーマ/);
    expect(md).not.toMatch(/プラグイン slug/);
    expect(md).toMatch(/123,?457/);
    expect(md).toMatch(/134,?568/);
    expect(md).toMatch(/(^|[^0-9.,])2([^0-9.,]|$)/m);
    // プラグインの Markdown は今のまま
    const pmd = renderWordPressDiffMarkdown(diffWordPressData(mkPluginData({ a: [tuple(1)] }), mkPluginData({ a: [tuple(1)] }), { baseBytes: 1, headBytes: 1 }));
    expect(pmd).toContain('### WordPress プラグインの脆弱性データ（Wordfence）');
    expect(pmd).not.toMatch(/テーマ/);
  });

  it('major の理由が本文に入ること', async () => {
    const { diffWordPressThemeData, renderWordPressThemeDiffMarkdown } = await loadModule();
    const base = mkThemeData({ a: [tuple(1)] });
    const d = diffWordPressThemeData(base, base, { baseBytes: 1000, headBytes: 1000, fetchFailed: true });
    const md = renderWordPressThemeDiffMarkdown(d);
    expect(d.reasonsMajor.length).toBeGreaterThan(0);
    for (const r of d.reasonsMajor) expect(md).toContain(r);
  });
});

describe('T02 §4: diff-db.mjs の CLI（--wp-theme-base・--wp-theme-head）', () => {
  function runDiffDb(args: string[]): { status: number | null; output: string; ghOutput: string; md: string; json: Record<string, unknown> | null } {
    const dir = makeTemp();
    const gh = path.join(dir, 'gh-output.txt');
    const md = path.join(dir, 'diff.md');
    const json = path.join(dir, 'diff.json');
    fs.writeFileSync(gh, '');
    const r = spawnSync(process.execPath, [fs.realpathSync(DIFF_DB), '--base', FIXTURE_DB, '--head', FIXTURE_DB, '--md', md, '--json', json, ...args], {
      cwd: REPO_ROOT,
      encoding: 'utf-8',
      env: { PATH: process.env.PATH ?? '', GITHUB_OUTPUT: gh },
    });
    return {
      status: r.status,
      output: `${r.stdout ?? ''}\n${r.stderr ?? ''}`,
      ghOutput: fs.readFileSync(gh, 'utf-8'),
      md: fs.existsSync(md) ? fs.readFileSync(md, 'utf-8') : '',
      json: fs.existsSync(json) ? (JSON.parse(fs.readFileSync(json, 'utf-8')) as Record<string, unknown>) : null,
    };
  }
  function writeData(name: string, data: unknown): string {
    const p = path.join(makeTemp(), name);
    fs.writeFileSync(p, `${JSON.stringify(data)}\n`);
    return p;
  }
  const missing = () => path.join(makeTemp(), 'missing.json');

  it('テーマだけが変わったら minor で、本文にテーマの節が入ること', () => {
    const p = writeData('plugins.json', mkPluginData({ a: [tuple(1)] }));
    const r = runDiffDb([
      '--wp-base', p, '--wp-head', p,
      '--wp-theme-base', writeData('tb.json', mkThemeData({ t: [tuple(1)] })),
      '--wp-theme-head', writeData('th.json', mkThemeData({ t: [tuple(1)], u: [tuple(2)] })),
    ]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=minor$/m);
    expect(r.md).toMatch(/^#{2,4}\s.*テーマ/m);
    expect(r.md).toContain('### WordPress プラグインの脆弱性データ（Wordfence）');
  });

  it('プラグインもテーマも同じ（取得日時だけ違う）なら none（陰性）', () => {
    const p = writeData('plugins.json', mkPluginData({ a: [tuple(1)] }));
    const r = runDiffDb([
      '--wp-base', p, '--wp-head', p,
      '--wp-theme-base', writeData('tb.json', mkThemeData({ t: [tuple(1)] })),
      '--wp-theme-head', writeData('th.json', mkThemeData({ t: [tuple(1)] }, { fetchedAt: '2000-01-09T03:04:05.000Z' })),
    ]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=none$/m);
  });

  it('テーマの指定だけでも、プラグインのデータが無いことを理由に major にしないこと（同じなら none）', () => {
    const t = writeData('t.json', mkThemeData({ t: [tuple(1)] }));
    const r = runDiffDb(['--wp-theme-base', t, '--wp-theme-head', t]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=none$/m);
  });

  it('前の themes.json が無い（初めて）: 落ちず minor で、プラグインの差と別の節で出ること', () => {
    const p = writeData('plugins.json', mkPluginData({ a: [tuple(1)] }));
    const r = runDiffDb(['--wp-base', p, '--wp-head', p, '--wp-theme-base', missing(), '--wp-theme-head', writeData('th.json', mkThemeData({ t: [tuple(1)] }))]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=minor$/m);
    const headings = r.md.split('\n').filter((l) => /^#{2,4}\s.*WordPress/.test(l));
    expect(headings.some((h) => /プラグイン/.test(h))).toBe(true);
    expect(headings.some((h) => /テーマ/.test(h))).toBe(true);
  });

  it('プラグインが変わり、テーマは同じなら minor（分類は大きいほう）', () => {
    const t = writeData('t.json', mkThemeData({ t: [tuple(1)] }));
    const r = runDiffDb([
      '--wp-base', writeData('pb.json', mkPluginData({ a: [tuple(1)] })),
      '--wp-head', writeData('ph.json', mkPluginData({ a: [tuple(1)], b: [tuple(2)] })),
      '--wp-theme-base', t, '--wp-theme-head', t,
    ]);
    expect(r.ghOutput).toMatch(/^classification=minor$/m);
  });

  it('テーマの notice が変わったら major', () => {
    const p = writeData('plugins.json', mkPluginData({ a: [tuple(1)] }));
    const r = runDiffDb([
      '--wp-base', p, '--wp-head', p,
      '--wp-theme-base', writeData('tb.json', mkThemeData({ t: [tuple(1)] })),
      '--wp-theme-head', writeData('th.json', mkThemeData({ t: [tuple(1)] }, { notice: { ...NOTICE, mitre: { ...NOTICE.mitre, notice: 'changed' } } })),
    ]);
    expect(r.ghOutput).toMatch(/^classification=major$/m);
  });

  it('--json の出力にテーマの差が入ること（プラグインの差と別のキー）', () => {
    const p = writeData('plugins.json', mkPluginData({ a: [tuple(1)] }));
    const r = runDiffDb([
      '--wp-base', p, '--wp-head', p,
      '--wp-theme-base', writeData('tb.json', mkThemeData({ t: [tuple(1)] })),
      '--wp-theme-head', writeData('th.json', mkThemeData({ t: [tuple(1)], u: [tuple(2)] })),
    ]);
    expect(r.json).not.toBeNull();
    const themes = (r.json as Record<string, unknown>).wordpressThemes as WpDiff | undefined;
    const plugins = (r.json as Record<string, unknown>).wordpress as WpDiff | undefined;
    expect(themes?.slugs).toEqual({ added: 1, removed: 0 });
    expect(plugins?.slugs).toEqual({ added: 0, removed: 0 });
  });

  it('前提: テーマの指定が無ければ今までどおり（advisory-db.json が同じなら none）', () => {
    const r = runDiffDb([]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=none$/m);
    expect(r.md).not.toMatch(/テーマ/);
  });
});

describe('T02 §4: テーマのデータだけの更新は DB だけのリリース（classify-release は変えない）', () => {
  it('data/advisories/wordpress/themes.json と manifest の版だけの変更は isDbOnly', () => {
    const version = `${readPackageVersion()}.1`;
    const base = { manifest_version: 3, name: 'x', version: readPackageVersion() };
    const r = classifyRelease({
      version,
      changedFiles: ['data/advisories/wordpress/themes.json', 'data/advisories/wordpress/plugins.json', 'public/manifest.json'],
      previousTag: `v${readPackageVersion()}`,
      autoPublish: 'true',
      baseManifest: base,
      headManifest: { ...base, version },
    });
    expect(r.isDbOnly, r.reasons.join('; ')).toBe(true);
  });
});

/* ---------------- advisory-db-update.yml ---------------- */

/** コメント行と行末のコメントを除いた行 */
function stripComments(yml: string): string[] {
  return yml.split(/\r?\n/).map((line) => {
    if (/^\s*#/.test(line)) return '';
    const idx = line.search(/\s#\s/);
    return idx >= 0 ? line.slice(0, idx) : line;
  });
}

describe('T02 §4: advisory-db-update.yml（週次の更新でテーマも扱う）', () => {
  const lines = stripComments(fs.readFileSync(UPDATE_YML, 'utf-8'));
  const text = lines.join('\n');

  it('wordpress-plugins.mjs --fetch は 1 回だけで、--output・--themes-output を付けない（既定の 2 つのファイルを作る）', () => {
    const fetchLines = lines.filter((l) => /wordpress-plugins\.mjs\s+--fetch\b/.test(l));
    expect(fetchLines).toHaveLength(1);
    expect(fetchLines[0]).not.toMatch(/--output|--themes-output/);
  });

  it('差分の前に、前回（origin/main）の themes.json を取り出し、無ければ消して続けること', () => {
    const showLine = lines.find((l) => /git\s+show\s+['"]?origin\/main:data\/advisories\/wordpress\/themes\.json/.test(l));
    expect(showLine, 'origin/main の themes.json を取り出す行がありません').toBeDefined();
    expect(showLine).toMatch(/\|\|/);
    const diffIdx = lines.findIndex((l) => /node\s+scripts\/advisories\/diff-db\.mjs\b/.test(l));
    expect(lines.indexOf(showLine as string)).toBeLessThan(diffIdx);
  });

  it('diff-db に --wp-theme-base と、今回の themes.json（--wp-theme-head）を渡すこと', () => {
    // コマンドを 1 行に収める決まりは仕様に無いので、行末のバックスラッシュでの折り返しをつないだ「論理行」で見る（テストレビューの指摘 4）
    const logical = lines.join('\n').replace(/\\[ \t]*\n[ \t]*/g, ' ').split('\n');
    const diffLine = logical.find((l) => /node\s+scripts\/advisories\/diff-db\.mjs\b/.test(l)) ?? '';
    expect(diffLine).toMatch(/--wp-theme-base\s+\S+/);
    expect(diffLine).toMatch(/--wp-theme-head\s+['"]?data\/advisories\/wordpress\/themes\.json/);
    // プラグインの指定は残す
    expect(diffLine).toMatch(/--wp-head\s+['"]?data\/advisories\/wordpress\/plugins\.json/);
  });

  it('WORDFENCE_API_KEY を echo などで出していないこと', () => {
    expect(text).not.toMatch(/(?:echo|printf|cat)\b[^\n]*WORDFENCE_API_KEY/);
    expect(text).not.toMatch(/set\s+-x/);
  });
});
