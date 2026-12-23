/**
 * v1.8.6 T02（§4.4）: WordPress 用のデータの差分と分類、DB だけのリリースとしての扱い
 *
 * scripts/advisories/diff-wordpress.mjs の公開 API（設計メモ docs/dev/v1.8.6/design/T02.md「実装の方針」）:
 *   - diffWordPressData(base, head, { baseBytes, headBytes, fetchFailed }) → { classification, reasonsMajor, slugs, records, patchedChanged, size, … }
 *   - renderWordPressDiffMarkdown(diff) → string
 *   - mergeClassification(a, b) → 'none' | 'minor' | 'major'
 * scripts/advisories/diff-db.mjs の CLI に --wp-base・--wp-head・--wp-fetch-failed を足し、分類（GITHUB_OUTPUT の classification）と
 * --md の本文に WordPress 用のデータの差を入れる。
 * データは §4.1 の形をテストの中で組み立てる（生成スクリプトにも、data/advisories/wordpress/plugins.json にも頼らない）。
 */
import { afterEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { readPackageVersion, REPO_ROOT } from './helpers/release-version';
// @ts-expect-error scripts/release/classify-release.mjs は型定義を持たない .mjs モジュール
import { classifyRelease } from '../scripts/release/classify-release.mjs';

const DIFF_WP = path.join(REPO_ROOT, 'scripts', 'advisories', 'diff-wordpress.mjs');
const DIFF_DB = path.join(REPO_ROOT, 'scripts', 'advisories', 'diff-db.mjs');
const FIXTURE_DB = path.join(REPO_ROOT, 'tests', 'fixtures', 'advisory-db.fixture.json');
const UPDATE_YML = path.join(REPO_ROOT, '.github', 'workflows', 'advisory-db-update.yml');

type Rec = [string, string | 0, number, Array<[string, 0 | 1, string, 0 | 1]>, string[], 0 | 1];
type Classification = 'none' | 'minor' | 'major';
interface WpDiff {
  classification: Classification;
  reasonsMajor: string[];
  slugs: { added: number; removed: number };
  records: { added: number; removed: number; changed: number };
  patchedChanged: number;
  size: { before: number | null; after: number | null };
}
interface DiffModule {
  diffWordPressData: (base: unknown, head: unknown, options?: { baseBytes?: number; headBytes?: number; fetchFailed?: boolean }) => WpDiff;
  renderWordPressDiffMarkdown: (d: WpDiff) => string;
  mergeClassification: (a: Classification, b: Classification) => Classification;
}

async function loadModule(): Promise<DiffModule> {
  expect(fs.existsSync(DIFF_WP), 'scripts/advisories/diff-wordpress.mjs がありません').toBe(true);
  const mod = (await import(/* @vite-ignore */ DIFF_WP)) as Partial<DiffModule>;
  for (const name of ['diffWordPressData', 'renderWordPressDiffMarkdown', 'mergeClassification'] as const) {
    expect(typeof mod[name], `${name} が export されていません`).toBe('function');
  }
  return mod as DiffModule;
}

const tempDirs: string[] = [];
function makeTemp(): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'wp-diff-')));
  tempDirs.push(dir);
  return dir;
}
afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

const NOTICE = {
  recordUrl: 'https://www.wordfence.com/threat-intel/vulnerabilities/id/{id}',
  defiant: { notice: 'Copyright Defiant (fixture)', license: 'FIXTURE DEFIANT LICENSE', licenseUrl: 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/' },
  mitre: { notice: 'Copyright MITRE (fixture)', license: 'FIXTURE MITRE LICENSE', licenseUrl: 'https://www.cve.org/Legal/TermsOfUse' },
};

/** n 番目の 22 文字の id（並び順がそろうよう 0 埋め） */
const rid = (n: number) => `id${String(n).padStart(20, '0')}`;
const rec = (n: number, patched: string[] = ['1.0.1'], cvss = 5): Rec => [rid(n), `2026-${String(10000 + n)}`, cvss, [['*', 1, '1.0.0', 1]], patched, 0];

/** §4.1 の形のデータを組み立てる（件数と digest は中身から計算する） */
function mkData(plugins: Record<string, Rec[]>, extra: Partial<{ schemaVersion: number; notice: typeof NOTICE; fetchedAt: string }> = {}) {
  const sorted = Object.fromEntries(Object.keys(plugins).sort().map((s) => [s, plugins[s]]));
  return {
    schemaVersion: extra.schemaVersion ?? 1,
    fetchedAt: extra.fetchedAt ?? '2000-01-02T03:04:05.000Z',
    pluginCount: Object.keys(sorted).length,
    recordCount: Object.values(sorted).reduce((n, r) => n + r.length, 0),
    digest: crypto.createHash('sha256').update(JSON.stringify(sorted), 'utf8').digest('hex'),
    notice: extra.notice ?? NOTICE,
    plugins: sorted,
  };
}

/** n 件の記録を 1 件ずつ別の slug に置いたデータ */
function nRecords(n: number): Record<string, Rec[]> {
  const out: Record<string, Rec[]> = {};
  for (let i = 0; i < n; i++) out[`plugin-${String(i).padStart(3, '0')}`] = [rec(i)];
  return out;
}

describe('T02 §4.4: diffWordPressData の分類（minor）', () => {
  it('取得日時だけが違う（中身が同じ）なら none（陰性: 毎週の取得だけで PR を作らない）', async () => {
    const { diffWordPressData } = await loadModule();
    const base = mkData(nRecords(5));
    const head = mkData(nRecords(5), { fetchedAt: '2000-01-09T03:04:05.000Z' });
    const d = diffWordPressData(base, head, { baseBytes: 1000, headBytes: 1000 });
    expect(d.classification).toBe('none');
    expect(d.reasonsMajor).toEqual([]);
  });

  it('記録の追加だけなら minor で、追加の件数を数えること', async () => {
    const { diffWordPressData } = await loadModule();
    const base = mkData({ a: [rec(1)] });
    const head = mkData({ a: [rec(1), rec(2)] });
    const d = diffWordPressData(base, head, { baseBytes: 1000, headBytes: 1100 });
    expect(d.classification).toBe('minor');
    expect(d.records).toMatchObject({ added: 1, removed: 0, changed: 0 });
    expect(d.slugs).toMatchObject({ added: 0, removed: 0 });
  });

  it('slug の追加だけなら minor で、slug と記録の追加を数えること', async () => {
    const { diffWordPressData } = await loadModule();
    const d = diffWordPressData(mkData({ a: [rec(1)] }), mkData({ a: [rec(1)], b: [rec(2)] }), { baseBytes: 1000, headBytes: 1100 });
    expect(d.classification).toBe('minor');
    expect(d.slugs.added).toBe(1);
    expect(d.records.added).toBe(1);
  });

  it('記録の変更（CVSS）だけなら minor で、変更を数え、修正版の変更には数えないこと', async () => {
    const { diffWordPressData } = await loadModule();
    const d = diffWordPressData(mkData({ a: [rec(1, ['1.0.1'], 5)] }), mkData({ a: [rec(1, ['1.0.1'], 7.5)] }), { baseBytes: 1000, headBytes: 1000 });
    expect(d.classification).toBe('minor');
    expect(d.records.changed).toBe(1);
    expect(d.patchedChanged).toBe(0);
  });

  it('修正版が変わったら minor で、修正版が変わった件数を数えること', async () => {
    const { diffWordPressData } = await loadModule();
    const d = diffWordPressData(mkData({ a: [rec(1, [])], b: [rec(2, ['1.0.1'])] }), mkData({ a: [rec(1, ['1.0.1'])], b: [rec(2, ['1.0.2'])] }), { baseBytes: 1000, headBytes: 1000 });
    expect(d.classification).toBe('minor');
    expect(d.records.changed).toBe(2);
    expect(d.patchedChanged).toBe(2);
  });

  it('大きさの前後を返すこと', async () => {
    const { diffWordPressData } = await loadModule();
    const d = diffWordPressData(mkData({ a: [rec(1)] }), mkData({ a: [rec(1), rec(2)] }), { baseBytes: 1000, headBytes: 1100 });
    expect(d.size).toEqual({ before: 1000, after: 1100 });
  });
});

describe('T02 §4.4: diffWordPressData の分類（major）', () => {
  it('記録の数が 5% を超えて減ったら major（100 → 94）。ちょうど 5%（100 → 95）は major にしない', async () => {
    const { diffWordPressData } = await loadModule();
    const base = mkData(nRecords(100));
    const keep = (n: number) => mkData(Object.fromEntries(Object.entries(nRecords(100)).slice(0, n)));
    const d94 = diffWordPressData(base, keep(94), { baseBytes: 10000, headBytes: 9400 });
    expect(d94.classification).toBe('major');
    expect(d94.records.removed).toBe(6);
    expect(d94.reasonsMajor.length).toBeGreaterThan(0);
    const d95 = diffWordPressData(base, keep(95), { baseBytes: 10000, headBytes: 9500 });
    expect(d95.classification).toBe('minor');
    expect(d95.records.removed).toBe(5);
  });

  it('大きさが前回の 1.5 倍を超えたら major（1000 → 1501）。ちょうど 1.5 倍（1000 → 1500）は major にしない', async () => {
    const { diffWordPressData } = await loadModule();
    const base = mkData({ a: [rec(1)] });
    const head = mkData({ a: [rec(1), rec(2)] });
    expect(diffWordPressData(base, head, { baseBytes: 1000, headBytes: 1501 }).classification).toBe('major');
    expect(diffWordPressData(base, head, { baseBytes: 1000, headBytes: 1500 }).classification).toBe('minor');
  });

  it('schemaVersion が変わったら major', async () => {
    const { diffWordPressData } = await loadModule();
    const d = diffWordPressData(mkData({ a: [rec(1)] }), mkData({ a: [rec(1)] }, { schemaVersion: 2 }), { baseBytes: 1000, headBytes: 1000 });
    expect(d.classification).toBe('major');
  });

  it('notice の文が変わったら major で、規約の変更を人が見るよう理由に書くこと（Defiant・MITRE のどちらでも）', async () => {
    const { diffWordPressData } = await loadModule();
    const base = mkData({ a: [rec(1)] });
    const changedDefiant = mkData({ a: [rec(1)] }, { notice: { ...NOTICE, defiant: { ...NOTICE.defiant, license: 'NEW LICENSE TEXT' } } });
    const changedMitre = mkData({ a: [rec(1)] }, { notice: { ...NOTICE, mitre: { ...NOTICE.mitre, notice: 'Copyright MITRE (changed)' } } });
    for (const head of [changedDefiant, changedMitre]) {
      const d = diffWordPressData(base, head, { baseBytes: 1000, headBytes: 1000 });
      expect(d.classification).toBe('major');
      expect(d.reasonsMajor.some((r) => /規約|notice/.test(r)), d.reasonsMajor.join('\n')).toBe(true);
    }
  });

  it('取得に失敗したら、中身が同じでも major で、理由に書くこと', async () => {
    const { diffWordPressData } = await loadModule();
    const data = mkData({ a: [rec(1)] });
    const d = diffWordPressData(data, data, { baseBytes: 1000, headBytes: 1000, fetchFailed: true });
    expect(d.classification).toBe('major');
    expect(d.reasonsMajor.length).toBeGreaterThan(0);
  });

  it('major の理由は Markdown の本文に入ること', async () => {
    const { diffWordPressData, renderWordPressDiffMarkdown } = await loadModule();
    const base = mkData({ a: [rec(1)] });
    const head = mkData({ a: [rec(1)] }, { notice: { ...NOTICE, defiant: { ...NOTICE.defiant, notice: 'Copyright Defiant (changed)' } } });
    const d = diffWordPressData(base, head, { baseBytes: 1000, headBytes: 1000, fetchFailed: true });
    const md = renderWordPressDiffMarkdown(d);
    expect(md).toMatch(/WordPress/);
    for (const r of d.reasonsMajor) expect(md).toContain(r);
  });
});

describe('T02 §4.4: 差の件数と、PR の本文（Markdown）に入る項目', () => {
  /**
   * 件数がすべて違う差を作る（どの数がどの項目かを取り違えないように）:
   *   slug の追加 11・削除 7、記録の追加 13・削除 9・変更 5、修正版が変わった 3、大きさ 123457 → 134568 バイト。
   * 記録は 202 → 206 件（減りは無く、大きさも 1.5 倍以下なので minor）。
   */
  function mixedPair() {
    const base: Record<string, Rec[]> = nRecords(200);
    base['plugin-010'] = [rec(10), rec(1000)];
    base['plugin-011'] = [rec(11), rec(1001)];
    const head: Record<string, Rec[]> = { ...base };
    for (let i = 0; i < 7; i++) delete head[`plugin-${String(i).padStart(3, '0')}`]; // slug の削除 7（記録の削除 7）
    head['plugin-010'] = [rec(10)]; // 記録の削除 +1
    head['plugin-011'] = [rec(11)]; // 記録の削除 +1 → 9
    for (let i = 0; i < 11; i++) head[`new-${String(i).padStart(3, '0')}`] = [rec(2000 + i)]; // slug の追加 11（記録の追加 11）
    head['plugin-020'] = [rec(20), rec(3000)]; // 記録の追加 +1
    head['plugin-021'] = [rec(21), rec(3001)]; // 記録の追加 +1 → 13
    head['plugin-030'] = [rec(30, ['1.0.1'], 9)]; // 変更（CVSS）
    head['plugin-031'] = [rec(31, ['1.0.1'], 9)]; // 変更（CVSS）
    head['plugin-032'] = [rec(32, ['2.0.0'])]; // 変更（修正版）
    head['plugin-033'] = [rec(33, ['2.0.0'])]; // 変更（修正版）
    head['plugin-034'] = [rec(34, ['2.0.0'])]; // 変更（修正版） → 変更 5、修正版 3
    return { base: mkData(base), head: mkData(head) };
  }

  it('slug・記録の追加・削除・変更、修正版が変わった件数、大きさの前後を数えること（slug の削除を含む）', async () => {
    const { diffWordPressData } = await loadModule();
    const { base, head } = mixedPair();
    const d = diffWordPressData(base, head, { baseBytes: 123457, headBytes: 134568 });
    expect(d.classification).toBe('minor');
    expect(d.reasonsMajor).toEqual([]);
    expect(d.slugs).toEqual({ added: 11, removed: 7 });
    expect(d.records).toEqual({ added: 13, removed: 9, changed: 5 });
    expect(d.patchedChanged).toBe(3);
    expect(d.size).toEqual({ before: 123457, after: 134568 });
  });

  it('slug の削除だけなら minor で、slug と記録の削除を数えること', async () => {
    const { diffWordPressData } = await loadModule();
    const base = mkData(nRecords(40));
    const head = mkData(Object.fromEntries(Object.entries(nRecords(40)).slice(1)));
    const d = diffWordPressData(base, head, { baseBytes: 1000, headBytes: 980 });
    expect(d.classification).toBe('minor');
    expect(d.slugs).toEqual({ added: 0, removed: 1 });
    expect(d.records).toMatchObject({ added: 0, removed: 1 });
  });

  it('Markdown に見出し・分類・各件数・大きさの前後（バイト数）が入ること', async () => {
    const { diffWordPressData, renderWordPressDiffMarkdown } = await loadModule();
    const { base, head } = mixedPair();
    const md = renderWordPressDiffMarkdown(diffWordPressData(base, head, { baseBytes: 123457, headBytes: 134568 }));
    expect(md).toContain('### WordPress プラグインの脆弱性データ（Wordfence）');
    expect(md).toMatch(/minor/);
    // 件数はほかの数字の一部ではなく、それだけで出ること
    for (const n of [11, 7, 13, 9, 5, 3]) {
      expect(md, `件数 ${n} が Markdown にありません`).toMatch(new RegExp(`(^|[^0-9.,])${n}([^0-9.,]|$)`, 'm'));
    }
    // 大きさはバイト数で出す（区切りのカンマは有っても無くてもよい）
    expect(md).toMatch(/123,?457/);
    expect(md).toMatch(/134,?568/);
  });

  it('大きさが分からないときは Markdown に「不明」と出すこと', async () => {
    const { diffWordPressData, renderWordPressDiffMarkdown } = await loadModule();
    const d = diffWordPressData(mkData({ a: [rec(1)] }), mkData({ a: [rec(1), rec(2)] }));
    expect(d.size).toEqual({ before: null, after: null });
    expect(renderWordPressDiffMarkdown(d)).toContain('不明');
  });
});

describe('T02 §4.4: mergeClassification', () => {
  it.each([
    ['none', 'none', 'none'],
    ['none', 'minor', 'minor'],
    ['minor', 'none', 'minor'],
    ['minor', 'major', 'major'],
    ['major', 'none', 'major'],
  ] as const)('%s と %s → %s', async (a, b, expected) => {
    const { mergeClassification } = await loadModule();
    expect(mergeClassification(a, b)).toBe(expected);
  });
});

describe('T02 §4.4: diff-db.mjs の CLI に WordPress 用のデータの差を入れる', () => {
  function runDiffDb(args: string[]): { status: number | null; output: string; ghOutput: string; md: string } {
    const dir = makeTemp();
    const gh = path.join(dir, 'gh-output.txt');
    const md = path.join(dir, 'diff.md');
    fs.writeFileSync(gh, '');
    const r = spawnSync(process.execPath, [fs.realpathSync(DIFF_DB), '--base', FIXTURE_DB, '--head', FIXTURE_DB, '--md', md, ...args], {
      cwd: REPO_ROOT,
      encoding: 'utf-8',
      env: { PATH: process.env.PATH ?? '', GITHUB_OUTPUT: gh },
    });
    return {
      status: r.status,
      output: `${r.stdout ?? ''}\n${r.stderr ?? ''}`,
      ghOutput: fs.readFileSync(gh, 'utf-8'),
      md: fs.existsSync(md) ? fs.readFileSync(md, 'utf-8') : '',
    };
  }
  function writeData(name: string, data: unknown): string {
    const dir = makeTemp();
    const p = path.join(dir, name);
    fs.writeFileSync(p, `${JSON.stringify(data)}\n`);
    return p;
  }

  it('前提: advisory-db.json が同じで WordPress の指定が無ければ none（今までどおり）', () => {
    const r = runDiffDb([]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=none$/m);
  });

  it('WordPress 用のデータだけが変わったら minor になり、本文に WordPress 用のデータの差が入ること（PR と版上げが行われる）', () => {
    const base = writeData('base.json', mkData({ a: [rec(1)] }));
    const head = writeData('head.json', mkData({ a: [rec(1), rec(2)], b: [rec(3)] }));
    const r = runDiffDb(['--wp-base', base, '--wp-head', head]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=minor$/m);
    expect(r.ghOutput).not.toMatch(/^classification=none$/m);
    expect(r.md).toMatch(/WordPress/);
  });

  it('WordPress 用のデータが同じ（取得日時だけ違う）なら none のまま（陰性）', () => {
    const base = writeData('base.json', mkData({ a: [rec(1)] }));
    const head = writeData('head.json', mkData({ a: [rec(1)] }, { fetchedAt: '2000-01-09T03:04:05.000Z' }));
    const r = runDiffDb(['--wp-base', base, '--wp-head', head]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=none$/m);
  });

  it('--wp-fetch-failed true なら major（取得に失敗した）。false なら major にしない', () => {
    const data = writeData('same.json', mkData({ a: [rec(1)] }));
    const failed = runDiffDb(['--wp-base', data, '--wp-head', data, '--wp-fetch-failed', 'true']);
    expect(failed.status, failed.output).toBe(0);
    expect(failed.ghOutput).toMatch(/^classification=major$/m);
    const okRun = runDiffDb(['--wp-base', data, '--wp-head', data, '--wp-fetch-failed', 'false']);
    expect(okRun.ghOutput).toMatch(/^classification=none$/m);
  });

  it('notice の文が変わったら major', () => {
    const base = writeData('base.json', mkData({ a: [rec(1)] }));
    const head = writeData('head.json', mkData({ a: [rec(1)] }, { notice: { ...NOTICE, defiant: { ...NOTICE.defiant, license: 'NEW' } } }));
    const r = runDiffDb(['--wp-base', base, '--wp-head', head]);
    expect(r.ghOutput).toMatch(/^classification=major$/m);
  });

  it('前回（--wp-base）のファイルが無くても落ちず、追加として扱うこと（minor 以上）', () => {
    const head = writeData('head.json', mkData({ a: [rec(1)] }));
    const r = runDiffDb(['--wp-base', path.join(makeTemp(), 'missing.json'), '--wp-head', head]);
    expect(r.status, r.output).toBe(0);
    expect(r.ghOutput).toMatch(/^classification=(minor|major)$/m);
  });
});

describe('T02 §4.4: WordPress 用のデータだけの更新は DB だけのリリース', () => {
  it('classify-release: data/advisories/wordpress/plugins.json と manifest の版だけの変更は isDbOnly', () => {
    const version = `${readPackageVersion()}.1`;
    const base = { manifest_version: 3, name: 'x', version: readPackageVersion() };
    const head = { ...base, version };
    const r = classifyRelease({
      version,
      changedFiles: ['data/advisories/wordpress/plugins.json', 'public/manifest.json'],
      previousTag: `v${readPackageVersion()}`,
      autoPublish: 'true',
      baseManifest: base,
      headManifest: head,
    });
    expect(r.isDbOnly, r.reasons.join('; ')).toBe(true);
    expect(r.mode).toBe('auto');
  });

  it('classify-release: WordPress 用のデータと一緒にコードが変わったら DB だけではない（陰性）', () => {
    const version = `${readPackageVersion()}.1`;
    const r = classifyRelease({
      version,
      changedFiles: ['data/advisories/wordpress/plugins.json', 'public/manifest.json', 'scripts/advisories/wordpress-plugins.mjs'],
      previousTag: `v${readPackageVersion()}`,
      autoPublish: 'true',
      manifestVersionOnly: true,
    });
    expect(r.isDbOnly).toBe(false);
  });

  it('advisory-db-update.yml の git add は data/advisories を含む（WordPress 用のデータもコミットされる）', () => {
    const yml = fs.readFileSync(UPDATE_YML, 'utf-8');
    const addLine = yml.split(/\r?\n/).find((l) => /^\s*git add\s/.test(l)) ?? '';
    expect(addLine.split(/\s+/)).toContain('data/advisories');
  });

  it('advisory-db-update.yml の版上げと PR の作成は、分類が none でないとき（WordPress 用のデータだけの変更でも行う）', () => {
    const yml = fs.readFileSync(UPDATE_YML, 'utf-8');
    const bumpIdx = yml.indexOf('bump-db-revision.mjs');
    expect(bumpIdx).toBeGreaterThan(0);
    const bumpStep = yml.slice(yml.lastIndexOf('- name:', bumpIdx), bumpIdx);
    expect(bumpStep).toMatch(/if:\s*steps\.diff\.outputs\.classification\s*!=\s*'none'/);
  });
});
