/**
 * v1.8.6 T02（H4・H6・H7、§4.4）: WordPress 用のデータの大きさ・ビルド・CI・週次の取得
 *
 * - scripts/ci/check-size.mjs: WordPress 用のファイル（既定は <dist>/data/wordpress-plugins.json、--wp で変えられる）を 8 MiB で判定し
 *   （80% で警告）、dist の 3 MiB はこのファイルを除いて測る
 * - scripts/ci/check-db-chunks.mjs: popup・dashboard・service worker のどの JS にも WordPress 用のデータが入っていないこと、
 *   dist/data/wordpress-plugins.json があること
 * - vite.config.ts: data/advisories/wordpress/plugins.json（環境変数 WORDPRESS_PLUGINS_DATA で差し替え）を dist/data/wordpress-plugins.json に写す。
 *   元のファイルが無ければビルドを失敗させる
 * - advisory-db-update.yml・ci.yml: --fetch と --check の手順。ほかの手順と権限は変えない
 * 大きさの確認は一時ディレクトリの合成ファイルで行う。ビルドは tests/fixtures/wordpress/plugins.fixture.json を使う。
 */
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { build } from 'vite';
import { REPO_ROOT } from './helpers/release-version';
import { canonicalThemeText, mkThemeData, tuple } from './helpers/wp-theme-data';
// @ts-expect-error scripts/ci/check-size.mjs は型定義を持たない .mjs モジュール
import { checkSizes, SIZE_LIMITS } from '../scripts/ci/check-size.mjs';

const CHECK_SIZE = path.join(REPO_ROOT, 'scripts', 'ci', 'check-size.mjs');
const CHECK_CHUNKS = path.join(REPO_ROOT, 'scripts', 'ci', 'check-db-chunks.mjs');
const WP_FIXTURE = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const FIXTURE_DB = path.join(REPO_ROOT, 'tests', 'fixtures', 'advisory-db.fixture.json');
const WORKFLOWS_DIR = path.join(REPO_ROOT, '.github', 'workflows');
const UPDATE_YML = path.join(WORKFLOWS_DIR, 'advisory-db-update.yml');
const CI_YML = path.join(WORKFLOWS_DIR, 'ci.yml');
const ENV_NAME = 'WORDPRESS_PLUGINS_DATA';

const MiB = 1024 * 1024;

interface SizeResult {
  target: string;
  path?: string;
  bytes: number | null;
  limit: number;
  level: 'ok' | 'warn' | 'fail';
}
interface SizeReport {
  ok: boolean;
  results: SizeResult[];
}
interface EntryResult {
  entry: string;
  ok: boolean;
  reason: string;
}
interface CheckResult {
  ok: boolean;
  reason: string;
  entries: EntryResult[];
}

const tempDirs: string[] = [];
function makeTemp(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
}
afterAll(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

function writeBytes(abs: string, size: number): void {
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, Buffer.alloc(size, 0x61));
}

/** dist（ほかのファイルの合計 otherBytes）と、WordPress 用のファイル（wpBytes。null なら置かない） */
function makeDist(otherBytes: number[], wpBytes: number | null): { distDir: string; wpPath: string } {
  const root = makeTemp('wp-size-');
  const distDir = path.join(root, 'dist');
  otherBytes.forEach((size, i) => writeBytes(path.join(distDir, 'assets', `f${i}.js`), size));
  const wpPath = path.join(distDir, 'data', 'wordpress-plugins.json');
  if (wpBytes !== null) writeBytes(wpPath, wpBytes);
  return { distDir, wpPath };
}

function resultOf(report: SizeReport, target: string): SizeResult | undefined {
  return report.results.find((r) => r.target === target);
}
function wpResult(report: SizeReport): SizeResult {
  const r = report.results.find((x) => x.target === 'wordpressPlugins');
  if (!r) throw new Error('wordpressPlugins の結果がありません');
  return r;
}

describe('T02 H6: check-size.mjs — WordPress 用のファイルは 8 MiB（80% で警告）', () => {
  it('上限は 8 MiB（8 × 1024 × 1024 = 8,388,608 バイト）', () => {
    expect((SIZE_LIMITS as Record<string, number>).wordpressPlugins).toBe(8 * MiB);
  });

  // 8 MiB × 80% = 8 × 1024 × 1024 × 0.8 = 6,710,886.4 バイト → 6,710,886 は ok、6,710,887 で warn。8,388,608 は warn、8,388,609 で fail
  it.each([
    [6_710_886, 'ok'],
    [6_710_887, 'warn'],
    [8_388_608, 'warn'],
    [8_388_609, 'fail'],
  ] as const)('%i バイトは %s', (bytes, level) => {
    const { distDir } = makeDist([1024], bytes);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(wpResult(report)).toMatchObject({ bytes, limit: 8 * MiB, level });
    expect(report.ok).toBe(level !== 'fail');
  });

  // WordPress 用 6 MiB（6,291,456 バイト）は 8 MiB の 80%（6,710,886.4 バイト）以下なので ok。dist の上限 3 MiB は超えるので、除かなければ dist が fail になる
  it('dist の 3 MiB の判定から WordPress 用のファイルを除くこと（ほか 1 MiB ＋ WordPress 用 6 MiB → dist は 1 MiB で ok、WordPress 用も ok）', () => {
    const { distDir } = makeDist([MiB], 6 * MiB);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(resultOf(report, 'dist')).toMatchObject({ bytes: MiB, level: 'ok' });
    expect(wpResult(report)).toMatchObject({ bytes: 6 * MiB, level: 'ok' });
    expect(report.ok).toBe(true);
  });

  it('dist の 3 MiB の判定から WordPress 用のファイルを除くこと（WordPress 用 7 MiB は 80% を超えるので warn。dist は 1 MiB で ok）', () => {
    const { distDir } = makeDist([MiB], 7 * MiB);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(resultOf(report, 'dist')).toMatchObject({ bytes: MiB, level: 'ok' });
    expect(wpResult(report)).toMatchObject({ bytes: 7 * MiB, level: 'warn' });
    expect(report.ok).toBe(true);
  });

  it('除くのは data/wordpress-plugins.json だけで、data/ のほかのファイルは dist に数えること（陰性）', () => {
    const { distDir } = makeDist([MiB], 1024);
    writeBytes(path.join(distDir, 'data', 'other.json'), 2 * MiB + 1);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(resultOf(report, 'dist')).toMatchObject({ bytes: 3 * MiB + 1, level: 'fail' });
  });

  it('wordpressDataPath で別のファイルを指定できること', () => {
    const { distDir } = makeDist([1024], null);
    const other = path.join(makeTemp('wp-size-other-'), 'plugins.json');
    writeBytes(other, 8_388_609);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir, wordpressDataPath: other }) as SizeReport;
    expect(wpResult(report)).toMatchObject({ bytes: 8_388_609, level: 'fail' });
  });

  it('WordPress 用のファイルが無い dist では、大きさの判定で失敗も警告もしないこと（有無は check-db-chunks とビルドが見る）', () => {
    const { distDir } = makeDist([1024], null);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(report.ok).toBe(true);
    expect(report.results.filter((r) => r.level !== 'ok')).toEqual([]);
  });

  function runCli(args: string[]): { status: number | null; output: string } {
    const r = spawnSync(process.execPath, [fs.realpathSync(CHECK_SIZE), ...args], { cwd: REPO_ROOT, encoding: 'utf-8' });
    return { status: r.status, output: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
  }

  it('CLI: 80% を超えたら終了コード 0 で ::warning、上限を超えたら終了コード 1 で ::error', () => {
    const warn = makeDist([1024], 6_710_887);
    const w = runCli(['--db', FIXTURE_DB, '--dist', warn.distDir]);
    expect(w.status, w.output).toBe(0);
    expect(w.output).toContain('::warning');
    const fail = makeDist([1024], 8_388_609);
    const f = runCli(['--db', FIXTURE_DB, '--dist', fail.distDir]);
    expect(f.status, f.output).toBe(1);
    expect(f.output).toContain('::error');
  });

  it('CLI: --wp で WordPress 用のファイルを指定できること', () => {
    const { distDir } = makeDist([1024], null);
    const other = path.join(makeTemp('wp-size-cli-'), 'plugins.json');
    writeBytes(other, 8_388_609);
    const r = runCli(['--db', FIXTURE_DB, '--dist', distDir, '--wp', other]);
    expect(r.status, r.output).toBe(1);
  });
});

/* ---------------- check-db-chunks.mjs ---------------- */

interface ChunksModule {
  checkDbChunks: (options?: { distDir?: string; dbPath?: string; wpDataPath?: string }) => CheckResult;
}
async function loadChunks(): Promise<ChunksModule> {
  return (await import(/* @vite-ignore */ CHECK_CHUNKS)) as ChunksModule;
}

const WP_DATA = JSON.parse(fs.readFileSync(WP_FIXTURE, 'utf-8')) as { digest: string; plugins: Record<string, Array<[string]>> };
const WP_FIRST_ID = Object.values(WP_DATA.plugins)[0][0][0];

/** 合格する形の偽の dist（tests/ci-db-chunks.test.ts と同じ作り）。DB は service worker だけが読み、WordPress 用のデータは data/ にある */
function makeChunksDist(files: Record<string, string | null> = {}): { distDir: string; dbPath: string } {
  const root = makeTemp('wp-chunks-');
  const distDir = path.join(root, 'dist');
  const digest = 'a'.repeat(63) + 'b';
  const dbPath = path.join(root, 'fake-db.json');
  fs.writeFileSync(dbPath, JSON.stringify({ schemaVersion: 'test', integrity: { algorithm: 'sha256', target: 'libraries', digest }, libraries: {} }));
  const html = (src: string) => `<!DOCTYPE html><html><head><script type="module" crossorigin src="${src}"></script></head><body></body></html>\n`;
  const defaults: Record<string, string | null> = {
    'popup.html': html('/assets/popup-a.js'),
    'dashboard.html': html('/assets/dashboard-d.js'),
    'assets/popup-a.js': 'import{s as x}from"./shared-b.js";x("popup");\n',
    'assets/dashboard-d.js': 'import{s as x}from"./shared-b.js";x("dashboard");\n',
    'assets/shared-b.js': 'function s(t){return t}export{s};\n',
    'assets/db-c.js': `const c={integrity:{digest:"${digest}"}};export{c as D};\n`,
    'background/service-worker.js':
      'import{D as d}from"../assets/db-c.js";import{s as x}from"../assets/shared-b.js";x(d);fetch(chrome.runtime.getURL("data/wordpress-plugins.json"));\n',
    'data/wordpress-plugins.json': fs.readFileSync(WP_FIXTURE, 'utf-8'),
    // v1.8.8 T03: check-db-chunks は dist/data/wordpress-themes.json があることも確かめる（合格する形に、合成のテーマのデータを足す）
    'data/wordpress-themes.json': canonicalThemeText(mkThemeData({ 'synthetic-theme': [tuple(950)] })),
  };
  for (const [rel, content] of Object.entries({ ...defaults, ...files })) {
    if (content === null) continue;
    const abs = path.join(distDir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return { distDir, dbPath };
}

describe('T02 §4.4: check-db-chunks.mjs — 画面と service worker の JS に WordPress 用のデータが無いこと', () => {
  it('データが data/wordpress-plugins.json にあり、JS に入っていなければ合格（陽性。service worker が URL の文字列を持つのはよい）', async () => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist();
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok, r.reason).toBe(true);
  });

  it('dist/data/wordpress-plugins.json が無ければ不合格で、理由にファイル名が出ること', async () => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist({ 'data/wordpress-plugins.json': null });
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain('wordpress-plugins.json');
  });

  it.each([
    ['popup.html', 'assets/popup-a.js'],
    ['dashboard.html', 'assets/dashboard-d.js'],
  ])('%s からたどった JS に WordPress 用のデータ（digest）があれば不合格', async (entry, chunk) => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist({ [chunk]: `import{s as x}from"./shared-b.js";const w={digest:"${WP_DATA.digest}"};x(w);\n` });
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain(entry);
  });

  it('service worker からたどった JS に WordPress 用のデータ（digest）があれば不合格（H8: 実行時に読む。import しない）', async () => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist({
      'assets/wp-e.js': `const w={digest:"${WP_DATA.digest}",plugins:{}};export{w as W};\n`,
      'background/service-worker.js': 'import{D as d}from"../assets/db-c.js";import{W as w}from"../assets/wp-e.js";d;w;\n',
    });
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain('service-worker');
  });

  it('JS に記録の id（22 文字）だけがあっても不合格（digest を落とした埋め込みも見つける）', async () => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist({ 'assets/popup-a.js': `import{s as x}from"./shared-b.js";x(["${WP_FIRST_ID}","2026-10001"]);\n` });
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok).toBe(false);
  });

  it('CLI: 合格なら終了コード 0、data/wordpress-plugins.json が無ければ 0 以外', () => {
    const good = makeChunksDist();
    const g = spawnSync(process.execPath, [fs.realpathSync(CHECK_CHUNKS), '--dist', good.distDir, '--db', good.dbPath], { cwd: REPO_ROOT, encoding: 'utf-8' });
    expect(g.status, `${g.stdout}\n${g.stderr}`).toBe(0);
    const bad = makeChunksDist({ 'data/wordpress-plugins.json': null });
    const b = spawnSync(process.execPath, [fs.realpathSync(CHECK_CHUNKS), '--dist', bad.distDir, '--db', bad.dbPath], { cwd: REPO_ROOT, encoding: 'utf-8' });
    expect(b.status).not.toBe(0);
    expect(b.status).not.toBeNull();
  });
});

/* ---------------- vite.config.ts ---------------- */

describe('T02 H4・§4.4: ビルドで dist/data/wordpress-plugins.json に写す', () => {
  let saved: string | undefined;
  let outDir = '';
  beforeAll(async () => {
    saved = process.env[ENV_NAME];
    process.env[ENV_NAME] = WP_FIXTURE;
    outDir = path.join(makeTemp('wp-build-'), 'dist');
    await build({
      configFile: path.join(REPO_ROOT, 'vite.config.ts'),
      root: REPO_ROOT,
      logLevel: 'silent',
      build: { outDir, emptyOutDir: true },
    });
  }, 300_000);
  afterAll(() => {
    if (saved === undefined) delete process.env[ENV_NAME];
    else process.env[ENV_NAME] = saved;
  });
  afterEach(() => {
    process.env[ENV_NAME] = WP_FIXTURE;
  });

  it(`環境変数 ${ENV_NAME} で指定したデータが、そのままのバイト列で dist/data/wordpress-plugins.json にできること`, () => {
    const out = path.join(outDir, 'data', 'wordpress-plugins.json');
    expect(fs.existsSync(out), 'dist/data/wordpress-plugins.json がありません').toBe(true);
    expect(fs.readFileSync(out).equals(fs.readFileSync(WP_FIXTURE))).toBe(true);
  });

  it('ビルドの出力が check-db-chunks に合格すること（どの JS にもデータが入っていない）', async () => {
    const { checkDbChunks } = await loadChunks();
    const r = checkDbChunks({ distDir: outDir });
    expect(r.ok, r.reason).toBe(true);
  });

  it('ビルドの出力の大きさの判定で、WordPress 用のファイルが dist から除かれ、別に判定されること', () => {
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir: outDir }) as SizeReport;
    expect(wpResult(report)).toMatchObject({ bytes: fs.statSync(WP_FIXTURE).size, level: 'ok' });
    const dist = resultOf(report, 'dist');
    let total = 0;
    const walk = (d: string): void => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else total += fs.statSync(p).size;
      }
    };
    walk(outDir);
    // v1.8.8 T02: テーマ用のファイル（dist/data/wordpress-themes.json）も dist から除かれる。
    // T02 のデータのコミット（themes.json）の後は、このビルドでも既定の themes.json が写されるので、あればその分も引く
    const themesInDist = path.join(outDir, 'data', 'wordpress-themes.json');
    const themesBytes = fs.existsSync(themesInDist) ? fs.statSync(themesInDist).size : 0;
    expect(dist?.bytes).toBe(total - fs.statSync(WP_FIXTURE).size - themesBytes);
  });

  it('元のデータが無ければビルドが失敗すること（陰性: データの無い拡張機能を作らない）', async () => {
    process.env[ENV_NAME] = path.join(makeTemp('wp-build-missing-'), 'no-such-plugins.json');
    const failOut = path.join(makeTemp('wp-build-fail-'), 'dist');
    await expect(
      build({
        configFile: path.join(REPO_ROOT, 'vite.config.ts'),
        root: REPO_ROOT,
        logLevel: 'silent',
        build: { outDir: failOut, emptyOutDir: true },
      })
    ).rejects.toThrow();
  }, 300_000);
});

/* ---------------- ワークフロー ---------------- */

/** コメント行と行末のコメントを除いた行 */
function stripComments(yml: string): string[] {
  return yml.split(/\r?\n/).map((line) => {
    if (/^\s*#/.test(line)) return '';
    const idx = line.search(/\s#\s/);
    return idx >= 0 ? line.slice(0, idx) : line;
  });
}

/** 指定したジョブの steps: の各ステップ */
function jobSteps(lines: string[], jobId: string): string[][] {
  const jobIdx = lines.findIndex((l) => new RegExp(`^ {2}${jobId}:\\s*$`).test(l));
  if (jobIdx < 0) return [];
  const jobLines: string[] = [];
  for (const line of lines.slice(jobIdx + 1)) {
    if (/^ {0,2}\S/.test(line)) break;
    jobLines.push(line);
  }
  const stepsIdx = jobLines.findIndex((l) => /^\s+steps:\s*$/.test(l));
  if (stepsIdx < 0) return [];
  const rest = jobLines.slice(stepsIdx + 1);
  const first = rest.find((l) => /^\s+-\s/.test(l));
  if (!first) return [];
  const indent = first.search(/-/);
  const blocks: string[][] = [];
  for (const line of rest) {
    if (line.trim() === '') {
      if (blocks.length) blocks[blocks.length - 1].push(line);
      continue;
    }
    const lead = line.search(/\S/);
    if (lead < indent) break;
    if (lead === indent && line.slice(lead).startsWith('- ')) blocks.push([line]);
    else if (blocks.length) blocks[blocks.length - 1].push(line);
  }
  return blocks;
}

const stepName = (step: string[]) => (step[0].match(/^\s*-\s+name:\s*(.+?)\s*$/)?.[1] ?? '').replace(/^['"]|['"]$/g, '');
const stepIndex = (steps: string[][], re: RegExp) => steps.findIndex((s) => s.some((l) => re.test(l)));

/** permissions: の各ブロックの中身（キー: 値 の行） */
function permissionBlocks(lines: string[]): string[][] {
  const out: string[][] = [];
  lines.forEach((line, i) => {
    const m = line.match(/^(\s*)permissions:\s*(.*)$/);
    if (!m) return;
    if (m[2].trim()) {
      out.push([m[2].trim()]);
      return;
    }
    const indent = m[1].length;
    const block: string[] = [];
    for (const l of lines.slice(i + 1)) {
      if (l.trim() === '') continue;
      if (l.search(/\S/) <= indent) break;
      block.push(l.trim());
    }
    out.push(block);
  });
  return out;
}

/** 順番を保ったまま含まれているか */
function isSubsequence(needle: string[], hay: string[]): boolean {
  let i = 0;
  for (const h of hay) if (i < needle.length && h === needle[i]) i++;
  return i === needle.length;
}

const FETCH_WP_RE = /\bnode\s+scripts\/advisories\/wordpress-plugins\.mjs\s+--fetch\b/;
const CHECK_WP_RE = /\bnode\s+scripts\/advisories\/wordpress-plugins\.mjs\s+--check\b/;

describe('T02 H7・§4.4: advisory-db-update.yml', () => {
  const raw = fs.readFileSync(UPDATE_YML, 'utf-8');
  const lines = stripComments(raw);
  const steps = jobSteps(lines, 'update');
  const fetchUpstreamIdx = stepIndex(steps, /\bnode\s+scripts\/advisories\/fetch-upstream\.mjs\b/);
  const fetchWpIdx = stepIndex(steps, FETCH_WP_RE);
  const diffIdx = stepIndex(steps, /\bnode\s+scripts\/advisories\/diff-db\.mjs\b/);

  it('上流の取得の後、差分（diff-db）の前に wordpress-plugins.mjs --fetch を実行すること', () => {
    expect(fetchWpIdx, 'wordpress-plugins.mjs --fetch を実行するステップがありません').toBeGreaterThanOrEqual(0);
    expect(fetchWpIdx).toBeGreaterThan(fetchUpstreamIdx);
    expect(fetchWpIdx).toBeLessThan(diffIdx);
  });

  it('--fetch のステップの env に WORDFENCE_API_KEY を secrets から渡すこと', () => {
    const step = steps[fetchWpIdx] ?? [];
    expect(step.join('\n')).toMatch(/^\s+WORDFENCE_API_KEY:\s*\$\{\{\s*secrets\.WORDFENCE_API_KEY\s*\}\}\s*$/m);
  });

  it('終了コード 2 は警告（::warning::）にして続け、`|| true` で握りつぶさないこと', () => {
    const text = (steps[fetchWpIdx] ?? []).join('\n');
    expect(text).toMatch(/-eq\s+2\b/);
    expect(text).toMatch(/::warning::/);
    expect(text).not.toMatch(/wordpress-plugins\.mjs[^\n]*\|\|\s*(?:true|:|exit\s+0)\b/);
  });

  it('差分（diff-db）に、前回（origin/main）と今回の WordPress 用のデータと、取得の失敗を渡すこと', () => {
    const before = steps.slice(0, diffIdx + 1).map((s) => s.join('\n')).join('\n');
    expect(before).toMatch(/git\s+show\s+['"]?origin\/main:data\/advisories\/wordpress\/plugins\.json/);
    const diff = (steps[diffIdx] ?? []).join('\n');
    expect(diff).toMatch(/--wp-base\s+\S+/);
    expect(diff).toMatch(/--wp-head\s+['"]?data\/advisories\/wordpress\/plugins\.json/);
    expect(diff).toMatch(/--wp-fetch-failed\s+\S+/);
  });

  it('C49: WORDFENCE_API_KEY は secrets からだけ渡され、echo などで出していないこと', () => {
    const keyLines = lines.filter((l) => /WORDFENCE_API_KEY/.test(l));
    expect(keyLines.length).toBeGreaterThan(0);
    for (const l of keyLines) {
      expect(l, l).toMatch(/^\s+WORDFENCE_API_KEY:\s*\$\{\{\s*secrets\.WORDFENCE_API_KEY\s*\}\}\s*$/);
    }
    expect(raw).not.toMatch(/(?:echo|printf|cat)\b[^\n]*WORDFENCE_API_KEY/);
    expect(raw).not.toMatch(/set\s+-x/);
  });

  it('WORDFENCE_API_KEY を使うワークフローは advisory-db-update.yml だけ（ci.yml・release.yml などに渡さない）', () => {
    const files = fs.readdirSync(WORKFLOWS_DIR).filter((f) => /\.ya?ml$/.test(f));
    const using = files.filter((f) => /WORDFENCE_API_KEY/.test(fs.readFileSync(path.join(WORKFLOWS_DIR, f), 'utf-8')));
    expect(using).toEqual(['advisory-db-update.yml']);
  });

  it('ほかの手順は残り、順番も変わらないこと', () => {
    const names = steps.map(stepName);
    const existing = [
      'Create GitHub App token',
      'Checkout repository',
      'Setup Node.js 22 (LTS)',
      'Install dependencies',
      'Fetch upstream advisories',
      'Build advisory DB from snapshot',
      'Validate advisory DB',
      'Check distro map drift',
      'Check Permissions-Policy feature list drift',
      'Diff against main',
      'Bump DB revision (manifest.version 第4要素)',
      'Test & build',
      'Plan pull request',
      'Append DB size diff to PR body',
      'Create or update pull request',
      'Upload diff & build report',
      'Notify failure',
    ];
    expect(isSubsequence(existing, names), names.join('\n')).toBe(true);
    expect(raw).toMatch(/git add data\/advisories src\/detection\/advisory-db\.json public\/manifest\.json/);
  });

  it('権限（permissions）は変えないこと', () => {
    expect(permissionBlocks(lines)).toEqual([['contents: read'], ['contents: write', 'pull-requests: write', 'issues: write']]);
  });
});

describe('T02 §4.4: ci.yml', () => {
  const raw = fs.readFileSync(CI_YML, 'utf-8');
  const lines = stripComments(raw);
  const steps = jobSteps(lines, 'verify');

  it('verify のジョブで wordpress-plugins.mjs --check を実行すること（continue-on-error・`|| true` なし）', () => {
    const idx = stepIndex(steps, CHECK_WP_RE);
    expect(idx, 'wordpress-plugins.mjs --check を実行するステップがありません').toBeGreaterThanOrEqual(0);
    const text = steps[idx].join('\n');
    expect(text).not.toMatch(/continue-on-error:\s*true/);
    expect(text).not.toMatch(/--check[^\n]*\|\|\s*(?:true|:|exit\s+0)\b/);
  });

  it('ほかの手順は残り、順番も変わらないこと', () => {
    const names = steps.map(stepName);
    const existing = [
      'Checkout repository',
      'Setup Node.js 22 (LTS)',
      'Install dependencies',
      'Validate Advisory Database',
      'Advisory DB reproducibility (snapshot -> advisory-db.json)',
      'Verify curated advisories against NVD snapshot',
      'Run Test Suite (Typecheck, Link Check, Vitest)',
      'Build Extension (Vite)',
      'Check advisory DB and dist size limits',
      'Check content-script is an IIFE',
      'Check advisory DB is not bundled into popup/dashboard',
      'Check bundled data sources and licenses',
      'Check for forbidden paths and environment traces (CI-01 Guard)',
    ];
    expect(isSubsequence(existing, names), names.join('\n')).toBe(true);
    expect(jobSteps(lines, 'db-release-rehearsal').map(stepName)).toEqual([
      'Checkout repository',
      'Setup Node.js 22 (LTS)',
      'Install dependencies',
      'Rehearse DB-only release (bump DB revision -> npm test in a temp copy)',
    ]);
  });

  it('権限（permissions）は変えないこと（読み取りだけ）', () => {
    expect(permissionBlocks(lines)).toEqual([['contents: read']]);
  });
});
