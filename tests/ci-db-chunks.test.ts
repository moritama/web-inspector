/**
 * v1.8.3 T02 / F2（H8・指示書 §4.2）: CI のチェック — 画面のチャンクに脆弱性 DB が入っていないこと
 *
 * scripts/ci/check-db-chunks.mjs を足し、ci.yml の build の後に実行する。設計メモ docs/dev/v1.8.3/design/T02.md の公開 API:
 *   - extractDbMarkers(db) … DB（JSON を読んだ値）から、DB を見分ける印（integrity.digest と integrity.distroDigest の
 *     64 桁の 16 進）を返す。無ければ空の配列
 *   - collectReachableChunks(distDir, entry) … dist の中の入口（'popup.html' など）から、<script src> と
 *     <link rel="modulepreload" href>、JS の静的 import・export … from・副作用 import・動的 import をたどって届く
 *     JS を返す（{ chunks, missing }。どちらも distDir からの相対パス、区切りは /）
 *   - checkDbChunks({ distDir, dbPath }) … popup.html と dashboard.html から届くチャンクに印が無く、
 *     background/service-worker.js から届くチャンクに印があれば ok
 *   - CLI: `node scripts/ci/check-db-chunks.mjs [--dist <dir>] [--db <path>]`。合格なら終了コード 0、不合格なら 0 以外
 * 一時ディレクトリは os.tmpdir() に作り、fs.realpathSync で解決してから渡す。同梱 DB はテストからは読まない
 * （実際のビルドの検査では、スクリプトが既定の DB を読む）。
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as crypto from 'crypto';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { build } from 'vite';
import { REPO_ROOT } from './helpers/release-version';
import { canonicalThemeText, mkThemeData, tuple } from './helpers/wp-theme-data';

const SCRIPT = path.join(REPO_ROOT, 'scripts', 'ci', 'check-db-chunks.mjs');
const CI_YML_PATH = path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml');
/** v1.8.6 T02: WordPress 用のデータの固定データ（ビルドは環境変数 WORDPRESS_PLUGINS_DATA でこれを使う） */
const WP_FIXTURE = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const WP_ENV = 'WORDPRESS_PLUGINS_DATA';

interface EntryResult {
  entry: string;
  expectDb: boolean;
  chunks: string[];
  dbChunks: string[];
  ok: boolean;
  reason: string;
}
interface CheckResult {
  ok: boolean;
  reason: string;
  entries: EntryResult[];
}
interface DbChunksModule {
  extractDbMarkers: (db: unknown) => string[];
  collectReachableChunks: (distDir: string, entry: string) => { chunks: string[]; missing: string[] };
  checkDbChunks: (options?: { distDir?: string; dbPath?: string }) => CheckResult;
}

async function loadModule(): Promise<DbChunksModule> {
  expect(fs.existsSync(SCRIPT), 'scripts/ci/check-db-chunks.mjs がありません').toBe(true);
  const mod = (await import(/* @vite-ignore */ SCRIPT)) as Partial<DbChunksModule>;
  expect(typeof mod.extractDbMarkers, 'extractDbMarkers が export されていません').toBe('function');
  expect(typeof mod.collectReachableChunks, 'collectReachableChunks が export されていません').toBe('function');
  expect(typeof mod.checkDbChunks, 'checkDbChunks が export されていません').toBe('function');
  return mod as DbChunksModule;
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

function hex64(): string {
  return crypto.randomBytes(32).toString('hex');
}

/** 偽の DB（integrity の印だけを持つ小さな JSON）。毎回ちがう値にして、印を決め打ちしていないことを確かめる */
function makeFakeDb(dir: string, opts: { distro?: boolean } = {}): { dbPath: string; digest: string; distroDigest: string } {
  const digest = hex64();
  const distroDigest = hex64();
  const db = {
    schemaVersion: 'test',
    integrity: {
      algorithm: 'sha256',
      target: 'libraries',
      digest,
      ...(opts.distro === false ? {} : { distroDigest }),
    },
    libraries: {},
  };
  const dbPath = path.join(dir, 'fake-db.json');
  fs.writeFileSync(dbPath, JSON.stringify(db, null, 2));
  return { dbPath, digest, distroDigest };
}

/** Vite が JSON を埋め込むときの形をまねた、DB の入ったチャンクの中身 */
function dbChunkSource(digest: string, distroDigest?: string): string {
  return `const a="test",b={algorithm:"sha256",target:"libraries",digest:"${digest}"${
    distroDigest ? `,distroDigest:"${distroDigest}"` : ''
  }},c={schemaVersion:a,integrity:b,libraries:{}};export{c as D};\n`;
}

function htmlWith(scriptSrc: string, preloads: string[] = []): string {
  return [
    '<!DOCTYPE html>',
    '<html lang="ja">',
    '<head>',
    '  <meta charset="UTF-8">',
    `  <script type="module" crossorigin src="${scriptSrc}"></script>`,
    ...preloads.map((p) => `  <link rel="modulepreload" crossorigin href="${p}">`),
    '  <link rel="stylesheet" crossorigin href="/assets/popup-x.css">',
    '</head>',
    '<body></body>',
    '</html>',
    '',
  ].join('\n');
}

interface FakeDist {
  distDir: string;
  dbPath: string;
  digest: string;
  distroDigest: string;
}

/**
 * 偽の dist を作る。files は distDir からの相対パスと中身。
 * 既定では、DB は assets/db-c.js にあり service worker だけが読む（合格する形）。
 */
function makeDist(files: Record<string, string | ((m: { digest: string; distroDigest: string }) => string)>, opts: { distro?: boolean } = {}): FakeDist {
  const root = makeTemp('db-chunks-');
  const distDir = path.join(root, 'dist');
  fs.mkdirSync(distDir, { recursive: true });
  const { dbPath, digest, distroDigest } = makeFakeDb(root, opts);
  const defaults: Record<string, string | ((m: { digest: string; distroDigest: string }) => string)> = {
    'popup.html': htmlWith('/assets/popup-a.js', ['/assets/shared-b.js']),
    'dashboard.html': htmlWith('/assets/dashboard-d.js', ['/assets/shared-b.js']),
    'assets/popup-a.js': 'import{s as x}from"./shared-b.js";x("popup");\n',
    'assets/dashboard-d.js': 'import{s as x}from"./shared-b.js";x("dashboard");\n',
    'assets/shared-b.js': 'function s(t){return t}export{s};\n',
    'assets/db-c.js': (m) => dbChunkSource(m.digest, opts.distro === false ? undefined : m.distroDigest),
    'background/service-worker.js': 'import{D as d}from"../assets/db-c.js";import{s as x}from"../assets/shared-b.js";x(d);\n',
    // v1.8.6 T02: check-db-chunks は dist/data/wordpress-plugins.json があることも確かめる（合格する形に足す）
    'data/wordpress-plugins.json': fs.readFileSync(WP_FIXTURE, 'utf-8'),
    // v1.8.8 T03: check-db-chunks は dist/data/wordpress-themes.json があることも確かめる（合格する形に、合成のテーマのデータを足す）
    'data/wordpress-themes.json': canonicalThemeText(mkThemeData({ 'synthetic-theme': [tuple(951)] })),
  };
  const all = { ...defaults, ...files };
  for (const [rel, content] of Object.entries(all)) {
    const abs = path.join(distDir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, typeof content === 'function' ? content({ digest, distroDigest }) : content);
  }
  return { distDir, dbPath, digest, distroDigest };
}

function entryOf(result: CheckResult, entry: string): EntryResult {
  const found = result.entries.find((e) => e.entry === entry);
  expect(found, `entries に ${entry} がありません`).toBeDefined();
  return found as EntryResult;
}

describe('T02 H8: extractDbMarkers（DB の見分け方）', () => {
  it('integrity.digest と integrity.distroDigest を印として返すこと（陽性）', async () => {
    const { extractDbMarkers } = await loadModule();
    const digest = hex64();
    const distroDigest = hex64();
    const markers = extractDbMarkers({ integrity: { algorithm: 'sha256', digest, distroDigest }, libraries: {} });
    expect([...markers].sort()).toEqual([digest, distroDigest].sort());
  });

  it('distro 節の印が無い DB では integrity.digest だけを返すこと（単一のケース）', async () => {
    const { extractDbMarkers } = await loadModule();
    const digest = hex64();
    expect(extractDbMarkers({ integrity: { digest }, libraries: {} })).toEqual([digest]);
  });

  it('integrity が無い・64 桁の 16 進でない・形が違う DB では空の配列を返すこと（陰性: 短い文字列を印にしない）', async () => {
    const { extractDbMarkers } = await loadModule();
    expect(extractDbMarkers({ libraries: {} })).toEqual([]);
    expect(extractDbMarkers({ integrity: { digest: 'abc' } })).toEqual([]);
    expect(extractDbMarkers({ integrity: { digest: 'z'.repeat(64) } })).toEqual([]);
    expect(extractDbMarkers({ integrity: 'sha256' })).toEqual([]);
    expect(extractDbMarkers(null)).toEqual([]);
    expect(extractDbMarkers('not-a-db')).toEqual([]);
  });
});

describe('T02 H8: collectReachableChunks（import のたどり方）', () => {
  it('HTML の script と modulepreload、JS の import を推移的にたどること（相対パス・/ 区切り）', async () => {
    const { collectReachableChunks } = await loadModule();
    const dist = makeDist({
      'popup.html': htmlWith('/assets/popup-a.js', ['/assets/pre-e.js']),
      'assets/popup-a.js': 'import{s}from"./shared-b.js";import"./side-f.js";export{t}from"./re-g.js";const h=()=>import("./lazy-h.js");s(h);\n',
      'assets/pre-e.js': 'export const e=1;\n',
      'assets/side-f.js': 'import{s}from"./deep-i.js";s();\n',
      'assets/re-g.js': 'export const t=1;\n',
      'assets/lazy-h.js': 'export const h=1;\n',
      'assets/deep-i.js': 'export function s(){}\n',
      'assets/orphan-j.js': 'export const j=1;\n',
    });
    const { chunks, missing } = collectReachableChunks(dist.distDir, 'popup.html');
    expect([...chunks].sort()).toEqual(
      [
        'assets/deep-i.js',
        'assets/lazy-h.js',
        'assets/popup-a.js',
        'assets/pre-e.js',
        'assets/re-g.js',
        'assets/shared-b.js',
        'assets/side-f.js',
      ].sort()
    );
    expect(chunks).not.toContain('assets/orphan-j.js');
    expect(chunks.some((c) => c.endsWith('.css'))).toBe(false);
    expect(missing).toEqual([]);
  });

  it('service worker（JS の入口）は、自分自身と ../assets/ の import を含めること', async () => {
    const { collectReachableChunks } = await loadModule();
    const dist = makeDist({});
    const { chunks } = collectReachableChunks(dist.distDir, 'background/service-worker.js');
    expect([...chunks].sort()).toEqual(['assets/db-c.js', 'assets/shared-b.js', 'background/service-worker.js'].sort());
  });

  it('import が循環していても止まること', async () => {
    const { collectReachableChunks } = await loadModule();
    const dist = makeDist({
      'assets/popup-a.js': 'import"./loop-k.js";\n',
      'assets/loop-k.js': 'import"./popup-a.js";import"./shared-b.js";\n',
    });
    const { chunks } = collectReachableChunks(dist.distDir, 'popup.html');
    expect([...chunks].sort()).toEqual(['assets/loop-k.js', 'assets/popup-a.js', 'assets/shared-b.js'].sort());
  });

  it('参照先のファイルが無いときは missing に入れること', async () => {
    const { collectReachableChunks } = await loadModule();
    const dist = makeDist({ 'assets/popup-a.js': 'import"./gone-z.js";\n' });
    const { missing } = collectReachableChunks(dist.distDir, 'popup.html');
    expect(missing).toContain('assets/gone-z.js');
  });
});

describe('T02 H8: checkDbChunks（偽の dist で陽性・陰性を確かめる）', () => {
  it('DB が service worker だけから読まれる dist は合格すること（陽性）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({});
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok, r.reason).toBe(true);
    expect(entryOf(r, 'popup.html').dbChunks).toEqual([]);
    expect(entryOf(r, 'dashboard.html').dbChunks).toEqual([]);
    expect(entryOf(r, 'popup.html').expectDb).toBe(false);
    expect(entryOf(r, 'dashboard.html').expectDb).toBe(false);
    const sw = entryOf(r, 'background/service-worker.js');
    expect(sw.expectDb).toBe(true);
    expect(sw.dbChunks).toEqual(['assets/db-c.js']);
    expect(sw.ok).toBe(true);
  });

  it('ポップアップのチャンクが DB を import していると不合格で、理由に入口とチャンクが出ること（陰性: 今の main の形）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({ 'assets/popup-a.js': 'import{D}from"./db-c.js";import{s}from"./shared-b.js";s(D);\n' });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok).toBe(false);
    const popup = entryOf(r, 'popup.html');
    expect(popup.ok).toBe(false);
    expect(popup.dbChunks).toEqual(['assets/db-c.js']);
    expect(popup.reason.length).toBeGreaterThan(0);
    expect(r.reason).toContain('popup.html');
    expect(r.reason).toContain('db-c.js');
    expect(entryOf(r, 'dashboard.html').ok).toBe(true);
  });

  it('DB のチャンクを modulepreload だけで読む場合も不合格（陰性）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({ 'popup.html': htmlWith('/assets/popup-a.js', ['/assets/shared-b.js', '/assets/db-c.js']) });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok).toBe(false);
    expect(entryOf(r, 'popup.html').dbChunks).toEqual(['assets/db-c.js']);
  });

  it('何段もの import の先に DB がある場合も不合格（陰性: 推移的にたどる）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({
      'assets/shared-b.js': 'import"./mid-m.js";function s(t){return t}export{s};\n',
      'assets/mid-m.js': 'import{D}from"./db-c.js";export const m=D;\n',
    });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok).toBe(false);
    expect(entryOf(r, 'popup.html').dbChunks).toEqual(['assets/db-c.js']);
    expect(entryOf(r, 'dashboard.html').dbChunks).toEqual(['assets/db-c.js']);
  });

  it('ダッシュボードが動的 import で DB を読む場合も不合格で、ポップアップは合格のまま（陰性・入口ごとの判定）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({
      'assets/dashboard-d.js': 'import{s}from"./shared-b.js";s(()=>import("./db-c.js"));\n',
    });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok).toBe(false);
    expect(entryOf(r, 'popup.html').ok).toBe(true);
    const dashboard = entryOf(r, 'dashboard.html');
    expect(dashboard.ok).toBe(false);
    expect(dashboard.dbChunks).toEqual(['assets/db-c.js']);
    expect(r.reason).toContain('dashboard.html');
  });

  it('DB が 2 つのチャンクに分かれて、ポップアップとダッシュボードがそれぞれ別のものを読む場合、両方が不合格になること（候補が複数）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({
      'assets/db-c.js': (m) => dbChunkSource(m.digest),
      'assets/distro-n.js': (m) => `const x={distroDigest:"${m.distroDigest}"};export{x as N};\n`,
      'assets/popup-a.js': 'import{D}from"./db-c.js";D;\n',
      'assets/dashboard-d.js': 'import{N}from"./distro-n.js";N;\n',
      'background/service-worker.js': 'import{D}from"../assets/db-c.js";import{N}from"../assets/distro-n.js";D;N;\n',
    });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok).toBe(false);
    expect(entryOf(r, 'popup.html').dbChunks).toEqual(['assets/db-c.js']);
    expect(entryOf(r, 'dashboard.html').dbChunks).toEqual(['assets/distro-n.js']);
    expect([...entryOf(r, 'background/service-worker.js').dbChunks].sort()).toEqual(['assets/db-c.js', 'assets/distro-n.js']);
    expect(r.reason).toContain('popup.html');
    expect(r.reason).toContain('dashboard.html');
  });

  it('service worker から DB に届かない dist は不合格（陰性の確認: 見分け方が壊れても通さない）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({ 'background/service-worker.js': 'import{s}from"../assets/shared-b.js";s(1);\n' });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok).toBe(false);
    const sw = entryOf(r, 'background/service-worker.js');
    expect(sw.ok).toBe(false);
    expect(sw.dbChunks).toEqual([]);
    expect(r.reason).toContain('service-worker.js');
  });

  it('別の DB（印が違う）でチャンクを作ると、古い印のままの dist は service worker で不合格になること（印を決め打ちしない）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({});
    const other = makeFakeDb(makeTemp('db-chunks-other-'));
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: other.dbPath });
    expect(r.ok).toBe(false);
    expect(entryOf(r, 'background/service-worker.js').ok).toBe(false);
  });

  it('DB が更新されて印が変わっても、同じ形の dist の判定は変わらないこと（DB の更新で壊れない）', async () => {
    const { checkDbChunks } = await loadModule();
    for (let i = 0; i < 3; i++) {
      const good = makeDist({});
      expect(checkDbChunks({ distDir: good.distDir, dbPath: good.dbPath }).ok).toBe(true);
      const bad = makeDist({ 'assets/popup-a.js': 'import{D}from"./db-c.js";D;\n' });
      expect(checkDbChunks({ distDir: bad.distDir, dbPath: bad.dbPath }).ok).toBe(false);
    }
  });

  it('distro 節の印だけを含むチャンクでも DB とみなすこと', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({
      'assets/distro-n.js': (m) => `const x={distroDigest:"${m.distroDigest}"};export{x as N};\n`,
      'assets/popup-a.js': 'import{N}from"./distro-n.js";N;\n',
    });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok).toBe(false);
    expect(entryOf(r, 'popup.html').dbChunks).toEqual(['assets/distro-n.js']);
  });

  it('distro 節の無い DB でも、integrity.digest で見分けて合格・不合格を出すこと', async () => {
    const { checkDbChunks } = await loadModule();
    const good = makeDist({}, { distro: false });
    expect(checkDbChunks({ distDir: good.distDir, dbPath: good.dbPath }).ok).toBe(true);
    const bad = makeDist({ 'assets/popup-a.js': 'import{D}from"./db-c.js";D;\n' }, { distro: false });
    expect(checkDbChunks({ distDir: bad.distDir, dbPath: bad.dbPath }).ok).toBe(false);
  });

  it('ポップアップのチャンクに「integrity」「digest」の語や別のハッシュがあっても、DB の印でなければ合格のまま（陰性: 語で見分けない）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({
      'assets/popup-a.js': `import{s}from"./shared-b.js";const i={integrity:"sha256-abc",digest:"${hex64()}"};s(i);\n`,
    });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok, r.reason).toBe(true);
  });

  it('DB のファイルが無い、または印が取れない DB では不合格（陰性: 黙って通さない）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({});
    const missing = checkDbChunks({ distDir: dist.distDir, dbPath: path.join(path.dirname(dist.dbPath), 'nothing.json') });
    expect(missing.ok).toBe(false);
    expect(missing.reason.length).toBeGreaterThan(0);

    const noMarkerPath = path.join(path.dirname(dist.dbPath), 'no-marker.json');
    fs.writeFileSync(noMarkerPath, JSON.stringify({ libraries: {} }));
    const noMarker = checkDbChunks({ distDir: dist.distDir, dbPath: noMarkerPath });
    expect(noMarker.ok).toBe(false);
    expect(noMarker.reason.length).toBeGreaterThan(0);

    const brokenPath = path.join(path.dirname(dist.dbPath), 'broken.json');
    fs.writeFileSync(brokenPath, '{ not json');
    const broken = checkDbChunks({ distDir: dist.distDir, dbPath: brokenPath });
    expect(broken.ok).toBe(false);
  });

  it('popup.html・dashboard.html・service worker のどれかが無い dist は不合格（陰性: build の前に実行しても通さない）', async () => {
    const { checkDbChunks } = await loadModule();
    for (const target of ['popup.html', 'dashboard.html', 'background/service-worker.js']) {
      const dist = makeDist({});
      fs.rmSync(path.join(dist.distDir, ...target.split('/')));
      const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
      expect(r.ok, `${target} が無いのに合格しました`).toBe(false);
      expect(r.reason).toContain(target.split('/').pop() as string);
    }
  });

  it('画面から参照しているチャンクのファイルが無い dist は不合格（陰性: 見られないものを通さない）', async () => {
    const { checkDbChunks } = await loadModule();
    const dist = makeDist({ 'assets/popup-a.js': 'import"./gone-z.js";\n' });
    const r = checkDbChunks({ distDir: dist.distDir, dbPath: dist.dbPath });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain('gone-z.js');
  });

  it('dist のディレクトリが無いと不合格（陰性）', async () => {
    const { checkDbChunks } = await loadModule();
    const root = makeTemp('db-chunks-nodist-');
    const { dbPath } = makeFakeDb(root);
    const r = checkDbChunks({ distDir: path.join(root, 'dist'), dbPath });
    expect(r.ok).toBe(false);
  });
});

describe('T02 H8: CLI', () => {
  function runCli(args: string[]): { status: number | null; output: string } {
    const r = spawnSync(process.execPath, [SCRIPT, ...args], { cwd: REPO_ROOT, encoding: 'utf-8' });
    return { status: r.status, output: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
  }

  it('合格する dist を渡すと終了コード 0', () => {
    expect(fs.existsSync(SCRIPT), 'scripts/ci/check-db-chunks.mjs がありません').toBe(true);
    const dist = makeDist({});
    const r = runCli(['--dist', dist.distDir, '--db', dist.dbPath]);
    expect(r.status, r.output).toBe(0);
  });

  it('ポップアップが DB を読む dist を渡すと終了コード 0 以外で、出力に入口とチャンクの名前が出ること（陰性）', () => {
    expect(fs.existsSync(SCRIPT), 'scripts/ci/check-db-chunks.mjs がありません').toBe(true);
    const dist = makeDist({ 'assets/popup-a.js': 'import{D}from"./db-c.js";D;\n' });
    const r = runCli(['--dist', dist.distDir, '--db', dist.dbPath]);
    expect(r.status).not.toBe(0);
    expect(r.status).not.toBeNull();
    expect(r.output).toContain('popup.html');
    expect(r.output).toContain('db-c.js');
  });

  it('service worker に DB が無い dist を渡すと終了コード 0 以外（陰性）', () => {
    expect(fs.existsSync(SCRIPT), 'scripts/ci/check-db-chunks.mjs がありません').toBe(true);
    const dist = makeDist({ 'background/service-worker.js': 'export{};\n' });
    const r = runCli(['--dist', dist.distDir, '--db', dist.dbPath]);
    expect(r.status).not.toBe(0);
    expect(r.status).not.toBeNull();
  });

  it('dist が無いと終了コード 0 以外（陰性）', () => {
    expect(fs.existsSync(SCRIPT), 'scripts/ci/check-db-chunks.mjs がありません').toBe(true);
    const root = makeTemp('db-chunks-cli-nodist-');
    const { dbPath } = makeFakeDb(root);
    const r = runCli(['--dist', path.join(root, 'dist'), '--db', dbPath]);
    expect(r.status).not.toBe(0);
    expect(r.status).not.toBeNull();
  });

  it('一時ディレクトリにコピーしたスクリプトも CLI として動くこと（入口の判定が realpath で比べている）', () => {
    expect(fs.existsSync(SCRIPT), 'scripts/ci/check-db-chunks.mjs がありません').toBe(true);
    const dir = makeTemp('db-chunks-copy-');
    const copied = fs.realpathSync(path.join(dir));
    const target = path.join(copied, 'check-db-chunks.mjs');
    fs.copyFileSync(SCRIPT, target);
    const dist = makeDist({ 'assets/popup-a.js': 'import{D}from"./db-c.js";D;\n' });
    const r = spawnSync(process.execPath, [target, '--dist', dist.distDir, '--db', dist.dbPath], { cwd: copied, encoding: 'utf-8' });
    expect(r.status, `${r.stdout}\n${r.stderr}`).not.toBe(0);
    expect(r.status).not.toBeNull();
  });
});

/** コメント行と行末のコメントを除いた行（tests/ci-workflow.test.ts と同じ簡易版） */
function stripComments(yml: string): string[] {
  return yml.split(/\r?\n/).map((line) => {
    if (/^\s*#/.test(line)) return '';
    const idx = line.search(/\s#\s/);
    return idx >= 0 ? line.slice(0, idx) : line;
  });
}

/** jobs: の直下のジョブ ID と、その範囲の行 */
function jobBlocks(yml: string): Map<string, string[]> {
  const lines = stripComments(yml);
  const jobsIdx = lines.findIndex((l) => /^jobs:\s*$/.test(l));
  const blocks = new Map<string, string[]>();
  if (jobsIdx < 0) return blocks;
  let current: string | null = null;
  for (const line of lines.slice(jobsIdx + 1)) {
    if (/^\S/.test(line)) break;
    const m = line.match(/^ {2}([A-Za-z_][A-Za-z0-9_-]*):\s*$/);
    if (m) {
      current = m[1];
      blocks.set(current, []);
      continue;
    }
    if (current) blocks.get(current)?.push(line);
  }
  return blocks;
}

describe('T02 H8 / §4.2: ci.yml', () => {
  const CHECK_RE = /\bnode\s+scripts\/ci\/check-db-chunks\.mjs\b/;
  const BUILD_RE = /\bnpm run build\b/;

  it('同じジョブの中で、npm run build の後に scripts/ci/check-db-chunks.mjs を実行すること', () => {
    const blocks = jobBlocks(fs.readFileSync(CI_YML_PATH, 'utf-8'));
    const found = [...blocks.entries()].filter(([, lines]) => {
      const buildIdx = lines.findIndex((l) => BUILD_RE.test(l));
      const checkIdx = lines.findIndex((l) => CHECK_RE.test(l));
      return buildIdx >= 0 && checkIdx > buildIdx;
    });
    expect(found.map(([id]) => id), 'build の後に check-db-chunks.mjs を実行するジョブがありません').not.toEqual([]);
  });

  it('check-db-chunks.mjs を build より前に実行するジョブが無いこと（陰性: dist が無い状態で見ない）', () => {
    const blocks = jobBlocks(fs.readFileSync(CI_YML_PATH, 'utf-8'));
    for (const [id, lines] of blocks) {
      const checkIdx = lines.findIndex((l) => CHECK_RE.test(l));
      if (checkIdx < 0) continue;
      const buildIdx = lines.findIndex((l) => BUILD_RE.test(l));
      expect(buildIdx, `${id}: check-db-chunks.mjs の前に npm run build がありません`).toBeGreaterThanOrEqual(0);
      expect(buildIdx, `${id}: check-db-chunks.mjs が npm run build より前にあります`).toBeLessThan(checkIdx);
    }
  });

  it('check-db-chunks.mjs の手順に continue-on-error を付けないこと（陰性: 不合格で CI を落とす）', () => {
    const lines = stripComments(fs.readFileSync(CI_YML_PATH, 'utf-8'));
    const idx = lines.findIndex((l) => CHECK_RE.test(l));
    expect(idx, 'check-db-chunks.mjs を実行する手順がありません').toBeGreaterThanOrEqual(0);
    let start = idx;
    while (start > 0 && !/^\s*-\s/.test(lines[start])) start--;
    let end = idx + 1;
    while (end < lines.length && !/^\s*-\s/.test(lines[end]) && !/^ {2}\S/.test(lines[end])) end++;
    expect(lines.slice(start, end).join('\n')).not.toMatch(/continue-on-error:\s*true/);
  });

  it('既存の CI の手順（サイズ・content-script・データの出典）が残っていること（陰性: 手順を足すだけ）', () => {
    const yml = fs.readFileSync(CI_YML_PATH, 'utf-8');
    expect(yml).toMatch(/node\s+scripts\/ci\/check-size\.mjs/);
    expect(yml).toMatch(/node\s+scripts\/ci\/check-content-script-iife\.mjs/);
    expect(yml).toMatch(/node\s+scripts\/ci\/check-data-sources\.mjs/);
    expect(yml).toMatch(/\bnpm test\b/);
  });
});

describe('T02 H8 / §4.2: 実際のビルドの出力で確かめる（受け入れ）', () => {
  let outDir = '';
  let savedWpEnv: string | undefined;
  beforeAll(async () => {
    // v1.8.6 T02: ビルドは WordPress 用のデータが要る。テストは固定データを使う（data/advisories/wordpress/plugins.json に頼らない）
    savedWpEnv = process.env[WP_ENV];
    process.env[WP_ENV] = WP_FIXTURE;
    outDir = path.join(makeTemp('db-chunks-build-'), 'dist');
    await build({
      configFile: path.join(REPO_ROOT, 'vite.config.ts'),
      root: REPO_ROOT,
      logLevel: 'silent',
      build: { outDir, emptyOutDir: true },
    });
  }, 300_000);
  afterAll(() => {
    if (savedWpEnv === undefined) delete process.env[WP_ENV];
    else process.env[WP_ENV] = savedWpEnv;
  });

  it('ビルドの出力に popup.html・dashboard.html・service worker があること（前提）', () => {
    for (const rel of ['popup.html', 'dashboard.html', path.join('background', 'service-worker.js')]) {
      expect(fs.existsSync(path.join(outDir, rel)), `${rel} がビルドの出力にありません`).toBe(true);
    }
  });

  it('service worker からたどったチャンクに DB があること（陽性）', async () => {
    const { checkDbChunks } = await loadModule();
    const r = checkDbChunks({ distDir: outDir });
    const sw = entryOf(r, 'background/service-worker.js');
    expect(sw.dbChunks.length, sw.reason).toBeGreaterThan(0);
    expect(sw.ok).toBe(true);
  });

  it('popup.html からたどったチャンクに DB が無いこと（陰性）', async () => {
    const { checkDbChunks } = await loadModule();
    const r = checkDbChunks({ distDir: outDir });
    const popup = entryOf(r, 'popup.html');
    expect(popup.chunks.length).toBeGreaterThan(0);
    expect(popup.dbChunks, popup.reason).toEqual([]);
  });

  it('dashboard.html からたどったチャンクに DB が無いこと（陰性）', async () => {
    const { checkDbChunks } = await loadModule();
    const r = checkDbChunks({ distDir: outDir });
    const dashboard = entryOf(r, 'dashboard.html');
    expect(dashboard.chunks.length).toBeGreaterThan(0);
    expect(dashboard.dbChunks, dashboard.reason).toEqual([]);
  });

  it('チェック全体が合格すること', async () => {
    const { checkDbChunks } = await loadModule();
    const r = checkDbChunks({ distDir: outDir });
    expect(r.ok, r.reason).toBe(true);
  });
});
