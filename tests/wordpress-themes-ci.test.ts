/**
 * v1.8.8 T02（§4）: テーマのデータの大きさ・ビルド・同梱の検査・出典・CI
 *
 * - scripts/ci/check-size.mjs: テーマ用のファイル（既定は <dist>/data/wordpress-themes.json、--wp-themes で変えられる）を
 *   1 MiB で判定し（80% で警告）、dist の 3 MiB はこのファイルを除いて測る。無ければ判定しない（プラグインと同じ。有無は check-db-chunks とビルドが見る）
 * - scripts/ci/check-db-chunks.mjs: どの JS にもテーマのデータが入っていないこと。dist/data/wordpress-themes.json が無ければ不合格（T03 で切り替え）
 * - scripts/ci/check-data-sources.mjs: テーマのデータの notice も THIRD_PARTY_NOTICES.md・画面の文と照らし合わせる。themes.json が無ければ不合格（T03 で切り替え）
 * - vite.config.ts: data/advisories/wordpress/themes.json（環境変数 WORDPRESS_THEMES_DATA で差し替え）を dist/data/wordpress-themes.json に写す。
 *   無ければビルドを失敗させる（T03 で切り替え。T02 では警告を出して続けた）
 * - ci.yml: wordpress-plugins.mjs --check を既定の出力先（2 つのファイル）で実行する
 * - src/shared/data-sources.ts・THIRD_PARTY_NOTICES.md: Wordfence の同梱内容にテーマのデータを書く
 * テーマのデータは合成（tests/helpers/wp-theme-data.ts）で作り、同梱の data/advisories/wordpress/ には頼らない。
 */
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { build } from 'vite';
import { REPO_ROOT } from './helpers/release-version';
import { canonicalThemeText, mkThemeData, rid, tuple, type Rec, type ThemeData, type WpNotice } from './helpers/wp-theme-data';
// @ts-expect-error scripts/ci/check-size.mjs は型定義を持たない .mjs モジュール
import { checkSizes, SIZE_LIMITS } from '../scripts/ci/check-size.mjs';
import { WORDPRESS_DATA_SOURCES } from '../src/shared/data-sources';

const CHECK_SIZE = path.join(REPO_ROOT, 'scripts', 'ci', 'check-size.mjs');
const CHECK_CHUNKS = path.join(REPO_ROOT, 'scripts', 'ci', 'check-db-chunks.mjs');
const CHECK_SOURCES = path.join(REPO_ROOT, 'scripts', 'ci', 'check-data-sources.mjs');
const WP_FIXTURE = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const FIXTURE_DB = path.join(REPO_ROOT, 'tests', 'fixtures', 'advisory-db.fixture.json');
const CI_YML = path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml');
const THEMES_ENV = 'WORDPRESS_THEMES_DATA';
const PLUGINS_ENV = 'WORDPRESS_PLUGINS_DATA';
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
interface CheckResult {
  ok: boolean;
  reason: string;
  entries: Array<{ entry: string; ok: boolean; reason: string }>;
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

/** 合成のテーマのデータ（id は rid(700) から。プラグインの固定データと別の digest・id） */
function themeData(notice?: WpNotice): ThemeData {
  const themes: Record<string, Rec[]> = { 'alpha-theme': [tuple(700)], 'omega-theme': [tuple(701), tuple(702)] };
  return mkThemeData(themes, notice ? { notice } : {});
}
const THEME = themeData();
const THEME_TEXT = canonicalThemeText(THEME);
const THEME_FIRST_ID = rid(700);
const THEME_LAST_ID = rid(701);

/* ---------------- check-size.mjs ---------------- */

/** dist（ほかのファイル otherBytes）と、プラグイン用（pluginBytes）・テーマ用（themeBytes）のファイル（null なら置かない） */
function makeDist(otherBytes: number[], pluginBytes: number | null, themeBytes: number | null): { distDir: string; themesPath: string } {
  const root = makeTemp('wp-theme-size-');
  const distDir = path.join(root, 'dist');
  otherBytes.forEach((size, i) => writeBytes(path.join(distDir, 'assets', `f${i}.js`), size));
  if (pluginBytes !== null) writeBytes(path.join(distDir, 'data', 'wordpress-plugins.json'), pluginBytes);
  const themesPath = path.join(distDir, 'data', 'wordpress-themes.json');
  if (themeBytes !== null) writeBytes(themesPath, themeBytes);
  return { distDir, themesPath };
}
const resultOf = (report: SizeReport, target: string): SizeResult | undefined => report.results.find((r) => r.target === target);

describe('T02 §4: check-size.mjs — テーマ用のファイルは 1 MiB（80% で警告）', () => {
  it('上限は 1 MiB（1 × 1024 × 1024 = 1,048,576 バイト）。プラグインの上限は変えない', () => {
    expect((SIZE_LIMITS as Record<string, number>).wordpressThemes).toBe(MiB);
    expect((SIZE_LIMITS as Record<string, number>).wordpressPlugins).toBe(8 * MiB);
    expect((SIZE_LIMITS as Record<string, number>).dist).toBe(3 * MiB);
  });

  // 1 MiB × 80% = 1,048,576 × 0.8 = 838,860.8 バイト → 838,860 は ok、838,861 で warn。
  // 1 MiB ちょうど（1,048,576）は上限を超えないので warn、1 バイト超（1,048,577）で fail
  it.each([
    [838_860, 'ok'],
    [838_861, 'warn'],
    [1_048_576, 'warn'],
    [1_048_577, 'fail'],
  ] as const)('%i バイトは %s', (bytes, level) => {
    const { distDir } = makeDist([1024], 1024, bytes);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(resultOf(report, 'wordpressThemes')).toMatchObject({ bytes, limit: MiB, level });
    expect(report.ok).toBe(level !== 'fail');
  });

  // ほか 1 MiB ＋ プラグイン用 2 MiB ＋ テーマ用 1 MiB = 4 MiB。両方を除けば dist は 1 MiB で ok（除かなければ 3 MiB を超えて fail）
  it('dist の 3 MiB の判定から、プラグイン用とテーマ用の両方のファイルを除くこと', () => {
    const { distDir } = makeDist([MiB], 2 * MiB, MiB);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(resultOf(report, 'dist')).toMatchObject({ bytes: MiB, level: 'ok' });
    expect(resultOf(report, 'wordpressThemes')).toMatchObject({ bytes: MiB, level: 'warn' });
    expect(report.ok).toBe(true);
  });

  // ほか 2 MiB ＋ テーマ用 1 MiB + 1。テーマ用を除いても dist は 2 MiB で ok、テーマ用は fail（dist に紛れて見逃さない）
  it('テーマ用のファイルは dist と別に判定し、上限を超えたら fail（dist は ok のまま）', () => {
    const { distDir } = makeDist([2 * MiB], null, MiB + 1);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(resultOf(report, 'dist')).toMatchObject({ bytes: 2 * MiB, level: 'ok' });
    expect(resultOf(report, 'wordpressThemes')).toMatchObject({ level: 'fail' });
    expect(report.ok).toBe(false);
  });

  it('除くのは data/wordpress-themes.json だけで、似た名前のファイルは dist に数えること（陰性）', () => {
    const { distDir } = makeDist([MiB], null, 1024);
    writeBytes(path.join(distDir, 'data', 'wordpress-themes.json.bak'), 2 * MiB + 1);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(resultOf(report, 'dist')).toMatchObject({ bytes: 3 * MiB + 1, level: 'fail' });
  });

  it('T02: テーマ用のファイルが無い dist では、テーマの判定をせず、失敗も警告もしないこと', () => {
    const { distDir } = makeDist([1024], 1024, null);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir }) as SizeReport;
    expect(resultOf(report, 'wordpressThemes')).toBeUndefined();
    expect(report.ok).toBe(true);
    expect(report.results.filter((r) => r.level !== 'ok')).toEqual([]);
  });

  it('wordpressThemesPath で別のファイルを指定できること', () => {
    const { distDir } = makeDist([1024], null, null);
    const other = path.join(makeTemp('wp-theme-size-other-'), 'themes.json');
    writeBytes(other, MiB + 1);
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir, wordpressThemesPath: other }) as SizeReport;
    expect(resultOf(report, 'wordpressThemes')).toMatchObject({ bytes: MiB + 1, level: 'fail' });
  });

  function runCli(args: string[]): { status: number | null; output: string } {
    const r = spawnSync(process.execPath, [fs.realpathSync(CHECK_SIZE), ...args], { cwd: REPO_ROOT, encoding: 'utf-8' });
    return { status: r.status, output: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
  }

  it('CLI: 80% を超えたら終了コード 0 で ::warning、上限を超えたら終了コード 1 で ::error、--wp-themes で指定できること', () => {
    const warn = makeDist([1024], 1024, 838_861);
    const w = runCli(['--db', FIXTURE_DB, '--dist', warn.distDir]);
    expect(w.status, w.output).toBe(0);
    expect(w.output).toMatch(/::warning[^\n]*wordpressThemes/);
    const fail = makeDist([1024], 1024, MiB + 1);
    const f = runCli(['--db', FIXTURE_DB, '--dist', fail.distDir]);
    expect(f.status, f.output).toBe(1);
    expect(f.output).toMatch(/::error[^\n]*wordpressThemes/);
    const none = makeDist([1024], 1024, null);
    const other = path.join(makeTemp('wp-theme-size-cli-'), 'themes.json');
    writeBytes(other, MiB + 1);
    expect(runCli(['--db', FIXTURE_DB, '--dist', none.distDir, '--wp-themes', other]).status).toBe(1);
    expect(runCli(['--db', FIXTURE_DB, '--dist', none.distDir]).status).toBe(0);
  });
});

/* ---------------- check-db-chunks.mjs ---------------- */

interface ChunksModule {
  checkDbChunks: (options?: { distDir?: string; dbPath?: string; wpDataPath?: string; wpThemesDataPath?: string }) => CheckResult;
  extractWordPressDataMarkers: (data: unknown) => string[];
}
async function loadChunks(): Promise<ChunksModule> {
  const mod = (await import(/* @vite-ignore */ CHECK_CHUNKS)) as Partial<ChunksModule>;
  expect(typeof mod.checkDbChunks).toBe('function');
  expect(typeof mod.extractWordPressDataMarkers).toBe('function');
  return mod as ChunksModule;
}

/** 合格する形の偽の dist（tests/wordpress-plugins-ci.test.ts と同じ作り）に、テーマ用のデータを足したもの */
function makeChunksDist(files: Record<string, string | null> = {}): { distDir: string; dbPath: string } {
  const root = makeTemp('wp-theme-chunks-');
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
      'import{D as d}from"../assets/db-c.js";import{s as x}from"../assets/shared-b.js";x(d);fetch(chrome.runtime.getURL("data/wordpress-plugins.json"));fetch(chrome.runtime.getURL("data/wordpress-themes.json"));\n',
    'data/wordpress-plugins.json': fs.readFileSync(WP_FIXTURE, 'utf-8'),
    'data/wordpress-themes.json': THEME_TEXT,
  };
  for (const [rel, content] of Object.entries({ ...defaults, ...files })) {
    if (content === null) continue;
    const abs = path.join(distDir, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
  }
  return { distDir, dbPath };
}

describe('T02 §4: check-db-chunks.mjs — どの JS にもテーマのデータが入っていないこと', () => {
  it('extractWordPressDataMarkers は themes.json の形からも digest と記録の id を取ること', async () => {
    const { extractWordPressDataMarkers } = await loadChunks();
    const markers = extractWordPressDataMarkers(THEME);
    expect(markers).toContain(THEME.digest);
    expect(markers.some((m) => m === THEME_FIRST_ID || m === THEME_LAST_ID)).toBe(true);
  });

  it('テーマのデータが data/wordpress-themes.json にあり、JS に入っていなければ合格（service worker が URL の文字列を持つのはよい）', async () => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist();
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok, r.reason).toBe(true);
  });

  it.each([
    ['popup.html', 'assets/popup-a.js'],
    ['dashboard.html', 'assets/dashboard-d.js'],
  ])('%s からたどった JS にテーマのデータ（digest）があれば不合格で、理由に入口が出ること', async (entry, chunk) => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist({ [chunk]: `import{s as x}from"./shared-b.js";const w={digest:"${THEME.digest}"};x(w);\n` });
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain(entry);
  });

  it('service worker からたどった JS にテーマの記録の id だけがあっても不合格（import しない。実行時に読む）', async () => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist({
      'assets/wt-e.js': `const w=[["${THEME_FIRST_ID}","2026-10700"],["${THEME_LAST_ID}","2026-10701"]];export{w as W};\n`,
      'background/service-worker.js': 'import{D as d}from"../assets/db-c.js";import{W as w}from"../assets/wt-e.js";d;w;\n',
    });
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain('service-worker');
  });

  // v1.8.8 T03（§4「T02 では飛ばす」→ T03 で必須）: T02 の「飛ばして合格」から「不合格」に切り替えた。設計メモ T03「期待値を変えた既存テスト」
  it('T03: dist/data/wordpress-themes.json が無ければ不合格で、理由にファイル名が出ること（プラグインの検査は今までどおり）', async () => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist({ 'data/wordpress-themes.json': null });
    const r = checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath });
    expect(r.ok).toBe(false);
    expect(r.reason).toContain('wordpress-themes.json');
    const noPlugins = makeChunksDist({ 'data/wordpress-themes.json': null, 'data/wordpress-plugins.json': null });
    expect(checkDbChunks({ distDir: noPlugins.distDir, dbPath: noPlugins.dbPath }).ok).toBe(false);
    // 陽性の対照: 両方あれば合格
    expect(checkDbChunks({ distDir: makeChunksDist().distDir, dbPath: d.dbPath }).ok).toBe(true);
  });

  it('T03: CLI でも、dist/data/wordpress-themes.json が無ければ 0 以外', () => {
    const d = makeChunksDist({ 'data/wordpress-themes.json': null });
    const r = spawnSync(process.execPath, [fs.realpathSync(CHECK_CHUNKS), '--dist', d.distDir, '--db', d.dbPath], { cwd: REPO_ROOT, encoding: 'utf-8' });
    expect(r.status).not.toBe(0);
    expect(r.status).not.toBeNull();
  });

  it('dist/data/wordpress-themes.json が JSON として読めなければ不合格', async () => {
    const { checkDbChunks } = await loadChunks();
    const d = makeChunksDist({ 'data/wordpress-themes.json': '{' });
    expect(checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath }).ok).toBe(false);
  });

  it('wpThemesDataPath で別のファイルを指定でき、そのデータの印で探すこと', async () => {
    const { checkDbChunks } = await loadChunks();
    const otherData = mkThemeData({ 'other-theme': [tuple(800)] });
    const other = path.join(makeTemp('wp-theme-chunks-other-'), 'themes.json');
    fs.writeFileSync(other, canonicalThemeText(otherData));
    const d = makeChunksDist({ 'assets/popup-a.js': `import{s as x}from"./shared-b.js";x("${otherData.digest}");\n` });
    expect(checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath }).ok).toBe(true);
    expect(checkDbChunks({ distDir: d.distDir, dbPath: d.dbPath, wpThemesDataPath: other }).ok).toBe(false);
  });

  it('CLI: 合格なら 0、テーマのデータが JS にあれば 0 以外。--wp-themes で指定できること', () => {
    const run = (args: string[]) => spawnSync(process.execPath, [fs.realpathSync(CHECK_CHUNKS), ...args], { cwd: REPO_ROOT, encoding: 'utf-8' });
    const good = makeChunksDist();
    const g = run(['--dist', good.distDir, '--db', good.dbPath]);
    expect(g.status, `${g.stdout}\n${g.stderr}`).toBe(0);
    const bad = makeChunksDist({ 'assets/popup-a.js': `import{s as x}from"./shared-b.js";x("${THEME.digest}");\n` });
    const b = run(['--dist', bad.distDir, '--db', bad.dbPath]);
    expect(b.status).not.toBe(0);
    expect(b.status).not.toBeNull();
    const otherData = mkThemeData({ 'other-theme': [tuple(801)] });
    const other = path.join(makeTemp('wp-theme-chunks-cli-'), 'themes.json');
    fs.writeFileSync(other, canonicalThemeText(otherData));
    const viaArg = makeChunksDist({ 'assets/popup-a.js': `import{s as x}from"./shared-b.js";x("${otherData.digest}");\n` });
    expect(run(['--dist', viaArg.distDir, '--db', viaArg.dbPath, '--wp-themes', other]).status).not.toBe(0);
  });
});

/* ---------------- check-data-sources.mjs ---------------- */

type NoticeEntry = { notice: string; license: string; licenseUrl: string };
type Displayed = { defiant: NoticeEntry; mitre: NoticeEntry };
interface SourcesInput {
  db: unknown;
  noticesText: string | null;
  wordpressData?: unknown;
  displayedWordPressNotice?: unknown;
  wordpressThemesData?: unknown;
}
async function loadSources(): Promise<(i: SourcesInput) => { ok: boolean; issues: string[]; warnings: string[] }> {
  const mod = (await import(/* @vite-ignore */ CHECK_SOURCES)) as { checkDataSources: (i: SourcesInput) => { ok: boolean; issues: string[]; warnings: string[] } };
  return mod.checkDataSources;
}
const pluginFixture = (): { notice: WpNotice } & Record<string, unknown> => JSON.parse(fs.readFileSync(WP_FIXTURE, 'utf-8'));
const displayedFrom = (n: WpNotice): Displayed => ({ defiant: { ...n.defiant }, mitre: { ...n.mitre } });
const SYNTH_DB = { sources: [{ name: 'Example Synthetic Feed', url: 'https://feed.example.test/', license: 'CC0-1.0' }] };
function noticesFor(n: WpNotice): string {
  const lines = ['# Third-party notices (synthetic)', '- Example Synthetic Feed (https://feed.example.test/)'];
  for (const v of [n.defiant.notice, n.defiant.license, n.defiant.licenseUrl, n.mitre.notice, n.mitre.license, n.mitre.licenseUrl]) lines.push(`> ${v}`);
  return lines.join('\n') + '\n';
}
const DB_FILE_NAME = ['advisory-db', 'json'].join('.');
const NOTICE_JSON_REL = 'src/shared/wordpress-data-notice.json';

describe('T02 §4: check-data-sources.mjs — テーマのデータの notice も照らし合わせる', () => {
  it('陽性: テーマのデータの notice が NOTICES と画面の文に一致すれば合格', async () => {
    const check = await loadSources();
    const p = pluginFixture();
    const r = check({ db: SYNTH_DB, noticesText: noticesFor(p.notice), wordpressData: p, displayedWordPressNotice: displayedFrom(p.notice), wordpressThemesData: themeData(p.notice) });
    expect(r.issues).toEqual([]);
    expect(r.ok).toBe(true);
  });

  it('陰性: テーマのデータの Defiant の許諾文が NOTICES・画面の文と違えば不合格で、テーマのデータの問題と分かること', async () => {
    const check = await loadSources();
    const p = pluginFixture();
    const changed: WpNotice = { ...p.notice, defiant: { ...p.notice.defiant, license: `${p.notice.defiant.license} (changed)` } };
    const r = check({ db: SYNTH_DB, noticesText: noticesFor(p.notice), wordpressData: p, displayedWordPressNotice: displayedFrom(p.notice), wordpressThemesData: themeData(changed) });
    expect(r.ok).toBe(false);
    expect(r.issues.join('\n')).toMatch(/テーマ|themes/);
    expect(r.issues.join('\n')).toMatch(/Defiant/);
  });

  it('陰性: テーマのデータに notice が無ければ不合格', async () => {
    const check = await loadSources();
    const p = pluginFixture();
    const r = check({ db: SYNTH_DB, noticesText: noticesFor(p.notice), wordpressData: p, displayedWordPressNotice: displayedFrom(p.notice), wordpressThemesData: { ...themeData(p.notice), notice: undefined } });
    expect(r.ok).toBe(false);
  });

  it('wordpressThemesData を渡さなければ、今までどおりテーマの照合をしないこと', async () => {
    const check = await loadSources();
    const p = pluginFixture();
    const r = check({ db: SYNTH_DB, noticesText: noticesFor(p.notice), wordpressData: p, displayedWordPressNotice: displayedFrom(p.notice) });
    expect(r.ok).toBe(true);
    expect(r.issues.join('\n')).not.toMatch(/テーマ|themes/);
  });

  /** 引数なしの実行で読むリポジトリの配置（スクリプトを一時フォルダに写す） */
  function makeRepoLayout(themes: string | null): { dir: string; script: string } {
    const dir = makeTemp('wp-theme-sources-repo-');
    const p = pluginFixture();
    const put = (rel: string, content: string) => {
      const abs = path.join(dir, ...rel.split('/'));
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content);
    };
    put('scripts/ci/check-data-sources.mjs', fs.readFileSync(CHECK_SOURCES, 'utf-8'));
    put(`src/detection/${DB_FILE_NAME}`, JSON.stringify(SYNTH_DB));
    put('THIRD_PARTY_NOTICES.md', noticesFor(p.notice));
    put('data/advisories/wordpress/plugins.json', JSON.stringify(p));
    put(NOTICE_JSON_REL, JSON.stringify(displayedFrom(p.notice)));
    if (themes !== null) put('data/advisories/wordpress/themes.json', themes);
    return { dir, script: fs.realpathSync(path.join(dir, 'scripts', 'ci', 'check-data-sources.mjs')) };
  }
  const runIn = (dir: string, script: string) => spawnSync(process.execPath, [script], { cwd: dir, encoding: 'utf-8' });

  it('引数なし: themes.json の notice が一致すれば 0', () => {
    const { dir, script } = makeRepoLayout(canonicalThemeText(themeData(pluginFixture().notice)));
    const r = runIn(dir, script);
    expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
  });

  it('陰性: 引数なしで、themes.json の MITRE の著作権表示が違えば 0 以外', () => {
    const n = pluginFixture().notice;
    const { dir, script } = makeRepoLayout(canonicalThemeText(themeData({ ...n, mitre: { ...n.mitre, notice: `${n.mitre.notice} (changed)` } })));
    const r = runIn(dir, script);
    expect(r.status).not.toBe(0);
    expect(r.status).not.toBeNull();
  });

  // v1.8.8 T03（§4「T02 では飛ばす」→ T03 で必須）: T02 の「飛ばして 0」から「0 以外」に切り替えた
  it('T03: 引数なしで、themes.json が無ければ 0 以外で、出力に themes.json かテーマの語があること', () => {
    const { dir, script } = makeRepoLayout(null);
    const r = runIn(dir, script);
    expect(r.status, `${r.stdout}\n${r.stderr}`).not.toBe(0);
    expect(r.status).not.toBeNull();
    expect(`${r.stdout}\n${r.stderr}`).toMatch(/themes\.json|テーマ/);
  });
});

/* ---------------- vite.config.ts ---------------- */

const savedEnv: Record<string, string | undefined> = {};
function setEnv(name: string, value: string | undefined): void {
  if (!(name in savedEnv)) savedEnv[name] = process.env[name];
  if (value === undefined) delete process.env[name];
  else process.env[name] = value;
}
afterAll(() => {
  for (const [k, v] of Object.entries(savedEnv)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
});

describe('T02 §4: ビルドで dist/data/wordpress-themes.json に写す', () => {
  let outDir = '';
  let themesSrc = '';
  beforeAll(async () => {
    themesSrc = path.join(makeTemp('wp-theme-build-src-'), 'themes.json');
    fs.writeFileSync(themesSrc, THEME_TEXT);
    setEnv(PLUGINS_ENV, WP_FIXTURE);
    setEnv(THEMES_ENV, themesSrc);
    outDir = path.join(makeTemp('wp-theme-build-'), 'dist');
    await build({ configFile: path.join(REPO_ROOT, 'vite.config.ts'), root: REPO_ROOT, logLevel: 'silent', build: { outDir, emptyOutDir: true } });
  }, 300_000);

  it(`環境変数 ${THEMES_ENV} で指定したデータが、そのままのバイト列で dist/data/wordpress-themes.json にできること（プラグインのデータも今までどおり）`, () => {
    const out = path.join(outDir, 'data', 'wordpress-themes.json');
    expect(fs.existsSync(out), 'dist/data/wordpress-themes.json がありません').toBe(true);
    expect(fs.readFileSync(out).equals(fs.readFileSync(themesSrc))).toBe(true);
    expect(fs.readFileSync(path.join(outDir, 'data', 'wordpress-plugins.json')).equals(fs.readFileSync(WP_FIXTURE))).toBe(true);
  });

  it('ビルドの出力が check-db-chunks に合格すること（どの JS にもテーマのデータが入っていない）', async () => {
    const { checkDbChunks } = await loadChunks();
    const r = checkDbChunks({ distDir: outDir });
    expect(r.ok, r.reason).toBe(true);
    for (const f of walk(outDir).filter((x) => x.endsWith('.js'))) {
      expect(fs.readFileSync(f, 'utf-8').includes(THEME.digest), f).toBe(false);
    }
  });

  it('大きさの判定で、テーマ用のファイルが dist から除かれ、別に判定されること', () => {
    const report = checkSizes({ advisoryDbPath: FIXTURE_DB, distDir: outDir }) as SizeReport;
    const themeBytes = fs.statSync(themesSrc).size;
    expect(resultOf(report, 'wordpressThemes')).toMatchObject({ bytes: themeBytes, level: 'ok' });
    const total = walk(outDir).reduce((n, f) => n + fs.statSync(f).size, 0);
    expect(resultOf(report, 'dist')?.bytes).toBe(total - themeBytes - fs.statSync(WP_FIXTURE).size);
  });

  // v1.8.8 T03（§4・設計メモ T02「T03 で失敗にする」）: T02 の「警告を出して続ける」から「ビルドを失敗させる」に切り替えた。
  // プラグインのデータと同じ扱い（tests/wordpress-plugins-ci.test.ts「元のデータが無ければビルドが失敗すること」）。設計メモ T03「期待値を変えた既存テスト」
  it('T03: 元のテーマのデータが無ければ、ビルドが失敗し、エラーの文に themes.json・テーマ・WORDPRESS_THEMES_DATA のどれかがあること', async () => {
    setEnv(THEMES_ENV, path.join(makeTemp('wp-theme-build-missing-'), 'no-such-themes.json'));
    const out2 = path.join(makeTemp('wp-theme-build-nodata-'), 'dist');
    let caught: unknown = null;
    const consoleWarn = vi.spyOn(console, 'warn').mockImplementation(() => {});
    try {
      await build({ configFile: path.join(REPO_ROOT, 'vite.config.ts'), root: REPO_ROOT, logLevel: 'silent', build: { outDir: out2, emptyOutDir: true } });
    } catch (e) {
      caught = e;
    } finally {
      consoleWarn.mockRestore();
      setEnv(THEMES_ENV, themesSrc);
    }
    expect(caught, 'テーマのデータが無いのにビルドが成功しました').not.toBeNull();
    const message = caught instanceof Error ? caught.message : String(caught);
    expect(message).toMatch(/themes\.json|テーマ|WORDPRESS_THEMES_DATA/);
    expect(fs.existsSync(path.join(out2, 'data', 'wordpress-themes.json'))).toBe(false);
  }, 300_000);
});

/** permissions: の各ブロックの中身（キー: 値 の行。1 行で書いたときはその値） */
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
      block.push(l.replace(/\s#\s.*$/, '').trim());
    }
    out.push(block);
  });
  return out;
}

function walk(dir: string): string[] {
  const out: string[] = [];
  for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, e.name);
    if (e.isDirectory()) out.push(...walk(p));
    else out.push(p);
  }
  return out;
}

/* ---------------- ci.yml ---------------- */

describe('T02 §4: ci.yml — 同じ検査をテーマにも', () => {
  const lines = fs
    .readFileSync(CI_YML, 'utf-8')
    .split(/\r?\n/)
    .filter((l) => !/^\s*#/.test(l));

  it('wordpress-plugins.mjs --check は既定の出力先（plugins.json と themes.json）で実行し、--output で片方に絞らないこと', () => {
    const checkLines = lines.filter((l) => /wordpress-plugins\.mjs\s+--check\b/.test(l));
    expect(checkLines.length).toBeGreaterThan(0);
    for (const l of checkLines) {
      expect(l).not.toMatch(/--output\b/);
      expect(l).not.toMatch(/\|\|\s*(?:true|:|exit\s+0)\b/);
    }
  });

  it('check-size・check-db-chunks・check-data-sources は、テーマの検査を外す指定なしで実行すること', () => {
    for (const name of ['check-size.mjs', 'check-db-chunks.mjs', 'check-data-sources.mjs']) {
      const l = lines.filter((x) => x.includes(`scripts/ci/${name}`));
      expect(l.length, name).toBeGreaterThan(0);
      for (const x of l) expect(x, name).not.toMatch(/--no-themes|--skip-themes|\|\|\s*(?:true|:|exit\s+0)\b/);
    }
  });

  it('権限（permissions）は読み取りだけのまま', () => {
    // permissions: の下のすべてのスコープを見る（contents 以外の write の追加も見逃さない。テストレビューの指摘 3）
    const blocks = permissionBlocks(lines);
    expect(blocks).toEqual([['contents: read']]);
    for (const b of blocks) expect(b.join('\n')).not.toMatch(/write|write-all/);
  });
});

/* ---------------- 出典（data-sources.ts・THIRD_PARTY_NOTICES.md） ---------------- */

describe('T02 §4: 出典の表示にテーマのデータを書く', () => {
  it('WORDPRESS_DATA_SOURCES の Wordfence の同梱内容と加工の説明に、テーマ（data/wordpress-themes.json）があること。プラグインも残すこと', () => {
    const wf = WORDPRESS_DATA_SOURCES.find((s) => s.id === 'wordfence');
    expect(wf).toBeDefined();
    expect(wf?.contents).toMatch(/テーマ/);
    expect(wf?.contents).toContain('data/wordpress-themes.json');
    expect(wf?.contents).toContain('data/wordpress-plugins.json');
    expect(wf?.modification).toMatch(/テーマ/);
    expect(wf?.modification).toMatch(/プラグイン/);
  });

  it('THIRD_PARTY_NOTICES.md の Wordfence の節に、テーマのデータの置き場所（themes.json・data/wordpress-themes.json）があること', () => {
    const md = fs.readFileSync(path.join(REPO_ROOT, 'THIRD_PARTY_NOTICES.md'), 'utf-8');
    const lines = md.split(/\r?\n/);
    const start = lines.findIndex((l) => /^#{2,4}\s.*Wordfence Intelligence/.test(l));
    expect(start).toBeGreaterThanOrEqual(0);
    const level = (lines[start].match(/^#+/) as RegExpMatchArray)[0].length;
    let end = lines.length;
    for (let i = start + 1; i < lines.length; i++) {
      const m = lines[i].match(/^(#+)\s/);
      if (m && m[1].length <= level) {
        end = i;
        break;
      }
    }
    const section = lines.slice(start, end).join('\n');
    expect(section).toContain('data/advisories/wordpress/themes.json');
    expect(section).toContain('data/wordpress-themes.json');
    expect(section).toMatch(/テーマ/);
  });
});
