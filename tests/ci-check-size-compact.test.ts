/**
 * v1.8.3 T05 F2: サイズの上限を、空白を除いた DB の大きさで判定する（§4.3・H9）
 *
 * - DB の大きさは、DB を JSON.parse してから JSON.stringify（空白なし）にした出力の UTF-8 のバイト数で数える
 * - 上限の値は今のまま（DB 2 MiB、distro 節 800 KiB、dist 3 MiB）。WARN の割合も今の WARN_RATIO
 * - 境界は今の classifySize のまま（上限ちょうどは「超えた」ではない＝失敗にしない）
 * - 整形済みファイルの大きさは記録だけ（checkSizes の結果の fileBytes と、コマンドの出力）。判定には使わない
 * - DB 更新の PR の本文に出す、前回（origin/main）との差の表（renderSizeDiffMarkdown、CLI の --base-db・--md）
 * 大きさの確認は一時ディレクトリ（os.tmpdir）の合成ファイルで行い、同梱 DB の大きさには依存しない。
 */
import { afterEach, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';
// @ts-expect-error scripts/ci/check-size.mjs は型定義を持たない .mjs モジュール
import * as checkSizeModule from '../scripts/ci/check-size.mjs';

interface SizeResult {
  target: string;
  path: string;
  bytes: number | null;
  fileBytes?: number | null;
  limit: number;
  level: 'ok' | 'warn' | 'fail';
}
interface SizeReport {
  ok: boolean;
  results: SizeResult[];
}
interface DbMeasure {
  fileBytes: number;
  compactBytes: number;
  distroBytes: number | null;
}
interface SizeComparison {
  current: number;
  previous: number | null;
  delta: number | null;
  direction: 'increase' | 'decrease' | 'same' | 'unknown';
}

const mod = checkSizeModule as {
  checkSizes: (o: { advisoryDbPath?: string; distDir?: string }) => SizeReport;
  SIZE_LIMITS: { advisoryDb: number; distro: number; dist: number };
  WARN_RATIO: number;
  measureDbText?: (text: string) => DbMeasure;
  compareSize?: (current: number, previous: number | null) => SizeComparison;
  renderSizeDiffMarkdown?: (current: DbMeasure | null, previous: DbMeasure | null) => string;
};

const MiB = 1024 * 1024;
const KiB = 1024;
const SCRIPT = path.join(REPO_ROOT, 'scripts', 'ci', 'check-size.mjs');
const tempDirs: string[] = [];

afterEach(() => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) fs.rmSync(dir, { recursive: true, force: true });
  }
});

function makeTemp(): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'check-size-compact-')));
  tempDirs.push(dir);
  return dir;
}

const compactBytesOf = (v: unknown): number => Buffer.byteLength(JSON.stringify(v));

/** 空白なしの大きさがちょうど compactBytes になる合成の DB。distroBytes を渡すと distro 節もその大きさにする */
function makeDb(compactBytes: number, distroBytes?: number): Record<string, unknown> {
  const db: Record<string, unknown> = { libraries: {}, filler: '' };
  if (distroBytes !== undefined) {
    const base = { releases: [], map: [], filler: '' };
    const distro = { ...base, filler: 'y'.repeat(distroBytes - compactBytesOf(base)) };
    expect(compactBytesOf(distro)).toBe(distroBytes);
    db.distro = distro;
  }
  db.filler = 'x'.repeat(compactBytes - compactBytesOf(db));
  expect(compactBytesOf(db)).toBe(compactBytes);
  return db;
}

/** DB を整形して（既定は 2 字下げ。リポジトリの advisory-db.json と同じ形）書き、小さな dist を作る */
function writeTree(db: unknown, indent = 2): { dbPath: string; distDir: string; root: string } {
  const root = makeTemp();
  const dbPath = path.join(root, 'db.json');
  fs.writeFileSync(dbPath, `${JSON.stringify(db, null, indent)}\n`);
  const distDir = path.join(root, 'dist');
  fs.mkdirSync(distDir, { recursive: true });
  fs.writeFileSync(path.join(distDir, 'a.js'), 'x'.repeat(1024));
  return { dbPath, distDir, root };
}

const resultOf = (report: SizeReport, target: string): SizeResult => {
  const r = report.results.find((x) => x.target === target);
  if (!r) throw new Error(`${target} の結果がありません`);
  return r;
};

function runCli(args: string[]): { status: number | null; output: string } {
  const r = spawnSync(process.execPath, [SCRIPT, ...args], { cwd: REPO_ROOT, encoding: 'utf-8' });
  return { status: r.status, output: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
}

function requireFn<K extends 'measureDbText' | 'compareSize' | 'renderSizeDiffMarkdown'>(name: K): NonNullable<(typeof mod)[K]> {
  const fn = mod[name];
  expect(typeof fn, `check-size.mjs が ${name} を export していません`).toBe('function');
  return fn as NonNullable<(typeof mod)[K]>;
}

/** 表の中で label を含む行（Markdown の表の行） */
function rowOf(md: string, label: string): string {
  const row = md.split(/\r?\n/).find((l) => l.includes(label) && l.trim().startsWith('|'));
  expect(row, `「${label}」の行がありません:\n${md}`).toBeDefined();
  return row ?? '';
}

describe('T05: 上限の値は今のまま（H9）', () => {
  it('DB 2 MiB・distro 節 800 KiB・dist 3 MiB、警告は 80%', () => {
    expect(mod.SIZE_LIMITS.advisoryDb).toBe(2 * MiB);
    expect(mod.SIZE_LIMITS.distro).toBe(800 * KiB);
    expect(mod.SIZE_LIMITS.dist).toBe(3 * MiB);
    expect(mod.WARN_RATIO).toBe(0.8);
  });
});

describe('T05: measureDbText（空白なしの大きさ）', () => {
  it('整形済みの大きさ（fileBytes）と、空白なしの大きさ（compactBytes）を分けて返すこと', () => {
    const measure = requireFn('measureDbText');
    const db = makeDb(4000, 1000);
    const text = `${JSON.stringify(db, null, 2)}\n`;
    const m = measure(text);
    expect(m.fileBytes).toBe(Buffer.byteLength(text));
    expect(m.compactBytes).toBe(4000);
    expect(m.distroBytes).toBe(1000);
    expect(m.fileBytes).toBeGreaterThan(m.compactBytes);
  });

  it('文字数ではなく UTF-8 のバイト数で数えること（日本語の文字は 3 バイト）', () => {
    const measure = requireFn('measureDbText');
    const db = { note: 'あいう' };
    const m = measure(JSON.stringify(db, null, 2));
    expect(m.compactBytes).toBe(Buffer.byteLength('{"note":"あいう"}'));
    expect(m.compactBytes).toBeGreaterThan('{"note":"あいう"}'.length);
  });

  it('distro 節の無い DB では distroBytes が null であること', () => {
    const measure = requireFn('measureDbText');
    expect(measure(JSON.stringify({ libraries: {} })).distroBytes).toBeNull();
  });

  it('JSON として読めない文字列では例外を投げること（大きさを推測しない）', () => {
    const measure = requireFn('measureDbText');
    expect(() => measure('{ not json')).toThrow();
  });
});

describe('T05: checkSizes は空白なしの大きさで判定する（陽性）', () => {
  it('空白なしの大きさが上限を超えたら fail（全体も失敗）', () => {
    const { dbPath, distDir } = writeTree(makeDb(2 * MiB + 1));
    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    expect(resultOf(report, 'advisoryDb')).toMatchObject({ bytes: 2 * MiB + 1, limit: 2 * MiB, level: 'fail' });
    expect(report.ok).toBe(false);
  });

  it('空白なしの大きさが WARN の割合を超え、上限以下なら warn（全体は ok）', () => {
    const bytes = Math.floor(2 * MiB * 0.8) + 1;
    const { dbPath, distDir } = writeTree(makeDb(bytes));
    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    expect(resultOf(report, 'advisoryDb')).toMatchObject({ bytes, level: 'warn' });
    expect(report.ok).toBe(true);
  });

  it('整形済みの大きさ（ファイルの大きさ）が結果の fileBytes に記録されること', () => {
    const { dbPath, distDir } = writeTree(makeDb(10 * KiB));
    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    const r = resultOf(report, 'advisoryDb');
    expect(r.fileBytes).toBe(fs.statSync(dbPath).size);
    expect(r.bytes).toBe(10 * KiB);
    expect(r.fileBytes).toBeGreaterThan(r.bytes as number);
  });

  it('distro 節も空白なしで判定すること（今と同じ数え方。整形済みの DB から読んでも同じ値）', () => {
    const { dbPath, distDir } = writeTree(makeDb(900 * KiB, 800 * KiB + 1));
    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    expect(resultOf(report, 'distro')).toMatchObject({ bytes: 800 * KiB + 1, limit: 800 * KiB, level: 'fail' });
    expect(resultOf(report, 'advisoryDb').level).toBe('warn');
    expect(report.ok).toBe(false);
  });

  it('複数の対象が同時に引っかかる: DB は fail、distro 節は warn を、それぞれの結果に出すこと', () => {
    const distroBytes = Math.floor(800 * KiB * 0.8) + 1;
    const { dbPath, distDir } = writeTree(makeDb(2 * MiB + 1, distroBytes));
    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    expect(resultOf(report, 'advisoryDb').level).toBe('fail');
    expect(resultOf(report, 'distro')).toMatchObject({ bytes: distroBytes, level: 'warn' });
    expect(resultOf(report, 'dist').level).toBe('ok');
    expect(report.ok).toBe(false);
  });

  it('DB が JSON として読めないときは、大きさを確かめられないので fail にすること', () => {
    const root = makeTemp();
    const dbPath = path.join(root, 'db.json');
    fs.writeFileSync(dbPath, '{ not json');
    const distDir = path.join(root, 'dist');
    fs.mkdirSync(distDir);
    fs.writeFileSync(path.join(distDir, 'a.js'), 'x');
    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    expect(resultOf(report, 'advisoryDb').level).toBe('fail');
    expect(report.ok).toBe(false);
  });
});

describe('T05: checkSizes は整形済みの大きさで判定しない（陰性）', () => {
  it('整形済みだけが上限を超え、空白なしは上限内 → fail にしない（警告もしない）', () => {
    // 深い字下げで空白を大きくする: 整形済みは 2 MiB を超え、空白なしは WARN の割合より小さい
    const db = { libraries: {}, pad: { values: new Array(150_000).fill(0) } };
    const { dbPath, distDir } = writeTree(db, 8);
    const fileBytes = fs.statSync(dbPath).size;
    const compact = compactBytesOf(db);
    expect(fileBytes).toBeGreaterThan(2 * MiB);
    expect(compact).toBeLessThanOrEqual(2 * MiB * 0.8);

    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    const r = resultOf(report, 'advisoryDb');
    expect(r.level).toBe('ok');
    expect(r.bytes).toBe(compact);
    expect(r.fileBytes).toBe(fileBytes);
    expect(report.ok).toBe(true);
  });

  it('整形済みだけが WARN の割合を超え、空白なしはそれ以下 → ok（warn にしない）', () => {
    const bytes = Math.floor(2 * MiB * 0.8);
    const { dbPath, distDir } = writeTree(makeDb(bytes), 2);
    // 整形で足される空白（字下げと改行）で、ファイルは WARN の割合を超える
    expect(fs.statSync(dbPath).size).toBeGreaterThan(2 * MiB * 0.8);
    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    expect(resultOf(report, 'advisoryDb')).toMatchObject({ bytes, level: 'ok' });
  });

  it('空白なしの大きさが上限ちょうどなら失敗にしない（今の classifySize の境界: ちょうどは warn）', () => {
    const { dbPath, distDir } = writeTree(makeDb(2 * MiB));
    expect(fs.statSync(dbPath).size).toBeGreaterThan(2 * MiB);
    const report = mod.checkSizes({ advisoryDbPath: dbPath, distDir });
    const r = resultOf(report, 'advisoryDb');
    expect(r.bytes).toBe(2 * MiB);
    expect(r.level).not.toBe('fail');
    expect(r.level).toBe('warn');
    expect(report.ok).toBe(true);
  });
});

describe('T05: check-size.mjs のコマンド（空白なし）', () => {
  it('整形済みだけが上限を超える DB: 終了コード 0 で、::error を出さない（陰性）', () => {
    const db = { libraries: {}, pad: { values: new Array(150_000).fill(0) } };
    const { dbPath, distDir } = writeTree(db, 8);
    expect(fs.statSync(dbPath).size).toBeGreaterThan(2 * MiB);
    const r = runCli(['--db', dbPath, '--dist', distDir]);
    expect(r.status, r.output).toBe(0);
    expect(r.output).not.toContain('::error');
    expect(r.output).not.toContain('::warning');
  });

  it('空白なしが上限を超える DB: 終了コード 1 で、::error を出す', () => {
    const { dbPath, distDir } = writeTree(makeDb(2 * MiB + 1));
    const r = runCli(['--db', dbPath, '--dist', distDir]);
    expect(r.status, r.output).toBe(1);
    expect(r.output).toMatch(/::error[^\n]*advisoryDb/);
  });

  it('出力に、空白なしの大きさと整形済みの大きさの両方の値が出ること（整形済みは記録）', () => {
    const { dbPath, distDir } = writeTree(makeDb(12345));
    const fileBytes = fs.statSync(dbPath).size;
    const r = runCli(['--db', dbPath, '--dist', distDir]);
    expect(r.status, r.output).toBe(0);
    const line = r.output.split('\n').find((l) => l.includes('advisoryDb')) ?? '';
    expect(line).toContain('12345');
    expect(line).toContain(String(fileBytes));
  });
});

describe('T05: compareSize（前回との差）', () => {
  it('前回より大きい: increase で、差は正の数', () => {
    const compare = requireFn('compareSize');
    expect(compare(1500, 1000)).toEqual({ current: 1500, previous: 1000, delta: 500, direction: 'increase' });
  });

  it('前回より小さい: decrease で、差は負の数', () => {
    const compare = requireFn('compareSize');
    expect(compare(1000, 1500)).toEqual({ current: 1000, previous: 1500, delta: -500, direction: 'decrease' });
  });

  it('前回と同じ: same で、差は 0', () => {
    const compare = requireFn('compareSize');
    expect(compare(1000, 1000)).toEqual({ current: 1000, previous: 1000, delta: 0, direction: 'same' });
  });

  it('前回が分からない（null）: unknown で、差は null（「同じ」と断定しない）', () => {
    const compare = requireFn('compareSize');
    expect(compare(1000, null)).toEqual({ current: 1000, previous: null, delta: null, direction: 'unknown' });
  });
});

describe('T05: renderSizeDiffMarkdown（PR の本文に出す差の表）', () => {
  const m = (compactBytes: number, distroBytes: number | null = null, fileBytes = compactBytes * 2): DbMeasure => ({
    fileBytes,
    compactBytes,
    distroBytes,
  });

  it('前回より大きい: DB 全体の行に今回・前回の値と「+差 bytes」が出ること', () => {
    const render = requireFn('renderSizeDiffMarkdown');
    const row = rowOf(render(m(700_000), m(650_000)), 'DB 全体');
    expect(row).toContain('700000 bytes');
    expect(row).toContain('650000 bytes');
    expect(row).toContain('+50000 bytes');
  });

  it('前回より小さい: 「-差 bytes」が出て、「+」は出ないこと', () => {
    const render = requireFn('renderSizeDiffMarkdown');
    const row = rowOf(render(m(650_000), m(700_000)), 'DB 全体');
    expect(row).toContain('-50000 bytes');
    expect(row).not.toContain('+');
  });

  it('前回と同じ: 「±0 bytes」が出ること', () => {
    const render = requireFn('renderSizeDiffMarkdown');
    const row = rowOf(render(m(650_000), m(650_000)), 'DB 全体');
    expect(row).toContain('±0 bytes');
    expect(row).not.toContain('+');
    expect(row).not.toMatch(/-\d/);
  });

  it('差は空白なしの大きさで比べ、整形済みの大きさの違いには左右されないこと', () => {
    const render = requireFn('renderSizeDiffMarkdown');
    const row = rowOf(render(m(650_000, null, 1_000_000), m(650_000, null, 1_200_000)), 'DB 全体');
    expect(row).toContain('±0 bytes');
  });

  it('前回が分からない: 前回と差を「不明」にし、「±0」と書かないこと（断定しない）', () => {
    const render = requireFn('renderSizeDiffMarkdown');
    const row = rowOf(render(m(650_000), null), 'DB 全体');
    expect(row).toContain('650000 bytes');
    expect(row).toContain('不明');
    expect(row).not.toContain('±0');
    expect(row).not.toContain('+');
  });

  it('複数の行: DB 全体は増え、distro 節は減ったとき、それぞれの行に正しい向きの差が出ること', () => {
    const render = requireFn('renderSizeDiffMarkdown');
    const md = render(m(700_000, 280_000), m(690_000, 290_000));
    const dbRow = rowOf(md, 'DB 全体');
    const distroRow = rowOf(md, 'distro 節');
    expect(dbRow).toContain('+10000 bytes');
    expect(distroRow).toContain('280000 bytes');
    expect(distroRow).toContain('290000 bytes');
    expect(distroRow).toContain('-10000 bytes');
    expect(distroRow).not.toContain('+');
  });

  it('今回は distro 節があり、前回は無い: distro 節の前回と差は「不明」', () => {
    const render = requireFn('renderSizeDiffMarkdown');
    const distroRow = rowOf(render(m(700_000, 280_000), m(600_000, null)), 'distro 節');
    expect(distroRow).toContain('280000 bytes');
    expect(distroRow).toContain('不明');
    expect(distroRow).not.toContain('±0');
  });

  it('今回の DB に distro 節が無いときは distro 節の行を出さないこと', () => {
    const render = requireFn('renderSizeDiffMarkdown');
    const md = render(m(700_000), m(700_000));
    expect(md.split(/\r?\n/).some((l) => l.includes('distro 節') && l.trim().startsWith('|'))).toBe(false);
  });
});

describe('T05: check-size.mjs の --base-db と --md（DB 更新の PR の本文用）', () => {
  it('--base-db の DB（前回。整形済み）と比べた差の表を --md のファイルに書くこと', () => {
    const { dbPath, distDir, root } = writeTree(makeDb(20_000, 5_000));
    const basePath = path.join(root, 'base.json');
    fs.writeFileSync(basePath, `${JSON.stringify(makeDb(18_000, 6_000), null, 2)}\n`);
    const mdPath = path.join(root, 'size.md');
    const r = runCli(['--db', dbPath, '--dist', distDir, '--base-db', basePath, '--md', mdPath]);
    expect(r.status, r.output).toBe(0);
    expect(fs.existsSync(mdPath), r.output).toBe(true);
    const md = fs.readFileSync(mdPath, 'utf-8');
    expect(rowOf(md, 'DB 全体')).toContain('+2000 bytes');
    expect(rowOf(md, 'distro 節')).toContain('-1000 bytes');
  });

  it('前回と中身が同じで整形だけが違う DB: 差は ±0（空白なしで比べる）', () => {
    const db = makeDb(20_000);
    const { dbPath, distDir, root } = writeTree(db, 2);
    const basePath = path.join(root, 'base.json');
    fs.writeFileSync(basePath, JSON.stringify(db, null, 4));
    const mdPath = path.join(root, 'size.md');
    const r = runCli(['--db', dbPath, '--dist', distDir, '--base-db', basePath, '--md', mdPath]);
    expect(r.status, r.output).toBe(0);
    expect(rowOf(fs.readFileSync(mdPath, 'utf-8'), 'DB 全体')).toContain('±0 bytes');
  });

  it('--base-db のファイルが無い（前回の DB を取れなかった）: 終了コードは変えず、前回を「不明」と書くこと', () => {
    const { dbPath, distDir, root } = writeTree(makeDb(20_000));
    const mdPath = path.join(root, 'size.md');
    const r = runCli(['--db', dbPath, '--dist', distDir, '--base-db', path.join(root, 'missing.json'), '--md', mdPath]);
    expect(r.status, r.output).toBe(0);
    const row = rowOf(fs.readFileSync(mdPath, 'utf-8'), 'DB 全体');
    expect(row).toContain('20000 bytes');
    expect(row).toContain('不明');
  });

  it('--base-db が JSON として読めない: 落ちずに、前回を「不明」と書くこと', () => {
    const { dbPath, distDir, root } = writeTree(makeDb(20_000));
    const basePath = path.join(root, 'base.json');
    fs.writeFileSync(basePath, '{}}');
    const mdPath = path.join(root, 'size.md');
    const r = runCli(['--db', dbPath, '--dist', distDir, '--base-db', basePath, '--md', mdPath]);
    expect(r.status, r.output).toBe(0);
    expect(rowOf(fs.readFileSync(mdPath, 'utf-8'), 'DB 全体')).toContain('不明');
  });

  it('差は判定に使わない: 前回より大きく増えても、上限内なら終了コード 0', () => {
    const { dbPath, distDir, root } = writeTree(makeDb(500 * KiB));
    const basePath = path.join(root, 'base.json');
    fs.writeFileSync(basePath, JSON.stringify(makeDb(10 * KiB)));
    const mdPath = path.join(root, 'size.md');
    const r = runCli(['--db', dbPath, '--dist', distDir, '--base-db', basePath, '--md', mdPath]);
    expect(r.status, r.output).toBe(0);
    expect(rowOf(fs.readFileSync(mdPath, 'utf-8'), 'DB 全体')).toContain(`+${500 * KiB - 10 * KiB} bytes`);
  });

  it('上限を超えて終了コード 1 になるときも、--md のファイルは書くこと（PR の本文に差を出すため）', () => {
    const { dbPath, distDir, root } = writeTree(makeDb(2 * MiB + 1));
    const basePath = path.join(root, 'base.json');
    fs.writeFileSync(basePath, JSON.stringify(makeDb(2 * MiB)));
    const mdPath = path.join(root, 'size.md');
    const r = runCli(['--db', dbPath, '--dist', distDir, '--base-db', basePath, '--md', mdPath]);
    expect(r.status, r.output).toBe(1);
    expect(fs.existsSync(mdPath), r.output).toBe(true);
    expect(rowOf(fs.readFileSync(mdPath, 'utf-8'), 'DB 全体')).toContain('+1 bytes');
  });

  it('--md を渡さないときは、差の表のファイルを作らないこと（ci.yml の今の呼び出しはそのまま）', () => {
    const { dbPath, distDir, root } = writeTree(makeDb(20_000));
    const before = fs.readdirSync(root).sort();
    const r = runCli(['--db', dbPath, '--dist', distDir]);
    expect(r.status, r.output).toBe(0);
    expect(fs.readdirSync(root).sort()).toEqual(before);
  });
});
