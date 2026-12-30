/**
 * v1.8.7 T06（H12）: Mermaid の図の構文検査（scripts/ci/check-mermaid.mjs）
 *
 * 受け入れ条件（指示書 §6 T06）
 *   - Git で管理している `*.md` の図をすべて解析し、誤りがあればファイルと行を出して失敗にする
 *   - `-->|HTTP通信 (webRequest)|` を含む図で失敗し、引用符で囲めば通る
 *   - ブラウザを使わず、今ある happy-dom の window・document で mermaid.parse を動かす
 *   - mermaid は devDependencies のまま。dist と配布の zip に入らない
 *   - ci.yml の verify のジョブで実行する（permissions とほかの手順は変えない。actionlint が通る）
 *
 * CLI のテストは、os.tmpdir() に作った一時の Git リポジトリを作業ディレクトリにして、
 * リポジトリの scripts/ci/check-mermaid.mjs をその場で実行する（mermaid・happy-dom はリポジトリの node_modules から読む）。
 * 一時ディレクトリは fs.realpathSync で解決してから使う（macOS の /tmp → /private/tmp）。
 */
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { pathToFileURL } from 'url';
import { REPO_ROOT } from './helpers/release-version';

const SCRIPT_PATH = path.join(REPO_ROOT, 'scripts', 'ci', 'check-mermaid.mjs');
const CI_YML_PATH = path.join(REPO_ROOT, '.github', 'workflows', 'ci.yml');

/** 指示書の NG の例（引用符なし）と OK の例（引用符あり） */
const NG_DIAGRAM = ['flowchart LR', '    ActiveTab -->|HTTP通信 (webRequest)| SW'].join('\n');
const OK_DIAGRAM = ['flowchart LR', '    ActiveTab -->|"HTTP通信 (webRequest)"| SW'].join('\n');
const OK_SEQUENCE = ['sequenceDiagram', '    participant P as Popup', '    participant S as SW', '    P->>S: 調査の開始'].join('\n');

interface MermaidBlock {
  line: number;
  code: string;
}
interface MermaidError {
  file: string;
  line: number;
  message: string;
}
interface CheckMermaidModule {
  extractMermaidBlocks: (markdown: string) => MermaidBlock[];
  checkMermaidSources: (sources: Array<{ file: string; text: string }>) => Promise<MermaidError[]>;
}

async function loadModule(): Promise<CheckMermaidModule> {
  expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
  return (await import(/* @vite-ignore */ pathToFileURL(SCRIPT_PATH).href)) as CheckMermaidModule;
}

/** 図を ``` mermaid の囲みで包んだ Markdown（前に preface 行を置く） */
function fence(code: string, preface: string[] = []): string {
  return [...preface, '```mermaid', code, '```', ''].join('\n');
}

/** 1 始まりの行番号で、開きの囲み（```mermaid）の行と閉じの囲みの行を返す（期待値の範囲の計算用） */
function fenceRange(markdown: string, nth = 0): [number, number] {
  const lines = markdown.split('\n');
  const opens = lines.map((l, i) => (/^```mermaid\s*$/.test(l) ? i + 1 : -1)).filter((n) => n > 0);
  const open = opens[nth];
  const close = lines.findIndex((l, i) => i + 1 > open && /^```\s*$/.test(l)) + 1;
  return [open, close];
}

// ---------------------------------------------------------------------------
// 外部の事実の自己確認: happy-dom の上で mermaid.parse が NG を拒み、OK を受け入れる
// （実装の前から通る。mermaid の版が変わって前提が崩れたら、ここで分かる）
// ---------------------------------------------------------------------------
describe('T06 自己確認: happy-dom の上の mermaid.parse（外部の事実）', () => {
  let parse: (code: string) => Promise<unknown>;

  beforeAll(async () => {
    const { Window } = await import('happy-dom');
    const win = new Window();
    const g = globalThis as Record<string, unknown>;
    g.window = win;
    g.document = win.document;
    g.DOMParser = win.DOMParser;
    g.Element = win.Element;
    g.HTMLElement = win.HTMLElement;
    g.Node = win.Node;
    const mod = (await import('mermaid')) as { default: { parse: (code: string) => Promise<unknown> } };
    parse = (code) => mod.default.parse(code);
  }, 60_000);

  it('引用符の無い `-->|HTTP通信 (webRequest)|` は構文の誤り（mermaid.parse が拒む）', async () => {
    await expect(parse(NG_DIAGRAM)).rejects.toBeTruthy();
  });

  it('引用符で囲んだ `-->|"HTTP通信 (webRequest)"|` は通る', async () => {
    await expect(parse(OK_DIAGRAM)).resolves.toBeTruthy();
  });

  it('シーケンス図も解析できる', async () => {
    await expect(parse(OK_SEQUENCE)).resolves.toBeTruthy();
  });});

// ---------------------------------------------------------------------------
// 図の取り出し（extractMermaidBlocks）
// ---------------------------------------------------------------------------
describe('T06: extractMermaidBlocks（Markdown から図を取り出す）', () => {
  it('```mermaid の囲みの中身と、開きの囲みの行番号（1 始まり）を返す', async () => {
    const { extractMermaidBlocks } = await loadModule();
    const md = fence(OK_DIAGRAM, ['# 見出し', '', '説明の文。', '']);
    const blocks = extractMermaidBlocks(md);
    expect(blocks).toHaveLength(1);
    expect(blocks[0].line).toBe(fenceRange(md)[0]); // 見出し・空行・説明・空行の 4 行の次 → 5 行目
    expect(blocks[0].code.trim()).toBe(OK_DIAGRAM.trim());
  });

  it('~~~mermaid の囲みも図として取り出す', async () => {
    const { extractMermaidBlocks } = await loadModule();
    const md = ['前の文', '~~~mermaid', OK_SEQUENCE, '~~~', ''].join('\n');
    const blocks = extractMermaidBlocks(md);
    expect(blocks).toHaveLength(1);
    expect(blocks[0].line).toBe(2);
    expect(blocks[0].code).toContain('sequenceDiagram');
  });

  it('1 つのファイルに図が複数あれば、それぞれを別に、正しい行番号で返す', async () => {
    const { extractMermaidBlocks } = await loadModule();
    const md = [fence(OK_DIAGRAM, ['# A']), '中の文', '', fence(OK_SEQUENCE)].join('\n');
    const blocks = extractMermaidBlocks(md);
    expect(blocks).toHaveLength(2);
    expect(blocks[0].line).toBe(fenceRange(md, 0)[0]);
    expect(blocks[1].line).toBe(fenceRange(md, 1)[0]);
    expect(blocks[0].code).toContain('flowchart');
    expect(blocks[1].code).toContain('sequenceDiagram');
  });

  it('mermaid 以外のコードの囲み（js・言語なし）は取り出さない', async () => {
    const { extractMermaidBlocks } = await loadModule();
    const md = ['```js', 'const a = 1;', '```', '', '```', 'flowchart LR', '  A --> B', '```', ''].join('\n');
    expect(extractMermaidBlocks(md)).toEqual([]);
  });

  it('ほかの言語の囲みの中に書かれた ```mermaid の文字は図として扱わない', async () => {
    const { extractMermaidBlocks } = await loadModule();
    const md = ['````markdown', '```mermaid', NG_DIAGRAM, '```', '````', ''].join('\n');
    expect(extractMermaidBlocks(md)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 解析（checkMermaidSources）
// ---------------------------------------------------------------------------
describe('T06: checkMermaidSources（図の構文の検査）', () => {
  it('陽性: 引用符の無い `-->|HTTP通信 (webRequest)|` の図は誤りとして、ファイルと行を返す', async () => {
    const { checkMermaidSources } = await loadModule();
    const md = fence(NG_DIAGRAM, ['# 構成', '']);
    const errors = await checkMermaidSources([{ file: 'docs/sample.md', text: md }]);
    expect(errors).toHaveLength(1);
    expect(errors[0].file).toBe('docs/sample.md');
    const [open, close] = fenceRange(md);
    expect(errors[0].line).toBeGreaterThanOrEqual(open);
    expect(errors[0].line).toBeLessThanOrEqual(close);
    expect(typeof errors[0].message).toBe('string');
    expect(errors[0].message.length).toBeGreaterThan(0);
  }, 60_000);

  it('陰性: 引用符で囲めば誤りは無い', async () => {
    const { checkMermaidSources } = await loadModule();
    const errors = await checkMermaidSources([{ file: 'docs/sample.md', text: fence(OK_DIAGRAM, ['# 構成', '']) }]);
    expect(errors).toEqual([]);
  }, 60_000);

  it('陰性: 図の無い Markdown は誤り無し', async () => {
    const { checkMermaidSources } = await loadModule();
    const errors = await checkMermaidSources([{ file: 'README.md', text: '# 見出しだけ\n\n本文。\n' }]);
    expect(errors).toEqual([]);
  }, 60_000);

  it('複数: 1 つのファイルの誤りの図 2 つを、それぞれの行で返す（正しい図は返さない）', async () => {
    const { checkMermaidSources } = await loadModule();
    const md = [fence(NG_DIAGRAM, ['# 1']), fence(OK_DIAGRAM, ['# 2']), fence(NG_DIAGRAM, ['# 3'])].join('\n');
    const errors = await checkMermaidSources([{ file: 'docs/multi.md', text: md }]);
    expect(errors).toHaveLength(2);
    const lines = errors.map((e) => e.line).sort((a, b) => a - b);
    const r0 = fenceRange(md, 0);
    const r2 = fenceRange(md, 2);
    expect(lines[0]).toBeGreaterThanOrEqual(r0[0]);
    expect(lines[0]).toBeLessThanOrEqual(r0[1]);
    expect(lines[1]).toBeGreaterThanOrEqual(r2[0]);
    expect(lines[1]).toBeLessThanOrEqual(r2[1]);
    expect(errors.every((e) => e.file === 'docs/multi.md')).toBe(true);
  }, 60_000);

  it('複数: 複数のファイルのうち、誤りのあるファイルだけを返す', async () => {
    const { checkMermaidSources } = await loadModule();
    const errors = await checkMermaidSources([
      { file: 'a.md', text: fence(OK_DIAGRAM) },
      { file: 'docs/b.md', text: fence(NG_DIAGRAM) },
      { file: 'docs/c.md', text: fence(OK_SEQUENCE) },
      { file: 'docs/d.md', text: fence(NG_DIAGRAM) },
    ]);
    expect(errors.map((e) => e.file).sort()).toEqual(['docs/b.md', 'docs/d.md']);
  }, 60_000);
});

// ---------------------------------------------------------------------------
// CLI（一時の Git リポジトリで実行）
// ---------------------------------------------------------------------------
const gitAvailable = spawnSync('git', ['--version'], { encoding: 'utf-8' }).status === 0;

describe.skipIf(!gitAvailable)('T06: CLI（Git で管理している *.md をすべて検査する）', () => {
  const tmpDirs: string[] = [];

  afterAll(() => {
    for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true });
  });

  /** os.tmpdir() に一時の Git リポジトリを作り、files を書く。tracked のものだけ git add する */
  function makeRepo(files: Array<{ rel: string; text: string; tracked: boolean }>): string {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'wi-mermaid-')));
    tmpDirs.push(dir);
    const init = spawnSync('git', ['init', '-q'], { cwd: dir, encoding: 'utf-8' });
    expect(init.status, init.stderr).toBe(0);
    for (const f of files) {
      const abs = path.join(dir, f.rel);
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, f.text, 'utf-8');
    }
    const tracked = files.filter((f) => f.tracked).map((f) => f.rel);
    if (tracked.length) {
      const add = spawnSync('git', ['add', '--', ...tracked], { cwd: dir, encoding: 'utf-8' });
      expect(add.status, add.stderr).toBe(0);
    }
    return dir;
  }

  function runCli(cwd: string) {
    const r = spawnSync(process.execPath, [SCRIPT_PATH], { cwd, encoding: 'utf-8', timeout: 120_000 });
    return { status: r.status, out: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
  }

  it('陽性: 管理下の Markdown に誤りの図があれば失敗し（0 以外で終わる）、ファイルと行を出す', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const bad = fence(NG_DIAGRAM, ['# 構成', '', '説明。', '']);
    const dir = makeRepo([
      { rel: 'README.md', text: fence(OK_DIAGRAM, ['# OK']), tracked: true },
      { rel: 'docs/設計/bad.md', text: bad, tracked: true },
    ]);
    const r = runCli(dir);
    expect(r.status, r.out).not.toBe(0);
    expect(r.status, r.out).not.toBeNull();
    const m = r.out.match(/docs\/設計\/bad\.md:(\d+)/);
    expect(m, `ファイル:行 の形で出ていません\n${r.out}`).not.toBeNull();
    const [open, close] = fenceRange(bad);
    const line = Number(m?.[1]);
    expect(line).toBeGreaterThanOrEqual(open);
    expect(line).toBeLessThanOrEqual(close);
    expect(r.out).not.toMatch(/README\.md:\d+/);
  }, 120_000);

  it('陰性: 引用符で囲んだ図だけなら成功する（0 で終わる）', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const dir = makeRepo([
      { rel: 'README.md', text: fence(OK_DIAGRAM, ['# OK']), tracked: true },
      { rel: 'docs/seq.md', text: fence(OK_SEQUENCE), tracked: true },
    ]);
    const r = runCli(dir);
    expect(r.status, r.out).toBe(0);
  }, 120_000);

  it('複数: 誤りのあるファイルが 2 つあれば、両方のファイルと行を出す', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const dir = makeRepo([
      { rel: 'docs/a.md', text: fence(NG_DIAGRAM), tracked: true },
      { rel: 'docs/b.md', text: [fence(OK_DIAGRAM), fence(NG_DIAGRAM)].join('\n'), tracked: true },
    ]);
    const r = runCli(dir);
    expect(r.status, r.out).not.toBe(0);
    expect(r.out).toMatch(/docs\/a\.md:\d+/);
    expect(r.out).toMatch(/docs\/b\.md:\d+/);
  }, 120_000);

  it('陰性: Git で管理していない Markdown は検査しない', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const dir = makeRepo([
      { rel: 'README.md', text: fence(OK_DIAGRAM), tracked: true },
      { rel: 'notes/untracked.md', text: fence(NG_DIAGRAM), tracked: false },
    ]);
    const r = runCli(dir);
    expect(r.status, r.out).toBe(0);
    expect(r.out).not.toMatch(/untracked\.md:\d+/);
  }, 120_000);

  it('陰性: .md 以外のファイル（.txt）の囲みは検査しない', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const dir = makeRepo([
      { rel: 'README.md', text: fence(OK_DIAGRAM), tracked: true },
      { rel: 'docs/memo.txt', text: fence(NG_DIAGRAM), tracked: true },
    ]);
    const r = runCli(dir);
    expect(r.status, r.out).toBe(0);
  }, 120_000);

  it('リポジトリの管理下の Markdown の図は、すべて検査を通ること（ci.yml で失敗しない）', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const r = runCli(REPO_ROOT);
    expect(r.status, r.out).toBe(0);
  }, 120_000);
});

// ---------------------------------------------------------------------------
// 依存と配布物
// ---------------------------------------------------------------------------
describe('T06: mermaid は開発用の依存のまま、拡張機能に入らない', () => {
  const pkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, 'package.json'), 'utf-8')) as {
    scripts?: Record<string, string>;
    dependencies?: Record<string, string>;
    devDependencies?: Record<string, string>;
  };

  it('mermaid は devDependencies にあり、dependencies には無い', () => {
    expect(Object.keys(pkg.devDependencies ?? {})).toContain('mermaid');
    expect(Object.keys(pkg.dependencies ?? {})).not.toContain('mermaid');
  });

  it('package.json の scripts に、scripts/ci/check-mermaid.mjs を実行するものがある', () => {
    const cmds = Object.values(pkg.scripts ?? {});
    expect(cmds.some((c) => /\bnode\s+scripts\/ci\/check-mermaid\.mjs\b/.test(c))).toBe(true);
  });

  it('拡張機能のソース（src/・popup.html・dashboard.html・vite.config.ts）は mermaid を読み込まない（dist と zip に入らない）', () => {
    const files: string[] = [];
    const walk = (d: string) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (/\.(?:[cm]?[jt]sx?|html|json)$/.test(e.name)) files.push(p);
      }
    };
    walk(path.join(REPO_ROOT, 'src'));
    for (const f of ['popup.html', 'dashboard.html', 'vite.config.ts']) files.push(path.join(REPO_ROOT, f));
    const importRe = /(?:from\s+|import\s*\(\s*|require\s*\(\s*|import\s+)['"](?:mermaid|@mermaid-js\/[^'"]+)(?:\/[^'"]*)?['"]/;
    const offenders = files.filter((f) => fs.existsSync(f) && importRe.test(fs.readFileSync(f, 'utf-8')));
    expect(offenders.map((f) => path.relative(REPO_ROOT, f))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// ci.yml
// ---------------------------------------------------------------------------
/** コメント行と行末のコメントを除いた行 */
function stripComments(yml: string): string[] {
  return yml.split(/\r?\n/).map((line) => {
    if (/^\s*#/.test(line)) return '';
    const idx = line.search(/\s#\s/);
    return idx >= 0 ? line.slice(0, idx) : line;
  });
}

/** ジョブ jobId の steps の各ステップ（行の配列） */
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
    if (line.trim() === '') continue;
    const lead = line.search(/\S/);
    if (lead < indent) break;
    if (lead === indent && line.slice(lead).startsWith('- ')) blocks.push([line]);
    else if (blocks.length) blocks[blocks.length - 1].push(line);
  }
  return blocks;
}

const MERMAID_RUN_RE = /\b(?:node\s+scripts\/ci\/check-mermaid\.mjs|npm\s+run\s+[\w:-]*mermaid[\w:-]*)\b/;
const stepIndex = (steps: string[][], re: RegExp) => steps.findIndex((s) => s.some((l) => re.test(l)));

describe('T06: ci.yml で Mermaid の検査を実行する', () => {
  const raw = fs.readFileSync(CI_YML_PATH, 'utf-8');
  const lines = stripComments(raw);
  const steps = jobSteps(lines, 'verify');

  it('verify のジョブに、Mermaid の検査を実行するステップがある（npm ci の後）', () => {
    const idx = stepIndex(steps, MERMAID_RUN_RE);
    expect(idx, 'Mermaid の検査を実行するステップがありません').toBeGreaterThanOrEqual(0);
    const ciIdx = stepIndex(steps, /\bnpm ci\b/);
    expect(ciIdx).toBeGreaterThanOrEqual(0);
    expect(ciIdx).toBeLessThan(idx);
  });

  it('検査の失敗を握りつぶさない（continue-on-error・`|| true` なし）', () => {
    const idx = stepIndex(steps, MERMAID_RUN_RE);
    const text = (steps[idx] ?? []).join('\n');
    expect(text).not.toMatch(/continue-on-error\s*:/);
    expect(text).not.toMatch(/\|\|\s*(?:true|:|exit\s+0)\b/);
    expect(text).not.toMatch(/set\s+\+e/);
  });

  it('Mermaid の検査は ci.yml だけで行い、ほかのジョブ（db-release-rehearsal）には足さない', () => {
    expect(stepIndex(jobSteps(lines, 'db-release-rehearsal'), MERMAID_RUN_RE)).toBe(-1);
  });
});
