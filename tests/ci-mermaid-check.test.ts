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
/**
 * mermaid のコードが入っていることを示す目印（mermaid の配布物 node_modules/mermaid/dist/chunks にある文字列。
 * 下の自己確認で、目印が今の mermaid にあることを確かめる）
 */
const MERMAID_CODE_RE = /flowchart-v2|Syntax error in text|@mermaid-js\//;
const OK_SEQUENCE =['sequenceDiagram', '    participant P as Popup', '    participant S as SW', '    P->>S: 調査の開始'].join('\n');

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
/** 自己確認で globalThis に置く名前（afterAll で元に戻す。後の checkMermaidSources が自分で用意することを確かめるため） */
const DOM_GLOBALS = ['window', 'document', 'DOMParser', 'Element', 'HTMLElement', 'Node'] as const;

describe('T06 自己確認: happy-dom の上の mermaid.parse（外部の事実）', () => {
  let parse: (code: string) => Promise<unknown>;
  const saved = new Map<string, PropertyDescriptor | undefined>();
  let closeWindow: (() => unknown) | undefined;

  beforeAll(async () => {
    const { Window } = await import('happy-dom');
    const win = new Window();
    closeWindow = () => (win as unknown as { happyDOM?: { close?: () => unknown } }).happyDOM?.close?.();
    const g = globalThis as Record<string, unknown>;
    for (const k of DOM_GLOBALS) saved.set(k, Object.getOwnPropertyDescriptor(globalThis, k));
    g.window = win;
    g.document = win.document;
    g.DOMParser = win.DOMParser;
    g.Element = win.Element;
    g.HTMLElement = win.HTMLElement;
    g.Node = win.Node;
    const mod = (await import('mermaid')) as { default: { parse: (code: string) => Promise<unknown> } };
    parse = (code) => mod.default.parse(code);
  }, 60_000);

  // 置いた大域の値を元に戻す（後のテストが、この自己確認の用意に頼って通らないように）
  afterAll(async () => {
    const g = globalThis as Record<string, unknown>;
    for (const k of DOM_GLOBALS) {
      const d = saved.get(k);
      if (d) Object.defineProperty(globalThis, k, d);
      else delete g[k];
    }
    await closeWindow?.();
  });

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
  // この describe の最初に置く（checkMermaidSources を呼ぶ前に確かめる）
  it('前提: 自己確認の大域の値は元に戻っている（checkMermaidSources は自分で happy-dom を用意する）', () => {
    // vitest の環境は node（vite.config.ts の test に environment の指定が無い）。window・document は無いはず
    const g = globalThis as Record<string, unknown>;
    expect(typeof g.window).toBe('undefined');
    expect(typeof g.document).toBe('undefined');
  });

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

  /** root の下の *.md を集める（依存とビルドの出力は除く） */
  function collectMarkdown(root: string): Array<{ rel: string; text: string; tracked: boolean }> {
    const skip = new Set(['.git', 'node_modules', 'dist', 'reports']);
    const out: Array<{ rel: string; text: string; tracked: boolean }> = [];
    const walk = (dir: string): void => {
      for (const e of fs.readdirSync(dir, { withFileTypes: true })) {
        if (skip.has(e.name)) continue;
        const abs = path.join(dir, e.name);
        if (e.isDirectory()) walk(abs);
        else if (e.isFile() && e.name.endsWith('.md')) {
          out.push({ rel: path.relative(root, abs), text: fs.readFileSync(abs, 'utf-8'), tracked: true });
        }
      }
    };
    walk(root);
    return out;
  }

  function runCli(cwd: string) {
    const r = spawnSync(process.execPath, [SCRIPT_PATH], { cwd, encoding: 'utf-8', timeout: 120_000 });
    return { status: r.status, out: `${r.stdout ?? ''}\n${r.stderr ?? ''}` };
  }

  it('陽性: 管理下の Markdown に誤りの図があれば失敗し（終了コード 1）、ファイルと行を出す', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const bad = fence(NG_DIAGRAM, ['# 構成', '', '説明。', '']);
    const dir = makeRepo([
      { rel: 'README.md', text: fence(OK_DIAGRAM, ['# OK']), tracked: true },
      { rel: 'docs/設計/bad.md', text: bad, tracked: true },
    ]);
    const r = runCli(dir);
    // 構文の誤りは 1（git の失敗の 2 と分ける。設計メモ「実装の方針」）
    expect(r.status, r.out).toBe(1);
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

  it('陰性: 図の無い Markdown だけのリポジトリでも成功する（0 で終わる）', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const dir = makeRepo([
      { rel: 'README.md', text: '# 見出しだけ\n\n本文。\n', tracked: true },
      { rel: 'docs/code.md', text: ['# コード', '', '```js', 'const a = 1;', '```', ''].join('\n'), tracked: true },
    ]);
    const r = runCli(dir);
    expect(r.status, r.out).toBe(0);
  }, 120_000);

  it('複数: 誤りのあるファイルが 2 つあれば、両方のファイルと行を出す（終了コード 1）', () => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    const dir = makeRepo([
      { rel: 'docs/a.md', text: fence(NG_DIAGRAM), tracked: true },
      { rel: 'docs/b.md', text: [fence(OK_DIAGRAM), fence(NG_DIAGRAM)].join('\n'), tracked: true },
    ]);
    const r = runCli(dir);
    expect(r.status, r.out).toBe(1);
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
    // DB だけのリリースの予行（rehearse-db-release.mjs）は .git の無いコピーでテストを動かす。
    // そのときは同じ *.md を一時の Git リポジトリに入れて検査する（検査を飛ばさない）
    const target = fs.existsSync(path.join(REPO_ROOT, '.git')) ? REPO_ROOT : makeRepo(collectMarkdown(REPO_ROOT));
    const r = runCli(target);
    expect(r.status, r.out).toBe(0);
    // 0 図のまま合格しないこと
    expect(Number(r.out.match(/・(\d+) 図を検査/)?.[1])).toBeGreaterThan(0);
  }, 120_000);
});

// ---------------------------------------------------------------------------
// 検査のスクリプト自身: ブラウザもネットワークも使わず、happy-dom の上で mermaid を動かす（静的な確認）
// ---------------------------------------------------------------------------
describe('T06: check-mermaid.mjs はブラウザ・ネットワークを使わない', () => {
  const read = (): string => {
    expect(fs.existsSync(SCRIPT_PATH), 'scripts/ci/check-mermaid.mjs がありません').toBe(true);
    // コメントを除いて見る（説明の文に「ブラウザ」「fetch」などと書くのは構わない）
    return fs
      .readFileSync(SCRIPT_PATH, 'utf-8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(^|[^:'"`])\/\/.*$/gm, '$1');
  };
  const spec = (name: string) =>
    new RegExp(`(?:from\\s+|import\\s*\\(\\s*|require\\s*\\(\\s*|import\\s+)['"]${name}['"]`);

  it('happy-dom を読み込み、mermaid は動的に読み込む（静的な import にしない）', () => {
    const src = read();
    expect(src).toMatch(spec('happy-dom'));
    expect(src).toMatch(/import\s*\(\s*['"]mermaid['"]\s*\)/);
    expect(src).not.toMatch(/^\s*import\s+[^('"]*?\bfrom\s+['"]mermaid['"]/m);
    expect(src).not.toMatch(/^\s*import\s+['"]mermaid['"]/m);
  });

  it('陰性: ブラウザ（Playwright・Puppeteer・mermaid の CLI）・別の DOM（jsdom・global-registrator）を使わない', () => {
    const src = read();
    for (const name of [
      'playwright[^\'"]*',
      '@playwright\\/[^\'"]+',
      'puppeteer[^\'"]*',
      '@mermaid-js\\/mermaid-cli',
      'jsdom',
      '@happy-dom\\/global-registrator',
    ]) {
      expect(src, name).not.toMatch(spec(name));
    }
    expect(src).not.toMatch(/\bchromium\b|\blaunch\s*\(\s*\{?\s*headless/i);
  });

  it('陰性: ネットワークのモジュール（http・https・net・tls・dgram・undici など）と fetch・WebSocket を使わない', () => {
    const src = read();
    for (const name of ['(?:node:)?(?:http|https|http2|net|tls|dgram|dns)', 'undici', 'ws']) {
      expect(src, name).not.toMatch(spec(name));
    }
    expect(src).not.toMatch(/\bfetch\s*\(/);
    expect(src).not.toMatch(/\bWebSocket\b|\bXMLHttpRequest\b/);
  });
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

  it('HTML の <script src> と public/（dist にそのまま写る）に mermaid が無い', () => {
    for (const f of ['popup.html', 'dashboard.html']) {
      const p = path.join(REPO_ROOT, f);
      if (!fs.existsSync(p)) continue;
      expect(fs.readFileSync(p, 'utf-8'), f).not.toMatch(/<script\b[^>]*\bsrc\s*=\s*['"][^'"]*mermaid/i);
    }
    const pub = path.join(REPO_ROOT, 'public');
    const offenders: string[] = [];
    const walk = (d: string) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (/mermaid/i.test(e.name)) offenders.push(p);
        else if (/\.(?:[cm]?js|json|html)$/.test(e.name) && MERMAID_CODE_RE.test(fs.readFileSync(p, 'utf-8'))) offenders.push(p);
      }
    };
    if (fs.existsSync(pub)) walk(pub);
    expect(offenders.map((f) => path.relative(REPO_ROOT, f))).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 実際のビルドの出力（os.tmpdir() に作る。リポジトリの dist は古いことがあるので見ない）
// ---------------------------------------------------------------------------
describe('T06: ビルドの出力（dist）に mermaid が入らない', () => {
  const WP_ENV = 'WORDPRESS_PLUGINS_DATA';
  const WP_FIXTURE = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
  let saved: string | undefined;
  let tmp = '';
  let outDir = '';

  beforeAll(async () => {
    saved = process.env[WP_ENV];
    process.env[WP_ENV] = WP_FIXTURE;
    tmp = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'wi-mermaid-build-')));
    outDir = path.join(tmp, 'dist');
    const { build } = await import('vite');
    await build({
      configFile: path.join(REPO_ROOT, 'vite.config.ts'),
      root: REPO_ROOT,
      logLevel: 'silent',
      build: { outDir, emptyOutDir: true },
    });
  }, 300_000);

  afterAll(() => {
    if (saved === undefined) delete process.env[WP_ENV];
    else process.env[WP_ENV] = saved;
    if (tmp) fs.rmSync(tmp, { recursive: true, force: true });
  });

  it('dist のファイル名にも、JS・HTML の中身にも mermaid のコードが無い（配布の zip は dist だけから作る）', () => {
    const files: string[] = [];
    const walk = (d: string) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else files.push(p);
      }
    };
    walk(outDir);
    expect(files.length).toBeGreaterThan(0);
    const byName = files.filter((f) => /mermaid/i.test(path.basename(f)));
    const byCode = files.filter((f) => /\.(?:[cm]?js|html)$/.test(f) && MERMAID_CODE_RE.test(fs.readFileSync(f, 'utf-8')));
    expect(byName.map((f) => path.relative(outDir, f))).toEqual([]);
    expect(byCode.map((f) => path.relative(outDir, f))).toEqual([]);
  });

  it('自己確認: 目印の文字列は mermaid の配布物に実際にある（目印が古くなって検査が空回りしないように）', () => {
    const chunks = path.join(REPO_ROOT, 'node_modules', 'mermaid', 'dist', 'chunks');
    expect(fs.existsSync(chunks)).toBe(true);
    let found = false;
    const walk = (d: string) => {
      for (const e of fs.readdirSync(d, { withFileTypes: true })) {
        if (found) return;
        const p = path.join(d, e.name);
        if (e.isDirectory()) walk(p);
        else if (/\.mjs$/.test(e.name) && MERMAID_CODE_RE.test(fs.readFileSync(p, 'utf-8'))) found = true;
      }
    };
    walk(chunks);
    expect(found).toBe(true);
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
