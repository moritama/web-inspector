#!/usr/bin/env node
/**
 * Web Technology & Security Inspector
 * Markdown 内の Mermaid 図構文検査スクリプト (scripts/ci/check-mermaid.mjs)
 *
 * - Git で管理されている `*.md` を対象に、CommonMark のコードフェンス内の Mermaid 図を抽出する
 * - ブラウザを起動せず、happy-dom の Window / Document を用意した上で `mermaid.parse()` で構文検査を行う
 * - 構文エラーが見つかった場合はファイルパスと行番号を出力し、終了コード 1 で終了する（git 失敗時は 2）
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

/** @type {any} */
let activeWindow = null;
/** @type {Promise<any> | null} */
let mermaidInstancePromise = null;

/**
 * happy-dom の Window/Document を globalThis に設定し、mermaid を動的に読み込む。
 * 初回のみ実行し、2 回目以降はキャッシュされた mermaid インスタンスを返す。
 *
 * @returns {Promise<{ parse: (code: string) => Promise<unknown> }>}
 */
async function getMermaid() {
  if (!mermaidInstancePromise) {
    mermaidInstancePromise = (async () => {
      const { Window } = await import('happy-dom');
      const win = new Window();
      activeWindow = win;
      globalThis.window = /** @type {any} */ (win);
      globalThis.document = /** @type {any} */ (win.document);
      globalThis.DOMParser = /** @type {any} */ (win.DOMParser);
      globalThis.Element = /** @type {any} */ (win.Element);
      globalThis.HTMLElement = /** @type {any} */ (win.HTMLElement);
      globalThis.Node = /** @type {any} */ (win.Node);
      const mod = await import('mermaid');
      return mod.default;
    })().catch((err) => {
      mermaidInstancePromise = null;
      throw err;
    });
  }
  return mermaidInstancePromise;
}

/**
 * Markdown テキストから CommonMark のコードフェンス規則に従って Mermaid の図を取り出す。
 * ほかの言語のフェンス（例: 4 つのバッククォートの markdown フェンス）の中に書かれた図は対象外とする。
 *
 * @param {string} markdown
 * @returns {{ line: number; code: string }[]} line は開きの囲みの行番号（1 始まり）
 */
export function extractMermaidBlocks(markdown) {
  const lines = markdown.replace(/^\uFEFF/, '').replace(/\r\n?/g, '\n').split('\n');
  /** @type {{ line: number; code: string }[]} */
  const blocks = [];

  /** @type {{ char: string; length: number; indent: number; isMermaid: boolean; openLine: number; lines: string[] } | null} */
  let openFence = null;

  for (let i = 0; i < lines.length; i++) {
    const rawLine = lines[i];
    const lineNumber = i + 1;

    if (openFence === null) {
      const openMatch = rawLine.match(/^( {0,3})(`{3,}|~{3,})(.*)$/);
      if (!openMatch) continue;

      const indent = openMatch[1].length;
      const fenceStr = openMatch[2];
      const char = fenceStr[0];
      const length = fenceStr.length;
      const info = openMatch[3];

      // CommonMark: バッククォートのフェンスでは情報文字列にバッククォートを含められない
      if (char === '`' && info.includes('`')) continue;

      const firstWord = info.trim().split(/\s+/)[0] ?? '';
      openFence = {
        char,
        length,
        indent,
        isMermaid: firstWord === 'mermaid',
        openLine: lineNumber,
        lines: [],
      };
      continue;
    }

    const closePattern = new RegExp(`^ {0,3}${openFence.char}{${openFence.length},}[ \\t]*$`);
    if (closePattern.test(rawLine)) {
      if (openFence.isMermaid) {
        blocks.push({
          line: openFence.openLine,
          code: openFence.lines.join('\n'),
        });
      }
      openFence = null;
      continue;
    }

    if (openFence.isMermaid) {
      const stripped =
        openFence.indent > 0
          ? rawLine.replace(new RegExp(`^ {1,${openFence.indent}}`), '')
          : rawLine;
      openFence.lines.push(stripped);
    }
  }

  // 閉じの囲みが無いまま文書終端に達した場合も、そこまでの内容を 1 つの図として扱う
  if (openFence !== null && openFence.isMermaid) {
    blocks.push({
      line: openFence.openLine,
      code: openFence.lines.join('\n'),
    });
  }

  return blocks;
}

/**
 * 複数の Markdown ソースに含まれる Mermaid 図の構文を検査する。
 *
 * @param {{ file: string; text: string }[]} sources file は表示用の相対パス
 * @returns {Promise<{ file: string; line: number; message: string }[]>} 誤りの一覧（誤りが無ければ空配列）
 */
export async function checkMermaidSources(sources) {
  /** @type {{ file: string; line: number; block: { line: number; code: string } }[]} */
  const targets = [];
  for (const src of sources) {
    const blocks = extractMermaidBlocks(src.text);
    for (const block of blocks) {
      targets.push({ file: src.file, line: block.line, block });
    }
  }

  if (targets.length === 0) {
    return [];
  }

  const mermaid = await getMermaid();
  /** @type {{ file: string; line: number; message: string }[]} */
  const errors = [];

  for (const target of targets) {
    try {
      const result = await mermaid.parse(target.block.code);
      if (result === false) {
        errors.push({
          file: target.file,
          line: target.line,
          message: 'Mermaid 構文の解析に失敗しました',
        });
      }
    } catch (err) {
      const rawMessage = err instanceof Error ? err.message : String(err);
      const firstLine =
        rawMessage
          .split(/\r?\n/)
          .map((l) => l.trim())
          .find((l) => l.length > 0) ?? String(err);
      errors.push({
        file: target.file,
        line: target.line,
        message: firstLine || 'Mermaid 構文の解析に失敗しました',
      });
    }
  }

  return errors;
}

/**
 * CLI エントリポイント: 作業ディレクトリの Git 管理下 `*.md` を検査する。
 */
async function main() {
  const cwd = process.cwd();
  // 日本語ファイル名が引用・エスケープされないよう -z で NUL 区切りにする
  const gitRes = spawnSync('git', ['ls-files', '-z', '--', '*.md'], {
    cwd,
    encoding: 'utf-8',
  });

  if (gitRes.error || gitRes.status !== 0) {
    const reason = gitRes.error ? gitRes.error.message : gitRes.stderr?.trim() || `exit ${gitRes.status}`;
    console.error(`[check-mermaid] git ls-files の実行に失敗しました: ${reason}`);
    process.exitCode = 2;
    return;
  }

  const relFiles = (gitRes.stdout ?? '').split('\0').filter((s) => s.length > 0);
  /** @type {{ file: string; text: string }[]} */
  const sources = [];
  let totalBlocks = 0;

  for (const rel of relFiles) {
    const abs = path.join(cwd, rel);
    if (!fs.existsSync(abs)) continue;
    const stat = fs.statSync(abs);
    if (!stat.isFile()) continue;

    const text = fs.readFileSync(abs, 'utf-8');
    const displayPath = rel.split(path.sep).join('/');
    totalBlocks += extractMermaidBlocks(text).length;
    sources.push({ file: displayPath, text });
  }

  try {
    const errors = await checkMermaidSources(sources);
    for (const err of errors) {
      console.error(`${err.file}:${err.line}: ${err.message}`);
    }
    console.log(`[check-mermaid] ${sources.length} ファイル・${totalBlocks} 図を検査し、誤り ${errors.length} 件`);

    process.exitCode = errors.length > 0 ? 1 : 0;
  } finally {
    await activeWindow?.happyDOM?.close?.();
  }
}

/**
 * CLI として直接実行されたかを判定する。
 *
 * @returns {boolean}
 */
function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    return import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href;
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
}

if (isMainModule()) {
  main().catch((err) => {
    console.error('[check-mermaid] 予期しないエラーが発生しました:', err);
    process.exitCode = 2;
  });
}
