#!/usr/bin/env node
/**
 * Web Technology & Security Inspector
 * サイズ上限検証スクリプト (scripts/ci/check-size.mjs)
 *
 * build の後に実行し、同梱脆弱性 DB および dist ディレクトリのサイズが
 * G7 の上限値を超えていないかを検証する。
 * DB は空白なし (JSON.stringify) で判定し、整形済みの大きさは記録だけ。
 * 上限の 80% を超えたら警告 (warn)、上限を超えたら失敗 (fail) とする。
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

/** G7 サイズ上限定義 (バイト単位: 1 MiB = 1024 * 1024 バイト) */
export const SIZE_LIMITS = {
  advisoryDb: 2 * 1024 * 1024,      // 2 MiB
  dist: 3 * 1024 * 1024,            // 3 MiB
  distro: 800 * 1024,               // 800 KiB (v1.8.1 T05 / H8)
  wordpressPlugins: 8 * 1024 * 1024, // 8 MiB (v1.8.6 T02 / H6)
  wordpressThemes: 1 * 1024 * 1024,  // 1 MiB (v1.8.8 T02 / H5)
};

/** 警告しきい値の比率 (80%) */
export const WARN_RATIO = 0.8;

/**
 * DB の文字列（整形済みでもよい）の大きさを測る。JSON として読めなければ例外（SyntaxError）を投げる。
 * @param {string} text
 * @returns {{ fileBytes: number, compactBytes: number, distroBytes: number | null }}
 *   fileBytes    … Buffer.byteLength(text)（整形済みの大きさ。記録だけ）
 *   compactBytes … Buffer.byteLength(JSON.stringify(JSON.parse(text)))（空白なし。判定に使う）
 *   distroBytes  … DB が distro を持てば Buffer.byteLength(JSON.stringify(db.distro))、無ければ null
 */
export function measureDbText(text) {
  const db = JSON.parse(text);
  const fileBytes = Buffer.byteLength(text);
  const compactBytes = Buffer.byteLength(JSON.stringify(db));
  let distroBytes = null;
  if (db && typeof db === 'object' && db.distro) {
    distroBytes = Buffer.byteLength(JSON.stringify(db.distro));
  }
  return { fileBytes, compactBytes, distroBytes };
}

/**
 * 前回との差。
 * @param {number} current
 * @param {number | null | undefined} previous  前回が分からないときは null
 * @returns {{ current: number, previous: number | null, delta: number | null,
 *             direction: 'increase' | 'decrease' | 'same' | 'unknown' }}
 *   previous が null（または undefined）なら delta: null, direction: 'unknown'
 *   それ以外は delta = current - previous、正なら increase、負なら decrease、0 なら same
 *   戻り値はこの 4 つのキーだけ（テストは toEqual で比べる）
 */
export function compareSize(current, previous) {
  if (previous === null || previous === undefined) {
    return { current, previous: null, delta: null, direction: 'unknown' };
  }
  const delta = current - previous;
  let direction = 'same';
  if (delta > 0) {
    direction = 'increase';
  } else if (delta < 0) {
    direction = 'decrease';
  }
  return { current, previous, delta, direction };
}

/**
 * 差の数値を Markdown 用にフォーマットする補助関数。
 * @param {{ delta: number | null, direction: 'increase' | 'decrease' | 'same' | 'unknown' }} comp
 * @returns {string}
 */
function formatDelta(comp) {
  if (comp.direction === 'unknown' || comp.delta === null) {
    return '不明';
  }
  if (comp.direction === 'same' || comp.delta === 0) {
    return '±0 bytes';
  }
  if (comp.direction === 'increase') {
    return `+${comp.delta} bytes`;
  }
  if (comp.direction === 'decrease') {
    return `-${Math.abs(comp.delta)} bytes`;
  }
  return '不明';
}

/**
 * PR の本文に追記する差の表（Markdown）。
 * @param {{ fileBytes: number, compactBytes: number, distroBytes: number | null } | null} current
 * @param {{ fileBytes: number, compactBytes: number, distroBytes: number | null } | null} previous
 * @returns {string}
 */
export function renderSizeDiffMarkdown(current, previous) {
  const lines = [
    '### 同梱 DB の大きさ（空白なし）',
    '',
    '| 対象 | 今回（空白なし） | 前回（origin/main） | 差 |',
    '| --- | --- | --- | --- |',
  ];

  const currentCompact = current ? current.compactBytes : null;
  const previousCompact = previous ? previous.compactBytes : null;
  const currentText = currentCompact !== null ? `${currentCompact} bytes` : '不明';
  const previousText = previousCompact !== null ? `${previousCompact} bytes` : '不明';
  const diffComp = currentCompact !== null ? compareSize(currentCompact, previousCompact) : { delta: null, direction: 'unknown' };
  const diffText = formatDelta(diffComp);

  lines.push(`| DB 全体 | ${currentText} | ${previousText} | ${diffText} |`);

  if (current && current.distroBytes !== null) {
    const currentDistro = current.distroBytes;
    const previousDistro = previous ? previous.distroBytes : null;
    const currDistroText = `${currentDistro} bytes`;
    const prevDistroText = previousDistro !== null ? `${previousDistro} bytes` : '不明';
    const distroDiffComp = compareSize(currentDistro, previousDistro);
    const distroDiffText = formatDelta(distroDiffComp);
    lines.push(`| distro 節 | ${currDistroText} | ${prevDistroText} | ${distroDiffText} |`);
  }

  lines.push('');
  lines.push('判定は空白なしの大きさで行います（上限: DB 2 MiB、distro 節 800 KiB）。整形済みファイルの大きさは参考です。');

  return lines.join('\n');
}

/**
 * サイズが上限に対してどの区分に属するか判定する。
 * - bytes > limit: 'fail'
 * - bytes > limit * WARN_RATIO: 'warn'
 * - それ以外: 'ok'
 * @param {number} bytes
 * @param {number} limit
 * @returns {'ok' | 'warn' | 'fail'}
 */
export function classifySize(bytes, limit) {
  if (bytes > limit) return 'fail';
  if (bytes > limit * WARN_RATIO) return 'warn';
  return 'ok';
}

/**
 * ディレクトリ以下 (入れ子を含む) の全ファイルの合計サイズ (バイト) を計算する。
 * @param {string} dir
 * @returns {number}
 */
export function measureDirBytes(dir) {
  if (!fs.existsSync(dir)) return 0;
  let total = 0;
  const entries = fs.readdirSync(dir, { withFileTypes: true });
  for (const entry of entries) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      total += measureDirBytes(fullPath);
    } else if (entry.isFile()) {
      total += fs.statSync(fullPath).size;
    }
  }
  return total;
}

/**
 * DB および dist ディレクトリのサイズを検証する。
 * @param {{ advisoryDbPath?: string, distDir?: string, wordpressDataPath?: string, wordpressThemesPath?: string }} [options]
 * @returns {{
 *   ok: boolean,
 *   results: Array<{
 *     target: 'advisoryDb' | 'dist' | 'distro' | 'wordpressPlugins' | 'wordpressThemes',
 *     path: string,
 *     bytes: number | null,
 *     fileBytes?: number | null,
 *     limit: number,
 *     level: 'ok' | 'warn' | 'fail'
 *   }>
 * }}
 */
export function checkSizes(options = {}) {
  const advisoryDbPath = options.advisoryDbPath
    ? path.resolve(options.advisoryDbPath)
    : path.join(REPO_ROOT, 'src', 'detection', 'advisory-db.json');
  const distDir = options.distDir
    ? path.resolve(options.distDir)
    : path.join(REPO_ROOT, 'dist');
  const distWpPath = path.join(distDir, 'data', 'wordpress-plugins.json');
  const distWpThemesPath = path.join(distDir, 'data', 'wordpress-themes.json');
  const wordpressDataPath = options.wordpressDataPath
    ? path.resolve(options.wordpressDataPath)
    : distWpPath;
  const wordpressThemesPath = options.wordpressThemesPath
    ? path.resolve(options.wordpressThemesPath)
    : distWpThemesPath;

  /** @type {Array<{ target: 'advisoryDb' | 'dist' | 'distro' | 'wordpressPlugins' | 'wordpressThemes', path: string, bytes: number | null, fileBytes?: number | null, limit: number, level: 'ok' | 'warn' | 'fail' }>} */
  const results = [];

  // 1. 同梱 DB のサイズ検査
  if (fs.existsSync(advisoryDbPath) && fs.statSync(advisoryDbPath).isFile()) {
    const fileBytes = fs.statSync(advisoryDbPath).size;
    try {
      const raw = fs.readFileSync(advisoryDbPath, 'utf-8');
      const m = measureDbText(raw);
      const level = classifySize(m.compactBytes, SIZE_LIMITS.advisoryDb);
      results.push({
        target: 'advisoryDb',
        path: advisoryDbPath,
        bytes: m.compactBytes,
        fileBytes,
        limit: SIZE_LIMITS.advisoryDb,
        level,
      });

      // 1.1 distro 節のサイズ検査
      if (m.distroBytes !== null) {
        const distroLevel = classifySize(m.distroBytes, SIZE_LIMITS.distro);
        results.push({
          target: 'distro',
          path: advisoryDbPath,
          bytes: m.distroBytes,
          limit: SIZE_LIMITS.distro,
          level: distroLevel,
        });
      }
    } catch {
      // JSON として読めないときは fail
      results.push({
        target: 'advisoryDb',
        path: advisoryDbPath,
        bytes: null,
        fileBytes,
        limit: SIZE_LIMITS.advisoryDb,
        level: 'fail',
      });
    }
  } else {
    results.push({
      target: 'advisoryDb',
      path: advisoryDbPath,
      bytes: null,
      fileBytes: null,
      limit: SIZE_LIMITS.advisoryDb,
      level: 'fail',
    });
  }

  // 2. dist ディレクトリのサイズ検査（dist 内の data/wordpress-plugins.json と data/wordpress-themes.json は別枠で判定するため除く）
  if (fs.existsSync(distDir) && fs.statSync(distDir).isDirectory()) {
    let bytes = measureDirBytes(distDir);
    if (fs.existsSync(distWpPath) && fs.statSync(distWpPath).isFile()) {
      bytes -= fs.statSync(distWpPath).size;
    }
    if (fs.existsSync(distWpThemesPath) && fs.statSync(distWpThemesPath).isFile()) {
      bytes -= fs.statSync(distWpThemesPath).size;
    }
    const level = classifySize(bytes, SIZE_LIMITS.dist);
    results.push({
      target: 'dist',
      path: distDir,
      bytes,
      limit: SIZE_LIMITS.dist,
      level,
    });
  } else {
    results.push({
      target: 'dist',
      path: distDir,
      bytes: null,
      limit: SIZE_LIMITS.dist,
      level: 'fail',
    });
  }

  // 3. WordPress プラグイン脆弱性データのサイズ検査（存在する場合のみ判定）
  if (fs.existsSync(wordpressDataPath) && fs.statSync(wordpressDataPath).isFile()) {
    const wpBytes = fs.statSync(wordpressDataPath).size;
    results.push({
      target: 'wordpressPlugins',
      path: wordpressDataPath,
      bytes: wpBytes,
      limit: SIZE_LIMITS.wordpressPlugins,
      level: classifySize(wpBytes, SIZE_LIMITS.wordpressPlugins),
    });
  }

  // 4. WordPress テーマ脆弱性データのサイズ検査（T02 では存在する場合のみ判定）
  if (fs.existsSync(wordpressThemesPath) && fs.statSync(wordpressThemesPath).isFile()) {
    const wpThemeBytes = fs.statSync(wordpressThemesPath).size;
    results.push({
      target: 'wordpressThemes',
      path: wordpressThemesPath,
      bytes: wpThemeBytes,
      limit: SIZE_LIMITS.wordpressThemes,
      level: classifySize(wpThemeBytes, SIZE_LIMITS.wordpressThemes),
    });
  }

  const ok = results.every((r) => r.level !== 'fail');
  return { ok, results };
}

/**
 * CLI コマンドライン引数をパースする
 * @param {string[]} args
 * @returns {{ advisoryDbPath?: string, distDir?: string, baseDbPath?: string, mdPath?: string, wordpressDataPath?: string, wordpressThemesPath?: string }}
 */
function parseArgs(args) {
  const options = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--db' && i + 1 < args.length) {
      options.advisoryDbPath = path.resolve(args[++i]);
    } else if (args[i] === '--dist' && i + 1 < args.length) {
      options.distDir = path.resolve(args[++i]);
    } else if (args[i] === '--base-db' && i + 1 < args.length) {
      options.baseDbPath = path.resolve(args[++i]);
    } else if (args[i] === '--md' && i + 1 < args.length) {
      options.mdPath = path.resolve(args[++i]);
    } else if (args[i] === '--wp' && i + 1 < args.length) {
      options.wordpressDataPath = path.resolve(args[++i]);
    } else if (args[i] === '--wp-themes' && i + 1 < args.length) {
      options.wordpressThemesPath = path.resolve(args[++i]);
    }
  }
  return options;
}

/** CLI として直接実行されたかを判定する */
function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    const scriptPath = fs.realpathSync(process.argv[1]);
    return import.meta.url === pathToFileURL(scriptPath).href;
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
}

/** CLI メイン実行関数 */
function main() {
  const options = parseArgs(process.argv.slice(2));
  const report = checkSizes(options);

  for (const res of report.results) {
    if (res.bytes === null) {
      const msg = res.fileBytes !== undefined && res.fileBytes !== null
        ? `JSON として読めないか、破損しています: ${res.path}`
        : `対象ファイルまたはディレクトリが存在しません: ${res.path}`;
      console.error(`::error file=${res.path}::[${res.target}] ${msg}`);
    } else {
      const sizeInfo = res.target === 'advisoryDb' && res.fileBytes !== undefined && res.fileBytes !== null
        ? `${res.bytes} bytes（空白なし。整形済み ${res.fileBytes} bytes）`
        : `${res.bytes} bytes`;

      if (res.level === 'fail') {
        console.error(
          `::error file=${res.path}::[${res.target}] サイズが上限を超えています: ${sizeInfo} (上限: ${res.limit} bytes)`
        );
      } else if (res.level === 'warn') {
        console.warn(
          `::warning file=${res.path}::[${res.target}] サイズが上限の80%を超えています: ${sizeInfo} (上限: ${res.limit} bytes)`
        );
      } else {
        console.log(`[${res.target}] OK: ${sizeInfo} (上限: ${res.limit} bytes)`);
      }
    }
  }

  if (!report.results.some((r) => r.target === 'wordpressPlugins')) {
    console.log('[wordpressPlugins] WordPress 用のデータがありません（大きさの判定はしません）');
  }
  if (!report.results.some((r) => r.target === 'wordpressThemes')) {
    console.log('[wordpressThemes] WordPress テーマ用のデータがありません（大きさの判定はしません）');
  }

  if (options.mdPath) {
    let currentMeasure = null;
    const advisoryDbPath = options.advisoryDbPath || path.join(REPO_ROOT, 'src', 'detection', 'advisory-db.json');
    try {
      if (fs.existsSync(advisoryDbPath) && fs.statSync(advisoryDbPath).isFile()) {
        const text = fs.readFileSync(advisoryDbPath, 'utf-8');
        currentMeasure = measureDbText(text);
      }
    } catch {
      currentMeasure = null;
    }

    let previousMeasure = null;
    if (options.baseDbPath) {
      try {
        if (fs.existsSync(options.baseDbPath) && fs.statSync(options.baseDbPath).isFile()) {
          const text = fs.readFileSync(options.baseDbPath, 'utf-8');
          previousMeasure = measureDbText(text);
        }
      } catch {
        previousMeasure = null;
      }
    }

    const mdContent = renderSizeDiffMarkdown(currentMeasure, previousMeasure);
    fs.mkdirSync(path.dirname(options.mdPath), { recursive: true });
    fs.writeFileSync(options.mdPath, mdContent, 'utf-8');
  }

  process.exit(report.ok ? 0 : 1);
}

if (isMainModule()) {
  main();
}
