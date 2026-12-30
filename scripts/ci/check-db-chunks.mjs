#!/usr/bin/env node
/**
 * Web Technology & Security Inspector
 * 脆弱性 DB バンドル検証スクリプト (scripts/ci/check-db-chunks.mjs)
 *
 * build の後に実行し、popup.html / dashboard.html から参照される JS チャンクに
 * 脆弱性 DB (advisory-db.json) が含まれず、background/service-worker.js にのみ
 * 含まれていることを検証する (v1.8.3 T02 / F2 / H8、指示書 §4.2)。
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

const HEX64_RE = /^[0-9a-f]{64}$/i;
const ID22_RE = /^[A-Za-z0-9_-]{22}$/;

/**
 * DB（JSON を読んだ値）から印を返す。
 * integrity.digest と integrity.distroDigest のうち、/^[0-9a-f]{64}$/i に合うもの。無ければ []
 * @param {unknown} db
 * @returns {string[]}
 */
export function extractDbMarkers(db) {
  if (!db || typeof db !== 'object') return [];
  const integrity = /** @type {{ digest?: unknown, distroDigest?: unknown } | undefined} */ (
    /** @type {Record<string, unknown>} */ (db).integrity
  );
  if (!integrity || typeof integrity !== 'object') return [];

  const markers = [];
  if (typeof integrity.digest === 'string' && HEX64_RE.test(integrity.digest)) {
    markers.push(integrity.digest);
  }
  if (typeof integrity.distroDigest === 'string' && HEX64_RE.test(integrity.distroDigest)) {
    markers.push(integrity.distroDigest);
  }
  return Array.from(new Set(markers));
}

/**
 * WordPress プラグインまたはテーマの脆弱性データ（JSON を読んだ値）からチャンク混入検知用の印を返す。
 * digest（64 桁の 16 進）および先頭・末尾 slug の先頭レコード id（22 文字）を抽出する。
 * @param {unknown} data
 * @returns {string[]}
 */
export function extractWordPressDataMarkers(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return [];
  const obj = /** @type {Record<string, unknown>} */ (data);
  const markers = [];
  if (typeof obj.digest === 'string' && HEX64_RE.test(obj.digest)) {
    markers.push(obj.digest);
  }
  const mapCandidate =
    obj.plugins && typeof obj.plugins === 'object' && !Array.isArray(obj.plugins)
      ? obj.plugins
      : obj.themes && typeof obj.themes === 'object' && !Array.isArray(obj.themes)
        ? obj.themes
        : null;
  if (mapCandidate) {
    const map = /** @type {Record<string, unknown>} */ (mapCandidate);
    const slugs = Object.keys(map);
    const pickFirstId = (slug) => {
      const recs = map[slug];
      if (Array.isArray(recs) && recs.length > 0 && Array.isArray(recs[0])) {
        const id = recs[0][0];
        if (typeof id === 'string' && ID22_RE.test(id)) {
          markers.push(id);
        }
      }
    };
    if (slugs.length > 0) {
      pickFirstId(slugs[0]);
      if (slugs.length > 1) {
        pickFirstId(slugs[slugs.length - 1]);
      }
    }
  }
  return Array.from(new Set(markers));
}

/**
 * distDir の中の入口（'popup.html'・'dashboard.html'・'background/service-worker.js'）から届く JS を集める。
 * 戻り値のパスは distDir からの相対パスで、区切りは '/'。
 * chunks … 届いた JS（入口が JS ならその入口自身も含む。HTML は含まない）。
 * missing … 参照されているのに存在しない JS。
 * @param {string} distDir
 * @param {string} entry
 * @returns {{ chunks: string[], missing: string[] }}
 */
export function collectReachableChunks(distDir, entry) {
  const normalizedDist = path.resolve(distDir);
  const entryRel = entry.split(path.sep).join('/');
  const entryAbs = path.resolve(normalizedDist, ...entryRel.split('/'));

  const chunksSet = new Set();
  const missingSet = new Set();
  const visited = new Set();

  /**
   * 相対指定子を distDir からの正規化された相対パス（/区切り）に解決する
   * @param {string} baseFileAbs
   * @param {string} specifier
   * @returns {string | null}
   */
  function resolveTargetRel(baseFileAbs, specifier) {
    const cleanSpec = specifier.split('?')[0].split('#')[0].trim();
    if (/^[a-zA-Z]+:/.test(cleanSpec) || cleanSpec.startsWith('//')) {
      return null;
    }
    let targetAbs;
    if (cleanSpec.startsWith('/')) {
      targetAbs = path.resolve(normalizedDist, `.${cleanSpec}`);
    } else {
      targetAbs = path.resolve(path.dirname(baseFileAbs), cleanSpec);
    }
    const rel = path.relative(normalizedDist, targetAbs).split(path.sep).join('/');
    if (rel.startsWith('..')) return null;
    return rel;
  }

  const queue = [];

  if (entryRel.endsWith('.html')) {
    if (!fs.existsSync(entryAbs)) {
      return { chunks: [], missing: [] };
    }
    const html = fs.readFileSync(entryAbs, 'utf-8');
    // <script ... src="...">
    const scriptRe = /<script\b[^>]*\bsrc=["']([^"']+)["'][^>]*>/gi;
    let m;
    while ((m = scriptRe.exec(html)) !== null) {
      const spec = m[1];
      if (!/\.m?js(?:[?#]|$)/i.test(spec)) continue;
      const targetRel = resolveTargetRel(entryAbs, spec);
      if (targetRel) queue.push(targetRel);
    }
    // <link ... rel="modulepreload" ... href="..."> (順不同)
    const linkRe = /<link\b[^>]*>/gi;
    let linkMatch;
    while ((linkMatch = linkRe.exec(html)) !== null) {
      const tag = linkMatch[0];
      if (/\brel=["']modulepreload["']/i.test(tag)) {
        const hrefMatch = /\bhref=["']([^"']+)["']/i.test(tag) ? tag.match(/\bhref=["']([^"']+)["']/i) : null;
        if (hrefMatch) {
          const spec = hrefMatch[1];
          if (!/\.m?js(?:[?#]|$)/i.test(spec)) continue;
          const targetRel = resolveTargetRel(entryAbs, spec);
          if (targetRel) queue.push(targetRel);
        }
      }
    }
  } else if (entryRel.endsWith('.js') || entryRel.endsWith('.mjs')) {
    queue.push(entryRel);
  }

  while (queue.length > 0) {
    const curRel = queue.shift();
    if (visited.has(curRel)) continue;
    visited.add(curRel);

    const curAbs = path.resolve(normalizedDist, ...curRel.split('/'));
    if (!fs.existsSync(curAbs) || !fs.statSync(curAbs).isFile()) {
      missingSet.add(curRel);
      continue;
    }

    chunksSet.add(curRel);

    const code = fs.readFileSync(curAbs, 'utf-8');
    // コメント除去
    const noComments = code
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(^|[^:'"`])\/\/[^\n]*/g, '$1');

    // import ... from "..." / export ... from "..." / import "..."
    const staticRe = /\b(?:import|export)\b[^'"]*?['"]([^'"]+)['"]/g;
    let sm;
    while ((sm = staticRe.exec(noComments)) !== null) {
      const spec = sm[1];
      const targetRel = resolveTargetRel(curAbs, spec);
      if (targetRel && !visited.has(targetRel)) {
        queue.push(targetRel);
      }
    }

    // import("...")
    const dynamicRe = /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
    let dm;
    while ((dm = dynamicRe.exec(noComments)) !== null) {
      const spec = dm[1];
      const targetRel = resolveTargetRel(curAbs, spec);
      if (targetRel && !visited.has(targetRel)) {
        queue.push(targetRel);
      }
    }
  }

  return {
    chunks: Array.from(chunksSet),
    missing: Array.from(missingSet),
  };
}

/**
 * @typedef {Object} EntryResult
 * @property {string} entry
 * @property {boolean} expectDb
 * @property {string[]} chunks
 * @property {string[]} dbChunks
 * @property {string[]} wpChunks
 * @property {string[]} wpThemesChunks
 * @property {boolean} ok
 * @property {string} reason
 */

/**
 * @typedef {Object} CheckResult
 * @property {boolean} ok
 * @property {string} reason
 * @property {EntryResult[]} entries
 */

/**
 * options.distDir 既定は <repo>/dist、options.dbPath 既定は <repo>/src/detection/advisory-db.json、
 * options.wpDataPath 既定は <distDir>/data/wordpress-plugins.json、
 * options.wpThemesDataPath 既定は <distDir>/data/wordpress-themes.json。
 * @param {{ distDir?: string, dbPath?: string, wpDataPath?: string, wpThemesDataPath?: string }} [options]
 * @returns {CheckResult}
 */
export function checkDbChunks(options = {}) {
  const distDir = options?.distDir
    ? path.resolve(options.distDir)
    : path.join(REPO_ROOT, 'dist');
  const dbPath = options?.dbPath
    ? path.resolve(options.dbPath)
    : path.join(REPO_ROOT, 'src', 'detection', 'advisory-db.json');
  const wpDataPath = options?.wpDataPath
    ? path.resolve(options.wpDataPath)
    : path.join(distDir, 'data', 'wordpress-plugins.json');
  const wpThemesDataPath = options?.wpThemesDataPath
    ? path.resolve(options.wpThemesDataPath)
    : path.join(distDir, 'data', 'wordpress-themes.json');

  if (!fs.existsSync(distDir) || !fs.statSync(distDir).isDirectory()) {
    return {
      ok: false,
      reason: `dist ディレクトリが存在しません: ${distDir}`,
      entries: [],
    };
  }

  if (!fs.existsSync(dbPath) || !fs.statSync(dbPath).isFile()) {
    return {
      ok: false,
      reason: `DB ファイルが存在しません: ${dbPath}`,
      entries: [],
    };
  }

  let dbJson;
  try {
    dbJson = JSON.parse(fs.readFileSync(dbPath, 'utf-8'));
  } catch (err) {
    return {
      ok: false,
      reason: `DB ファイルを JSON として解析できませんでした: ${dbPath}`,
      entries: [],
    };
  }

  const markers = extractDbMarkers(dbJson);
  if (markers.length === 0) {
    return {
      ok: false,
      reason: `DB ファイルから印 (integrity digest) が取得できませんでした: ${dbPath}`,
      entries: [],
    };
  }

  if (!fs.existsSync(wpDataPath) || !fs.statSync(wpDataPath).isFile()) {
    return {
      ok: false,
      reason: `WordPress 用データファイル (wordpress-plugins.json) が存在しません: ${wpDataPath}`,
      entries: [],
    };
  }

  let wpJson;
  try {
    wpJson = JSON.parse(fs.readFileSync(wpDataPath, 'utf-8'));
  } catch (err) {
    return {
      ok: false,
      reason: `WordPress 用データファイル (wordpress-plugins.json) を JSON として解析できませんでした: ${wpDataPath}`,
      entries: [],
    };
  }

  const wpMarkers = extractWordPressDataMarkers(wpJson);
  if (wpMarkers.length === 0) {
    return {
      ok: false,
      reason: `WordPress 用データファイル (wordpress-plugins.json) から印が取得できませんでした: ${wpDataPath}`,
      entries: [],
    };
  }

  // T02: themes 用ファイルは存在しない場合はスキップする（存在する場合は解析・印抽出を必須とする）
  const allowMissingThemes = true;
  let wpThemesMarkers = [];
  if (!fs.existsSync(wpThemesDataPath) || !fs.statSync(wpThemesDataPath).isFile()) {
    if (!allowMissingThemes) {
      return {
        ok: false,
        reason: `WordPress テーマ用データファイル (wordpress-themes.json) が存在しません: ${wpThemesDataPath}`,
        entries: [],
      };
    }
  } else {
    let wpThemesJson;
    try {
      wpThemesJson = JSON.parse(fs.readFileSync(wpThemesDataPath, 'utf-8'));
    } catch {
      return {
        ok: false,
        reason: `WordPress テーマ用データファイル (wordpress-themes.json) を JSON として解析できませんでした: ${wpThemesDataPath}`,
        entries: [],
      };
    }
    wpThemesMarkers = extractWordPressDataMarkers(wpThemesJson);
    if (wpThemesMarkers.length === 0) {
      return {
        ok: false,
        reason: `WordPress テーマ用データファイル (wordpress-themes.json) から印が取得できませんでした: ${wpThemesDataPath}`,
        entries: [],
      };
    }
  }

  const entryConfigs = [
    { entry: 'popup.html', expectDb: false },
    { entry: 'dashboard.html', expectDb: false },
    { entry: 'background/service-worker.js', expectDb: true },
  ];

  /** @type {EntryResult[]} */
  const entries = [];

  for (const cfg of entryConfigs) {
    const entryAbs = path.resolve(distDir, ...cfg.entry.split('/'));
    if (!fs.existsSync(entryAbs)) {
      entries.push({
        entry: cfg.entry,
        expectDb: cfg.expectDb,
        chunks: [],
        dbChunks: [],
        wpChunks: [],
        wpThemesChunks: [],
        ok: false,
        reason: `入口ファイルが存在しません: ${cfg.entry}`,
      });
      continue;
    }

    const { chunks, missing } = collectReachableChunks(distDir, cfg.entry);
    if (missing.length > 0) {
      entries.push({
        entry: cfg.entry,
        expectDb: cfg.expectDb,
        chunks,
        dbChunks: [],
        wpChunks: [],
        wpThemesChunks: [],
        ok: false,
        reason: `${cfg.entry} から参照されているチャンクが存在しません: ${missing.join(', ')}`,
      });
      continue;
    }

    const dbChunks = [];
    const wpChunks = [];
    const wpThemesChunks = [];
    for (const chunkRel of chunks) {
      const chunkAbs = path.resolve(distDir, ...chunkRel.split('/'));
      try {
        const content = fs.readFileSync(chunkAbs, 'utf-8');
        if (markers.some((m) => content.includes(m))) {
          dbChunks.push(chunkRel);
        }
        if (wpMarkers.some((m) => content.includes(m))) {
          wpChunks.push(chunkRel);
        }
        if (wpThemesMarkers.length > 0 && wpThemesMarkers.some((m) => content.includes(m))) {
          wpThemesChunks.push(chunkRel);
        }
      } catch (err) {
        // read error
      }
    }

    const reasons = [];
    if (!cfg.expectDb) {
      if (dbChunks.length > 0) {
        reasons.push(`${cfg.entry} からたどったチャンクに DB があります: ${dbChunks.join(', ')}`);
      }
    } else {
      if (dbChunks.length === 0) {
        reasons.push(`${cfg.entry} からたどったチャンクに DB が見つかりません`);
      }
    }
    if (wpChunks.length > 0) {
      reasons.push(`${cfg.entry} からたどったチャンクに WordPress 用のデータがあります: ${wpChunks.join(', ')}`);
    }
    if (wpThemesChunks.length > 0) {
      reasons.push(`${cfg.entry} からたどったチャンクに WordPress テーマ用のデータがあります: ${wpThemesChunks.join(', ')}`);
    }

    const ok = reasons.length === 0;
    const reason = reasons.join('; ');

    entries.push({
      entry: cfg.entry,
      expectDb: cfg.expectDb,
      chunks,
      dbChunks,
      wpChunks,
      wpThemesChunks,
      ok,
      reason,
    });
  }

  const allOk = entries.every((e) => e.ok);
  const totalReason = allOk
    ? ''
    : entries
        .filter((e) => !e.ok)
        .map((e) => e.reason)
        .join('; ');

  return {
    ok: allOk,
    reason: totalReason,
    entries,
  };
}

/** CLI コマンドライン引数をパースする */
function parseArgs(args) {
  const options = {};
  for (let i = 0; i < args.length; i++) {
    if (args[i] === '--dist' && i + 1 < args.length) {
      options.distDir = path.resolve(args[++i]);
    } else if (args[i] === '--db' && i + 1 < args.length) {
      options.dbPath = path.resolve(args[++i]);
    } else if (args[i] === '--wp' && i + 1 < args.length) {
      options.wpDataPath = path.resolve(args[++i]);
    } else if (args[i] === '--wp-themes' && i + 1 < args.length) {
      options.wpThemesDataPath = path.resolve(args[++i]);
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
  const res = checkDbChunks(options);

  if (res.ok) {
    const swEntry = res.entries.find((e) => e.entry === 'background/service-worker.js');
    const swChunks = swEntry ? swEntry.dbChunks.join(', ') : 'unknown';
    console.log(
      `[db-chunks] OK: popup.html と dashboard.html に DB はありません。service worker: ${swChunks}。WordPress 用データも JS チャンクに未混入です`
    );
    process.exit(0);
  } else {
    console.error(`::error::[db-chunks] ${res.reason}`);
    process.exit(1);
  }
}

if (isMainModule()) {
  main();
}
