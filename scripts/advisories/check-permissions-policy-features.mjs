#!/usr/bin/env node
/**
 * Web Technology & Security Inspector
 * Permissions-Policy 機能名の一覧 (permissions-policy-features.json) の週次照合 (scripts/advisories/check-permissions-policy-features.mjs)
 *
 * W3C の features.md (https://raw.githubusercontent.com/w3c/webappsec-permissions-policy/main/features.md) と
 * src/shared/permissions-policy-features.json を突き合わせ、追加・削除・区分の移動を報告する。
 * 一覧のファイルは一切書き換えない。結果は build-report.json の permissionsPolicyFeaturesDrift に記録する。
 */

import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { PATHS, ROOT_DIR, writeJson } from './lib/util.mjs';

/** 取得先（原文の Markdown） */
export const FEATURES_MD_URL = 'https://raw.githubusercontent.com/w3c/webappsec-permissions-policy/main/features.md';

/** 区分（src の JSON の categories のキーと同じ） */
export const FEATURE_CATEGORIES = ['standardized', 'proposed', 'experimental', 'retired'];

/**
 * features.md から区分ごとの機能名を抜き出す。例外を出さない。
 *
 * @param {unknown} markdown
 * @returns {{ categories: Record<'standardized'|'proposed'|'experimental'|'retired', string[]>, missingHeadings: string[] }}
 *   missingHeadings は見つからなかった区分のキー（例 ['retired']）。文字列でない入力・空文字は 4 つすべて。
 */
export function parseFeaturesMarkdown(markdown) {
  const categories = {
    standardized: [],
    proposed: [],
    experimental: [],
    retired: [],
  };

  if (typeof markdown !== 'string' || markdown.trim() === '') {
    return {
      categories,
      missingHeadings: [...FEATURE_CATEGORIES],
    };
  }

  const lines = markdown.split(/\r?\n/);
  const foundHeadings = new Set();
  let currentCat = null;

  const headingRe = /^##\s+(Standardized|Proposed|Experimental|Retired)\s+Features\s*$/i;
  const anyHeadingRe = /^#{1,2}\s/;

  for (const line of lines) {
    const headingMatch = line.match(headingRe);
    if (headingMatch) {
      const catKey = headingMatch[1].toLowerCase();
      currentCat = catKey;
      foundHeadings.add(catKey);
      continue;
    }

    if (anyHeadingRe.test(line)) {
      currentCat = null;
      continue;
    }

    if (currentCat && line.trimStart().startsWith('|')) {
      const trimmed = line.trimStart();
      const nextPipe = trimmed.indexOf('|', 1);
      const col1 = nextPipe >= 0 ? trimmed.slice(1, nextPipe) : trimmed.slice(1);

      const codeMatch = col1.match(/`([^`]+)`/);
      if (codeMatch) {
        const rawName = codeMatch[1].trim();
        if (/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(rawName)) {
          if (!categories[currentCat].includes(rawName)) {
            categories[currentCat].push(rawName);
          }
        }
      }
    }
  }

  const missingHeadings = FEATURE_CATEGORIES.filter((c) => !foundHeadings.has(c));

  return {
    categories,
    missingHeadings,
  };
}

/**
 * 一覧（local）と features.md（upstream）の差。どちらも区分 → 名前の配列。
 *
 * @param {Record<string, string[]>} local
 * @param {Record<string, string[]>} upstream
 * @returns {{ added: {name: string, category: string}[], removed: {name: string, category: string}[], moved: {name: string, from: string, to: string}[] }}
 *   このちょうど 3 つのキーだけを返す（テストは toEqual で比べる）。並び順は問わない。
 */
export function compareFeatureLists(local, upstream) {
  const localMap = new Map();
  if (local && typeof local === 'object') {
    for (const cat of FEATURE_CATEGORIES) {
      const list = Array.isArray(local[cat]) ? local[cat] : [];
      for (const name of list) {
        if (typeof name === 'string' && !localMap.has(name)) {
          localMap.set(name, cat);
        }
      }
    }
  }

  const upstreamMap = new Map();
  if (upstream && typeof upstream === 'object') {
    for (const cat of FEATURE_CATEGORIES) {
      const list = Array.isArray(upstream[cat]) ? upstream[cat] : [];
      for (const name of list) {
        if (typeof name === 'string' && !upstreamMap.has(name)) {
          upstreamMap.set(name, cat);
        }
      }
    }
  }

  const added = [];
  const removed = [];
  const moved = [];

  for (const [name, upCat] of upstreamMap.entries()) {
    if (!localMap.has(name)) {
      added.push({ name, category: upCat });
    } else {
      const locCat = localMap.get(name);
      if (locCat !== upCat) {
        moved.push({ name, from: locCat, to: upCat });
      }
    }
  }

  for (const [name, locCat] of localMap.entries()) {
    if (!upstreamMap.has(name)) {
      removed.push({ name, category: locCat });
    }
  }

  return { added, removed, moved };
}

/**
 * テキストを取得する関数を作る。再試行はしない（週次で、失敗は警告だけのため）。
 *
 * @param {{ fetchImpl?: typeof fetch, timeoutMs?: number }} [options]
 * @returns {(url: string) => Promise<string>} HTTP の状態が 2xx でなければ Error を投げる。Content-Type は見ない。本文が 5 MiB を超えたら Error
 */
export function createFetchText(options = {}) {
  const timeoutMs = typeof options.timeoutMs === 'number' ? options.timeoutMs : 60_000;
  const maxBytes = 5 * 1024 * 1024; // 5 MiB

  return async (url) => {
    const fetchImpl = options.fetchImpl || globalThis.fetch;
    if (typeof fetchImpl !== 'function') {
      throw new Error('fetch 関数が利用できません');
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const res = await fetchImpl(url, { signal: controller.signal });
      if (!res.ok) {
        throw new Error(`HTTP ${res.status}: ${res.statusText || 'エラー'}`);
      }

      const text = await res.text();
      const byteLength = Buffer.byteLength(text, 'utf-8');
      if (byteLength > maxBytes) {
        throw new Error(`本文サイズが制限 (5 MiB) を超えています: ${byteLength} bytes`);
      }
      return text;
    } finally {
      clearTimeout(timer);
    }
  };
}

/**
 * 突き合わせ。例外を出さない（reject しない）。localList は変更しない。
 *
 * @param {{ localList: { sourceUrl?: string, checkedAt?: string, categories: Record<string, string[]> }, fetchText: (url: string) => Promise<string>, now?: Date, sourceUrl?: string }} params
 * @returns {Promise<PermissionsPolicyFeaturesDrift>}
 */
export async function checkPermissionsPolicyFeatures(params) {
  const now = params?.now instanceof Date ? params.now : new Date();
  const sourceUrl = typeof params?.sourceUrl === 'string' ? params.sourceUrl : FEATURES_MD_URL;
  const checkedAt = now.toISOString();
  const localList = params?.localList;
  const localCheckedAt = typeof localList?.checkedAt === 'string' ? localList.checkedAt : null;

  const buildFallback = (errorMsg) => {
    const cleanError = String(errorMsg || '照合でエラーが発生しました').slice(0, 200);
    return {
      checkedAt,
      status: 'unchecked',
      sourceUrl,
      localCheckedAt,
      counts: { added: 0, removed: 0, moved: 0 },
      added: [],
      removed: [],
      moved: [],
      error: cleanError,
    };
  };

  try {
    if (!localList || typeof localList !== 'object' || !localList.categories || typeof localList.categories !== 'object') {
      return buildFallback('機能名の一覧 (localList) の形式が不正です');
    }
    for (const cat of FEATURE_CATEGORIES) {
      if (!Array.isArray(localList.categories[cat])) {
        return buildFallback(`localList.categories.${cat} が配列ではありません`);
      }
    }

    if (typeof params?.fetchText !== 'function') {
      return buildFallback('fetchText 関数が渡されていません');
    }

    let markdown;
    try {
      markdown = await params.fetchText(sourceUrl);
    } catch (err) {
      return buildFallback(`features.md の取得に失敗しました: ${err?.message || err}`);
    }

    if (typeof markdown !== 'string' || markdown.trim() === '') {
      return buildFallback('features.md の取得結果が空または文字列ではありません');
    }

    const parsed = parseFeaturesMarkdown(markdown);
    if (parsed.missingHeadings.length > 0) {
      return buildFallback(`必要な見出しが見つかりません: ${parsed.missingHeadings.join(', ')} Features 見出し`);
    }

    for (const cat of FEATURE_CATEGORIES) {
      if (!parsed.categories[cat] || parsed.categories[cat].length === 0) {
        return buildFallback(`区分 ${cat} の機能名が 0 件です`);
      }
    }

    const diff = compareFeatureLists(localList.categories, parsed.categories);
    const counts = {
      added: diff.added.length,
      removed: diff.removed.length,
      moved: diff.moved.length,
    };
    const hasDrift = counts.added > 0 || counts.removed > 0 || counts.moved > 0;
    const status = hasDrift ? 'drift' : 'none';

    return {
      checkedAt,
      status,
      sourceUrl,
      localCheckedAt,
      counts,
      added: diff.added,
      removed: diff.removed,
      moved: diff.moved,
    };
  } catch (err) {
    return buildFallback(`照合処理で予期しない例外が発生しました: ${err?.message || err}`);
  }
}

/**
 * build-report.json に permissionsPolicyFeaturesDrift を書き出す
 *
 * @param {string} reportPath
 * @param {object} drift
 */
function writeFeaturesDriftToReport(reportPath, drift) {
  let report = {};
  if (fs.existsSync(reportPath)) {
    try {
      report = JSON.parse(fs.readFileSync(reportPath, 'utf-8'));
      if (!report || typeof report !== 'object' || Array.isArray(report)) {
        report = {};
      }
    } catch {
      report = {};
    }
  }
  report.permissionsPolicyFeaturesDrift = drift;
  writeJson(reportPath, report);
}

/**
 * 一覧のファイルを読み、突き合わせ、build-report.json の permissionsPolicyFeaturesDrift に記録する。例外を出さない。
 * 一覧のファイルには書き込まない。build-report.json のほかのキーは残す。
 *
 * @param {{ featuresPath?: string, reportPath?: string, fetchText: Function, now?: Date, log?: (msg: string) => void }} params
 * @returns {Promise<PermissionsPolicyFeaturesDrift>}
 */
export async function runPermissionsPolicyFeaturesCheck(params) {
  const now = params?.now instanceof Date ? params.now : new Date();
  const featuresPath = params?.featuresPath || path.join(ROOT_DIR, 'src', 'shared', 'permissions-policy-features.json');
  const reportPath = params?.reportPath || PATHS.buildReport;
  const log = typeof params?.log === 'function' ? params.log : () => {};

  let localList;
  try {
    if (!fs.existsSync(featuresPath)) {
      throw new Error(`機能名一覧ファイルが存在しません: ${featuresPath}`);
    }
    localList = JSON.parse(fs.readFileSync(featuresPath, 'utf-8'));
    if (!localList || typeof localList !== 'object') {
      throw new Error('機能名一覧の形式が不正です');
    }
  } catch (err) {
    const fallbackResult = {
      checkedAt: now.toISOString(),
      status: 'unchecked',
      sourceUrl: FEATURES_MD_URL,
      localCheckedAt: null,
      counts: { added: 0, removed: 0, moved: 0 },
      added: [],
      removed: [],
      moved: [],
      error: `一覧の読み込みに失敗しました: ${err?.message || err}`.slice(0, 200),
    };
    try {
      writeFeaturesDriftToReport(reportPath, fallbackResult);
    } catch {
      // レポート書き込み例外も無視
    }
    return fallbackResult;
  }

  let result;
  try {
    result = await checkPermissionsPolicyFeatures({
      localList,
      fetchText: params?.fetchText,
      now,
    });
  } catch (err) {
    result = {
      checkedAt: now.toISOString(),
      status: 'unchecked',
      sourceUrl: FEATURES_MD_URL,
      localCheckedAt: typeof localList?.checkedAt === 'string' ? localList.checkedAt : null,
      counts: { added: 0, removed: 0, moved: 0 },
      added: [],
      removed: [],
      moved: [],
      error: `突き合わせ処理で予期しない例外が発生しました: ${err?.message || err}`.slice(0, 200),
    };
  }

  try {
    writeFeaturesDriftToReport(reportPath, result);
  } catch (err) {
    log(`[runPermissionsPolicyFeaturesCheck] build-report.json の更新に失敗しました: ${err?.message || err}`);
  }

  return result;
}

/**
 * CLI メイン実行処理
 */
async function main() {
  try {
    const fetchText = createFetchText({ fetchImpl: globalThis.fetch });
    const result = await runPermissionsPolicyFeaturesCheck({
      fetchText,
      now: new Date(),
      log: console.log,
    });

    console.log(
      `[check-permissions-policy-features] status=${result.status} added=${result.counts.added} removed=${result.counts.removed} moved=${result.counts.moved}`
    );

    if (result.status === 'none') {
      console.log('機能名の一覧と features.md にずれなし');
    } else if (result.status === 'drift') {
      console.log('::warning::機能名の一覧 (permissions-policy-features.json) と features.md にずれがあります');
      for (const item of result.added) {
        console.log(`  追加: ${item.name} (${item.category})`);
      }
      for (const item of result.removed) {
        console.log(`  削除: ${item.name} (${item.category})`);
      }
      for (const item of result.moved) {
        console.log(`  移動: ${item.name} ${item.from} → ${item.to}`);
      }
    } else if (result.status === 'unchecked') {
      console.log(`::warning::機能名の一覧の照合が未確認です: ${result.error}`);
    }
  } catch (err) {
    console.error(`[check-permissions-policy-features] エラー: ${err?.message || err}`);
  } finally {
    process.exit(0);
  }
}

try {
  if (process.argv[1] && import.meta.url === pathToFileURL(fs.realpathSync(process.argv[1])).href) {
    main();
  }
} catch {
  if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main();
  }
}
