#!/usr/bin/env node
/**
 * Web Technology & Security Inspector
 * WordPress プラグイン脆弱性データ差分・分類スクリプト (scripts/advisories/diff-wordpress.mjs)
 */

const CLASSIFICATION_RANK = { none: 0, minor: 1, major: 2 };

/**
 * 2 つの変更分類（none / minor / major）のうち大きいほうを返す。
 * @param {'none' | 'minor' | 'major'} a
 * @param {'none' | 'minor' | 'major'} b
 * @returns {'none' | 'minor' | 'major'}
 */
export function mergeClassification(a, b) {
  const rankA = CLASSIFICATION_RANK[a] ?? 0;
  const rankB = CLASSIFICATION_RANK[b] ?? 0;
  if (rankA >= rankB) {
    return rankA > 0 ? a : 'none';
  }
  return b;
}

/**
 * plugins マップ内の総記録数を数える。
 * @param {any} data
 * @returns {number}
 */
function countRecords(data) {
  const plugins = data?.plugins;
  if (!plugins || typeof plugins !== 'object' || Array.isArray(plugins)) return 0;
  let total = 0;
  for (const recs of Object.values(plugins)) {
    if (Array.isArray(recs)) total += recs.length;
  }
  return total;
}

/**
 * plugins マップを `${slug}\u0000${id22}` キーの Map に索引化する。
 * @param {any} data
 * @returns {Map<string, any>}
 */
function indexRecords(data) {
  const map = new Map();
  const plugins = data?.plugins;
  if (!plugins || typeof plugins !== 'object' || Array.isArray(plugins)) return map;
  for (const [slug, recs] of Object.entries(plugins)) {
    if (!Array.isArray(recs)) continue;
    for (const rec of recs) {
      if (Array.isArray(rec) && typeof rec[0] === 'string') {
        map.set(`${slug}\u0000${rec[0]}`, rec);
      }
    }
  }
  return map;
}

/**
 * WordPress プラグイン脆弱性データの前後差分を計算し、none / minor / major を判定する。
 * @param {any} base
 * @param {any} head
 * @param {{ baseBytes?: number, headBytes?: number, fetchFailed?: boolean }} [options]
 */
export function diffWordPressData(base, head, options = {}) {
  const { baseBytes, headBytes, fetchFailed = false } = options;
  /** @type {string[]} */
  const reasonsMajor = [];

  const size = {
    before: typeof baseBytes === 'number' && Number.isFinite(baseBytes) ? baseBytes : null,
    after: typeof headBytes === 'number' && Number.isFinite(headBytes) ? headBytes : null,
  };

  if (!base) {
    const headSlugs = head?.plugins && typeof head.plugins === 'object' ? Object.keys(head.plugins).length : 0;
    const headRecords = countRecords(head);
    if (!head) {
      reasonsMajor.push('WordPress 用のデータがありません');
    }
    if (fetchFailed) {
      reasonsMajor.push('Wordfence のデータの取得に失敗しました（前回のデータを使っています）');
    }
    const hasChanges = headSlugs > 0 || headRecords > 0;
    const classification = reasonsMajor.length > 0 ? 'major' : hasChanges ? 'minor' : 'none';
    return {
      classification,
      reasonsMajor,
      slugs: { added: headSlugs, removed: 0 },
      records: { added: headRecords, removed: 0, changed: 0 },
      patchedChanged: 0,
      size,
      base: null,
      head: head ? { schemaVersion: head.schemaVersion, recordCount: headRecords, fetchedAt: head.fetchedAt } : null,
    };
  }

  const basePlugins = base.plugins && typeof base.plugins === 'object' ? base.plugins : {};
  const headPlugins = head?.plugins && typeof head.plugins === 'object' ? head.plugins : {};
  const baseSlugSet = new Set(Object.keys(basePlugins));
  const headSlugSet = new Set(Object.keys(headPlugins));

  let slugsAdded = 0;
  let slugsRemoved = 0;
  for (const s of headSlugSet) {
    if (!baseSlugSet.has(s)) slugsAdded++;
  }
  for (const s of baseSlugSet) {
    if (!headSlugSet.has(s)) slugsRemoved++;
  }

  const baseMap = indexRecords(base);
  const headMap = indexRecords(head);

  let recordsAdded = 0;
  let recordsRemoved = 0;
  let recordsChanged = 0;
  let patchedChanged = 0;

  for (const [k, hRec] of headMap) {
    if (!baseMap.has(k)) {
      recordsAdded++;
    } else {
      const bRec = baseMap.get(k);
      if (JSON.stringify(bRec) !== JSON.stringify(hRec)) {
        recordsChanged++;
        if (JSON.stringify(bRec[4]) !== JSON.stringify(hRec[4])) {
          patchedChanged++;
        }
      }
    }
  }
  for (const k of baseMap.keys()) {
    if (!headMap.has(k)) {
      recordsRemoved++;
    }
  }

  const baseCount = countRecords(base);
  const headCount = countRecords(head);

  if (!head) {
    reasonsMajor.push('WordPress 用のデータがありません');
  } else {
    if (baseCount > 0 && headCount < baseCount * 0.95) {
      reasonsMajor.push(`記録数が 5% を超えて減少しました (${baseCount} → ${headCount} 件)`);
    }
    if (size.before !== null && size.before > 0 && size.after !== null && size.after > size.before * 1.5) {
      reasonsMajor.push(`データサイズが 1.5 倍を超えました (${size.before} → ${size.after} bytes)`);
    }
    if (base.schemaVersion !== head.schemaVersion) {
      reasonsMajor.push(`schemaVersion が変更されました (${base.schemaVersion ?? '(未定義)'} → ${head.schemaVersion ?? '(未定義)'})`);
    }
    if (JSON.stringify(base.notice) !== JSON.stringify(head.notice)) {
      reasonsMajor.push('WordPress 用のデータの notice（著作権表示・許諾文）が変わりました。規約の変更の知らせなので、規約を読み直してください');
    }
  }

  if (fetchFailed) {
    reasonsMajor.push('Wordfence のデータの取得に失敗しました（前回のデータを使っています）');
  }

  const hasChanges = slugsAdded > 0 || slugsRemoved > 0 || recordsAdded > 0 || recordsRemoved > 0 || recordsChanged > 0;
  const classification = reasonsMajor.length > 0 ? 'major' : hasChanges ? 'minor' : 'none';

  return {
    classification,
    reasonsMajor,
    slugs: { added: slugsAdded, removed: slugsRemoved },
    records: { added: recordsAdded, removed: recordsRemoved, changed: recordsChanged },
    patchedChanged,
    size,
    base: { schemaVersion: base.schemaVersion, recordCount: baseCount, fetchedAt: base.fetchedAt },
    head: head ? { schemaVersion: head.schemaVersion, recordCount: headCount, fetchedAt: head.fetchedAt } : null,
  };
}

/**
 * WordPress プラグイン脆弱性データの差分を PR 本文向けの Markdown に整形する。
 * @param {ReturnType<typeof diffWordPressData>} diff
 * @returns {string}
 */
export function renderWordPressDiffMarkdown(diff) {
  const esc = (v) => String(v).replace(/\|/g, '\\|');
  const fmtBytes = (v) => (typeof v === 'number' ? `${v} bytes` : '不明');
  const lines = [
    '### WordPress プラグインの脆弱性データ（Wordfence）',
    '',
    `- 分類: **${esc(diff.classification)}**`,
    `- プラグイン slug: 追加 ${diff.slugs.added} / 削除 ${diff.slugs.removed}`,
    `- 脆弱性記録: 追加 ${diff.records.added} / 削除 ${diff.records.removed} / 変更 ${diff.records.changed}（うち修正版の変更 ${diff.patchedChanged}）`,
    `- サイズ: ${esc(fmtBytes(diff.size?.before))} → ${esc(fmtBytes(diff.size?.after))}`,
  ];
  if (diff.reasonsMajor.length > 0) {
    lines.push('', '#### ⚠️ 要レビュー理由（WordPress）');
    for (const reason of diff.reasonsMajor) {
      lines.push(`- ${reason}`);
    }
  }
  return `${lines.join('\n')}\n`;
}
