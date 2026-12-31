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
 * 指定マップ（plugins または themes）内の総記録数を数える。
 * @param {any} data
 * @param {'plugins' | 'themes'} mapKey
 * @returns {number}
 */
function countRecords(data, mapKey) {
  const mapObj = data?.[mapKey];
  if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return 0;
  let total = 0;
  for (const recs of Object.values(mapObj)) {
    if (Array.isArray(recs)) total += recs.length;
  }
  return total;
}

/**
 * 指定マップ（plugins または themes）を `${slug}\u0000${id22}` キーの Map に索引化する。
 * @param {any} data
 * @param {'plugins' | 'themes'} mapKey
 * @returns {Map<string, any>}
 */
function indexRecords(data, mapKey) {
  const map = new Map();
  const mapObj = data?.[mapKey];
  if (!mapObj || typeof mapObj !== 'object' || Array.isArray(mapObj)) return map;
  for (const [slug, recs] of Object.entries(mapObj)) {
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
 * WordPress プラグインまたはテーマの脆弱性データの前後差分を計算し、none / minor / major を判定する。
 * @param {any} base
 * @param {any} head
 * @param {{ baseBytes?: number, headBytes?: number, fetchFailed?: boolean }} options
 * @param {{ mapKey: 'plugins' | 'themes', label: string }} config
 */
function diffWordPressDataByKind(base, head, options, config) {
  const { mapKey, label } = config;
  const { baseBytes, headBytes, fetchFailed = false } = options;
  /** @type {string[]} */
  const reasonsMajor = [];

  const size = {
    before: typeof baseBytes === 'number' && Number.isFinite(baseBytes) ? baseBytes : null,
    after: typeof headBytes === 'number' && Number.isFinite(headBytes) ? headBytes : null,
  };

  if (!base) {
    const headSlugs = head?.[mapKey] && typeof head[mapKey] === 'object' && !Array.isArray(head[mapKey]) ? Object.keys(head[mapKey]).length : 0;
    const headRecords = countRecords(head, mapKey);
    if (!head) {
      reasonsMajor.push(`${label}がありません`);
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

  const baseMapObj = base[mapKey] && typeof base[mapKey] === 'object' && !Array.isArray(base[mapKey]) ? base[mapKey] : {};
  const headMapObj = head?.[mapKey] && typeof head[mapKey] === 'object' && !Array.isArray(head[mapKey]) ? head[mapKey] : {};
  const baseSlugSet = new Set(Object.keys(baseMapObj));
  const headSlugSet = new Set(Object.keys(headMapObj));

  let slugsAdded = 0;
  let slugsRemoved = 0;
  for (const s of headSlugSet) {
    if (!baseSlugSet.has(s)) slugsAdded++;
  }
  for (const s of baseSlugSet) {
    if (!headSlugSet.has(s)) slugsRemoved++;
  }

  const baseMap = indexRecords(base, mapKey);
  const headMap = indexRecords(head, mapKey);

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

  const baseCount = countRecords(base, mapKey);
  const headCount = countRecords(head, mapKey);

  if (!head) {
    reasonsMajor.push(`${label}がありません`);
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
      reasonsMajor.push(`${label}の notice（著作権表示・許諾文）が変わりました。規約の変更の知らせなので、規約を読み直してください`);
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
 * WordPress プラグイン脆弱性データの前後差分を計算し、none / minor / major を判定する。
 * @param {any} base
 * @param {any} head
 * @param {{ baseBytes?: number, headBytes?: number, fetchFailed?: boolean }} [options]
 */
export function diffWordPressData(base, head, options = {}) {
  return diffWordPressDataByKind(base, head, options, {
    mapKey: 'plugins',
    label: 'WordPress 用のデータ',
  });
}

/**
 * WordPress テーマ脆弱性データの前後差分を計算し、none / minor / major を判定する。
 * @param {any} base
 * @param {any} head
 * @param {{ baseBytes?: number, headBytes?: number, fetchFailed?: boolean }} [options]
 */
export function diffWordPressThemeData(base, head, options = {}) {
  return diffWordPressDataByKind(base, head, options, {
    mapKey: 'themes',
    label: 'WordPress テーマのデータ',
  });
}

/**
 * WordPress プラグインまたはテーマ脆弱性データの差分を PR 本文向けの Markdown に整形する。
 * @param {ReturnType<typeof diffWordPressData>} diff
 * @param {{ heading: string, slugLabel: string, reviewHeading: string }} labels
 * @returns {string}
 */
function renderWordPressDiffMarkdownWithLabels(diff, labels) {
  const esc = (v) => String(v).replace(/\|/g, '\\|');
  const fmtBytes = (v) => (typeof v === 'number' ? `${v} bytes` : '不明');
  const lines = [
    labels.heading,
    '',
    `- 分類: **${esc(diff.classification)}**`,
    `- ${labels.slugLabel}: 追加 ${diff.slugs.added} / 削除 ${diff.slugs.removed}`,
    `- 脆弱性記録: 追加 ${diff.records.added} / 削除 ${diff.records.removed} / 変更 ${diff.records.changed}（うち修正版の変更 ${diff.patchedChanged}）`,
    `- サイズ: ${esc(fmtBytes(diff.size?.before))} → ${esc(fmtBytes(diff.size?.after))}`,
  ];
  if (diff.reasonsMajor.length > 0) {
    lines.push('', labels.reviewHeading);
    for (const reason of diff.reasonsMajor) {
      lines.push(`- ${reason}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

/**
 * WordPress プラグイン脆弱性データの差分を PR 本文向けの Markdown に整形する。
 * @param {ReturnType<typeof diffWordPressData>} diff
 * @returns {string}
 */
export function renderWordPressDiffMarkdown(diff) {
  return renderWordPressDiffMarkdownWithLabels(diff, {
    heading: '### WordPress プラグインの脆弱性データ（Wordfence）',
    slugLabel: 'プラグイン slug',
    reviewHeading: '#### ⚠️ 要レビュー理由（WordPress）',
  });
}

/**
 * WordPress テーマ脆弱性データの差分を PR 本文向けの Markdown に整形する。
 * @param {ReturnType<typeof diffWordPressThemeData>} diff
 * @returns {string}
 */
export function renderWordPressThemeDiffMarkdown(diff) {
  return renderWordPressDiffMarkdownWithLabels(diff, {
    heading: '### WordPress テーマの脆弱性データ（Wordfence）',
    slugLabel: 'テーマ slug',
    reviewHeading: '#### ⚠️ 要レビュー理由（WordPress テーマ）',
  });
}
