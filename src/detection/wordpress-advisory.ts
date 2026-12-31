/**
 * Web Technology & Security Inspector
 * WordPress プラグイン・テーマの脆弱性データ照合 (src/detection/wordpress-advisory.ts)
 *
 * 検出済みの WordPress プラグイン・テーマ配列を同梱データの記録と突き合わせ、
 * 各項目の照合状態（要確認・未該当・版不明・対象外・利用不可）を付与する（v1.8.6 T03 / §5.2、v1.8.8 T03 / §5.1）。
 * 通信・ブラウザ拡張 API・動的インポートは行わない。
 */

import type {
  WpAdvisoryNotice,
  WpExtensionInfo,
  WpPluginAdvisoryMatch,
  WpPluginAssessment,
} from '../shared/types';
import { compareWordPressVersions } from './wordpress-version';

/** §4.1 の範囲タプル: [下限版, 下限を含むなら 1, 上限版, 上限を含むなら 1] */
export type WordPressPluginRange = [string, number, string, number];

/** §4.1 の記録タプル: [id22, CVE(接頭辞除く)または0, CVSSまたは0, 範囲配列, 修正版配列, informational(1|0)] */
export type WordPressPluginRecord = [
  string,
  string | number,
  number,
  WordPressPluginRange[],
  string[],
  number,
];

/** 同梱する WordPress プラグイン脆弱性データの構造（§4.1） */
export interface WordPressPluginData {
  schemaVersion: number;
  fetchedAt: string;
  pluginCount: number;
  recordCount: number;
  digest: string;
  notice: WpAdvisoryNotice;
  plugins: Record<string, WordPressPluginRecord[]>;
}

/** 同梱する WordPress テーマ脆弱性データの構造（plugins.json と同じ形。pluginCount → themeCount、plugins → themes） */
export interface WordPressThemeData {
  schemaVersion: number;
  fetchedAt: string;
  themeCount: number;
  recordCount: number;
  digest: string;
  notice: WpAdvisoryNotice;
  themes: Record<string, WordPressPluginRecord[]>;
}

export const WORDPRESS_PLUGIN_DATA_SCHEMA_VERSION = 1;
export const WP_PLUGIN_MATCHED_LIMIT = 10;

const BASE64URL_22_RE = /^[A-Za-z0-9_-]{22}$/;
const CVE_PARTS_RE = /^CVE-(\d+)-(\d+)$/;
const LEADING_ZEROS_RE = /^0+/;

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * 22 文字の base64url 形式の識別子を 36 文字の小文字 UUID へ変換する。
 */
function id22ToUuid(id22: string): string {
  const base64 = `${id22.replace(/-/g, '+').replace(/_/g, '/')}==`;
  const bin = atob(base64);
  let hex = '';
  for (let i = 0; i < bin.length; i++) {
    hex += bin.charCodeAt(i).toString(16).padStart(2, '0');
  }
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * 同梱 WordPress 脆弱性データ（プラグイン・テーマ共通）のヘッダ部・著作権表示が有効な構造かを検証する。
 */
function hasValidWordPressAdvisoryHeader(value: unknown): value is Record<string, unknown> {
  if (!isPlainObject(value)) return false;
  if (value.schemaVersion !== WORDPRESS_PLUGIN_DATA_SCHEMA_VERSION) return false;
  if (typeof value.fetchedAt !== 'string') return false;
  if (!isPlainObject(value.notice)) return false;
  if (typeof value.notice.recordUrl !== 'string') return false;
  if (!isPlainObject(value.notice.defiant)) return false;
  if (!isPlainObject(value.notice.mitre)) return false;
  return true;
}

/**
 * 値が WordPress プラグイン脆弱性データの有効な構造かを検証する。
 */
export function isWordPressPluginData(value: unknown): value is WordPressPluginData {
  if (!hasValidWordPressAdvisoryHeader(value)) return false;
  if (!isPlainObject(value.plugins)) return false;
  return true;
}

/**
 * 値が WordPress テーマ脆弱性データの有効な構造かを検証する。
 */
export function isWordPressThemeData(value: unknown): value is WordPressThemeData {
  if (!hasValidWordPressAdvisoryHeader(value)) return false;
  if (!isPlainObject(value.themes)) return false;
  return true;
}

/**
 * 配列要素から有効な範囲タプルだけを抽出する。
 */
function extractValidRanges(rawRanges: unknown[]): WordPressPluginRange[] {
  const ranges: WordPressPluginRange[] = [];
  for (const r of rawRanges) {
    if (
      Array.isArray(r) &&
      r.length >= 4 &&
      typeof r[0] === 'string' &&
      typeof r[1] === 'number' &&
      typeof r[2] === 'string' &&
      typeof r[3] === 'number'
    ) {
      ranges.push([r[0], r[1], r[2], r[3]]);
    }
  }
  return ranges;
}

/**
 * 指定されたバージョンが単一の範囲タプルに含まれるかを判定する。
 */
function isVersionInRange(version: string, range: WordPressPluginRange): boolean {
  const [minVer, minInc, maxVer, maxInc] = range;
  if (minVer !== '*') {
    const cmpMin = compareWordPressVersions(version, minVer);
    if (cmpMin < 0 || (cmpMin === 0 && minInc !== 1)) return false;
  }
  if (maxVer !== '*') {
    const cmpMax = compareWordPressVersions(version, maxVer);
    if (cmpMax > 0 || (cmpMax === 0 && maxInc !== 1)) return false;
  }
  return true;
}

/**
 * 数値文字列どうしを降順（大きい数が先）で比較する。
 */
function compareNumericDesc(a: string, b: string): number {
  const na = a.replace(LEADING_ZEROS_RE, '');
  const nb = b.replace(LEADING_ZEROS_RE, '');
  if (na.length !== nb.length) return na.length > nb.length ? -1 : 1;
  if (na !== nb) return na > nb ? -1 : 1;
  return 0;
}

/**
 * 該当記録を CVSS 降順 → CVE 新しい順（年→番号） → ID 昇順で比較する。
 */
function compareMatchedRecords(a: WpPluginAdvisoryMatch, b: WpPluginAdvisoryMatch): number {
  const cvssA = a.cvss ?? 0;
  const cvssB = b.cvss ?? 0;
  if (cvssA !== cvssB) return cvssB - cvssA;

  const cveA = a.cve ? CVE_PARTS_RE.exec(a.cve) : null;
  const cveB = b.cve ? CVE_PARTS_RE.exec(b.cve) : null;
  if (cveA && !cveB) return -1;
  if (!cveA && cveB) return 1;
  if (cveA && cveB) {
    const yearDiff = compareNumericDesc(cveA[1], cveB[1]);
    if (yearDiff !== 0) return yearDiff;
    const numDiff = compareNumericDesc(cveA[2], cveB[2]);
    if (numDiff !== 0) return numDiff;
  }

  return a.id < b.id ? -1 : a.id > b.id ? 1 : 0;
}

/**
 * 1 件の WordPress 拡張機能（プラグインまたはテーマ）に対して照合結果を算出する。
 */
function assessSingleExtension(
  ext: WpExtensionInfo,
  records: Record<string, WordPressPluginRecord[]>
): WpPluginAssessment {
  const slug = ext.name.toLowerCase();
  const rawList = Object.prototype.hasOwnProperty.call(records, slug)
    ? records[slug]
    : undefined;

  if (!Array.isArray(rawList)) {
    return { status: 'not-covered', recordedCount: 0, matchedCount: 0, matched: [] };
  }

  // 有効な形であり、かつ informational（5 番目が 1）ではない記録だけを抽出する
  const validRecords: Array<{
    id22: string;
    cveRaw: string | number;
    cvssRaw: number;
    ranges: WordPressPluginRange[];
    patchedRaw: unknown[];
  }> = [];

  for (const rec of rawList) {
    if (!Array.isArray(rec) || rec.length < 6) continue;
    if (typeof rec[0] !== 'string' || !BASE64URL_22_RE.test(rec[0])) continue;
    if (!Array.isArray(rec[3])) continue;
    if (rec[5] === 1) continue;

    validRecords.push({
      id22: rec[0],
      cveRaw: rec[1],
      cvssRaw: rec[2],
      ranges: extractValidRanges(rec[3]),
      patchedRaw: Array.isArray(rec[4]) ? rec[4] : [],
    });
  }

  if (validRecords.length === 0) {
    return { status: 'not-covered', recordedCount: 0, matchedCount: 0, matched: [] };
  }

  const recordedCount = validRecords.length;
  const hasEstimatedVersion =
    ext.versionStatus === 'estimated' &&
    typeof ext.version === 'string' &&
    ext.version.trim() !== '';

  const matchedAll: WpPluginAdvisoryMatch[] = [];

  for (const rec of validRecords) {
    const allVersions = rec.ranges.some((r) => r[0] === '*' && r[2] === '*');
    const isHit = hasEstimatedVersion
      ? rec.ranges.some((r) => isVersionInRange(ext.version as string, r))
      : allVersions;

    if (!isHit) continue;

    matchedAll.push({
      id: id22ToUuid(rec.id22),
      cve: typeof rec.cveRaw === 'string' && rec.cveRaw !== '' ? `CVE-${rec.cveRaw}` : null,
      cvss:
        typeof rec.cvssRaw === 'number' && Number.isFinite(rec.cvssRaw) && rec.cvssRaw > 0
          ? rec.cvssRaw
          : null,
      patchedVersions: rec.patchedRaw.filter((x): x is string => typeof x === 'string'),
      allVersions,
    });
  }

  matchedAll.sort(compareMatchedRecords);
  const matched = matchedAll.slice(0, WP_PLUGIN_MATCHED_LIMIT);

  const status = !hasEstimatedVersion
    ? 'version-unknown'
    : matchedAll.length > 0
      ? 'needs-review'
      : 'no-match';

  return {
    status,
    recordedCount,
    matchedCount: matchedAll.length,
    matched,
  };
}

/**
 * 拡張機能情報を変更せず、照合結果を付与した新しいオブジェクトを返す。
 */
function cloneExtensionWithAssessment(
  ext: WpExtensionInfo,
  assessment: WpPluginAssessment
): WpExtensionInfo {
  const cloned: WpExtensionInfo = { ...ext, assessment };
  if (Array.isArray(ext.versionCandidates)) {
    cloned.versionCandidates = [...ext.versionCandidates];
  }
  return cloned;
}

/**
 * 利用不可（unavailable）状態の照合結果を各要素へ付与する。
 */
function markAllUnavailable(items: readonly WpExtensionInfo[]): WpExtensionInfo[] {
  return items.map((item) =>
    cloneExtensionWithAssessment(item, {
      status: 'unavailable',
      recordedCount: 0,
      matchedCount: 0,
      matched: [],
    })
  );
}

/**
 * WordPress プラグインの一覧を同梱脆弱性データと照合し、assessment を付与して返す。
 * 入力配列および各要素オブジェクト、data は書き換えない。
 *
 * @param plugins 検出された WordPress プラグインの配列
 * @param data 読み込んだ WordPress プラグイン脆弱性データ（未取得・失敗時は null）
 * @returns assessment を付与した新しいプラグイン情報の配列
 */
export function assessWordPressPlugins(
  plugins: readonly WpExtensionInfo[],
  data: WordPressPluginData | null
): WpExtensionInfo[] {
  if (!isWordPressPluginData(data)) {
    return markAllUnavailable(plugins);
  }

  return plugins.map((plugin) =>
    cloneExtensionWithAssessment(plugin, assessSingleExtension(plugin, data.plugins))
  );
}

/**
 * WordPress テーマの一覧を同梱のテーマ脆弱性データと照合し、assessment を付与して返す。
 * 入力配列および各要素オブジェクト、data は書き換えない。
 * data が isWordPressThemeData でなければ（null・plugins.json の形を含む）、すべて unavailable とする。
 *
 * @param themes 検出された WordPress テーマの配列
 * @param data 読み込んだ WordPress テーマ脆弱性データ（未取得・無効時は unavailable）
 * @returns assessment を付与した新しいテーマ情報の配列
 */
export function assessWordPressThemes(
  themes: readonly WpExtensionInfo[],
  data: unknown
): WpExtensionInfo[] {
  if (!isWordPressThemeData(data)) {
    return markAllUnavailable(themes);
  }

  return themes.map((theme) =>
    cloneExtensionWithAssessment(theme, assessSingleExtension(theme, data.themes))
  );
}
