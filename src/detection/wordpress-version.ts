/**
 * Web Technology & Security Inspector
 * WordPress プラグインのバージョン比較 (src/detection/wordpress-version.ts)
 *
 * PHP の version_compare の規則（小文字正規化＋前方一致の特別な語、数字は # 扱い）に合わせつつ、
 * プラグインの表記揺れ対策として末尾の .0 を同じ版として扱う（v1.8.6 T03 / §5.1）。
 */

/** PHP version_compare に合わせた特別な語の順位表（小文字化した後に前方一致で判定） */
const SPECIAL_VERSION_FORMS: ReadonlyArray<readonly [string, number]> = [
  ['dev', 0],
  ['alpha', 1],
  ['a', 1],
  ['beta', 2],
  ['b', 2],
  ['rc', 3],
  ['#', 4],
  ['pl', 5],
  ['p', 5],
];

const DIGIT_RE = /^\d+$/;
const LEADING_ZEROS_RE = /^0+/;
const ZERO_ONLY_RE = /^0+$/;

/**
 * バージョン文字列を比較用の部分配列へ正規化する。
 * - 前後の空白を除去し小文字へそろえる
 * - 括弧書き（閉じ括弧なしは末尾まで）を除去する
 * - 先頭の v / v. （数字が続く場合）を除去する
 * - 非英数字の並びをドットへ置換し、数字と英字の境界にもドットを挿入する
 */
function normalizeVersionParts(raw: string): string[] {
  const s = String(raw ?? '')
    .trim()
    .toLowerCase()
    .replace(/\([^)]*\)?/g, '')
    .trim()
    .replace(/^v\.?(?=\d)/, '')
    .replace(/[^a-z0-9]+/g, '.')
    .replace(/(\d)([a-z])/g, '$1.$2')
    .replace(/([a-z])(\d)/g, '$1.$2');

  if (s === '') return [];
  return s.split('.').filter((part) => part.length > 0);
}

/**
 * 特別な語の順位を返す。表に無い文字列は -1（dev より前）を返す。
 */
function getSpecialRank(part: string): number {
  for (const [prefix, rank] of SPECIAL_VERSION_FORMS) {
    if (part.startsWith(prefix)) return rank;
  }
  return -1;
}

/**
 * 数値文字列どうしを精度を失わずに比較する。
 */
function compareNumericParts(a: string, b: string): number {
  const na = a.replace(LEADING_ZEROS_RE, '');
  const nb = b.replace(LEADING_ZEROS_RE, '');
  if (na.length !== nb.length) return na.length < nb.length ? -1 : 1;
  if (na !== nb) return na < nb ? -1 : 1;
  return 0;
}

/**
 * 同じ位置にある 2 つの部分を比較する。
 */
function comparePart(a: string, b: string): number {
  const aIsNum = DIGIT_RE.test(a);
  const bIsNum = DIGIT_RE.test(b);

  if (aIsNum && bIsNum) {
    return compareNumericParts(a, b);
  }

  // 数字と特別な語の比較では、数字側を '#'（順位 4）として扱う
  const rankA = aIsNum ? 4 : getSpecialRank(a);
  const rankB = bIsNum ? 4 : getSpecialRank(b);
  if (rankA !== rankB) return rankA < rankB ? -1 : 1;
  return 0;
}

/**
 * 片方の配列が尽きた後に残った部分を評価する（呼び出し側で長い配列を先頭とする）。
 * 数値の 0 は等価として読み飛ばし、0 以外の数字は新しい版（1）、
 * 文字列は '#'（順位 4）との順位比較の結果を返す。
 */
function compareTrailingParts(rest: readonly string[]): number {
  for (const part of rest) {
    if (DIGIT_RE.test(part)) {
      if (ZERO_ONLY_RE.test(part)) continue;
      return 1;
    }
    const rank = getSpecialRank(part);
    if (rank !== 4) return rank < 4 ? -1 : 1;
  }
  return 0;
}

/**
 * WordPress プラグインの 2 つのバージョン文字列を比較する。
 *
 * @param a 比較元のバージョン文字列
 * @param b 比較先のバージョン文字列
 * @returns a < b なら -1、a === b なら 0、a > b なら 1
 */
export function compareWordPressVersions(a: string, b: string): number {
  const partsA = normalizeVersionParts(a);
  const partsB = normalizeVersionParts(b);
  const minLen = Math.min(partsA.length, partsB.length);

  for (let i = 0; i < minLen; i++) {
    const diff = comparePart(partsA[i], partsB[i]);
    if (diff !== 0) return diff;
  }

  if (partsA.length > minLen) {
    return compareTrailingParts(partsA.slice(minLen));
  }
  if (partsB.length > minLen) {
    const diff = compareTrailingParts(partsB.slice(minLen));
    return diff === 0 ? 0 : -diff;
  }
  return 0;
}
