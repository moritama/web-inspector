/**
 * Web Technology & Security Inspector
 * 表示用エビデンスフィルタ・純粋関数 (src/shared/evidence-display.ts)
 *
 * 検出ルールや同梱 DB を import せず、エビデンス一覧から汎用クラスの重複・優先度判定を行います (v1.8.3 T02 / F2 / H7)。
 */

import type { Evidence } from './types';

/**
 * 汎用CSSクラス（.container 等）に一致するエビデンスかどうかを判定する (v1.7.1 T09 / J)
 */
export function isGenericClassEvidence(ev: Evidence): boolean {
  if (!ev) return false;
  if (ev.detail && ev.detail.includes('汎用クラス')) {
    return true;
  }
  if (ev.type === 'html' || ev.type === 'dom-marker' || ev.type === 'pattern') {
    const val = (ev.value || '').trim();
    if (/^\.container\b/i.test(val) || /^(?:(?:sm|md|lg|xl|2xl):)?container$/i.test(val)) {
      return true;
    }
    if (
      ev.name === 'HTMLコンテンツ' &&
      /\bcontainer\b/i.test(val) &&
      !/(?:ng-|v-|hx-|x-|svelte|astro|mui|chakra|ant-)/i.test(val)
    ) {
      return true;
    }
  }
  return false;
}

/**
 * 汎用クラス（.container 等）だけの根拠は、ほかに根拠があるときは省略し、
 * 同じ type と value の重複エビデンスを 1 件にまとめる (v1.7.1 T09 / J)
 */
export function filterDisplayEvidences(evidences: Evidence[]): Evidence[] {
  if (!Array.isArray(evidences) || evidences.length === 0) return [];
  const hasNonGeneric = evidences.some((e) => !isGenericClassEvidence(e));
  const filtered = hasNonGeneric ? evidences.filter((e) => !isGenericClassEvidence(e)) : evidences;

  const deduped: Evidence[] = [];
  const seen = new Set<string>();
  for (const ev of filtered) {
    const key = `${ev.type}\0${(ev.value || '').trim()}`;
    if (!seen.has(key)) {
      seen.add(key);
      deduped.push(ev);
    }
  }
  return deduped;
}
