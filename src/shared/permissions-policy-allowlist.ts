/**
 * Web Technology & Security Inspector
 * Permissions-Policy 許可リスト項目の分類とメンバー判定 (src/shared/permissions-policy-allowlist.ts)
 * v1.8.5 T01 (H1〜H4)
 */

import type { SfBareItem, SfMember } from './structured-fields';
import { parseOrigin } from './url-origin';

/** 許可リストの 1 項目の分類 */
export type PermissionsPolicyItemKind = 'star' | 'https-all' | 'http-all' | 'self' | 'origin' | 'invalid';

/** 1 つの機能（Dictionary Member）の判定結果 */
export interface PermissionsPolicyMemberAssessment {
  /** SEC-PERM-02 の対象になる許可の広さ。対象でなければ null */
  grant: 'all' | 'https-all' | null;
  /** SEC-PERM-04 の分類。該当しなければ null */
  ignored: 'whole' | 'all-items' | 'some-items' | null;
  /** invalid の項目に "self"（大文字小文字を問わない string）があるか（v1.8.4 H8 の案内用） */
  hasQuotedSelf: boolean;
}

const HTTPS_ALL = new Set(['https:', 'https://*', 'https://*:*']);
const HTTP_ALL = new Set(['http:', 'http://*', 'http://*:*']);

/** ポートのワイルドカード `:*` を取り除くための正規表現 */
const PORT_WILDCARD_RE = /^([A-Za-z][A-Za-z0-9+.-]*:\/\/[^/?#]*):\*(?=$|[/?#])/;

function isQuotedSelfString(val: SfBareItem): boolean {
  return val.type === 'string' && /^[sS][eE][lL][fF]$/.test(val.value);
}

/**
 * 許可リストの 1 項目を分類する。例外を出さない。
 */
export function classifyPermissionsPolicyItem(value: SfBareItem): PermissionsPolicyItemKind {
  if (value.type === 'token') {
    if (value.value === '*') return 'star';
    if (value.value === 'self') return 'self';
    return 'invalid';
  }

  if (value.type === 'string') {
    if (value.value === '*') return 'star';
    if (HTTPS_ALL.has(value.value)) return 'https-all';
    if (HTTP_ALL.has(value.value)) return 'http-all';

    // `<scheme>://<host>:*`（後ろが末尾または / ? #）のときのみ `:*` を除去してからオリジン判定を行う
    const normalized = value.value.replace(PORT_WILDCARD_RE, '$1');
    return parseOrigin(normalized) !== null ? 'origin' : 'invalid';
  }

  return 'invalid';
}

/**
 * 1 つの機能（Dictionary Member）について、SEC-PERM-02 の対象範囲と SEC-PERM-04 の分類を判定する。
 */
export function assessPermissionsPolicyMember(member: SfMember): PermissionsPolicyMemberAssessment {
  if (member.kind === 'item') {
    const kind = classifyPermissionsPolicyItem(member.value);
    if (kind === 'star') {
      return { grant: 'all', ignored: null, hasQuotedSelf: false };
    }
    if (kind === 'https-all') {
      return { grant: 'https-all', ignored: null, hasQuotedSelf: false };
    }
    if (kind === 'invalid') {
      return { grant: null, ignored: 'whole', hasQuotedSelf: isQuotedSelfString(member.value) };
    }
    return { grant: null, ignored: null, hasQuotedSelf: false };
  }

  if (member.items.length === 0) {
    return { grant: null, ignored: null, hasQuotedSelf: false };
  }

  const kinds = member.items.map((item) => classifyPermissionsPolicyItem(item.value));
  const hasStar = kinds.includes('star');
  const hasHttpsAll = kinds.includes('https-all');
  const hasHttpAll = kinds.includes('http-all');

  if (hasStar || (hasHttpsAll && hasHttpAll)) {
    return { grant: 'all', ignored: null, hasQuotedSelf: false };
  }
  if (hasHttpsAll) {
    return { grant: 'https-all', ignored: null, hasQuotedSelf: false };
  }

  let invalidCount = 0;
  let hasQuotedSelf = false;
  for (let i = 0; i < member.items.length; i++) {
    if (kinds[i] === 'invalid') {
      invalidCount++;
      if (isQuotedSelfString(member.items[i].value)) {
        hasQuotedSelf = true;
      }
    }
  }

  if (invalidCount === 0) {
    return { grant: null, ignored: null, hasQuotedSelf: false };
  }
  if (invalidCount === member.items.length) {
    return { grant: null, ignored: 'all-items', hasQuotedSelf };
  }
  return { grant: null, ignored: 'some-items', hasQuotedSelf };
}
