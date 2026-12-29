/**
 * Web Technology & Security Inspector
 * 製品ごとの脆弱性照合ポリシー定義 (src/detection/advisory-product-policy.ts)
 *
 * DB のキー（catalog.json のキー）ごとに照合前のバージョン正規化、照合ステータス、
 * およびセキュリティ指摘の注記を定義する純粋な設定モジュール。
 */

/**
 * 製品ごとの脆弱性照合ポリシー
 */
export interface AdvisoryProductPolicy {
  /** 照合の前に、検出した版の末尾から除く正式版の印（CKEditor 4 の '-lts'。§5.2・H7） */
  detectedVersionSuffix?: string;
  /** 該当が 1 件以上でも Needs Review にし、指摘は warning / low にする（axios。§5.3・H8） */
  needsReviewOnMatch?: boolean;
  /** 既知の脆弱性の指摘の description の末尾に足す注記（axios・Next.js） */
  findingNote?: string;
}

/**
 * 製品キー（catalog.json のキー）別の照合ポリシー一覧
 */
export const ADVISORY_PRODUCT_POLICIES: Readonly<Record<string, AdvisoryProductPolicy>> = {
  ckeditor4: {
    detectedVersionSuffix: '-lts',
  },
  axios: {
    needsReviewOnMatch: true,
    findingNote:
      'axios の脆弱性には、Node.js で動くときだけ影響するものが多く含まれます。ブラウザでの利用に影響するかは、記録ごとに確かめてください。',
  },
  nextjs: {
    findingNote:
      '使っている機能や設定、ホスティング側の対策によっては影響しないものがあります。',
  },
};

/**
 * 製品キーに対応する照合ポリシーを返す
 *
 * @param targetKey DB（catalog.json）の製品キー
 * @returns 該当するポリシー。未定義の場合は null
 */
export function getAdvisoryProductPolicyByKey(
  targetKey: string | null | undefined
): AdvisoryProductPolicy | null {
  if (!targetKey) return null;
  return ADVISORY_PRODUCT_POLICIES[targetKey.toLowerCase()] ?? null;
}
