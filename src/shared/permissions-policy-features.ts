/**
 * Permissions-Policy 機能名一覧と区分定義 (v1.8.3 T03)
 */

import featuresData from './permissions-policy-features.json';

export type PermissionsPolicyFeatureCategory = 'standardized' | 'proposed' | 'experimental' | 'retired';

/** 出典（W3C webappsec-permissions-policy の features.md） */
export const PERMISSIONS_POLICY_FEATURES_SOURCE_URL: string = featuresData.sourceUrl;

/** 一覧を出典と照らした日（YYYY-MM-DD） */
export const PERMISSIONS_POLICY_FEATURES_CHECKED_AT: string = featuresData.checkedAt;

/** 区分ごとの機能名（キーはちょうどこの 4 つ） */
export const PERMISSIONS_POLICY_FEATURES: Readonly<Record<PermissionsPolicyFeatureCategory, readonly string[]>> = {
  standardized: Object.freeze([...featuresData.categories.standardized]),
  proposed: Object.freeze([...featuresData.categories.proposed]),
  experimental: Object.freeze([...featuresData.categories.experimental]),
  retired: Object.freeze([...featuresData.categories.retired]),
};

const FEATURE_CATEGORY_MAP = new Map<string, PermissionsPolicyFeatureCategory>();
for (const [cat, list] of Object.entries(featuresData.categories)) {
  for (const name of list) {
    FEATURE_CATEGORY_MAP.set(name, cat as PermissionsPolicyFeatureCategory);
  }
}

/** 機能名の区分。一覧に無い名前・文字列でない入力は null（例外を出さない）。大文字小文字は区別する（'Camera' は null） */
export function getPermissionsPolicyFeatureCategory(name: string): PermissionsPolicyFeatureCategory | null {
  if (typeof name !== 'string') return null;
  return FEATURE_CATEGORY_MAP.get(name) ?? null;
}
