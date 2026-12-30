/**
 * Web Technology & Security Inspector
 * WordPress テーマの style.css ヘッダー解析および版・親子関係の解決 (src/detection/wordpress-theme.ts)
 */

import type { WpExtensionInfo } from '../shared/types';

/** style.css から読み取ったテーマヘッダー情報 */
export interface ThemeStyleHeader {
  slug: string;
  version: string | null;
  template: string | null;
}

/** テーマの style.css URL パスに一致する正規表現（クエリ・フラグメント除去後） */
const THEME_STYLE_PATH_REGEX = /\/wp-content\/themes\/([A-Za-z0-9._-]+)\/style\.css$/i;

/** 対象 URL の最大取得件数 */
const MAX_THEME_STYLE_URLS = 5;

/** style.css ヘッダー読み取り時の先頭文字数上限（WordPress の get_file_data と同じ 8 KiB） */
const HEADER_SCAN_LIMIT = 8192;

/** Version 値として許可する形式と最大長 */
const THEME_VERSION_REGEX = /^v?\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.+-]*)?$/;
const THEME_VERSION_MAX_LENGTH = 32;

/** Template 値（親テーマスラッグ）として許可する形式 */
const THEME_TEMPLATE_REGEX = /^[A-Za-z0-9._-]{1,64}$/;

/** body クラスのプレフィックス */
const PARENT_THEME_CLASS_PREFIX = 'wp-theme-';
const CHILD_THEME_CLASS_PREFIX = 'wp-child-theme-';

/**
 * get_file_data と同じ規則で単一ヘッダー項目を抽出し、コメント終端記号を除去する
 */
function extractHeaderLineValue(head: string, fieldName: 'Version' | 'Template'): string | null {
  const regex = new RegExp(`^(?:[ \\t]*<\\?(?:php)?)?[ \\t/*#@]*${fieldName}:(.*)$`, 'mi');
  const match = head.match(regex);
  if (!match || typeof match[1] !== 'string') {
    return null;
  }
  const cleaned = match[1].replace(/\s*(?:\*\/|\?>).*/, '').trim();
  return cleaned.length > 0 ? cleaned : null;
}

/**
 * WordPress テーマの style.css 先頭テキストから Version と Template のみを抽出する
 */
export function parseThemeStyleHeader(text: string): { version: string | null; template: string | null } {
  if (typeof text !== 'string' || text.length === 0) {
    return { version: null, template: null };
  }

  const head = text.slice(0, HEADER_SCAN_LIMIT).replace(/\r/g, '\n');

  let version: string | null = null;
  const rawVersion = extractHeaderLineValue(head, 'Version');
  if (rawVersion !== null) {
    const token = rawVersion.split(/\s+/, 1)[0] ?? '';
    if (
      token.length > 0 &&
      token.length <= THEME_VERSION_MAX_LENGTH &&
      THEME_VERSION_REGEX.test(token)
    ) {
      version = token;
    }
  }

  let template: string | null = null;
  const rawTemplate = extractHeaderLineValue(head, 'Template');
  if (rawTemplate !== null && THEME_TEMPLATE_REGEX.test(rawTemplate)) {
    template = rawTemplate;
  }

  return { version, template };
}

/**
 * テーマの style.css URL からスラッグ部分を取り出す
 */
export function extractThemeSlugFromStyleUrl(rawUrl: string): string | null {
  try {
    const parsed = new URL(rawUrl);
    const match = parsed.pathname.match(THEME_STYLE_PATH_REGEX);
    return match && match[1] ? match[1] : null;
  } catch {
    return null;
  }
}

/**
 * ページ内の link 要素一覧から、キャッシュ読み取り対象の同一オリジンテーマ style.css URL を最大 5 件選ぶ
 */
export function selectThemeStyleUrls(
  linkUrls: Array<{ rel: string; href: string }>,
  pageUrl: string
): string[] {
  let pageOrigin: string;
  try {
    pageOrigin = new URL(pageUrl).origin;
  } catch {
    return [];
  }

  const seen = new Set<string>();
  const selected: string[] = [];

  for (const link of linkUrls) {
    if (!link || typeof link.href !== 'string' || typeof link.rel !== 'string') {
      continue;
    }
    const relTokens = link.rel.trim().toLowerCase().split(/\s+/);
    if (!relTokens.includes('stylesheet')) {
      continue;
    }
    let parsed: URL;
    try {
      parsed = new URL(link.href);
    } catch {
      continue;
    }
    if (parsed.origin !== pageOrigin) {
      continue;
    }
    if (!THEME_STYLE_PATH_REGEX.test(parsed.pathname)) {
      continue;
    }
    if (seen.has(link.href)) {
      continue;
    }
    seen.add(link.href);
    selected.push(link.href);
    if (selected.length >= MAX_THEME_STYLE_URLS) {
      break;
    }
  }

  return selected;
}

/**
 * style.css ヘッダー情報と body クラスをもとに、WordPress テーマ一覧の版と親子関係を解決する
 */
export function resolveWordPressThemes(
  themes: WpExtensionInfo[],
  context: {
    styleHeaders: ThemeStyleHeader[];
    bodyClasses: string[];
  }
): WpExtensionInfo[] {
  if (!Array.isArray(themes) || themes.length === 0) {
    return [];
  }

  // slug（小文字）ごとに style.css の版・Template を集約する（版が食い違う場合は不採用）
  const headerMap = new Map<string, { versions: Set<string>; template: string | null }>();
  for (const h of context.styleHeaders || []) {
    if (!h || typeof h.slug !== 'string' || h.slug.length === 0) {
      continue;
    }
    const key = h.slug.toLowerCase();
    let agg = headerMap.get(key);
    if (!agg) {
      agg = { versions: new Set<string>(), template: null };
      headerMap.set(key, agg);
    }
    if (typeof h.version === 'string' && h.version.length > 0) {
      agg.versions.add(h.version);
    }
    if (agg.template === null && typeof h.template === 'string' && h.template.length > 0) {
      agg.template = h.template;
    }
  }

  // 入力を破壊しないよう新しい配列と要素を生成する
  const items: WpExtensionInfo[] = themes.map((t) => {
    const copy: WpExtensionInfo = { ...t };
    if (Array.isArray(t.versionCandidates)) {
      copy.versionCandidates = [...t.versionCandidates];
    }
    return copy;
  });

  const byKey = new Map<string, WpExtensionInfo>();
  for (const item of items) {
    const key = item.name.toLowerCase();
    if (!byKey.has(key)) {
      byKey.set(key, item);
    }
  }

  // 規則 1: style.css から有効な版が得られたテーマは style.css の版を優先し候補を消す
  const hasStyleCssVersion = new Set<string>();
  for (const item of items) {
    const key = item.name.toLowerCase();
    const agg = headerMap.get(key);
    if (agg && agg.versions.size === 1) {
      const [ver] = agg.versions;
      item.version = ver;
      item.versionStatus = 'estimated';
      item.versionSource = 'style-css';
      delete item.versionCandidates;
      hasStyleCssVersion.add(key);
    }
  }

  // 規則 2: まず Template から親子関係を決める（自分自身への参照は無視）
  for (const item of items) {
    const key = item.name.toLowerCase();
    const agg = headerMap.get(key);
    if (agg && agg.template && agg.template.toLowerCase() !== key) {
      item.parentTheme = agg.template;
    }
  }

  // 規則 2・3: body の wp-theme-* / wp-child-theme-* が各 1 種類かつ異なる場合のみ親子を決める
  const themeClassSlugs = new Set<string>();
  const childClassSlugs = new Set<string>();
  for (const cls of context.bodyClasses || []) {
    if (typeof cls !== 'string') {
      continue;
    }
    const lower = cls.trim().toLowerCase();
    if (lower.startsWith(PARENT_THEME_CLASS_PREFIX) && lower.length > PARENT_THEME_CLASS_PREFIX.length) {
      themeClassSlugs.add(lower.slice(PARENT_THEME_CLASS_PREFIX.length));
    } else if (lower.startsWith(CHILD_THEME_CLASS_PREFIX) && lower.length > CHILD_THEME_CLASS_PREFIX.length) {
      childClassSlugs.add(lower.slice(CHILD_THEME_CLASS_PREFIX.length));
    }
  }

  if (themeClassSlugs.size === 1 && childClassSlugs.size === 1) {
    const [parentSlug] = themeClassSlugs;
    const [childSlug] = childClassSlugs;
    if (parentSlug !== childSlug) {
      const existingChild = byKey.get(childSlug);
      if (!existingChild) {
        const addedChild: WpExtensionInfo = {
          name: childSlug,
          versionStatus: 'unknown',
          parentTheme: parentSlug,
        };
        items.push(addedChild);
        byKey.set(childSlug, addedChild);
      } else if (!existingChild.parentTheme) {
        existingChild.parentTheme = parentSlug;
      }
    }
  }

  // 規則 3: 一覧に存在しない親テーマを版不明で追加する（重複追加しない）
  for (const item of [...items]) {
    if (!item.parentTheme) {
      continue;
    }
    const parentKey = item.parentTheme.toLowerCase();
    if (!byKey.has(parentKey)) {
      const addedParent: WpExtensionInfo = {
        name: item.parentTheme,
        versionStatus: 'unknown',
      };
      items.push(addedParent);
      byKey.set(parentKey, addedParent);
    }
  }

  // 規則 4: style.css の版が無く ?ver= 推定しか無いテーマについて、子の版と紛らわしい場合は版不明にする
  // 判定は規則 4 適用前のスナップショット値で行う
  const snapshot = items.map((item) => ({
    key: item.name.toLowerCase(),
    version: typeof item.version === 'string' && item.version.length > 0 ? item.version : null,
    parentKey: item.parentTheme ? item.parentTheme.toLowerCase() : null,
  }));
  const hasAnyParentChild = snapshot.some((s) => s.parentKey !== null);

  items.forEach((item, idx) => {
    const self = snapshot[idx];
    if (hasStyleCssVersion.has(self.key) || self.version === null) {
      return;
    }

    const children = snapshot.filter((s) => s.parentKey === self.key);
    let shouldMarkUnknown = false;

    if (children.length > 0) {
      // 4a: 親の推定版が子のいずれかの版と一致する / 4b: 子のいずれかの版が不明
      if (children.some((c) => c.version === self.version || c.version === null)) {
        shouldMarkUnknown = true;
      }
    } else if (!hasAnyParentChild) {
      // 4c: 親子が 1 組も分からず、他のテーマ（style.css の版を含む）に同じ版がある
      if (snapshot.some((other, otherIdx) => otherIdx !== idx && other.version === self.version)) {
        shouldMarkUnknown = true;
      }
    }

    if (shouldMarkUnknown) {
      item.versionStatus = 'unknown';
      delete item.version;
      delete item.versionCandidates;
      delete item.versionSource;
    }
  });

  // 規則 5: 残った有効な版に取得元（asset-ver）を付与する
  for (const item of items) {
    if (typeof item.version === 'string' && item.version.length > 0 && !item.versionSource) {
      item.versionSource = 'asset-ver';
    }
  }

  return items;
}
