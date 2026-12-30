/**
 * Web Technology & Security Inspector
 * Service Worker (src/background/service-worker.ts) - Version 1.1.0
 * HTTPレスポンスヘッダー傍受、Cookie取得、MAIN World実行時バージョン取得、診断の統括
 */

import { getAdvisoryDbMetadata } from '../detection/advisory';
import { detectInterstitial, INTERSTITIAL_HEADER_NAMES } from '../detection/interstitial';
import { ALL_TECHNOLOGY_RULES, RULES_VERSION, SSR_INFERENCE_HEADER_NAMES } from '../detection/rules';
import { isValidXFrameOptions, SECURITY_HEADER_NAMES } from '../security/headers';
import { DetectionEngine } from '../detection/engine';
import { SecurityEngine } from '../security/engine';
import {
  deleteReportById,
  getAllHistoryReports,
  getHistorySummaries,
  getReportById,
  saveReportToHistory,
  clearAllHistory,
  enforceReportStorageLimits,
  sanitizeReportUrls,
} from '../storage/history';
import {
  getAllFindingExceptions,
  saveFindingException,
  deleteFindingException,
  matchFindingException,
} from '../storage/exceptions';
import { formatAdvisoryIdListForName } from '../shared/advisory-display';
import { formatDistroReleaseWithConfidence } from '../shared/distro-display';
import { generateFindingIdFromCheck } from '../shared/identity';
import { summarizeSecurityChecks } from '../shared/security-status';
import { analyzeCSPPolicies, parseCSPHeaderValues } from '../security/csp-parser';
import { checkCspExtras, CspExtrasContext } from '../security/csp-extras';
import {
  analyzeExternalConnections,
  collectLoadedResourceUrls,
  isResourceLinkRel,
  parseRegistrableDomain,
  resolveResourceUrl,
} from '../security/domain-analyzer';
import {
  assessInspectionCoverage,
  countDomItems,
  hasDomResourceReferences,
} from '../shared/coverage';
import {
  CSPPolicy,
  DomSignals,
  FindingException,
  InspectedCookieInfo,
  InspectionReport,
  NetworkSignals,
  SecurityCheckResult,
  TechnologyInstance,
} from '../shared/types';
import {
  formatAdvisoryRecommendation,
  getAdvisoryProductPolicy,
} from '../detection/advisory';
import {
  assessWordPressPlugins,
  assessWordPressThemes,
  isWordPressPluginData,
  isWordPressThemeData,
} from '../detection/wordpress-advisory';
import {
  extractThemeSlugFromStyleUrl,
  parseThemeStyleHeader,
  resolveWordPressThemes,
  selectThemeStyleUrls,
  ThemeStyleHeader,
} from '../detection/wordpress-theme';
import {
  createWordPressPluginDataLoader,
  createWordPressThemeDataLoader,
} from '../detection/wordpress-data-loader';

const EXTENSION_VERSION = (typeof chrome !== 'undefined' && chrome.runtime?.getManifest?.()?.version) || '1.8.7';

/** 同梱の WordPress プラグイン脆弱性データローダー（生成時にはグローバルへ触れない） */
const loadBundledWordPressPluginData = createWordPressPluginDataLoader();
/** 同梱の WordPress テーマ脆弱性データローダー（生成時にはグローバルへ触れない） */
const loadBundledWordPressThemeData = createWordPressThemeDataLoader();

/**
 * キャッシュに保持するヘッダーエントリ構造
 */
export interface HeaderCacheEntry {
  url: string;
  headers: Record<string, string[]>;
  updatedAt: number;
  observed: boolean;
}

/**
 * 許可されたレスポンスヘッダー名（小文字）のホワイトリストセット
 * 検出ルール (type: 'header') の target、セキュリティ診断、および検出エンジン直接参照ヘッダーから動的に生成
 */
export const ALLOWED_RESPONSE_HEADERS: ReadonlySet<string> = new Set<string>([
  ...SECURITY_HEADER_NAMES.map((h) => h.toLowerCase()),
  ...SSR_INFERENCE_HEADER_NAMES.map((h) => h.toLowerCase()),
  ...INTERSTITIAL_HEADER_NAMES.map((h) => h.toLowerCase()),
  ...ALL_TECHNOLOGY_RULES.flatMap((rule) =>
    rule.signals
      .filter((s) => s.type === 'header' && s.target)
      .map((s) => s.target.toLowerCase())
  ),
]);

/**
 * HTTPレスポンスヘッダーに依存するセキュリティ診断項目のプレフィックス (SPEC-01)
 */
export const HEADER_DEPENDENT_CHECK_PREFIXES = [
  'SEC-HSTS-',
  'SEC-CSP-',
  'SEC-CSPX-',
  'SEC-XFO-',
  'SEC-XCTO-',
  'SEC-REF-',
  'SEC-PERM-',
  'SEC-CORS-',
  'SEC-DISC-',
  'SEC-COOP-',
  'SEC-COEP-',
  'SEC-CORP-',
  'SEC-XXSS-',
  'SEC-CACHE-',
  'SEC-DISTRO-CVE-',
] as const;

/**
 * キャッシュ保存用にURLをサニタイズ（クエリおよびフラグメントを除去し origin + pathname のみにする）
 * file:, about:, data:, blob: 等で origin が "null" になる場合や不正なURL文字列でも安全に処理
 */
export function sanitizeUrlForCache(rawUrl: string): string {
  if (!rawUrl || typeof rawUrl !== 'string') return '';
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol === 'http:' || parsed.protocol === 'https:') {
      return `${parsed.origin}${parsed.pathname}`;
    }
    // file:, about:, data:, blob: 等はクエリとハッシュを除去した href または rawUrl の先頭部を返す
    parsed.search = '';
    parsed.hash = '';
    const clean = parsed.href;
    if (clean.startsWith('null')) {
      return rawUrl.split(/[?#]/)[0] || '';
    }
    return clean;
  } catch {
    return rawUrl.split(/[?#]/)[0] || rawUrl;
  }
}

/**
 * レスポンスヘッダーから許可リストに含まれるヘッダーのみを抽出し、小文字キーで正規化する
 * 許可されないヘッダー（Set-Cookie, Authorization, Location 等）はキーごと破棄する
 */
export function filterAndSanitizeHeaders(
  headers: Record<string, string[]> | chrome.webRequest.HttpHeader[]
): Record<string, string[]> {
  const result: Record<string, string[]> = {};

  if (Array.isArray(headers)) {
    for (const h of headers) {
      if (!h.name) continue;
      const lowerName = h.name.toLowerCase();
      if (ALLOWED_RESPONSE_HEADERS.has(lowerName)) {
        if (!result[lowerName]) {
          result[lowerName] = [];
        }
        if (h.value) {
          result[lowerName].push(h.value);
        }
      }
    }
  } else if (headers && typeof headers === 'object') {
    for (const [key, value] of Object.entries(headers)) {
      const lowerName = key.toLowerCase();
      if (ALLOWED_RESPONSE_HEADERS.has(lowerName)) {
        const valArr = Array.isArray(value) ? value : [String(value)];
        result[lowerName] = valArr;
      }
    }
  }

  return result;
}

/**
 * sessionストレージ等から復元したキャッシュエントリを再検証・サニタイズする
 */
export function sanitizeRestoredHeaderEntry(entry: any): HeaderCacheEntry {
  const safeUrl = sanitizeUrlForCache(entry?.url || '');
  const safeHeaders = filterAndSanitizeHeaders(entry?.headers || {});
  return {
    url: safeUrl,
    headers: safeHeaders,
    updatedAt: typeof entry?.updatedAt === 'number' ? entry.updatedAt : Date.now(),
    observed: true,
  };
}

// タブIDごとのレスポンスヘッダーキャッシュ (インメモリ + chrome.storage.session によるSWスリープ永続化)
// 容量上限対策: 最大保持タブ数
const MAX_HEADER_CACHE_TABS = 100;
const headersCache = new Map<number, HeaderCacheEntry>();
// シークレットウィンドウまたは種別未確定のため chrome.storage.session へ保存しないタブID集合 (v1.8.4 T01 / H2)
const memoryOnlyHeaderTabIds = new Set<number>();

// Service Worker起動時のセッションストレージ復元Promise（初期化競合防止）
let restoreHeadersPromise: Promise<void> | null = null;

async function ensureHeadersRestored(): Promise<void> {
  if (!restoreHeadersPromise) {
    restoreHeadersPromise = (async () => {
      try {
        if (chrome.storage?.session) {
          const allData = await chrome.storage.session.get(null);
          const restoredTabIds: number[] = [];

          for (const [key, value] of Object.entries(allData)) {
            if (key.startsWith('tab_headers_')) {
              const tabId = parseInt(key.replace('tab_headers_', ''), 10);
              if (!isNaN(tabId) && value && (value as any).headers) {
                const sanitized = sanitizeRestoredHeaderEntry(value);
                headersCache.set(tabId, sanitized);
                restoredTabIds.push(tabId);
              }
            }
          }

          // 生存タブの確認と孤立セッションデータの掃除
          if (chrome.tabs?.query && restoredTabIds.length > 0) {
            try {
              const activeTabs = await chrome.tabs.query({});
              const activeTabIdSet = new Set(activeTabs.map((t) => t.id).filter(Boolean));
              const staleKeys: string[] = [];

              for (const tabId of restoredTabIds) {
                if (!activeTabIdSet.has(tabId)) {
                  headersCache.delete(tabId);
                  staleKeys.push(`tab_headers_${tabId}`);
                }
              }

              if (staleKeys.length > 0) {
                await chrome.storage.session.remove(staleKeys);
              }
            } catch {
              // tabs.query 権限/タイミング例外の安全なフォールバック
            }
          }
        }
      } catch (e) {
        console.warn('Failed to restore headers from session storage:', e);
      }
    })();
  }
  return restoreHeadersPromise;
}

// SWロード時に即座に復元を開始
if (typeof chrome !== 'undefined') {
  ensureHeadersRestored().catch(() => {});
}

/**
 * タブのヘッダーキャッシュをメモリのみに保持すべきか判定する (v1.8.4 T01 / H2)
 * シークレットウィンドウまたは種別を確認できない場合は、安全側で session ストレージへ書かない。
 */
async function isMemoryOnlyHeaderTab(tabId: number): Promise<boolean> {
  try {
    if (!chrome.tabs?.get) {
      return true;
    }
    const tab = await chrome.tabs.get(tabId);
    if (!tab || typeof tab.incognito !== 'boolean') {
      return true;
    }
    return tab.incognito !== false;
  } catch {
    return true;
  }
}

async function saveHeadersCache(
  tabId: number,
  data: { url: string; headers: Record<string, string[]>; observed?: boolean },
  options?: { memoryOnly?: boolean }
): Promise<void> {
  const entry: HeaderCacheEntry = {
    url: sanitizeUrlForCache(data.url),
    headers: filterAndSanitizeHeaders(data.headers),
    updatedAt: Date.now(),
    observed: data.observed ?? true,
  };

  const memoryOnly = options?.memoryOnly === true;
  if (memoryOnly) {
    memoryOnlyHeaderTabIds.add(tabId);
  } else {
    memoryOnlyHeaderTabIds.delete(tabId);
  }

  // 既に存在する場合は再登録（Map末尾に移動してLRU順序を維持）
  headersCache.delete(tabId);
  headersCache.set(tabId, entry);

  // 容量上限（LRU）の適用
  if (headersCache.size > MAX_HEADER_CACHE_TABS) {
    const oldestTabId = headersCache.keys().next().value;
    if (oldestTabId !== undefined) {
      headersCache.delete(oldestTabId);
      memoryOnlyHeaderTabIds.delete(oldestTabId);
      if (chrome.storage?.session) {
        chrome.storage.session.remove(`tab_headers_${oldestTabId}`).catch(() => {});
      }
    }
  }

  // シークレットまたは種別未確定タブはメモリだけに保持し、session ストレージへ書かない
  if (memoryOnly) {
    return;
  }

  try {
    if (chrome.storage?.session) {
      await chrome.storage.session.set({ [`tab_headers_${tabId}`]: entry });
    }
  } catch {
    // セッションストレージ例外防止
  }
}

export async function getCachedHeaders(tabId: number): Promise<HeaderCacheEntry | undefined> {
  // 初期化復元を待機
  await ensureHeadersRestored();

  if (headersCache.has(tabId)) {
    return headersCache.get(tabId);
  }
  try {
    if (chrome.storage?.session) {
      const key = `tab_headers_${tabId}`;
      const res = await chrome.storage.session.get(key);
      if (res && res[key]) {
        const sanitized = sanitizeRestoredHeaderEntry(res[key]);
        headersCache.set(tabId, sanitized);
        return sanitized;
      }
    }
  } catch {
    // セッションストレージ例外防止
  }
  return undefined;
}

// 1. webRequest API によるHTTPレスポンスヘッダーの収集とナビゲーション時クリーンアップ
try {
  if (typeof chrome !== 'undefined' && chrome.webRequest) {
    // ナビゲーション開始時に前ページの古いヘッダーをリセット
    if (chrome.webRequest.onBeforeRequest) {
      chrome.webRequest.onBeforeRequest.addListener(
        (details) => {
          if (details.tabId > 0 && details.type === 'main_frame') {
            headersCache.delete(details.tabId);
            memoryOnlyHeaderTabIds.delete(details.tabId);
            if (chrome.storage?.session) {
              chrome.storage.session.remove(`tab_headers_${details.tabId}`).catch(() => {});
            }
          }
        },
        { urls: ['<all_urls>'] }
      );
    }

    // レスポンスヘッダー受信時の保存（extraHeadersを外し、許可リスト方式で取り込み）
    if (chrome.webRequest.onHeadersReceived) {
      chrome.webRequest.onHeadersReceived.addListener(
        (details) => {
          if (details.tabId > 0 && details.type === 'main_frame') {
            const headerMap = filterAndSanitizeHeaders(details.responseHeaders || []);
            // details には incognito が無いので tabs.get を待ってから保存先を決める
            void (async () => {
              const memoryOnly = await isMemoryOnlyHeaderTab(details.tabId);
              await saveHeadersCache(
                details.tabId,
                {
                  url: details.url,
                  headers: headerMap,
                  observed: true,
                },
                { memoryOnly }
              );
            })().catch(() => {});
          }
        },
        { urls: ['<all_urls>'] },
        ['responseHeaders']
      );
    }
  }
} catch (e) {
  console.warn('webRequest registration warning:', e);
}

if (typeof chrome !== 'undefined' && chrome.tabs?.onRemoved) {
  chrome.tabs.onRemoved.addListener((tabId) => {
    headersCache.delete(tabId);
    memoryOnlyHeaderTabIds.delete(tabId);
    try {
      if (chrome.storage?.session) {
        chrome.storage.session.remove(`tab_headers_${tabId}`).catch(() => {});
      }
    } catch {
      // 例外防止
    }
  });
}

// プリレンダリング対応: removedTabId のキャッシュを addedTabId へ移行 (SPEC-16)
if (typeof chrome !== 'undefined' && chrome.tabs?.onReplaced) {
  chrome.tabs.onReplaced.addListener(async (addedTabId, removedTabId) => {
    try {
      await ensureHeadersRestored();
      const isMemoryOnly = memoryOnlyHeaderTabIds.has(removedTabId);
      const entry = headersCache.get(removedTabId);
      if (entry) {
        headersCache.delete(removedTabId);
        headersCache.set(addedTabId, entry);
      }
      if (isMemoryOnly) {
        // メモリだけで持つタブは移した先も session へ書かない
        memoryOnlyHeaderTabIds.delete(removedTabId);
        memoryOnlyHeaderTabIds.add(addedTabId);
        return;
      }
      if (chrome.storage?.session) {
        const removedKey = `tab_headers_${removedTabId}`;
        const addedKey = `tab_headers_${addedTabId}`;
        const sessionData = await chrome.storage.session.get(removedKey);
        const savedEntry = sessionData?.[removedKey] || entry;
        if (savedEntry) {
          await chrome.storage.session.set({ [addedKey]: savedEntry });
          await chrome.storage.session.remove(removedKey);
        }
      }
    } catch (e) {
      console.warn('tabs.onReplaced header cache migration warning:', e);
    }
  });
}

/**
 * URL から CHIPS (Partitioned Cookie) 照会用の topLevelSite (scheme://eTLD+1) を算出する (v1.7.0 T11 / IMPL-11)
 */
export function resolveTopLevelSite(url: string): string | null {
  try {
    const parsed = new URL(url);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    const { registrableDomain } = parseRegistrableDomain(parsed.hostname);
    const siteHost = registrableDomain || parsed.hostname.toLowerCase();
    if (!siteHost) {
      return null;
    }
    return `${parsed.protocol}//${siteHost}`;
  } catch {
    return null;
  }
}

/** getAllCookieStores だけを持つ、差し替え可能な Cookie API（v1.8.2 T03 / H13） */
export interface CookieStoreLookup {
  getAllCookieStores?: () => Promise<Array<{ id: string; tabIds: number[] }>>;
}

/**
 * 調べるタブが属する Cookie の保存先の ID を返す。見つからない・API が無い・例外のときは undefined
 * cookiesApi を省略すると chrome.cookies（無ければ undefined）
 */
export async function resolveCookieStoreId(
  tabId: number | undefined,
  cookiesApi?: CookieStoreLookup
): Promise<string | undefined> {
  if (typeof tabId !== 'number') {
    return undefined;
  }
  const api =
    arguments.length < 2
      ? typeof chrome !== 'undefined'
        ? (chrome.cookies as CookieStoreLookup | undefined)
        : undefined
      : cookiesApi;
  if (!api || typeof api.getAllCookieStores !== 'function') {
    return undefined;
  }
  try {
    const stores = await api.getAllCookieStores();
    if (!Array.isArray(stores)) {
      return undefined;
    }
    const matched = stores.find(
      (s) =>
        s &&
        typeof s.id === 'string' &&
        Array.isArray(s.tabIds) &&
        s.tabIds.includes(tabId)
    );
    return matched?.id;
  } catch {
    return undefined;
  }
}

/**
 * Cookie属性の取得 (値は除外)。通常の Cookie に加え、partitionKey: { topLevelSite } 付きで CHIPS も取得する (IMPL-11)
 * 調べるタブの保存先の storeId を解決して渡す (v1.8.2 T03 / D-3)
 */
export async function getInspectedCookies(
  url: string,
  tabId?: number
): Promise<InspectedCookieInfo[]> {
  try {
    if (typeof chrome === 'undefined' || !chrome.cookies?.getAll) {
      return [];
    }
    const storeId = await resolveCookieStoreId(tabId);
    const storeDetails = storeId !== undefined ? { storeId } : {};

    const normalCookies = (await chrome.cookies.getAll({ url, ...storeDetails })) || [];
    const topLevelSite = resolveTopLevelSite(url);
    let partitionedCookies: chrome.cookies.Cookie[] = [];

    if (topLevelSite) {
      try {
        partitionedCookies =
          (await (
            chrome.cookies.getAll as (
              details: chrome.cookies.GetAllDetails & {
                partitionKey?: { topLevelSite: string };
              }
            ) => Promise<chrome.cookies.Cookie[]>
          )({
            url,
            partitionKey: { topLevelSite },
            ...storeDetails,
          })) || [];
      } catch {
        // partitionKey 未対応環境等の場合は通常の Cookie のみで継続
        partitionedCookies = [];
      }
    }

    const mergedMap = new Map<string, any>();
    const toCookieEntry = (c: any, fromPartitionQuery: boolean) => {
      const isPartitioned = Boolean(c.partitioned || c.partitionKey || fromPartitionQuery);
      const resolvedKey =
        c.partitionKey?.topLevelSite ||
        (typeof c.partitionKey === 'string'
          ? c.partitionKey
          : isPartitioned
            ? topLevelSite
            : null);
      const dedupeKey = `${c.name}\0${c.domain || ''}\0${c.path || '/'}\0${isPartitioned ? resolvedKey || 'partitioned' : ''}`;
      return {
        dedupeKey,
        cookie: {
          name: c.name,
          domain: c.domain,
          path: c.path,
          secure: c.secure,
          httpOnly: c.httpOnly,
          sameSite: c.sameSite as 'no_restriction' | 'lax' | 'strict' | 'unspecified',
          session: c.session,
          hostOnly: c.hostOnly,
          partitioned: isPartitioned,
          partitionKey: resolvedKey,
          expirationDate: c.expirationDate,
          issues: [],
        } satisfies InspectedCookieInfo,
      };
    };

    const normalBaseKeys = new Set<string>(
      normalCookies.map((c: any) => `${c.name}\0${c.domain || ''}\0${c.path || '/'}`)
    );
    for (const c of normalCookies) {
      const { dedupeKey, cookie } = toCookieEntry(c, false);
      mergedMap.set(dedupeKey, cookie);
    }
    for (const c of partitionedCookies) {
      const baseKey = `${(c as any).name}\0${(c as any).domain || ''}\0${(c as any).path || '/'}`;
      const isPartitionedCookie =
        Boolean((c as any).partitioned || (c as any).partitionKey) || !normalBaseKeys.has(baseKey);
      const { dedupeKey, cookie } = toCookieEntry(c, isPartitionedCookie);
      if (!mergedMap.has(dedupeKey)) {
        mergedMap.set(dedupeKey, cookie);
      }
    }

    return Array.from(mergedMap.values());
  } catch (error) {
    console.warn('Cookie retrieval warning:', error);
    return [];
  }
}

/**
 * Content Script を必要なときだけオンデマンド注入し、DOM・CSSシグナルを取得する (v1.7.0 T11 / IMPL-08 / D6)
 */
export async function fetchDomSignals(tabId: number, url: string): Promise<DomSignals> {
  const collectionErrors: string[] = [];

  // 1. 調査実行時に chrome.scripting.executeScript で Content Script を注入する。content-script.js は IIFE で出している（vite.config.ts の 2 段目のビルド）ので、同じフレームへ 2 回目を注入しても重複宣言にならず、先頭の印（CONTENT_SCRIPT_GUARD_KEY）でリスナーの二重登録を防ぐ
  try {
    if (typeof chrome !== 'undefined' && chrome.scripting?.executeScript) {
      await chrome.scripting.executeScript({
        target: { tabId },
        files: ['content/content-script.js'],
      });
    }
  } catch (e) {
    console.warn('Content script injection warning:', e);
    const msg = e instanceof Error ? e.message : String(e);
    collectionErrors.push(`Content Script の注入に失敗しました${msg ? `: ${msg}` : ''}`);
  }

  // 2. 注入された Content Script から DOM シグナルを取得する
  try {
    if (typeof chrome !== 'undefined' && chrome.tabs?.sendMessage) {
      const response = await chrome.tabs.sendMessage(tabId, { type: 'EXTRACT_DOM_SIGNALS' });
      if (response && typeof response === 'object') {
        const signals = response as DomSignals;
        if (collectionErrors.length > 0) {
          return {
            ...signals,
            collectionPartial: true,
            collectionErrors: [...collectionErrors, ...(signals.collectionErrors || [])],
          };
        }
        return signals;
      }
      collectionErrors.push('Content Script から有効な DOM シグナル応答が得られませんでした');
    }
  } catch (e) {
    console.warn('DOM signals message warning:', e);
    const msg = e instanceof Error ? e.message : String(e);
    collectionErrors.push(
      `Content Script からの DOM シグナル取得に失敗しました${msg ? `: ${msg}` : ''}`
    );
  }

  return {
    url,
    title: '',
    metaTags: [],
    scriptUrls: [],
    linkUrls: [],
    domMarkers: [],
    htmlSnippets: [],
    mixedContent: [],
    cookiesFromDocument: [],
    cssAssets: [],
    collectionPartial: true,
    collectionErrors:
      collectionErrors.length > 0
        ? collectionErrors
        : ['Content Script からの DOM シグナル収集に失敗しました'],
  };
}

/**
 * MAIN World（ページの実行コンテキスト）からJavaScriptライブラリの実行時バージョンおよびフレームワーク内部プロパティを安全に取得する (ADD-01)
 */
export async function fetchRuntimeVersions(tabId: number): Promise<{
  versions: Record<string, string | null>;
  frameworkMarkers: string[];
}> {
  try {
    const results = await chrome.scripting.executeScript({
      target: { tabId },
      world: 'MAIN',
      func: () => {
        const w = window as any;
        // 1 つの読み取りごとに例外を捕捉し、文字列のときだけ返す（ページの関数を呼ばず値も変換しない）
        const str = (get: () => unknown): string | null => {
          try {
            const v = get();
            return typeof v === 'string' ? v : null;
          } catch {
            return null;
          }
        };
        const isFn = (get: () => unknown): boolean => {
          try {
            return typeof get() === 'function';
          } catch {
            return false;
          }
        };

        let bootstrapRuntimeVer: string | null =
          str(() => w.bootstrap?.Modal?.VERSION) ?? str(() => w.bootstrap?.Tooltip?.VERSION);
        if (!bootstrapRuntimeVer) {
          try {
            const bs = w.bootstrap;
            if (bs && typeof bs === 'object') {
              for (const comp of Object.values(bs)) {
                if (comp && (typeof comp === 'function' || typeof comp === 'object')) {
                  const ver = str(() => (comp as any).VERSION);
                  if (ver !== null) {
                    bootstrapRuntimeVer = ver;
                    break;
                  }
                }
              }
            }
          } catch {
            // 例外防止
          }
        }

        const tinyMajor = str(() => w.tinymce?.majorVersion);
        const tinyMinor = str(() => w.tinymce?.minorVersion);
        // Underscore.js との誤認防止: window._.VERSION は Underscore にも存在するため、cloneDeep 関数の有無で判別 (T07 / DOC-02)
        const underscoreLike = str(() => w._?.VERSION);
        const hasCloneDeep = isFn(() => w._?.cloneDeep);

        const versions: Record<string, string | null> = {
          jquery: str(() => w.jQuery?.fn?.jquery),
          bootstrap4: str(() => w.jQuery?.fn?.modal?.Constructor?.VERSION),
          bootstrap5: bootstrapRuntimeVer,
          vue: str(() => w.Vue?.version),
          lodash: hasCloneDeep ? underscoreLike : null,
          moment: str(() => w.moment?.version),
          angularjs: str(() => w.angular?.version?.full),
          nextjs: str(() => w.next?.version),
          axios: str(() => w.axios?.VERSION),
          tinymce: tinyMajor !== null && tinyMinor !== null ? tinyMajor + '.' + tinyMinor : null,
          ckeditor4: str(() => w.CKEDITOR?.version),
          datatables: str(() => w.DataTable?.version) ?? str(() => w.jQuery?.fn?.dataTable?.version),
          chartjs: str(() => w.Chart?.version),
          'jquery-ui': str(() => w.jQuery?.ui?.version),
          'jquery-migrate': str(() => w.jQuery?.migrateVersion),
          handlebars: str(() => w.Handlebars?.VERSION),
          dompurify: str(() => w.DOMPurify?.version),
          underscore: hasCloneDeep ? null : underscoreLike,
        };

        const frameworkMarkers: string[] = [];

        // React 18/19: ルート要素の __reactContainer$ または __reactFiber$ を探査
        try {
          const candidateNodes = [
            document.getElementById('root'),
            document.getElementById('app'),
            document.getElementById('__next'),
            document.body,
            ...Array.from(document.querySelectorAll('div[id], main, #root > *, body > *')).slice(0, 200),
          ];
          for (const node of candidateNodes) {
            if (!node) continue;
            const keys = Object.keys(node);
            if (keys.some((k) => k.startsWith('__reactContainer$') || k.startsWith('__reactFiber$'))) {
              frameworkMarkers.push('__reactContainer$');
              break;
            }
          }
        } catch {
          // 例外防止
        }

        // Vue 3: ルート要素の __vue_app__ を探査
        try {
          const candidateNodes = [
            document.getElementById('app'),
            document.getElementById('root'),
            document.getElementById('__nuxt'),
            document.body,
            ...Array.from(document.querySelectorAll('div[id], main, [data-v-app]')).slice(0, 200),
          ];
          for (const node of candidateNodes) {
            if (!node) continue;
            if ((node as any).__vue_app__) {
              frameworkMarkers.push('__vue_app__');
              break;
            }
          }
        } catch {
          // 例外防止
        }

        return { versions, frameworkMarkers };
      },
    });

    if (results && results[0]?.result) {
      const extracted = results[0].result as {
        versions: Record<string, string | null>;
        frameworkMarkers: string[];
      };
      // CKEditor 4 の版表記（例: "4.16.0 (Standard)"）から最初の空白より前だけを切り出す
      if (extracted.versions && typeof extracted.versions.ckeditor4 === 'string') {
        const rawCk = extracted.versions.ckeditor4;
        const spaceIdx = rawCk.search(/\s/);
        const trimmed = spaceIdx === -1 ? rawCk : rawCk.slice(0, spaceIdx);
        extracted.versions.ckeditor4 = trimmed.length > 0 ? trimmed : null;
      }
      return extracted;
    }
  } catch (e) {
    console.warn('Runtime version extraction skipped (chrome:// or restricted page):', e);
  }

  return { versions: {}, frameworkMarkers: [] };
}

/**
 * ページ内で読み込み済みのテーマ style.css をブラウザのキャッシュのみから先頭 8 KiB だけ読み取り、
 * Version / Template ヘッダーのみを返す (v1.8.8 T01 / H1・H2)
 */
export async function fetchThemeStyleHeaders(
  tabId: number,
  urls: string[]
): Promise<ThemeStyleHeader[]> {
  if (!Array.isArray(urls) || urls.length === 0) {
    return [];
  }

  try {
    if (typeof chrome === 'undefined' || !chrome.scripting?.executeScript) {
      return [];
    }

    const results = await chrome.scripting.executeScript({
      target: { tabId },
      world: 'ISOLATED',
      func: async (targetUrls: string[]): Promise<Array<string | null>> => {
        const HEAD_LIMIT_BYTES = 8192;
        const PER_URL_TIMEOUT_MS = 1000;
        const TOTAL_TIMEOUT_MS = 2000;
        const startedAt = Date.now();

        const readOne = async (targetUrl: string): Promise<string | null> => {
          const remaining = TOTAL_TIMEOUT_MS - (Date.now() - startedAt);
          if (remaining <= 0) {
            return null;
          }
          const timeoutMs = Math.min(PER_URL_TIMEOUT_MS, remaining);
          const controller = new AbortController();
          const timer = setTimeout(() => {
            try {
              controller.abort();
            } catch {
              // 中断失敗は無視
            }
          }, timeoutMs);

          try {
            const res = await fetch(targetUrl, {
              cache: 'only-if-cached',
              mode: 'same-origin',
              credentials: 'same-origin',
              headers: {
                accept: 'text/css,*/*;q=0.1',
              },
              signal: controller.signal,
            });
            if (!res || !res.ok || !res.body) {
              return null;
            }
            const reader = res.body.getReader();
            const chunks: Uint8Array[] = [];
            let totalBytes = 0;
            try {
              while (totalBytes < HEAD_LIMIT_BYTES) {
                const { done, value } = await reader.read();
                if (done || !value) {
                  break;
                }
                const remain = HEAD_LIMIT_BYTES - totalBytes;
                if (value.byteLength >= remain) {
                  chunks.push(value.subarray(0, remain));
                  totalBytes += remain;
                  break;
                }
                chunks.push(value);
                totalBytes += value.byteLength;
              }
            } finally {
              try {
                await reader.cancel();
              } catch {
                // ストリームキャンセル失敗は無視
              }
            }

            const combined = new Uint8Array(totalBytes);
            let offset = 0;
            for (const c of chunks) {
              combined.set(c, offset);
              offset += c.byteLength;
            }
            return new TextDecoder('utf-8', { fatal: false }).decode(combined);
          } catch {
            return null;
          } finally {
            clearTimeout(timer);
          }
        };

        return Promise.all(targetUrls.map((u) => readOne(u)));
      },
      args: [urls],
    });

    if (!Array.isArray(results) || results.length === 0) {
      return [];
    }
    const rawTexts = results[0]?.result;
    if (!Array.isArray(rawTexts)) {
      return [];
    }

    const headers: ThemeStyleHeader[] = [];
    const count = Math.min(urls.length, rawTexts.length);
    for (let i = 0; i < count; i++) {
      const text = rawTexts[i];
      if (typeof text !== 'string') {
        continue;
      }
      const slug = extractThemeSlugFromStyleUrl(urls[i]);
      if (!slug) {
        continue;
      }
      const { version, template } = parseThemeStyleHeader(text);
      headers.push({ slug, version, template });
    }
    return headers;
  } catch {
    return [];
  }
}

/**
 * 調査処理の依存関係インターフェース (テスト容易性とモック注入用)
 */
export interface InspectionDependencies {
  tab: { id: number; url: string; incognito?: boolean };
  fetchDomSignals: (tabId: number, url: string) => Promise<DomSignals>;
  fetchRuntimeVersions: (tabId: number) => Promise<{ versions: Record<string, string | null>; frameworkMarkers: string[] }>;
  getCachedHeaders: (tabId: number) => Promise<{ url: string; headers: Record<string, string[]>; observed?: boolean } | undefined>;
  getInspectedCookies: (url: string, tabId?: number) => Promise<InspectedCookieInfo[]>;
  getAllFindingExceptions: () => Promise<FindingException[]>;
  saveReport?: (report: InspectionReport) => Promise<void>;
  updateBadge?: (count: number, isWarning: boolean, tabId: number) => void;
  hasWebRequestPermission?: boolean;
  /** WordPress プラグインの脆弱性データの読み込み（渡さなければ照合しない） */
  loadWordPressPluginData?: () => Promise<unknown>;
  /** WordPress テーマの脆弱性データの読み込み（渡さなければ照合しない） */
  loadWordPressThemeData?: () => Promise<unknown>;
  /** WordPress テーマの style.css をキャッシュだけから読む（渡さなければ読まない） */
  fetchThemeStyleHeaders?: (tabId: number, urls: string[]) => Promise<ThemeStyleHeader[]>;
}

/**
 * 調査処理のコアロジック (外部chrome.*依存を注入可能)
 */
export async function executeInspection(deps: InspectionDependencies): Promise<InspectionReport> {
  const url = deps.tab.url;
  const currentTabId = deps.tab.id;

  if (url.startsWith('chrome://') || url.startsWith('edge://') || url.startsWith('about:')) {
    throw new Error('ブラウザの内部管理ページは調査対象外です。一般のWebページで実行してください。');
  }

  let hostname = '';
  try {
    hostname = new URL(url).hostname;
  } catch {
    hostname = url;
  }

  // 1. DOM・CSS情報の取得 (Content Script の収集失敗時も安全にフォールバックし partial 理由を記録 - v1.7.1 T06)
  let domSignals: DomSignals;
  try {
    domSignals = await deps.fetchDomSignals(currentTabId, url);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    domSignals = {
      url,
      title: '',
      metaTags: [],
      scriptUrls: [],
      linkUrls: [],
      domMarkers: [],
      htmlSnippets: [],
      mixedContent: [],
      cookiesFromDocument: [],
      cssAssets: [],
      collectionPartial: true,
      collectionErrors: [
        `Content Script の DOM 収集が失敗しました${msg ? `: ${msg}` : ''}`,
      ],
    };
  }

  // 2. JavaScript実行時バージョンおよび内部フレームワークマーカーの取得 (MAIN World)
  const runtimeInfo = await deps.fetchRuntimeVersions(currentTabId);

  // IMPL-04: MAIN world から取得した実行時バージョンの検証（ページによる偽装や肥大化を防止）
  const runtimeVersionPattern = /^\d+(\.\d+){0,3}([-+.][0-9A-Za-z.-]{1,16})?$/;
  const validatedVersions: Record<string, string | null> = {};
  if (runtimeInfo && runtimeInfo.versions && typeof runtimeInfo.versions === 'object') {
    for (const [key, val] of Object.entries(runtimeInfo.versions)) {
      if (
        typeof val === 'string' &&
        val.length >= 1 &&
        val.length <= 32 &&
        runtimeVersionPattern.test(val)
      ) {
        validatedVersions[key] = val;
      } else {
        validatedVersions[key] = null;
      }
    }
  }
  domSignals.runtimeVersions = validatedVersions;

  // IMPL-04: 既知のフレームワークマーカーのみ許可
  const ALLOWED_FRAMEWORK_MARKERS = new Set(['__reactContainer$', '__vue_app__']);
  const validatedMarkers = Array.isArray(runtimeInfo?.frameworkMarkers)
    ? runtimeInfo.frameworkMarkers.filter(
        (m): m is string => typeof m === 'string' && ALLOWED_FRAMEWORK_MARKERS.has(m)
      )
    : [];
  if (validatedMarkers.length > 0) {
    domSignals.domMarkers = [...(domSignals.domMarkers || []), ...validatedMarkers];
  }

  // v1.7.1 T05: モックや古い形式の DomSignals でも URL がページ基準の絶対URLになるよう正規化し、非アセット link を分離する
  if (!domSignals.rawScriptUrls) {
    domSignals.rawScriptUrls = [...(domSignals.scriptUrls || [])];
  }
  domSignals.scriptUrls = (domSignals.scriptUrls || []).map(
    (s) => resolveResourceUrl(s, url) || s
  );

  if (!domSignals.rawLinkUrls) {
    domSignals.rawLinkUrls = [...(domSignals.linkUrls || [])];
  }
  const filteredLinks: Array<{ rel: string; href: string }> = [];
  const refOnly = [...(domSignals.referenceOnlyUrls || [])];
  for (const l of domSignals.linkUrls || []) {
    if (!l || typeof l.href !== 'string') continue;
    const resolvedHref = resolveResourceUrl(l.href, url) || l.href;
    if (isResourceLinkRel(l.rel)) {
      filteredLinks.push({ rel: l.rel, href: resolvedHref });
    } else if (/^https?:\/\//i.test(resolvedHref)) {
      const relToken = (l.rel || '').toLowerCase().trim().split(/\s+/).filter(Boolean)[0] || 'link';
      if (!refOnly.some((r) => r.sourceType === relToken && r.url === resolvedHref)) {
        refOnly.push({ sourceType: relToken, url: resolvedHref });
      }
    }
  }
  domSignals.linkUrls = filteredLinks;
  domSignals.referenceOnlyUrls = refOnly;

  if (Array.isArray(domSignals.cssAssets)) {
    domSignals.cssAssets = domSignals.cssAssets.map((asset) => ({
      ...asset,
      href: resolveResourceUrl(asset.href, url) || asset.href,
    }));
  }

  // 3. HTTPヘッダー・Cookieの取得 (IMPL-02: URL照合)
  const cachedData = await deps.getCachedHeaders(currentTabId);
  let isOriginMatch = false;
  if (cachedData?.url) {
    try {
      const cachedOrigin = new URL(cachedData.url).origin;
      const tabOrigin = new URL(url).origin;
      isOriginMatch = cachedOrigin === tabOrigin;
    } catch {
      isOriginMatch = false;
    }
  }

  const rawHeadersObserved = Boolean(cachedData?.observed ?? cachedData);
  const headersObserved = rawHeadersObserved && isOriginMatch;
  const responseHeaders = headersObserved ? (cachedData?.headers || {}) : {};
  const cookies = await deps.getInspectedCookies(url, currentTabId);

  const networkSignals: NetworkSignals = {
    url,
    responseHeaders,
    cookies,
  };

  // 4. 拡張技術検出エンジンの実行 (EOL & CVE照合含む)
  const detectionEngine = new DetectionEngine();
  const technologies = detectionEngine.detect({
    url,
    dom: domSignals,
    network: networkSignals,
    runtimeVersions: validatedVersions,
  });

  // 4.0.5 WordPress テーマの style.css キャッシュ読み取りと版・親子関係の解決（H1〜H4）
  const wpThemeTechs = technologies.filter(
    (t) => t.technology === 'WordPress' && Array.isArray(t.wpThemes) && t.wpThemes.length > 0
  );
  if (wpThemeTechs.length > 0) {
    const targetStyleUrls = selectThemeStyleUrls(domSignals.linkUrls || [], url);
    let styleHeaders: ThemeStyleHeader[] = [];
    if (targetStyleUrls.length > 0 && deps.fetchThemeStyleHeaders) {
      try {
        const rawHeaders = await deps.fetchThemeStyleHeaders(currentTabId, targetStyleUrls);
        if (Array.isArray(rawHeaders)) {
          styleHeaders = rawHeaders.filter(
            (h): h is ThemeStyleHeader =>
              Boolean(h) &&
              typeof h === 'object' &&
              typeof h.slug === 'string' &&
              (h.version === null || typeof h.version === 'string') &&
              (h.template === null || typeof h.template === 'string')
          );
        }
      } catch {
        styleHeaders = [];
      }
    }
    const bodyClasses = (domSignals.htmlSnippets || []).flatMap((snippet) =>
      typeof snippet === 'string' ? snippet.trim().split(/\s+/).filter(Boolean) : []
    );
    for (const t of wpThemeTechs) {
      t.wpThemes = resolveWordPressThemes(t.wpThemes ?? [], { styleHeaders, bodyClasses });
    }
  }

  // 4.1 WordPress のプラグインと同梱データの照合（v1.8.6 T03 / H8・H10・H11。結果は要確認。本体の advisories には足さない）
  if (deps.loadWordPressPluginData) {
    const wpTechs = technologies.filter(
      (t) => Array.isArray(t.wpPlugins) && t.wpPlugins.length > 0
    );
    if (wpTechs.length > 0) {
      let raw: unknown = null;
      try {
        raw = await deps.loadWordPressPluginData();
      } catch {
        raw = null; // 読み込めなくても調査は続ける（すべて unavailable）
      }
      const data = isWordPressPluginData(raw) ? raw : null;
      for (const t of wpTechs) {
        t.wpPlugins = assessWordPressPlugins(t.wpPlugins ?? [], data);
        if (data) {
          t.wpAdvisoryData = { fetchedAt: data.fetchedAt, notice: data.notice };
        }
      }
    }
  }

  // 4.2 WordPress のテーマと同梱データの照合（v1.8.8 T03 / H6・§5.1。style.css 解決・親子解決の後に実行）
  if (deps.loadWordPressThemeData && wpThemeTechs.length > 0) {
    let rawTheme: unknown = null;
    try {
      rawTheme = await deps.loadWordPressThemeData();
    } catch {
      rawTheme = null; // 読み込めなくても調査は続ける（すべて unavailable）
    }
    const themeData = isWordPressThemeData(rawTheme) ? rawTheme : null;
    for (const t of wpThemeTechs) {
      t.wpThemes = assessWordPressThemes(t.wpThemes ?? [], themeData);
      // プラグインのデータが読めていればそちらの wpAdvisoryData を優先し、無いときだけテーマの値を設定する
      if (themeData && !t.wpAdvisoryData) {
        t.wpAdvisoryData = { fetchedAt: themeData.fetchedAt, notice: themeData.notice };
      }
    }
  }

  // 5. セキュリティ診断エンジンの実行
  const securityEngine = new SecurityEngine();
  const { checks: baseSecurityChecks, cookies: evaluatedCookies } = securityEngine.evaluate({
    url,
    dom: domSignals,
    network: networkSignals,
  });

  // 5.1 複数CSPポリシーの独立保持と詳細評価 (Rev.2.1 IMP-05 / v1.7.0 T06: 配列要素・カンマ区切り・meta Report-Only 分離)
  const cspPolicies: CSPPolicy[] = [
    ...parseCSPHeaderValues(responseHeaders['content-security-policy'], 'response-header', 'enforce'),
    ...parseCSPHeaderValues(
      responseHeaders['content-security-policy-report-only'],
      'response-header',
      'report-only'
    ),
    ...parseCSPHeaderValues(domSignals.metaCsp, 'meta', 'enforce'),
    ...parseCSPHeaderValues(domSignals.metaCspReportOnly, 'meta', 'report-only'),
  ];

  if (cspPolicies.length > 0) {
    const xfoRaw = responseHeaders['x-frame-options']?.join(', ') ?? null;
    const hasXfo = isValidXFrameOptions(xfoRaw);
    const { results: advancedCspChecks } = analyzeCSPPolicies(cspPolicies, url, hasXfo, xfoRaw);
    // 既存のCSP項目 (SEC-CSP-*) を詳細解析結果に置き換え
    const nonCspChecks = baseSecurityChecks.filter((c) => !c.checkId.startsWith('SEC-CSP-'));
    baseSecurityChecks.length = 0;
    baseSecurityChecks.push(...nonCspChecks, ...advancedCspChecks);
  }

  // CSP 追加項目診断 (v1.8.0 T07 / NEW-03b)
  const cspExtrasContext: CspExtrasContext = {
    mixedContentDetected: (domSignals.mixedContent || []).length > 0,
    reportingEndpoints: responseHeaders['reporting-endpoints'] || [],
  };
  baseSecurityChecks.push(...checkCspExtras(cspPolicies, url, cspExtrasContext));

  // SPEC-01: ヘッダー未観測時はヘッダー依存の診断を「未観測」とする
  if (!headersObserved) {
    const hasMetaCsp = Boolean(domSignals.metaCsp && domSignals.metaCsp.length > 0);
    for (const c of baseSecurityChecks) {
      const isHeaderDependent = HEADER_DEPENDENT_CHECK_PREFIXES.some((prefix) =>
        c.checkId.startsWith(prefix)
      );
      if (isHeaderDependent) {
        // meta CSP が存在する場合の CSP 解析結果、または meta Report-Only の info 注記は meta 由来として維持
        if (
          c.checkId.startsWith('SEC-CSP-') &&
          c.checkId !== 'SEC-CSP-XFO-CONFLICT' &&
          (hasMetaCsp || c.checkId === 'SEC-CSP-META-RO')
        ) {
          continue;
        }
        c.status = 'unknown';
        c.severity = 'info';
        c.observed = 'HTTPレスポンスヘッダー未観測';
        c.description =
          '拡張機能がこのページのレスポンスヘッダーを観測できませんでした。ページを再読み込みしてから再調査してください。';
        c.recommendation = 'ページを再読み込み（リロード）してから再調査してください。';
      }
    }
  }

  // 6. ライブラリセキュリティ診断項目の生成 (EOL, CVE, バージョン不一致) (v1.7.0 T08 / SPEC-10: インスタンス単位)
  const librarySecurityChecks: SecurityCheckResult[] = [];
  // 旧形式 (v1.6.6 以前) の許容照合用に、指摘名を短くする前の名前を保持する (v1.8.8 T05)
  const legacyCheckNames = new Map<SecurityCheckResult, string>();
  let eolCount = 0;
  let vulnerableLibraryCount = 0;
  let mismatchCount = 0;

  for (const tech of technologies) {
    const productPolicy = getAdvisoryProductPolicy(tech.technology);
    const instances: TechnologyInstance[] =
      tech.instances && tech.instances.length > 0
        ? tech.instances
        : [
            {
              version: tech.version,
              evidence: tech.evidence,
              advisories: tech.advisories || [],
              eol: tech.eolInfo || {
                status: tech.supportStatus || 'Unknown',
                eolDate: tech.eolDate ?? null,
                source: 'Internal Policy',
                recommendation: '現行のサポート対象バージョンへの移行を検討してください。',
              },
              eolInfo: tech.eolInfo,
              supportStatus: tech.supportStatus,
              eolDate: tech.eolDate,
              advisoryMatchStatus: tech.advisoryMatchStatus,
              maxCvss: tech.maxCvss,
            },
          ];

    let techEolCheckIdx = 0;
    let techCveCheckIdx = 0;

    for (const inst of instances) {
      const instSupportStatus = inst.supportStatus ?? inst.eol?.status ?? tech.supportStatus;
      const instEolInfo = inst.eol ?? inst.eolInfo ?? tech.eolInfo;
      const instEolDate = inst.eolDate ?? instEolInfo?.eolDate ?? tech.eolDate;
      const instVersion = inst.version;

      // EOL判定のセキュリティチェック追加 (インスタンスごと)
      if (instSupportStatus === 'EOL') {
        eolCount++;
        const eolCheckId =
          techEolCheckIdx === 0
            ? `SEC-EOL-${tech.technology.toUpperCase()}`
            : `SEC-EOL-${tech.technology.toUpperCase()}-${instVersion || techEolCheckIdx + 1}`;
        techEolCheckIdx++;

        const eolName =
          instances.length > 1 && instVersion
            ? `${tech.technology} (${instVersion}) サポート終了 (EOL)`
            : `${tech.technology} サポート終了 (EOL)`;
        const eolFindingId = `${generateFindingIdFromCheck(
          eolCheckId,
          url,
          `${tech.technology}:${instVersion || 'unknown'}:eol`
        )}${instVersion ? `_${instVersion}` : ''}`;

        const isDistroEol = Boolean(tech.distroInference && instEolInfo?.source === 'endoflife.date（OS のライフサイクル）');
        const distroReleaseWithConf = formatDistroReleaseWithConfidence(tech);
        const eolObserved = isDistroEol
          ? `検出バージョン: ${instVersion || '不明'}（推定した OS: ${distroReleaseWithConf || instEolInfo?.label || 'OS'}、EOL日: ${instEolDate || '過去'}）`
          : `検出バージョン: ${instVersion || '不明'} (EOL日: ${instEolDate || '過去'})`;
        const eolDescription = isDistroEol
          ? `${tech.technology}${instVersion ? ` (${instVersion})` : ''} が稼働する推定 OS（${distroReleaseWithConf || instEolInfo?.label || 'OS'}）の標準サポートが終了しています。新たな脆弱性が発見されてもセキュリティパッチが提供されない可能性があります。`
          : `${tech.technology}${instVersion ? ` (${instVersion})` : ''} は公式サポートが終了しています。新たな脆弱性が発見されてもセキュリティパッチが提供されません。`;

        librarySecurityChecks.push({
          checkId: eolCheckId,
          category: 'library-security',
          name: eolName,
          status: 'warning',
          severity: 'medium',
          observed: eolObserved,
          description: eolDescription,
          recommendation: instEolInfo?.recommendation || '現行のサポート対象バージョンへの移行を検討してください。',
          referenceUrls: instEolInfo?.sourceUrl ? [instEolInfo.sourceUrl] : [],
          scope: url,
          findingId: eolFindingId,
        });
      }

      // CVE該当判定のセキュリティチェック追加 (v1.7.0 T03 / SPEC-13 & T08 / SPEC-10: インスタンスごと)
      const instAdvisories = inst.advisories || [];
      const instMatchStatus =
        inst.advisoryMatchStatus ??
        (instAdvisories.length > 0 ? 'Potentially Affected' : tech.advisoryMatchStatus);

      const isPotentiallyAffectedMatch =
        instMatchStatus === 'Potentially Affected' && instAdvisories.length > 0;
      const isNeedsReviewMatch =
        instMatchStatus === 'Needs Review' && instAdvisories.length > 0;

      if (isPotentiallyAffectedMatch || isNeedsReviewMatch) {
        if (isPotentiallyAffectedMatch) {
          vulnerableLibraryCount++;
        }
        const topAdvisory = instAdvisories[0];
        const severityRank: Record<string, number> = {
          critical: 4,
          high: 3,
          medium: 2,
          low: 1,
        };
        let highestSeverity: 'critical' | 'high' | 'medium' | 'low' = 'medium';
        let highestRank = 0;
        const hasKev = instAdvisories.some((a) => a.kev === true);

        for (const adv of instAdvisories) {
          const s = String(adv.severity || '').toLowerCase();
          const r = severityRank[s] ?? 0;
          if (r > highestRank) {
            highestRank = r;
            highestSeverity = s as 'critical' | 'high' | 'medium' | 'low';
          }
        }

        const instMaxCvss = inst.maxCvss ?? tech.maxCvss;
        if (highestRank === 0 && typeof instMaxCvss === 'number') {
          if (instMaxCvss >= 9.0) highestSeverity = 'critical';
          else if (instMaxCvss >= 7.0) highestSeverity = 'high';
          else if (instMaxCvss >= 4.0) highestSeverity = 'medium';
          else highestSeverity = 'low';
        }

        const recordSeverity: 'critical' | 'high' | 'medium' | 'low' = hasKev
          ? 'critical'
          : highestSeverity;
        // Needs Review で該当する製品（例: axios）は warning / low として扱い、それ以外は従来どおりとする (v1.8.7 T04)
        const checkStatus: SecurityCheckResult['status'] = isNeedsReviewMatch ? 'warning' : 'fail';
        const severity: 'critical' | 'high' | 'medium' | 'low' = isNeedsReviewMatch
          ? 'low'
          : recordSeverity;

        const isEol = instSupportStatus === 'EOL';

        const cveRecommendation = formatAdvisoryRecommendation(instVersion, instAdvisories, {
          isEol,
          technologyName: tech.technology,
        });

        const kevIds = instAdvisories.filter((a) => a.kev === true).map((a) => a.id);
        const kevNote = kevIds.length > 0 ? ` / CISA KEV: ${kevIds.join(', ')}` : '';
        const kevDescSuffix =
          kevIds.length > 0 ? `（悪用確認済み（CISA KEV）: ${kevIds.join(', ')}）` : '';
        const policyNoteSuffix = productPolicy?.findingNote ? `\n${productPolicy.findingNote}` : '';

        const cveCheckId =
          techCveCheckIdx === 0
            ? `SEC-CVE-${tech.technology.toUpperCase()}`
            : `SEC-CVE-${tech.technology.toUpperCase()}-${instVersion || techCveCheckIdx + 1}`;
        techCveCheckIdx++;

        if (productPolicy?.findingNote) {
          tech.advisoryFindingNote = productPolicy.findingNote;
        }

        const advisoryIds = instAdvisories.map((a) => a.id);
        const fullIdsText = advisoryIds.join(', ');
        const displayIdsText = formatAdvisoryIdListForName(advisoryIds);
        const legacyCveName =
          instances.length > 1 && instVersion
            ? `${tech.technology} (${instVersion}) 既知脆弱性 (${fullIdsText})`
            : `${tech.technology} 既知脆弱性 (${fullIdsText})`;
        const cveName =
          instances.length > 1 && instVersion
            ? `${tech.technology} (${instVersion}) 既知脆弱性 (${displayIdsText})`
            : `${tech.technology} 既知脆弱性 (${displayIdsText})`;
        const cveFindingId = `${generateFindingIdFromCheck(
          cveCheckId,
          url,
          `${tech.technology}:${instVersion || 'unknown'}:cve`
        )}${instVersion ? `_${instVersion}` : ''}`;

        const observedText = isNeedsReviewMatch
          ? `バージョン ${instVersion} に該当する記録 ${instAdvisories.length} 件（要確認。記録の最大の重大度: ${recordSeverity.toUpperCase()}${kevNote}）`
          : `バージョン ${instVersion} に該当する既知脆弱性 ${instAdvisories.length} 件 (重大度: ${severity.toUpperCase()}${kevNote})`;

        const cveCheck: SecurityCheckResult = {
          checkId: cveCheckId,
          category: 'library-security',
          name: cveName,
          status: checkStatus,
          severity,
          observed: observedText,
          description: `${topAdvisory.summary}${kevDescSuffix}${policyNoteSuffix}`,
          recommendation: cveRecommendation,
          referenceUrls: topAdvisory.referenceUrls,
          scope: url,
          findingId: cveFindingId,
        };
        legacyCheckNames.set(cveCheck, legacyCveName);
        librarySecurityChecks.push(cveCheck);
      }
    }

    // バージョン不一致判定のセキュリティチェック追加
    if (tech.versionIntegrity && tech.versionIntegrity.status === 'mismatch') {
      mismatchCount++;
      librarySecurityChecks.push({
        checkId: `SEC-MISMATCH-${tech.technology.toUpperCase()}`,
        category: 'library-security',
        name: `${tech.technology} CSS/JSバージョン不一致`,
        status: 'warning',
        severity: 'low',
        observed: `CSS: ${tech.versionIntegrity.cssVersion} / JS: ${tech.versionIntegrity.jsVersion}`,
        description: tech.versionIntegrity.detail,
        recommendation: tech.versionIntegrity.recommendation,
        referenceUrls: [],
        scope: url,
      });
    }

    // ディストリの修正状況（要確認）セキュリティチェック追加 (v1.8.1 T06 / H4a)
    if (tech.distroAdvisories && tech.distroAdvisories.reviewCount > 0) {
      const da = tech.distroAdvisories;
      const notFixedCount = da.cves.filter((c) => c.distroStatus === 'not-fixed').length;
      const openCount = da.cves.filter((c) => c.distroStatus === 'open').length;
      const unknownRevCount = da.cves.filter((c) => c.distroStatus === 'unknown-revision').length;
      const noDataCount = da.cves.filter((c) => c.distroStatus === 'no-data').length;
      const releaseName = formatDistroReleaseWithConfidence(tech);

      const parts: string[] = [];
      if (notFixedCount > 0) parts.push(`修正版より古い ${notFixedCount} 件`);
      if (openCount > 0) parts.push(`ディストリで未修正 ${openCount} 件`);
      if (unknownRevCount > 0) parts.push(`パッケージ版が不明 ${unknownRevCount} 件`);
      if (noDataCount > 0) parts.push(`ディストリのデータに無い ${noDataCount} 件`);
      const breakdownText = parts.length > 0 ? `（${parts.join('・')}）` : '';

      const checkId = `SEC-DISTRO-CVE-${tech.technology.toUpperCase()}`;
      librarySecurityChecks.push({
        checkId,
        category: 'library-security',
        name: `${tech.technology} ディストリの修正状況（要確認）`,
        status: 'warning',
        severity: 'low',
        observed: `推定したリリース ${releaseName} のディストリのデータと照合: 要確認 ${da.reviewCount} 件${breakdownText}`,
        description: '推定にもとづく判定であり Needs Review です。セキュリティ修正がバックポートされている可能性があるため、バージョン番号だけでは脆弱性の有無を断定できません。パッケージ版が取れないときは、サーバー側でパッケージの版を確かめる必要があります。',
        recommendation: 'サーバー側でパッケージの版を確かめ、ディストリの修正版以上に更新してください。',
        referenceUrls: [],
        scope: url,
        findingId: generateFindingIdFromCheck(checkId, url, `${tech.technology}:${tech.version || 'unknown'}:distro-cve`),
      });
    }
  }

  // 6.0.1 WordPress プラグイン照合の指摘（§5.4・H12。該当のあるプラグインが 1 つ以上あればサイトで 1 件）
  const matchedWpPlugins = technologies
    .flatMap((t) => t.wpPlugins || [])
    .filter((p) => p.assessment && p.assessment.matchedCount > 0);
  if (matchedWpPlugins.length > 0) {
    matchedWpPlugins.sort((a, b) => {
      const aLower = a.name.toLowerCase();
      const bLower = b.name.toLowerCase();
      return aLower < bLower ? -1 : aLower > bLower ? 1 : 0;
    });
    const pluginCount = matchedWpPlugins.length;
    const totalMatches = matchedWpPlugins.reduce(
      (sum, p) => sum + (p.assessment?.matchedCount ?? 0),
      0
    );
    const listedItems = matchedWpPlugins
      .slice(0, 5)
      .map((p) => `${p.name} ${p.version || '版不明'}（${p.assessment?.matchedCount ?? 0} 件）`);
    const extraSuffix = pluginCount > 5 ? `、ほか ${pluginCount - 5} 個` : '';
    const resourceKey = Array.from(
      new Set(
        matchedWpPlugins.map((p) => `${p.name.toLowerCase()}@${p.version ?? 'unknown'}`)
      )
    )
      .sort()
      .join(',');

    librarySecurityChecks.push({
      checkId: 'SEC-WP-PLUGIN-CVE',
      category: 'library-security',
      name: 'WordPress プラグインの既知の脆弱性（要確認）',
      status: 'warning',
      severity: 'low',
      observed: `アセットの URL から推定した版と同梱データの照合: 該当のあるプラグイン ${pluginCount} 個・該当の総数 ${totalMatches} 件（${listedItems.join('、')}${extraSuffix}）`,
      description:
        'プラグインの版はアセットの URL から推定したもので、推定にもとづく判定であり Needs Review です。この結果だけでは脆弱性の有無を断定できません。',
      recommendation:
        'WordPress の管理画面でプラグインの版を確かめ、該当する場合は修正版以上に更新してください。内訳と Wordfence の記録へのリンクは、WordPress の技術の詳細にあります。',
      referenceUrls: [],
      scope: url,
      findingId: generateFindingIdFromCheck('SEC-WP-PLUGIN-CVE', url, resourceKey),
    });
  }

  // 6.0.2 WordPress テーマ照合の指摘（§5.3・H7。該当のあるテーマが 1 つ以上あればサイトで 1 件）
  const matchedWpThemes = technologies
    .flatMap((t) => t.wpThemes || [])
    .filter((th) => th.assessment && th.assessment.matchedCount > 0);
  if (matchedWpThemes.length > 0) {
    matchedWpThemes.sort((a, b) => {
      const aLower = a.name.toLowerCase();
      const bLower = b.name.toLowerCase();
      return aLower < bLower ? -1 : aLower > bLower ? 1 : 0;
    });
    const themeCount = matchedWpThemes.length;
    const totalMatches = matchedWpThemes.reduce(
      (sum, th) => sum + (th.assessment?.matchedCount ?? 0),
      0
    );
    const listedItems = matchedWpThemes
      .slice(0, 5)
      .map((th) => `${th.name} ${th.version || '版不明'}（${th.assessment?.matchedCount ?? 0} 件）`);
    const extraSuffix = themeCount > 5 ? `、ほか ${themeCount - 5} 個` : '';
    const resourceKey = Array.from(
      new Set(
        matchedWpThemes.map((th) => `${th.name.toLowerCase()}@${th.version ?? 'unknown'}`)
      )
    )
      .sort()
      .join(',');

    librarySecurityChecks.push({
      checkId: 'SEC-WP-THEME-CVE',
      category: 'library-security',
      name: 'WordPress テーマの既知の脆弱性（要確認）',
      status: 'warning',
      severity: 'low',
      observed: `style.css かアセットの URL から取った版と同梱データの照合: 該当のあるテーマ ${themeCount} 個・該当の総数 ${totalMatches} 件（${listedItems.join('、')}${extraSuffix}）`,
      description:
        'テーマの版は、読み込み済みの style.css かアセットの URL から取ったもので、推定にもとづく判定であり Needs Review です。この結果だけでは脆弱性の有無を断定できません。',
      recommendation:
        'WordPress の管理画面でテーマの版を確かめ、該当する場合は修正版以上に更新してください。内訳と Wordfence の記録へのリンクは、WordPress の技術の詳細にあります。',
      referenceUrls: [],
      scope: url,
      findingId: generateFindingIdFromCheck('SEC-WP-THEME-CVE', url, resourceKey),
    });
  }

  const allSecurityChecks = [...librarySecurityChecks, ...baseSecurityChecks];

  // 6.1 安定ID (FindingId) の付与と許容・除外設定 (FindingException) の照合 (Rev.2.1 IMP-10 / v1.7.0 T10 IMPL-09)
  const exceptions = await deps.getAllFindingExceptions();
  for (const c of allSecurityChecks) {
    if (!c.findingId) {
      c.findingId = generateFindingIdFromCheck(c.checkId, url);
    }
    const exMatch = matchFindingException(c.findingId, url, exceptions, {
      checkId: c.checkId,
      name: legacyCheckNames.get(c) ?? c.name,
    });
    c.exceptionStatus = exMatch.status;
    if (exMatch.exception) {
      c.exceptionReason = exMatch.exception.reason;
      c.exceptionId = exMatch.exception.id;
    }
  }

  // 7. 統計集計 (要確認と重大度別内訳の共通ルールに従い集計 - v1.7.1 T01)
  const { requiresAttentionCount, securityFindings } = summarizeSecurityChecks(allSecurityChecks);

  const isHttps = url.toLowerCase().startsWith('https://');

  // 8. 外部通信先・サードパーティドメイン分析 (Rev.2.1 IMP-11 / v1.7.1 T05: 実際に読み込まれたリソースを主にしDOM参照で補完)
  const resourceUrls = collectLoadedResourceUrls(url, domSignals);
  const externalConnections = analyzeExternalConnections(url, resourceUrls);

  // 8.1 調査完全性評価 (Rev.2.1 IMP-08 / v1.7.1 T06)
  const domItemCount = countDomItems(domSignals);
  const hasDomRefs = hasDomResourceReferences(domSignals);
  const hasDom = Boolean(
    domSignals.title ||
      domItemCount > 0 ||
      hasDomRefs ||
      (domSignals.resourceEntries && domSignals.resourceEntries.length > 0)
  );
  const coverage = assessInspectionCoverage({
    hasDom,
    hasHeaders: headersObserved,
    hasCookiesPermission: true,
    cookieCount: cookies.length,
    hasWebRequestPermission: deps.hasWebRequestPermission ?? true,
    unobservedPreScan: !headersObserved,
    domItemCount,
    headerCount: Object.keys(responseHeaders).length,
    domCollectionPartial: domSignals.collectionPartial,
    domCollectionReasons: domSignals.collectionErrors,
    hasDomResourceReferences: hasDomRefs,
    externalConnectionCount: externalConnections.totalConnections,
  });

  // 8.2 WAF・ボット対策の確認画面検出 (v1.8.0 T04 / G6)
  const interstitial = detectInterstitial(domSignals, responseHeaders);
  if (interstitial) {
    coverage.overallStatus = 'partial';
    if (!coverage.details) {
      coverage.details = {};
    }
    if (!coverage.details.partialReasons) {
      coverage.details.partialReasons = [];
    }
    const reason = `WAF・ボット対策の確認画面（${interstitial.vendor}）を診断している可能性があります`;
    if (!coverage.details.partialReasons.includes(reason)) {
      coverage.details.partialReasons.push(reason);
    }
  }

  const advMeta = getAdvisoryDbMetadata();
  // DB の版が取れない場合（空や既定値 unknown かつ generatedAt も空）は仮の値で埋めず未定義にする
  const rawDataVersion =
    advMeta.dataVersion && advMeta.dataVersion !== 'unknown' ? advMeta.dataVersion : '';
  let advDbVersion: string | undefined;
  if (/^\d{8}$/.test(rawDataVersion)) {
    advDbVersion = `${rawDataVersion.slice(0, 4)}-${rawDataVersion.slice(4, 6)}-${rawDataVersion.slice(6, 8)}`;
  } else if (advMeta.generatedAt) {
    advDbVersion = advMeta.generatedAt.slice(0, 10);
  } else {
    advDbVersion = rawDataVersion || undefined;
  }

  const rawReport: InspectionReport = {
    id: `rep_${Date.now()}_${Math.random().toString(36).substring(2, 8)}`,
    url,
    hostname,
    inspectedAt: new Date().toISOString(),
    extensionVersion: EXTENSION_VERSION,
    rulesVersion: RULES_VERSION,
    ...(advDbVersion !== undefined ? { advisoryDatabaseVersion: advDbVersion } : {}),
    coverage,
    ...(interstitial ? { interstitial } : {}),
    summary: {
      totalTechnologies: technologies.length,
      requiresAttentionCount,
      securityFindings,
      librarySecurity: {
        eolCount,
        vulnerableLibraryCount,
        mismatchCount,
      },
      isHttps,
      mixedContentCount: domSignals.mixedContent.length,
    },
    technologies,
    securityChecks: allSecurityChecks,
    cookies: evaluatedCookies,
    cspPolicies,
    mixedContent: domSignals.mixedContent,
    externalConnections,
    ...(headersObserved ? { cspExtrasContext } : {}),
  };

  // URLマスク（クエリ・フラグメント除去）および単一レポートサイズ・evidence上限の適用 (IMPL-06, IMPL-07)
  const report = enforceReportStorageLimits(sanitizeReportUrls(rawReport));

  // 8. 履歴保存（シークレットタブは保存しない。通常タブは失敗しても調査自体は失敗させず、画面への通知情報を付与する: H1, IMPL-06）
  if (deps.tab.incognito === true) {
    report.historySkipped = 'incognito';
  } else if (deps.saveReport) {
    try {
      await deps.saveReport(report);
    } catch (err) {
      const errMsg = err instanceof Error ? err.message : String(err);
      report.historySaveFailed = true;
      report.storageWarning = `履歴の保存に失敗しました（${errMsg || 'ストレージ書き込みエラー'}）。今回の調査結果は表示されていますが、履歴には残っていません。`;
    }
  }

  // 9. バッジ更新
  if (deps.updateBadge) {
    deps.updateBadge(
      requiresAttentionCount > 0 ? requiresAttentionCount : technologies.length,
      requiresAttentionCount > 0,
      currentTabId
    );
  }

  return report;
}

/**
 * 総合調査を実行するメインコントローラー (Version 1.1)
 */
async function runInspection(tabId?: number): Promise<InspectionReport> {
  let targetTab: chrome.tabs.Tab | undefined;

  if (tabId) {
    targetTab = await chrome.tabs.get(tabId);
  } else {
    const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
    targetTab = tabs[0];
  }

  if (!targetTab || !targetTab.url || !targetTab.id) {
    throw new Error('調査対象のアクティブなタブが見つかりませんでした。');
  }

  return executeInspection({
    tab: { id: targetTab.id, url: targetTab.url, incognito: targetTab.incognito === true },
    fetchDomSignals,
    fetchRuntimeVersions,
    getCachedHeaders,
    getInspectedCookies,
    getAllFindingExceptions,
    saveReport: saveReportToHistory,
    updateBadge: (count, isWarning, currentTabId) => {
      if (typeof chrome !== 'undefined' && chrome.action) {
        chrome.action.setBadgeText({ text: String(count), tabId: currentTabId });
        chrome.action.setBadgeBackgroundColor({
          color: isWarning ? '#E53E3E' : '#3182CE',
          tabId: currentTabId,
        });
      }
    },
    hasWebRequestPermission: typeof chrome !== 'undefined' && Boolean(chrome.webRequest),
    loadWordPressPluginData: loadBundledWordPressPluginData,
    loadWordPressThemeData: loadBundledWordPressThemeData,
    fetchThemeStyleHeaders,
  });
}

// E2Eテストおよび内部検証用グローバル公開
if (typeof globalThis !== 'undefined') {
  (globalThis as any).runInspection = runInspection;
}

const PRIVILEGED_MESSAGE_TYPES = new Set([
  'INSPECT_CURRENT_TAB',
  'GET_HISTORY',
  'GET_ALL_REPORTS',
  'GET_REPORT_BY_ID',
  'DELETE_HISTORY_ITEM',
  'CLEAR_HISTORY',
  'GET_FINDING_EXCEPTIONS',
  'SAVE_FINDING_EXCEPTION',
  'DELETE_FINDING_EXCEPTION',
]);

/**
 * メッセージ送信元が拡張機能自身の特権ページ（popup / dashboard 等）であるか検証する (v1.7.0 T10 / IMPL-05)
 * - sender.id === chrome.runtime.id かつ sender.url が拡張機能のページ (chrome-extension://<id>/...) のときのみ許可
 * - content script (sender.url が https:// 等) からの特権メッセージを拒否する
 */
export function isPrivilegedExtensionSender(
  sender?: chrome.runtime.MessageSender
): boolean {
  if (!sender || typeof sender !== 'object') {
    return false;
  }
  const runtimeId =
    typeof chrome !== 'undefined' && typeof chrome.runtime?.id === 'string' && chrome.runtime.id
      ? chrome.runtime.id
      : undefined;

  if (runtimeId) {
    if (sender.id !== runtimeId) {
      return false;
    }
  } else if (typeof sender.id !== 'string' || !sender.id) {
    return false;
  }

  if (typeof sender.url !== 'string' || !sender.url) {
    return false;
  }

  const expectedId = runtimeId || sender.id;
  const expectedPrefix = `chrome-extension://${expectedId}/`;
  const runtimeBaseUrl =
    typeof chrome !== 'undefined' && typeof chrome.runtime?.getURL === 'function'
      ? chrome.runtime.getURL('')
      : expectedPrefix;

  if (!sender.url.startsWith(expectedPrefix) && !sender.url.startsWith(runtimeBaseUrl)) {
    return false;
  }

  return true;
}

/**
 * 受信したメッセージの型と必須フィールドの形式を検証する (v1.7.0 T10 / IMPL-05)
 */
export function validateRuntimeMessage(
  message: unknown
): { valid: boolean; knownType: boolean; error?: string } {
  if (!message || typeof message !== 'object') {
    return { valid: false, knownType: false, error: 'Message must be an object' };
  }

  const msg = message as Record<string, unknown>;
  if (typeof msg.type !== 'string' || !PRIVILEGED_MESSAGE_TYPES.has(msg.type)) {
    return { valid: false, knownType: false, error: 'Unknown message type' };
  }

  switch (msg.type) {
    case 'INSPECT_CURRENT_TAB': {
      if (
        msg.tabId !== undefined &&
        (typeof msg.tabId !== 'number' || !Number.isInteger(msg.tabId) || msg.tabId < 0)
      ) {
        return { valid: false, knownType: true, error: 'Invalid tabId' };
      }
      return { valid: true, knownType: true };
    }
    case 'GET_HISTORY':
    case 'GET_ALL_REPORTS':
    case 'CLEAR_HISTORY':
    case 'GET_FINDING_EXCEPTIONS':
      return { valid: true, knownType: true };
    case 'GET_REPORT_BY_ID':
    case 'DELETE_HISTORY_ITEM':
    case 'DELETE_FINDING_EXCEPTION': {
      if (typeof msg.id !== 'string' || msg.id.trim().length === 0 || msg.id.length > 256) {
        return { valid: false, knownType: true, error: 'Invalid id' };
      }
      return { valid: true, knownType: true };
    }
    case 'SAVE_FINDING_EXCEPTION': {
      if (!msg.exception || typeof msg.exception !== 'object') {
        return { valid: false, knownType: true, error: 'Missing exception object' };
      }
      const ex = msg.exception as Record<string, unknown>;
      const validStatuses = new Set(['accepted', 'false-positive', 'muted']);
      if (
        typeof ex.id !== 'string' ||
        ex.id.trim().length === 0 ||
        ex.id.length > 128 ||
        typeof ex.findingId !== 'string' ||
        ex.findingId.trim().length === 0 ||
        ex.findingId.length > 256 ||
        typeof ex.status !== 'string' ||
        !validStatuses.has(ex.status) ||
        typeof ex.reason !== 'string' ||
        ex.reason.length > 2000 ||
        typeof ex.createdAt !== 'string' ||
        ex.createdAt.trim().length === 0
      ) {
        return { valid: false, knownType: true, error: 'Invalid exception fields' };
      }
      if (ex.targetUrl !== undefined && (typeof ex.targetUrl !== 'string' || ex.targetUrl.length > 2048)) {
        return { valid: false, knownType: true, error: 'Invalid exception targetUrl' };
      }
      if (ex.checkId !== undefined && (typeof ex.checkId !== 'string' || ex.checkId.length > 128)) {
        return { valid: false, knownType: true, error: 'Invalid exception checkId' };
      }
      return { valid: true, knownType: true };
    }
    default:
      return { valid: false, knownType: false, error: 'Unknown message type' };
  }
}

/**
 * chrome.runtime.onMessage リスナー本体 (v1.7.0 T10 / IMPL-05)
 * - 未知のメッセージには同期的に false を返す
 * - 特権メッセージは sender 検証およびペイロード検証を通過したときのみ実行する
 */
export function handleRuntimeMessage(
  message: unknown,
  sender: chrome.runtime.MessageSender,
  sendResponse: (response?: any) => void
): boolean {
  const validation = validateRuntimeMessage(message);
  if (!validation.knownType) {
    return false;
  }

  if (!isPrivilegedExtensionSender(sender)) {
    sendResponse({
      success: false,
      error: '権限エラー: 拡張機能ページ以外からの特権メッセージは拒否されました。',
    });
    return false;
  }

  if (!validation.valid) {
    sendResponse({
      success: false,
      error: `不正なメッセージ形式です: ${validation.error || 'validation failed'}`,
    });
    return false;
  }

  const msg = message as Record<string, any>;

  if (msg.type === 'INSPECT_CURRENT_TAB') {
    runInspection(msg.tabId)
      .then((report) => sendResponse({ success: true, report }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (msg.type === 'GET_HISTORY') {
    getHistorySummaries()
      .then((history) => sendResponse({ success: true, history }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (msg.type === 'GET_ALL_REPORTS') {
    getAllHistoryReports()
      .then((reports) => sendResponse({ success: true, reports }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (msg.type === 'GET_REPORT_BY_ID') {
    getReportById(msg.id)
      .then((report) => sendResponse({ success: true, report }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (msg.type === 'DELETE_HISTORY_ITEM') {
    deleteReportById(msg.id)
      .then(() => sendResponse({ success: true }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (msg.type === 'CLEAR_HISTORY') {
    clearAllHistory()
      .then(() => sendResponse({ success: true }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  // --- Rev.2.1 IMP-10: 許容・除外設定メッセージハンドラ ---
  if (msg.type === 'GET_FINDING_EXCEPTIONS') {
    getAllFindingExceptions()
      .then((exceptions) => sendResponse({ success: true, exceptions }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (msg.type === 'SAVE_FINDING_EXCEPTION') {
    saveFindingException(msg.exception as FindingException)
      .then(() => sendResponse({ success: true }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  if (msg.type === 'DELETE_FINDING_EXCEPTION') {
    deleteFindingException(msg.id)
      .then(() => sendResponse({ success: true }))
      .catch((err) => sendResponse({ success: false, error: err.message }));
    return true;
  }

  return false;
}

// メッセージリスナー
if (typeof chrome !== 'undefined' && chrome.runtime?.onMessage) {
  chrome.runtime.onMessage.addListener(handleRuntimeMessage);
}
