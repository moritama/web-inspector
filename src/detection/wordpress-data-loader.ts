/**
 * Web Technology & Security Inspector
 * WordPress プラグイン・テーマ脆弱性データの読み込み (src/detection/wordpress-data-loader.ts)
 *
 * 拡張機能パッケージ内の同梱データだけを fetch で取得する（v1.8.6 T03 / H8、v1.8.8 T03 / §5.1）。
 * 外部通信や動的インポートは行わない。
 */

export const WORDPRESS_PLUGIN_DATA_PATH = 'data/wordpress-plugins.json';
export const WORDPRESS_THEME_DATA_PATH = 'data/wordpress-themes.json';

/** データ読み込み関数の生成オプション */
export interface WordPressPluginDataLoaderOptions {
  /** 既定: 呼び出し時点の globalThis.fetch */
  fetchImpl?: typeof fetch;
  /** 既定: 呼び出し時点の chrome.runtime.getURL */
  getUrl?: (path: string) => string;
}

/**
 * パッケージ内の指定パスの JSON ファイルを読み込む関数を生成する。
 * 生成時点ではグローバルオブジェクトを参照せず、初回呼び出し時に解決する。
 * 読み込みに成功した値はメモリ上に保持して再利用し、失敗時は次回再試行できるよう保持しない。
 *
 * @param dataPath 拡張機能パッケージ内の相対パス
 * @param options テスト用の fetch / URL 解決の差し替えオプション
 * @returns JSON.parse 済みのデータを返す非同期関数（失敗時は拒否された Promise）
 */
function createBundledJsonLoader(
  dataPath: string,
  options?: WordPressPluginDataLoaderOptions
): () => Promise<unknown> {
  let hasCached = false;
  let cachedValue: unknown = null;

  return async (): Promise<unknown> => {
    if (hasCached) {
      return cachedValue;
    }

    const resolveUrl =
      options?.getUrl ??
      (typeof chrome !== 'undefined' && typeof chrome?.runtime?.getURL === 'function'
        ? (path: string) => chrome.runtime.getURL(path)
        : undefined);

    if (!resolveUrl) {
      throw new Error('chrome.runtime.getURL を利用できない環境のため、同梱データを読み込めません。');
    }

    const fetchFn =
      options?.fetchImpl ??
      (typeof globalThis.fetch === 'function' ? globalThis.fetch : undefined);

    if (!fetchFn) {
      throw new Error('fetch が利用できないため、同梱データを読み込めません。');
    }

    const url = resolveUrl(dataPath);
    const res = await fetchFn(url);
    if (!res.ok) {
      throw new Error(`同梱データの読み込みに失敗しました (HTTP ${res.status})`);
    }

    const text = await res.text();
    const parsed: unknown = JSON.parse(text);
    cachedValue = parsed;
    hasCached = true;
    return parsed;
  };
}

/**
 * パッケージ内の WordPress プラグイン脆弱性データを読み込む関数を生成する。
 * 生成時点ではグローバルオブジェクトを参照せず、初回呼び出し時に解決する。
 * 読み込みに成功した値はメモリ上に保持して再利用し、失敗時は次回再試行できるよう保持しない。
 *
 * @param options テスト用の fetch / URL 解決の差し替えオプション
 * @returns JSON.parse 済みのデータを返す非同期関数（失敗時は拒否された Promise）
 */
export function createWordPressPluginDataLoader(
  options?: WordPressPluginDataLoaderOptions
): () => Promise<unknown> {
  return createBundledJsonLoader(WORDPRESS_PLUGIN_DATA_PATH, options);
}

/**
 * パッケージ内の WordPress テーマ脆弱性データを読み込む関数を生成する。
 * 生成時点ではグローバルオブジェクトを参照せず、初回呼び出し時に解決する。
 * 読み込みに成功した値はメモリ上に保持して再利用し、失敗時は次回再試行できるよう保持しない。
 *
 * @param options テスト用の fetch / URL 解決の差し替えオプション
 * @returns JSON.parse 済みのデータを返す非同期関数（失敗時は拒否された Promise）
 */
export function createWordPressThemeDataLoader(
  options?: WordPressPluginDataLoaderOptions
): () => Promise<unknown> {
  return createBundledJsonLoader(WORDPRESS_THEME_DATA_PATH, options);
}
