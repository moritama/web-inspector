/**
 * テーマの style.css の読み取り（本物の fetchThemeStyleHeaders）を、偽のページで動かす補助（今回の版の T01。指示書 §3.1）
 *
 * - chrome.scripting.executeScript を偽物にし、渡された関数を「ソースの文字列から作り直して」node:vm の別の文脈（偽のページ）で実行する
 *   （Chrome も関数を直列化してページで作り直す。外の関数・変数を参照していれば、ここで ReferenceError になる。§3.1「1 つで完結」）
 * - 偽のページの fetch は、呼ばれた URL と指定（init）を記録し、テストが決めた応答を返す。AbortSignal が中断されたら拒否する（本物の fetch と同じ）
 * - service worker の側の fetch（globalThis.fetch）は、呼ばれたら記録する（§3.1「service worker からの fetch は禁止」）
 * - 戻り値は structuredClone を通す（拡張に返るのは直列化できる値だけ）
 * テストは同じファイルの中で並べて実行しない（chrome と fetch を一時的に差し替えるため、await で順に呼ぶ）。
 */
import * as vm from 'node:vm';
import { vi } from 'vitest';
import * as serviceWorker from '../../src/background/service-worker';

export type ThemeStyleHeader = { slug: string; version: string | null; template: string | null };
export type ThemeStyleReader = (tabId: number, urls: string[]) => Promise<ThemeStyleHeader[]>;

export interface PageFetchCall {
  url: string;
  init: Record<string, unknown> | undefined;
}

export type PageRespond = (url: string, init: Record<string, unknown> | undefined) => Response | Promise<Response>;

export interface Injection {
  world?: string;
  target?: { tabId?: number; allFrames?: boolean; frameIds?: number[] };
  func?: unknown;
  files?: unknown;
  args?: unknown[];
}

export interface FakePageRun<T> {
  value: T | undefined;
  /** 偽のページの fetch の呼び出し */
  pageFetchCalls: PageFetchCall[];
  /** executeScript に渡された引数（最後の 1 回） */
  injection: Injection | undefined;
  /** executeScript を呼んだ回数 */
  injectionCount: number;
  /** service worker の側の fetch の呼び出し回数 */
  serviceWorkerFetchCount: number;
  /** 例外 */
  error: unknown;
  elapsedMs: number;
}

/** 実装の前でも型検査が通るよう、名前で取り出す（実装の方針: service-worker.ts から fetchThemeStyleHeaders を export する） */
export function getThemeStyleReader(): ThemeStyleReader {
  const fn = (serviceWorker as unknown as Record<string, unknown>).fetchThemeStyleHeaders;
  if (typeof fn !== 'function') {
    throw new Error('fetchThemeStyleHeaders が src/background/service-worker.ts から export されていません');
  }
  return fn as ThemeStyleReader;
}

/** init.headers から accept の値を取り出す（プレーンなオブジェクト・Headers・配列のどれでも） */
export function acceptOf(init: Record<string, unknown> | undefined): string | null {
  const h = init?.headers as unknown;
  if (!h) return null;
  if (typeof (h as { get?: unknown }).get === 'function') {
    return (h as { get: (k: string) => string | null }).get('accept') ?? null;
  }
  if (Array.isArray(h)) {
    const hit = (h as Array<[string, string]>).find(([k]) => String(k).toLowerCase() === 'accept');
    return hit ? String(hit[1]) : null;
  }
  for (const [k, v] of Object.entries(h as Record<string, unknown>)) {
    if (k.toLowerCase() === 'accept') return String(v);
  }
  return null;
}

/** 中断されたら拒否し、それまでは決着しない偽の応答（時間切れの確認用） */
export function hangingResponse(init: Record<string, unknown> | undefined): Promise<Response> {
  return new Promise<Response>((_resolve, reject) => {
    const signal = init?.signal as AbortSignal | undefined;
    if (signal && typeof signal.addEventListener === 'function') {
      if (signal.aborted) {
        reject(new DOMException('aborted', 'AbortError'));
        return;
      }
      signal.addEventListener('abort', () => reject(new DOMException('aborted', 'AbortError')));
    }
  });
}

export const cssResponse = (body: string | ReadableStream<Uint8Array>, status = 200): Response =>
  new Response(body, { status, headers: { 'content-type': 'text/css; charset=UTF-8' } });

/**
 * chrome.scripting.executeScript と service worker の fetch を偽物にした状態で body を実行する。
 * body の中で本物の fetchThemeStyleHeaders（直接、または executeInspection 経由）を呼ぶ。
 */
export async function withFakeThemePage<T>(
  respond: PageRespond,
  pageOrigin: string,
  body: (reader: ThemeStyleReader) => Promise<T>
): Promise<FakePageRun<T>> {
  const pageFetchCalls: PageFetchCall[] = [];
  const pageFetch = (input: unknown, init?: Record<string, unknown>): Promise<Response> => {
    const url =
      typeof input === 'string'
        ? input
        : input && typeof input === 'object' && 'url' in (input as Record<string, unknown>)
          ? String((input as { url: unknown }).url)
          : String(input);
    pageFetchCalls.push({ url, init });
    try {
      return Promise.resolve(respond(url, init));
    } catch (e) {
      return Promise.reject(e);
    }
  };

  const origin = new URL(pageOrigin);
  const sandbox: Record<string, unknown> = {
    fetch: pageFetch,
    AbortController,
    AbortSignal,
    DOMException,
    setTimeout,
    clearTimeout,
    TextDecoder,
    TextEncoder,
    URL,
    Request,
    Response,
    Headers,
    ReadableStream,
    structuredClone,
    queueMicrotask,
    console,
    // ISOLATED world でも使える。経過時間を performance.now() で測る実装も動くようにする
    performance,
    location: { origin: origin.origin, href: `${origin.origin}/`, protocol: origin.protocol, host: origin.host, hostname: origin.hostname },
  };
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  const context = vm.createContext(sandbox);

  let injection: Injection | undefined;
  const executeScript = vi.fn(async (inj: Injection & { func: (...a: unknown[]) => unknown }) => {
    injection = inj;
    const rebuilt = vm.runInContext(`(${inj.func.toString()})`, context) as (...a: unknown[]) => unknown;
    const out = await rebuilt(...structuredClone(inj.args ?? []));
    return [{ frameId: 0, result: structuredClone(out) }];
  });
  const serviceWorkerFetch = vi.fn(async () => {
    throw new Error('service worker の fetch が呼ばれました');
  });
  vi.stubGlobal('chrome', { scripting: { executeScript } });
  vi.stubGlobal('fetch', serviceWorkerFetch);
  const started = Date.now();
  let value: T | undefined;
  let error: unknown = null;
  try {
    value = await body(getThemeStyleReader());
  } catch (e) {
    error = e;
  } finally {
    vi.unstubAllGlobals();
  }
  return {
    value,
    pageFetchCalls,
    injection,
    injectionCount: executeScript.mock.calls.length,
    serviceWorkerFetchCount: serviceWorkerFetch.mock.calls.length,
    error,
    elapsedMs: Date.now() - started,
  };
}

/** 本物の fetchThemeStyleHeaders を、偽のページ（ページのオリジン pageOrigin）に対して直接実行する */
export async function runThemeStyleReader(
  tabId: number,
  urls: string[],
  respond: PageRespond,
  pageOrigin: string
): Promise<FakePageRun<ThemeStyleHeader[]> & { result: ThemeStyleHeader[] }> {
  const run = await withFakeThemePage(respond, pageOrigin, (reader) => reader(tabId, urls));
  return { ...run, result: Array.isArray(run.value) ? run.value : [] };
}
