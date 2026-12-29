/**
 * ページの実行時の変数を、本物の fetchRuntimeVersions（src/background/service-worker.ts）で読む補助（v1.8.7 T03）
 *
 * - ページの inline script（変数を定義するだけのもの）を node:vm の別の文脈（偽のページ）で実行する
 * - chrome.scripting.executeScript を偽物にし、渡された関数を「ソースの文字列から作り直して」同じ文脈で実行する
 *   （Chrome も関数を直列化してページで作り直す。T02 のテストと同じ方式）
 * - 通信の API（fetch・XMLHttpRequest・WebSocket・EventSource・Image・navigator.sendBeacon）は、呼ばれたら記録する
 * テストは同じファイルの中で並べて実行しない（chrome を一時的に差し替えるため、await で順に呼ぶ）。
 */
import * as vm from 'node:vm';
import { vi } from 'vitest';
import * as serviceWorker from '../../src/background/service-worker';

export type RuntimeResult = { versions: Record<string, string | null>; frameworkMarkers: string[] };

export interface PageRuntimeRun {
  result: RuntimeResult;
  /** 通信の API が呼ばれた記録（ページの script と fetchRuntimeVersions のどちらから呼ばれても記録する） */
  networkCalls: string[];
  /** inline script の実行で起きた例外 */
  scriptErrors: string[];
}

const fakeDocument = {
  getElementById: () => null,
  querySelectorAll: () => [],
  querySelector: () => null,
  body: null,
  documentElement: null,
};

/** 実装の前でも型検査が通るよう、名前で取り出す（T02 で export 済み） */
function getFetchRuntimeVersions(): (tabId: number) => Promise<RuntimeResult> {
  const fn = (serviceWorker as unknown as Record<string, unknown>).fetchRuntimeVersions;
  if (typeof fn !== 'function') {
    throw new Error('fetchRuntimeVersions が src/background/service-worker.ts から export されていません');
  }
  return fn as (tabId: number) => Promise<RuntimeResult>;
}

/** inline script を偽のページで実行し、そのページに対して本物の fetchRuntimeVersions を実行する */
export async function readRuntimeVersionsFromScripts(scripts: string[], tabId = 4703): Promise<PageRuntimeRun> {
  const networkCalls: string[] = [];
  const scriptErrors: string[] = [];
  const sandbox: Record<string, unknown> = {};
  const networkSpy = (name: string) =>
    function networkApi() {
      networkCalls.push(name);
      throw new Error(`network api called: ${name}`);
    };
  sandbox.fetch = networkSpy('fetch');
  sandbox.XMLHttpRequest = networkSpy('XMLHttpRequest');
  sandbox.WebSocket = networkSpy('WebSocket');
  sandbox.EventSource = networkSpy('EventSource');
  sandbox.Image = networkSpy('Image');
  sandbox.navigator = { sendBeacon: networkSpy('navigator.sendBeacon') };
  sandbox.document = fakeDocument;
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  const context = vm.createContext(sandbox);

  for (const code of scripts) {
    try {
      vm.runInContext(code, context, { timeout: 1000 });
    } catch (e) {
      scriptErrors.push(e instanceof Error ? e.message : String(e));
    }
  }

  const executeScript = vi.fn(async (inj: { func: (...a: unknown[]) => unknown; args?: unknown[] }) => {
    const rebuilt = vm.runInContext(`(${inj.func.toString()})`, context) as (...a: unknown[]) => unknown;
    const out = await rebuilt(...structuredClone(inj.args ?? []));
    return [{ frameId: 0, result: structuredClone(out) }];
  });
  vi.stubGlobal('chrome', { scripting: { executeScript } });
  try {
    const result = await getFetchRuntimeVersions()(tabId);
    return { result, networkCalls, scriptErrors };
  } finally {
    vi.unstubAllGlobals();
  }
}

/** HTML の文書から、ブラウザが実行する inline script（src なし・JavaScript の type）の本文を取り出す */
export function inlineScriptsOf(doc: Document): string[] {
  return Array.from(doc.querySelectorAll('script:not([src])'))
    .filter((el) => {
      const type = (el.getAttribute('type') || '').trim().toLowerCase();
      return type === '' || type === 'text/javascript' || type === 'application/javascript';
    })
    .map((el) => el.textContent || '');
}
