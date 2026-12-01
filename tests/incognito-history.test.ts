/**
 * Web Technology & Security Inspector
 * シークレットのタブでは調査結果を履歴に保存しない（指示書 §2 H1・H2、§3.1、§6 T01）
 *
 * - executeInspection: tab.incognito が true なら saveReport を呼ばず、レポートに理由（historySkipped: 'incognito'）を残す。
 *   historySaveFailed・storageWarning は立てない。false・未定義は今までどおり保存する。通常のタブの保存失敗は今までどおり
 * - runInspection（INSPECT_CURRENT_TAB）: chrome.tabs のタブの incognito を executeInspection に渡す
 * - ヘッダーのキャッシュ: シークレットのタブのヘッダーは chrome.storage.session に書かずメモリだけに持つ。
 *   webRequest のイベントの details には incognito が無い（設計メモの「外部の事実」）ので、偽の details にも入れない
 * - ポップアップ: シークレットのときだけ案内を出す（⚠️ の失敗の表示ではない）
 * - エクスポート（Markdown・CSV・JSON）はシークレットのときも動く
 *
 * 文言は指示書が指定した案内（「シークレットウィンドウのため、履歴に保存していません。」）だけを一字一句で確かめる。
 * 版・件数・日付は書かない。ホスト名は *.example.test。chrome は偽物（ネットワークに出ない）。
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import {
  executeInspection,
  handleRuntimeMessage,
  InspectionDependencies,
} from '../src/background/service-worker';
import { exportReportToCsv } from '../src/export/csv';
import { exportReportToJson } from '../src/export/json';
import { generateMarkdownReport } from '../src/export/markdown';
import { renderHistorySkippedNoticeHtml } from '../src/popup/render';
import type { DomSignals, FindingException, InspectionReport } from '../src/shared/types';
import { STORAGE_KEY_HISTORY } from '../src/storage/history';

/** 指示書 §2 H1・§3.1 が指定したポップアップの案内 */
const INCOGNITO_NOTICE = 'シークレットウィンドウのため、履歴に保存していません。';
const PAGE_URL = 'https://app.example.test/';
const PAGE_HOST = 'app.example.test';

/** 偽の関数の呼び出し記録（vi.fn の mock.calls だけを使う） */
type MockCalls = { mock: { calls: any[][] } };

const createDomSignals = (overrides: Partial<DomSignals> = {}): DomSignals => ({
  url: PAGE_URL,
  title: 'Incognito Test',
  metaTags: [{ name: 'generator', content: 'WordPress' }],
  scriptUrls: [],
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: [],
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
  ...overrides,
});

const createDeps = (
  tab: InspectionDependencies['tab'],
  overrides: Partial<InspectionDependencies> = {}
): InspectionDependencies => ({
  tab,
  fetchDomSignals: vi.fn().mockResolvedValue(createDomSignals()),
  fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
  getCachedHeaders: vi.fn().mockResolvedValue({
    url: PAGE_URL,
    headers: { server: ['Apache'], 'x-frame-options': ['DENY'] },
    observed: true,
  }),
  getInspectedCookies: vi.fn().mockResolvedValue([]),
  getAllFindingExceptions: vi.fn().mockResolvedValue([] as FindingException[]),
  saveReport: vi.fn().mockResolvedValue(undefined),
  updateBadge: vi.fn(),
  hasWebRequestPermission: true,
  ...overrides,
});

afterEach(() => {
  delete (globalThis as any).chrome;
  vi.restoreAllMocks();
});

// ---------------------------------------------------------------------------
// 1. executeInspection（H1）
// ---------------------------------------------------------------------------
describe('executeInspection: シークレットのタブでは履歴に保存しない（H1）', () => {
  it('tab.incognito が true なら saveReport を呼ばず、レポートに理由 historySkipped: "incognito" が残る', async () => {
    const deps = createDeps({ id: 201, url: PAGE_URL, incognito: true });
    const report = await executeInspection(deps);

    expect(deps.saveReport).not.toHaveBeenCalled();
    expect(report.historySkipped).toBe('incognito');
  });

  it('シークレットのときは保存の失敗とは別の扱い: historySaveFailed と storageWarning が立たない', async () => {
    const failingSave = vi.fn().mockRejectedValue(new Error('QuotaExceededError'));
    const deps = createDeps({ id: 202, url: PAGE_URL, incognito: true }, { saveReport: failingSave });
    const report = await executeInspection(deps);

    expect(failingSave).not.toHaveBeenCalled();
    expect(report.historySaveFailed).toBeFalsy();
    expect(report.storageWarning).toBeFalsy();
    expect(report.historySkipped).toBe('incognito');
  });

  it('シークレットのときも調査の結果とバッジは今までどおり（技術の検出・バッジの更新）', async () => {
    const deps = createDeps({ id: 203, url: PAGE_URL, incognito: true });
    const report = await executeInspection(deps);

    expect(report.hostname).toBe(PAGE_HOST);
    expect(report.technologies.length).toBeGreaterThan(0);
    expect(report.securityChecks.length).toBeGreaterThan(0);
    expect(deps.updateBadge).toHaveBeenCalledTimes(1);
    expect((deps.updateBadge as any).mock.calls[0][2]).toBe(203);
  });

  it('陰性: tab.incognito が false なら今までどおり saveReport を呼び、historySkipped は無い', async () => {
    const deps = createDeps({ id: 204, url: PAGE_URL, incognito: false });
    const report = await executeInspection(deps);

    expect(deps.saveReport).toHaveBeenCalledTimes(1);
    expect(deps.saveReport).toHaveBeenCalledWith(report);
    expect(report.historySkipped).toBeUndefined();
    expect(report.historySaveFailed).toBeFalsy();
    expect(report.storageWarning).toBeFalsy();
  });

  it('陰性: tab.incognito が未定義（既存のモックの形 { id, url }）なら通常のタブとして保存する', async () => {
    const deps = createDeps({ id: 205, url: PAGE_URL });
    const report = await executeInspection(deps);

    expect(deps.saveReport).toHaveBeenCalledTimes(1);
    expect(deps.saveReport).toHaveBeenCalledWith(report);
    expect(report.historySkipped).toBeUndefined();
  });

  it('通常のタブで保存に失敗したら、今までどおり historySaveFailed と storageWarning（historySkipped は無い）', async () => {
    const failingSave = vi.fn().mockRejectedValue(new Error('QuotaExceededError: storage is full'));
    const deps = createDeps({ id: 206, url: PAGE_URL, incognito: false }, { saveReport: failingSave });
    const report = await executeInspection(deps);

    expect(failingSave).toHaveBeenCalledTimes(1);
    expect(report.historySaveFailed).toBe(true);
    expect(report.storageWarning).toContain('履歴の保存に失敗しました');
    expect(report.historySkipped).toBeUndefined();
  });

  it('複数の調査: シークレットと通常のタブを続けて調べると、通常のタブの分だけが保存される', async () => {
    const saveReport = vi.fn().mockResolvedValue(undefined);
    const incognitoReport = await executeInspection(
      createDeps({ id: 207, url: PAGE_URL, incognito: true }, { saveReport })
    );
    const normalReport = await executeInspection(
      createDeps({ id: 208, url: PAGE_URL, incognito: false }, { saveReport })
    );
    const incognitoReport2 = await executeInspection(
      createDeps({ id: 209, url: PAGE_URL, incognito: true }, { saveReport })
    );

    expect(saveReport).toHaveBeenCalledTimes(1);
    expect(saveReport).toHaveBeenCalledWith(normalReport);
    expect(incognitoReport.historySkipped).toBe('incognito');
    expect(incognitoReport2.historySkipped).toBe('incognito');
    expect(normalReport.historySkipped).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 2. runInspection（INSPECT_CURRENT_TAB）が chrome.tabs のタブの incognito を渡す（H1）
// ---------------------------------------------------------------------------
describe('INSPECT_CURRENT_TAB: chrome.tabs のタブの incognito で保存するかが決まる（H1）', () => {
  const EXT_ID = 'test-extension-id';

  const installFakeChrome = (tab: { id: number; url: string; incognito?: boolean }) => {
    const localStore: Record<string, unknown> = {};
    const localSet = vi.fn(async (items: Record<string, unknown>) => {
      Object.assign(localStore, items);
    });
    (globalThis as any).chrome = {
      runtime: {
        id: EXT_ID,
        getURL: (p: string) => `chrome-extension://${EXT_ID}/${p.replace(/^\//, '')}`,
      },
      tabs: {
        get: vi.fn(async (tabId: number) => {
          if (tabId !== tab.id) throw new Error(`No tab with id: ${tabId}`);
          return { ...tab, active: true, windowId: 1, index: 0 };
        }),
        query: vi.fn(async () => [{ ...tab, active: true, windowId: 1, index: 0 }]),
        sendMessage: vi.fn(async () => createDomSignals()),
      },
      scripting: {
        executeScript: vi.fn(async () => [{ result: undefined }]),
      },
      storage: {
        local: {
          get: vi.fn(async (key: string) => ({ [key]: localStore[key] })),
          set: localSet,
          remove: vi.fn(async () => undefined),
        },
        session: {
          get: vi.fn(async () => ({})),
          set: vi.fn(async () => undefined),
          remove: vi.fn(async () => undefined),
        },
      },
    };
    return { localStore, localSet };
  };

  const privilegedSender = {
    id: EXT_ID,
    url: `chrome-extension://${EXT_ID}/popup.html`,
  } as chrome.runtime.MessageSender;

  const inspectViaMessage = async (tabId: number) => {
    const sendResponse = vi.fn();
    const handled = handleRuntimeMessage({ type: 'INSPECT_CURRENT_TAB', tabId }, privilegedSender, sendResponse);
    expect(handled).toBe(true);
    await vi.waitFor(() => expect(sendResponse).toHaveBeenCalled(), { timeout: 5000 });
    return sendResponse.mock.calls[0][0] as { success: boolean; report?: InspectionReport; error?: string };
  };

  const historyWrites = (localSet: MockCalls) =>
    localSet.mock.calls.filter((c) => Object.prototype.hasOwnProperty.call(c[0] ?? {}, STORAGE_KEY_HISTORY));

  it('シークレットのタブ（tabs.get の incognito: true）: 履歴に書かず、応答のレポートに理由がある', async () => {
    const { localStore, localSet } = installFakeChrome({ id: 301, url: PAGE_URL, incognito: true });
    const res = await inspectViaMessage(301);

    expect(res.success).toBe(true);
    expect(res.report?.hostname).toBe(PAGE_HOST);
    expect(res.report?.historySkipped).toBe('incognito');
    expect(res.report?.historySaveFailed).toBeFalsy();
    expect(res.report?.storageWarning).toBeFalsy();
    expect(historyWrites(localSet)).toHaveLength(0);
    expect(localStore[STORAGE_KEY_HISTORY]).toBeUndefined();
  });

  it('陰性: 通常のタブ（incognito: false）は今までどおり履歴に 1 件保存される', async () => {
    const { localStore, localSet } = installFakeChrome({ id: 302, url: PAGE_URL, incognito: false });
    const res = await inspectViaMessage(302);

    expect(res.success).toBe(true);
    expect(res.report?.historySkipped).toBeUndefined();
    expect(historyWrites(localSet).length).toBeGreaterThan(0);
    const saved = localStore[STORAGE_KEY_HISTORY] as InspectionReport[];
    expect(Array.isArray(saved)).toBe(true);
    expect(saved).toHaveLength(1);
    expect(saved[0].id).toBe(res.report?.id);
  });
});

// ---------------------------------------------------------------------------
// 3. ヘッダーのキャッシュ（H2）
// ---------------------------------------------------------------------------
type Listener = (...args: any[]) => unknown;

interface FakeSwEnv {
  mod: typeof import('../src/background/service-worker');
  sessionStore: Record<string, unknown>;
  sessionSet: MockCalls;
  fireHeadersReceived: (tabId: number, url: string, headers: Array<{ name: string; value: string }>) => void;
  fireReplaced: (addedTabId: number, removedTabId: number) => Promise<void>;
}

/**
 * 偽の chrome を入れてから service worker を読み込み直し、webRequest・tabs のリスナーを捕まえる。
 * tabIncognito: タブ ID → incognito（'error' は tabs.get が例外を投げる）
 */
async function loadServiceWorkerWithFakeChrome(
  tabIncognito: Record<number, boolean | 'error'>
): Promise<FakeSwEnv> {
  const listeners: Record<string, Listener[]> = {};
  const event = (name: string) => ({
    addListener: (fn: Listener) => {
      (listeners[name] ||= []).push(fn);
    },
    removeListener: () => undefined,
    hasListener: () => false,
  });
  const sessionStore: Record<string, unknown> = {};
  const sessionSet = vi.fn(async (items: Record<string, unknown>) => {
    Object.assign(sessionStore, items);
  });
  const sessionGet = vi.fn(async (key?: string | string[] | null) => {
    if (key === null || key === undefined) return { ...sessionStore };
    const keys = Array.isArray(key) ? key : [key];
    const out: Record<string, unknown> = {};
    for (const k of keys) if (k in sessionStore) out[k] = sessionStore[k];
    return out;
  });
  const sessionRemove = vi.fn(async (key: string | string[]) => {
    for (const k of Array.isArray(key) ? key : [key]) delete sessionStore[k];
  });

  (globalThis as any).chrome = {
    runtime: {
      id: 'test-extension-id',
      getURL: (p: string) => `chrome-extension://test-extension-id/${p}`,
      onMessage: event('runtime.onMessage'),
      onInstalled: event('runtime.onInstalled'),
      onStartup: event('runtime.onStartup'),
    },
    webRequest: {
      onBeforeRequest: event('webRequest.onBeforeRequest'),
      onHeadersReceived: event('webRequest.onHeadersReceived'),
      onCompleted: event('webRequest.onCompleted'),
    },
    tabs: {
      get: vi.fn(async (tabId: number) => {
        const v = tabIncognito[tabId];
        if (v === undefined || v === 'error') throw new Error(`No tab with id: ${tabId}`);
        return { id: tabId, url: 'https://tab.example.test/', incognito: v, active: true, windowId: 1, index: 0 };
      }),
      query: vi.fn(async () =>
        Object.entries(tabIncognito)
          .filter(([, v]) => v !== 'error')
          .map(([id, v]) => ({ id: Number(id), incognito: v, active: false, windowId: 1, index: 0 }))
      ),
      onRemoved: event('tabs.onRemoved'),
      onReplaced: event('tabs.onReplaced'),
      onUpdated: event('tabs.onUpdated'),
      onActivated: event('tabs.onActivated'),
    },
    storage: {
      session: { get: sessionGet, set: sessionSet, remove: sessionRemove },
      local: {
        get: vi.fn(async () => ({})),
        set: vi.fn(async () => undefined),
        remove: vi.fn(async () => undefined),
      },
      onChanged: event('storage.onChanged'),
    },
    action: {
      setBadgeText: vi.fn(),
      setBadgeBackgroundColor: vi.fn(),
    },
  };

  vi.resetModules();
  const mod = await import('../src/background/service-worker');

  return {
    mod,
    sessionStore,
    sessionSet,
    fireHeadersReceived: (tabId, url, headers) => {
      // Chrome の webRequest の details には incognito の項目が無い（設計メモの「外部の事実」）
      for (const fn of listeners['webRequest.onHeadersReceived'] || []) {
        fn({
          tabId,
          type: 'main_frame',
          url,
          frameId: 0,
          parentFrameId: -1,
          requestId: String(tabId),
          method: 'GET',
          timeStamp: 0,
          statusCode: 200,
          statusLine: 'HTTP/1.1 200 OK',
          responseHeaders: headers,
        });
      }
    },
    fireReplaced: async (addedTabId, removedTabId) => {
      for (const fn of listeners['tabs.onReplaced'] || []) {
        await fn(addedTabId, removedTabId);
      }
    },
  };
}

/** 非同期の後処理（tabs.get → 保存）が終わるのを待つ */
const settle = async () => {
  for (let i = 0; i < 10; i++) {
    await new Promise((r) => setTimeout(r, 0));
  }
};

const sessionKeysWritten = (sessionSet: MockCalls): string[] =>
  sessionSet.mock.calls.flatMap((c) => Object.keys(c[0] ?? {}));

describe('ヘッダーのキャッシュ: シークレットのタブは storage.session に書かずメモリだけ（H2）', () => {
  afterEach(() => {
    vi.resetModules();
  });

  it('シークレットのタブのヘッダーは storage.session に書かれず、調査ではメモリから使える', async () => {
    const env = await loadServiceWorkerWithFakeChrome({ 401: true });
    env.fireHeadersReceived(401, 'https://secret.example.test/page', [{ name: 'Server', value: 'nginx' }]);

    await vi.waitFor(async () => {
      const cached = await env.mod.getCachedHeaders(401);
      expect(cached?.headers?.server).toEqual(['nginx']);
    });
    await settle();

    expect(sessionKeysWritten(env.sessionSet)).not.toContain('tab_headers_401');
    expect(env.sessionStore['tab_headers_401']).toBeUndefined();
  });

  it('陰性: 通常のタブのヘッダーは今までどおり storage.session（tab_headers_<タブ ID>）に書かれる', async () => {
    const env = await loadServiceWorkerWithFakeChrome({ 402: false });
    env.fireHeadersReceived(402, 'https://normal.example.test/page', [{ name: 'Server', value: 'Apache' }]);

    await vi.waitFor(() => {
      expect(env.sessionStore['tab_headers_402']).toBeDefined();
    });
    const cached = await env.mod.getCachedHeaders(402);
    expect(cached?.headers?.server).toEqual(['Apache']);
  });

  it('タブがシークレットか確かめられない（tabs.get が例外）ときは、安全側で storage.session に書かない', async () => {
    const env = await loadServiceWorkerWithFakeChrome({ 403: 'error' });
    env.fireHeadersReceived(403, 'https://unknown.example.test/page', [{ name: 'Server', value: 'Caddy' }]);

    await vi.waitFor(async () => {
      const cached = await env.mod.getCachedHeaders(403);
      expect(cached?.headers?.server).toEqual(['Caddy']);
    });
    await settle();

    expect(sessionKeysWritten(env.sessionSet)).not.toContain('tab_headers_403');
  });

  it('複数のタブ: シークレットと通常のタブが混ざっても、session に書かれるのは通常のタブの分だけ', async () => {
    const env = await loadServiceWorkerWithFakeChrome({ 404: true, 405: false, 406: true, 407: false });
    env.fireHeadersReceived(404, 'https://s1.example.test/', [{ name: 'Server', value: 'nginx' }]);
    env.fireHeadersReceived(405, 'https://n1.example.test/', [{ name: 'Server', value: 'Apache' }]);
    env.fireHeadersReceived(406, 'https://s2.example.test/', [{ name: 'Server', value: 'Caddy' }]);
    env.fireHeadersReceived(407, 'https://n2.example.test/', [{ name: 'Server', value: 'IIS' }]);

    await vi.waitFor(() => {
      expect(env.sessionStore['tab_headers_405']).toBeDefined();
      expect(env.sessionStore['tab_headers_407']).toBeDefined();
    });
    await settle();

    const written = sessionKeysWritten(env.sessionSet);
    expect(written).not.toContain('tab_headers_404');
    expect(written).not.toContain('tab_headers_406');
    for (const tabId of [404, 405, 406, 407]) {
      const cached = await env.mod.getCachedHeaders(tabId);
      expect(cached?.headers?.server?.length).toBe(1);
    }
  });

  it('プリレンダリングの置き換え（tabs.onReplaced）: シークレットのタブの分は移した先でも session に書かれない', async () => {
    const env = await loadServiceWorkerWithFakeChrome({ 408: true, 409: true });
    env.fireHeadersReceived(408, 'https://prerender.example.test/', [{ name: 'Server', value: 'nginx' }]);
    await vi.waitFor(async () => {
      expect((await env.mod.getCachedHeaders(408))?.headers?.server).toEqual(['nginx']);
    });
    await settle();

    await env.fireReplaced(409, 408);
    await settle();

    const written = sessionKeysWritten(env.sessionSet);
    expect(written).not.toContain('tab_headers_408');
    expect(written).not.toContain('tab_headers_409');
    expect(env.sessionStore['tab_headers_409']).toBeUndefined();
    const moved = await env.mod.getCachedHeaders(409);
    expect(moved?.headers?.server).toEqual(['nginx']);
  });

  it('陰性: 通常のタブの置き換え（tabs.onReplaced）は今までどおり session の分も移す', async () => {
    const env = await loadServiceWorkerWithFakeChrome({ 410: false, 411: false });
    env.fireHeadersReceived(410, 'https://prerender-normal.example.test/', [{ name: 'Server', value: 'Apache' }]);
    await vi.waitFor(() => {
      expect(env.sessionStore['tab_headers_410']).toBeDefined();
    });

    await env.fireReplaced(411, 410);
    await settle();

    expect(env.sessionStore['tab_headers_411']).toBeDefined();
    expect(env.sessionStore['tab_headers_410']).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 4. ポップアップの案内（H1）
// ---------------------------------------------------------------------------
describe('ポップアップ: シークレットのときだけ「履歴に保存していません」の案内（H1）', () => {
  it('historySkipped: "incognito" のとき、指示書の文言の案内を出す', () => {
    const html = renderHistorySkippedNoticeHtml({ historySkipped: 'incognito' });
    expect(html).toContain(INCOGNITO_NOTICE);
  });

  it('案内は ⚠️ の失敗の表示ではない（⚠️ を含まず、保存失敗のバナーの class も使わない）', () => {
    const html = renderHistorySkippedNoticeHtml({ historySkipped: 'incognito' });
    expect(html).not.toContain('⚠️');
    expect(html).not.toContain('storage-warning-banner');
    expect(html).not.toContain('履歴の保存に失敗しました');
    expect(html).not.toMatch(/role="alert"/);
  });

  it('幅 450px で崩れない: 長い語を折り返せ（overflow-wrap: anywhere）、固定幅・折り返し禁止を指定しない', () => {
    const html = renderHistorySkippedNoticeHtml({ historySkipped: 'incognito' });
    expect(html).toMatch(/overflow-wrap:\s*anywhere/);
    expect(html).not.toMatch(/white-space:\s*nowrap/);
    expect(html).not.toMatch(/(?<![-\w])width:\s*\d+px/);
    expect(html).not.toMatch(/min-width:\s*\d+px/);
  });

  it('陰性: 通常のタブのレポート（historySkipped なし）では案内を出さない', () => {
    expect(renderHistorySkippedNoticeHtml({})).toBe('');
    expect(renderHistorySkippedNoticeHtml(undefined)).toBe('');
    expect(renderHistorySkippedNoticeHtml(null)).toBe('');
  });

  it('陰性: 通常のタブで保存に失敗したレポート（historySaveFailed）でも、この案内は出さない', () => {
    expect(
      renderHistorySkippedNoticeHtml({
        historySaveFailed: true,
        storageWarning: '履歴の保存に失敗しました（x）。',
      } as Partial<InspectionReport>)
    ).toBe('');
  });

  it('陰性: 知らない理由の値（古い・壊れたデータ）では案内を出さない', () => {
    expect(renderHistorySkippedNoticeHtml({ historySkipped: 'other' } as unknown as Partial<InspectionReport>)).toBe('');
  });

  it('ポップアップ（popup.ts）が案内の関数を使い、保存失敗の ⚠️ の表示も残している', () => {
    const src = fs.readFileSync(path.join(__dirname, '..', 'src', 'popup', 'popup.ts'), 'utf8');
    expect(src).toMatch(/\brenderHistorySkippedNoticeHtml\s*\(/);
    expect(src).toContain('storageWarning');
  });
});

// ---------------------------------------------------------------------------
// 5. エクスポート（H1「調査・表示・エクスポートは今までどおり」）
// ---------------------------------------------------------------------------
describe('エクスポート: シークレットのときも Markdown・CSV・JSON の関数が動く（H1）', () => {
  const makeIncognitoReport = async (): Promise<InspectionReport> => {
    const report = await executeInspection(createDeps({ id: 501, url: PAGE_URL, incognito: true }));
    expect(report.historySkipped).toBe('incognito');
    return report;
  };

  it('JSON: 例外なく出力でき、ホスト名を含む', async () => {
    const report = await makeIncognitoReport();
    const json = exportReportToJson(report);
    const parsed = JSON.parse(json);
    expect(JSON.stringify(parsed)).toContain(PAGE_HOST);
  });

  it('CSV: 例外なく出力でき、ホスト名を含む', async () => {
    const report = await makeIncognitoReport();
    const csv = exportReportToCsv(report);
    expect(csv.length).toBeGreaterThan(0);
    expect(csv).toContain(PAGE_HOST);
  });

  it('Markdown: 例外なく出力でき、ホスト名を含む', async () => {
    const report = await makeIncognitoReport();
    const md = generateMarkdownReport(report);
    expect(md.length).toBeGreaterThan(0);
    expect(md).toContain(PAGE_HOST);
  });
});
