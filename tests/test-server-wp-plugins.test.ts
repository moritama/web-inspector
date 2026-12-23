// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * test-server の /wp-plugins（WordPress のプラグインの版の推定の確認ページ）の受け入れテスト（タスク T01。指示書 §3.3・§6 T01）
 * (tests/test-server-wp-plugins.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T01.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに偽の req / res を渡す。
 * 返った HTML を happy-dom に入れて content-script の extractDomSignals で集め、executeInspection（調査の統括）に通して、
 * http://localhost:3000/wp-plugins で開いたときと同じ条件で確かめる。
 *
 * - ページの script・link はすべて同じオリジンの相対パス（外部へ通信しない）
 * - WordPress が検出され、設計メモで決めた slug ごとに、期待どおりの推定した版と版不明（候補）が出る
 * - ハッシュ・時刻・ビルド番号が版として出ない（データとポップアップ・ダッシュボードの表示）
 * - 起動時の一覧にある
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import { renderTechModalHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml } from '../src/dashboard/render';
import type { DetectedTechnology, InspectionReport, WpExtensionInfo } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;
const PAGE = '/wp-plugins';

/**
 * 設計メモ「実装の方針」で決めたページの中身と、期待する結果（§3.3 の例を混ぜたもの。本体は 7.1.5）
 * version が null なら版不明。candidates は版不明のときの候補（集合として比べる）
 */
const EXPECTED: Array<{ kind: 'plugin' | 'theme'; slug: string; version: string | null; candidates?: string[] }> = [
  { kind: 'plugin', slug: 'wpi-hash-build', version: '24.3.1' },
  { kind: 'plugin', slug: 'wpi-bundled-lib', version: '2.3.1' },
  { kind: 'plugin', slug: 'wpi-vendor-lib', version: '1.133.1' },
  { kind: 'plugin', slug: 'wpi-timestamp', version: null },
  { kind: 'plugin', slug: 'wpi-build-number', version: null },
  { kind: 'plugin', slug: 'wpi-many-candidates', version: null, candidates: ['1.0.0', '1.3.9', '4.0.1'] },
  { kind: 'plugin', slug: 'wpi-v-prefix', version: 'v1.2' },
  { kind: 'plugin', slug: 'wpi-no-ver', version: null },
  { kind: 'theme', slug: 'wpi-theme', version: '3.2.0' },
];

/** 版として出てはいけない値（ハッシュ・時刻・ビルド番号・同梱ライブラリの版・本体の版） */
const NOT_VERSIONS = ['6cd6345c25ad7329ab4f', '1797402700', '894', '11.0.5', '14.0.6', '7.1.5'];

type Handler = (req: unknown, res: unknown) => unknown;

interface ServerModule {
  createRequestHandler: (options?: unknown) => Handler;
  TEST_PAGES: ReadonlyArray<{ path: string; label: string }>;
  getStartupLines: (port: number) => string[];
}

interface FakeResponse {
  statusCode: number;
  headers: Record<string, string[]>;
  body: string;
}

function normalizeHeaders(raw: Record<string, unknown>): Record<string, string[]> {
  const out: Record<string, string[]> = {};
  for (const [k, v] of Object.entries(raw)) {
    if (v === undefined || v === null) continue;
    out[k.toLowerCase()] = Array.isArray(v) ? v.map(String) : [String(v)];
  }
  return out;
}

/** ハンドラーに偽の GET リクエストを渡し、res.end が呼ばれるまで待つ */
function request(handler: Handler, pathname: string): Promise<FakeResponse> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, unknown> = {};
    let body = '';
    let done = false;
    const timer = setTimeout(() => {
      if (!done) reject(new Error(`${pathname}: res.end が呼ばれませんでした`));
    }, 2000);
    const res = {
      statusCode: 200,
      headersSent: false,
      setHeader(name: string, value: unknown) {
        headers[name.toLowerCase()] = value;
        return res;
      },
      getHeader(name: string) {
        return headers[name.toLowerCase()];
      },
      hasHeader(name: string) {
        return name.toLowerCase() in headers;
      },
      removeHeader(name: string) {
        delete headers[name.toLowerCase()];
      },
      writeHead(code: number, a?: unknown, b?: unknown) {
        res.statusCode = code;
        const h = (a && typeof a === 'object' ? a : b) as Record<string, unknown> | undefined;
        if (h && typeof h === 'object') {
          for (const [k, v] of Object.entries(h)) headers[k.toLowerCase()] = v;
        }
        res.headersSent = true;
        return res;
      },
      write(chunk: unknown) {
        if (chunk !== undefined && chunk !== null) body += String(chunk);
        return true;
      },
      end(chunk?: unknown) {
        if (chunk !== undefined && chunk !== null && typeof chunk !== 'function') body += String(chunk);
        done = true;
        clearTimeout(timer);
        resolve({ statusCode: res.statusCode, headers: normalizeHeaders(headers), body });
        return res;
      },
    };
    const req = { url: pathname, method: 'GET', headers: { host: `localhost:${PORT}` } };
    try {
      handler(req, res);
    } catch (e) {
      clearTimeout(timer);
      reject(e);
    }
  });
}

let mod: ServerModule;
let listenSpy: { mockRestore: () => void };
let logSpy: { mockRestore: () => void };
let originalConsoleError: typeof console.error;
let page: FakeResponse;
let report: InspectionReport;
let wp: DetectedTechnology | undefined;

beforeAll(async () => {
  listenSpy = vi.spyOn(net.Server.prototype, 'listen').mockImplementation(function (this: net.Server) {
    return this;
  });
  logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  originalConsoleError = console.error;
  console.error = (...args: unknown[]) => {
    const first = args[0];
    const msg =
      first && typeof first === 'object' && 'message' in (first as Record<string, unknown>)
        ? String((first as Record<string, unknown>).message)
        : String(first ?? '');
    if (/loading is disabled/i.test(msg)) return;
    originalConsoleError(...args);
  };
  mod = (await import(pathToFileURL(fs.realpathSync(SERVER_PATH)).href)) as ServerModule;

  page = await request(mod.createRequestHandler(), PAGE);
  const url = `${ORIGIN}${PAGE}`;
  document.documentElement.innerHTML = page.body;
  const dom = extractDomSignals(url);
  const deps: InspectionDependencies = {
    tab: { id: 8601, url },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url, headers: page.headers, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
  };
  report = await executeInspection(deps);
  wp = report.technologies.find((t) => t.technology === 'WordPress');
});

afterAll(() => {
  listenSpy.mockRestore();
  logSpy.mockRestore();
  console.error = originalConsoleError;
});

const listOf = (kind: 'plugin' | 'theme'): WpExtensionInfo[] => (kind === 'plugin' ? wp?.wpPlugins : wp?.wpThemes) ?? [];

describe('T01 test-server /wp-plugins: ページ', () => {
  it('200 の HTML を返す', () => {
    expect(page.statusCode).toBe(200);
    expect((page.headers['content-type'] || []).join(',')).toMatch(/text\/html/i);
  });

  it('script の src と link の href はすべて同じオリジンの相対パス（外部へ通信しない）', () => {
    const doc = new DOMParser().parseFromString(page.body, 'text/html');
    const refs = [
      ...Array.from(doc.querySelectorAll('script[src]')).map((e) => e.getAttribute('src') || ''),
      ...Array.from(doc.querySelectorAll('link[href]')).map((e) => e.getAttribute('href') || ''),
    ];
    expect(refs.length).toBeGreaterThan(0);
    for (const ref of refs) {
      expect(ref, ref).toMatch(/^\/(?!\/)/);
    }
  });

  it('起動時の一覧（TEST_PAGES と getStartupLines）にある', () => {
    expect(mod.TEST_PAGES.some((p) => p.path === PAGE)).toBe(true);
    expect(mod.getStartupLines(PORT).some((l) => l.includes(`${ORIGIN}${PAGE}`))).toBe(true);
  });
});

describe('T01 test-server /wp-plugins: 調査の結果', () => {
  it('WordPress が検出され、本体の版は 7.1.5', () => {
    expect(wp).toBeDefined();
    expect(wp?.version).toBe('7.1.5');
  });

  it.each(EXPECTED)('$kind $slug → $version', ({ kind, slug, version, candidates }) => {
    const hits = listOf(kind).filter((e) => e.name.toLowerCase() === slug);
    expect(hits.length, `${slug} がちょうど 1 件`).toBe(1);
    const e = hits[0];
    if (version === null) {
      expect(e.versionStatus).toBe('unknown');
      expect(Object.prototype.hasOwnProperty.call(e, 'version')).toBe(false);
      expect([...(e.versionCandidates ?? [])].sort()).toEqual([...(candidates ?? [])].sort());
    } else {
      expect(e.versionStatus).toBe('estimated');
      expect(e.version).toBe(version);
    }
  });

  it('ハッシュ・時刻・ビルド番号・同梱ライブラリの版・本体の版が、どのプラグイン・テーマの版にも候補にも出ない', () => {
    const all = [...listOf('plugin'), ...listOf('theme')];
    expect(all.length).toBeGreaterThan(0);
    for (const e of all) {
      for (const bad of NOT_VERSIONS) {
        expect(e.version, `${e.name}`).not.toBe(bad);
        expect(e.versionCandidates ?? [], `${e.name}`).not.toContain(bad);
      }
    }
  });

  it('ポップアップとダッシュボードに「推定」と「版不明」が出て、ハッシュと時刻は出ない', () => {
    expect(wp).toBeDefined();
    for (const html of [renderTechModalHtml(wp!), renderFullTechnologiesHtml([wp!], report.coverage, report.cookies)]) {
      expect(html).toMatch(/推定\s*(?:<[^>]+>\s*)*24\.3\.1/);
      expect(html).toContain('版不明');
      expect(html).not.toContain('6cd6345c25ad7329ab4f');
      expect(html).not.toContain('1797402700');
    }
  });
});
