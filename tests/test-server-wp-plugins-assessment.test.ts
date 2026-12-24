// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * test-server の /wp-plugins に、照合の目視確認用のプラグインがあること（タスク T04。指示書 §6 T04 の目視）
 * (tests/test-server-wp-plugins-assessment.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T04.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに偽の req / res を渡す。
 * 返った HTML を happy-dom に入れて extractDomSignals で集め、executeInspection に通す。
 * 照合のデータは同梱のデータ（data/advisories/wordpress/plugins.json）ではなく、このテストで作る小さな合成のデータ
 * （notice は tests/fixtures/wordpress/plugins.fixture.json のもの）。同梱のデータの中身や件数には頼らない。
 *
 * - 実在する slug の contact-form-7（版を推定できる）と elementor（版不明）がある。架空の slug（wpi-*）もある
 * - 合成のデータで照合すると、要確認・版不明・収録なしがそろい、指摘 SEC-WP-PLUGIN-CVE が 1 件（low）
 * - ポップアップの詳細に 3 つの文面と、Wordfence の記録へのリンクが出る
 * - T01 で決めたプラグイン（wpi-*）の版の推定は変えない（tests/test-server-wp-plugins.test.ts が確かめる）
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import { renderTechModalHtml } from '../src/popup/render';
import type { DetectedTechnology, InspectionReport, WpExtensionInfo } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const FIXTURE_DATA_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;
const PAGE = '/wp-plugins';
const RECORD_URL_PREFIX = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/';

type Handler = (req: unknown, res: unknown) => unknown;

interface ServerModule {
  createRequestHandler: (options?: unknown) => Handler;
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

/** ハンドラーに偽の GET リクエストを渡し、res.end が呼ばれるまで待つ（tests/test-server-wp-plugins.test.ts と同じ） */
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

/**
 * 合成のデータ（§4.1 の形）:
 * - contact-form-7: すべての版が対象の記録 1 件（推定した版が何でも要確認になる）と、当たらない範囲の記録 1 件
 * - elementor: 全版対象ではない記録 1 件（版不明なので該当 0 → 「版不明のため照合できません」）
 * - wpi-*（T01 の架空の slug）: 収録なし
 */
function syntheticData(): Record<string, unknown> {
  const base = JSON.parse(fs.readFileSync(FIXTURE_DATA_PATH, 'utf-8')) as Record<string, unknown>;
  return {
    ...base,
    pluginCount: 2,
    recordCount: 3,
    plugins: {
      'contact-form-7': [
        ['CzweKk1fSmuMfZ4PGis8TQ', '2099-10001', 6.1, [['*', 1, '*', 1]], [], 0],
        ['Gis8TV5vSnuMnQ4fKjtMXQ', 0, 0, [['0.0.1', 1, '0.0.2', 1]], ['0.0.3'], 0],
      ],
      elementor: [['KzxNXm9wQYKTpLXG1-j5AQ', '2099-20002', 8.8, [['*', 1, '0.0.1', 1]], ['0.0.2'], 0]],
    },
  };
}

let mod: ServerModule;
let listenSpy: { mockRestore: () => void };
let logSpy: { mockRestore: () => void };
let originalConsoleError: typeof console.error;
let page: FakeResponse;
let report: InspectionReport;
let wp: DetectedTechnology | undefined;
const load = vi.fn(async () => syntheticData());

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
    tab: { id: 8604, url },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url, headers: page.headers, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
    loadWordPressPluginData: load,
  };
  report = await executeInspection(deps);
  wp = report.technologies.find((t) => t.technology === 'WordPress');
});

afterAll(() => {
  listenSpy.mockRestore();
  logSpy.mockRestore();
  console.error = originalConsoleError;
});

const pluginsOf = (): WpExtensionInfo[] => wp?.wpPlugins ?? [];
const pluginBySlug = (slug: string): WpExtensionInfo => {
  const hits = pluginsOf().filter((p) => p.name.toLowerCase() === slug);
  expect(hits.length, `${slug} がちょうど 1 件`).toBe(1);
  return hits[0];
};
const nospace = (s: string): string => s.replace(/<[^>]*>/g, '').replace(/\s+/g, '');

describe('T04 test-server /wp-plugins: 目視確認用のプラグイン', () => {
  it('前提: WordPress が検出され、照合のデータを 1 回読む', () => {
    expect(wp).toBeDefined();
    expect(load).toHaveBeenCalledTimes(1);
  });

  it('contact-form-7 は版を推定でき（estimated）、合成のデータで要確認（needs-review）', () => {
    const p = pluginBySlug('contact-form-7');
    expect(p.versionStatus).toBe('estimated');
    expect(typeof p.version).toBe('string');
    expect(p.assessment?.status).toBe('needs-review');
    expect(p.assessment?.matchedCount).toBe(1);
  });

  it('elementor は版不明（unknown）で、合成のデータで version-unknown（該当 0）', () => {
    const p = pluginBySlug('elementor');
    expect(p.versionStatus).toBe('unknown');
    expect(Object.prototype.hasOwnProperty.call(p, 'version')).toBe(false);
    expect(p.assessment?.status).toBe('version-unknown');
    expect(p.assessment?.matchedCount).toBe(0);
  });

  it('架空の slug（wpi-*）があり、収録なし（not-covered）', () => {
    const fake = pluginsOf().filter((p) => p.name.toLowerCase().startsWith('wpi-'));
    expect(fake.length).toBeGreaterThan(0);
    for (const p of fake) expect(p.assessment?.status, p.name).toBe('not-covered');
  });

  it('指摘 SEC-WP-PLUGIN-CVE がちょうど 1 件で、low', () => {
    const f = report.securityChecks.filter((c) => c.checkId === 'SEC-WP-PLUGIN-CVE');
    expect(f.length).toBe(1);
    expect(f[0].severity).toBe('low');
    expect(f[0].status).toBe('warning');
  });

  it('ポップアップの詳細に、要確認・版不明・収録なしの文面と、Wordfence の記録へのリンクが出る', () => {
    expect(wp).toBeDefined();
    const html = renderTechModalHtml(wp!);
    const t = nospace(html);
    expect(t).toContain('要確認1件');
    expect(t).toContain('版不明のため照合できません（収録1件）');
    expect(t).toContain('この名前のプラグインの脆弱性は収録していません');
    expect(html).toContain(RECORD_URL_PREFIX);
  });

  it('追加した script・link もすべて同じオリジンの相対パス（外部へ通信しない）', () => {
    const doc = new DOMParser().parseFromString(page.body, 'text/html');
    const refs = [
      ...Array.from(doc.querySelectorAll('script[src]')).map((e) => e.getAttribute('src') || ''),
      ...Array.from(doc.querySelectorAll('link[href]')).map((e) => e.getAttribute('href') || ''),
    ];
    expect(refs.some((r) => r.includes('/plugins/contact-form-7/'))).toBe(true);
    expect(refs.some((r) => r.includes('/plugins/elementor/'))).toBe(true);
    for (const ref of refs) expect(ref, ref).toMatch(/^\/(?!\/)/);
  });
});
