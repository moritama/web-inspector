// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * test-server の /wp-themes で、テーマの照合の要確認の内訳と「親テーマ」が出る（v1.8.8 タスク T04。指示書 §6 T04 の目視の土台）
 * (tests/test-server-wp-themes-display.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T04.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに偽の req / res を渡す。
 * 返った HTML を happy-dom に入れて content-script の extractDomSignals で集め、executeInspection に通す。
 * fetchThemeStyleHeaders は「ブラウザのキャッシュ」の代わり（tests/test-server-wp-themes.test.ts と同じ）。
 * テーマのデータは合成（親テーマ astra の古い版に当たる記録を 1 件。同梱のデータは読まない）を loadWordPressThemeData で渡す。
 *
 * - 親 astra（style.css の版）は要確認。子 wpi-child-theme は収録なし（親テーマ: astra）
 * - ポップアップの詳細・ダッシュボード・Markdown に、要確認の内訳（Wordfence の記録へのリンク）と「（親テーマ: astra）」が出る
 * - SEC-WP-THEME-CVE が 1 件（low）、SEC-WP-PLUGIN-CVE は無い
 * astra は公開されているテーマの slug（指示書 T04 の目視で、収録のある実在の slug の古い版を使うため）。記録は合成の値。
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import { parseThemeStyleHeader } from '../src/detection/wordpress-theme';
import { renderTechModalHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml } from '../src/dashboard/render';
import { generateMarkdownReport } from '../src/export/markdown';
import type { DetectedTechnology, InspectionReport } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';
import { id22, mkThemeData, uuid, type Rec } from './helpers/wp-theme-data';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;
const PAGE = '/wp-themes';
const PARENT = 'astra';
const CHILD = 'wpi-child-theme';
const RECORD_URL = `https://www.wordfence.com/threat-intel/vulnerabilities/id/${uuid(901)}`;

/** 合成のテーマのデータ: astra の 4.6.8 以下に当たる記録（test-server の親の style.css の版はこの範囲の中の古い版） */
const THEME_ROWS: Record<string, Rec[]> = {
  [PARENT]: [[id22(uuid(901)), '2026-40901', 6.4, [['*', 1, '4.6.8', 1]], ['4.6.9'], 0]],
};

type Handler = (req: unknown, res: unknown) => unknown;
type StyleHeader = { slug: string; version: string | null; template: string | null };
interface ServerModule {
  createRequestHandler: (options?: unknown) => Handler;
}
interface FakeResponse {
  statusCode: number;
  headers: Record<string, string[]>;
  body: string;
}

function request(handler: Handler, pathAndQuery: string, extraHeaders: Record<string, string> = {}): Promise<FakeResponse> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, unknown> = {};
    let body = '';
    const timer = setTimeout(() => reject(new Error(`${pathAndQuery}: res.end が呼ばれませんでした`)), 2000);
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
        if (h && typeof h === 'object') for (const [k, v] of Object.entries(h)) headers[k.toLowerCase()] = v;
        res.headersSent = true;
        return res;
      },
      write(chunk: unknown) {
        if (chunk !== undefined && chunk !== null) body += String(chunk);
        return true;
      },
      end(chunk?: unknown) {
        if (chunk !== undefined && chunk !== null && typeof chunk !== 'function') body += String(chunk);
        clearTimeout(timer);
        const out: Record<string, string[]> = {};
        for (const [k, v] of Object.entries(headers)) if (v !== undefined && v !== null) out[k] = Array.isArray(v) ? v.map(String) : [String(v)];
        resolve({ statusCode: res.statusCode, headers: out, body });
        return res;
      },
    };
    const req = { url: pathAndQuery, method: 'GET', headers: { host: `localhost:${PORT}`, accept: 'text/css,*/*;q=0.1', ...extraHeaders } };
    try {
      handler(req, res);
    } catch (e) {
      clearTimeout(timer);
      reject(e);
    }
  });
}

let handler: Handler;
let listenSpy: { mockRestore: () => void };
let logSpy: { mockRestore: () => void };
let originalConsoleError: typeof console.error;
let report: InspectionReport;
let wp: DetectedTechnology;

function cacheLikeReader() {
  return async (_tabId: number, urls: string[]): Promise<StyleHeader[]> => {
    const out: StyleHeader[] = [];
    for (const u of urls) {
      const parsed = new URL(u);
      if (parsed.origin !== ORIGIN) continue;
      const r = await request(handler, parsed.pathname + parsed.search);
      if (r.statusCode !== 200 || /no-store/i.test((r.headers['cache-control'] || []).join(','))) continue;
      const m = parsed.pathname.match(/\/wp-content\/themes\/([^/]+)\/style\.css$/);
      if (!m) continue;
      const { version, template } = parseThemeStyleHeader(r.body.slice(0, 8192));
      out.push({ slug: m[1], version, template });
    }
    return out;
  };
}

beforeAll(async () => {
  listenSpy = vi.spyOn(net.Server.prototype, 'listen').mockImplementation(function (this: net.Server) {
    return this;
  });
  logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  // happy-dom が外部の CSS を読まないことの通知（CSS file loading is disabled）だけを黙らせる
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
  const mod = (await import(pathToFileURL(fs.realpathSync(SERVER_PATH)).href)) as ServerModule;
  handler = mod.createRequestHandler();

  const page = await request(handler, PAGE, { accept: 'text/html' });
  const url = `${ORIGIN}${PAGE}`;
  document.documentElement.innerHTML = page.body;
  const bodyClass = new DOMParser().parseFromString(page.body, 'text/html').body?.getAttribute('class');
  if (bodyClass && document.body && !document.body.getAttribute('class')) document.body.setAttribute('class', bodyClass);
  const dom = extractDomSignals(url);
  const deps = {
    tab: { id: 8841, url },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url, headers: page.headers, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
    fetchThemeStyleHeaders: cacheLikeReader(),
    loadWordPressThemeData: async () => mkThemeData(THEME_ROWS),
  } as unknown as InspectionDependencies;
  report = await executeInspection(deps);
  const found = report.technologies.find((t) => t.technology === 'WordPress');
  if (!found) throw new Error('WordPress が検出されていません');
  wp = found;
});

afterAll(() => {
  listenSpy.mockRestore();
  logSpy.mockRestore();
  console.error = originalConsoleError;
});

const plain = (s: string): string =>
  s
    .replace(/<[^>]*>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&amp;/g, '&')
    .replace(/[`\\]/g, '')
    .replace(/\s+/g, '');

describe('T04 test-server /wp-themes: 要確認の内訳と「親テーマ」', () => {
  it('前提: 親 astra は style.css の版で要確認 1 件、子 wpi-child-theme は収録なし（親 astra）', () => {
    const parent = (wp.wpThemes ?? []).find((t) => t.name.toLowerCase() === PARENT);
    const child = (wp.wpThemes ?? []).find((t) => t.name.toLowerCase() === CHILD);
    expect(parent?.versionSource).toBe('style-css');
    expect(parent?.assessment?.status).toBe('needs-review');
    expect(parent?.assessment?.matchedCount).toBe(1);
    expect(child?.parentTheme).toBe(PARENT);
    expect(child?.assessment?.status).toBe('not-covered');
  });

  const outputs = (): Array<[string, string]> => [
    ['ポップアップの詳細', renderTechModalHtml(wp)],
    ['ダッシュボード', renderFullTechnologiesHtml([wp], report.coverage, report.cookies)],
    ['Markdown', generateMarkdownReport(report)],
  ];

  it('ポップアップの詳細・ダッシュボード・Markdown に、要確認 1 件（style.css の版と照合）と記録へのリンクが出る', () => {
    for (const [label, out] of outputs()) {
      expect(plain(out), label).toMatch(/要確認1件（style\.cssの版[0-9.]+と照合）/);
      expect(out, label).toContain(RECORD_URL);
    }
  });

  it('ポップアップの詳細・ダッシュボード・Markdown に、子テーマの「（親テーマ: astra）」と、テーマの収録なしの文が出る', () => {
    for (const [label, out] of outputs()) {
      expect(plain(out), label).toContain(`（親テーマ:${PARENT}）`);
      expect(plain(out), label).toContain('この名前のテーマの脆弱性は収録していません');
    }
  });

  it('SEC-WP-THEME-CVE が 1 件（low）、SEC-WP-PLUGIN-CVE は無い', () => {
    const t = report.securityChecks.filter((c) => c.checkId === 'SEC-WP-THEME-CVE');
    expect(t.length).toBe(1);
    expect(t[0].severity).toBe('low');
    expect(report.securityChecks.filter((c) => c.checkId === 'SEC-WP-PLUGIN-CVE')).toEqual([]);
  });
});
