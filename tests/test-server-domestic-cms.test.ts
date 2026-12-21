// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * 国内 CMS の確認ページ（test-server）の受け入れテスト（H5・H6・§6 T02）
 * (tests/test-server-domestic-cms.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.5/design/T02.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに偽の req / res を渡す。
 * 返った HTML を happy-dom に入れて content-script の extractDomSignals で集め、返ったヘッダー（Set-Cookie を含む）とともに
 * executeInspection（調査の統括）に通して、http://localhost:3000 で開いたときと同じ条件で確かめる。
 *
 * - /cms-eccube・/cms-movabletype・/cms-basercms・/cms-ablogcms: その製品が 50% 以上で一覧に出て、ほかの 3 製品は出ない
 * - /cms-eccube: CSRF のトークン（meta の content）が、レポート・画面・CSV・JSON・Markdown のどこにも出ない
 * - /cms-hints-only: 補助の手がかりだけ（と §4.1 の陰性の例）。4 製品のどれも出ない
 * - 5 ページが起動時の一覧にある
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import type { InspectedCookieInfo, InspectionReport } from '../src/shared/types';
import { buildDisplayOutputs, DISPLAY_OUTPUT_KINDS } from './helpers/display-outputs';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;

const PRODUCT_PAGES = [
  { path: '/cms-eccube', name: 'EC-CUBE' },
  { path: '/cms-movabletype', name: 'Movable Type' },
  { path: '/cms-basercms', name: 'baserCMS' },
  { path: '/cms-ablogcms', name: 'a-blog cms' },
] as const;
const HINTS_PAGE = '/cms-hints-only';
const NEW_NAMES: readonly string[] = PRODUCT_PAGES.map((p) => p.name);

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

/** Set-Cookie をブラウザの Cookie の形（名前・値・host-only）にする。Domain 属性が無ければ host-only */
function cookiesFromSetCookie(setCookies: string[]): InspectedCookieInfo[] {
  const out: InspectedCookieInfo[] = [];
  for (const raw of setCookies) {
    const [pair, ...attrs] = raw.split(';');
    const eq = pair.indexOf('=');
    if (eq <= 0) continue;
    const name = pair.slice(0, eq).trim();
    const value = pair.slice(eq + 1).trim();
    const attrMap = new Map(
      attrs.map((a) => {
        const i = a.indexOf('=');
        return i >= 0
          ? [a.slice(0, i).trim().toLowerCase(), a.slice(i + 1).trim()]
          : [a.trim().toLowerCase(), ''];
      })
    );
    out.push({
      name,
      value,
      domain: attrMap.get('domain') || 'localhost',
      path: attrMap.get('path') || '/',
      hostOnly: !attrMap.has('domain'),
      httpOnly: attrMap.has('httponly'),
      secure: attrMap.has('secure'),
      session: !attrMap.has('expires') && !attrMap.has('max-age'),
    });
  }
  return out;
}

interface PageResult {
  r: FakeResponse;
  report: InspectionReport;
}

async function inspectPage(pathname: string): Promise<PageResult> {
  const r = await request(mod.createRequestHandler(), pathname);
  const url = `${ORIGIN}${pathname}`;
  document.documentElement.innerHTML = r.body;
  const dom = extractDomSignals(url);
  const deps: InspectionDependencies = {
    tab: { id: 8502, url },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url, headers: r.headers, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue(cookiesFromSetCookie(r.headers['set-cookie'] || [])),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
  };
  const report = await executeInspection(deps);
  return { r, report };
}

const techNames = (report: InspectionReport): string[] => report.technologies.map((t) => t.technology);

let mod: ServerModule;
let listenSpy: { mockRestore: () => void };
let logSpy: { mockRestore: () => void };
let originalConsoleError: typeof console.error;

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
});

afterAll(() => {
  listenSpy.mockRestore();
  logSpy.mockRestore();
  console.error = originalConsoleError;
});

describe('T02: 国内 CMS の確認ページが起動時の一覧にある', () => {
  it.each([...PRODUCT_PAGES.map((p) => p.path), HINTS_PAGE])('%s が TEST_PAGES にあり、ラベルがあり、起動時の行に URL がある', (p) => {
    const page = mod.TEST_PAGES.find((x) => x.path === p);
    expect(page, `${p} が一覧にありません`).toBeDefined();
    expect(page!.label.trim().length).toBeGreaterThan(0);
    expect(mod.getStartupLines(PORT).some((l) => l.includes(`${ORIGIN}${p}`))).toBe(true);
  });

  it('import しただけでは listen しない', () => {
    expect(listenSpy).not.toHaveBeenCalled();
  });
});

describe('T02: 各製品のページで、その製品だけが 50% 以上で出る', () => {
  it.each(PRODUCT_PAGES)('$path → $name', async ({ path: p, name }) => {
    const { r, report } = await inspectPage(p);
    expect(r.statusCode).toBe(200);
    expect((r.headers['content-type'] || []).join(',')).toMatch(/text\/html/i);
    const t = report.technologies.find((x) => x.technology === name);
    expect(t, `${p} で ${name} が出ていません（${techNames(report).join(', ')}）`).toBeDefined();
    expect(t!.confidence).toBeGreaterThanOrEqual(50);
    for (const other of NEW_NAMES.filter((n) => n !== name)) {
      expect(techNames(report), `${p} で ${other} が出ています`).not.toContain(other);
    }
  });
});

describe('T02: /cms-eccube の CSRF のトークンがどこにも出ない', () => {
  it('ページに meta eccube-csrf-token があり、その content（トークン）がレポート・画面・CSV・JSON・Markdown に無い', async () => {
    const { r, report } = await inspectPage('/cms-eccube');
    const m = r.body.match(/<meta\s+name="eccube-csrf-token"\s+content="([^"]+)"/i);
    expect(m, '/cms-eccube に meta eccube-csrf-token がありません').not.toBeNull();
    const token = m![1];
    // 検索が空振りしないよう、トークンは十分に長く、ページのほかの場所に無い値にする
    expect(token.length).toBeGreaterThanOrEqual(16);
    expect(r.body.split(token).length - 1, 'トークンはページの中で meta の 1 か所だけ').toBe(1);
    expect(report.technologies.some((t) => t.technology === 'EC-CUBE')).toBe(true);
    expect(JSON.stringify(report).includes(token), 'レポートにトークンがあります').toBe(false);
    const outputs = buildDisplayOutputs(report);
    for (const kind of DISPLAY_OUTPUT_KINDS) {
      expect(outputs[kind].includes(token), `出力 ${kind} にトークンがあります`).toBe(false);
    }
  });

  it('Cookie eccube は Domain 属性なし（host-only）で、Path をページに限る（ほかの確認ページに残らない）', async () => {
    const r = await request(mod.createRequestHandler(), '/cms-eccube');
    const sc = (r.headers['set-cookie'] || []).find((c) => /^eccube=/.test(c));
    expect(sc, '/cms-eccube が Cookie eccube を発行していません').toBeDefined();
    expect(sc!).not.toMatch(/;\s*domain=/i);
    expect(sc!).toMatch(/;\s*path=\/cms-eccube(?:;|$)/i);
  });

  it('Cookie BASERCMS（/cms-basercms）も Path をページに限る', async () => {
    const r = await request(mod.createRequestHandler(), '/cms-basercms');
    const sc = (r.headers['set-cookie'] || []).find((c) => /^BASERCMS=/.test(c));
    expect(sc, '/cms-basercms が Cookie BASERCMS を発行していません').toBeDefined();
    expect(sc!).not.toMatch(/;\s*domain=/i);
    expect(sc!).toMatch(/;\s*path=\/cms-basercms(?:;|$)/i);
  });
});

describe('T02: /cms-hints-only（補助の手がかりだけ）では 4 製品のどれも出ない', () => {
  it('補助の手がかりがページにある（空のページではない）', async () => {
    const r = await request(mod.createRequestHandler(), HINTS_PAGE);
    expect(r.statusCode).toBe(200);
    for (const hint of ['/html/template/', '/html/user_data/', 'ec-headerNav', '/mt-static/', '/themes/system/', 'acms.js']) {
      expect(r.body, `${HINTS_PAGE} に ${hint} がありません`).toContain(hint);
    }
    // 強い手がかりは無い
    expect(r.body).not.toMatch(/eccube-csrf-token|mt-search\.cgi/);
    expect(r.body).not.toMatch(/<meta\s+name="generator"\s+content="(?:Movable Type(?:\s[^"]*)?|basercms|a-blog cms)"/i);
    expect((r.headers['set-cookie'] || []).some((c) => /^(?:eccube|BASERCMS)=/i.test(c))).toBe(false);
  });

  it('4 製品のどれも一覧に出ない', async () => {
    const { report } = await inspectPage(HINTS_PAGE);
    for (const n of NEW_NAMES) {
      expect(techNames(report), `${HINTS_PAGE} で ${n} が出ています`).not.toContain(n);
    }
  });
});
