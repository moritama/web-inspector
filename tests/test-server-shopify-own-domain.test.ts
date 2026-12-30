// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * test-server の確認ページ /cms-shopify-own-domain の受け入れテスト（指示書 H11・§6 T05 の目視）
 * (tests/test-server-shopify-own-domain.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.7/design/T05.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに偽の req / res を渡す。
 * 返った HTML を happy-dom に入れて extractDomSignals で集め、返ったヘッダー（Set-Cookie を含む）とともに
 * executeInspection（調査の統括）に通して、http://localhost:3000 で開いたときと同じ条件で確かめる。
 *
 * - ページが TEST_PAGES と起動時の一覧にある
 * - 自サイト（localhost:3000）の /cdn/shop/ の script・link と、host-only の Cookie _shopify_essential がある
 * - cdn.shopify.com を使わない（自サイトの手がかりだけで出ることを確かめるため）。外部へ通信させない
 * - 調査すると Shopify が 50% 以上で出る
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import type { InspectedCookieInfo, InspectionReport } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;
const PAGE = '/cms-shopify-own-domain';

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

/** Set-Cookie をブラウザの Cookie の形にする。Domain 属性が無ければ host-only */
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
        return i >= 0 ? [a.slice(0, i).trim().toLowerCase(), a.slice(i + 1).trim()] : [a.trim().toLowerCase(), ''];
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
    } as InspectedCookieInfo);
  }
  return out;
}

function parseBody(body: string): Document {
  const doc = document.implementation.createHTMLDocument('');
  doc.documentElement.innerHTML = body;
  return doc;
}

/** 属性の URL がテストサーバー（localhost:3000）の外を指すか */
function isExternal(raw: string | null): boolean {
  if (!raw || !raw.trim()) return false;
  try {
    const u = new URL(raw.trim(), `${ORIGIN}/`);
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return false;
    return u.origin !== ORIGIN;
  } catch {
    return false;
  }
}

/** 属性の URL を、テストサーバーのページを基準に解決したパス（同じオリジンのときだけ） */
function sameOriginPath(raw: string | null): string | null {
  if (!raw || !raw.trim()) return null;
  try {
    const u = new URL(raw.trim(), `${ORIGIN}${PAGE}`);
    return u.origin === ORIGIN ? u.pathname : null;
  } catch {
    return null;
  }
}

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

async function inspectPage(pathname: string): Promise<{ r: FakeResponse; report: InspectionReport }> {
  const r = await request(mod.createRequestHandler(), pathname);
  const url = `${ORIGIN}${pathname}`;
  document.documentElement.innerHTML = r.body;
  const dom = extractDomSignals(url);
  const deps: InspectionDependencies = {
    tab: { id: 8705, url },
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

describe('T05: /cms-shopify-own-domain が起動時の一覧にある', () => {
  it('TEST_PAGES にあり、ラベルがあり、起動時の行に URL がある', () => {
    const page = mod.TEST_PAGES.find((x) => x.path === PAGE);
    expect(page, `${PAGE} が一覧にありません`).toBeDefined();
    expect(page!.label.trim().length).toBeGreaterThan(0);
    expect(mod.getStartupLines(PORT).some((l) => l.includes(`${ORIGIN}${PAGE}`))).toBe(true);
  });

  it('import しただけでは listen しない', () => {
    expect(listenSpy).not.toHaveBeenCalled();
  });
});

describe('T05: /cms-shopify-own-domain のページの中身', () => {
  it('HTML を返し、自サイトの /cdn/shop/ の script と link がある', async () => {
    const r = await request(mod.createRequestHandler(), PAGE);
    expect(r.statusCode).toBe(200);
    expect((r.headers['content-type'] || []).join(',')).toMatch(/text\/html/i);
    const doc = parseBody(r.body);
    const scriptPaths = Array.from(doc.querySelectorAll('script[src]')).map((el) => sameOriginPath(el.getAttribute('src')));
    const linkPaths = Array.from(doc.querySelectorAll('link[href]')).map((el) => sameOriginPath(el.getAttribute('href')));
    expect(scriptPaths.some((p) => p !== null && p.startsWith('/cdn/shop/')), 'script').toBe(true);
    expect(linkPaths.some((p) => p !== null && p.startsWith('/cdn/shop/')), 'link').toBe(true);
  });

  it('Cookie _shopify_essential を Domain 属性なし（host-only）で発行し、Path をこのページに限る', async () => {
    const r = await request(mod.createRequestHandler(), PAGE);
    const sc = (r.headers['set-cookie'] || []).find((c) => c.split(';')[0].split('=')[0].trim() === '_shopify_essential');
    expect(sc, '_shopify_essential を発行していません').toBeDefined();
    expect(sc!).not.toMatch(/;\s*domain=/i);
    expect(sc!).toMatch(new RegExp(`;\\s*path=${PAGE.replace(/[-/]/g, '\\$&')}(?:;|$)`, 'i'));
  });

  it('cdn.shopify.com を使わない（自サイトの手がかりだけ）', async () => {
    const r = await request(mod.createRequestHandler(), PAGE);
    expect(r.body).not.toMatch(/cdn\.shopify\.com/i);
    expect((r.headers['server'] || []).join(',')).not.toMatch(/shopify/i);
  });

  it('外部へ通信させない: 外部ホストの script は type="text/plain"、外部ホストの link・img・iframe などは無い', async () => {
    const r = await request(mod.createRequestHandler(), PAGE);
    const doc = parseBody(r.body);
    for (const el of Array.from(doc.querySelectorAll('script[src]'))) {
      if (isExternal(el.getAttribute('src'))) {
        expect((el.getAttribute('type') || '').trim().toLowerCase(), `script ${el.getAttribute('src')}`).toBe('text/plain');
      }
    }
    const fetched: Array<[string, string]> = [
      ['link[href]', 'href'],
      ['img[src]', 'src'],
      ['img[srcset]', 'srcset'],
      ['source[src]', 'src'],
      ['source[srcset]', 'srcset'],
      ['iframe[src]', 'src'],
      ['video[src]', 'src'],
      ['audio[src]', 'src'],
      ['embed[src]', 'src'],
      ['object[data]', 'data'],
    ];
    for (const [sel, attr] of fetched) {
      for (const el of Array.from(doc.querySelectorAll(sel))) {
        const raw = el.getAttribute(attr) || '';
        const urls =
          attr === 'srcset'
            ? raw.split(',').map((c) => c.trim().split(/\s+/)[0] ?? '').filter((u) => u !== '')
            : [raw];
        for (const u of urls) {
          expect(isExternal(u), `${sel} ${raw} は外部ホストを指しています`).toBe(false);
        }
      }
    }
  });
});

describe('T05: /cms-shopify-own-domain を調査すると Shopify が出る（目視の項目と同じ）', () => {
  it('Shopify が 50% 以上で出て、根拠に自サイトの /cdn/shop/ か Cookie _shopify_essential がある', async () => {
    const { report } = await inspectPage(PAGE);
    const t = report.technologies.find((x) => x.technology === 'Shopify');
    expect(t, `Shopify が出ていません（${report.technologies.map((x) => x.technology).join(', ')}）`).toBeDefined();
    expect(t!.confidence).toBeGreaterThanOrEqual(50);
    const hasOwnDomainEvidence = t!.evidence.some(
      (e) =>
        (e.type === 'cookie-name' && e.name === '_shopify_essential') ||
        /\/cdn\/shop\//.test(`${e.value} ${e.source}`)
    );
    expect(hasOwnDomainEvidence).toBe(true);
    expect(JSON.stringify(t!.evidence)).not.toMatch(/cdn\.shopify\.com/i);
  });
});
