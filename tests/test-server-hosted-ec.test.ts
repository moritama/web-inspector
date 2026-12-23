// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * ホステッド EC の確認ページ（test-server）の受け入れテスト（H7・§4.2・§6 T03）
 * (tests/test-server-hosted-ec.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.5/design/T03.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに偽の req / res を渡す。
 * 返った HTML を happy-dom に入れて content-script の extractDomSignals で集め、返ったヘッダー（Set-Cookie を含む）とともに
 * executeInspection（調査の統括）に通して、http://localhost:3000 で開いたときと同じ条件で確かめる。
 *
 * - /ec-colorme・/ec-makeshop・/ec-futureshop・/ec-base・/ec-stores: そのサービスが 50% 以上で出て、ほかの 4 つは出ない
 * - /ec-links-only: 5 つのサービスの店へ張った <a href> だけ。どれも出ない
 * - /ec-lookalike: 似たドメインの script だけ。どれも出ない
 * - 外部への通信をさせない: 外部ホストの script は type="text/plain"（読み込まれない）。外部ホストの link・img・iframe などは置かない
 * - 7 ページが起動時の一覧にある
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

const SERVICE_PAGES = [
  { path: '/ec-colorme', name: 'カラーミーショップ', domain: 'shop-pro.jp', cookie: /^colorme_/i },
  { path: '/ec-makeshop', name: 'MakeShop', domain: 'makeshop.jp', cookie: /_mssvti$/i },
  { path: '/ec-futureshop', name: 'futureshop', domain: 'future-shop.', cookie: /^__fs_(?:u_t|c_s)$/i },
  { path: '/ec-base', name: 'BASE', domain: 'thebase.in', cookie: /^THEBASE_V1$/i },
  { path: '/ec-stores', name: 'STORES', domain: 'st-cdn.net', cookie: null },
] as const;
const LINKS_ONLY_PAGE = '/ec-links-only';
const LOOKALIKE_PAGE = '/ec-lookalike';
const ALL_PAGES: readonly string[] = [...SERVICE_PAGES.map((p) => p.path), LINKS_ONLY_PAGE, LOOKALIKE_PAGE];
const NEW_NAMES: readonly string[] = SERVICE_PAGES.map((p) => p.name);
const SERVICE_DOMAINS: readonly string[] = SERVICE_PAGES.map((p) => p.domain);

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

const setCookieNames = (r: FakeResponse): string[] =>
  (r.headers['set-cookie'] || []).map((c) => c.split(';')[0].split('=')[0].trim());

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
    tab: { id: 8503, url },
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

/** 返った HTML を文書として読む（要素の属性を見るため） */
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

describe('T03: ホステッド EC の確認ページが起動時の一覧にある', () => {
  it.each(ALL_PAGES)('%s が TEST_PAGES にあり、ラベルがあり、起動時の行に URL がある', (p) => {
    const page = mod.TEST_PAGES.find((x) => x.path === p);
    expect(page, `${p} が一覧にありません`).toBeDefined();
    expect(page!.label.trim().length).toBeGreaterThan(0);
    expect(mod.getStartupLines(PORT).some((l) => l.includes(`${ORIGIN}${p}`))).toBe(true);
  });

  it('import しただけでは listen しない', () => {
    expect(listenSpy).not.toHaveBeenCalled();
  });
});

describe('T03: 確認ページは外部へ通信させない（§6 T03 の変更してよい場所）', () => {
  it.each(ALL_PAGES)('%s: 外部ホストの script は type="text/plain"、外部ホストの link・img・iframe などは無い', async (p) => {
    const r = await request(mod.createRequestHandler(), p);
    expect(r.statusCode).toBe(200);
    expect((r.headers['content-type'] || []).join(',')).toMatch(/text\/html/i);
    const doc = parseBody(r.body);
    for (const el of Array.from(doc.querySelectorAll('script[src]'))) {
      if (isExternal(el.getAttribute('src'))) {
        expect((el.getAttribute('type') || '').trim().toLowerCase(), `${p} の script ${el.getAttribute('src')}`).toBe('text/plain');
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
        // srcset はカンマ区切りの候補をすべて見る（各候補の先頭のトークンが URL）
        const urls = attr === 'srcset'
          ? raw.split(',').map((c) => c.trim().split(/\s+/)[0] ?? '').filter((u) => u !== '')
          : [raw];
        for (const u of urls) {
          expect(isExternal(u), `${p} の ${sel} ${raw} は外部ホストを指しています`).toBe(false);
        }
      }
    }
  });
});

describe('T03: 各サービスのページで、そのサービスだけが 50% 以上で出る', () => {
  it.each(SERVICE_PAGES)('$path → $name', async ({ path: p, name, domain }) => {
    const { r, report } = await inspectPage(p);
    // 手がかりの script（読み込まれない形）がページにある
    const doc = parseBody(r.body);
    const srcs = Array.from(doc.querySelectorAll('script[src]')).map((el) => el.getAttribute('src') || '');
    expect(srcs.some((s) => s.includes(domain)), `${p} に ${domain} の script がありません`).toBe(true);
    const t = report.technologies.find((x) => x.technology === name);
    expect(t, `${p} で ${name} が出ていません（${techNames(report).join(', ')}）`).toBeDefined();
    expect(t!.confidence).toBeGreaterThanOrEqual(50);
    expect(t!.description ?? '').toContain('このページ');
    for (const other of NEW_NAMES.filter((n) => n !== name)) {
      expect(techNames(report), `${p} で ${other} が出ています`).not.toContain(other);
    }
  });

  it.each(SERVICE_PAGES.filter((p) => p.cookie !== null))(
    '$path の Cookie は Domain 属性なし（host-only）で、Path をそのページに限る',
    async ({ path: p, cookie }) => {
      const r = await request(mod.createRequestHandler(), p);
      const sc = (r.headers['set-cookie'] || []).find((c) => cookie!.test(c.split(';')[0].split('=')[0].trim()));
      expect(sc, `${p} がサービスの Cookie を発行していません`).toBeDefined();
      expect(sc!).not.toMatch(/;\s*domain=/i);
      expect(sc!).toMatch(new RegExp(`;\\s*path=${p.replace(/[-/]/g, '\\$&')}(?:;|$)`, 'i'));
    }
  );
});

describe('T03: /ec-links-only（<a href> だけ）では 5 つのサービスのどれも出ない（§4.2 の陰性）', () => {
  it('5 つのサービスのドメインへの <a href> がページにあり、script・link・Cookie の手がかりは無い', async () => {
    const r = await request(mod.createRequestHandler(), LINKS_ONLY_PAGE);
    expect(r.statusCode).toBe(200);
    const doc = parseBody(r.body);
    const hrefs = Array.from(doc.querySelectorAll('a[href]')).map((el) => el.getAttribute('href') || '');
    for (const d of SERVICE_DOMAINS) {
      expect(hrefs.some((h) => h.includes(d)), `${LINKS_ONLY_PAGE} に ${d} への <a href> がありません`).toBe(true);
    }
    const assets = [
      ...Array.from(doc.querySelectorAll('script[src]')).map((el) => el.getAttribute('src') || ''),
      ...Array.from(doc.querySelectorAll('link[href]')).map((el) => el.getAttribute('href') || ''),
    ];
    for (const d of SERVICE_DOMAINS) {
      expect(assets.some((a) => a.includes(d)), `${LINKS_ONLY_PAGE} に ${d} の script / link があります`).toBe(false);
    }
    const names = setCookieNames(r);
    for (const sp of SERVICE_PAGES) {
      if (sp.cookie) expect(names.some((n) => sp.cookie!.test(n)), `${LINKS_ONLY_PAGE} の Cookie`).toBe(false);
    }
  });

  it('5 つのサービスのどれも一覧に出ない', async () => {
    const { report } = await inspectPage(LINKS_ONLY_PAGE);
    for (const n of NEW_NAMES) {
      expect(techNames(report), `${LINKS_ONLY_PAGE} で ${n} が出ています`).not.toContain(n);
    }
  });
});

describe('T03: /ec-lookalike（似たドメインの script だけ）では 5 つのサービスのどれも出ない（§4.2 の陰性）', () => {
  it('5 つのサービスのドメインを含む（が、ホストは別の）script がページにある', async () => {
    const r = await request(mod.createRequestHandler(), LOOKALIKE_PAGE);
    expect(r.statusCode).toBe(200);
    const doc = parseBody(r.body);
    const srcs = Array.from(doc.querySelectorAll('script[src]')).map((el) => el.getAttribute('src') || '');
    for (const d of SERVICE_DOMAINS) {
      expect(srcs.some((s) => s.includes(d)), `${LOOKALIKE_PAGE} に ${d} を含む script がありません`).toBe(true);
    }
  });

  it('5 つのサービスのどれも一覧に出ない', async () => {
    const { report } = await inspectPage(LOOKALIKE_PAGE);
    for (const n of NEW_NAMES) {
      expect(techNames(report), `${LOOKALIKE_PAGE} で ${n} が出ています`).not.toContain(n);
    }
  });
});
