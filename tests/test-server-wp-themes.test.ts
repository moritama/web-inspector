// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * test-server の /wp-themes（親子テーマ。style.css はキャッシュできる）と /wp-themes-nostore（no-store）の受け入れテスト
 * （タスク T01。指示書 §3.1・§3.3・§6 T01）
 * (tests/test-server-wp-themes.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T01.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに偽の req / res を渡す。
 * 返った HTML を happy-dom に入れて content-script の extractDomSignals で集め、executeInspection に通す。
 * fetchThemeStyleHeaders は「ブラウザのキャッシュ」の代わり: ハンドラーから style.css を取り、
 * Cache-Control に no-store があれば読めなかったものとし、なければ本物の parseThemeStyleHeader で読む。
 *
 * - /wp-themes: 親 astra（style.css の Version 4.0.0）と子 wpi-child-theme（Version 1.2.0、Template astra）。
 *   アセットの ?ver= は両方とも子の版 1.2.0（親テーマが子の版を ?ver= に使う、指示書 §3.3 の背景）。body に wp-theme-astra wp-child-theme-wpi-child-theme
 * - /wp-themes-nostore: 同じ形で、style.css は no-store → 親は版不明、子は ?ver= の推定 1.2.0（親 astra）
 * - E2E 用に、style.css への通信の回数を返す /__wp-themes/style-requests がある（サーバーの側の記録）
 * astra は公開されているテーマの slug（指示書 T04 の目視で収録のある実在の slug の古い版を使うため）。版は技術の版。
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import { parseThemeStyleHeader } from '../src/detection/wordpress-theme';
import { exportReportToCsv } from '../src/export/csv';
import { exportReportToJson } from '../src/export/json';
import { generateMarkdownReport } from '../src/export/markdown';
import type { DetectedTechnology, InspectionReport, WpExtensionInfo } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;
const PAGE = '/wp-themes';
const PAGE_NOSTORE = '/wp-themes-nostore';
const COUNTER = '/__wp-themes/style-requests';
const PARENT = 'astra';
const PARENT_VERSION = '4.0.0';
const CHILD = 'wpi-child-theme';
const CHILD_VERSION = '1.2.0';
/** style.css の本文にある目印（レポートに残ってはいけない） */
const MARKER = 'WPI-THEME-STYLE-BODY-MARKER';

type Handler = (req: unknown, res: unknown) => unknown;
type StyleHeader = { slug: string; version: string | null; template: string | null };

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

/** ハンドラーに偽の GET リクエストを渡し、res.end が呼ばれるまで待つ（pathAndQuery はクエリを含めてよい） */
function request(handler: Handler, pathAndQuery: string, extraHeaders: Record<string, string> = {}): Promise<FakeResponse> {
  return new Promise((resolve, reject) => {
    const headers: Record<string, unknown> = {};
    let body = '';
    let done = false;
    const timer = setTimeout(() => {
      if (!done) reject(new Error(`${pathAndQuery}: res.end が呼ばれませんでした`));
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
    const req = { url: pathAndQuery, method: 'GET', headers: { host: `localhost:${PORT}`, accept: 'text/css,*/*;q=0.1', ...extraHeaders } };
    try {
      handler(req, res);
    } catch (e) {
      clearTimeout(timer);
      reject(e);
    }
  });
}

const cacheControlOf = (r: FakeResponse): string => (r.headers['cache-control'] || []).join(', ').toLowerCase();
const isNoStore = (r: FakeResponse): boolean => /(?:^|[\s,])no-store(?:$|[\s,])/.test(cacheControlOf(r));
const maxAgeOf = (r: FakeResponse): number | null => {
  const m = cacheControlOf(r).match(/(?:^|[\s,])max-age=(\d+)/);
  return m ? Number(m[1]) : null;
};

/** ページの HTML から、テーマの style.css の link（相対パス。クエリを含む）を取り出す */
function themeStyleHrefs(html: string): string[] {
  const doc = new DOMParser().parseFromString(html, 'text/html');
  return Array.from(doc.querySelectorAll('link[rel~="stylesheet"][href]'))
    .map((e) => e.getAttribute('href') || '')
    .filter((h) => /\/wp-content\/themes\/[^/]+\/style\.css(?:[?#]|$)/.test(h));
}

const slugOfStyleUrl = (u: string): string | null => {
  const m = new URL(u, ORIGIN).pathname.match(/\/wp-content\/themes\/([^/]+)\/style\.css$/);
  return m ? m[1] : null;
};

let mod: ServerModule;
let handler: Handler;
let listenSpy: { mockRestore: () => void };
let logSpy: { mockRestore: () => void };
let originalConsoleError: typeof console.error;

/** 「ブラウザのキャッシュ」の代わりの読み取り: no-store なら読めない。それ以外は先頭 8,192 文字を本物のパーサーで読む */
function cacheLikeReader(calls: string[][]) {
  return async (_tabId: number, urls: string[]): Promise<StyleHeader[]> => {
    calls.push([...urls]);
    const out: StyleHeader[] = [];
    for (const u of urls) {
      const parsed = new URL(u);
      if (parsed.origin !== ORIGIN) continue;
      const r = await request(handler, parsed.pathname + parsed.search);
      if (r.statusCode !== 200 || isNoStore(r)) continue;
      const slug = slugOfStyleUrl(u);
      if (!slug) continue;
      const { version, template } = parseThemeStyleHeader(r.body.slice(0, 8192));
      out.push({ slug, version, template });
    }
    return out;
  };
}

interface PageRun {
  page: FakeResponse;
  report: InspectionReport;
  wp: DetectedTechnology | undefined;
  readerCalls: string[][];
  saved: InspectionReport[];
}

async function inspect(pagePath: string, tabId: number): Promise<PageRun> {
  const page = await request(handler, pagePath, { accept: 'text/html' });
  const url = `${ORIGIN}${pagePath}`;
  document.documentElement.innerHTML = page.body;
  // happy-dom の innerHTML で body の属性が落ちる場合に備え、HTML の body の class を写す（ブラウザでは body の class がそのまま残る）
  const bodyClass = new DOMParser().parseFromString(page.body, 'text/html').body?.getAttribute('class');
  if (bodyClass && document.body && !document.body.getAttribute('class')) document.body.setAttribute('class', bodyClass);
  const dom = extractDomSignals(url);
  const readerCalls: string[][] = [];
  const saved: InspectionReport[] = [];
  const deps = {
    tab: { id: tabId, url },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url, headers: page.headers, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn(async (r: InspectionReport) => {
      saved.push(JSON.parse(JSON.stringify(r)) as InspectionReport);
    }),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
    fetchThemeStyleHeaders: cacheLikeReader(readerCalls),
  } as unknown as InspectionDependencies;
  const report = await executeInspection(deps);
  const wp = report.technologies.find((t) => t.technology === 'WordPress');
  return { page, report, wp, readerCalls, saved };
}

let themes: PageRun;
let nostore: PageRun;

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
  handler = mod.createRequestHandler();
  themes = await inspect(PAGE, 8811);
  nostore = await inspect(PAGE_NOSTORE, 8812);
});

afterAll(() => {
  listenSpy.mockRestore();
  logSpy.mockRestore();
  console.error = originalConsoleError;
});

const themeOf = (run: PageRun, slug: string): WpExtensionInfo => {
  const hits = (run.wp?.wpThemes ?? []).filter((t) => t.name.toLowerCase() === slug);
  expect(hits.length, `${slug} がちょうど 1 件`).toBe(1);
  return hits[0];
};

describe('T01 test-server /wp-themes・/wp-themes-nostore: ページ', () => {
  it.each([PAGE, PAGE_NOSTORE])('%s は 200 の HTML を返す', async (p) => {
    const r = await request(handler, p, { accept: 'text/html' });
    expect(r.statusCode).toBe(200);
    expect((r.headers['content-type'] || []).join(',')).toMatch(/text\/html/i);
  });

  it.each([PAGE, PAGE_NOSTORE])('%s の script の src と link の href はすべて同じオリジンの相対パス（外部へ通信しない）', async (p) => {
    const r = await request(handler, p, { accept: 'text/html' });
    const doc = new DOMParser().parseFromString(r.body, 'text/html');
    const refs = [
      ...Array.from(doc.querySelectorAll('script[src]')).map((e) => e.getAttribute('src') || ''),
      ...Array.from(doc.querySelectorAll('link[href]')).map((e) => e.getAttribute('href') || ''),
    ];
    expect(refs.length).toBeGreaterThan(0);
    for (const ref of refs) expect(ref, ref).toMatch(/^\/(?!\/)/);
  });

  it.each([PAGE, PAGE_NOSTORE])('%s に親と子の style.css の link があり、?ver= は両方とも子の版、body に wp-theme-・wp-child-theme- の class', async (p) => {
    const r = await request(handler, p, { accept: 'text/html' });
    const hrefs = themeStyleHrefs(r.body);
    expect(hrefs.map((h) => slugOfStyleUrl(h)).sort()).toEqual([PARENT, CHILD].sort());
    for (const h of hrefs) expect(new URL(h, ORIGIN).searchParams.get('ver'), h).toBe(CHILD_VERSION);
    const doc = new DOMParser().parseFromString(r.body, 'text/html');
    const cls = (doc.body?.getAttribute('class') || '').split(/\s+/);
    expect(cls).toContain(`wp-theme-${PARENT}`);
    expect(cls).toContain(`wp-child-theme-${CHILD}`);
  });

  it('起動時の一覧（TEST_PAGES と getStartupLines）に 2 つのページがある', () => {
    for (const p of [PAGE, PAGE_NOSTORE]) {
      expect(mod.TEST_PAGES.some((x) => x.path === p), p).toBe(true);
      expect(mod.getStartupLines(PORT).some((l) => l.includes(`${ORIGIN}${p}`)), p).toBe(true);
    }
  });
});

describe('T01 test-server: style.css の応答', () => {
  it('/wp-themes の style.css はキャッシュできる（no-store なし・max-age > 0）。text/css で、Version と Template がある', async () => {
    const page = await request(handler, PAGE, { accept: 'text/html' });
    for (const href of themeStyleHrefs(page.body)) {
      const r = await request(handler, href);
      expect(r.statusCode, href).toBe(200);
      expect((r.headers['content-type'] || []).join(','), href).toMatch(/text\/css/i);
      expect(isNoStore(r), href).toBe(false);
      expect(maxAgeOf(r) ?? 0, href).toBeGreaterThan(0);
      const parsed = parseThemeStyleHeader(r.body);
      if (slugOfStyleUrl(href) === PARENT) {
        expect(parsed.version).toBe(PARENT_VERSION);
        expect(parsed.template).toBeNull();
      } else {
        expect(parsed.version).toBe(CHILD_VERSION);
        expect(parsed.template).toBe(PARENT);
      }
    }
  });

  it('/wp-themes の style.css の本文に目印の文字列がある（本文がレポートに残らないことの確認用）', async () => {
    const page = await request(handler, PAGE, { accept: 'text/html' });
    const bodies = await Promise.all(themeStyleHrefs(page.body).map((h) => request(handler, h)));
    expect(bodies.some((b) => b.body.includes(MARKER))).toBe(true);
  });

  it('/wp-themes-nostore の style.css は Cache-Control に no-store がある（陰性）', async () => {
    const page = await request(handler, PAGE_NOSTORE, { accept: 'text/html' });
    const hrefs = themeStyleHrefs(page.body);
    expect(hrefs.length).toBe(2);
    for (const href of hrefs) {
      const r = await request(handler, href);
      expect(r.statusCode, href).toBe(200);
      expect(isNoStore(r), href).toBe(true);
    }
  });

  it('2 つのページの style.css の URL は違う（ブラウザのキャッシュが混ざらない）', async () => {
    const a = themeStyleHrefs((await request(handler, PAGE, { accept: 'text/html' })).body);
    const b = themeStyleHrefs((await request(handler, PAGE_NOSTORE, { accept: 'text/html' })).body);
    for (const h of b) expect(a, h).not.toContain(h);
  });
});

describe('T01 test-server: style.css への通信の記録（E2E で使う）', () => {
  const readCount = async (): Promise<number> => {
    const r = await request(handler, COUNTER, { accept: 'application/json' });
    expect(r.statusCode).toBe(200);
    expect((r.headers['content-type'] || []).join(',')).toMatch(/application\/json/i);
    expect(isNoStore(r)).toBe(true);
    const json = JSON.parse(r.body) as { count?: unknown };
    expect(typeof json.count).toBe('number');
    return json.count as number;
  };

  it(`${COUNTER} は style.css への通信の回数を返し、style.css を取るたびに 1 増える（どちらのページの style.css も数える）`, async () => {
    const hrefs = [
      ...themeStyleHrefs((await request(handler, PAGE, { accept: 'text/html' })).body),
      ...themeStyleHrefs((await request(handler, PAGE_NOSTORE, { accept: 'text/html' })).body),
    ];
    for (const href of hrefs) {
      const before = await readCount();
      await request(handler, href);
      expect(await readCount(), href).toBe(before + 1);
    }
  });

  it('ページの HTML や記録の取得では増えない（陰性）', async () => {
    const before = await readCount();
    await request(handler, PAGE, { accept: 'text/html' });
    await request(handler, PAGE_NOSTORE, { accept: 'text/html' });
    await readCount();
    expect(await readCount()).toBe(before);
  });
});

describe('T01 test-server: 調査の結果', () => {
  it('/wp-themes: 読み取りが 1 回呼ばれ、親と子の style.css の URL（同じオリジン・クエリつき）を渡す', () => {
    expect(themes.readerCalls.length).toBe(1);
    expect(themes.readerCalls[0].map((u) => slugOfStyleUrl(u)).sort()).toEqual([PARENT, CHILD].sort());
    for (const u of themes.readerCalls[0]) {
      expect(new URL(u).origin).toBe(ORIGIN);
      expect(new URL(u).searchParams.get('ver')).toBe(CHILD_VERSION);
    }
  });

  it(`/wp-themes: 親 ${PARENT} は style.css の版 ${PARENT_VERSION}、子 ${CHILD} は ${CHILD_VERSION}（親 ${PARENT}）`, () => {
    expect(themes.wp).toBeDefined();
    const p = themeOf(themes, PARENT);
    const c = themeOf(themes, CHILD);
    expect(p.version).toBe(PARENT_VERSION);
    expect(p.versionSource).toBe('style-css');
    expect(c.version).toBe(CHILD_VERSION);
    expect(c.versionSource).toBe('style-css');
    expect(c.parentTheme).toBe(PARENT);
    expect((themes.wp?.wpThemes ?? []).length).toBe(2);
  });

  it(`/wp-themes-nostore: 親 ${PARENT} は版不明（?ver= の ${CHILD_VERSION} を親の版にしない）、子は推定 ${CHILD_VERSION}（親 ${PARENT}）`, () => {
    expect(nostore.wp).toBeDefined();
    expect(nostore.readerCalls.length).toBe(1);
    const p = themeOf(nostore, PARENT);
    const c = themeOf(nostore, CHILD);
    expect(p.versionStatus).toBe('unknown');
    expect(p.version ?? null).toBeNull();
    expect(p.versionCandidates ?? []).toEqual([]);
    expect(c.version).toBe(CHILD_VERSION);
    expect(c.versionSource).toBe('asset-ver');
    expect(c.parentTheme).toBe(PARENT);
  });

  it('レポート・履歴・書き出し（Markdown・CSV・JSON）に style.css の本文の目印が残らない', () => {
    for (const run of [themes, nostore]) {
      expect(run.saved.length).toBeGreaterThan(0);
      const outputs: Array<[string, string]> = [
        ['report', JSON.stringify(run.report)],
        ['history', JSON.stringify(run.saved)],
        ['markdown', generateMarkdownReport(run.report)],
        ['csv', exportReportToCsv(run.report)],
        ['json', exportReportToJson(run.report)],
      ];
      for (const [name, text] of outputs) expect(text, name).not.toContain(MARKER);
    }
  });

  it('Markdown に親と子の名前と版が出る（/wp-themes）。/wp-themes-nostore では親の style.css の版が出ず、版不明が出る', () => {
    const md = generateMarkdownReport(themes.report);
    expect(md).toContain(PARENT);
    expect(md).toContain(PARENT_VERSION);
    expect(md).toContain(CHILD);
    expect(md).toContain(CHILD_VERSION);
    const mdNo = generateMarkdownReport(nostore.report);
    expect(mdNo).toContain(PARENT);
    expect(mdNo).not.toContain(PARENT_VERSION);
    expect(mdNo).toContain('版不明');
  });

  it('どちらのページも WordPress 本体の版が分かる（本体の版が分からないと、共通の ?ver= が版から外れ、子の推定が出ないため）', () => {
    expect(themes.wp?.version).toBeTruthy();
    expect(nostore.wp?.version).toBeTruthy();
  });
});
