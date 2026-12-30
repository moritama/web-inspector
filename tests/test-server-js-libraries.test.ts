// @vitest-environment happy-dom
/**
 * T03（今回の版）: test-server の確認ページ /js-libraries・/js-libraries-unknown の受け入れテスト（指示書 §6 T03）
 *
 * 設計メモ: docs/dev/v1.8.7/design/T03.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに偽の req / res を渡す。
 * - 返った HTML を happy-dom に入れて content-script の extractDomSignals で集める
 * - ページの inline script（変数の定義）を偽のページで実行し、本物の fetchRuntimeVersions で版を読む（tests/helpers/page-runtime.ts）
 * - executeInspection（調査の統括）に通して、http://localhost:3000 で開いたときと同じ条件で確かめる
 *
 * - /js-libraries: 各技術が、設計メモの表の版で出る（変数は inline script で定義する）
 * - /js-libraries-unknown: 版不明だけ（どの技術にも版が付かない）
 * - 外部へ通信しない: 外部ホストの script は type="text/plain"（読み込まれない）。外部ホストの link・img・iframe などは置かない。
 *   inline script は通信の API を呼ばない
 * 版はどれも技術の版（拡張の版ではない）。
 */
import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { executeInspection } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import type { DetectedTechnology, InspectionReport } from '../src/shared/types';
import { inlineScriptsOf, readRuntimeVersionsFromScripts, type PageRuntimeRun } from './helpers/page-runtime';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;
const LIBS_PAGE = '/js-libraries';
const UNKNOWN_PAGE = '/js-libraries-unknown';
const ALL_PAGES = [LIBS_PAGE, UNKNOWN_PAGE] as const;

/** /js-libraries に出るべき技術と版（設計メモ「test-server のページ」の表と同じ） */
const LIBS_EXPECTED: ReadonlyArray<readonly [string, string]> = [
  ['Next.js', '15.1.8'],
  ['Axios', '1.6.0'],
  ['TinyMCE', '5.10.0'],
  ['CKEditor 4', '4.16.0'],
  ['DataTables', '1.13.6'],
  ['Chart.js', '4.4.1'],
  ['jQuery', '3.7.1'],
  ['jQuery UI', '1.12.1'],
  ['jQuery Migrate', '3.4.1'],
  ['jQuery Validation', '1.19.3'],
  ['Handlebars', '4.7.7'],
  ['DOMPurify', '2.0.17'],
  ['Underscore.js', '1.12.0'],
  ['Select2', '4.0.13'],
  ['Swiper', '6.8.4'],
];

/** /js-libraries-unknown に出るべき技術（どれも版不明） */
const UNKNOWN_EXPECTED: readonly string[] = [
  'Next.js',
  'Axios',
  'TinyMCE',
  'CKEditor',
  'DataTables',
  'Chart.js',
  'jQuery UI',
  'jQuery Migrate',
  'jQuery Validation',
  'Handlebars',
  'DOMPurify',
  'Underscore.js',
  'Select2',
  'Swiper',
];

/** §4.1 の 11 の変数のキー（§5.1 の ID と同じ） */
const NEW_RUNTIME_KEYS = [
  'nextjs',
  'axios',
  'tinymce',
  'ckeditor4',
  'datatables',
  'chartjs',
  'jquery-ui',
  'jquery-migrate',
  'handlebars',
  'dompurify',
  'underscore',
] as const;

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

interface PageResult {
  r: FakeResponse;
  runtime: PageRuntimeRun;
  report: InspectionReport;
}

async function inspectPage(pathname: string): Promise<PageResult> {
  const r = await request(mod.createRequestHandler(), pathname);
  const url = `${ORIGIN}${pathname}`;
  const runtime = await readRuntimeVersionsFromScripts(inlineScriptsOf(parseBody(r.body)));
  document.documentElement.innerHTML = r.body;
  const dom = extractDomSignals(url);
  const report = await executeInspection({
    tab: { id: 8703, url },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue(runtime.result),
    getCachedHeaders: vi.fn().mockResolvedValue({ url, headers: r.headers, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
  });
  return { r, runtime, report };
}

const techNames = (report: InspectionReport): string[] => report.technologies.map((t) => t.technology);
const find = (report: InspectionReport, name: string): DetectedTechnology | undefined =>
  report.technologies.find((t) => t.technology === name);
const versionsOf = (tech: DetectedTechnology | undefined): string[] =>
  Array.from(
    new Set((tech?.instances ?? []).map((i) => i.version).filter((v): v is string => typeof v === 'string'))
  ).sort();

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

describe('T03 §6: 確認ページが起動時の一覧にある', () => {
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

describe('T03 §6: 確認ページは外部へ通信しない', () => {
  it.each(ALL_PAGES)('%s: HTML を返し、外部ホストの script は type="text/plain"、外部ホストの link・img・iframe などは無い', async (p) => {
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
        const urls = attr === 'srcset'
          ? raw.split(',').map((c) => c.trim().split(/\s+/)[0] ?? '').filter((u) => u !== '')
          : [raw];
        for (const u of urls) {
          expect(isExternal(u), `${p} の ${sel} ${raw} は外部ホストを指しています`).toBe(false);
        }
      }
    }
  });

  it.each(ALL_PAGES)('%s: inline script は例外を投げず、通信の API を呼ばない', async (p) => {
    const r = await request(mod.createRequestHandler(), p);
    const run = await readRuntimeVersionsFromScripts(inlineScriptsOf(parseBody(r.body)));
    expect(run.scriptErrors).toEqual([]);
    expect(run.networkCalls).toEqual([]);
  });
});

describe(`T03 §6: ${LIBS_PAGE} で各技術と版が出る`, () => {
  it('変数は inline script で定義されている（ページに inline script があり、§4.1 の変数が読める）', async () => {
    const r = await request(mod.createRequestHandler(), LIBS_PAGE);
    const scripts = inlineScriptsOf(parseBody(r.body));
    expect(scripts.length).toBeGreaterThan(0);
    const run = await readRuntimeVersionsFromScripts(scripts);
    for (const key of NEW_RUNTIME_KEYS) {
      expect(typeof run.result.versions[key], `変数 ${key} が読めません`).toBe('string');
    }
  });

  it.each(LIBS_EXPECTED)('%s: 版 %s で出る', async (name, version) => {
    const { report } = await inspectPage(LIBS_PAGE);
    const tech = find(report, name);
    expect(tech, `${name} が出ていません（${techNames(report).join(', ')}）`).toBeDefined();
    expect(versionsOf(tech)).toEqual([version]);
    expect(tech?.version).toBe(version);
  });

  it('CKEditor 5 も出る（検出だけ）。4 か 5 か分からない「CKEditor」は出ない', async () => {
    const { report } = await inspectPage(LIBS_PAGE);
    expect(find(report, 'CKEditor 5'), `CKEditor 5 が出ていません（${techNames(report).join(', ')}）`).toBeDefined();
    expect(techNames(report)).not.toContain('CKEditor');
  });

  it('Underscore の変数（cloneDeep なし）なので Lodash は出ない（陰性）', async () => {
    const { report } = await inspectPage(LIBS_PAGE);
    expect(techNames(report)).not.toContain('Lodash');
  });
});

describe(`T03 §6: ${UNKNOWN_PAGE} では版が出ない（版不明だけ）`, () => {
  it('§4.1 の 11 の変数はどれも読めない（inline script で版を定義しない）', async () => {
    const { runtime } = await inspectPage(UNKNOWN_PAGE);
    for (const key of NEW_RUNTIME_KEYS) {
      expect(runtime.result.versions[key] ?? null, `変数 ${key} が読めています`).toBeNull();
    }
  });

  it.each(UNKNOWN_EXPECTED)('%s が出る', async (name) => {
    const { report } = await inspectPage(UNKNOWN_PAGE);
    expect(find(report, name), `${name} が出ていません（${techNames(report).join(', ')}）`).toBeDefined();
  });

  it('どの技術にも版が付かない', async () => {
    const { report } = await inspectPage(UNKNOWN_PAGE);
    expect(report.technologies.length).toBeGreaterThan(0);
    for (const t of report.technologies) {
      expect(t.version ?? null, `${t.technology} に版 ${t.version} が付いています`).toBeNull();
      expect(versionsOf(t), `${t.technology} に版が付いています`).toEqual([]);
    }
  });

  it('4 か 5 か分からない「CKEditor」だけが出て、CKEditor 4・5 は出ない', async () => {
    const { report } = await inspectPage(UNKNOWN_PAGE);
    expect(techNames(report)).toContain('CKEditor');
    expect(techNames(report)).not.toContain('CKEditor 4');
    expect(techNames(report)).not.toContain('CKEditor 5');
  });
});
