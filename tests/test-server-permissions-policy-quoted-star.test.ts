/**
 * Web Technology & Security Inspector
 * Permissions-Policy の "*"・"https:"・ポートの * と値全体の形の違いの確認ページ（test-server）の受け入れテスト（H1〜H4・§6 T01）
 * (tests/test-server-permissions-policy-quoted-star.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.5/design/T01.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに
 * 偽の req / res を渡して、ページが返すヘッダーを http://localhost で開いたときと同じ条件で診断する。
 *
 * - /permissions-policy-quoted-star:
 *   Permissions-Policy: camera=("*"), geolocation=("https:"), microphone=("https://a.example:*"), usb=none
 *   → SEC-PERM-02（warning / low。camera はすべてのオリジン（*）、geolocation は https のすべてのオリジン、microphone は出ない）
 *   → SEC-PERM-04（info / info。usb だけ。Chrome では無効になる旨）
 * - 既存の /permissions-policy-ok は指摘なしのまま
 * - 起動時の一覧に載る
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { checkHttpHeaders } from '../src/security/headers';
import { isRequiresAttention } from '../src/shared/security-status';
import type { SecurityCheckResult } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;

const PAGE_QUOTED_STAR = '/permissions-policy-quoted-star';
const PAGE_OK = '/permissions-policy-ok';

/** SEC-PERM-02 の文面の語句（設計メモ「仕様の解釈」） */
const STAR_PHRASE = 'すべてのオリジン（*）';
const HTTPS_PHRASE = 'https のすべてのオリジン';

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

const header = (r: FakeResponse, name: string): string => (r.headers[name.toLowerCase()] || []).join(', ');

async function inspectPage(pathname: string): Promise<{ r: FakeResponse; checks: SecurityCheckResult[] }> {
  const r = await request(mod.createRequestHandler(), pathname);
  const checks = checkHttpHeaders(r.headers, `${ORIGIN}${pathname}`, false);
  return { r, checks };
}

const permChecks = (checks: SecurityCheckResult[]): SecurityCheckResult[] =>
  checks.filter((c) => c.checkId.startsWith('SEC-PERM-'));

let mod: ServerModule;
let listenSpy: { mockRestore: () => void };
let logSpy: { mockRestore: () => void };

beforeAll(async () => {
  listenSpy = vi.spyOn(net.Server.prototype, 'listen').mockImplementation(function (this: net.Server) {
    return this;
  });
  logSpy = vi.spyOn(console, 'log').mockImplementation(() => undefined);
  mod = (await import(pathToFileURL(fs.realpathSync(SERVER_PATH)).href)) as ServerModule;
});

afterAll(() => {
  listenSpy.mockRestore();
  logSpy.mockRestore();
});

describe('T01: /permissions-policy-quoted-star が起動時の一覧にある', () => {
  it('TEST_PAGES にあり、ラベルが付いている', () => {
    const page = mod.TEST_PAGES.find((x) => x.path === PAGE_QUOTED_STAR);
    expect(page, `${PAGE_QUOTED_STAR} が一覧にありません`).toBeDefined();
    expect(page!.label.trim().length).toBeGreaterThan(0);
  });

  it('URL が起動時に表示する行にあり、既存の Permissions-Policy の確認ページも消えていない', () => {
    const lines = mod.getStartupLines(PORT);
    expect(lines.some((l) => l.includes(`${ORIGIN}${PAGE_QUOTED_STAR}`))).toBe(true);
    for (const p of [
      PAGE_OK,
      '/permissions-policy-unquoted-origin',
      '/permissions-policy-retired',
      '/permissions-policy-csp-style',
      '/permissions-policy-quoted-self',
    ]) {
      expect(lines.some((l) => l.includes(`${ORIGIN}${p}`)), p).toBe(true);
    }
  });

  it('import しただけでは listen しない', () => {
    expect(listenSpy).not.toHaveBeenCalled();
  });
});

describe('T01: /permissions-policy-quoted-star のヘッダーと診断', () => {
  it('200 で専用の HTML（本文に自分のパス）を返し、Permissions-Policy に 4 つの機能がある', async () => {
    const r = await request(mod.createRequestHandler(), PAGE_QUOTED_STAR);
    expect(r.statusCode).toBe(200);
    expect(header(r, 'content-type')).toMatch(/text\/html/i);
    expect(r.body).toContain(PAGE_QUOTED_STAR);
    const pp = header(r, 'permissions-policy');
    expect(pp).toContain('camera=("*")');
    expect(pp).toContain('geolocation=("https:")');
    expect(pp).toMatch(/microphone=\("https:\/\/[^"]+:\*"\)/);
    expect(pp).toContain('usb=none');
  });

  it('Permissions-Policy の指摘は SEC-PERM-02 と SEC-PERM-04 の 2 件だけ', async () => {
    const { checks } = await inspectPage(PAGE_QUOTED_STAR);
    expect(permChecks(checks).map((c) => c.checkId).sort()).toEqual(['SEC-PERM-02', 'SEC-PERM-04']);
  });

  it('SEC-PERM-02 は warning / low で、camera（すべてのオリジン（*））と geolocation（https のすべてのオリジン）が分かれて書かれ、microphone と usb は出ない', async () => {
    const { checks } = await inspectPage(PAGE_QUOTED_STAR);
    const c = permChecks(checks).find((x) => x.checkId === 'SEC-PERM-02');
    expect(c).toBeDefined();
    expect(c!.status).toBe('warning');
    expect(c!.severity).toBe('low');
    const d = c!.description;
    expect(d).toContain('camera');
    expect(d).toContain('geolocation');
    expect(d).toContain(STAR_PHRASE);
    expect(d).toContain(HTTPS_PHRASE);
    expect(d.indexOf('camera')).toBeLessThan(d.indexOf(STAR_PHRASE));
    expect(d.indexOf(STAR_PHRASE)).toBeLessThan(d.indexOf('geolocation'));
    expect(d.indexOf('geolocation')).toBeLessThan(d.indexOf(HTTPS_PHRASE));
    expect(d).not.toContain('microphone');
    expect(d).not.toContain('usb');
  });

  it('SEC-PERM-04 は info / info で usb だけ、Chrome では無効になる旨（自サイトを含めて）がある', async () => {
    const { checks } = await inspectPage(PAGE_QUOTED_STAR);
    const c = permChecks(checks).find((x) => x.checkId === 'SEC-PERM-04');
    expect(c).toBeDefined();
    expect(c!.status).toBe('info');
    expect(c!.severity).toBe('info');
    expect(c!.observed).toContain('usb');
    for (const f of ['camera', 'geolocation', 'microphone']) expect(c!.observed, f).not.toContain(f);
    for (const p of ['Chrome', '自サイト', '無効', 'W3C']) expect(c!.description, p).toContain(p);
  });
});

describe('T01: 既存の /permissions-policy-ok は指摘なしのまま', () => {
  it('Permissions-Policy の指摘が 1 件も無い', async () => {
    const { checks } = await inspectPage(PAGE_OK);
    expect(permChecks(checks).map((c) => c.checkId)).toEqual([]);
  });
});

describe('T01: 要確認の件数に入るのは SEC-PERM-02 だけ', () => {
  it('/permissions-policy-quoted-star の Permissions-Policy の指摘のうち、要確認は SEC-PERM-02 の 1 件', async () => {
    const { checks } = await inspectPage(PAGE_QUOTED_STAR);
    const attention = permChecks(checks).filter((c) => isRequiresAttention(c));
    expect(attention.map((c) => c.checkId)).toEqual(['SEC-PERM-02']);
  });
});
