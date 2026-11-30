/**
 * Web Technology & Security Inspector
 * v1.8.3 T03 F1: Permissions-Policy の確認ページ（test-server）の受け入れテスト
 * (tests/test-server-permissions-policy.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.3/design/T03.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに
 * 偽の req / res を渡して、各ページが返す Permissions-Policy を診断する。
 *
 * - /permissions-policy-unquoted-origin（camera=https://a.example）→ SEC-PERM-04
 * - /permissions-policy-retired（document-domain=(), interest-cohort=()）→ SEC-PERM-05（1 件に 2 つの名前）
 * - /permissions-policy-csp-style（camera=('self')）→ SEC-PERM-03 で単引用符の案内
 * - /permissions-policy-ok（正しい書き方だけ）→ Permissions-Policy の指摘なし
 * - 4 つのページが起動時の一覧にある
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { checkHttpHeaders } from '../src/security/headers';
import type { SecurityCheckResult } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;

const PAGE = {
  unquoted: '/permissions-policy-unquoted-origin',
  retired: '/permissions-policy-retired',
  cspStyle: '/permissions-policy-csp-style',
  ok: '/permissions-policy-ok',
} as const;
const PAGE_PATHS: readonly string[] = Object.values(PAGE);

/** 既存のページ（一覧から消えていないことの確認用） */
const EXISTING_PATHS = ['/insecure-cookie', '/loose-csp', '/https-only-headers', '/distro-ubuntu-apache-php'];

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

/** ページを取得して、http://localhost で開いたときの診断結果を返す */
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

describe('v1.8.3 T03: Permissions-Policy の確認ページが起動時の一覧にある', () => {
  it.each(PAGE_PATHS.map((p) => [p]))('%s が TEST_PAGES にあり、ラベルが付いている', (p) => {
    const page = mod.TEST_PAGES.find((x) => x.path === p);
    expect(page, `${p} が一覧にありません`).toBeDefined();
    expect(page!.label.trim().length).toBeGreaterThan(0);
  });

  it.each(PAGE_PATHS.map((p) => [p]))('%s の URL が起動時に表示する行にある', (p) => {
    const lines = mod.getStartupLines(PORT);
    expect(lines.some((l) => l.includes(`${ORIGIN}${p}`))).toBe(true);
  });

  it('既存のページも一覧から消えていない', () => {
    const lines = mod.getStartupLines(PORT);
    for (const p of EXISTING_PATHS) {
      expect(lines.some((l) => l.includes(`${ORIGIN}${p}`)), p).toBe(true);
    }
  });

  it('import しただけでは listen しない', () => {
    expect(listenSpy).not.toHaveBeenCalled();
  });
});

describe('v1.8.3 T03: 各確認ページの Permissions-Policy と診断', () => {
  it.each(PAGE_PATHS.map((p) => [p]))('%s は 200 で専用の HTML（本文に自分のパス）を返し、Permissions-Policy ヘッダーがある', async (p) => {
    const r = await request(mod.createRequestHandler(), p);
    expect(r.statusCode).toBe(200);
    expect(header(r, 'content-type')).toMatch(/text\/html/i);
    expect(header(r, 'permissions-policy').trim().length).toBeGreaterThan(0);
    expect(r.body).toContain(p);
  });

  it('/permissions-policy-unquoted-origin: camera に引用符の無いオリジン → SEC-PERM-04（指定全体が無視）だけ', async () => {
    const { r, checks } = await inspectPage(PAGE.unquoted);
    expect(header(r, 'permissions-policy')).toMatch(/^\s*camera=https:\/\//);
    const perm = permChecks(checks);
    expect(perm.map((c) => c.checkId)).toEqual(['SEC-PERM-04']);
    expect(perm[0].status).toBe('info');
    expect(perm[0].severity).toBe('info');
    expect(perm[0].description).toContain('指定全体');
    expect(`${perm[0].observed} ${perm[0].description}`).toContain('camera');
  });

  it('/permissions-policy-retired: document-domain と interest-cohort → SEC-PERM-05 が 1 件で、2 つの名前がある', async () => {
    const { r, checks } = await inspectPage(PAGE.retired);
    const pp = header(r, 'permissions-policy');
    expect(pp).toContain('document-domain=()');
    expect(pp).toContain('interest-cohort=()');
    const perm = permChecks(checks);
    expect(perm.map((c) => c.checkId)).toEqual(['SEC-PERM-05']);
    expect(perm[0].status).toBe('info');
    expect(perm[0].severity).toBe('info');
    const text = `${perm[0].observed} ${perm[0].description}`;
    expect(text).toContain('document-domain');
    expect(text).toContain('interest-cohort');
  });

  it("/permissions-policy-csp-style: camera=('self') → SEC-PERM-03 で単引用符の案内", async () => {
    const { r, checks } = await inspectPage(PAGE.cspStyle);
    expect(header(r, 'permissions-policy')).toContain("'self'");
    const perm = permChecks(checks);
    expect(perm.map((c) => c.checkId)).toEqual(['SEC-PERM-03']);
    expect(perm[0].status).toBe('info');
    expect(perm[0].severity).toBe('info');
    expect(perm[0].recommendation).toContain('単引用符');
  });

  it('/permissions-policy-ok: 正しい書き方だけ → Permissions-Policy の指摘が 1 件も無い', async () => {
    const { checks } = await inspectPage(PAGE.ok);
    expect(permChecks(checks).map((c) => c.checkId)).toEqual([]);
  });

  it('4 つのページのどれも、Permissions-Policy の指摘で warning / fail を出さない（要確認の件数を増やさない）', async () => {
    for (const p of [PAGE.unquoted, PAGE.retired, PAGE.cspStyle, PAGE.ok]) {
      const { checks } = await inspectPage(p);
      for (const c of permChecks(checks)) {
        expect(['warning', 'fail'], `${p} ${c.checkId}`).not.toContain(c.status);
      }
    }
  });
});
