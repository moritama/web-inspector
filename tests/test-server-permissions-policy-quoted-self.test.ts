/**
 * Web Technology & Security Inspector
 * Permissions-Policy の "self" と Reporting-Endpoints の確認ページ（test-server）の受け入れテスト（H7・H8・§6 T03）
 * (tests/test-server-permissions-policy-quoted-self.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.4/design/T03.md
 *
 * サーバーを起動せず（listen しない）、test-server/server.mjs が export するリクエストハンドラーに
 * 偽の req / res を渡して、ページが返すヘッダーを診断する。
 *
 * - /permissions-policy-quoted-self:
 *   Permissions-Policy: camera=("self"), microphone=(self "https://a.example.test")
 *   Reporting-Endpoints: default="https://r.example.test/rep", bad=1
 *   → SEC-PERM-04（info・camera だけ・"self" の案内）、Reporting-Endpoints のキーは default だけ
 * - 既存の /permissions-policy-ok は指摘なしのまま
 * - どちらも Permissions-Policy の指摘で要確認の件数を増やさない
 */

import * as fs from 'node:fs';
import * as net from 'node:net';
import * as path from 'node:path';
import { pathToFileURL } from 'node:url';
import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { parseReportingEndpoints } from '../src/security/csp-extras';
import { checkHttpHeaders } from '../src/security/headers';
import { isRequiresAttention } from '../src/shared/security-status';
import type { SecurityCheckResult } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const SERVER_PATH = path.join(REPO_ROOT, 'test-server', 'server.mjs');
const PORT = 3000;
const ORIGIN = `http://localhost:${PORT}`;

const PAGE_QUOTED_SELF = '/permissions-policy-quoted-self';
const PAGE_OK = '/permissions-policy-ok';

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

describe('T03: /permissions-policy-quoted-self が起動時の一覧にある', () => {
  it('TEST_PAGES にあり、ラベルが付いている', () => {
    const page = mod.TEST_PAGES.find((x) => x.path === PAGE_QUOTED_SELF);
    expect(page, `${PAGE_QUOTED_SELF} が一覧にありません`).toBeDefined();
    expect(page!.label.trim().length).toBeGreaterThan(0);
  });

  it('URL が起動時に表示する行にあり、既存の /permissions-policy-ok も消えていない', () => {
    const lines = mod.getStartupLines(PORT);
    expect(lines.some((l) => l.includes(`${ORIGIN}${PAGE_QUOTED_SELF}`))).toBe(true);
    expect(lines.some((l) => l.includes(`${ORIGIN}${PAGE_OK}`))).toBe(true);
  });
});

describe('T03: /permissions-policy-quoted-self のヘッダーと診断', () => {
  it('200 で専用の HTML（本文に自分のパス）を返し、Permissions-Policy と Reporting-Endpoints がある', async () => {
    const r = await request(mod.createRequestHandler(), PAGE_QUOTED_SELF);
    expect(r.statusCode).toBe(200);
    expect(header(r, 'content-type')).toMatch(/text\/html/i);
    expect(r.body).toContain(PAGE_QUOTED_SELF);
    const pp = header(r, 'permissions-policy');
    expect(pp).toContain('camera=("self")');
    expect(pp).toMatch(/microphone=\(self "https:\/\/[^"]+"\)/);
    expect(header(r, 'reporting-endpoints').trim().length).toBeGreaterThan(0);
  });

  it('Permissions-Policy の指摘は SEC-PERM-04 だけで、info / info・camera だけ・案内に "self" の説明', async () => {
    const { checks } = await inspectPage(PAGE_QUOTED_SELF);
    const perm = permChecks(checks);
    expect(perm.map((c) => c.checkId)).toEqual(['SEC-PERM-04']);
    const c = perm[0];
    expect(c.status).toBe('info');
    expect(c.severity).toBe('info');
    expect(c.observed).toContain('camera');
    expect(c.observed).not.toContain('microphone');
    expect(c.recommendation).toContain('"self"');
  });

  it('Reporting-Endpoints のキーは default だけ（bad は値が string でない）', async () => {
    const r = await request(mod.createRequestHandler(), PAGE_QUOTED_SELF);
    const keys = parseReportingEndpoints(r.headers['reporting-endpoints']);
    expect([...keys]).toEqual(['default']);
  });
});

describe('T03: 既存の /permissions-policy-ok は指摘なしのまま', () => {
  it('Permissions-Policy の指摘が 1 件も無い', async () => {
    const { checks } = await inspectPage(PAGE_OK);
    expect(permChecks(checks).map((c) => c.checkId)).toEqual([]);
  });
});

describe('T03: どちらのページも、Permissions-Policy の指摘で要確認の件数を増やさない', () => {
  it.each([[PAGE_QUOTED_SELF], [PAGE_OK]])('%s の Permissions-Policy の指摘は要確認に数えない', async (p) => {
    const { checks } = await inspectPage(p);
    for (const c of permChecks(checks)) {
      expect(isRequiresAttention(c), `${p} ${c.checkId}`).toBe(false);
    }
  });
});
