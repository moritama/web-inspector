// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * EC-CUBE の CSRF のトークン（meta eccube-csrf-token の content）が、検出の結果・履歴・出力に残らないことの受け入れテスト
 * （K3・§4.1・§6 T02）
 * (tests/eccube-csrf-token-leak.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.5/design/T02.md
 *
 * トークンに目印の文字列を入れたページを、content-script の extractDomSignals → executeInspection（調査の統括）に通し、
 * - 検出の結果（EC-CUBE の evidence）
 * - 履歴に保存されるレポート（saveReport に渡されたもの）
 * - ポップアップ・ダッシュボードの描画、CSV・JSON・Markdown の出力
 * のどこにも目印が無いことを確かめる。EC-CUBE が検出されていること（陽性）も同時に確かめる（検索が空振りしていないこと）。
 */

import { afterAll, beforeAll, describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import type { DomSignals, InspectedCookieInfo, InspectionReport } from '../src/shared/types';
import { buildDisplayOutputs, DISPLAY_OUTPUT_KINDS } from './helpers/display-outputs';

const PAGE_URL = 'https://shop.example.test/products/list';

// 目印の文字列（トークンの値）。ほかの値と偶然一致しない長さと形にする
const TOKEN_A = 'T02CsrfMarkerAlpha7q9w3e5r';
const TOKEN_B = 'T02CsrfMarkerBravo2z4x6c8v';
const MARKERS = [TOKEN_A, TOKEN_B];
// 大文字小文字を変えて出力される場合も見つける
const MARKER_RE = /t02csrfmarker/i;

function hostCookie(name: string, value: string): InspectedCookieInfo {
  return {
    name,
    value,
    domain: 'shop.example.test',
    path: '/',
    hostOnly: true,
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    session: true,
  };
}

interface Inspected {
  dom: DomSignals;
  report: InspectionReport;
  saved: InspectionReport[];
}

async function inspect(head: string, body: string, cookies: InspectedCookieInfo[] = []): Promise<Inspected> {
  document.head.innerHTML = head;
  document.body.innerHTML = body;
  const dom = extractDomSignals(PAGE_URL);
  const saved: InspectionReport[] = [];
  const deps: InspectionDependencies = {
    tab: { id: 8501, url: PAGE_URL },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({
      url: PAGE_URL,
      headers: { 'content-type': ['text/html; charset=UTF-8'], 'x-content-type-options': ['nosniff'] },
      observed: true,
    }),
    getInspectedCookies: vi.fn().mockResolvedValue(cookies),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockImplementation(async (r: InspectionReport) => {
      saved.push(JSON.parse(JSON.stringify(r)) as InspectionReport);
    }),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
  };
  const report = await executeInspection(deps);
  return { dom, report, saved };
}

function expectNoMarker(text: string, where: string): void {
  for (const m of MARKERS) {
    expect(text.includes(m), `${where} にトークン ${m} があります`).toBe(false);
  }
  expect(MARKER_RE.test(text), `${where} にトークンの目印があります`).toBe(false);
}

let originalConsoleError: typeof console.error;
beforeAll(() => {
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
});
afterAll(() => {
  console.error = originalConsoleError;
});

const HEAD_ONE = `<title>ショップ</title><meta name="eccube-csrf-token" content="${TOKEN_A}">`;
// 候補が複数: トークンの meta が 2 つ（別の値）、Cookie・補助の手がかりもある
const HEAD_TWO =
  `<title>ショップ</title><meta name="eccube-csrf-token" content="${TOKEN_A}">` +
  `<meta name="eccube-csrf-token" content="${TOKEN_B}">` +
  '<link rel="stylesheet" href="/html/template/default/assets/css/style.css">';
const BODY =
  '<div class="ec-headerNav"><div class="ec-headerNav__item">ログイン</div></div>' +
  '<script src="/html/template/default/assets/js/function.js"></script>';

describe('T02: EC-CUBE の CSRF のトークンが検出の結果・履歴・出力のどこにも出ない（陰性）', () => {
  it('前提: content-script はページの meta を集めており、目印は入力にある（検索が空振りしていない）', () => {
    document.head.innerHTML = HEAD_ONE;
    document.body.innerHTML = BODY;
    const dom = extractDomSignals(PAGE_URL);
    expect(JSON.stringify(dom.metaTags)).toContain(TOKEN_A);
  });

  it('meta 1 つ: EC-CUBE を検出し（50% 以上）、根拠に目印が無い', async () => {
    const { report } = await inspect(HEAD_ONE, '<p>shop</p>');
    const ec = report.technologies.find((t) => t.technology === 'EC-CUBE');
    expect(ec, 'EC-CUBE が検出されていません').toBeDefined();
    expect(ec!.confidence).toBeGreaterThanOrEqual(50);
    expectNoMarker(JSON.stringify(ec!.evidence), 'EC-CUBE の evidence');
    expectNoMarker(JSON.stringify(ec!.instances ?? []), 'EC-CUBE の instances');
  });

  it('meta 1 つ: レポート全体・履歴・画面・CSV・JSON・Markdown に目印が無い', async () => {
    const { report, saved } = await inspect(HEAD_ONE, BODY, [hostCookie('eccube', 'sessionvalue123')]);
    expect(report.technologies.some((t) => t.technology === 'EC-CUBE')).toBe(true);
    expectNoMarker(JSON.stringify(report), 'レポート');
    expect(saved.length).toBe(1);
    expectNoMarker(JSON.stringify(saved[0]), '履歴に保存されるレポート');
    const outputs = buildDisplayOutputs(report);
    for (const kind of DISPLAY_OUTPUT_KINDS) {
      expectNoMarker(outputs[kind], `出力 ${kind}`);
    }
  });

  it('候補が複数（トークンの meta が 2 つ・Cookie・補助）: EC-CUBE は 1 件で、どの出力にも 2 つの目印が無い', async () => {
    const { report, saved } = await inspect(HEAD_TWO, BODY, [hostCookie('eccube', 'sessionvalue123')]);
    const ecList = report.technologies.filter((t) => t.technology === 'EC-CUBE');
    expect(ecList).toHaveLength(1);
    expectNoMarker(JSON.stringify(ecList[0].evidence), 'EC-CUBE の evidence');
    expectNoMarker(JSON.stringify(report), 'レポート');
    expectNoMarker(JSON.stringify(saved[0]), '履歴に保存されるレポート');
    const outputs = buildDisplayOutputs(report);
    for (const kind of DISPLAY_OUTPUT_KINDS) {
      expectNoMarker(outputs[kind], `出力 ${kind}`);
    }
  });

  it('EC-CUBE の根拠に、meta の要素があったこと自体は残る（値ではなく名前・セレクタ）', async () => {
    const { report } = await inspect(HEAD_ONE, '<p>shop</p>');
    const ec = report.technologies.find((t) => t.technology === 'EC-CUBE');
    expect(ec).toBeDefined();
    expect(JSON.stringify(ec!.evidence)).toMatch(/eccube-csrf-token/);
  });
});
