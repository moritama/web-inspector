/**
 * Web Technology & Security Inspector
 * 根拠の URL の %20 の修正（指示書 H10・§6 T05）の受け入れテスト
 * (tests/evidence-url-version-suffix.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.7/design/T05.md
 *
 * 根拠（evidence）の value は「URL (v版)」の形になることがある（engine の script / link の根拠）。
 * 履歴の保存と JSON・CSV の書き出しの前に通る sanitizeReportUrls は、文字列が URL で始まると全体を URL として解釈するため、
 * - 「https://a.example.test/x.js (v7.1.5)」→「https://a.example.test/x.js%20(v7.1.5)」（空白が %20 になる）
 * - 「https://a.example.test/x.js?token=1 (v7.1.5)」→「https://a.example.test/x.js」（版の注記まで消える）
 * になっていた。直した後は、URL の部分だけからクエリとフラグメントを除き、後ろの注記（空白の後）はそのまま残す。
 *
 * - 陽性: 「URL (v版)」の空白と版の注記が残る（クエリ・フラグメント・両方・クエリなし）
 * - 陰性: クエリとフラグメントの中身（トークン）は今までどおり残らない。資格情報（user:pass@）も残らない
 * - 正しくエンコードされた URL の %20（パスの中）はそのまま
 * - 候補が複数: 1 つの文字列に URL が 2 つ、同じ技術に版の違う根拠が 2 つ、版が同じでクエリだけ違う根拠が 2 つ
 * - 保存済みの履歴は書き換えない（読むだけでは storage に書かない。新しく保存しても、前からある履歴の中身は変わらない）
 */

import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  enforceReportStorageLimits,
  getAllHistoryReports,
  sanitizeReportUrls,
  saveReportToHistory,
  STORAGE_KEY_HISTORY,
} from '../src/storage/history';
import { exportReportToCsv } from '../src/export/csv';
import { exportReportToJson } from '../src/export/json';
import type { DetectedTechnology, Evidence, InspectionReport, SecurityCheckResult } from '../src/shared/types';

// ---------------------------------------------------------------------------
// 合成のレポート（ホストは *.example.test）
// ---------------------------------------------------------------------------

const PAGE_URL = 'https://a.example.test/';

function ev(value: string, extra: Partial<Evidence> = {}): Evidence {
  return {
    type: 'script-url',
    name: 'script[src]',
    value,
    source: 'https://a.example.test/x.js',
    ...extra,
  };
}

function tech(evidence: Evidence[], extra: Partial<DetectedTechnology> = {}): DetectedTechnology {
  return {
    technology: 'jQuery',
    category: 'javascript-library',
    version: '7.1.5', // hygiene の対象外（技術の版の合成値。拡張機能の版ではない）
    confidence: 95,
    evidence,
    ...extra,
  } as DetectedTechnology;
}

function buildReport(technologies: DetectedTechnology[], securityChecks: SecurityCheckResult[] = [], id = 'r-t05-h10'): InspectionReport {
  return {
    id,
    url: PAGE_URL,
    hostname: 'a.example.test',
    inspectedAt: '2000-01-01T00:00:00.000Z',
    extensionVersion: '0.0.0-test',
    rulesVersion: 'test',
    summary: {
      totalTechnologies: technologies.length,
      requiresAttentionCount: 0,
      securityFindings: { high: 0, medium: 0, low: 0, info: 0, unknown: 0 },
      librarySecurity: { eolCount: 0, vulnerableLibraryCount: 0, mismatchCount: 0 },
      isHttps: true,
      mixedContentCount: 0,
    },
    technologies,
    securityChecks,
    cookies: [],
    mixedContent: [],
  } as InspectionReport;
}

/** sanitizeReportUrls を通した後の、最初の技術の根拠の value の一覧 */
function sanitizedValues(values: string[]): string[] {
  const out = sanitizeReportUrls(buildReport([tech(values.map((v) => ev(v)))]));
  return out.technologies[0].evidence.map((e) => e.value);
}

function sanitizedValue(value: string): string {
  const vals = sanitizedValues([value]);
  expect(vals).toHaveLength(1);
  return vals[0];
}

// ---------------------------------------------------------------------------
// 1. 受け入れ条件の例（指示書 §6 T05 の 1 行目）
// ---------------------------------------------------------------------------

describe('T05 H10: 「URL (v版)」の根拠で、版の注記が残り、空白が %20 にならない（陽性）', () => {
  it('指示書の例: https://a.example.test/x.js?token=1 (v7.1.5) → https://a.example.test/x.js (v7.1.5)', () => {
    expect(sanitizedValue('https://a.example.test/x.js?token=1 (v7.1.5)')).toBe('https://a.example.test/x.js (v7.1.5)');
  });

  it('クエリの無い「URL (v版)」はそのまま（%20 にならない）', () => {
    expect(sanitizedValue('https://a.example.test/x.js (v7.1.5)')).toBe('https://a.example.test/x.js (v7.1.5)');
  });

  it('フラグメントだけ: https://a.example.test/x.js#frag (v7.1.5) → https://a.example.test/x.js (v7.1.5)', () => {
    expect(sanitizedValue('https://a.example.test/x.js#frag (v7.1.5)')).toBe('https://a.example.test/x.js (v7.1.5)');
  });

  it('クエリとフラグメントの両方: https://a.example.test/x.js?a=1&b=2#frag (v7.1.5) → https://a.example.test/x.js (v7.1.5)', () => {
    expect(sanitizedValue('https://a.example.test/x.js?a=1&b=2#frag (v7.1.5)')).toBe('https://a.example.test/x.js (v7.1.5)');
  });

  it('link の根拠（css-url）でも同じ', () => {
    const out = sanitizeReportUrls(
      buildReport([tech([ev('https://a.example.test/css/x.min.css?ver=9 (v7.1.5)', { type: 'css-url', name: 'link[rel="stylesheet"]' })])])
    );
    expect(out.technologies[0].evidence[0].value).toBe('https://a.example.test/css/x.min.css (v7.1.5)');
  });

  it('根拠の detail と source、インスタンスの根拠でも同じ', () => {
    const report = buildReport([
      tech([ev('jquery', { detail: 'https://a.example.test/x.js?token=1 (v7.1.5)', source: 'https://a.example.test/x.js?token=1 (v7.1.5)' })], {
        instances: [
          {
            version: '7.1.5',
            evidence: [ev('https://a.example.test/x.js?token=1 (v7.1.5)')],
          },
        ],
      } as unknown as Partial<DetectedTechnology>),
    ]);
    const out = sanitizeReportUrls(report);
    const e = out.technologies[0].evidence[0];
    expect(e.detail).toBe('https://a.example.test/x.js (v7.1.5)');
    expect(e.source).toBe('https://a.example.test/x.js (v7.1.5)');
    expect(out.technologies[0].instances![0].evidence[0].value).toBe('https://a.example.test/x.js (v7.1.5)');
  });

  it('URL の後ろが版以外の注記でも、空白の後ろはそのまま残る', () => {
    expect(sanitizedValue('https://a.example.test/x.js?token=1 （読み込み元）')).toBe('https://a.example.test/x.js （読み込み元）');
  });

  it('URL だけ（注記なし）は今までどおり', () => {
    expect(sanitizedValue('https://a.example.test/x.js?token=1#f')).toBe('https://a.example.test/x.js');
    expect(sanitizedValue('https://a.example.test/x.js')).toBe('https://a.example.test/x.js');
  });

  it('正しくエンコードされた URL の %20（パスの中）は残す（デコードしない）', () => {
    expect(sanitizedValue('https://a.example.test/my%20lib/x.js?token=1 (v7.1.5)')).toBe('https://a.example.test/my%20lib/x.js (v7.1.5)');
    expect(sanitizedValue('https://a.example.test/my%20lib/x.js?token=1')).toBe('https://a.example.test/my%20lib/x.js');
  });

  it('enforceReportStorageLimits（保存の前の処理）を通しても同じ', () => {
    const out = enforceReportStorageLimits(buildReport([tech([ev('https://a.example.test/x.js?token=1 (v7.1.5)')])]));
    expect(out.technologies[0].evidence[0].value).toBe('https://a.example.test/x.js (v7.1.5)');
  });
});

// ---------------------------------------------------------------------------
// 2. 陰性: クエリ・フラグメント・資格情報は今までどおり消える
// ---------------------------------------------------------------------------

describe('T05 H10: クエリとフラグメントは今までどおり消え、トークンが残らない（陰性）', () => {
  const SECRET = 'T05SECRETTOKEN0123456789';
  const inputs = [
    `https://a.example.test/x.js?token=${SECRET} (v7.1.5)`,
    `https://a.example.test/x.js#${SECRET} (v7.1.5)`,
    `https://a.example.test/x.js?a=1&token=${SECRET}#${SECRET} (v7.1.5)`,
    `https://a.example.test/x.js?token=${SECRET}+${SECRET} (v7.1.5)`,
    `https://a.example.test/x.js?token=${SECRET}`,
    `https://user:${SECRET}@a.example.test/x.js?t=1 (v7.1.5)`,
  ];

  it.each(inputs)('%s: トークンも「?」「#」も残らない', (input) => {
    const v = sanitizedValue(input);
    expect(v).not.toContain(SECRET);
    expect(v).not.toContain('?');
    expect(v).not.toContain('#');
    expect(v).not.toContain('token=');
    expect(v.startsWith('https://a.example.test/x.js')).toBe(true);
  });

  it('セキュリティチェックの observed・description・scope でも、トークンが残らず、注記は残る', () => {
    const check = {
      checkId: 'SEC-TEST-T05',
      category: 'headers',
      name: 'テスト',
      status: 'warning',
      severity: 'low',
      observed: `https://a.example.test/x.js?token=${SECRET} (v7.1.5)`,
      description: `読み込み元 https://a.example.test/x.js?token=${SECRET} を確認`,
      recommendation: '',
      referenceUrls: [],
      scope: `https://a.example.test/x.js?token=${SECRET}`,
    } as unknown as SecurityCheckResult;
    const out = sanitizeReportUrls(buildReport([], [check]));
    const c = out.securityChecks[0];
    expect(JSON.stringify(c)).not.toContain(SECRET);
    expect(c.observed).toBe('https://a.example.test/x.js (v7.1.5)');
    expect(c.description).toBe('読み込み元 https://a.example.test/x.js を確認');
  });

  it('JSON・CSV の書き出しにも、トークンと %20(v が出ず、「URL (v版)」が出る', () => {
    const report = buildReport([tech([ev(`https://a.example.test/x.js?token=${SECRET} (v7.1.5)`)])]);
    for (const out of [exportReportToJson(report), exportReportToCsv(report)]) {
      expect(out).not.toContain(SECRET);
      expect(out).not.toContain('%20(v');
      expect(out).toContain('https://a.example.test/x.js (v7.1.5)');
    }
  });
});

// ---------------------------------------------------------------------------
// 3. 候補が複数
// ---------------------------------------------------------------------------

describe('T05 H10: 候補が複数のとき', () => {
  it('1 つの文字列に URL が 2 つ: どちらのクエリも消え、注記は残る', () => {
    const v = sanitizedValue('https://a.example.test/a.js?t=AAA と https://b.example.test/b.js?t=BBB (v7.1.5)');
    expect(v).toBe('https://a.example.test/a.js と https://b.example.test/b.js (v7.1.5)');
  });

  it('同じ URL で版の違う根拠が 2 つ: 2 つとも版の注記つきで残る（1 つにまとまらない）', () => {
    const vals = sanitizedValues([
      'https://a.example.test/x.js?token=1 (v7.1.5)',
      'https://a.example.test/x.js?token=2 (v7.2.0)',
    ]);
    expect(vals).toHaveLength(2);
    expect(vals).toContain('https://a.example.test/x.js (v7.1.5)');
    expect(vals).toContain('https://a.example.test/x.js (v7.2.0)');
  });

  it('版が同じでクエリだけ違う根拠が 2 つ: 今までどおり 1 つにまとまり、版の注記は残る', () => {
    const vals = sanitizedValues([
      'https://a.example.test/x.js?token=1 (v7.1.5)',
      'https://a.example.test/x.js?token=2 (v7.1.5)',
    ]);
    expect(vals).toEqual(['https://a.example.test/x.js (v7.1.5)']);
  });

  it('別の URL の根拠が並んでも、それぞれ「URL (v版)」になる', () => {
    const vals = sanitizedValues([
      'https://a.example.test/x.js?token=1 (v7.1.5)',
      'https://a.example.test/css/x.css#f (v7.1.5)',
      'https://a.example.test/y.js',
    ]);
    expect(vals).toHaveLength(3);
    expect(vals).toContain('https://a.example.test/x.js (v7.1.5)');
    expect(vals).toContain('https://a.example.test/css/x.css (v7.1.5)');
    expect(vals).toContain('https://a.example.test/y.js');
    for (const v of vals) expect(v).not.toContain('%20');
  });
});

// ---------------------------------------------------------------------------
// 4. 保存済みの履歴は書き換えない（H10）
// ---------------------------------------------------------------------------

describe('T05 H10: 保存済みの履歴は書き換えない', () => {
  let store: Record<string, unknown>;
  let setSpy: ReturnType<typeof vi.fn<[Record<string, unknown>], Promise<void>>>;
  const originalChrome = (globalThis as { chrome?: unknown }).chrome;

  /** 前の版で保存された履歴（%20 の入った根拠をそのまま持つ） */
  const OLD_VALUE = 'https://a.example.test/x.js%20(v7.1.5)';
  const oldReport = (): InspectionReport => buildReport([tech([ev(OLD_VALUE)])], [], 'r-old');

  beforeEach(() => {
    store = { [STORAGE_KEY_HISTORY]: [oldReport()] };
    setSpy = vi.fn(async (items: Record<string, unknown>) => {
      Object.assign(store, items);
    });
    (globalThis as { chrome?: unknown }).chrome = {
      storage: {
        local: {
          get: vi.fn(async (key: string) => ({ [key]: store[key] })),
          set: setSpy,
          remove: vi.fn(async (key: string) => {
            delete store[key];
          }),
        },
      },
    };
  });

  afterEach(() => {
    (globalThis as { chrome?: unknown }).chrome = originalChrome;
  });

  it('履歴を読むだけでは storage に書かない', async () => {
    const reports = await getAllHistoryReports();
    expect(reports).toHaveLength(1);
    expect(setSpy).not.toHaveBeenCalled();
    expect(store[STORAGE_KEY_HISTORY]).toEqual([oldReport()]);
  });

  it('新しいレポートを保存しても、前からある履歴の根拠は前のまま（%20 を直さない）', async () => {
    await saveReportToHistory(buildReport([tech([ev('https://a.example.test/x.js?token=1 (v7.1.5)')])], [], 'r-new'));
    const saved = store[STORAGE_KEY_HISTORY] as InspectionReport[];
    expect(saved).toHaveLength(2);
    const newer = saved.find((r) => r.id === 'r-new')!;
    const older = saved.find((r) => r.id === 'r-old')!;
    expect(newer.technologies[0].evidence[0].value).toBe('https://a.example.test/x.js (v7.1.5)');
    expect(older.technologies[0].evidence[0].value).toBe(OLD_VALUE);
  });
});
