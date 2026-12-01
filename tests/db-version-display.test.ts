// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * DB の版の表示（指示書 §2 H4・§3.2、§6 T02 の受け入れ 1・2）
 *
 * - 共有の整形関数 formatAdvisoryDbVersion（src/shared/advisory-display.ts。DB を import しない場所に 1 つだけ）
 * - ポップアップ（#advisoryDbBar）・ダッシュボード（#dashAdvisoryDbDate）・CSV・Markdown の 4 つが同じ表示になる
 *   | 入力 | 表示 |
 *   | 8 桁の数字（YYYYMMDD） | YYYY-MM-DD |
 *   | YYYY-MM-DD | そのまま |
 *   | 空・未定義 | 不明 |
 *   | その他の文字列 | そのまま |
 * - ソース（src/。advisory-db.json を除く）と画面の入口（popup.html・dashboard.html）に仮の日付が残らない
 *
 * 日付は直接書かない。8 桁の版は固定 DB（tests/fixtures/advisory-db.fixture.json）の dataVersion から取り、
 * YYYY-MM-DD の形はそこから組み立てる。仮の日付の検査で使う 2 つの文字列は、H4 が「残してはいけない」と
 * 指定した値そのもので、期待値ではない（tests/release-docs.test.ts と同じ扱い）。
 */
import fs from 'node:fs';
import path from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as advisoryDisplay from '../src/shared/advisory-display';
import { exportReportToCsv } from '../src/export/csv';
import { generateMarkdownReport } from '../src/export/markdown';
import type { InspectionReport } from '../src/shared/types';
import { FIXTURE_ADVISORY_DB } from './setup/advisory-db';
import { REPO_ROOT } from './helpers/release-version';

const read = (rel: string): string => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');

/** H4 が名指しした仮の日付（期待値ではなく、残ってはいけない値） */
const PLACEHOLDER_DATE = '2026-10-23';
const PLACEHOLDER_YM = '2026.10';

/** 固定 DB の 8 桁の版と、それを YYYY-MM-DD にしたもの */
const RAW8 = String(FIXTURE_ADVISORY_DB.dataVersion);
const DASHED = `${RAW8.slice(0, 4)}-${RAW8.slice(4, 6)}-${RAW8.slice(6, 8)}`;
const OTHER = 'report-db-version';

/** §3.2 の表（入力の説明 / 入力 / 期待する表示）。undefined はキーごと消す */
const TABLE: Array<[string, string | undefined, string]> = [
  ['8 桁（YYYYMMDD）', RAW8, DASHED],
  ['YYYY-MM-DD', DASHED, DASHED],
  ['空の文字列', '', '不明'],
  ['未定義', undefined, '不明'],
  ['その他の文字列', OTHER, OTHER],
];

function baseReport(): InspectionReport {
  return JSON.parse(read('tests/fixtures/reports/relative-urls-only.json')) as InspectionReport;
}

function reportWithDbVersion(v: string | undefined): InspectionReport {
  const r = baseReport();
  if (v === undefined) {
    delete (r as Partial<InspectionReport>).advisoryDatabaseVersion;
  } else {
    r.advisoryDatabaseVersion = v;
  }
  return r;
}

/** HTML の body を DOM に入れる（<script> は外す。tests/data-sources-display.test.ts と同じ方法） */
function loadBody(htmlFile: string): void {
  const full = read(htmlFile);
  const m = full.match(/<body[^>]*>([\s\S]*)<\/body>/i);
  const body = m ? m[1] : full;
  document.body.innerHTML = body.replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '');
}

async function flush(): Promise<void> {
  for (let i = 0; i < 5; i++) {
    await new Promise((r) => setTimeout(r, 0));
  }
}

// ---------------------------------------------------------------------------
// 前提
// ---------------------------------------------------------------------------
describe('前提: 固定 DB の dataVersion が 8 桁であること（テストの組み立ての前提）', () => {
  it('FIXTURE_ADVISORY_DB.dataVersion が 8 桁の数字', () => {
    expect(RAW8).toMatch(/^\d{8}$/);
  });
});

// ---------------------------------------------------------------------------
// 1. 共有の整形関数
// ---------------------------------------------------------------------------
describe('H4: 共有の整形関数 formatAdvisoryDbVersion（src/shared/advisory-display.ts）', () => {
  const format = (advisoryDisplay as unknown as { formatAdvisoryDbVersion?: (v?: string | null) => string })
    .formatAdvisoryDbVersion;

  it('src/shared/advisory-display.ts から関数として export されている', () => {
    expect(typeof format).toBe('function');
  });

  it.each(TABLE)('%s → §3.2 の表どおり', (_label, input, expected) => {
    expect(format!(input)).toBe(expected);
  });

  it('null（型の外の古いデータ）も「不明」', () => {
    expect(format!(null)).toBe('不明');
  });

  it('陰性: 8 桁でない数字の並び（7 桁・9 桁）は整形せずそのまま', () => {
    expect(format!(RAW8.slice(0, 7))).toBe(RAW8.slice(0, 7));
    expect(format!(`${RAW8}0`)).toBe(`${RAW8}0`);
  });

  it('整形の関数は src/ の中で 1 か所だけに定義され、それが src/shared/ にある（Markdown の自前の定義をやめる）', () => {
    const defs: string[] = [];
    const walk = (dir: string): void => {
      for (const ent of fs.readdirSync(path.join(REPO_ROOT, dir), { withFileTypes: true })) {
        const rel = `${dir}/${ent.name}`;
        if (ent.isDirectory()) walk(rel);
        else if (/\.(ts|mts|js|mjs)$/.test(ent.name)) {
          const src = read(rel);
          if (/function\s+formatAdvisoryDbVersion\b|(?:const|let)\s+formatAdvisoryDbVersion\s*=/.test(src)) defs.push(rel);
        }
      }
    };
    walk('src');
    expect(defs).toEqual(['src/shared/advisory-display.ts']);
  });
});

// ---------------------------------------------------------------------------
// 2. CSV と Markdown
// ---------------------------------------------------------------------------
describe('H4: CSV の「脆弱性DBバージョン」の行', () => {
  const csvDbRow = (csv: string): string =>
    csv.split('\r\n').find((l) => l.startsWith('"脆弱性DBバージョン"')) || '';

  it.each(TABLE)('%s → §3.2 の表どおり', (_label, input, expected) => {
    expect(csvDbRow(exportReportToCsv(reportWithDbVersion(input)))).toBe(`"脆弱性DBバージョン","${expected}"`);
  });

  it('陰性: DB の版が無いとき、仮の版（年.月）を出さない', () => {
    const csv = exportReportToCsv(reportWithDbVersion(undefined));
    expect(csvDbRow(csv)).not.toContain(PLACEHOLDER_YM);
  });
});

describe('H4: Markdown の「オフライン脆弱性DBバージョン」の行（今までどおり）', () => {
  const mdDbRow = (md: string): string => md.split('\n').find((l) => l.startsWith('| オフライン脆弱性DBバージョン |')) || '';

  it.each(TABLE)('%s → §3.2 の表どおり', (_label, input, expected) => {
    expect(mdDbRow(generateMarkdownReport(reportWithDbVersion(input)))).toBe(`| オフライン脆弱性DBバージョン | ${expected} |`);
  });
});

// ---------------------------------------------------------------------------
// 3. ポップアップ（#advisoryDbBar）
// ---------------------------------------------------------------------------
describe('H4: ポップアップの下の「脆弱性DB更新日」', () => {
  beforeEach(() => {
    loadBody('popup.html');
  });

  afterEach(() => {
    delete (globalThis as any).chrome;
    vi.resetModules();
  });

  async function renderPopup(report: InspectionReport): Promise<string> {
    (globalThis as any).chrome = {
      runtime: {
        getManifest: () => ({ version: '0.0.1' }),
        getURL: (p: string) => `chrome-extension://abcdefghijklmnop/${p}`,
        sendMessage: vi.fn().mockImplementation((msg: { type: string }) =>
          Promise.resolve(msg.type === 'INSPECT_CURRENT_TAB' ? { success: true, report } : { success: true })
        ),
      },
      tabs: { create: vi.fn() },
    };
    vi.resetModules();
    await import('../src/popup/popup');
    document.dispatchEvent(new Event('DOMContentLoaded'));
    await flush();
    // 前提: 調査の結果が描画されたこと（エラーの表示ではない）
    expect(document.getElementById('siteHostname')?.textContent).toBe(report.hostname);
    return document.getElementById('advisoryDbBar')?.textContent ?? '';
  }

  it.each(TABLE)('%s → §3.2 の表どおり', async (_label, input, expected) => {
    const text = await renderPopup(reportWithDbVersion(input));
    expect(text).toContain('脆弱性DB更新日');
    expect(text.endsWith(`: ${expected}`)).toBe(true);
  });

  it('陰性: DB の版が無いとき、仮の日付を出さない', async () => {
    const text = await renderPopup(reportWithDbVersion(undefined));
    expect(text).not.toContain(PLACEHOLDER_DATE);
  });

  it('幅 450px: 表示は 1 行の短い文字列のまま（「不明」は日付より短い）', async () => {
    const text = await renderPopup(reportWithDbVersion(undefined));
    expect(text).not.toMatch(/\n/);
    expect(text.length).toBeLessThanOrEqual(`🛡️ 脆弱性DB更新日: ${DASHED}`.length);
  });
});

// ---------------------------------------------------------------------------
// 4. ダッシュボード（#dashAdvisoryDbDate）
// ---------------------------------------------------------------------------
describe('H4: ダッシュボードの「脆弱性DB」', () => {
  beforeEach(() => {
    loadBody('dashboard.html');
    window.location.hash = '';
  });

  afterEach(() => {
    delete (globalThis as any).chrome;
    vi.resetModules();
  });

  async function renderDashboard(report: InspectionReport): Promise<string> {
    (globalThis as any).chrome = {
      runtime: {
        getManifest: () => ({ version: '0.0.1' }),
        sendMessage: vi.fn().mockImplementation((msg: { type: string }) =>
          Promise.resolve(msg.type === 'GET_ALL_REPORTS' ? { success: true, reports: [report] } : { success: true })
        ),
      },
    };
    vi.resetModules();
    const mod = await import('../src/dashboard/dashboard');
    await mod.initDashboard();
    // 前提: レポートが描画されたこと
    expect(document.getElementById('currentHostname')?.textContent).toBe(report.hostname);
    return document.getElementById('dashAdvisoryDbDate')?.textContent ?? '';
  }

  it.each(TABLE)('%s → §3.2 の表どおり', async (_label, input, expected) => {
    const text = await renderDashboard(reportWithDbVersion(input));
    expect(text).toContain('脆弱性DB');
    expect(text.endsWith(`: ${expected}`)).toBe(true);
  });

  it('陰性: DB の版が無いとき、仮の日付を出さない', async () => {
    const text = await renderDashboard(reportWithDbVersion(undefined));
    expect(text).not.toContain(PLACEHOLDER_DATE);
  });
});

// ---------------------------------------------------------------------------
// 5. 仮の日付がソースに残らない（受け入れ 2。総合チェック C32 と同じ観点）
// ---------------------------------------------------------------------------
describe('H4: 仮の日付がソースと画面の入口に残らない', () => {
  // 同梱 DB（データ。published の日付などを含む）は対象外。ファイル名は組み立てる（test-hygiene の検査と同じ書き方）
  const BUNDLED_DB_FILE = ['advisory-db', 'json'].join('.');

  function listSrcFiles(dir: string, out: string[] = []): string[] {
    for (const ent of fs.readdirSync(path.join(REPO_ROOT, dir), { withFileTypes: true })) {
      const rel = `${dir}/${ent.name}`;
      if (ent.isDirectory()) listSrcFiles(rel, out);
      else if (ent.name !== BUNDLED_DB_FILE) out.push(rel);
    }
    return out;
  }

  it('src/ の全ファイル（拡張子を決めつけない。同梱 DB を除く）に、引用符で囲んだ仮の日付・仮の版が無い', () => {
    const files = listSrcFiles('src');
    // 前提: 走査の対象に ts 以外も含まれていること（拡張子を絞りすぎない）
    expect(files.some((f) => f.endsWith('.ts'))).toBe(true);
    expect(files.some((f) => !f.endsWith('.ts'))).toBe(true);
    const quoted = new RegExp(
      `['"\`](?:${PLACEHOLDER_DATE.replace(/[.]/g, '\\.')}|${PLACEHOLDER_YM.replace(/[.]/g, '\\.')})['"\`]`
    );
    const hits: string[] = [];
    for (const f of files) {
      read(f)
        .split('\n')
        .forEach((line, i) => {
          if (quoted.test(line)) hits.push(`${f}:${i + 1}`);
        });
    }
    expect(hits).toEqual([]);
  });

  it('popup.html・dashboard.html の DB の版の初期表示に、仮の日付が無い（調査の失敗時・履歴が空のときにそのまま残るため）', () => {
    for (const f of ['popup.html', 'dashboard.html']) {
      expect(read(f), f).not.toContain(PLACEHOLDER_DATE);
    }
  });

  it('陰性（検査が機能すること）: 引用符で囲んだ仮の日付を含む行は検出される', () => {
    const quoted = /['"`](?:2026-10-23|2026\.10)['"`]/;
    expect(quoted.test(`const v = x || '${PLACEHOLDER_DATE}';`)).toBe(true);
    expect(quoted.test(`const v = x || "${PLACEHOLDER_YM}";`)).toBe(true);
    expect(quoted.test(`const v = x || '不明';`)).toBe(false);
  });
});
