/**
 * Web Technology & Security Inspector
 * 古い形式の履歴レポートの技術の脆弱性の欄（指示書 §2 H5・§3.3、§6 T02 の受け入れ 3）
 *
 * §3.3 の表:
 *   | advisories が 1 件以上 | 今までどおり「既知脆弱性あり (N件)」 |
 *   | productAdvisoryCount が 0、advisoryMatchStatus が No Data、offlineMatchStatus が Not Covered のどれか | 今までどおり「この技術の脆弱性は収録していません」 |
 *   | 照合の情報（productAdvisoryCount・advisoryMatchStatus・offlineMatchStatus・advisories）がどれも無い | 「この履歴には脆弱性の照合結果がありません（古い形式のレポート）」 |
 *   | ディストリ版（distroHint など） | 今までどおり Needs Review |
 *
 * 確かめる場所: 共有の関数 resolveTechAdvisoryDisplayInfo、ポップアップ（renderTechModalHtml）、
 * ダッシュボード（renderLibrarySecurityTableHtml・renderFullTechnologiesHtml）、CSV、Markdown。
 * 文言は指示書が指定した 2 つ（新しい文面・「収録していません」）だけを一字一句で確かめる。
 * 古い形式の技術について、照合していないのに「該当なし」「現状維持」と言い切らないことも確かめる（K3: 断定しない）。
 */
import { describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { resolveTechAdvisoryDisplayInfo } from '../src/shared/advisory-display';
import { renderTechModalHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml, renderLibrarySecurityTableHtml } from '../src/dashboard/render';
import { exportReportToCsv } from '../src/export/csv';
import { generateMarkdownReport } from '../src/export/markdown';
import { executeInspection } from '../src/background/service-worker';
import type { DetectedTechnology, InspectionReport } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

/** §3.3 が指定した文面 */
const LEGACY_TEXT = 'この履歴には脆弱性の照合結果がありません（古い形式のレポート）';
const ZERO_TEXT = 'この技術の脆弱性は収録していません';

/** 照合の情報を 1 つも持たない、古い形式の技術 */
function legacyTech(overrides: Partial<DetectedTechnology> = {}): DetectedTechnology {
  return {
    technology: 'Nginx',
    category: 'web-server',
    detected: true,
    version: '1.24.0',
    confidence: 100,
    confidenceLevel: 'high',
    evidence: [],
    detectionMethod: 'direct',
    ...overrides,
  } as DetectedTechnology;
}

function baseReport(technologies: DetectedTechnology[]): InspectionReport {
  const r = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', 'relative-urls-only.json'), 'utf-8')
  ) as InspectionReport;
  return { ...r, technologies };
}

/** CSV の技術の行（技術名で始まる行） */
function csvRow(csv: string, techName: string, nth = 0): string {
  return csv.split('\r\n').filter((l) => l.startsWith(`"${techName}",`))[nth] || '';
}

/** Markdown の脆弱性の表（見出しの行「| 対象技術 | バージョン | ディストリ版 |…」から空行まで）の技術の行 */
function mdRow(md: string, techName: string, nth = 0): string {
  const start = md.indexOf('| 対象技術 | バージョン | ディストリ版 |');
  if (start < 0) return '';
  const end = md.indexOf('\n\n', start);
  const table = md.slice(start, end < 0 ? undefined : end);
  return table.split('\n').filter((l) => l.startsWith(`| **${techName}** |`))[nth] || '';
}

// ---------------------------------------------------------------------------
// 1. 共有の関数
// ---------------------------------------------------------------------------
describe('H5: resolveTechAdvisoryDisplayInfo（共有の関数）', () => {
  it('照合の情報がどれも無い技術: statusLabel が新しい文面、isLegacyFormat が true、isZeroCoverage は false', () => {
    const info = resolveTechAdvisoryDisplayInfo(legacyTech());
    expect(info.statusLabel).toBe(LEGACY_TEXT);
    expect((info as { isLegacyFormat?: boolean }).isLegacyFormat).toBe(true);
    expect(info.isZeroCoverage).toBe(false);
  });

  it('照合の情報がどれも無く、バージョンも不明な技術も新しい文面', () => {
    expect(resolveTechAdvisoryDisplayInfo(legacyTech({ version: null })).statusLabel).toBe(LEGACY_TEXT);
  });

  it.each([
    ['productAdvisoryCount が 0', { productAdvisoryCount: 0 }],
    ['advisoryMatchStatus が No Data', { advisoryMatchStatus: 'No Data' }],
    ['offlineMatchStatus が Not Covered', { offlineMatchStatus: 'Not Covered' }],
  ] as Array<[string, Partial<DetectedTechnology>]>)('陰性: %s の技術は今までどおり「収録していません」で、isLegacyFormat は false', (_label, extra) => {
    const info = resolveTechAdvisoryDisplayInfo(legacyTech(extra));
    expect(info.statusLabel).toBe(ZERO_TEXT);
    expect((info as { isLegacyFormat?: boolean }).isLegacyFormat).toBe(false);
  });

  // v1.8.5 T04（H8・§5.1）で期待値を変えた: v1.6.x の engine は件数を付けずに advisories（空の配列を含む）を付けていたため、
  // 空の配列は「今の形式で照合した」ことの手がかりにならない。件数も状態も無く advisories: [] だけの技術は古い形式とする
  it('advisories が空の配列だけ（件数も照合の状態も無い）の技術は古い形式の文面にする', () => {
    const info = resolveTechAdvisoryDisplayInfo(legacyTech({ advisories: [] }));
    expect(info.statusLabel).toBe(LEGACY_TEXT);
    expect((info as { isLegacyFormat?: boolean }).isLegacyFormat).toBe(true);
  });

  it('陰性: advisories が 1 件以上なら今までどおり「既知脆弱性あり (N件)」', () => {
    const info = resolveTechAdvisoryDisplayInfo(
      legacyTech({
        advisories: [
          { id: 'CVE-0000-0001', title: 't', summary: 's', severity: 'high', affectedRange: '<9', fixedVersion: '9', referenceUrls: [] },
        ] as unknown as DetectedTechnology['advisories'],
      })
    );
    expect(info.statusLabel).toBe('既知脆弱性あり (1件)');
  });

  it('陰性: ディストリ版（distroHint あり）は照合の情報が無くても今までどおり Needs Review', () => {
    const info = resolveTechAdvisoryDisplayInfo(legacyTech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu' }));
    expect(info.statusLabel).toContain('Needs Review');
    expect(info.statusLabel).not.toBe(LEGACY_TEXT);
  });
});

// ---------------------------------------------------------------------------
// 2. ポップアップ・ダッシュボード
// ---------------------------------------------------------------------------
describe('H5: ポップアップの技術の詳細（renderTechModalHtml）', () => {
  it('照合の情報が無い技術: 新しい文面が出て、「収録していません」「該当なし」「No Match」は出ない', () => {
    const html = renderTechModalHtml(legacyTech());
    expect(html).toContain(LEGACY_TEXT);
    expect(html).not.toContain(ZERO_TEXT);
    expect(html).not.toContain('該当なし');
    // 見出しのステータスの初期値（No Match）が残らない（照合していないのに一致なしと言い切らない）
    expect(html).not.toContain('No Match');
  });

  it('陰性: 照合の情報があって 0 件の技術は今までどおり「収録していません」で、新しい文面は出ない', () => {
    const html = renderTechModalHtml(legacyTech({ productAdvisoryCount: 0, advisoryMatchStatus: 'No Data', offlineMatchStatus: 'Not Covered', advisories: [] }));
    expect(html).toContain(ZERO_TEXT);
    expect(html).not.toContain(LEGACY_TEXT);
  });

  it('幅 450px: 新しい文面は折り返せる要素の中にある（white-space:nowrap・固定幅を付けない）', () => {
    const html = renderTechModalHtml(legacyTech());
    const idx = html.indexOf(LEGACY_TEXT);
    expect(idx).toBeGreaterThan(-1);
    const openTagStart = html.lastIndexOf('<', idx);
    const openTag = html.slice(openTagStart, html.indexOf('>', openTagStart) + 1);
    expect(openTag).not.toMatch(/white-space\s*:\s*nowrap/i);
    expect(openTag).not.toMatch(/(?:^|[;"\s])width\s*:\s*\d/i);
  });
});

describe('H5: ダッシュボード（ライブラリの表・技術の一覧）', () => {
  it('照合の情報が無い技術: ライブラリの表と技術の一覧の両方に新しい文面が出て、「収録していません」「該当なし」は出ない', () => {
    for (const html of [renderLibrarySecurityTableHtml([legacyTech()]), renderFullTechnologiesHtml([legacyTech()])]) {
      expect(html).toContain(LEGACY_TEXT);
      expect(html).not.toContain(ZERO_TEXT);
      expect(html).not.toContain('該当なし');
    }
  });

  it('照合の情報が無い技術: ライブラリの表の「推奨対応」の列に「現状維持」を出さない', () => {
    const html = renderLibrarySecurityTableHtml([legacyTech()]);
    expect(html).toContain(LEGACY_TEXT);
    expect(html).not.toContain('現状維持');
  });

  it('陰性: 照合の情報があって 0 件の技術は、両方で今までどおり「収録していません」', () => {
    const t = legacyTech({ productAdvisoryCount: 0, advisoryMatchStatus: 'No Data', offlineMatchStatus: 'Not Covered', advisories: [] });
    for (const html of [renderLibrarySecurityTableHtml([t]), renderFullTechnologiesHtml([t])]) {
      expect(html).toContain(ZERO_TEXT);
      expect(html).not.toContain(LEGACY_TEXT);
    }
  });

  it('陰性: 照合の情報が無いディストリ版は今までどおり Needs Review で、新しい文面は出ない', () => {
    const t = legacyTech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu' });
    const html = renderLibrarySecurityTableHtml([t]);
    expect(html).toContain('Needs Review');
    expect(html).not.toContain(LEGACY_TEXT);
  });
});

// ---------------------------------------------------------------------------
// 3. CSV・Markdown
// ---------------------------------------------------------------------------
describe('H5: CSV', () => {
  it('照合の情報が無い技術の行に新しい文面が出て、「収録していません」「該当なし」「現状維持」は出ない', () => {
    const row = csvRow(exportReportToCsv(baseReport([legacyTech()])), 'Nginx');
    expect(row).toContain(LEGACY_TEXT);
    expect(row).not.toContain(ZERO_TEXT);
    expect(row).not.toContain('該当なし');
    expect(row).not.toContain('現状維持');
  });

  it('陰性: 照合の情報があって 0 件の技術の行は今までどおり「収録していません」', () => {
    const t = legacyTech({ productAdvisoryCount: 0, advisoryMatchStatus: 'No Data', offlineMatchStatus: 'Not Covered', advisories: [] });
    const row = csvRow(exportReportToCsv(baseReport([t])), 'Nginx');
    expect(row).toContain(ZERO_TEXT);
    expect(row).not.toContain(LEGACY_TEXT);
  });
});

describe('H5: Markdown（脆弱性の表）', () => {
  it('照合の情報が無い技術の行の照合ステータスが新しい文面で、「収録していません」「収録対象外」「該当なし」「現状維持」は出ない', () => {
    const row = mdRow(generateMarkdownReport(baseReport([legacyTech()])), 'Nginx');
    expect(row).toContain(LEGACY_TEXT);
    expect(row).not.toContain(ZERO_TEXT);
    expect(row).not.toContain('収録対象外');
    expect(row).not.toContain('該当なし');
    expect(row).not.toContain('現状維持');
  });

  it('陰性: 照合の情報があって 0 件の技術の行は今までどおり「収録していません」', () => {
    const t = legacyTech({ productAdvisoryCount: 0, advisoryMatchStatus: 'No Data', offlineMatchStatus: 'Not Covered', advisories: [] });
    const row = mdRow(generateMarkdownReport(baseReport([t])), 'Nginx');
    expect(row).toContain(ZERO_TEXT);
    expect(row).not.toContain(LEGACY_TEXT);
  });
});

// ---------------------------------------------------------------------------
// 4. 候補が複数（古い形式と新しい形式が混ざったレポート）
// ---------------------------------------------------------------------------
describe('H5: 複数の技術が混ざったレポート（古い形式 2 件・0 件 1 件・ディストリ版 1 件）', () => {
  const techs: DetectedTechnology[] = [
    legacyTech({ technology: 'Nginx' }),
    legacyTech({ technology: 'jQuery', category: 'js-css-library', version: null }),
    legacyTech({ technology: 'Tailwind CSS', category: 'js-framework', productAdvisoryCount: 0, advisoryMatchStatus: 'No Data', offlineMatchStatus: 'Not Covered', advisories: [] }),
    legacyTech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu' }),
  ];
  const report = baseReport(techs);

  it('CSV: 技術ごとに正しい文面（古い形式 2 件だけが新しい文面）', () => {
    const csv = exportReportToCsv(report);
    expect(csvRow(csv, 'Nginx')).toContain(LEGACY_TEXT);
    expect(csvRow(csv, 'jQuery')).toContain(LEGACY_TEXT);
    expect(csvRow(csv, 'Tailwind CSS')).toContain(ZERO_TEXT);
    expect(csvRow(csv, 'Tailwind CSS')).not.toContain(LEGACY_TEXT);
    expect(csvRow(csv, 'Apache')).toContain('Needs Review');
    expect(csvRow(csv, 'Apache')).not.toContain(LEGACY_TEXT);
  });

  it('Markdown: 技術ごとに正しい文面', () => {
    const md = generateMarkdownReport(report);
    expect(mdRow(md, 'Nginx')).toContain(LEGACY_TEXT);
    expect(mdRow(md, 'jQuery')).toContain(LEGACY_TEXT);
    expect(mdRow(md, 'Tailwind CSS')).toContain(ZERO_TEXT);
    expect(mdRow(md, 'Apache')).not.toContain(LEGACY_TEXT);
  });

  it('ダッシュボードのライブラリの表: 新しい文面が古い形式の 2 件分だけ出る', () => {
    const html = renderLibrarySecurityTableHtml(techs);
    expect(html.split(LEGACY_TEXT).length - 1).toBe(2);
    expect(html).toContain(ZERO_TEXT);
  });
});

// ---------------------------------------------------------------------------
// 5. 陰性: 今の調査で作るレポートには、古い形式の文面が出ない
// ---------------------------------------------------------------------------
describe('陰性: 今の調査（executeInspection）で作るレポートの技術は照合の情報を持ち、古い形式の文面にならない', () => {
  it('検出したすべての技術で isLegacyFormat が false', async () => {
    const url = 'https://legacy-guard.example.test/';
    const report = await executeInspection({
      tab: { id: 41, url },
      fetchDomSignals: vi.fn().mockResolvedValue({
        url,
        title: 'guard',
        metaTags: [{ name: 'generator', content: 'WordPress 6.4.2' }],
        scriptUrls: ['https://legacy-guard.example.test/js/jquery-1.12.4.min.js'],
        linkUrls: [],
        domMarkers: [],
        htmlSnippets: [],
        mixedContent: [],
        cookiesFromDocument: [],
        cssAssets: [],
      }),
      fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
      getCachedHeaders: vi.fn().mockResolvedValue({
        url,
        headers: { server: ['nginx/1.24.0'], 'x-powered-by': ['PHP/8.1.2'] },
        observed: true,
      }),
      getInspectedCookies: vi.fn().mockResolvedValue([]),
      getAllFindingExceptions: vi.fn().mockResolvedValue([]),
      saveReport: vi.fn().mockResolvedValue(undefined),
      updateBadge: vi.fn(),
      hasWebRequestPermission: true,
    });
    // 前提: 複数の技術が検出されていること
    expect(report.technologies.length).toBeGreaterThanOrEqual(2);
    for (const t of report.technologies) {
      expect(resolveTechAdvisoryDisplayInfo(t).statusLabel, t.technology).not.toBe(LEGACY_TEXT);
    }
    expect(exportReportToCsv(report)).not.toContain(LEGACY_TEXT);
    expect(generateMarkdownReport(report)).not.toContain(LEGACY_TEXT);
  });
});
