/**
 * Web Technology & Security Inspector
 * 古い形式の履歴の判定を広げる（指示書 §2 H8・H9、§5.1、§6 T04）
 *
 * §5.1 の表:
 *   | advisories が 1 件以上 | 今までどおり「既知脆弱性あり (N件)」 | JSON の productAdvisoryCount は今まで |
 *   | ディストリ版（distroHint など） | 今までどおり Needs Review | 今まで |
 *   | 件数が無く、advisoryMatchStatus が No Data か offlineMatchStatus が Not Covered | 「この技術の脆弱性は収録していません」 | 今まで（0） |
 *   | 件数が無く、状態が上以外（Not Affected・Needs Review・Unknown Version など）だけがある | 古い形式の文面（H8） | null |
 *   | 照合の情報がどれも無い | 古い形式の文面（v1.8.4） | null |
 *   | 件数が 0（数値） | 「収録していません」 | 0 |
 *
 * 設計の判断（設計メモ T04「仕様の解釈」）: 件数が無く advisories: [] だけがある技術も古い形式とする。
 * v1.6.x の engine は件数を付けず、advisories（空の配列を含む）と照合の状態を付けていたため、
 * 空の配列は「今の形式で照合した」ことの手がかりにならない。
 *
 * 確かめる場所: 共有の関数 resolveTechAdvisoryDisplayInfo、ポップアップ（renderTechModalHtml）、
 * ダッシュボード（renderLibrarySecurityTableHtml・renderFullTechnologiesHtml）、CSV、Markdown、JSON。
 * 今の版の engine が作る技術（XSRF-TOKEN の候補を含む）は古い形式と判定されないこと（陰性）も確かめる。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { resolveTechAdvisoryDisplayInfo } from '../src/shared/advisory-display';
import { renderTechModalHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml, renderLibrarySecurityTableHtml } from '../src/dashboard/render';
import { exportReportToCsv } from '../src/export/csv';
import { generateMarkdownReport } from '../src/export/markdown';
import { exportReportToJson } from '../src/export/json';
import { DetectionEngine } from '../src/detection/engine';
import type { DetectedTechnology, DomSignals, InspectionReport, NetworkSignals } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

/** 指示書が指定した文面（v1.8.4 H5 の文面と、今までの「収録していません」） */
const LEGACY_TEXT = 'この履歴には脆弱性の照合結果がありません（古い形式のレポート）';
const ZERO_TEXT = 'この技術の脆弱性は収録していません';

/**
 * v1.6.x の engine が作っていた形の技術（件数 productAdvisoryCount を持たず、
 * advisories（空の配列）と照合の状態を持つ）。状態は引数で上書きする
 */
function v16Tech(overrides: Partial<DetectedTechnology> = {}): DetectedTechnology {
  return {
    technology: 'Nginx',
    category: 'web-server',
    detected: true,
    version: '1.24.0',
    confidence: 100,
    confidenceLevel: 'high',
    evidence: [],
    detectionMethod: 'direct',
    supportStatus: 'Supported',
    isStale: false,
    dbFreshness: 'fresh',
    advisories: [],
    maxCvss: null,
    ...overrides,
  } as DetectedTechnology;
}

/** 照合の情報（件数・状態・advisories）を 1 つも持たない技術 */
function noInfoTech(overrides: Partial<DetectedTechnology> = {}): DetectedTechnology {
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

const ONE_ADVISORY = [
  {
    id: 'CVE-0000-0001',
    title: 't',
    summary: 's',
    severity: 'high',
    affectedRange: '<9',
    fixedVersion: '9',
    referenceUrls: [],
  },
] as unknown as DetectedTechnology['advisories'];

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

/** Markdown の脆弱性の表（見出しの行「| 対象技術 | バージョン | ディストリ版 |…」から空行まで） */
function mdVulnTable(md: string): string {
  const start = md.indexOf('| 対象技術 | バージョン | ディストリ版 |');
  if (start < 0) return '';
  const end = md.indexOf('\n\n', start);
  return md.slice(start, end < 0 ? undefined : end);
}

/** Markdown の脆弱性の表の技術の行 */
function mdRow(md: string, techName: string, nth = 0): string {
  return mdVulnTable(md).split('\n').filter((l) => l.startsWith(`| **${techName}** |`))[nth] || '';
}

/** JSON エクスポートの技術（順番は入力どおり） */
function jsonTechs(report: InspectionReport): Array<Record<string, unknown>> {
  return (JSON.parse(exportReportToJson(report)) as { technologies: Array<Record<string, unknown>> }).technologies;
}

/** 「照合していないのに一致なし・対応不要と言い切る」文言（古い形式の技術に出してはいけない） */
const ASSERTIVE_WORDS = ['該当なし', '現状維持'];

/** 古い形式の文面になるべき技術（§5.1 の 4 行目・5 行目と、設計で決めた advisories: [] だけの技術） */
const LEGACY_CASES: Array<[string, DetectedTechnology]> = [
  ['v1.6.x: Not Affected / No Match（版あり）', v16Tech({ advisoryMatchStatus: 'Not Affected', offlineMatchStatus: 'No Match' })],
  ['v1.6.x: Needs Review / Unknown Version（版なし）', v16Tech({ version: null, advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' })],
  ['v1.6.x: Lookup Failed / Lookup Error', v16Tech({ advisoryMatchStatus: 'Lookup Failed', offlineMatchStatus: 'Lookup Error' })],
  ['advisoryMatchStatus が Not Affected だけ', noInfoTech({ advisoryMatchStatus: 'Not Affected' })],
  ['advisoryMatchStatus が Needs Review だけ', noInfoTech({ advisoryMatchStatus: 'Needs Review' })],
  ['offlineMatchStatus が No Match だけ', noInfoTech({ offlineMatchStatus: 'No Match' })],
  ['offlineMatchStatus が Unknown Version だけ（版なし）', noInfoTech({ version: null, offlineMatchStatus: 'Unknown Version' })],
  ['advisories: [] だけ（件数も状態も無い）', noInfoTech({ advisories: [] })],
  ['照合の情報がどれも無い', noInfoTech()],
];

/** 「収録していません」のままになるべき技術（§5.1 の 3 行目・6 行目） */
const ZERO_CASES: Array<[string, DetectedTechnology]> = [
  ['件数なし・advisoryMatchStatus が No Data だけ', noInfoTech({ advisoryMatchStatus: 'No Data' })],
  ['件数なし・offlineMatchStatus が Not Covered だけ', noInfoTech({ offlineMatchStatus: 'Not Covered' })],
  ['件数なし・No Data と Not Covered（XSRF-TOKEN の候補と同じ形）', noInfoTech({ advisoryMatchStatus: 'No Data', offlineMatchStatus: 'Not Covered' })],
  ['件数なし・v1.6.x の形で No Data / Not Covered', v16Tech({ advisoryMatchStatus: 'No Data', offlineMatchStatus: 'Not Covered' })],
  ['件数なし・No Data と No Match（どちらか一方が当たれば収録なし）', v16Tech({ advisoryMatchStatus: 'No Data', offlineMatchStatus: 'No Match' })],
  ['件数なし・Not Affected と Not Covered（どちらか一方が当たれば収録なし）', v16Tech({ advisoryMatchStatus: 'Not Affected', offlineMatchStatus: 'Not Covered' })],
  ['件数が 0（数値）だけ', noInfoTech({ productAdvisoryCount: 0 })],
  ['件数が 0（数値）・Not Affected / No Match・advisories: []', v16Tech({ productAdvisoryCount: 0, advisoryMatchStatus: 'Not Affected', offlineMatchStatus: 'No Match' })],
];

// ---------------------------------------------------------------------------
// 1. 共有の関数（§5.1 の表の各行。判定は resolveTechAdvisoryDisplayInfo の 1 か所）
// ---------------------------------------------------------------------------
describe('H8: resolveTechAdvisoryDisplayInfo（§5.1 の表）', () => {
  it.each(LEGACY_CASES)('陽性（古い形式）: %s → 古い形式の文面、isLegacyFormat が true、isZeroCoverage が false', (_label, tech) => {
    const info = resolveTechAdvisoryDisplayInfo(tech);
    expect(info.statusLabel).toBe(LEGACY_TEXT);
    expect(info.isLegacyFormat).toBe(true);
    expect(info.isZeroCoverage).toBe(false);
  });

  it.each(ZERO_CASES)('陰性（収録なし）: %s → 「収録していません」のまま、isLegacyFormat が false', (_label, tech) => {
    const info = resolveTechAdvisoryDisplayInfo(tech);
    expect(info.statusLabel).toBe(ZERO_TEXT);
    expect(info.isLegacyFormat).toBe(false);
    expect(info.isZeroCoverage).toBe(true);
  });

  it('陰性（1 行目）: 件数が無く、advisories が 1 件以上の v1.6.x の技術は今までどおり「既知脆弱性あり (1件)」', () => {
    const info = resolveTechAdvisoryDisplayInfo(
      v16Tech({ advisories: ONE_ADVISORY, advisoryMatchStatus: 'Potentially Affected', offlineMatchStatus: 'Matched' })
    );
    expect(info.statusLabel).toBe('既知脆弱性あり (1件)');
    expect(info.isLegacyFormat).toBe(false);
  });

  it('陰性（2 行目）: 件数が無く、照合の状態だけがあるディストリ版は今までどおり Needs Review', () => {
    const info = resolveTechAdvisoryDisplayInfo(
      v16Tech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu', advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' })
    );
    expect(info.statusLabel).toContain('Needs Review');
    expect(info.statusLabel).not.toBe(LEGACY_TEXT);
    expect(info.isLegacyFormat).toBe(false);
  });

  it('陰性（今の形式）: 件数があって Not Affected の技術は今までどおり「収録 DB 上は該当なし（収録 N 件…）」', () => {
    const info = resolveTechAdvisoryDisplayInfo(
      v16Tech({ productAdvisoryCount: 3, productSources: ['curated'], advisoryDataVersion: 'dv-test', advisoryMatchStatus: 'Not Affected', offlineMatchStatus: 'No Match' })
    );
    expect(info.statusLabel).toContain('収録 DB 上は該当なし');
    expect(info.statusLabel).toContain('収録 3 件');
    expect(info.isLegacyFormat).toBe(false);
  });

  it('陰性（今の形式）: 件数があって Needs Review（版なし）の技術は今までどおり「要確認」', () => {
    const info = resolveTechAdvisoryDisplayInfo(
      v16Tech({ version: null, productAdvisoryCount: 2, advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' })
    );
    expect(info.statusLabel).toContain('要確認');
    expect(info.statusLabel).not.toBe(LEGACY_TEXT);
    expect(info.isLegacyFormat).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// 2. ポップアップ・ダッシュボード
// ---------------------------------------------------------------------------
describe('H8: ポップアップの技術の詳細（renderTechModalHtml）', () => {
  it.each(LEGACY_CASES)('陽性: %s → 古い形式の文面が出て、「収録していません」「該当なし」は出ない', (_label, tech) => {
    const html = renderTechModalHtml(tech);
    expect(html).toContain(LEGACY_TEXT);
    expect(html).not.toContain(ZERO_TEXT);
    expect(html).not.toContain('該当なし');
  });

  it.each(ZERO_CASES)('陰性: %s → 「収録していません」が出て、古い形式の文面は出ない', (_label, tech) => {
    const html = renderTechModalHtml(tech);
    expect(html).toContain(ZERO_TEXT);
    expect(html).not.toContain(LEGACY_TEXT);
  });

  it('陰性: 件数が無く advisories が 1 件以上の技術は、脆弱性の ID が出て古い形式の文面は出ない', () => {
    const html = renderTechModalHtml(
      v16Tech({ advisories: ONE_ADVISORY, advisoryMatchStatus: 'Potentially Affected', offlineMatchStatus: 'Matched' })
    );
    expect(html).toContain('CVE-0000-0001');
    expect(html).not.toContain(LEGACY_TEXT);
  });

  it('陰性: 件数が無いディストリ版は Needs Review で、古い形式の文面は出ない', () => {
    const html = renderTechModalHtml(
      v16Tech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu', advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' })
    );
    expect(html).toContain('Needs Review');
    expect(html).not.toContain(LEGACY_TEXT);
  });

  it('幅 450px: v1.6.x の形の技術でも、古い形式の文面は折り返せる要素の中にある（white-space:nowrap・固定幅を付けない）', () => {
    const html = renderTechModalHtml(v16Tech({ advisoryMatchStatus: 'Not Affected', offlineMatchStatus: 'No Match' }));
    const idx = html.indexOf(LEGACY_TEXT);
    expect(idx).toBeGreaterThan(-1);
    const openTagStart = html.lastIndexOf('<', idx);
    const openTag = html.slice(openTagStart, html.indexOf('>', openTagStart) + 1);
    expect(openTag).not.toMatch(/white-space\s*:\s*nowrap/i);
    expect(openTag).not.toMatch(/(?:^|[;"\s])width\s*:\s*\d/i);
  });
});

describe('H8: ダッシュボード（ライブラリの表・技術の一覧）', () => {
  it.each(LEGACY_CASES)('陽性: %s → 両方に古い形式の文面が出て、「収録していません」「該当なし」は出ない', (_label, tech) => {
    for (const html of [renderLibrarySecurityTableHtml([tech]), renderFullTechnologiesHtml([tech])]) {
      expect(html).toContain(LEGACY_TEXT);
      expect(html).not.toContain(ZERO_TEXT);
      expect(html).not.toContain('該当なし');
    }
  });

  it.each(LEGACY_CASES)('陽性: %s → ライブラリの表の「推奨対応」に「現状維持」を出さない', (_label, tech) => {
    expect(renderLibrarySecurityTableHtml([tech])).not.toContain('現状維持');
  });

  it.each(ZERO_CASES)('陰性: %s → 両方で「収録していません」、古い形式の文面は出ない', (_label, tech) => {
    for (const html of [renderLibrarySecurityTableHtml([tech]), renderFullTechnologiesHtml([tech])]) {
      expect(html).toContain(ZERO_TEXT);
      expect(html).not.toContain(LEGACY_TEXT);
    }
  });

  it('陰性: 件数が無いディストリ版と、advisories が 1 件以上の技術には古い形式の文面が出ない', () => {
    const html = renderLibrarySecurityTableHtml([
      v16Tech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu', advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' }),
      v16Tech({ technology: 'jQuery', category: 'js-css-library', version: '3.4.1', advisories: ONE_ADVISORY, advisoryMatchStatus: 'Potentially Affected', offlineMatchStatus: 'Matched' }),
    ]);
    expect(html).toContain('Needs Review');
    expect(html).toContain('CVE-0000-0001');
    expect(html).not.toContain(LEGACY_TEXT);
  });

  it('陰性（技術の一覧・2 行目）: 件数が無いディストリ版は Needs Review で、古い形式の文面は出ない', () => {
    const html = renderFullTechnologiesHtml([
      v16Tech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu', advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' }),
    ]);
    expect(html).toContain('Needs Review');
    expect(html).not.toContain(LEGACY_TEXT);
    expect(html).not.toContain(ZERO_TEXT);
  });

  it('陰性（技術の一覧・1 行目）: 件数が無く advisories が 1 件以上の技術は今までどおり既知脆弱性の一覧（1件）が出て、古い形式の文面は出ない', () => {
    const html = renderFullTechnologiesHtml([
      v16Tech({ technology: 'jQuery', category: 'js-css-library', version: '3.4.1', advisories: ONE_ADVISORY, advisoryMatchStatus: 'Potentially Affected', offlineMatchStatus: 'Matched' }),
    ]);
    // 技術の一覧は advisories が 1 件以上なら照合ステータスの文面ではなく脆弱性の一覧を出す（今までの表示）
    expect(html).toContain('該当する既知脆弱性 (CVE / GHSA) (1件)');
    expect(html).toContain('CVE-0000-0001');
    expect(html).not.toContain(LEGACY_TEXT);
    expect(html).not.toContain(ZERO_TEXT);
  });
});

// ---------------------------------------------------------------------------
// 3. CSV・Markdown
// ---------------------------------------------------------------------------
describe('H8: CSV', () => {
  it.each(LEGACY_CASES)('陽性: %s → 行に古い形式の文面が出て、「収録していません」「該当なし」「現状維持」は出ない', (_label, tech) => {
    const row = csvRow(exportReportToCsv(baseReport([tech])), 'Nginx');
    expect(row).toContain(LEGACY_TEXT);
    expect(row).not.toContain(ZERO_TEXT);
    for (const w of ASSERTIVE_WORDS) expect(row).not.toContain(w);
  });

  it.each(ZERO_CASES)('陰性: %s → 行は「収録していません」、古い形式の文面は出ない', (_label, tech) => {
    const row = csvRow(exportReportToCsv(baseReport([tech])), 'Nginx');
    expect(row).toContain(ZERO_TEXT);
    expect(row).not.toContain(LEGACY_TEXT);
  });
});

describe('H8: Markdown（脆弱性の表）', () => {
  it.each(LEGACY_CASES)('陽性: %s → 行の照合ステータスが古い形式の文面で、「収録していません」「収録対象外」「該当なし」「現状維持」は出ない', (_label, tech) => {
    const row = mdRow(generateMarkdownReport(baseReport([tech])), 'Nginx');
    expect(row).toContain(LEGACY_TEXT);
    expect(row).not.toContain(ZERO_TEXT);
    expect(row).not.toContain('収録対象外');
    for (const w of ASSERTIVE_WORDS) expect(row).not.toContain(w);
  });

  it.each(ZERO_CASES)('陰性: %s → 行は「収録していません」、古い形式の文面は出ない', (_label, tech) => {
    const row = mdRow(generateMarkdownReport(baseReport([tech])), 'Nginx');
    expect(row).toContain(ZERO_TEXT);
    expect(row).not.toContain(LEGACY_TEXT);
  });
});

// ---------------------------------------------------------------------------
// 4. JSON の productAdvisoryCount（H9）
// ---------------------------------------------------------------------------
describe('H9: JSON エクスポートの productAdvisoryCount', () => {
  it.each(LEGACY_CASES)('陽性: %s → productAdvisoryCount が null（0 にしない）、advisoryStatusLabel が古い形式の文面', (_label, tech) => {
    const [t] = jsonTechs(baseReport([tech]));
    expect(t).toHaveProperty('productAdvisoryCount');
    expect(t.productAdvisoryCount).toBeNull();
    expect(t.advisoryStatusLabel).toBe(LEGACY_TEXT);
  });

  it.each(ZERO_CASES)('陰性: %s → productAdvisoryCount は今までどおり 0', (_label, tech) => {
    const [t] = jsonTechs(baseReport([tech]));
    expect(t.productAdvisoryCount).toBe(0);
    expect(t.advisoryStatusLabel).toBe(ZERO_TEXT);
  });

  it('陰性（今の形式）: 件数を持つ技術は、その値のまま（Not Affected・Needs Review・既知脆弱性あり・ディストリ版）', () => {
    const techs = [
      v16Tech({ productAdvisoryCount: 3, advisoryMatchStatus: 'Not Affected', offlineMatchStatus: 'No Match' }),
      v16Tech({ technology: 'PHP', version: null, productAdvisoryCount: 2, advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' }),
      v16Tech({ technology: 'jQuery', productAdvisoryCount: 5, advisories: ONE_ADVISORY, advisoryMatchStatus: 'Potentially Affected', offlineMatchStatus: 'Matched' }),
      v16Tech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu', productAdvisoryCount: 4, advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' }),
    ];
    expect(jsonTechs(baseReport(techs)).map((t) => t.productAdvisoryCount)).toEqual([3, 2, 5, 4]);
  });

  it('陰性（1 行目・2 行目）: 件数の無い v1.6.x の技術でも、advisories が 1 件以上・ディストリ版は今までどおり 0（null にしない）', () => {
    const techs = [
      v16Tech({ technology: 'jQuery', advisories: ONE_ADVISORY, advisoryMatchStatus: 'Potentially Affected', offlineMatchStatus: 'Matched' }),
      v16Tech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu', advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' }),
    ];
    expect(jsonTechs(baseReport(techs)).map((t) => t.productAdvisoryCount)).toEqual([0, 0]);
  });
});

// ---------------------------------------------------------------------------
// 5. 候補が複数（古い形式・収録なし・ディストリ版・既知脆弱性あり・今の形式が混ざったレポート）
// ---------------------------------------------------------------------------
describe('H8・H9: 複数の技術が混ざったレポート', () => {
  const techs: DetectedTechnology[] = [
    v16Tech({ technology: 'Nginx', advisoryMatchStatus: 'Not Affected', offlineMatchStatus: 'No Match' }),
    v16Tech({ technology: 'PHP', category: 'programming-language', version: null, advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' }),
    v16Tech({ technology: 'Tailwind CSS', category: 'js-framework', advisoryMatchStatus: 'No Data', offlineMatchStatus: 'Not Covered' }),
    v16Tech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu', advisoryMatchStatus: 'Needs Review', offlineMatchStatus: 'Unknown Version' }),
    v16Tech({ technology: 'jQuery', category: 'js-css-library', version: '3.4.1', advisories: ONE_ADVISORY, advisoryMatchStatus: 'Potentially Affected', offlineMatchStatus: 'Matched' }),
    v16Tech({ technology: 'Bootstrap', category: 'js-css-library', version: '5.3.0', productAdvisoryCount: 3, advisoryMatchStatus: 'Not Affected', offlineMatchStatus: 'No Match' }),
  ];
  const report = baseReport(techs);

  it('共有の関数: 古い形式は Nginx と PHP の 2 件だけ', () => {
    const legacy = techs.filter((t) => resolveTechAdvisoryDisplayInfo(t).isLegacyFormat).map((t) => t.technology);
    expect(legacy.sort()).toEqual(['Nginx', 'PHP']);
  });

  it('CSV: 技術ごとに正しい文面', () => {
    const csv = exportReportToCsv(report);
    expect(csvRow(csv, 'Nginx')).toContain(LEGACY_TEXT);
    expect(csvRow(csv, 'PHP')).toContain(LEGACY_TEXT);
    expect(csvRow(csv, 'Tailwind CSS')).toContain(ZERO_TEXT);
    for (const name of ['Tailwind CSS', 'Apache', 'jQuery', 'Bootstrap']) {
      expect(csvRow(csv, name), name).not.toBe('');
      expect(csvRow(csv, name), name).not.toContain(LEGACY_TEXT);
    }
    expect(csvRow(csv, 'Apache')).toContain('Needs Review');
    expect(csvRow(csv, 'jQuery')).toContain('CVE-0000-0001');
    expect(csvRow(csv, 'Bootstrap')).toContain('収録 DB 上は該当なし');
  });

  it('Markdown: 技術ごとに正しい文面', () => {
    const md = generateMarkdownReport(report);
    expect(mdRow(md, 'Nginx')).toContain(LEGACY_TEXT);
    expect(mdRow(md, 'PHP')).toContain(LEGACY_TEXT);
    expect(mdRow(md, 'Tailwind CSS')).toContain(ZERO_TEXT);
    for (const name of ['Tailwind CSS', 'Apache', 'jQuery', 'Bootstrap']) {
      expect(mdRow(md, name), name).not.toBe('');
      expect(mdRow(md, name), name).not.toContain(LEGACY_TEXT);
    }
    expect(mdRow(md, 'Apache')).toContain('Needs Review');
    expect(mdRow(md, 'jQuery')).toContain('既知脆弱性あり (1件)');
    expect(mdRow(md, 'Bootstrap')).toContain('収録 DB 上は該当なし');
    expect(mdVulnTable(md).split(LEGACY_TEXT).length - 1).toBe(2);
  });

  it('ダッシュボードのライブラリの表: 古い形式の文面が 2 件分だけ出る', () => {
    const html = renderLibrarySecurityTableHtml(techs);
    expect(html.split(LEGACY_TEXT).length - 1).toBe(2);
    expect(html).toContain(ZERO_TEXT);
  });

  it('JSON: productAdvisoryCount が技術ごとに null・null・0・0・0・3', () => {
    expect(jsonTechs(report).map((t) => t.productAdvisoryCount)).toEqual([null, null, 0, 0, 0, 3]);
  });
});

// ---------------------------------------------------------------------------
// 6. 陰性: 今の版の engine が作る技術（XSRF-TOKEN の候補を含む）は古い形式にならない
// ---------------------------------------------------------------------------
function emptyDom(url: string): DomSignals {
  return {
    url,
    title: 'current',
    metaTags: [],
    scriptUrls: [],
    linkUrls: [],
    domMarkers: [],
    htmlSnippets: [],
    mixedContent: [],
    cookiesFromDocument: [],
    cssAssets: [],
  };
}

describe('陰性: 今の版の engine が作る技術', () => {
  const engine = new DetectionEngine();

  function detectXsrfOnly(): DetectedTechnology[] {
    const url = 'https://xsrf.example.test/';
    const network: NetworkSignals = {
      url,
      responseHeaders: {},
      cookies: [{ name: 'XSRF-TOKEN', value: 'dummy' }],
    };
    return engine.detect({ url, dom: emptyDom(url), network });
  }

  it('前提: XSRF-TOKEN の候補は件数を持たず、No Data / Not Covered を持つ（H8 が守るべき形）', () => {
    const candidate = detectXsrfOnly().find((t) => t.isCandidateGroup);
    expect(candidate).toBeDefined();
    expect(candidate?.productAdvisoryCount).toBeUndefined();
    expect(candidate?.advisoryMatchStatus).toBe('No Data');
    expect(candidate?.offlineMatchStatus).toBe('Not Covered');
  });

  it('XSRF-TOKEN の候補: 共有の関数・ダッシュボード・CSV・Markdown で「収録していません」のまま、JSON の productAdvisoryCount は 0', () => {
    const techs = detectXsrfOnly();
    const candidate = techs.find((t) => t.isCandidateGroup) as DetectedTechnology;
    const info = resolveTechAdvisoryDisplayInfo(candidate);
    expect(info.statusLabel).toBe(ZERO_TEXT);
    expect(info.isLegacyFormat).toBe(false);

    const lib = renderLibrarySecurityTableHtml(techs);
    expect(lib).toContain(ZERO_TEXT);
    expect(lib).not.toContain(LEGACY_TEXT);
    expect(renderFullTechnologiesHtml(techs)).not.toContain(LEGACY_TEXT);
    expect(renderTechModalHtml(candidate)).not.toContain(LEGACY_TEXT);

    const report = baseReport(techs);
    const csv = exportReportToCsv(report);
    expect(csvRow(csv, candidate.technology)).toContain(ZERO_TEXT);
    expect(csv).not.toContain(LEGACY_TEXT);

    const md = generateMarkdownReport(report);
    const mdLines = mdVulnTable(md).split('\n').filter((l) => l.includes(ZERO_TEXT));
    expect(mdLines.length).toBeGreaterThanOrEqual(1);
    expect(md).not.toContain(LEGACY_TEXT);

    const jt = jsonTechs(report).find((t) => t.isCandidateGroup === true);
    expect(jt?.productAdvisoryCount).toBe(0);
    expect(jt?.advisoryStatusLabel).toBe(ZERO_TEXT);
  });

  it('いろいろな技術（直接・連動・候補・複数の版・ディストリ版・版なし）を検出したとき、どれも古い形式にならず、JSON の件数も null にならない', () => {
    const url = 'https://current.example.test/';
    const dom: DomSignals = {
      ...emptyDom(url),
      metaTags: [{ name: 'generator', content: 'WordPress 6.4.2' }],
      scriptUrls: [
        'https://current.example.test/js/jquery-1.12.4.min.js',
        'https://current.example.test/js/jquery-3.7.1.min.js',
      ],
    };
    const network: NetworkSignals = {
      url,
      // x-powered-by: Express などの本命のシグナルを渡すと、XSRF-TOKEN の候補が抑制されて結果に残らないので渡さない
      responseHeaders: { server: ['Apache/2.4.41 (Ubuntu)'] },
      cookies: [{ name: 'XSRF-TOKEN', value: 'dummy' }],
    };
    const techs = engine.detect({ url, dom, network });
    // 前提: 複数の技術が検出され、その中に XSRF-TOKEN の候補とディストリ版が含まれていること
    expect(techs.length).toBeGreaterThanOrEqual(3);
    expect(techs.some((t) => t.isCandidateGroup === true)).toBe(true);
    expect(techs.some((t) => !!t.distroHint)).toBe(true);
    for (const t of techs) {
      const info = resolveTechAdvisoryDisplayInfo(t);
      expect(info.isLegacyFormat, t.technology).toBe(false);
      expect(info.statusLabel, t.technology).not.toBe(LEGACY_TEXT);
    }
    const report = baseReport(techs);
    expect(exportReportToCsv(report)).not.toContain(LEGACY_TEXT);
    expect(generateMarkdownReport(report)).not.toContain(LEGACY_TEXT);
    expect(renderLibrarySecurityTableHtml(techs)).not.toContain(LEGACY_TEXT);
    expect(renderFullTechnologiesHtml(techs)).not.toContain(LEGACY_TEXT);
    for (const t of jsonTechs(report)) {
      expect(t.productAdvisoryCount, String(t.technology)).not.toBeNull();
      expect(typeof t.productAdvisoryCount, String(t.technology)).toBe('number');
    }
  });
});

// ---------------------------------------------------------------------------
// 7. 陰性: 保存済みのレポート（今の形式）は古い形式にならない
//    （出力の全体比較は tests/report-lint.test.ts・tests/display-output-golden.test.ts が行う）
// ---------------------------------------------------------------------------
describe('陰性: 保存済みのレポートの技術は古い形式にならない', () => {
  const files = [
    ...fs.readdirSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'reports'))
      .filter((f) => f.endsWith('.json'))
      .map((f) => path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', f)),
    ...fs.readdirSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'display-outputs'))
      .filter((f) => f.endsWith('.report.json'))
      .map((f) => path.join(REPO_ROOT, 'tests', 'fixtures', 'display-outputs', f)),
  ];

  it('前提: 保存済みのレポートが 1 件以上ある', () => {
    expect(files.length).toBeGreaterThan(0);
  });

  it.each(files.map((f) => [path.basename(f), f]))('%s: すべての技術で isLegacyFormat が false、JSON の件数が null にならない', (_name, file) => {
    const report = JSON.parse(fs.readFileSync(file, 'utf-8')) as InspectionReport;
    for (const t of report.technologies || []) {
      expect(resolveTechAdvisoryDisplayInfo(t).isLegacyFormat, t.technology).toBe(false);
    }
    for (const t of jsonTechs(report)) {
      expect(t.productAdvisoryCount, String(t.technology)).not.toBeNull();
    }
  });
});
