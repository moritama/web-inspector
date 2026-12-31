/**
 * v1.8.3 T02 / F2（H7・指示書 §4.1「この分離で画面や出力の中身は変えない」）:
 * ポップアップ・ダッシュボード・CSV・JSON・Markdown の出力が、保存済みの出力と全体で一致すること
 *
 * 保存済みの出力は tests/fixtures/display-outputs/ にある（表示用の関数を移す前のコードで作ったもの）。
 *   - <名前>.popup.html … 技術ごとの renderTechRowHtml と renderTechModalHtml（ポップアップの一覧と CVE のモーダル）
 *   - <名前>.dashboard.html … renderOverviewLibrarySecHtml・renderLibrarySecurityTableHtml・renderFullTechnologiesHtml・
 *     renderDataSourcesHtml（「データの出典とライセンス」欄）
 *   - <名前>.csv / .json / .md … exportReportToCsv / exportReportToJson / generateMarkdownReport
 * レポートは tests/fixtures/reports/ の 4 件と、CVE が複数出る合成レポート（display-outputs/cve-mixed.report.json）。
 * 合成レポートには、KEV を含む複数の CVE、修正版なしと修正版ありの混在、ディストリ版（上流版の件数つき）、
 * 2 つのバージョンのインスタンス、汎用クラスと重複の根拠、バージョン不明、収録対象外の技術が入っている。
 *
 * レポートは照合の結果（収録件数・取得元・dataVersion・上流版の件数）を持っているので、出力は DB に左右されない。
 * それを確かめるため、照合の DB を空にしても同じ出力になることも確かめる。
 *
 * 保存済みの出力を変えた記録:
 *   - v1.8.7 T04（H5「版が取れないときは『該当なし』と書かない」）: cve-mixed.csv の PHP（バージョン不明）の行の
 *     「該当CVE/GHSA識別子」の列を「収録 DB 上は該当なし」から、同じ行の「脆弱性照合状態」の列と同じ文面
 *     （要確認（バージョン未特定・…））に変えた。ほかの行・ほかの出力は変えていない。
 *   - v1.8.7 T05（H10「根拠の URL の %20 を直す」）: wordpress-legacy-ga.json と wordpress-legacy-ga.csv の WordPress の根拠
 *     2 件（wp-embed.min.js・style.min.css）を「URL%20(v6.4.3)」から「URL (v6.4.3)」に変えた（書き出しの前の sanitizeReportUrls が
 *     空白を %20 にしていた。ポップアップ・ダッシュボード・Markdown はもとから「URL (v6.4.3)」）。ほかの行・ほかの出力は変えていない。
 *   - T05（今回の版。H9「題名と要約が同じなら 1 回だけ出す」）: cve-mixed.popup.html の CVE のカードのうち、
 *     題名と要約が同じ 21 枚（26 枚のうち、要約が題名と違う 5 枚を除く）から、要約の行
 *     （`<div style="font-size:11px;color:var(--text-secondary);margin-top:4px;">…</div>` の 1 行。改行ごと）を除いた。
 *     題名の行・ほかの行・ほかの出力（ダッシュボード・CSV・JSON・Markdown）は変えていない。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';
import { DISPLAY_OUTPUT_KINDS, buildDisplayOutputs } from './helpers/display-outputs';
import { setTestAdvisoryDatabase } from '../src/detection/advisory';
import type { InspectionReport } from '../src/shared/types';

const OUTPUT_DIR = path.join(REPO_ROOT, 'tests', 'fixtures', 'display-outputs');
const REPORTS_DIR = path.join(REPO_ROOT, 'tests', 'fixtures', 'reports');

const REPORTS: Array<[string, string]> = [
  ['cve-mixed', path.join(OUTPUT_DIR, 'cve-mixed.report.json')],
  ['app-insights-cookies', path.join(REPORTS_DIR, 'app-insights-cookies.json')],
  ['csp-frame-ancestors', path.join(REPORTS_DIR, 'csp-frame-ancestors.json')],
  ['relative-urls-only', path.join(REPORTS_DIR, 'relative-urls-only.json')],
  ['wordpress-legacy-ga', path.join(REPORTS_DIR, 'wordpress-legacy-ga.json')],
];

function loadReport(file: string): InspectionReport {
  return JSON.parse(fs.readFileSync(file, 'utf-8')) as InspectionReport;
}

function saved(name: string, kind: string): string {
  return fs.readFileSync(path.join(OUTPUT_DIR, `${name}.${kind}`), 'utf-8');
}

const CASES = REPORTS.flatMap(([name, file]) => DISPLAY_OUTPUT_KINDS.map((kind) => [name, kind, file] as const));

describe('T02 H7: 画面と出力が保存済みの出力と全体で一致する（陽性）', () => {
  it.each(CASES)('%s の %s が保存済みの出力と一致すること', (name, kind, file) => {
    const outputs = buildDisplayOutputs(loadReport(file));
    expect(outputs[kind]).toBe(saved(name, kind));
  });
});

describe('T02 H7: 照合の DB を空にしても出力が変わらない（画面と出力は DB を引かない）', () => {
  it.each(CASES)('空の DB でも %s の %s が保存済みの出力と一致すること', (name, kind, file) => {
    setTestAdvisoryDatabase({ libraries: {}, generatedAt: '' });
    const outputs = buildDisplayOutputs(loadReport(file));
    expect(outputs[kind]).toBe(saved(name, kind));
  });
});

describe('T02: 保存済みの出力の前提（書き漏れの確認）', () => {
  it('合成レポートに、CVE が複数ある技術・KEV・ディストリ版・複数のインスタンスが含まれていること', () => {
    const report = loadReport(path.join(OUTPUT_DIR, 'cve-mixed.report.json'));
    const techs = report.technologies;
    expect(techs.some((t) => (t.advisories || []).length >= 2)).toBe(true);
    expect(techs.some((t) => (t.advisories || []).some((a) => a.kev === true))).toBe(true);
    expect(techs.some((t) => Boolean(t.distroHint) && typeof t.upstreamAdvisoriesCount === 'number')).toBe(true);
    expect(techs.some((t) => (t.instances || []).length >= 2)).toBe(true);
    expect(techs.some((t) => t.version === null)).toBe(true);
    expect(techs.some((t) => t.productAdvisoryCount === 0)).toBe(true);
  });

  it('保存済みのポップアップの出力に、CVE のモーダル（KEV の表示と「ほか N 件」の折りたたみ）が含まれていること', () => {
    const popup = saved('cve-mixed', 'popup.html');
    expect(popup).toContain('advisory-card');
    expect(popup).toContain('悪用確認済み（CISA KEV）');
    expect(popup).toMatch(/ほか \d+ 件/);
  });

  it('保存済みのダッシュボードの出力に、「データの出典とライセンス」欄が含まれていること', () => {
    const dashboard = saved('cve-mixed', 'dashboard.html');
    expect(dashboard).toContain('<!-- data-sources -->');
    expect(dashboard.split('<!-- data-sources -->')[1]?.trim().length ?? 0).toBeGreaterThan(0);
  });

  it('保存済みの出力が、実在するサイトのホスト名を含まないこと（合成データの *.example.test だけ）', () => {
    const report = loadReport(path.join(OUTPUT_DIR, 'cve-mixed.report.json'));
    expect(report.hostname.endsWith('.example.test')).toBe(true);
    const md = saved('cve-mixed', 'md');
    expect(md).toContain('shop.example.test');
  });
});
