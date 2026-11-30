/**
 * 画面と出力の保存済み出力（tests/fixtures/display-outputs/）を作る・比べるための共通関数（v1.8.3 T02 / H7）
 *
 * 1 つのレポートから、ポップアップ・ダッシュボードの描画関数と、CSV・JSON・Markdown の出力をまとめて作る。
 * 表示用の関数を DB を読まないモジュールへ移した前後で、出力が同じであることを全体比較で確かめるために使う。
 * どの関数も純粋な文字列の生成なので、DOM は要らない。
 */
import {
  renderFullTechnologiesHtml,
  renderLibrarySecurityTableHtml,
  renderOverviewLibrarySecHtml,
  renderDataSourcesHtml,
} from '../../src/dashboard/render';
import { renderTechModalHtml, renderTechRowHtml } from '../../src/popup/render';
import { exportReportToCsv } from '../../src/export/csv';
import { exportReportToJson } from '../../src/export/json';
import { generateMarkdownReport } from '../../src/export/markdown';
import type { InspectionReport } from '../../src/shared/types';

/** 出力の種類（保存済みファイルの拡張子） */
export const DISPLAY_OUTPUT_KINDS = ['popup.html', 'dashboard.html', 'csv', 'json', 'md'] as const;
export type DisplayOutputKind = (typeof DISPLAY_OUTPUT_KINDS)[number];

/** レポート 1 件から、画面と出力の文字列を作る */
export function buildDisplayOutputs(report: InspectionReport): Record<DisplayOutputKind, string> {
  const techs = report.technologies || [];
  const popup = techs
    .map((t) => `<!-- row: ${t.technology} -->\n${renderTechRowHtml(t)}\n<!-- modal: ${t.technology} -->\n${renderTechModalHtml(t)}\n`)
    .join('');
  const dashboard = [
    '<!-- overview-library -->',
    renderOverviewLibrarySecHtml(techs),
    '<!-- library-security-table -->',
    renderLibrarySecurityTableHtml(techs),
    '<!-- full-technologies -->',
    renderFullTechnologiesHtml(techs, report.coverage, report.cookies),
    '<!-- data-sources -->',
    renderDataSourcesHtml(),
    '',
  ].join('\n');
  return {
    'popup.html': popup,
    'dashboard.html': dashboard,
    csv: exportReportToCsv(report),
    json: exportReportToJson(report),
    md: generateMarkdownReport(report),
  };
}
