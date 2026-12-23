/**
 * Web Technology & Security Inspector
 * JSONエクスポート (src/export/json.ts)
 */

import { resolveTechAdvisoryDisplayInfo } from '../shared/advisory-display';
import { InspectionReport } from '../shared/types';
import { sanitizeReportUrls } from '../storage/history';
import {
  buildWordfenceRecordUrl,
  formatWpPluginAssessmentSummary,
} from '../shared/wp-plugin-display';

/**
 * 調査レポートをJSON文字列としてエクスポートする (v1.7.0 T04 / SPEC-03 / T10 IMPL-07)
 *
 * @param report 調査レポート
 * @returns インデント整形されたJSON文字列
 */
export function exportReportToJson(report: InspectionReport): string {
  const sanitizedReport = sanitizeReportUrls(report);
  const enrichedTechnologies = (sanitizedReport.technologies || []).map((tech) => {
    const displayInfo = resolveTechAdvisoryDisplayInfo(tech);
    const exportMatchStatus =
      tech.advisoryMatchStatus === 'Not Affected'
        ? displayInfo.statusLabel
        : tech.advisoryMatchStatus || displayInfo.statusLabel;
    const exportOfflineStatus =
      tech.offlineMatchStatus === 'No Match'
        ? '収録 DB 上は該当なし (No Match)'
        : tech.offlineMatchStatus;

    const enrichedWpPlugins = tech.wpPlugins
      ? tech.wpPlugins.map((plugin) => {
          if (!plugin.assessment) {
            return plugin;
          }
          const statusLabel = formatWpPluginAssessmentSummary(plugin);
          return {
            ...plugin,
            assessment: {
              ...plugin.assessment,
              ...(statusLabel !== null ? { statusLabel } : {}),
              matched: (plugin.assessment.matched || []).map((m) => ({
                ...m,
                url: buildWordfenceRecordUrl(m.id),
              })),
            },
          };
        })
      : undefined;

    return {
      ...tech,
      ...(tech.instances ? { instances: tech.instances } : {}),
      ...(enrichedWpPlugins !== undefined ? { wpPlugins: enrichedWpPlugins } : {}),
      advisoryMatchStatus: exportMatchStatus,
      ...(exportOfflineStatus ? { offlineMatchStatus: exportOfflineStatus } : {}),
      // 古い形式の履歴では照合件数が未取得のため 0 ではなく null を出力する (v1.8.5 H9)
      productAdvisoryCount: displayInfo.isLegacyFormat ? null : displayInfo.count,
      productSources: displayInfo.sources,
      advisoryDataVersion: displayInfo.dataVersion,
      ...(typeof displayInfo.upstreamAdvisoriesCount === 'number'
        ? { upstreamAdvisoriesCount: displayInfo.upstreamAdvisoriesCount }
        : {}),
      advisoryStatusLabel: displayInfo.statusLabel,
    };
  });

  const exportPayload = {
    ...sanitizedReport,
    technologies: enrichedTechnologies,
  };

  return JSON.stringify(exportPayload, null, 2);
}

/**
 * ブラウザ上でJSONファイルをダウンロードさせる
 */
export function downloadJsonFile(report: InspectionReport, filename?: string): void {
  const jsonContent = exportReportToJson(report);
  const blob = new Blob([jsonContent], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);

  const safeHostname = report.hostname.replace(/[^a-zA-Z0-9.-]/g, '_');
  const dateStr = new Date(report.inspectedAt).toISOString().slice(0, 10);
  const name = filename || `web-inspector_${safeHostname}_${dateStr}.json`;

  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
