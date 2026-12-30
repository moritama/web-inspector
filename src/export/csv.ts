/**
 * Web Technology & Security Inspector
 * 拡張CSVエクスポート (src/export/csv.ts) - Version 1.1.0
 * Excel文字化け防止 UTF-8 BOM付き、数式インジェクション対策、Version 1.1 新規フィールド対応
 */

import {
  formatDistroReleaseDisplay,
  formatDistroConfidenceJp,
  formatDistroCveStatusLabel,
} from '../shared/distro-display';
import {
  formatAdvisoryDbVersion,
  formatAdvisoryRecommendation,
  getEffectiveFixStatus,
  resolveTechAdvisoryDisplayInfo,
} from '../shared/advisory-display';
import { formatCookieCategory, normalizeCookieCategory } from '../security/cookies';
import { DetectedTechnology, InspectionReport, WpPluginAssessment } from '../shared/types';
import { sanitizeReportUrls } from '../storage/history';
import {
  buildWordfenceRecordUrl,
  formatWpPluginAssessmentSummary,
  formatWpPluginMatchText,
  formatWpThemeAssessmentSummary,
} from '../shared/wp-plugin-display';

/**
 * WordPress プラグイン・テーマの CSV 出力用「内訳」「記録へのリンク」列を整形する。
 */
function formatWpAssessmentCsvColumns(assessment: WpPluginAssessment): {
  details: string;
  links: string;
} {
  const matched = Array.isArray(assessment.matched) ? assessment.matched : [];
  const matchParts = matched.map((m) => formatWpPluginMatchText(m));
  if (assessment.matchedCount > matched.length) {
    matchParts.push(`ほか ${assessment.matchedCount - matched.length} 件`);
  }
  const links = matched
    .map((m) => buildWordfenceRecordUrl(m.id))
    .filter((u): u is string => Boolean(u))
    .join(' | ');
  return {
    details: matchParts.join('; '),
    links,
  };
}

/**
 * 複数バージョンインスタンスを持つ技術をインスタンス単位の配列に展開する (v1.7.0 T08 / SPEC-10)
 */
function expandTechnologyInstances(technologies: DetectedTechnology[]): DetectedTechnology[] {
  const expanded: DetectedTechnology[] = [];
  for (const rawTech of technologies) {
    if (rawTech.instances && rawTech.instances.length > 0) {
      for (const inst of rawTech.instances) {
        expanded.push({
          ...rawTech,
          version: inst.version,
          versionSource: inst.versionSource || rawTech.versionSource,
          distroHint: inst.distroHint ?? rawTech.distroHint,
          evidence: inst.evidence && inst.evidence.length > 0 ? inst.evidence : rawTech.evidence || [],
          advisories: inst.advisories,
          eolInfo: inst.eolInfo,
          supportStatus: inst.supportStatus,
          eolDate: inst.eolDate,
          advisoryMatchStatus: inst.advisoryMatchStatus,
          offlineMatchStatus: inst.offlineMatchStatus,
          advisoryStatusLabel: inst.advisoryStatusLabel,
          upstreamAdvisoriesCount: inst.upstreamAdvisoriesCount,
          maxCvss: inst.maxCvss,
        });
      }
    } else {
      expanded.push(rawTech);
    }
  }
  return expanded;
}

/**
 * CSVセルのエスケープ処理
 * - ダブルクォートの二重化
 * - カンマ・改行対応
 * - 数式インジェクション対策 (先頭が =, +, -, @, \t の場合にプレフィックス付与)
 */
function escapeCsv(cell: string | number | boolean | null | undefined): string {
  if (cell === null || cell === undefined) return '""';
  let str = String(cell).replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  // 数式インジェクション（CSV Injection）対策
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }

  return `"${str.replace(/"/g, '""')}"`;
}

/**
 * 調査レポートからExcel対応UTF-8 BOM付きCSVを生成する (Version 1.1)
 */
export function exportReportToCsv(rawReport: InspectionReport): string {
  const report = sanitizeReportUrls(rawReport);
  const rows: string[] = [];
  const BOM = '\uFEFF';

  // 1. レポートヘッダーサマリー
  rows.push([`Web Technology & Security Inspector 調査レポート (v${report.extensionVersion || '1.8.7'})`].map(escapeCsv).join(','));
  rows.push(['調査日時', report.inspectedAt].map(escapeCsv).join(','));
  rows.push(['調査対象URL', report.url].map(escapeCsv).join(','));
  rows.push(['ホスト名', report.hostname].map(escapeCsv).join(','));
  rows.push(['ツールバージョン', report.extensionVersion || '1.8.7'].map(escapeCsv).join(','));
  rows.push(['ルールバージョン', report.rulesVersion].map(escapeCsv).join(','));
  rows.push(['脆弱性DBバージョン', formatAdvisoryDbVersion(report.advisoryDatabaseVersion)].map(escapeCsv).join(','));
  rows.push(['HTTPS利用', report.summary.isHttps ? 'はい' : 'いいえ (HTTP)'].map(escapeCsv).join(','));
  rows.push(['要確認項目数', report.summary.requiresAttentionCount].map(escapeCsv).join(','));
  rows.push(['EOL該当数', report.summary.librarySecurity?.eolCount ?? 0].map(escapeCsv).join(','));
  rows.push(['脆弱性該当数', report.summary.librarySecurity?.vulnerableLibraryCount ?? 0].map(escapeCsv).join(','));
  rows.push('');

  // 2. 検出技術・ライブラリセキュリティ一覧 (ADD-08)
  rows.push(['--- 検出技術 & ライブラリセキュリティ ---'].map(escapeCsv).join(','));
  rows.push(
    [
      '技術名',
      'カテゴリ',
      '代表バージョン',
      'バージョン検出元',
      'ディストリ版ヒント',
      'OSの推定',
      'ディストリの判定',
      '確信度スコア',
      '検出方式',
      '連動種別',
      '推論元',
      'ランタイム状態',
      'CSS側バージョン',
      'JS側バージョン',
      'バージョン整合性',
      'サポート状態 (EOL)',
      'EOL日付',
      '脆弱性照合状態',
      '該当CVE/GHSA識別子',
      '最大CVSS',
      '修正状況 (fixStatus)',
      'CISA KEV',
      '判定根拠の概要',
      '推奨対応',
    ].map(escapeCsv).join(',')
  );

  if (report.technologies.length === 0) {
    rows.push(['明確な固有シグナルは検出されませんでした', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', '', ''].map(escapeCsv).join(','));
  } else {
    const expandedTechnologies = expandTechnologyInstances(report.technologies);
    for (const tech of expandedTechnologies) {
      const displayInfo = resolveTechAdvisoryDisplayInfo(tech);
      const evidenceSummary = (tech.evidence || [])
        .map((e) => `[${e.type}] ${e.name}: ${e.value}`)
        .join('; ');

      const advisoryIds = tech.advisories && tech.advisories.length > 0
        ? tech.advisories.map((a) => a.id).join('; ')
        : displayInfo.isDistro
        ? displayInfo.statusLabel
        : displayInfo.isLegacyFormat
        ? displayInfo.statusLabel
        : displayInfo.isZeroCoverage
        ? 'この技術の脆弱性は収録していません'
        : tech.advisoryMatchStatus === 'Needs Review' ||
          tech.offlineMatchStatus === 'Unknown Version' ||
          !tech.version
        ? displayInfo.statusLabel
        : '収録 DB 上は該当なし';

      const fixStatusText = tech.advisories && tech.advisories.length > 0
        ? Array.from(new Set(tech.advisories.map((a) => getEffectiveFixStatus(a)))).join('; ')
        : '-';

      const kevIds = tech.advisories
        ? tech.advisories.filter((a) => a.kev === true).map((a) => a.id)
        : [];
      const kevText = tech.advisories && tech.advisories.length > 0
        ? kevIds.length > 0
          ? `true (CISA KEV: ${kevIds.join('; ')})`
          : 'false'
        : '-';

      const mismatchStatusText = tech.versionIntegrity
        ? tech.versionIntegrity.status === 'match'
          ? '一致'
          : tech.versionIntegrity.status === 'mismatch'
          ? '要確認 (不一致)'
          : '判定不能'
        : '-';

      const recommendation = tech.advisories && tech.advisories.length > 0
        ? formatAdvisoryRecommendation(tech.version, tech.advisories, {
            isEol: tech.supportStatus === 'EOL',
            technologyName: tech.technology,
          })
        : tech.eolInfo?.note
        ? tech.eolInfo.note
        : tech.supportStatus === 'EOL'
        ? 'EOLのため移行・更新推奨'
        : displayInfo.isDistro
        ? `${tech.distroHint || 'Linux'} ディストリビューションのセキュリティ情報を確認${typeof displayInfo.upstreamAdvisoriesCount === 'number' ? `（参考: 上流版では ${displayInfo.upstreamAdvisoriesCount} 件）` : ''}`
        : displayInfo.isLegacyFormat
        ? '照合結果がないため、再調査で確認してください'
        : '現状維持';

      const detectionMethodText = tech.isCandidateGroup || tech.detectionMethod === 'associated'
        ? '候補・関連'
        : tech.detectionMethod === 'inferred'
        ? '連動検知'
        : '直接検出';
      const implicationTypeText = tech.implicationType || '-';
      const inferredFromText = tech.inferredFrom || '-';
      const runtimeStatusText = tech.runtimeStatus === 'confirmed'
        ? '稼働確認済'
        : tech.runtimeStatus === 'possible'
        ? '稼働可能性あり'
        : tech.runtimeStatus === 'unknown'
        ? '稼働未確認'
        : tech.runtimeStatus === 'not-applicable'
        ? '該当なし'
        : '-';

      let distroInferenceCol = '-';
      if (tech.distroInference) {
        const inf = tech.distroInference;
        const confJp = formatDistroConfidenceJp(inf.confidence);
        const relDisplay = formatDistroReleaseDisplay(tech);
        if (inf.thirdParty) {
          distroInferenceCol = inf.note || `第三者リポジトリ（${inf.thirdParty.marker}）`;
        } else if (relDisplay && relDisplay !== '推定なし') {
          distroInferenceCol = `${relDisplay}（推定・確信度 ${confJp}）`;
        } else if (inf.note) {
          distroInferenceCol = inf.note;
        } else {
          distroInferenceCol = relDisplay;
        }
      }

      let distroAssessmentCol = '-';
      if (tech.distroAdvisories && tech.distroAdvisories.cves.length > 0) {
        distroAssessmentCol = tech.distroAdvisories.cves
          .map((c) => {
            const label = formatDistroCveStatusLabel(c.distroStatus);
            const fixPart = c.fixedVersions.length > 0 ? ` 修正版 ${c.fixedVersions.join(' / ')}` : '';
            const esmPart = c.esm ? '（ESM で修正）' : '';
            return `${c.cve}: ${label}${fixPart}${esmPart}`;
          })
          .join(' / ');
      }

      rows.push(
        [
          tech.technology,
          tech.category,
          tech.version || 'バージョン不明',
          tech.versionSource || 'pattern',
          tech.distroHint || '-',
          distroInferenceCol,
          distroAssessmentCol,
          tech.confidence,
          detectionMethodText,
          implicationTypeText,
          inferredFromText,
          runtimeStatusText,
          tech.cssVersion || '-',
          tech.jsVersion || '-',
          mismatchStatusText,
          tech.eolInfo?.label || tech.supportStatus || 'Unknown',
          tech.eolDate || '-',
          displayInfo.statusLabel,
          advisoryIds,
          tech.maxCvss ?? '-',
          fixStatusText,
          kevText,
          evidenceSummary,
          recommendation,
        ].map(escapeCsv).join(',')
      );
    }
  }

  rows.push('');

  const assessedPlugins = report.technologies.flatMap((t) =>
    (t.wpPlugins || []).filter((p) => Boolean(p.assessment))
  );
  if (assessedPlugins.length > 0) {
    rows.push(['--- WordPress プラグインの照合（要確認。版はアセットの URL からの推定） ---'].map(escapeCsv).join(','));
    rows.push(
      ['プラグイン', '推定した版', '照合の状態', '収録件数', '該当件数', '内訳', '記録へのリンク']
        .map(escapeCsv)
        .join(',')
    );
    for (const plugin of assessedPlugins) {
      const assessment = plugin.assessment!;
      const summary = formatWpPluginAssessmentSummary(plugin) || '';
      const { details, links } = formatWpAssessmentCsvColumns(assessment);
      rows.push(
        [
          plugin.name,
          plugin.version || '版不明',
          summary,
          assessment.recordedCount,
          assessment.matchedCount,
          details,
          links,
        ]
          .map(escapeCsv)
          .join(',')
      );
    }
    rows.push('');
  }

  const assessedThemes = report.technologies.flatMap((t) =>
    (t.wpThemes || []).filter((th) => Boolean(th.assessment))
  );
  if (assessedThemes.length > 0) {
    rows.push(
      ['--- WordPress テーマの照合（要確認。版は style.css かアセットの URL から） ---']
        .map(escapeCsv)
        .join(',')
    );
    rows.push(
      ['テーマ', '親テーマ', '版', '版の出どころ', '照合の状態', '収録件数', '該当件数', '内訳', '記録へのリンク']
        .map(escapeCsv)
        .join(',')
    );
    for (const theme of assessedThemes) {
      const assessment = theme.assessment!;
      const summary = formatWpThemeAssessmentSummary(theme) || '';
      const versionOrigin = theme.version
        ? theme.versionSource === 'style-css'
          ? 'style.css'
          : 'アセットの URL からの推定'
        : '';
      const { details, links } = formatWpAssessmentCsvColumns(assessment);
      rows.push(
        [
          theme.name,
          theme.parentTheme || '',
          theme.version || '版不明',
          versionOrigin,
          summary,
          assessment.recordedCount,
          assessment.matchedCount,
          details,
          links,
        ]
          .map(escapeCsv)
          .join(',')
      );
    }
    rows.push('');
  }

  // 3. HTTP・セキュリティ診断結果
  rows.push(['--- セキュリティ設定診断結果 ---'].map(escapeCsv).join(','));
  rows.push(
    ['項目ID', 'カテゴリ', '診断項目名', 'ステータス', '重大度', '観測された設定', '現状・問題点の説明', '推奨対応・改善策', '参考資料URL'].map(escapeCsv).join(',')
  );

  for (const check of report.securityChecks) {
    rows.push(
      [
        check.checkId,
        check.category,
        check.name,
        check.status,
        check.severity,
        check.observed,
        check.description,
        check.recommendation,
        check.referenceUrls.join(' | '),
      ].map(escapeCsv).join(',')
    );
  }

  rows.push('');

  // 4. Cookie属性一覧
  if (report.cookies && report.cookies.length > 0) {
    rows.push(['--- 観測されたCookie属性 (値は非保持) ---'].map(escapeCsv).join(','));
    rows.push(
      ['Cookie名', 'ドメイン', 'パス', '用途分類', 'Secure', 'HttpOnly', 'SameSite', '種別', '検出された課題'].map(escapeCsv).join(',')
    );

    for (const c of report.cookies) {
      const cat = normalizeCookieCategory(c.category);
      rows.push(
        [
          c.name,
          c.domain || '',
          c.path || '',
          `${formatCookieCategory(cat)} (${cat})`,
          c.secure ? '有効' : '未設定',
          c.httpOnly ? '有効' : '未設定',
          c.sameSite || '',
          c.session ? 'セッション' : '永続',
          (c.issues || []).join('; '),
        ].map(escapeCsv).join(',')
      );
    }
  }

  return BOM + rows.join('\r\n');
}

/**
 * ブラウザ上でUTF-8 BOM付きCSVファイルをダウンロードさせる
 */
export function downloadCsvFile(report: InspectionReport, filename?: string): void {
  const csvContent = exportReportToCsv(report);
  const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
  const url = URL.createObjectURL(blob);

  const safeHostname = report.hostname.replace(/[^a-zA-Z0-9.-]/g, '_');
  const dateStr = new Date(report.inspectedAt).toISOString().slice(0, 10);
  const name = filename || `web-inspector_${safeHostname}_${dateStr}.csv`;

  const link = document.createElement('a');
  link.href = url;
  link.download = name;
  document.body.appendChild(link);
  link.click();
  document.body.removeChild(link);
  URL.revokeObjectURL(url);
}
