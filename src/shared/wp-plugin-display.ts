/**
 * Web Technology & Security Inspector
 * WordPress プラグインの照合結果の表示用共有ヘルパー (src/shared/wp-plugin-display.ts) - v1.8.6 T04
 *
 * 注意: このモジュールは同梱データ・advisory-db.json・wordpress-data-loader を import しない。
 */

import { escapeHtml, renderSafeExternalLink, safeHref } from './html';
import type {
  DetectedTechnology,
  WpAdvisoryNoticeEntry,
  WpExtensionInfo,
  WpPluginAdvisoryMatch,
} from './types';

/** Wordfence の記録ページの URL プレフィックス（§4.3） */
export const WORDFENCE_RECORD_URL_PREFIX = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/';

/** プラグインの版推定に関する注意文（§5.3。1 回だけ表示し、HTML/Markdown 特殊記号を含めない） */
export const WP_PLUGIN_VERSION_CAUTION =
  'プラグインの版はアセットの URL から推定したもので、サーバー側のセキュリティ修正や書き換えにより実際の版と違うことがあります。';

const UUID_REGEX = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

/**
 * 記録 ID が UUID 形式のときのみ Wordfence の記録ページ URL（小文字 UUID）を返す。
 * それ以外の値（22 文字 ID、HTML、javascript:、数値、null 等）は null を返す。
 */
export function buildWordfenceRecordUrl(id: unknown): string | null {
  if (typeof id !== 'string') {
    return null;
  }
  const trimmed = id.trim();
  if (!UUID_REGEX.test(trimmed)) {
    return null;
  }
  return `${WORDFENCE_RECORD_URL_PREFIX}${trimmed.toLowerCase()}`;
}

/**
 * §5.3 の 6 状態に対応した照合サマリー文を生成する。
 * assessment を持たないプラグインや未定義のステータスの場合は null を返す。
 */
export function formatWpPluginAssessmentSummary(plugin: WpExtensionInfo): string | null {
  const assessment = plugin.assessment;
  if (!assessment) {
    return null;
  }

  switch (assessment.status) {
    case 'needs-review': {
      const ver = plugin.version || '不明';
      return `要確認 ${assessment.matchedCount} 件（推定した版 ${ver} と照合）`;
    }
    case 'no-match': {
      const ver = plugin.version || '不明';
      return `推定した版 ${ver} に当てはまる収録済みの脆弱性は見つかりませんでした（収録 ${assessment.recordedCount} 件）`;
    }
    case 'version-unknown': {
      if (assessment.matchedCount > 0) {
        return `版不明。すべての版が対象の脆弱性 ${assessment.matchedCount} 件`;
      }
      const base = `版不明のため照合できません（収録 ${assessment.recordedCount} 件）`;
      const candidates = Array.isArray(plugin.versionCandidates)
        ? plugin.versionCandidates.filter(Boolean)
        : [];
      return candidates.length > 0 ? `${base}。候補 ${candidates.join('・')}` : base;
    }
    case 'not-covered':
      return 'この名前のプラグインの脆弱性は収録していません';
    case 'unavailable':
      return 'データを読み込めなかったため照合できませんでした';
    default:
      return null;
  }
}

/**
 * 照合内訳 1 件分のテキスト表現を生成する（エスケープ前の生文字列）。
 */
export function formatWpPluginMatchText(m: WpPluginAdvisoryMatch): string {
  const cveText = m.cve ? m.cve : 'CVE なし';
  const cvssText = typeof m.cvss === 'number' && m.cvss > 0 ? `CVSS ${m.cvss}` : 'CVSS なし';
  const patched = Array.isArray(m.patchedVersions) ? m.patchedVersions.filter(Boolean) : [];
  const patchedText = patched.length > 0 ? `修正版 ${patched.join('・')}` : '修正版の情報なし';
  return `${cveText} / ${cvssText} / ${patchedText}`;
}

/**
 * assessment を持つプラグインが 1 つ以上含まれているか判定する。
 */
export function hasWpPluginAssessments(tech: Pick<DetectedTechnology, 'wpPlugins'>): boolean {
  return Boolean(tech.wpPlugins && tech.wpPlugins.some((p) => Boolean(p.assessment)));
}

/**
 * 1 件の著作権表記とライセンスリンク（https のみ）の HTML を生成する。
 */
function renderAdvisoryNoticeEntryHtml(entry: WpAdvisoryNoticeEntry): string {
  const text = `${escapeHtml(entry.notice)} ${escapeHtml(entry.license)}`;
  const safeUrl = safeHref(entry.licenseUrl);
  return safeUrl ? `${text} ${renderSafeExternalLink(safeUrl, '利用条件')}` : text;
}

/**
 * ポップアップ詳細・ダッシュボード向けの WordPress プラグイン照合結果 HTML を生成する。
 * assessment を持つプラグインが 1 つも無い場合は空文字を返す（保存済み履歴との互換維持）。
 */
export function renderWpPluginAssessmentHtml(tech: DetectedTechnology): string {
  const plugins = tech.wpPlugins || [];
  const assessedPlugins = plugins.filter((p) => Boolean(p.assessment));
  if (assessedPlugins.length === 0) {
    return '';
  }

  let hasAnyShownMatch = false;
  let hasAnyCve = false;

  const pluginBlocks = assessedPlugins
    .map((plugin) => {
      const summary = formatWpPluginAssessmentSummary(plugin);
      if (!summary || !plugin.assessment) {
        return '';
      }
      const matched = Array.isArray(plugin.assessment.matched) ? plugin.assessment.matched : [];
      const shouldShowMatches =
        matched.length > 0 &&
        (plugin.assessment.status === 'needs-review' ||
          (plugin.assessment.status === 'version-unknown' && plugin.assessment.matchedCount > 0));

      let matchesHtml = '';
      if (shouldShowMatches) {
        hasAnyShownMatch = true;
        const items = matched.map((m) => {
          if (m.cve) {
            hasAnyCve = true;
          }
          const text = escapeHtml(formatWpPluginMatchText(m));
          const url = buildWordfenceRecordUrl(m.id);
          const linkHtml = url ? ` ${renderSafeExternalLink(url, 'Wordfence の記録')}` : '';
          return `<li>${text}${linkHtml}</li>`;
        });
        if (plugin.assessment.matchedCount > matched.length) {
          items.push(`<li>ほか ${plugin.assessment.matchedCount - matched.length} 件</li>`);
        }
        matchesHtml = `<ul style="margin:2px 0 4px 16px;padding:0;">${items.join('')}</ul>`;
      }

      return `<div style="margin-top:4px;"><code>${escapeHtml(plugin.name)}</code>: ${escapeHtml(summary)}${matchesHtml}</div>`;
    })
    .filter(Boolean)
    .join('');

  if (!pluginBlocks) {
    return '';
  }

  const cautionHtml = `<div style="font-size:11px;color:var(--text-muted);margin-top:6px;">※ ${escapeHtml(WP_PLUGIN_VERSION_CAUTION)}</div>`;

  let noticeHtml = '';
  const notice = tech.wpAdvisoryData?.notice;
  if (hasAnyShownMatch && notice) {
    const parts: string[] = [];
    if (notice.defiant) {
      parts.push(`<div>${renderAdvisoryNoticeEntryHtml(notice.defiant)}</div>`);
    }
    if (hasAnyCve && notice.mitre) {
      parts.push(`<div>${renderAdvisoryNoticeEntryHtml(notice.mitre)}</div>`);
    }
    if (parts.length > 0) {
      noticeHtml = `<div style="font-size:11px;color:var(--text-muted);margin-top:4px;">${parts.join('')}</div>`;
    }
  }

  return `<div style="font-size:12px;margin-top:6px;overflow-wrap:anywhere;">${pluginBlocks}${cautionHtml}${noticeHtml}</div>`;
}
