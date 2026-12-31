/**
 * Web Technology & Security Inspector
 * WordPress プラグイン・テーマの照合結果の表示用共有ヘルパー (src/shared/wp-plugin-display.ts) - v1.8.6 T04 / v1.8.8 T04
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

/** テーマの版取得に関する注意文（§5.2。1 回だけ表示し、HTML/Markdown 特殊記号を含めない） */
export const WP_THEME_VERSION_CAUTION =
  'テーマの版は、読み込み済みの style.css かアセットの URL から取ったもので、書き換えなどにより実際の版と違うことがあります。独自に作ったテーマが、公開されているテーマとたまたま同じ名前のこともあります。';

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
 * プラグイン・テーマ共通の照合サマリー文を生成する。
 * assessment を持たない場合や未定義のステータスの場合は null を返す。
 */
function formatWpExtensionAssessmentSummary(
  ext: WpExtensionInfo,
  kindLabel: 'プラグイン' | 'テーマ',
  versionLabel: string
): string | null {
  const assessment = ext.assessment;
  if (!assessment) {
    return null;
  }

  switch (assessment.status) {
    case 'needs-review': {
      const ver = ext.version || '不明';
      return `要確認 ${assessment.matchedCount} 件（${versionLabel} ${ver} と照合）`;
    }
    case 'no-match': {
      const ver = ext.version || '不明';
      return `${versionLabel} ${ver} に当てはまる収録済みの脆弱性は見つかりませんでした（収録 ${assessment.recordedCount} 件）`;
    }
    case 'version-unknown': {
      if (assessment.matchedCount > 0) {
        return `版不明。すべての版が対象の脆弱性 ${assessment.matchedCount} 件`;
      }
      const base = `版不明のため照合できません（収録 ${assessment.recordedCount} 件）`;
      const candidates = Array.isArray(ext.versionCandidates)
        ? ext.versionCandidates.filter(Boolean)
        : [];
      return candidates.length > 0 ? `${base}。候補 ${candidates.join('・')}` : base;
    }
    case 'not-covered':
      return `この名前の${kindLabel}の脆弱性は収録していません`;
    case 'unavailable':
      return 'データを読み込めなかったため照合できませんでした';
    default:
      return null;
  }
}

/**
 * §5.3 の 6 状態に対応したプラグイン照合サマリー文を生成する。
 * assessment を持たないプラグインや未定義のステータスの場合は null を返す。
 */
export function formatWpPluginAssessmentSummary(plugin: WpExtensionInfo): string | null {
  return formatWpExtensionAssessmentSummary(plugin, 'プラグイン', '推定した版');
}

/**
 * §5.2 の状態・版取得元に対応したテーマ照合サマリー文を生成する。
 * assessment を持たないテーマや未定義のステータスの場合は null を返す。
 */
export function formatWpThemeAssessmentSummary(theme: WpExtensionInfo): string | null {
  const versionLabel = theme.versionSource === 'style-css' ? 'style.css の版' : '推定した版';
  return formatWpExtensionAssessmentSummary(theme, 'テーマ', versionLabel);
}

/**
 * WordPress プラグイン・テーマ 1 件の HTML 表示を生成する (v1.8.6 T01 / v1.8.8 T04)
 * versionStatus を持たない保存済み履歴は従来の表記を維持する
 */
export function formatWpExtensionHtml(ext: WpExtensionInfo): string {
  const nameHtml = `<code>${escapeHtml(ext.name)}</code>`;
  const parentHtml = ext.parentTheme
    ? `（親テーマ: <code>${escapeHtml(ext.parentTheme)}</code>）`
    : '';
  if (ext.versionStatus === 'estimated') {
    if (ext.version) {
      const versionLabel = ext.versionSource === 'style-css' ? 'style.css の版' : '推定';
      return `${nameHtml} (${versionLabel} <code>${escapeHtml(ext.version)}</code>)${parentHtml}`;
    }
    return `${nameHtml} (版不明)${parentHtml}`;
  }
  if (ext.versionStatus === 'unknown') {
    const candidates = Array.isArray(ext.versionCandidates) ? ext.versionCandidates.filter(Boolean) : [];
    if (candidates.length > 0) {
      const candHtml = candidates.map((c) => `<code>${escapeHtml(c)}</code>`).join('・');
      return `${nameHtml} (版不明・候補 ${candHtml})${parentHtml}`;
    }
    return `${nameHtml} (版不明)${parentHtml}`;
  }
  const baseHtml = ext.version ? `${nameHtml} (ver: <code>${escapeHtml(ext.version)}</code>)` : nameHtml;
  return `${baseHtml}${parentHtml}`;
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
 * 照合結果で内訳を表示対象とする拡張（needs-review、または全版対象の脆弱性が 1 件以上ある version-unknown）か判定する。
 */
export function shouldShowWpExtensionMatches(ext: WpExtensionInfo): boolean {
  const assessment = ext.assessment;
  if (!assessment) {
    return false;
  }
  const matched = Array.isArray(assessment.matched) ? assessment.matched : [];
  return (
    matched.length > 0 &&
    (assessment.status === 'needs-review' ||
      (assessment.status === 'version-unknown' && assessment.matchedCount > 0))
  );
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
 * プラグイン・テーマ共通の照合結果 HTML ブロックを生成する（著作権表示は含めない）。
 */
function renderWpExtensionAssessmentHtml(
  extensions: WpExtensionInfo[] | undefined,
  formatSummary: (ext: WpExtensionInfo) => string | null,
  cautionText: string,
  includeParentTheme: boolean
): string {
  const assessed = (extensions || []).filter((ext) => Boolean(ext.assessment));
  if (assessed.length === 0) {
    return '';
  }

  const blocks = assessed
    .map((ext) => {
      const summary = formatSummary(ext);
      if (!summary || !ext.assessment) {
        return '';
      }
      const matched = Array.isArray(ext.assessment.matched) ? ext.assessment.matched : [];
      let matchesHtml = '';
      if (shouldShowWpExtensionMatches(ext)) {
        const items = matched.map((m) => {
          const text = escapeHtml(formatWpPluginMatchText(m));
          const url = buildWordfenceRecordUrl(m.id);
          const linkHtml = url ? ` ${renderSafeExternalLink(url, 'Wordfence の記録')}` : '';
          return `<li>${text}${linkHtml}</li>`;
        });
        if (ext.assessment.matchedCount > matched.length) {
          items.push(`<li>ほか ${ext.assessment.matchedCount - matched.length} 件</li>`);
        }
        matchesHtml = `<ul style="margin:2px 0 4px 16px;padding:0;">${items.join('')}</ul>`;
      }

      const parentHtml =
        includeParentTheme && ext.parentTheme
          ? `（親テーマ: <code>${escapeHtml(ext.parentTheme)}</code>）`
          : '';
      return `<div style="margin-top:4px;"><code>${escapeHtml(ext.name)}</code>${parentHtml}: ${escapeHtml(summary)}${matchesHtml}</div>`;
    })
    .filter(Boolean)
    .join('');

  if (!blocks) {
    return '';
  }

  const cautionHtml = `<div style="font-size:11px;color:var(--text-muted);margin-top:6px;">※ ${escapeHtml(cautionText)}</div>`;
  return `<div style="font-size:12px;margin-top:6px;overflow-wrap:anywhere;">${blocks}${cautionHtml}</div>`;
}

/**
 * ポップアップ詳細・ダッシュボード向けの WordPress プラグイン照合結果 HTML を生成する。
 * assessment を持つプラグインが 1 つも無い場合は空文字を返す（保存済み履歴との互換維持）。
 * 著作権表示はプラグインとテーマを合わせて 1 回とするため renderWpAdvisoryNoticeHtml に分離している。
 */
export function renderWpPluginAssessmentHtml(tech: DetectedTechnology): string {
  return renderWpExtensionAssessmentHtml(
    tech.wpPlugins,
    formatWpPluginAssessmentSummary,
    WP_PLUGIN_VERSION_CAUTION,
    false
  );
}

/**
 * ポップアップ詳細・ダッシュボード向けの WordPress テーマ照合結果 HTML を生成する。
 * assessment を持つテーマが 1 つも無い場合は空文字を返す（保存済み履歴との互換維持）。
 */
export function renderWpThemeAssessmentHtml(tech: DetectedTechnology): string {
  return renderWpExtensionAssessmentHtml(
    tech.wpThemes,
    formatWpThemeAssessmentSummary,
    WP_THEME_VERSION_CAUTION,
    true
  );
}

/**
 * プラグインとテーマを合わせた WordPress 脆弱性データの著作権表示 HTML を 1 回分生成する。
 * 表示される内訳が 1 件も無い場合、または notice が無い場合は空文字を返す。
 */
export function renderWpAdvisoryNoticeHtml(tech: DetectedTechnology): string {
  const notice = tech.wpAdvisoryData?.notice;
  if (!notice) {
    return '';
  }
  const allExtensions = [...(tech.wpPlugins || []), ...(tech.wpThemes || [])];
  let hasAnyShownMatch = false;
  let hasAnyCve = false;
  for (const ext of allExtensions) {
    if (!shouldShowWpExtensionMatches(ext) || !ext.assessment) {
      continue;
    }
    hasAnyShownMatch = true;
    for (const m of ext.assessment.matched) {
      if (m.cve) {
        hasAnyCve = true;
      }
    }
  }
  if (!hasAnyShownMatch) {
    return '';
  }

  const parts: string[] = [];
  if (notice.defiant) {
    parts.push(`<div>${renderAdvisoryNoticeEntryHtml(notice.defiant)}</div>`);
  }
  if (hasAnyCve && notice.mitre) {
    parts.push(`<div>${renderAdvisoryNoticeEntryHtml(notice.mitre)}</div>`);
  }
  if (parts.length === 0) {
    return '';
  }
  return `<div style="font-size:11px;color:var(--text-muted);margin-top:4px;overflow-wrap:anywhere;">${parts.join('')}</div>`;
}
