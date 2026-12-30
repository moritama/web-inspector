/**
 * Web Technology & Security Inspector
 * ポップアップ描画純粋関数 (src/popup/render.ts) - IMPL-03
 */

import {
  formatAdvisoryCvssLabel,
  formatAdvisoryRecommendation,
  resolveTechAdvisoryDisplayInfo,
  sortAdvisoriesByPriority,
} from '../shared/advisory-display';
import { filterDisplayEvidences } from '../shared/evidence-display';
import { formatCookieCategory, normalizeCookieCategory } from '../security/cookies';
import { escapeHtml, renderSafeExternalLink, safeHref } from '../shared/html';
import {
  getSecurityCheckDisplayBadge,
  isFindingExcludedByException,
} from '../shared/security-status';
import {
  formatDistroReleaseDisplay,
  formatDistroConfidenceJp,
  formatDistroCveStatusLabel,
} from '../shared/distro-display';
import {
  DetectedTechnology,
  InspectedCookieInfo,
  SecurityCheckResult,
  SecurityAdvisory,
  InterstitialInfo,
  InspectionCoverage,
  InspectionReport,
  WpExtensionInfo,
} from '../shared/types';
import { HEADER_UNOBSERVED_PRESCAN_REASON } from '../shared/coverage';
import { renderWpPluginAssessmentHtml } from '../shared/wp-plugin-display';

export { escapeHtml, renderSafeExternalLink, safeHref };

/**
 * WordPress プラグイン・テーマ 1 件の HTML 表示を生成する (v1.8.6 T01)
 * versionStatus を持たない保存済み履歴は従来の表記を維持する
 */
function formatWpExtensionHtml(ext: WpExtensionInfo): string {
  const nameHtml = `<code>${escapeHtml(ext.name)}</code>`;
  if (ext.versionStatus === 'estimated') {
    if (ext.version) {
      return `${nameHtml} (推定 <code>${escapeHtml(ext.version)}</code>)`;
    }
    return `${nameHtml} (版不明)`;
  }
  if (ext.versionStatus === 'unknown') {
    const candidates = Array.isArray(ext.versionCandidates) ? ext.versionCandidates.filter(Boolean) : [];
    if (candidates.length > 0) {
      const candHtml = candidates.map((c) => `<code>${escapeHtml(c)}</code>`).join('・');
      return `${nameHtml} (版不明・候補 ${candHtml})`;
    }
    return `${nameHtml} (版不明)`;
  }
  return ext.version ? `${nameHtml} (ver: <code>${escapeHtml(ext.version)}</code>)` : nameHtml;
}

export function formatCategory(cat: string): string {
  const map: Record<string, string> = {
    'web-server': 'Webサーバー',
    'programming-language': '開発言語・フレームワーク',
    'framework': 'バックエンドフレームワーク',
    'cms': 'CMS',
    'js-framework': 'JSフレームワーク',
    'js-css-library': 'JS / CSSライブラリ',
    'cdn-waf': 'CDN / WAF',
    'hosting-cloud': 'ホスティング / クラウド基盤',
    'analytics-tracking': 'アクセス解析 / タグ管理',
    'security-service': 'セキュリティ / 監視サービス',
  };
  return map[cat] || cat;
}

export function formatDetectionMethod(method?: string, isCandidateGroup?: boolean): string {
  if (isCandidateGroup || method === 'associated') {
    return '実行環境候補・関連技術 (使用を裏付ける直接証拠なし)';
  }
  if (method === 'inferred') {
    return '連動検知 (技術的依存関係に基づく推定)';
  }
  return '直接検出 (固有シグナルの観測あり)';
}

export function formatImplicationType(type?: string): string {
  switch (type) {
    case 'framework-dependency':
      return 'フレームワーク基盤依存';
    case 'possible-runtime':
      return '実行環境の候補（静的配信等の代替構成あり）';
    case 'runtime-dependency':
      return '実行時依存';
    case 'technology-association':
      return '関連技術';
    default:
      return type || '連動';
  }
}

export function formatRuntimeStatus(status?: string): string {
  switch (status) {
    case 'confirmed':
      return '稼働確認済';
    case 'possible':
      return '稼働可能性あり';
    case 'unknown':
      return '稼働状態未確認';
    case 'not-applicable':
      return '該当なし (クライアント技術)';
    default:
      return '未確認';
  }
}

export function formatFixStatus(fixStatus?: string): string {
  switch (fixStatus) {
    case 'fixed':
      return '修正版あり (fixed)';
    case 'partial':
      return '一部系列のみ修正 (partial)';
    case 'none':
      return '公式修正版なし (none)';
    case 'unknown':
      return '修正版情報なし (unknown)';
    default:
      return fixStatus || '';
  }
}

export function getAdvisorySeverityBadgeClass(severity?: string): string {
  const s = String(severity || '').toLowerCase();
  if (s === 'critical') return 'sev-critical';
  if (s === 'high') return 'sev-high';
  if (s === 'low') return 'sev-low';
  return 'sev-medium';
}

/**
 * 複数バージョン検出時の表示文字列を生成する (v1.7.0 T08 / SPEC-10)
 * 例: "1.12.4 / 3.7.1（2 つのバージョン）"
 */
export function formatMultiVersionSummary(tech: DetectedTechnology): string | null {
  if (!tech.instances || tech.instances.length < 2) return null;
  const vers = tech.instances.map((i) => i.version || '不明').join(' / ');
  return `${vers}（${tech.instances.length} つのバージョン）`;
}

/**
 * 技術詳細モーダルのHTML文字列を生成する
 */
export function renderTechModalHtml(tech: DetectedTechnology): string {
  // バージョン整合性ブロック
  let integrityHtml = '';
  if (tech.versionIntegrity) {
    const int = tech.versionIntegrity;
    const statusColor = int.status === 'match' ? 'var(--success-color)' : int.status === 'mismatch' ? 'var(--warning-color)' : 'var(--text-muted)';
    integrityHtml = `
      <div>
        <div class="detail-section-title">CSS / JavaScript バージョン整合性</div>
        <div>JavaScript: <strong>${escapeHtml(int.jsVersion || '未検出')}</strong> / CSS: <strong>${escapeHtml(int.cssVersion || '未検出')}</strong></div>
        <div style="color:${statusColor};font-weight:600;margin-top:2px;">判定: ${int.status === 'match' ? '一致 (OK)' : int.status === 'mismatch' ? '要確認 (バージョン不一致)' : '判定不能'}</div>
        <div style="font-size:11px;color:var(--text-muted);">${escapeHtml(int.detail)}</div>
      </div>
    `;
  }

  // OS リリースの推定ブロック (v1.8.1 T03, v1.8.1 T06)
  let distroInferenceHtml = '';
  if (tech.distroInference) {
    const inf = tech.distroInference;
    const confJp = formatDistroConfidenceJp(inf.confidence);
    const releaseDisplay = formatDistroReleaseDisplay(tech);
    const noteHtml = inf.note ? `<div style="font-size:11px;color:var(--text-muted);margin-top:2px;">${escapeHtml(inf.note)}</div>` : '';
    const upstreamHtml = tech.upstreamEolInfo
      ? `<div style="font-size:11px;color:var(--text-secondary);margin-top:4px;">参考（上流のサポート期間）: ${escapeHtml(tech.upstreamEolInfo.label || tech.upstreamEolInfo.status)} ${tech.upstreamEolInfo.eolDate ? `(EOL: ${escapeHtml(tech.upstreamEolInfo.eolDate)})` : ''}</div>`
      : '';

    const evidenceItems = (inf.evidence || []).map((e) => {
      return `<li><code>${escapeHtml(e.header)}</code>: ${escapeHtml(e.value)} <span style="color:var(--text-muted);">（判断トークン: <code>${escapeHtml(e.token)}</code> — ${escapeHtml(e.detail)}）</span></li>`;
    }).join('');

    distroInferenceHtml = `
      <div>
        <div class="detail-section-title">OS リリースの推定</div>
        <div>推定リリース: <strong>${escapeHtml(releaseDisplay)}</strong>（確信度: <strong>${escapeHtml(confJp)}</strong>）</div>
        ${noteHtml}
        ${upstreamHtml}
        ${evidenceItems ? `<div style="margin-top:4px;font-size:11px;"><strong>推定根拠:</strong><ul style="margin:2px 0 0 16px;padding:0;">${evidenceItems}</ul></div>` : ''}
      </div>
    `;
  }

  // ディストリでの修正状況ブロック (v1.8.1 T06)
  let distroAdvisoriesHtml = '';
  if (tech.distroAdvisories) {
    const da = tech.distroAdvisories;
    const splitNoteHtml = da.splitNote
      ? `<div style="font-size:11px;color:var(--warning-color);margin-top:4px;padding:4px 8px;background:var(--bg-surface);border-left:3px solid var(--warning-color);border-radius:2px;">${escapeHtml(da.splitNote)}</div>`
      : '';
    const otherFixedHtml = da.otherFixedCount > 0
      ? `<div style="font-size:11px;color:var(--text-muted);margin-top:6px;">ほかにディストリで修正済み ${da.otherFixedCount} 件</div>`
      : '';

    const cveItems = da.cves.map((c) => {
      const statusLabel = formatDistroCveStatusLabel(c.distroStatus);
      const fixPart = c.fixedVersions.length > 0
        ? `<span style="margin-left:8px;">修正版: <code>${escapeHtml(c.fixedVersions.join(', '))}</code></span>`
        : '';
      const esmBadge = c.esm
        ? '<span class="badge" style="background:#e0f2fe;color:#0369a1;margin-left:6px;">ESM で修正</span>'
        : '';
      return `
        <div style="margin-top:6px;padding:6px;border:1px solid var(--border-color);border-radius:4px;background:var(--bg-surface);">
          <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:4px;">
            <strong>${escapeHtml(c.cve)}</strong>
            <div>
              <span class="badge">${escapeHtml(statusLabel)}</span>
              ${esmBadge}
            </div>
          </div>
          <div style="font-size:11px;margin-top:4px;">
            ${fixPart}
          </div>
          <div style="font-size:11px;color:var(--text-secondary);margin-top:4px;">${escapeHtml(c.message)}</div>
        </div>
      `;
    }).join('');

    distroAdvisoriesHtml = `
      <div>
        <div class="detail-section-title">ディストリでの修正状況（要確認 ${da.reviewCount} 件）</div>
        ${splitNoteHtml}
        ${cveItems}
        ${otherFixedHtml}
      </div>
    `;
  }

  // EOLサポート状況ブロック
  let eolHtml = '';
  if (tech.eolInfo) {
    const eol = tech.eolInfo;
    const statusColor = eol.status === 'EOL' ? 'var(--danger-color)' : eol.status === 'Maintenance' ? 'var(--warning-color)' : 'var(--success-color)';
    const statusLabel = eol.label || eol.status;
    const recommendationText = eol.note || eol.recommendation;
    const sourceLink = eol.sourceUrl
      ? `<div>出典: ${renderSafeExternalLink(eol.sourceUrl, eol.sourceUrl, { className: 'ref-link' })}</div>`
      : '';

    eolHtml = `
      <div>
        <div class="detail-section-title">サポート状況 (EOL)</div>
        <div>ステータス: <strong style="color:${statusColor};">${escapeHtml(statusLabel)}</strong> ${eol.eolDate ? `(EOL日: ${escapeHtml(eol.eolDate)})` : ''}</div>
        <div style="font-size:11px;color:var(--accent-color);">${escapeHtml(recommendationText)}</div>
        ${sourceLink}
      </div>
    `;
  }

  // 既知脆弱性 (CVE) ブロック (v1.7.0 T04 / SPEC-03)
  let cveHtml = '';
  const displayInfo = resolveTechAdvisoryDisplayInfo(tech);
  const statusLabel = tech.offlineMatchStatus || (displayInfo.isZeroCoverage ? 'Not Covered' : 'No Match');
  const staleNotice = tech.isStale ? '<span style="color:var(--warning-color);margin-left:6px;font-size:11px;">⚠️ DB鮮度: 31日以上経過</span>' : '';

  const renderAdvisoryItemHtml = (adv: SecurityAdvisory, cardClass: string): string => {
    const sevClass = getAdvisorySeverityBadgeClass(adv.severity);
    const sevText = escapeHtml(String(adv.severity || 'medium').toUpperCase());
    const kevBadge = adv.kev
      ? `<span class="badge badge-kev">悪用確認済み（CISA KEV）${adv.kevDateAdded ? ` (${escapeHtml(adv.kevDateAdded)})` : ''}</span>`
      : '';
    const fixStatusHtml = adv.fixStatus
      ? `<span class="badge badge-fix-status" style="margin-left:8px;">${escapeHtml(formatFixStatus(adv.fixStatus))}</span>`
      : '';
    const cvssBadgeHtml =
      typeof adv.cvssScore === 'number' && Number.isFinite(adv.cvssScore)
        ? adv.cvssScore > 0
          ? `<span class="badge ${sevClass}">${escapeHtml(formatAdvisoryCvssLabel(adv))}</span>`
          : ''
        : `<span class="badge ${sevClass}">${escapeHtml(formatAdvisoryCvssLabel(adv))}</span>`;
    return `
          <div class="${cardClass}">
            <div style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:4px;">
              <strong>${escapeHtml(adv.id)}</strong>
              <div style="display:flex;align-items:center;gap:4px;flex-wrap:wrap;">
                ${kevBadge}
                <span class="badge ${sevClass}">${sevText}</span>
                ${cvssBadgeHtml}
              </div>
            </div>
            <div style="font-weight:600;margin-top:2px;">${escapeHtml(adv.title)}</div>
            <div style="font-size:11px;color:var(--text-secondary);margin-top:4px;">${escapeHtml(adv.summary)}</div>
            <div style="font-size:11px;margin-top:4px;">
              <span>影響範囲: <code>${escapeHtml(adv.affectedRange)}</code></span>
              ${adv.fixedVersion ? `<span style="margin-left:8px;color:var(--success-color);">修正版: <strong>v${escapeHtml(adv.fixedVersion)}</strong></span>` : ''}
              ${fixStatusHtml}
            </div>
            ${
              adv.referenceUrls && adv.referenceUrls.length > 0
                ? `<div style="margin-top:4px;display:flex;flex-wrap:wrap;gap:8px;">${adv.referenceUrls
                    .map((url, idx) =>
                      renderSafeExternalLink(
                        url,
                        adv.referenceUrls.length === 1
                          ? '詳細情報 (NVD / GitHub)'
                          : `詳細情報 (${idx + 1})`,
                        { className: 'ref-link' }
                      )
                    )
                    .join('')}</div>`
                : ''
            }
          </div>
        `;
  };

  if (tech.advisories && tech.advisories.length > 0) {
    const sortedAdvisories = sortAdvisoriesByPriority(tech.advisories);
    const topAdvisories = sortedAdvisories.slice(0, 5);
    const restAdvisories = sortedAdvisories.slice(5);
    const recommendationText = formatAdvisoryRecommendation(tech.version, tech.advisories, {
      isEol: tech.supportStatus === 'EOL',
      technologyName: tech.technology,
    });
    const moreHtml =
      restAdvisories.length > 0
        ? `
          <details class="advisory-more" style="margin-top:6px;">
            <summary style="cursor:pointer;font-size:11px;font-weight:600;color:var(--accent-color);">ほか ${restAdvisories.length} 件を表示</summary>
            <div style="margin-top:6px;">
              ${restAdvisories.map((adv) => renderAdvisoryItemHtml(adv, 'advisory-card advisory-more-item')).join('')}
            </div>
          </details>
        `
        : '';

    const isNeedsReviewMatch = tech.advisoryMatchStatus === 'Needs Review';
    const headingColor = isNeedsReviewMatch ? 'var(--warning-color)' : 'var(--danger-color)';
    const headingTitle = isNeedsReviewMatch
      ? `脆弱性照合結果（${escapeHtml(displayInfo.statusLabel)}）`
      : `該当する既知脆弱性 (${tech.advisories.length} 件)`;

    cveHtml = `
      <div>
        <div class="detail-section-title" style="color:${headingColor};">${headingTitle} ${staleNotice}</div>
        <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px;">照合ステータス: <strong>${escapeHtml(statusLabel)}</strong>（収録 ${displayInfo.count} 件・取得元: ${escapeHtml(displayInfo.sourcesText)}・dataVersion: ${escapeHtml(displayInfo.dataVersion)}）</div>
        <div style="font-size:11px;color:var(--accent-color);margin-bottom:6px;">推奨対応: ${escapeHtml(recommendationText)}</div>
        ${topAdvisories.map((adv) => renderAdvisoryItemHtml(adv, 'advisory-card')).join('')}
        ${moreHtml}
      </div>
    `;
  } else {
    let headingStatus = escapeHtml(statusLabel);
    let statusText = '';
    if (displayInfo.isDistro) {
      const upstreamRef =
        typeof displayInfo.upstreamAdvisoriesCount === 'number'
          ? `（参考: 上流版では ${displayInfo.upstreamAdvisoriesCount} 件該当）`
          : '';
      headingStatus = `Needs Review (${escapeHtml(statusLabel)})`;
      statusText = `${tech.distroHint || 'Linux'} のディストリビューション版です。セキュリティ修正がバックポートされている可能性があるため、バージョン番号だけでは脆弱性の有無を断定できません。${upstreamRef}（収録 ${displayInfo.count} 件・取得元: ${displayInfo.sourcesText}・dataVersion: ${displayInfo.dataVersion}）`;
    } else if (displayInfo.isLegacyFormat) {
      headingStatus = '照合結果なし（古い形式）';
      statusText = displayInfo.statusLabel;
    } else if (displayInfo.isZeroCoverage) {
      headingStatus = '収録なし (Not Covered)';
      statusText = `この技術の脆弱性は収録していません（dataVersion: ${displayInfo.dataVersion}）。`;
    } else if (statusLabel === 'Unknown Version' || tech.advisoryMatchStatus === 'Needs Review' || !tech.version) {
      headingStatus = 'Needs Review (Unknown Version)';
      statusText = `バージョン不明のため脆弱性断定を保留しています（収録 ${displayInfo.count} 件・取得元: ${displayInfo.sourcesText}・dataVersion: ${displayInfo.dataVersion}）。`;
    } else {
      headingStatus = '収録 DB 上は該当なし (No Match)';
      statusText = `収録 DB 上は該当なし（収録 ${displayInfo.count} 件・取得元: ${displayInfo.sourcesText}・dataVersion: ${displayInfo.dataVersion}）。`;
    }
    cveHtml = `
      <div>
        <div class="detail-section-title">脆弱性照合状況 (オフラインDB) ${staleNotice}</div>
        <div style="font-size:12px;">ステータス: <strong>${headingStatus}</strong></div>
        <div style="font-size:11px;color:var(--text-muted);margin-top:2px;">${escapeHtml(statusText)}</div>
      </div>
    `;
  }

  const candidateHtml = tech.isCandidateGroup && tech.candidateTechnologies
    ? `
      <div style="margin-bottom:12px;padding:10px;background:var(--bg-surface);border:1px solid var(--border-color);border-radius:6px;">
        <div style="font-weight:600;font-size:12px;color:var(--text-sub);margin-bottom:6px;">推定候補フレームワーク:</div>
        <div style="display:flex;flex-wrap:wrap;gap:6px;">
          ${tech.candidateTechnologies.map(c => `<span class="badge" style="background:var(--bg-hover);color:var(--text-main);font-size:12px;padding:3px 8px;">${escapeHtml(c)}</span>`).join('')}
        </div>
        <div style="font-size:11px;color:var(--text-muted);margin-top:8px;">
          ${escapeHtml(tech.description || '')}
        </div>
      </div>
    `
    : '';

  const websiteHtml = tech.website
    ? `<div>公式サイト: ${renderSafeExternalLink(tech.website, tech.website, { className: 'ref-link' })}</div>`
    : '';

  const multiVerSummary = formatMultiVersionSummary(tech);
  const instancesDetailHtml =
    multiVerSummary && tech.instances
      ? `
      <div>
        <div class="detail-section-title">バージョン別インスタンス (${escapeHtml(tech.technology)} ${escapeHtml(multiVerSummary)})</div>
        ${tech.instances
          .map((inst) => {
            const instEol = inst.eol ?? inst.eolInfo;
            const instEolStatus = inst.supportStatus ?? instEol?.status ?? 'Unknown';
            const instEolLabel = instEol?.label || instEolStatus;
            const instAdvs = inst.advisories || [];
            const advIds = instAdvs.map((a) => escapeHtml(a.id)).join(', ');
            const evList = (inst.evidence || [])
              .map((e) => `<li><code>[${escapeHtml(e.type)}]</code> ${escapeHtml(e.value)}</li>`)
              .join('');
            return `
          <div class="evidence-item" style="margin-bottom:6px;">
            <div><strong>v${escapeHtml(inst.version || '不明')}</strong> — EOL: <strong>${escapeHtml(instEolLabel)}</strong> / CVE: <strong>${instAdvs.length}件</strong>${advIds ? ` (${advIds})` : ''}</div>
            ${evList ? `<ul style="margin:4px 0 0 16px;padding:0;font-size:11px;">${evList}</ul>` : ''}
          </div>
        `;
          })
          .join('')}
      </div>
    `
      : '';

  const displayEvidences = filterDisplayEvidences(tech.evidence || []);
  const visibleEvidences = displayEvidences.slice(0, 3);
  const remainingEvidenceCount = displayEvidences.length - visibleEvidences.length;

  const wpExtensionsHtml =
    (tech.wpPlugins && tech.wpPlugins.length > 0) || (tech.wpThemes && tech.wpThemes.length > 0)
      ? `
      <div>
        <div class="detail-section-title">WordPress プラグイン・テーマ</div>
        ${
          tech.wpPlugins && tech.wpPlugins.length > 0
            ? `<div style="font-size:12px;margin-bottom:4px;${
                tech.wpPlugins.some((p) => p.versionStatus !== undefined) ? 'overflow-wrap:anywhere;' : ''
              }"><strong>プラグイン:</strong> ${tech.wpPlugins
                .map((p) => formatWpExtensionHtml(p))
                .join(', ')}</div>${renderWpPluginAssessmentHtml(tech)}`
            : ''
        }
        ${
          tech.wpThemes && tech.wpThemes.length > 0
            ? `<div style="font-size:12px;${
                tech.wpThemes.some((th) => th.versionStatus !== undefined) ? 'overflow-wrap:anywhere;' : ''
              }"><strong>テーマ:</strong> ${tech.wpThemes
                .map((th) => formatWpExtensionHtml(th))
                .join(', ')}</div>`
            : ''
        }
      </div>
    `
      : '';

  return `
    ${candidateHtml}
    <div>
      <div class="detail-section-title">基本情報</div>
      <div>確信度スコア: <strong>${tech.confidence}</strong> (${escapeHtml(tech.confidenceLevel.toUpperCase())})</div>
      ${multiVerSummary ? `<div>検出バージョン一覧: <strong>${escapeHtml(tech.technology)} ${escapeHtml(multiVerSummary)}</strong></div>` : ''}
      <div>代表バージョン: <strong>${tech.isCandidateGroup ? 'いずれかの可能性あり' : escapeHtml(tech.version || '不明')}</strong> ${tech.versionSource ? `[取得元: ${escapeHtml(tech.versionSource)}]` : ''}</div>
      <div>カテゴリ: ${escapeHtml(tech.isCandidateGroup ? '言語・フレームワーク候補' : formatCategory(tech.category))}</div>
      <div>検出方式: <strong>${escapeHtml(formatDetectionMethod(tech.detectionMethod, tech.isCandidateGroup))}</strong></div>
      ${tech.inferredFrom ? `<div>推論元技術: <strong>${escapeHtml(tech.inferredFrom)}</strong> ${tech.implicationType ? `(${escapeHtml(formatImplicationType(tech.implicationType))})` : ''}</div>` : ''}
      ${tech.inferencePath && tech.inferencePath.length > 1 ? `<div>推論経路: <code>${escapeHtml(tech.inferencePath.join(' → '))}</code></div>` : ''}
      <div>ランタイム状態: <strong>${escapeHtml(formatRuntimeStatus(tech.runtimeStatus))}</strong></div>
      ${tech.runtimeStatus === 'unknown' ? '<div style="font-size:11px;color:var(--text-muted);margin-top:2px;">※受動的調査の原則に基づき、サーバー内部の稼働状態を観測できないため断定を保留しています。</div>' : ''}
      ${websiteHtml}
    </div>

    ${tech.isCandidateGroup ? '' : wpExtensionsHtml}
    ${tech.isCandidateGroup ? '' : instancesDetailHtml}
    ${tech.isCandidateGroup ? '' : distroInferenceHtml}
    ${tech.isCandidateGroup ? '' : distroAdvisoriesHtml}
    ${tech.isCandidateGroup ? '' : integrityHtml}
    ${tech.isCandidateGroup ? '' : eolHtml}
    ${tech.isCandidateGroup ? '' : cveHtml}

    <div>
      <div class="detail-section-title">判定根拠 (エビデンス)</div>
      ${visibleEvidences
        .map(
          (e) => `
        <div class="evidence-item">
          <div><strong>[${escapeHtml(e.type)}]</strong> ${escapeHtml(e.name)}</div>
          <div class="detail-box">${escapeHtml(e.value)}</div>
          ${e.detail ? `<div style="font-size:11px;color:var(--text-muted);">${escapeHtml(e.detail)}</div>` : ''}
        </div>
      `
        )
        .join('')}
      ${remainingEvidenceCount > 0 ? `<div style="font-size:11px;color:var(--text-muted);margin-top:4px;">他 ${remainingEvidenceCount} 件</div>` : ''}
    </div>
  `;
}

/**
 * ポップアップのセキュリティ診断リスト行の内部HTML文字列を生成する (v1.7.1 T01)
 */
export function renderSecurityCheckRowHtml(check: SecurityCheckResult): string {
  const { badgeClass, popupLabel } = getSecurityCheckDisplayBadge(check);
  const isAccepted = isFindingExcludedByException(check);
  const exceptionBadge = isAccepted
    ? '<span class="badge" style="background:#4B5563;color:#E5E7EB;margin-right:4px;">許容済</span>'
    : '';

  return `
      <div class="item-main">
        <div class="item-texts">
          <span class="item-name">${escapeHtml(check.name)}</span>
          <span class="item-meta">${escapeHtml(check.observed)}</span>
        </div>
      </div>
      <div class="item-side">
        ${exceptionBadge}
        <span class="badge ${badgeClass}">${popupLabel}</span>
      </div>
    `;
}

/**
 * セキュリティチェック詳細モーダルのHTML文字列を生成する
 */
export function renderSecurityModalHtml(check: SecurityCheckResult): string {
  const isAccepted = isFindingExcludedByException(check);

  let exceptionSectionHtml = '';
  if (isAccepted) {
    exceptionSectionHtml = `
      <div style="background:rgba(59,130,246,0.1);border:1px solid rgba(59,130,246,0.3);border-radius:6px;padding:8px 12px;margin-top:12px;">
        <div style="display:flex;justify-content:space-between;align-items:center;">
          <div>
            <strong style="color:var(--accent-color);">🛡️ この指摘は許容設定済みです</strong>
            <div style="font-size:11px;color:var(--text-muted);margin-top:2px;">理由: ${escapeHtml(check.exceptionReason || '未指定')}</div>
          </div>
          <button id="modalRevokeExceptionBtn" class="action-btn" style="font-size:11px;padding:3px 8px;">許容を解除</button>
        </div>
      </div>
    `;
  } else if (check.status === 'warning' || check.status === 'fail') {
    exceptionSectionHtml = `
      <div style="margin-top:12px;display:flex;gap:8px;">
        <button id="modalAcceptFindingBtn" class="action-btn" style="flex:1;font-size:11px;padding:6px 10px;">
          🛡️ この指摘を許容する (リスク受容)
        </button>
        <button id="modalFalsePositiveBtn" class="action-btn" style="flex:1;font-size:11px;padding:6px 10px;">
          ❌ 誤検知として除外
        </button>
      </div>
    `;
  }

  const referencesHtml =
    check.referenceUrls && check.referenceUrls.length > 0
      ? `
    <div>
      <div class="detail-section-title">参考資料</div>
      ${check.referenceUrls
        .map((url) => renderSafeExternalLink(url, url, { className: 'ref-link' }))
        .join('')}
    </div>
  `
      : '';

  return `
    <div>
      <div class="detail-section-title">観測された値</div>
      <div class="detail-box">${escapeHtml(check.observed)}</div>
    </div>

    <div>
      <div class="detail-section-title">現状・セキュリティ上の意味</div>
      <div>${escapeHtml(check.description)}</div>
    </div>

    <div>
      <div class="detail-section-title">推奨される対応方法</div>
      <div style="color:var(--accent-color);">${escapeHtml(check.recommendation)}</div>
    </div>

    ${referencesHtml}

    ${exceptionSectionHtml}
  `;
}

/**
 * Cookie詳細モーダルのHTML文字列を生成する
 */
export function renderCookieModalHtml(cookie: InspectedCookieInfo): string {
  const catKey = normalizeCookieCategory(cookie.category);
  const catLabel = formatCookieCategory(catKey);
  return `
    <div>
      <div class="detail-section-title">属性詳細 (※値は除外)</div>
      <div>用途分類: <strong>${escapeHtml(catLabel)} (${escapeHtml(catKey)})</strong></div>
      <div>ドメイン: <strong>${escapeHtml(cookie.domain || '-')}</strong></div>
      <div>パス: <strong>${escapeHtml(cookie.path || '-')}</strong></div>
      <div>Secure: <strong>${cookie.secure ? '有効' : '無効'}</strong></div>
      <div>HttpOnly: <strong>${cookie.httpOnly ? '有効' : '無効'}</strong></div>
      <div>SameSite: <strong>${escapeHtml(cookie.sameSite || '-')}</strong></div>
      <div>有効期間: <strong>${cookie.session ? 'セッションCookie' : '永続Cookie'}</strong></div>
    </div>

    ${
      cookie.issues && cookie.issues.length > 0
        ? `
      <div>
        <div class="detail-section-title" style="color:var(--warning-color);">検出された課題</div>
        <ul style="padding-left:16px;">
          ${cookie.issues.map((iss) => `<li>${escapeHtml(iss)}</li>`).join('')}
        </ul>
      </div>
    `
        : '<div style="color:var(--success-color);">重大な属性設定の不備は検出されませんでした。</div>'
    }
  `;
}

/**
 * WAF・ボット対策確認画面が検出されたときの警告通知HTMLを生成する (v1.8.0 T04 / G6)
 *
 * @param info 検出された確認画面情報（未検出またはnull/undefinedの場合は空文字を返す）
 * @returns レンダリング用HTML文字列
 */
export function renderInterstitialNoticeHtml(info: InterstitialInfo | null | undefined): string {
  if (!info) {
    return '';
  }
  const vendor = escapeHtml(info.vendor);
  const evidenceItems = (info.evidence || [])
    .map((e) => `<li><code>${escapeHtml(e)}</code></li>`)
    .join('');

  return `<div class="notice-banner interstitial-warning-banner" role="alert" style="background: rgba(245, 158, 11, 0.15); border: 1px solid var(--warning-color, #f59e0b); border-radius: 6px; padding: 8px 10px; margin-bottom: 8px; font-size: 11px; color: var(--warning-color, #f59e0b); line-height: 1.4;">
  <div style="font-weight: 600; margin-bottom: 2px;">
    ⚠️ <strong>確認画面を診断している可能性があります</strong>
  </div>
  <div>
    このページは <strong>${vendor}</strong> の WAF・ボット対策確認画面の可能性があります。技術検出やセキュリティ診断の結果は<strong>不完全</strong>である可能性があります。
  </div>
  ${evidenceItems ? `<ul style="margin: 4px 0 0 16px; padding: 0;">${evidenceItems}</ul>` : ''}
</div>`;
}

/**
 * ポップアップの技術一覧の 1 行の中身（.item-main と .item-side）。
 * popup.ts の renderTechnologies が .item-row の innerHTML に入れる
 */
export function renderTechRowHtml(tech: DetectedTechnology): string {
  const confClass = tech.confidenceLevel === 'high' ? 'badge-high' : tech.confidenceLevel === 'medium' ? 'badge-medium' : 'badge-low';
  const confLabel = tech.confidenceLevel === 'high' ? '高' : tech.confidenceLevel === 'medium' ? '中' : '低';

  // 検出方式バッジ (IMP-18)
  let methodBadgeHtml = '';
  if (tech.isCandidateGroup || tech.detectionMethod === 'associated') {
    methodBadgeHtml = '<span class="badge badge-associated">候補</span>';
  } else if (tech.detectionMethod === 'inferred') {
    const srcText = tech.inferredFrom ? ` · ${escapeHtml(tech.inferredFrom)}` : '';
    methodBadgeHtml = `<span class="badge badge-inferred">連動${srcText}</span>`;
  } else {
    methodBadgeHtml = '<span class="badge badge-direct">直接</span>';
  }

  // ランタイム状態バッジ (IMP-18)
  let runtimeBadgeHtml = '';
  if (tech.runtimeStatus === 'unknown') {
    runtimeBadgeHtml = '<span class="badge badge-runtime-unknown">稼働未確認</span>';
  } else if (tech.runtimeStatus === 'possible') {
    runtimeBadgeHtml = '<span class="badge badge-runtime-possible">稼働可能性</span>';
  }

  // EOLバッジ
  let eolBadgeHtml = '';
  if (tech.supportStatus === 'EOL') {
    eolBadgeHtml = `<span class="badge badge-eol">${escapeHtml(tech.eolInfo?.label || 'EOL')}</span>`;
  } else if (tech.supportStatus === 'Maintenance') {
    eolBadgeHtml = `<span class="badge badge-medium">${escapeHtml(tech.eolInfo?.label || '保守')}</span>`;
  } else if (tech.eolInfo?.label) {
    eolBadgeHtml = `<span class="badge badge-high">${escapeHtml(tech.eolInfo.label)}</span>`;
  }

  // CVEバッジ・KEVバッジ (T03 / SPEC-13)
  let cveBadgeHtml = '';
  if (tech.advisories && tech.advisories.length > 0) {
    const hasKev = tech.advisories.some((a) => a.kev === true);
    const kevBadge = hasKev ? '<span class="badge badge-kev">悪用確認済み（CISA KEV）</span>' : '';
    // 要確認の製品（axios）は、一覧でも詳細と同じ「要確認 n 件」にする (v1.8.7 H8)
    const matchBadge =
      tech.advisoryMatchStatus === 'Needs Review'
        ? `<span class="badge badge-medium">要確認 ${tech.advisories.length} 件</span>`
        : `<span class="badge badge-cve">CVE ${tech.maxCvss ? `CVSS ${tech.maxCvss}` : `${tech.advisories.length}件`}</span>`;
    cveBadgeHtml = `${kevBadge}${matchBadge}`;
  }

  // 不一致バッジ
  let mismatchBadgeHtml = '';
  if (tech.versionIntegrity?.status === 'mismatch') {
    mismatchBadgeHtml = '<span class="badge badge-mismatch">不一致</span>';
  }

  // ディストリ版バッジ (H5・§3.2-5: .item-meta に置き、文字は「ディストリ版」、title に全文)
  let distroBadgeHtml = '';
  if (tech.distroHint) {
    const fullText = `ディストリ版（バックポートの可能性）: ${tech.distroHint}`;
    distroBadgeHtml = `<span class="badge badge-medium" title="${escapeHtml(fullText)}">ディストリ版</span>`;
  }

  // バージョン表示 (v1.7.0 T08 / SPEC-10: 複数バージョン検出時は「jQuery 1.12.4 / 3.7.1（2 つのバージョン）」形式で表示)
  const multiVerSummary = formatMultiVersionSummary(tech);
  const displayName = multiVerSummary ? `${tech.technology} ${multiVerSummary}` : tech.technology;
  let verLabel = tech.isCandidateGroup
    ? 'いずれかの可能性あり'
    : multiVerSummary
    ? multiVerSummary
    : tech.version
    ? /^\d/.test(tech.version)
      ? `v${tech.version}`
      : tech.version
    : 'バージョン不明';
  if (!multiVerSummary && tech.versionSource === 'runtime') {
    verLabel += ' (実行時)';
  }

  const iconText = tech.isCandidateGroup ? '？' : tech.technology.slice(0, 2).toUpperCase();
  const categoryText = tech.isCandidateGroup ? '言語・FW候補' : formatCategory(tech.category);

  return `
    <div class="item-main">
      <div class="tech-icon-badge">${escapeHtml(iconText)}</div>
      <div class="item-texts">
        <div style="display:flex;align-items:center;gap:6px;">
          <span class="item-name">${escapeHtml(displayName)}</span>
          ${methodBadgeHtml}
          ${runtimeBadgeHtml}
        </div>
        <div class="item-meta">
          <span class="item-version-badge">${escapeHtml(verLabel)}</span>
          <span>${escapeHtml(categoryText)}</span>
          ${distroBadgeHtml}
        </div>
      </div>
    </div>
    <div class="item-side">
      ${mismatchBadgeHtml}
      ${eolBadgeHtml}
      ${cveBadgeHtml}
      <span class="badge ${confClass}">${confLabel} · ${tech.confidence}</span>
    </div>
  `;
}

/**
 * ヘッダー未観測（拡張機能起動前の通信）時の案内バナーHTMLを生成する (v1.8.2 T08 / D-3)
 */
export function renderHeaderUnobservedNoticeHtml(
  coverage: InspectionCoverage | null | undefined
): string {
  if (coverage?.details?.unobservedPreScan !== true) {
    return '';
  }
  return `<div class="notice-banner header-unobserved-banner" role="status" style="background: rgba(245, 158, 11, 0.15); border: 1px solid var(--warning-color); border-radius: 6px; padding: 8px 10px; margin-bottom: 8px; font-size: 11px; color: var(--warning-color); line-height: 1.4; overflow-wrap: anywhere;">⚠️ <strong>HTTPヘッダー未取得</strong>: ${escapeHtml(HEADER_UNOBSERVED_PRESCAN_REASON)}</div>`;
}

/**
 * シークレットウィンドウ等で履歴に保存しなかったときの案内バナーHTMLを生成する (v1.8.4 T01 / H1)
 *
 * @param report 調査結果レポート（historySkipped === 'incognito' のときだけ案内を返す）
 * @returns レンダリング用HTML文字列
 */
export function renderHistorySkippedNoticeHtml(
  report: Pick<InspectionReport, 'historySkipped'> | Partial<InspectionReport> | null | undefined
): string {
  if (report?.historySkipped !== 'incognito') {
    return '';
  }
  return `<div class="notice-banner history-skipped-banner" role="status" style="background: rgba(59, 130, 246, 0.12); border: 1px solid var(--info-color, var(--accent-color, #3b82f6)); border-radius: 6px; padding: 8px 10px; margin-bottom: 8px; font-size: 11px; color: var(--info-color, var(--accent-color, #3b82f6)); line-height: 1.4; overflow-wrap: anywhere;">${escapeHtml('シークレットウィンドウのため、履歴に保存していません。')}</div>`;
}
