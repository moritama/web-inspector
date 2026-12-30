/**
 * Web Technology & Security Inspector
 * 表示・エクスポート用アドバイザリ純粋関数 (src/shared/advisory-display.ts)
 *
 * 脆弱性 DB（advisory-db.json）を import せず、DetectedTechnology が保持する値のみから
 * 表示用・出力用の推奨アクションや収録状況ラベルを生成します (v1.8.3 T02 / F2 / H7)。
 */

import type { AdvisoryFixStatus, DetectedTechnology } from './types';
import {
  compareVersions,
  isLinuxPackageVersion,
  parseVersionParts,
} from '../security/version-matcher';

/**
 * 照合情報を持たない古い形式の履歴向けの脆弱性照合ステータス文面 (v1.8.4 H5 / §3.3)
 */
export const LEGACY_ADVISORY_STATUS_LABEL =
  'この履歴には脆弱性の照合結果がありません（古い形式のレポート）';

/**
 * 脆弱性DBの版を表示用に整形する (v1.8.4 H4 / §3.2)
 * - 空・未定義・null → '不明'
 * - 8 桁の数字（YYYYMMDD） → 'YYYY-MM-DD'
 * - それ以外 → そのまま
 */
export function formatAdvisoryDbVersion(rawVersion?: string | null): string {
  if (rawVersion === undefined || rawVersion === null || rawVersion === '') {
    return '不明';
  }
  if (/^\d{8}$/.test(rawVersion)) {
    return `${rawVersion.slice(0, 4)}-${rawVersion.slice(4, 6)}-${rawVersion.slice(6, 8)}`;
  }
  return rawVersion;
}

export interface AdvisoryDisplayInfo {
  count: number;
  sources: string[];
  sourcesText: string;
  dataVersion: string;
  upstreamAdvisoriesCount?: number;
  isDistro: boolean;
  isZeroCoverage: boolean;
  isLegacyFormat: boolean;
  statusLabel: string;
}

/**
 * UI・エクスポート共通の脆弱性収録状況・表示ラベル解決ヘルパー (v1.7.0 T04 / SPEC-03 / v1.8.3 T02)
 * DB を直接引かず、DetectedTechnology オブジェクト自身が持つ情報のみから表示用情報を導出します。
 */
export function resolveTechAdvisoryDisplayInfo(
  tech: Partial<DetectedTechnology>
): AdvisoryDisplayInfo {
  const count = typeof tech.productAdvisoryCount === 'number' ? tech.productAdvisoryCount : 0;
  const sources =
    Array.isArray(tech.productSources) && tech.productSources.length > 0
      ? tech.productSources
      : [];
  const sourcesText = sources.length > 0 ? sources.join(' / ') : 'curated / OSV / NVD';
  const dataVersion = tech.advisoryDataVersion || '不明';

  const isDistro = Boolean(
    tech.distroHint ||
      (tech.version && isLinuxPackageVersion(tech.version)) ||
      typeof tech.upstreamAdvisoriesCount === 'number'
  );

  const upstreamAdvisoriesCount =
    typeof tech.upstreamAdvisoriesCount === 'number'
      ? tech.upstreamAdvisoriesCount
      : undefined;

  const hasCount = typeof tech.productAdvisoryCount === 'number';
  // 収録なしの状態（現行の XSRF-TOKEN 候補も件数を持たずこの状態を持つ）(v1.8.5 H8)
  const hasNotCoveredStatus =
    tech.advisoryMatchStatus === 'No Data' || tech.offlineMatchStatus === 'Not Covered';
  // 件数も収録なしの状態も無い場合は、現行形式の照合結果を持たない履歴とみなす
  const lacksCurrentMatchInfo = !hasCount && !hasNotCoveredStatus;

  const advList = Array.isArray(tech.advisories) ? tech.advisories : [];
  // 既知脆弱性あり・ディストリ版は従来どおりの表示（§5.1 の 1・2 行目）とするため古い形式にしない
  const isLegacyFormat = lacksCurrentMatchInfo && advList.length === 0 && !isDistro;
  const isZeroCoverage = !lacksCurrentMatchInfo && (count === 0 || hasNotCoveredStatus);

  let statusLabel: string;
  if (advList.length > 0) {
    statusLabel =
      tech.advisoryMatchStatus === 'Needs Review'
        ? `要確認 ${advList.length} 件`
        : `既知脆弱性あり (${advList.length}件)`;
  } else if (isDistro) {
    const upNote =
      typeof upstreamAdvisoriesCount === 'number'
        ? `（参考: 上流版では ${upstreamAdvisoriesCount} 件該当）`
        : '';
    statusLabel = `Needs Review${upNote}`;
  } else if (isLegacyFormat) {
    statusLabel = LEGACY_ADVISORY_STATUS_LABEL;
  } else if (isZeroCoverage) {
    statusLabel = 'この技術の脆弱性は収録していません';
  } else if (
    tech.advisoryMatchStatus === 'Needs Review' ||
    tech.offlineMatchStatus === 'Unknown Version' ||
    !tech.version
  ) {
    statusLabel = `要確認（バージョン未特定・収録 ${count} 件・取得元: ${sourcesText}・dataVersion: ${dataVersion}）`;
  } else if (
    tech.advisoryMatchStatus === 'Lookup Failed' ||
    tech.offlineMatchStatus === 'Lookup Error'
  ) {
    statusLabel = '照合エラー (Lookup Failed)';
  } else {
    statusLabel = `収録 DB 上は該当なし（収録 ${count} 件・取得元: ${sourcesText}・dataVersion: ${dataVersion}）`;
  }

  return {
    count,
    sources,
    sourcesText,
    dataVersion,
    upstreamAdvisoriesCount,
    isDistro,
    isZeroCoverage,
    isLegacyFormat,
    statusLabel,
  };
}

/**
 * 脆弱性情報の修正ステータス実効値を解決する (SPEC-13 / v1.7.1 T11)
 * fixStatus が明示されていない場合は fixedVersion の有無から判定する
 */
export function getEffectiveFixStatus(adv: {
  fixedVersion?: string | null;
  fixStatus?: AdvisoryFixStatus;
}): AdvisoryFixStatus {
  if (
    adv.fixStatus === 'fixed' ||
    adv.fixStatus === 'partial' ||
    adv.fixStatus === 'none' ||
    adv.fixStatus === 'unknown'
  ) {
    return adv.fixStatus;
  }
  return adv.fixedVersion && adv.fixedVersion.trim() !== '' ? 'fixed' : 'none';
}

/**
 * 検出バージョンおよび該当する全アドバイザリから、最適な推奨修正バージョンを解決する
 * 
 * 1. fixedVersion が "7.4.31 / 8.0.24 / 8.1.11" のような複数ブランチ表記の場合、
 *    検出バージョンと同一系統 (メジャー・マイナー) の修正版を優先抽出します。
 * 2. 複数のアドバイザリが存在する場合 (例: Apache 2.4.49 に対して 2.4.50, 2.4.51, 2.4.52)、
 *    全てを解消できる最も高い修正版を選択します。
 * 3. fixStatus === 'none' のアドバイザリが含まれる場合はバージョン更新のみでは解消できないため null を返します。
 * 
 * @param detectedVersion 検出されたバージョン文字列 (例: "2.4.49", "8.0.10")
 * @param advisories 該当した脆弱性アドバイザリ配列
 * @returns 推奨修正バージョン文字列 (例: "8.0.24", "2.4.52")、または null
 */
export function resolveRecommendedVersion(
  detectedVersion: string | null | undefined,
  advisories: { fixedVersion?: string | null; fixStatus?: AdvisoryFixStatus }[]
): string | null {
  if (!advisories || advisories.length === 0) return null;

  // 公式修正版が存在しない脆弱性 (fixStatus === 'none') が含まれる場合は推奨版を導出しない
  if (advisories.some((adv) => getEffectiveFixStatus(adv) === 'none')) {
    return null;
  }

  const detectedParts = parseVersionParts(detectedVersion);
  const candidateVersions: string[] = [];

  for (const adv of advisories) {
    if (!adv.fixedVersion) continue;

    // スラッシュ区切りの複数ブランチ修正版を分割
    const branches = adv.fixedVersion
      .split('/')
      .map((s) => s.trim())
      .filter(Boolean);

    if (branches.length === 1) {
      candidateVersions.push(branches[0]);
    } else if (branches.length > 1) {
      if (detectedParts) {
        // 1. 同一メジャー・マイナー系列の修正版を探す (例: 8.0.10 -> 8.0.24)
        const matchMinor = branches.find((b) => {
          const bp = parseVersionParts(b);
          return bp && bp[0] === detectedParts[0] && bp[1] === detectedParts[1];
        });
        if (matchMinor) {
          candidateVersions.push(matchMinor);
          continue;
        }

        // 2. 同一メジャー系列の修正版を探す (例: 8.0.10 -> 8.x)
        const matchMajor = branches.find((b) => {
          const bp = parseVersionParts(b);
          return bp && bp[0] === detectedParts[0];
        });
        if (matchMajor) {
          candidateVersions.push(matchMajor);
          continue;
        }
      }
      // 該当系列が見つからない場合は、最も新しいブランチの修正版を採用
      const sortedBranches = [...branches].sort((a, b) => compareVersions(b, a));
      candidateVersions.push(sortedBranches[0]);
    }
  }

  if (candidateVersions.length === 0) return null;

  // 複数のアドバイザリが存在する場合、すべてを解消できる「最も高い修正バージョン」を選択
  candidateVersions.sort((a, b) => compareVersions(b, a));
  return candidateVersions[0];
}

/**
 * 脆弱性検出に対する推奨文を生成する (SPEC-13 / v1.7.1 T11 指摘 C)
 * - fixed（または partial）と none が混在する場合: 解消できる件数と修正版なしの件数を内訳表示し、移行か緩和策を案内
 * - fixStatus === 'none' のみ: 「公式の修正版はありません」と後継技術への移行・緩和策を案内
 * - fixStatus === 'unknown': 「修正版の情報が DB にありません。ベンダーの情報を確認してください」を案内（「公式の修正版はありません」は出さない）
 * - fixStatus === 'partial': 「一部の系列には修正版がありません」を含めて案内
 * - fixStatus === 'fixed': 推奨修正バージョンへのアップデートを案内
 * 
 * @param detectedVersion 検出されたバージョン文字列
 * @param advisories 該当した脆弱性アドバイザリ配列
 * @param options オプション (isEol, technologyName)
 * @returns ユーザー向け推奨アクション文面
 */
export function formatAdvisoryRecommendation(
  detectedVersion: string | null | undefined,
  advisories: { fixedVersion?: string | null; fixStatus?: AdvisoryFixStatus }[],
  options?: { isEol?: boolean; technologyName?: string }
): string {
  const isEol = options?.isEol ?? false;
  const techName = options?.technologyName ?? '';
  const isAngularJs = techName.trim().toLowerCase() === 'angularjs';

  const resolvableAdvisories = advisories.filter((a) => {
    const fs = getEffectiveFixStatus(a);
    return fs === 'fixed' || fs === 'partial';
  });
  const noneAdvisories = advisories.filter((a) => getEffectiveFixStatus(a) === 'none');
  const unknownAdvisories = advisories.filter((a) => getEffectiveFixStatus(a) === 'unknown');

  const hasNone = noneAdvisories.length > 0;
  const hasPartial = advisories.some((a) => getEffectiveFixStatus(a) === 'partial');
  const hasUnknown = unknownAdvisories.length > 0;

  // fixed（または修正版ありの partial）と none が混在する場合: 解消できる件数と修正版なしの件数を明記する
  if (resolvableAdvisories.length > 0 && hasNone) {
    const fixedTargetVer = resolveRecommendedVersion(detectedVersion, resolvableAdvisories);
    let verLabel: string;
    if (isAngularJs) {
      const finalVer =
        fixedTargetVer && compareVersions(fixedTargetVer, '1.8.3') > 0 ? fixedTargetVer : '1.8.3';
      verLabel = `最終版 ${finalVer}`;
    } else {
      verLabel = fixedTargetVer ? `v${fixedTargetVer}` : '修正版';
    }
    const alt = isAngularJs
      ? 'Angularなど'
      : 'サポート対象の後継技術・現行メジャーバージョン';
    const unknownExtra =
      unknownAdvisories.length > 0 ? `、修正版情報未確認 ${unknownAdvisories.length} 件` : '';
    return `${verLabel} で ${resolvableAdvisories.length} 件解消、残り ${noneAdvisories.length} 件は修正版なし${unknownExtra}（${alt}への移行、またはサニタイズ/CSPなどの緩和策を検討してください）。`;
  }

  if (hasNone || (advisories.length === 0 && isEol)) {
    const alt = isAngularJs ? 'Angularなど' : 'サポート対象の後継技術';
    return `公式の修正版はありません。${alt}への移行、またはサニタイズ/CSPなどの緩和策の適用を検討してください。`;
  }

  const recommendedVer = resolveRecommendedVersion(detectedVersion, advisories);

  if (hasPartial) {
    const unknownNote = hasUnknown
      ? 'なお、一部の脆弱性は修正版の情報が DB にありません。ベンダーの情報を確認してください。'
      : '';
    if (recommendedVer) {
      return `一部の系列には修正版がありません。修正済みバージョン（v${recommendedVer} 以上）への速やかなアップデート、またはサポート対象系列への移行を推奨します。${unknownNote}`;
    }
    return `一部の系列には修正版がありません。修正版が提供されている系列への移行、または緩和策の適用を検討してください。${unknownNote}`;
  }

  if (hasUnknown) {
    if (recommendedVer) {
      return `修正済みバージョン（v${recommendedVer} 以上）への速やかなアップデートを推奨します。なお、一部の脆弱性は修正版の情報が DB にありません。ベンダーの情報を確認してください。`;
    }
    return '修正版の情報が DB にありません。ベンダーの情報を確認してください。';
  }

  if (recommendedVer) {
    return `修正済みバージョン（v${recommendedVer} 以上）への速やかなアップデートを推奨します。`;
  }

  return '最新のセキュリティ修正済みバージョンへの速やかなアップデートを推奨します。';
}

/**
 * 脆弱性一覧を表示優先順位（KEV → 重大度 → CVSS降順）でソートする (v1.7.0 T04 / SPEC-03)
 * 同じ重大度では数値のスコアを持つ記録を先（降順）、スコアなし（null・undefined）の記録を後に並べる。
 */
export function sortAdvisoriesByPriority<
  T extends {
    severity?: string;
    cvssScore?: number | null;
    kev?: boolean;
    id?: string;
    cve?: string;
  },
>(advisories: T[]): T[] {
  const rankOf = (sev?: string): number => {
    const s = (sev || '').toLowerCase();
    if (s === 'critical') return 0;
    if (s === 'high') return 1;
    if (s === 'medium') return 2;
    if (s === 'low') return 3;
    return 4;
  };

  return [...advisories].sort((a, b) => {
    const aKev = Boolean(a.kev);
    const bKev = Boolean(b.kev);
    if (aKev !== bKev) return bKev ? 1 : -1;

    const rDiff = rankOf(a.severity) - rankOf(b.severity);
    if (rDiff !== 0) return rDiff;

    const aHasScore = typeof a.cvssScore === 'number' && Number.isFinite(a.cvssScore);
    const bHasScore = typeof b.cvssScore === 'number' && Number.isFinite(b.cvssScore);
    if (aHasScore && bHasScore) {
      if (b.cvssScore! !== a.cvssScore!) return b.cvssScore! - a.cvssScore!;
    } else if (aHasScore !== bHasScore) {
      return aHasScore ? -1 : 1;
    }

    const idA = a.id || a.cve || '';
    const idB = b.id || b.cve || '';
    return idB.localeCompare(idA);
  });
}

const ADVISORY_SEVERITY_LABELS: Record<string, string> = {
  critical: '緊急',
  high: '高',
  medium: '中',
  low: '低',
};

/**
 * 脆弱性記録 1 件の CVSS ラベル文字列を生成する (v1.8.7 T01)
 * - 数値の cvssScore がある場合: `CVSS ${score}`
 * - 無い場合（null / undefined）: `CVSS なし（重大度 ${label}）`
 */
export function formatAdvisoryCvssLabel(adv: {
  cvssScore?: number | null;
  severity?: string;
}): string {
  if (typeof adv.cvssScore === 'number' && Number.isFinite(adv.cvssScore)) {
    return `CVSS ${adv.cvssScore}`;
  }
  const sevKey = String(adv.severity || '').toLowerCase();
  const label = ADVISORY_SEVERITY_LABELS[sevKey] ?? '不明';
  return `CVSS なし（重大度 ${label}）`;
}

/**
 * 既知の脆弱性の指摘名のかっこの中を整形する (v1.8.8 T05)
 * 1〜3 件は全件をそのまま並べ、4 件以上は先頭 3 件と「ほか n 件」にする。
 */
export function formatAdvisoryIdListForName(ids: readonly string[]): string {
  if (ids.length <= 3) return ids.join(', ');
  return `${ids.slice(0, 3).join(', ')} ほか ${ids.length - 3} 件`;
}
