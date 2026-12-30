/**
 * Web Technology & Security Inspector
 * オフライン脆弱性・EOL照合エンジン (src/detection/advisory.ts)
 * 
 * 外部通信を一切行わず、ビルド時スナップショットDB (advisory-db.json) を用いて
 * 検出されたライブラリ・ソフトウェアの既知脆弱性 (CVE) およびEOL状況を完全ローカルで判定します。
 */

import {
  AdvisoryDbMetadata,
  AdvisoryDbSourceRecord,
  AdvisoryDistroSection,
  AdvisoryFixStatus,
  AdvisoryMatchStatus,
  AdvisoryProductCoverage,
  DbFreshnessLevel,
  EolInfo,
  OfflineMatchStatus,
  SecurityAdvisory,
  SupportStatus,
} from '../shared/types';
import {
  isLinuxPackageVersion,
  parseVersionParts,
  satisfiesVersionRange,
} from '../security/version-matcher';
import rawAdvisoryDb from './advisory-db.json';
import {
  AdvisoryProductPolicy,
  getAdvisoryProductPolicyByKey,
} from './advisory-product-policy';
export type { AdvisoryProductPolicy };
import {
  formatAdvisoryRecommendation,
  getEffectiveFixStatus,
  resolveRecommendedVersion,
  resolveTechAdvisoryDisplayInfo,
  sortAdvisoriesByPriority,
} from '../shared/advisory-display';
export {
  formatAdvisoryRecommendation,
  getEffectiveFixStatus,
  resolveRecommendedVersion,
  resolveTechAdvisoryDisplayInfo,
  sortAdvisoriesByPriority,
};
export type { AdvisoryDisplayInfo } from '../shared/advisory-display';

export interface LibraryVersionAdvisory {
  range: string;
  cve: string;
  ghsa?: string;
  aliases?: string[];
  severity?: 'critical' | 'high' | 'medium' | 'low' | 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  cvssScore?: number | null;
  title: string;
  fixedVersion?: string | null;
  fixStatus?: AdvisoryFixStatus;
  kev?: boolean;
  kevDateAdded?: string | null;
  summary?: string;
  advisoryUrl?: string;
  verifiedAt?: string;
  scoreSource?: string;
  origin?: string;
  sources?: string[];
}

export interface LibraryEolEntry {
  cycle: string;
  eolDate: string | null;
  status: SupportStatus;
  label?: string;
  note?: string;
}

interface LibraryEntry {
  aliases: string[];
  versions: LibraryVersionAdvisory[];
  eol: LibraryEolEntry[];
}

export interface AdvisoryDatabase {
  schemaVersion?: string;
  version?: string;
  dataVersion?: string;
  generatedAt: string;
  sources?: Array<string | AdvisoryDbSourceRecord>;
  coverage?: {
    technologies: string[];
    totalAdvisories?: number;
    byProduct?: Record<string, AdvisoryProductCoverage | number>;
  };
  advisoryCount?: number;
  productCount?: number;
  syncStatus?: 'success' | 'partial' | 'failed';
  distro?: AdvisoryDistroSection;
  libraries: Record<string, LibraryEntry>;
}

const advisoryDb = rawAdvisoryDb as unknown as AdvisoryDatabase;
export const ADVISORY_DB_VERSION = advisoryDb.dataVersion || advisoryDb.version || '不明';

export interface OfflineAdvisoryResult {
  technology: string;
  version: string | null;
  matchStatus: AdvisoryMatchStatus;
  offlineMatchStatus: OfflineMatchStatus;
  isStale: boolean;
  dbFreshness: DbFreshnessLevel;
  advisories: SecurityAdvisory[];
  maxCvss: number | null;
  eolInfo: EolInfo;
  updatedAt: string;
  warning?: string;
  /** DB内のこの技術の脆弱性収録件数 (v1.7.0 T04 / SPEC-03) */
  productAdvisoryCount?: number;
  /** この技術の脆弱性の取得元リスト (curated / OSV / NVD) (v1.7.0 T04 / SPEC-03) */
  productSources?: string[];
  /** 照合に使用したDBのdataVersion (v1.7.0 T04 / SPEC-03) */
  advisoryDataVersion?: string;
  /** ディストリビューション版のときの上流版での参考該当件数 (v1.7.0 T04 / SPEC-03) */
  upstreamAdvisoriesCount?: number;
  /** ユーザー向け脆弱性照合ステータス表示ラベル (v1.7.0 T04 / SPEC-03) */
  advisoryStatusLabel?: string;
}

/**
 * DB の sources（文字列・オブジェクト・混在・不正）を AdvisoryDbSourceRecord の配列にそろえる (v1.8.2 T06)
 */
export function normalizeAdvisoryDbSources(raw: unknown): AdvisoryDbSourceRecord[] {
  if (!Array.isArray(raw)) return [];
  const results: AdvisoryDbSourceRecord[] = [];

  for (const item of raw) {
    if (typeof item === 'string') {
      const trimmed = item.trim();
      if (!trimmed) continue;
      results.push({
        name: trimmed,
        url: null,
        ecosystem: null,
        license: null,
        retrievedAt: null,
        recordCount: null,
      });
    } else if (typeof item === 'object' && item !== null && !Array.isArray(item)) {
      const obj = item as Record<string, unknown>;
      if (typeof obj.name !== 'string') continue;
      const name = obj.name.trim();
      if (!name) continue;

      const url = typeof obj.url === 'string' && obj.url.startsWith('https://') ? obj.url : null;
      const ecosystem = typeof obj.ecosystem === 'string' ? obj.ecosystem : null;
      const license = typeof obj.license === 'string' && obj.license.length > 0 ? obj.license : null;
      const licenseNote = typeof obj.licenseNote === 'string' && obj.licenseNote.length > 0 ? obj.licenseNote : undefined;
      const retrievedAt = typeof obj.retrievedAt === 'string' && !Number.isNaN(Date.parse(obj.retrievedAt)) ? obj.retrievedAt : null;
      const recordCount = typeof obj.recordCount === 'number' && Number.isInteger(obj.recordCount) && obj.recordCount >= 0 ? obj.recordCount : null;

      results.push({
        name,
        url,
        ecosystem,
        license,
        ...(licenseNote !== undefined ? { licenseNote } : {}),
        retrievedAt,
        recordCount,
      });
    }
  }
  return results;
}

/**
 * DBスナップショットのメタデータを取得する (Rev.2.1 IMP-06 / 5.4)
 */
export function getAdvisoryDbMetadata(): AdvisoryDbMetadata {
  const libs = advisoryDb.libraries || {};
  const computedCount = Object.values(libs).reduce(
    (acc, lib) => acc + (Array.isArray(lib.versions) ? lib.versions.length : 0),
    0
  );

  const defaultSources = [
    'NIST NVD 2.0 API (Primary: nvd@nist.gov)',
    'GitHub Advisory Database (GHSA)',
    'endoflife.date API',
    'CISA KEV Catalog',
  ];
  const sourceRecords = normalizeAdvisoryDbSources(advisoryDb.sources || defaultSources);
  const sources = sourceRecords.map((s) => s.name);

  return {
    schemaVersion: advisoryDb.schemaVersion || '2.1',
    dataVersion: advisoryDb.dataVersion || advisoryDb.version || 'unknown',
    generatedAt: advisoryDb.generatedAt || new Date().toISOString(),
    sources,
    sourceRecords,
    coverage: advisoryDb.coverage || {
      technologies: Object.keys(libs),
      totalAdvisories: computedCount,
    },
    advisoryCount: advisoryDb.coverage?.totalAdvisories ?? computedCount,
    productCount: Object.keys(libs).length,
    syncStatus: advisoryDb.syncStatus || 'success',
  };
}

/**
 * DBの生成日から鮮度状態を計算する (Rev.2.1 IMP-06 / 5.8)
 * - 0〜7日: fresh
 * - 8〜30日: moderate
 * - 31日以上: stale (isStale: true)
 */
export function calculateDbFreshness(generatedAt: string): {
  isStale: boolean;
  freshness: DbFreshnessLevel;
  daysDiff: number;
} {
  const genTime = new Date(generatedAt).getTime();
  if (isNaN(genTime)) {
    return { isStale: false, freshness: 'unknown', daysDiff: 0 };
  }
  const now = Date.now();
  const daysDiff = Math.max(0, Math.floor((now - genTime) / (1000 * 60 * 60 * 24)));

  let freshness: DbFreshnessLevel = 'fresh';
  if (daysDiff > 30) {
    freshness = 'stale';
  } else if (daysDiff > 7) {
    freshness = 'moderate';
  } else {
    freshness = 'fresh';
  }

  return {
    isStale: daysDiff > 30,
    freshness,
    daysDiff,
  };
}

export interface MatchOfflineAdvisoriesOptions {
  /** Linuxディストリビューション版ヒント (SPEC-02 / T04) */
  distroHint?: string;
}

let testAdvisoryDbOverride: Partial<AdvisoryDatabase> | null = null;

/**
 * テスト用にデフォルトのオフライン脆弱性DBを一時的に差し替える
 */
export function setTestAdvisoryDatabase(db: Partial<AdvisoryDatabase> | null): void {
  testAdvisoryDbOverride = db;
}

/**
 * 現在有効な distro 節を取得する (v1.8.1 T03)
 * テスト差し替え DB が指定されている場合はその distro（無ければ null）、
 * 差し替えが無ければ同梱 DB の distro（無ければ null）。
 */
export function getActiveDistroSection(): AdvisoryDistroSection | null {
  if (testAdvisoryDbOverride !== null) {
    return testAdvisoryDbOverride.distro ?? null;
  }
  return advisoryDb.distro ?? null;
}

/**
 * 上流版による EOL を照合する（参考表示用、v1.8.1 T03）
 */
export function matchUpstreamEol(technology: string, upstreamVersion: string): EolInfo {
  const effectiveOverride = testAdvisoryDbOverride ?? undefined;
  const activeDb: AdvisoryDatabase = {
    ...advisoryDb,
    ...effectiveOverride,
    libraries: effectiveOverride?.libraries ?? advisoryDb.libraries,
  };
  const { targetKey, targetEntry } = findLibraryEntry(technology, activeDb);
  if (!targetEntry || !upstreamVersion) {
    return {
      status: 'Unknown',
      eolDate: null,
      source: 'offline-db',
      recommendation: 'この技術のEOL判定データがありません。',
    };
  }
  return matchEolPolicy(targetKey || technology, upstreamVersion, targetEntry.eol);
}

/**
 * 技術名から収録DB内の該当製品エントリを検索する内部ヘルパー
 */
function findLibraryEntry(
  technology: string,
  activeDb: AdvisoryDatabase
): { targetKey: string | null; targetEntry: LibraryEntry | null } {
  const normalized = (technology || '').toLowerCase().trim();
  if (!normalized) return { targetKey: null, targetEntry: null };

  for (const [key, entry] of Object.entries(activeDb.libraries || {})) {
    if (
      key.toLowerCase() === normalized ||
      (Array.isArray(entry.aliases) && entry.aliases.some((a) => a.toLowerCase() === normalized))
    ) {
      return { targetKey: key, targetEntry: entry };
    }
  }
  return { targetKey: null, targetEntry: null };
}

/**
 * 技術名に対応する製品固有の照合ポリシーを返す (v1.8.7 T04)
 */
export function getAdvisoryProductPolicy(
  technology: string,
  dbOverride?: Partial<AdvisoryDatabase>
): AdvisoryProductPolicy | null {
  const effectiveOverride = dbOverride ?? testAdvisoryDbOverride ?? undefined;
  const activeDb: AdvisoryDatabase = {
    ...advisoryDb,
    ...effectiveOverride,
    libraries: effectiveOverride?.libraries ?? advisoryDb.libraries,
  };
  const { targetKey } = findLibraryEntry(technology, activeDb);
  return getAdvisoryProductPolicyByKey(targetKey);
}

/**
 * 技術名に対応する収録DBの収録件数・取得元・dataVersionを取得する (v1.7.0 T04 / SPEC-03)
 */
export function getProductCoverageInfo(
  technology: string,
  dbOverride?: Partial<AdvisoryDatabase>
): {
  count: number;
  sources: string[];
  dataVersion: string;
  covered: boolean;
} {
  const effectiveOverride = dbOverride ?? testAdvisoryDbOverride ?? undefined;
  const activeDb: AdvisoryDatabase = {
    ...advisoryDb,
    ...effectiveOverride,
    libraries: effectiveOverride?.libraries ?? advisoryDb.libraries,
  };
  const dataVersion =
    activeDb.dataVersion || activeDb.version || advisoryDb.dataVersion || ADVISORY_DB_VERSION;

  const { targetKey, targetEntry } = findLibraryEntry(technology, activeDb);
  if (!targetEntry) {
    return {
      count: 0,
      sources: [],
      dataVersion,
      covered: false,
    };
  }

  const vers = Array.isArray(targetEntry.versions) ? targetEntry.versions : [];
  const srcSet = new Set<string>();

  if (
    vers.some(
      (v) =>
        v.origin === 'curated' || (Array.isArray(v.sources) && v.sources.includes('curated'))
    )
  ) {
    srcSet.add('curated');
  }
  if (vers.some((v) => Array.isArray(v.sources) && v.sources.includes('osv'))) {
    srcSet.add('OSV');
  }
  if (vers.some((v) => Array.isArray(v.sources) && v.sources.includes('nvd'))) {
    srcSet.add('NVD');
  }

  const byProductItem = targetKey ? activeDb.coverage?.byProduct?.[targetKey] : undefined;
  if (
    byProductItem &&
    typeof byProductItem === 'object' &&
    Array.isArray(byProductItem.sources) &&
    (!effectiveOverride?.libraries || byProductItem.count === vers.length)
  ) {
    for (const s of byProductItem.sources) {
      srcSet.add(s);
    }
  }

  if (vers.length > 0 && srcSet.size === 0) {
    srcSet.add('curated');
    srcSet.add('OSV');
    srcSet.add('NVD');
  }

  const count = vers.length;
  return {
    count,
    sources: Array.from(srcSet),
    dataVersion,
    covered: count > 0,
  };
}

/**
 * ディストリビューション版のバージョン文字列から、上流版として照合した場合の該当件数を参考値として計算する (v1.7.0 T04 / SPEC-03)
 */
export function countUpstreamAdvisories(
  technology: string,
  version: string | null | undefined,
  dbOverride?: Partial<AdvisoryDatabase>
): number | undefined {
  if (!version || version.trim() === '') return undefined;

  const effectiveOverride = dbOverride ?? testAdvisoryDbOverride ?? undefined;
  const activeDb: AdvisoryDatabase = {
    ...advisoryDb,
    ...effectiveOverride,
    libraries: effectiveOverride?.libraries ?? advisoryDb.libraries,
  };

  const { targetEntry } = findLibraryEntry(technology, activeDb);
  if (!targetEntry || !Array.isArray(targetEntry.versions)) return undefined;

  const stripped = version
    .trim()
    .replace(/^[a-zA-Z0-9._-]+\//, '')
    .trim()
    .replace(/^v\.?/i, '');
  const upstreamVer = stripped.split(/[-+~\s(]/)[0];
  if (!upstreamVer || parseVersionParts(upstreamVer) === null) return undefined;

  let matchedCount = 0;
  for (const adv of targetEntry.versions) {
    if (satisfiesVersionRange(upstreamVer, adv.range)) {
      matchedCount++;
    }
  }
  return matchedCount;
}

/**
 * 上流版で該当する CVE ID の一覧を取得する (v1.8.1 T06)
 */
export function listUpstreamAdvisoryCves(
  technology: string,
  version: string | null | undefined,
  dbOverride?: Partial<AdvisoryDatabase>
): string[] {
  if (!version || version.trim() === '') return [];

  const effectiveOverride = dbOverride ?? testAdvisoryDbOverride ?? undefined;
  const activeDb: AdvisoryDatabase = {
    ...advisoryDb,
    ...effectiveOverride,
    libraries: effectiveOverride?.libraries ?? advisoryDb.libraries,
  };

  const { targetEntry } = findLibraryEntry(technology, activeDb);
  if (!targetEntry || !Array.isArray(targetEntry.versions)) return [];

  const stripped = version
    .trim()
    .replace(/^[a-zA-Z0-9._-]+\//, '')
    .trim()
    .replace(/^v\.?/i, '');
  const upstreamVer = stripped.split(/[-+~\s(]/)[0];
  if (!upstreamVer || parseVersionParts(upstreamVer) === null) return [];

  const cves: string[] = [];
  const cveRegex = /^CVE-\d{4}-\d{4,}$/;

  for (const adv of targetEntry.versions) {
    if (satisfiesVersionRange(upstreamVer, adv.range)) {
      let cveId: string | undefined;
      if (adv.cve && cveRegex.test(adv.cve)) {
        cveId = adv.cve;
      } else if (Array.isArray(adv.aliases)) {
        cveId = adv.aliases.find((a) => cveRegex.test(a));
      }
      if (!cveId && adv.cve) {
        cveId = adv.cve;
      }
      if (cveId && !cves.includes(cveId)) {
        cves.push(cveId);
      }
    }
  }

  return cves;
}

/**
 * 技術名とバージョンから、オフラインデータベースを照合してCVEおよびEOL情報を取得する (Rev.2.1 IMP-06)
 *
 * @param technology 技術名 (例: "jQuery", "PHP", "Bootstrap", "Apache")
 * @param version 検出されたバージョン文字列 (例: "3.4.1", "7.4.33", "2.4.52-1ubuntu4")
 * @param dbOverride テスト・オーバーライド用カスタムDB (任意)
 * @param options 追加照合オプション (distroHintなど) (任意)
 * @returns OfflineAdvisoryResult
 */
export function matchOfflineAdvisories(
  technology: string,
  version: string | null | undefined,
  dbOverride?: Partial<AdvisoryDatabase>,
  options?: MatchOfflineAdvisoriesOptions
): OfflineAdvisoryResult {
  const effectiveOverride = dbOverride ?? testAdvisoryDbOverride ?? undefined;
  const activeDb: AdvisoryDatabase = {
    ...advisoryDb,
    ...effectiveOverride,
    libraries: effectiveOverride?.libraries ?? advisoryDb.libraries,
  };

  const now = new Date().toISOString().slice(0, 10);
  const freshnessInfo = calculateDbFreshness(activeDb.generatedAt);
  const coverageInfo = getProductCoverageInfo(technology, effectiveOverride);
  const { targetKey, targetEntry } = findLibraryEntry(technology, activeDb);

  try {
    // 0. ASP.NET (CLR バージョン) の EOL 判定 (v1.7.1 T08 / T11 修正)
    // CLR 2.0 (2.0.50727) は .NET Framework 2.0・3.0・3.5 で共通であり、3.5 SP1 は 2029-01-09 まで
    // サポートされているため、ヘッダーだけでは EOL と断定せず Unknown とする。
    const normTech = technology.trim().toLowerCase();
    if ((normTech === 'asp.net' || normTech === 'aspnet') && version && version.trim() !== '') {
      const trimmedVer = version.trim();
      const isClr1 =
        /^1\.[01](?:\.\d+)*$/i.test(trimmedVer) ||
        /\.NET Framework 1\.[01]/i.test(trimmedVer) ||
        /CLR\s+1\.[01]\b/i.test(trimmedVer);
      const isClr2 =
        /^2\.0(?:\.\d+)*$/i.test(trimmedVer) ||
        /\.NET Framework 2\.0/i.test(trimmedVer) ||
        /CLR\s+2\.0\b/i.test(trimmedVer);
      const isClr4 =
        /^4\.\d+(?:\.\d+)*$/i.test(trimmedVer) ||
        /\.NET Framework 4\.x/i.test(trimmedVer) ||
        /CLR\s+4\.0\b/i.test(trimmedVer);

      if (isClr1) {
        return {
          technology,
          version: trimmedVer,
          matchStatus: 'No Data',
          offlineMatchStatus: 'Not Covered',
          isStale: freshnessInfo.isStale,
          dbFreshness: freshnessInfo.freshness,
          advisories: [],
          maxCvss: null,
          eolInfo: {
            status: 'EOL',
            eolDate: '2009-07-14',
            source: 'Microsoft Lifecycle Policy',
            sourceUrl: 'https://learn.microsoft.com/en-us/lifecycle/products/microsoft-net-framework',
            recommendation:
              'ASP.NET (CLR 1.x / .NET Framework 1.0・1.1) はサポート終了（EOL）です。サポート中の .NET Framework 4.8 または最新の .NET への移行を推奨します。',
          },
          updatedAt: now,
          productAdvisoryCount: 0,
          productSources: [],
          advisoryDataVersion: coverageInfo.dataVersion,
          advisoryStatusLabel: 'この技術の脆弱性は収録していません',
        };
      }

      if (isClr2) {
        const clr2Detail =
          'CLR 2.0 (2.0.50727) は .NET Framework 2.0・3.0・3.5 で共通のため、ヘッダーだけでは詳細なバージョンを特定できません（.NET Framework 2.0・3.0 は 2011-07-12 にサポート終了、3.5 SP1 は 2029-01-09 までサポート）。';
        return {
          technology,
          version: trimmedVer,
          matchStatus: 'No Data',
          offlineMatchStatus: 'Not Covered',
          isStale: freshnessInfo.isStale,
          dbFreshness: freshnessInfo.freshness,
          advisories: [],
          maxCvss: null,
          eolInfo: {
            status: 'Unknown',
            eolDate: null,
            source: 'Microsoft Lifecycle Policy',
            sourceUrl: 'https://learn.microsoft.com/en-us/lifecycle/products/microsoft-net-framework',
            note: clr2Detail,
            recommendation: clr2Detail,
          },
          updatedAt: now,
          productAdvisoryCount: 0,
          productSources: [],
          advisoryDataVersion: coverageInfo.dataVersion,
          advisoryStatusLabel: 'この技術の脆弱性は収録していません',
        };
      }

      if (isClr4) {
        const clr4Detail =
          'CLR 4.0 (4.0.30319) は .NET Framework 4.0〜4.8.1 で共通のため、外部からは詳細なマイナーバージョンを特定できません。サーバー側でサポート中の .NET Framework 4.8 以降が適用されているか確認してください。';
        return {
          technology,
          version: trimmedVer,
          matchStatus: 'No Data',
          offlineMatchStatus: 'Not Covered',
          isStale: freshnessInfo.isStale,
          dbFreshness: freshnessInfo.freshness,
          advisories: [],
          maxCvss: null,
          eolInfo: {
            status: 'Unknown',
            eolDate: null,
            source: 'Microsoft Lifecycle Policy',
            sourceUrl: 'https://learn.microsoft.com/en-us/lifecycle/products/microsoft-net-framework',
            note: clr4Detail,
            recommendation: clr4Detail,
          },
          updatedAt: now,
          productAdvisoryCount: 0,
          productSources: [],
          advisoryDataVersion: coverageInfo.dataVersion,
          advisoryStatusLabel: 'この技術の脆弱性は収録していません',
        };
      }
    }

    // 1. バージョン不明時 (空またはnull、あるいは解析不能文字列) -> Unknown Version / Needs Review (SPEC-06)
    if (!version || version.trim() === '' || parseVersionParts(version) === null) {
      return {
        technology,
        version: version ? version : null,
        matchStatus: 'Needs Review',
        offlineMatchStatus: 'Unknown Version',
        isStale: freshnessInfo.isStale,
        dbFreshness: freshnessInfo.freshness,
        advisories: [],
        maxCvss: null,
        eolInfo: {
          status: 'Unknown',
          eolDate: null,
          source: 'offline-db',
          recommendation: 'バージョンが特定できないため、サポート状況および既知脆弱性を判定できません。',
        },
        updatedAt: now,
        productAdvisoryCount: coverageInfo.count,
        productSources: coverageInfo.sources,
        advisoryDataVersion: coverageInfo.dataVersion,
        advisoryStatusLabel:
          coverageInfo.count === 0
            ? 'この技術の脆弱性は収録していません'
            : `要確認（バージョン未特定・収録 ${coverageInfo.count} 件・取得元: ${coverageInfo.sources.join(' / ')}・dataVersion: ${coverageInfo.dataVersion}）`,
      };
    }

    // 2. Linuxパッケージ固有バージョンおよびディストリビューション版のバックポート考慮 (Rev.2.1 IMP-06 / 5.6 / D14 / SPEC-02 / SPEC-03)
    if (options?.distroHint) {
      const upstreamCount = countUpstreamAdvisories(technology, version, effectiveOverride);
      const upstreamNote =
        typeof upstreamCount === 'number'
          ? `（参考: 上流版では ${upstreamCount} 件該当）`
          : '';
      const distroNote = `${options.distroHint} のディストリビューション版です。セキュリティ修正がバックポートされている可能性があるため、バージョン番号だけでは脆弱性の有無を断定できません。ディストリビューションのセキュリティ情報で確認してください。${upstreamNote}`;
      return {
        technology,
        version,
        matchStatus: 'Needs Review',
        offlineMatchStatus: 'Unknown Version',
        isStale: freshnessInfo.isStale,
        dbFreshness: freshnessInfo.freshness,
        advisories: [],
        maxCvss: null,
        eolInfo: {
          status: 'Unknown',
          eolDate: null,
          source: 'offline-db',
          recommendation: distroNote,
        },
        updatedAt: now,
        warning: distroNote,
        productAdvisoryCount: coverageInfo.count,
        productSources: coverageInfo.sources,
        advisoryDataVersion: coverageInfo.dataVersion,
        upstreamAdvisoriesCount: upstreamCount,
        advisoryStatusLabel: `Needs Review${upstreamNote}`,
      };
    }

    if (isLinuxPackageVersion(version)) {
      const upstreamCount = countUpstreamAdvisories(technology, version, effectiveOverride);
      const upstreamNote =
        typeof upstreamCount === 'number'
          ? `（参考: 上流版では ${upstreamCount} 件該当）`
          : '';
      return {
        technology,
        version,
        matchStatus: 'Needs Review',
        offlineMatchStatus: 'Unknown Version',
        isStale: freshnessInfo.isStale,
        dbFreshness: freshnessInfo.freshness,
        advisories: [],
        maxCvss: null,
        eolInfo: {
          status: 'Unknown',
          eolDate: null,
          source: 'offline-db',
          recommendation: `Linuxディストリビューション固有パッケージ版 (${version}) です。ディストリビュータによるセキュリティ修正バックポートが適用されている可能性があるため、機械的断定を避けています。${upstreamNote}`,
        },
        updatedAt: now,
        warning: `Linuxディストリビューション固有パッケージのため、バックポート修正の可能性があります。${upstreamNote}`,
        productAdvisoryCount: coverageInfo.count,
        productSources: coverageInfo.sources,
        advisoryDataVersion: coverageInfo.dataVersion,
        upstreamAdvisoriesCount: upstreamCount,
        advisoryStatusLabel: `Needs Review${upstreamNote}`,
      };
    }

    // 3. カタログ未収録技術または収録0件 -> Not Covered / No Data (SPEC-03)
    if (!targetEntry || coverageInfo.count === 0) {
      return {
        technology,
        version,
        matchStatus: 'No Data',
        offlineMatchStatus: 'Not Covered',
        isStale: freshnessInfo.isStale,
        dbFreshness: freshnessInfo.freshness,
        advisories: [],
        maxCvss: null,
        eolInfo: targetEntry
          ? matchEolPolicy(targetKey || technology, version, targetEntry.eol)
          : {
              status: 'Unknown',
              eolDate: null,
              source: 'offline-db',
              recommendation: 'この技術のオフライン脆弱性・EOLカタログは未登録です。',
            },
        updatedAt: now,
        productAdvisoryCount: 0,
        productSources: [],
        advisoryDataVersion: coverageInfo.dataVersion,
        advisoryStatusLabel: 'この技術の脆弱性は収録していません',
      };
    }

    // 4. 脆弱性 (CVE / GHSA) 突合
    const policy = getAdvisoryProductPolicyByKey(targetKey);
    // CKEditor 4 等、末尾の正式版印を除いて比較すべき製品だけ比較用文字列を作る (H7 / §5.2)
    const compareVersion =
      policy?.detectedVersionSuffix && version.endsWith(policy.detectedVersionSuffix)
        ? version.slice(0, -policy.detectedVersionSuffix.length)
        : version;

    const matchedAdvisories: SecurityAdvisory[] = [];
    for (const adv of targetEntry.versions) {
      if (satisfiesVersionRange(compareVersion, adv.range)) {
        const rawSev = (adv.severity || '').toLowerCase();
        let normalizedSeverity: 'critical' | 'high' | 'medium' | 'low' = 'medium';
        if (
          rawSev === 'critical' ||
          rawSev === 'high' ||
          rawSev === 'medium' ||
          rawSev === 'low'
        ) {
          normalizedSeverity = rawSev;
        } else if (typeof adv.cvssScore === 'number') {
          if (adv.cvssScore >= 9.0) normalizedSeverity = 'critical';
          else if (adv.cvssScore >= 7.0) normalizedSeverity = 'high';
          else if (adv.cvssScore >= 4.0) normalizedSeverity = 'medium';
          else if (adv.cvssScore > 0) normalizedSeverity = 'low';
        }

        const actualCvss =
          typeof adv.cvssScore === 'number' && Number.isFinite(adv.cvssScore)
            ? adv.cvssScore
            : null;
        const fixStatus = getEffectiveFixStatus(adv);
        const kev = Boolean(adv.kev);
        const kevDateAdded = adv.kevDateAdded ?? null;

        // 参照リンクの構築 (SPEC-13: CVEがあればNVD、GHSAのみならGitHub Advisoriesを使用し NVD に GHSA ID を付けたリンクは作らない)
        const candidateIds = [
          adv.cve,
          adv.ghsa,
          ...(Array.isArray(adv.aliases) ? adv.aliases : []),
        ].filter((id): id is string => typeof id === 'string' && id.trim() !== '');

        const cveId = candidateIds.find((id) => /^CVE-\d{4}-\d+$/i.test(id));
        const ghsaId = candidateIds.find((id) => /^GHSA-[a-z0-9-]+$/i.test(id));

        const urls: string[] = [];
        if (
          adv.advisoryUrl &&
          !(adv.advisoryUrl.includes('nvd.nist.gov') && /\/GHSA-/i.test(adv.advisoryUrl))
        ) {
          urls.push(adv.advisoryUrl);
        }
        if (cveId) {
          urls.push(`https://nvd.nist.gov/vuln/detail/${cveId}`);
        } else if (ghsaId) {
          urls.push(`https://github.com/advisories/${ghsaId}`);
        }

        matchedAdvisories.push({
          id: adv.cve,
          ...(adv.aliases
            ? { aliases: adv.aliases }
            : adv.ghsa && adv.ghsa !== adv.cve
              ? { aliases: [adv.ghsa] }
              : {}),
          title: adv.title,
          severity: normalizedSeverity,
          cvssScore: actualCvss,
          affectedRange: adv.range,
          fixedVersion: adv.fixedVersion || null,
          fixStatus,
          kev,
          kevDateAdded,
          summary: adv.summary || adv.title,
          referenceUrls: Array.from(new Set(urls)),
        });
      }
    }

    // KEV → 重大度 → CVSS の順にソート (SPEC-03)
    const sortedAdvisories = sortAdvisoriesByPriority(matchedAdvisories);

    // 最大CVSSスコア計算（点数のある記録だけを対象とし、1 件も無ければ null）
    const numericScores = sortedAdvisories
      .map((a) => a.cvssScore)
      .filter((s): s is number => typeof s === 'number' && Number.isFinite(s));
    const maxCvss = numericScores.length > 0 ? Math.max(...numericScores) : null;

    // 照合ステータス決定 (Matched / No Match)
    const hasMatches = sortedAdvisories.length > 0;
    const offlineMatchStatus: OfflineMatchStatus = hasMatches ? 'Matched' : 'No Match';
    const matchStatus: AdvisoryMatchStatus = hasMatches
      ? policy?.needsReviewOnMatch
        ? 'Needs Review'
        : 'Potentially Affected'
      : 'Not Affected';

    // 5. EOL・サポート状況突合
    const eolInfo = matchEolPolicy(targetKey || technology, version, targetEntry.eol);

    const statusLabel = hasMatches
      ? policy?.needsReviewOnMatch
        ? `要確認 ${sortedAdvisories.length} 件（収録 ${coverageInfo.count} 件・取得元: ${coverageInfo.sources.join(' / ')}・dataVersion: ${coverageInfo.dataVersion}）`
        : `既知脆弱性あり (${sortedAdvisories.length}件)`
      : `収録 DB 上は該当なし（収録 ${coverageInfo.count} 件・取得元: ${coverageInfo.sources.join(' / ')}・dataVersion: ${coverageInfo.dataVersion}）`;

    return {
      technology,
      version,
      matchStatus,
      offlineMatchStatus,
      isStale: freshnessInfo.isStale,
      dbFreshness: freshnessInfo.freshness,
      advisories: sortedAdvisories,
      maxCvss,
      eolInfo,
      updatedAt: now,
      productAdvisoryCount: coverageInfo.count,
      productSources: coverageInfo.sources,
      advisoryDataVersion: coverageInfo.dataVersion,
      advisoryStatusLabel: statusLabel,
    };
  } catch (error) {
    // 照合処理エラー -> Lookup Error / Lookup Failed
    return {
      technology,
      version: version ?? null,
      matchStatus: 'Lookup Failed',
      offlineMatchStatus: 'Lookup Error',
      isStale: freshnessInfo.isStale,
      dbFreshness: freshnessInfo.freshness,
      advisories: [],
      maxCvss: null,
      eolInfo: {
        status: 'Unknown',
        eolDate: null,
        source: 'offline-db',
        recommendation: '照合処理中にエラーが発生しました。',
      },
      updatedAt: now,
      warning: error instanceof Error ? error.message : String(error),
      productAdvisoryCount: coverageInfo.count,
      productSources: coverageInfo.sources,
      advisoryDataVersion: coverageInfo.dataVersion,
      advisoryStatusLabel: '照合エラー (Lookup Failed)',
    };
  }
}


/**
 * バージョン文字列とEOLエントリリストを突合する (SPEC-04)
 */
function matchEolPolicy(
  techName: string,
  version: string,
  eolEntries: LibraryEolEntry[]
): EolInfo {
  if (!eolEntries || eolEntries.length === 0) {
    return {
      status: 'Unknown',
      eolDate: null,
      source: 'offline-db',
      recommendation: 'この技術のEOL判定データがありません。',
    };
  }

  const vParts = parseVersionParts(version);
  const major = vParts ? vParts[0] : null;
  const minor = vParts ? vParts[1] : 0;
  const majorMinor = major !== null ? `${major}.${minor}` : '';

  // 1. cycle === "major.minor" の完全一致
  if (majorMinor) {
    for (const entry of eolEntries) {
      if (entry.cycle.toLowerCase() === majorMinor) {
        return buildEolResult(techName, version, entry);
      }
    }
  }

  // 2. cycle === "major" の一致
  if (major !== null) {
    const majorStr = String(major);
    for (const entry of eolEntries) {
      if (entry.cycle.toLowerCase() === majorStr) {
        return buildEolResult(techName, version, entry);
      }
    }
  }

  // 3. "N.x" 形式は major の数値一致で判定する (1.x が 10 に一致する誤りを防止)
  if (major !== null) {
    for (const entry of eolEntries) {
      const cycle = entry.cycle.toLowerCase();
      const nxMatch = cycle.match(/^(\d+)\.x$/);
      if (nxMatch) {
        const cycleMajor = parseInt(nxMatch[1], 10);
        if (cycleMajor === major) {
          return buildEolResult(techName, version, entry);
        }
      }
    }
  }

  // 4. "N+" 形式は現行どおり
  if (major !== null) {
    for (const entry of eolEntries) {
      const cycle = entry.cycle.toLowerCase();
      if (cycle.endsWith('+')) {
        const baseCycle = cycle.replace('+', '');
        const baseParts = parseVersionParts(baseCycle);
        if (baseParts && major >= baseParts[0]) {
          return buildEolResult(techName, version, entry);
        }
      }
    }
  }

  // 5. どれにも一致しない場合:
  // 検出バージョンが、エントリ中で最も古いサイクルより古い（major.minor で比較）なら EOL
  let oldestMajor: number | null = null;
  let oldestMinor: number | null = null;

  for (const entry of eolEntries) {
    const parts = parseVersionParts(entry.cycle);
    if (!parts) continue;
    const cMajor = parts[0];
    const cMinor = parts[1];
    if (
      oldestMajor === null ||
      cMajor < oldestMajor ||
      (cMajor === oldestMajor && cMinor < (oldestMinor ?? 0))
    ) {
      oldestMajor = cMajor;
      oldestMinor = cMinor;
    }
  }

  if (major !== null && oldestMajor !== null) {
    const isOlderThanOldest =
      major < oldestMajor ||
      (major === oldestMajor && minor < (oldestMinor ?? 0));

    if (isOlderThanOldest) {
      return {
        status: 'EOL',
        eolDate: null,
        source: 'offline-db',
        recommendation:
          '公式のサポート表に掲載されていない古い系列です。サポート終了（EOL）とみなし、現行系列への移行を推奨します。',
      };
    }
  }

  // それ以外は Unknown (先頭エントリが Supported なら Supported とする既定動作は削除)
  return {
    status: 'Unknown',
    eolDate: null,
    source: 'offline-db',
    recommendation: `${techName} ${version} の正確なサポート期限は未確認です。公式ドキュメントを参照してください。`,
  };
}

function buildEolResult(techName: string, version: string, entry: LibraryEolEntry): EolInfo {
  let recommendation = '';
  if (entry.note && entry.note.trim() !== '') {
    recommendation = entry.note.trim();
  } else if (entry.status === 'EOL') {
    if (techName.toLowerCase().includes('angularjs')) {
      recommendation = `AngularJS ${version}は2022年1月に公式サポート終了（EOL）となりました。後継の修正版は提供されないため、Angularや他のモダンフレームワークへの移行を強く推奨します。`;
    } else {
      recommendation = `${techName} ${version}（${entry.cycle}系列）はサポート終了 (EOL${entry.eolDate ? `: ${entry.eolDate}` : ''}) しています。最新版への移行を強く推奨します。`;
    }
  } else if (entry.status === 'Maintenance') {
    recommendation = `${techName} ${version} は限定保守（セキュリティ修正のみ）フェーズです。次世代バージョンへの更新準備を推奨します。`;
  } else {
    recommendation = `${techName} ${version} は現在サポートされています。`;
  }

  return {
    status: entry.status,
    eolDate: entry.eolDate,
    source: 'offline-db (endoflife.date snapshot)',
    sourceUrl: `https://endoflife.date/${techName.toLowerCase()}`,
    recommendation,
    ...(entry.label ? { label: entry.label } : {}),
    ...(entry.note ? { note: entry.note } : {}),
  };
}

