/**
 * Web Technology & Security Inspector
 * 拡張技術検出エンジン (src/detection/engine.ts) - Version 1.1.0
 * JavaScript実行時バージョン、CSS解析、整合性確認、EOL・CVE照合を統合
 */

import { getActiveDistroSection, listUpstreamAdvisoryCves, matchOfflineAdvisories, matchUpstreamEol } from './advisory';
import { inferDistroFromHeaders, judgeDistroEol } from './distro-inference';
import { assessDistroAdvisories } from './distro-advisory';
import {
  CookieScope,
  DetectedTechnology,
  DistroProduct,
  DomSignals,
  Evidence,
  EvidenceType,
  NetworkSignals,
  SecurityAdvisory,
  TechnologyInstance,
  VersionIntegrityInfo,
  VersionMismatchStatus,
  WpExtensionInfo,
} from '../shared/types';
import { stripUrlQueryAndFragment } from '../shared/identity';
import { compareVersions } from '../security/version-matcher';
import { calculateConfidence } from './confidence';
import { ALL_TECHNOLOGY_RULES, TechnologyRule } from './rules';
import { filterDisplayEvidences, isGenericClassEvidence } from '../shared/evidence-display';

export { filterDisplayEvidences, isGenericClassEvidence };

/** 1技術あたりのインスタンス保持上限 (v1.7.0 T08 / SPEC-10) */
const MAX_TECHNOLOGY_INSTANCES = 5;

/** 1技術あたりのエビデンス保持上限 (v1.7.0 IMPL-06 / v1.7.1 T09 J) */
const MAX_EVIDENCE_PER_TECH = 20;

/**
 * 相対アセットURLをページURL基準の絶対URLに解決する（解決不能な場合は元の文字列を返す）
 */
function resolveAssetUrlAgainstPage(rawUrl: string, pageUrl?: string): string {
  const trimmed = (rawUrl || '').trim();
  if (!trimmed) return '';
  if (/^https?:\/\//i.test(trimmed)) return trimmed;
  if (pageUrl && /^https?:\/\//i.test(pageUrl)) {
    try {
      return new URL(trimmed, pageUrl).href;
    } catch {
      return trimmed;
    }
  }
  return trimmed;
}

/**
 * Bootstrap 6 のレスポンシブ接頭辞付きクラス（lg:d-none, xl:container, lg:navbar-expand, lg:gap-1 等）かどうかを判定する (v1.7.1 T09 / N5)
 */
export function isBootstrapResponsiveClassToken(token: string): boolean {
  const trimmed = token.trim();
  if (!trimmed) return false;
  return /^(?:sm|md|lg|xl|2xl):(?:container(?:-fluid|-(?:sm|md|lg|xl|xxl))?|d-(?:none|inline|inline-block|block|grid|inline-grid|table|table-cell|table-row|flex|inline-flex)|navbar(?:-expand)?(?:-[a-z0-9-]+)?|gap-\d+|row-gap-\d+|column-gap-\d+|flex-(?:row|column|row-reverse|column-reverse|wrap|nowrap|wrap-reverse|fill|grow-\d+|shrink-\d+|stretch)|(?:m|p)[tbesxy]?-(?:auto|\d+)|col(?:-(?:auto|\d+))?|offset-\d+|g[xy]?-\d+|align-(?:items|self|content)-[a-z-]+|justify-content-[a-z-]+|order-(?:first|last|\d+)|float-(?:start|end|none)|fs-(?:[1-6]|sm|md|lg|xl)|fw-[a-z]+|lh-[1a-z]+|text-(?:start|end|center|wrap|nowrap)|vstack|hstack)$/i.test(
    trimmed
  );
}

/**
 * クラス文字列から Bootstrap 6 のレスポンシブ接頭辞クラスを除外した文字列を返す (v1.7.1 T09 / N5)
 */
function stripBootstrapResponsiveClasses(snippet: string): string {
  return snippet
    .split(/\s+/)
    .filter((token) => token.length > 0 && !isBootstrapResponsiveClassToken(token))
    .join(' ');
}

/**
 * WordPress コアバージョンとして妥当なバージョン文字列かどうかを判定する (v1.7.1 T09 / K, E4)
 * （タイムスタンプやハッシュ値、1.x/2.x 等のサードパーティライブラリバージョンを除外）
 */
function isValidWordPressCoreVersion(ver: string): boolean {
  const trimmed = ver.trim();
  if (!trimmed) return false;
  // WordPress 3.x 〜 9.x (または 3.0 以降の x.y / x.y.z / x.y-beta 等)
  if (!/^[3-9]\.\d+(?:\.\d+)?(?:-(?:alpha|beta|rc)[0-9A-Za-z.-]*)?$/i.test(trimmed)) {
    return false;
  }
  return true;
}

/**
 * WordPress の wp-includes 配下のうち、独自バージョンを持つ同梱サードパーティライブラリかどうかを判定する
 */
function isWordPressBundledThirdPartyAsset(url: string): boolean {
  return /\/wp-includes\/js\/(?:jquery\/|underscore|backbone|lodash|moment|tinymce\/|mediaelement\/|twemoji|clipboard|hoverIntent|imagesloaded|masonry|plupload\/|swfupload\/|thickbox\/|jcrop\/|imgareaselect\/|codemirror\/|colorpicker\/|farbtastic|iris|json2|sack|schedule|suggest|wp-ajax-response|dist\/)/i.test(
    url
  );
}

/** WordPress の wp-includes 配下で ?ver= を使う対象ライブラリルールID (v1.8.7 T03) */
const WP_BUNDLED_LIBRARY_RULE_IDS = new Set(['jquery-ui', 'jquery-migrate', 'underscore']);

/**
 * WordPress 同梱ライブラリの /wp-includes/js/ 配下の ?ver= が WordPress 本体の版と同じなら除外する (v1.8.7 T03)
 */
function isWpBundledLibraryVersionDistinctFromCore(
  ruleId: string,
  scriptSrc: string,
  version: string,
  results: DetectedTechnology[]
): boolean {
  if (!WP_BUNDLED_LIBRARY_RULE_IDS.has(ruleId) || !/\/wp-includes\/js\//i.test(scriptSrc)) {
    return true;
  }
  const wp = results.find((r) => r.technology === 'WordPress');
  if (!wp) return true;
  const wpVersions = new Set(
    [wp.version, ...(wp.instances ?? []).map((i) => i.version)].filter(
      (x): x is string => typeof x === 'string'
    )
  );
  return !wpVersions.has(version);
}

/** WordPress プラグイン・テーマ配下の同梱ライブラリ用フォルダ名（規則 5） */
const WP_BUNDLED_VENDOR_DIRS = new Set([
  'lib',
  'libs',
  'library',
  'libraries',
  'vendor',
  'vendors',
  'node_modules',
  'third-party',
  'bower_components',
]);

/**
 * WordPress プラグイン・テーマの ?ver= がバージョン番号らしい形かを判定する（規則 1〜3）
 */
function isWpExtensionVersionShaped(v: string): boolean {
  // 規則 1: 点で区切った数字（点を 1 つ以上）。v 1 文字の接頭辞と、末尾のプレリリースの印は許す
  if (!/^v?\d+(?:\.\d+)+(?:[-_.+]?(?:alpha|beta|rc|dev|pre|pl|p|a|b)\.?\d*)?$/i.test(v)) {
    return false;
  }
  // 規則 2: 点を含まない数字だけ
  if (/^\d+$/.test(v)) {
    return false;
  }
  // 規則 3: 先頭の数字が 8 桁以上
  if (/^v?\d{8,}/i.test(v)) {
    return false;
  }
  return true;
}

/**
 * /plugins/<slug>/ または /themes/<slug>/ より後ろのフォルダ名が同梱ライブラリ置き場に当たるかを判定する（規則 5）
 */
function isWpBundledVendorDirPath(cleanPath: string, restStartIndex: number): boolean {
  const rest = cleanPath.slice(restStartIndex);
  const segments = rest.split('/');
  if (segments.length <= 1) {
    return false;
  }
  // 最後の要素（ファイル名）を除いたフォルダ名のみを検査する
  return segments.slice(0, -1).some((seg) => WP_BUNDLED_VENDOR_DIRS.has(seg.toLowerCase()));
}

interface WpExtensionCollectorEntry {
  /** 最初に見つかった slug の綴り */
  name: string;
  /** 見つかった順の ver 値 → 全出現が規則 5 に当たるなら true */
  verMap: Map<string, boolean>;
}

/**
 * DOM シグナル内のアセット URL 群から WordPress のプラグインおよびテーマの名前を収集し、版を推定する (v1.7.1 T09 / K, v1.8.6 T01)
 */
export function extractWordPressExtensions(
  dom?: DomSignals,
  coreVersion?: string | null
): {
  wpPlugins: WpExtensionInfo[];
  wpThemes: WpExtensionInfo[];
} {
  if (!dom) {
    return { wpPlugins: [], wpThemes: [] };
  }

  const candidateUrls: string[] = [
    ...(Array.isArray(dom.rawScriptUrls) ? dom.rawScriptUrls : []),
    ...(Array.isArray(dom.scriptUrls) ? dom.scriptUrls : []),
    ...(Array.isArray(dom.rawLinkUrls) ? dom.rawLinkUrls.map((l) => l?.href) : []),
    ...(Array.isArray(dom.linkUrls) ? dom.linkUrls.map((l) => l?.href) : []),
    ...(Array.isArray(dom.cssAssets) ? dom.cssAssets.map((c) => c?.href) : []),
    ...(Array.isArray(dom.resourceEntries) ? dom.resourceEntries.map((r) => r?.url) : []),
    ...(Array.isArray(dom.domResourceUrls) ? dom.domResourceUrls : []),
  ];

  const extractVerParam = (rawUrl: string): string | null => {
    const m = rawUrl.match(/[?&]ver=([^&#\s]+)/i);
    if (!m || !m[1]) return null;
    try {
      const decoded = decodeURIComponent(m[1]).trim();
      return decoded.length > 0 && decoded.length <= 32 ? decoded : null;
    } catch {
      const raw = m[1].trim();
      return raw.length > 0 && raw.length <= 32 ? raw : null;
    }
  };

  // 本体の版の集合（引数の coreVersion と /wp-includes/ 配下の ?ver=）
  const coreVersions = new Set<string>();
  if (typeof coreVersion === 'string' && coreVersion.trim().length > 0) {
    coreVersions.add(coreVersion.trim());
  }
  for (const rawUrl of candidateUrls) {
    if (!rawUrl || typeof rawUrl !== 'string') continue;
    if (/\/wp-includes\//i.test(rawUrl) && !isWordPressBundledThirdPartyAsset(rawUrl)) {
      const ver = extractVerParam(rawUrl);
      if (ver) {
        coreVersions.add(ver);
      }
    }
  }
  // プレリリース表記（例: 7.2-beta4-65314）は末尾のビルド番号を落とした版も本体の版に加える
  for (const v of Array.from(coreVersions)) {
    const preMatch = v.match(/^(\d+(?:\.\d+)*-(?:alpha|beta|rc)\d*)-\d+$/i);
    if (preMatch && preMatch[1]) {
      coreVersions.add(preMatch[1]);
    }
  }

  const pluginsMap = new Map<string, WpExtensionCollectorEntry>();
  const themesMap = new Map<string, WpExtensionCollectorEntry>();

  const collectExtensionUrl = (
    rawUrl: string,
    cleanPath: string,
    regex: RegExp,
    targetMap: Map<string, WpExtensionCollectorEntry>
  ): void => {
    const match = cleanPath.match(regex);
    if (!match || !match[1] || match.index === undefined) return;
    const slug = match[1];
    const key = slug.toLowerCase();
    let entry = targetMap.get(key);
    if (!entry) {
      entry = { name: slug, verMap: new Map<string, boolean>() };
      targetMap.set(key, entry);
    }
    const ver = extractVerParam(rawUrl);
    if (ver === null) return;
    const isRule5 = isWpBundledVendorDirPath(cleanPath, match.index + match[0].length);
    if (!entry.verMap.has(ver)) {
      entry.verMap.set(ver, isRule5);
    } else if (!isRule5) {
      // 同じ値が規則 5 に当たらない URL でも見つかった場合は除外しない
      entry.verMap.set(ver, false);
    }
  };

  for (const rawUrl of candidateUrls) {
    if (!rawUrl || typeof rawUrl !== 'string') continue;
    const cleanPath = rawUrl.split(/[?#]/, 1)[0];
    collectExtensionUrl(rawUrl, cleanPath, /\/wp-content\/plugins\/([a-zA-Z0-9._-]+)\//i, pluginsMap);
    collectExtensionUrl(rawUrl, cleanPath, /\/wp-content\/themes\/([a-zA-Z0-9._-]+)\//i, themesMap);
  }

  // 規則 6: 本体の版が 1 つも分からないときだけ、2 つ以上の slug が共通で持つ値を除く
  const sharedValuesWhenCoreUnknown = new Set<string>();
  if (coreVersions.size === 0) {
    const valueSlugCounts = new Map<string, number>();
    const countMapSlugs = (map: Map<string, WpExtensionCollectorEntry>): void => {
      for (const entry of map.values()) {
        for (const [ver, isRule5] of entry.verMap.entries()) {
          if (!isRule5 && isWpExtensionVersionShaped(ver)) {
            valueSlugCounts.set(ver, (valueSlugCounts.get(ver) ?? 0) + 1);
          }
        }
      }
    };
    countMapSlugs(pluginsMap);
    countMapSlugs(themesMap);
    for (const [ver, count] of valueSlugCounts.entries()) {
      if (count >= 2) {
        sharedValuesWhenCoreUnknown.add(ver);
      }
    }
  }

  const finalizeExtensions = (map: Map<string, WpExtensionCollectorEntry>): WpExtensionInfo[] => {
    const result: WpExtensionInfo[] = [];
    for (const entry of map.values()) {
      const remaining: string[] = [];
      for (const [ver, isRule5] of entry.verMap.entries()) {
        if (
          isWpExtensionVersionShaped(ver) &&
          !isRule5 &&
          !coreVersions.has(ver) &&
          !sharedValuesWhenCoreUnknown.has(ver)
        ) {
          remaining.push(ver);
        }
      }
      if (remaining.length === 1) {
        result.push({
          name: entry.name,
          version: remaining[0],
          versionStatus: 'estimated',
        });
      } else if (remaining.length >= 2) {
        result.push({
          name: entry.name,
          versionStatus: 'unknown',
          versionCandidates: remaining.slice(0, 5),
        });
      } else {
        result.push({
          name: entry.name,
          versionStatus: 'unknown',
        });
      }
    }
    return result;
  };

  return {
    wpPlugins: finalizeExtensions(pluginsMap),
    wpThemes: finalizeExtensions(themesMap),
  };
}

/**
 * ASP.NET の X-AspNet-Version ヘッダー値（CLRバージョン）を表示用文字列に変換する (v1.7.1 T08 / 指摘D)
 */
export function formatAspNetClrVersion(rawVersion: string): string {
  const trimmed = rawVersion.trim();
  if (/^4\.0(?:\.\d+)?$/.test(trimmed) || /^4\.\d+(?:\.\d+)*$/.test(trimmed)) {
    return `.NET Framework 4.x（CLR ${trimmed}）`;
  }
  if (/^2\.0(?:\.\d+)?$/.test(trimmed) || /^2\.\d+(?:\.\d+)*$/.test(trimmed)) {
    return `.NET Framework 2.0〜3.5（CLR ${trimmed}）`;
  }
  if (/^1\.1(?:\.\d+)?$/.test(trimmed)) {
    return `.NET Framework 1.1（CLR ${trimmed}）`;
  }
  if (/^1\.0(?:\.\d+)?$/.test(trimmed)) {
    return `.NET Framework 1.0（CLR ${trimmed}）`;
  }
  return trimmed;
}

interface EvidenceEntry {
  evidence: Evidence;
  version: string | null;
  versionSource?: string;
  distroHint?: string;
}

export interface DetectionInput {
  url: string;
  dom: DomSignals;
  network?: NetworkSignals;
  runtimeVersions?: Record<string, string | null>;
}

/** 実行時バージョンと根拠名・表示ラベルの対応表（rule.id をキーにする） */
const RUNTIME_VERSION_SPECS: Record<string, { evidenceName: string; label?: string }> = {
  jquery: { evidenceName: 'window.jQuery.fn.jquery', label: 'jQuery' },
  vue: { evidenceName: 'window.Vue.version', label: 'Vue' },
  lodash: { evidenceName: 'window._.VERSION', label: 'Lodash' },
  moment: { evidenceName: 'window.moment.version', label: 'Moment.js' },
  angularjs: { evidenceName: 'window.angular.version.full', label: 'AngularJS' },
  nextjs: { evidenceName: 'window.next.version' },
  axios: { evidenceName: 'window.axios.VERSION' },
  tinymce: { evidenceName: 'window.tinymce.majorVersion + minorVersion' },
  ckeditor4: { evidenceName: 'window.CKEDITOR.version' },
  datatables: { evidenceName: 'window.DataTable.version' },
  chartjs: { evidenceName: 'window.Chart.version' },
  'jquery-ui': { evidenceName: 'window.jQuery.ui.version' },
  'jquery-migrate': { evidenceName: 'window.jQuery.migrateVersion' },
  handlebars: { evidenceName: 'window.Handlebars.VERSION' },
  dompurify: { evidenceName: 'window.DOMPurify.version' },
  underscore: { evidenceName: 'window._.VERSION' },
};

export class DetectionEngine {
  private rules: TechnologyRule[];

  constructor(customRules?: TechnologyRule[]) {
    this.rules = customRules || ALL_TECHNOLOGY_RULES;
  }

  /**
   * 観測情報から技術を特定し、EOLおよびCVE既知脆弱性情報を照合する
   */
  public detect(input: DetectionInput): DetectedTechnology[] {
    const results: DetectedTechnology[] = [];
    const urlObj = this.parseUrl(input.url);
    const runtime = input.runtimeVersions || input.dom?.runtimeVersions || {};

    // IMPL-12 / v1.8.2 T03: cookies API, document.cookie, Set-Cookie から Cookie 名とスコープを収集・合成する
    // 合成優先順位: host > domain > unknown (H3)
    const cookieScopes = new Map<string, CookieScope>();
    const mergeScope = (name: string, scope: CookieScope) => {
      const current = cookieScopes.get(name);
      if (!current) {
        cookieScopes.set(name, scope);
      } else if (current === 'host' || scope === 'host') {
        cookieScopes.set(name, 'host');
      } else if (current === 'domain' || scope === 'domain') {
        cookieScopes.set(name, 'domain');
      } else {
        cookieScopes.set(name, 'unknown');
      }
    };

    if (input.network?.cookies) {
      for (const c of input.network.cookies) {
        if (c.name) {
          // hostOnly === false は domain、それ以外（true または真偽値でない互換データ）は host (H1)
          const scope: CookieScope = c.hostOnly === false ? 'domain' : 'host';
          mergeScope(c.name, scope);
        }
      }
    }
    if (input.dom?.cookiesFromDocument) {
      for (const name of input.dom.cookiesFromDocument) {
        if (name) {
          mergeScope(name, 'unknown');
        }
      }
    }
    if (input.network?.responseHeaders) {
      for (const [k, vals] of Object.entries(input.network.responseHeaders)) {
        if (k.toLowerCase() === 'set-cookie' && Array.isArray(vals)) {
          for (const rawSetCookie of vals) {
            const eqIdx = rawSetCookie.indexOf('=');
            if (eqIdx > 0) {
              const cName = rawSetCookie.slice(0, eqIdx).trim();
              if (cName) {
                // 属性は最初の ';' より後だけを見る（値の中の Domain= と混同しないため）
                const semiIdx = rawSetCookie.indexOf(';');
                let scope: CookieScope = 'host';
                if (semiIdx >= 0) {
                  const attrsStr = rawSetCookie.slice(semiIdx + 1);
                  const attrs = attrsStr.split(';');
                  for (const attr of attrs) {
                    const attrEq = attr.indexOf('=');
                    if (attrEq >= 0) {
                      const attrName = attr.slice(0, attrEq).trim().toLowerCase();
                      const attrVal = attr.slice(attrEq + 1).trim();
                      if (attrName === 'domain' && attrVal.length > 0) {
                        scope = 'domain';
                        break;
                      }
                    }
                  }
                }
                mergeScope(cName, scope);
              }
            }
          }
        }
      }
    }

    // 旧 ASP (Classic ASP) と ASP.NET の排他判定 (v1.7.1 T08)
    // ASPSESSIONID* の Cookie があり ASP.NET_SessionId も X-AspNet-Version もない場合は Classic ASP とし、ASP.NET にしない
    const cookieNameList = Array.from(cookieScopes.keys());
    const hasAspSessionIdCookie = cookieNameList.some((n) => /^ASPSESSIONID[A-Z0-9]*$/i.test(n));
    const hasAspNetSessionCookie = cookieNameList.some((n) => /^ASP\.NET_SessionId$/i.test(n));
    const headersObj = input.network?.responseHeaders || {};
    const hasXAspNetVersionHeader = Object.keys(headersObj).some(
      (k) =>
        k.toLowerCase() === 'x-aspnet-version' &&
        (headersObj[k]?.some((v) => v.trim().length > 0) ?? false)
    );
    const isClassicAspOnly =
      hasAspSessionIdCookie && !hasAspNetSessionCookie && !hasXAspNetVersionHeader;

    for (const rule of this.rules) {
      if (rule.id === 'aspnet' && isClassicAspOnly) {
        continue;
      }
      const evidences: Evidence[] = [];
      const evidenceEntries: EvidenceEntry[] = [];
      const matchedCookieNames = new Set<string>();
      let detectedVersion: string | null = null;
      let versionSource: string | undefined = undefined;
      let jsVersion: string | null = null;
      let cssVersion: string | null = null;
      let distroHint: string | undefined = undefined;

      const addEvidence = (
        evidence: Evidence,
        version: string | null = null,
        source?: string,
        hint?: string
      ): void => {
        evidences.push(evidence);
        evidenceEntries.push({
          evidence,
          version,
          versionSource: source,
          distroHint: hint,
        });
      };

      // --- A. JavaScript 実行時バージョンのチェック (ADD-01) ---
      if (rule.id === 'bootstrap') {
        const bsVer = runtime.bootstrap5 || runtime.bootstrap4 || runtime.bootstrap;
        if (bsVer) {
          jsVersion = bsVer;
          detectedVersion = bsVer;
          versionSource = 'runtime';
          const srcName =
            runtime.bootstrap5 || runtime.bootstrap
              ? 'window.bootstrap.Modal.VERSION'
              : 'jQuery.fn.modal.Constructor.VERSION';
          addEvidence(
            {
              type: 'runtime',
              name: srcName,
              value: bsVer,
              source: srcName,
              detail: `JavaScript実行環境からBootstrap JS ${bsVer} を直接検出`,
              confidence: 'high',
              weight: 100,
            },
            bsVer,
            'runtime'
          );
        }
      } else {
        const runtimeSpec = RUNTIME_VERSION_SPECS[rule.id];
        const runtimeVer = runtimeSpec ? runtime[rule.id] : undefined;
        if (runtimeSpec && typeof runtimeVer === 'string' && runtimeVer.length > 0) {
          jsVersion = runtimeVer;
          detectedVersion = runtimeVer;
          versionSource = 'runtime';
          const displayLabel = runtimeSpec.label ?? rule.name;
          addEvidence(
            {
              type: 'runtime',
              name: runtimeSpec.evidenceName,
              value: runtimeVer,
              source: runtimeSpec.evidenceName,
              detail: `JavaScript実行環境から${displayLabel} ${runtimeVer} を直接検出`,
              confidence: 'high',
              weight: 100,
            },
            runtimeVer,
            'runtime'
          );
        }
      }

      // --- B. CSSアセット解析 (ADD-02) ---
      if (input.dom?.cssAssets) {
        for (const css of input.dom.cssAssets) {
          if (
            css.inferredLibrary &&
            (css.inferredLibrary.toLowerCase() === rule.name.toLowerCase() ||
              (rule.id === 'bootstrap' && css.inferredLibrary.toLowerCase().includes('bootstrap')))
          ) {
            if (css.inferredVersion) {
              cssVersion = css.inferredVersion;
              if (!detectedVersion) {
                detectedVersion = css.inferredVersion;
                versionSource = css.evidenceType;
              }
            }

            // ファイル名だけ（バージョンなし）で Bootstrap を検出した場合は確信度を medium (70) に抑える (v1.7.1 T09 / E)
            const cssWeight =
              rule.id === 'bootstrap' && !css.inferredVersion
                ? 70
                : css.confidence === 'high'
                  ? 95
                  : css.inferredVersion
                    ? 85
                    : 80;

            const resolvedCssHref = stripUrlQueryAndFragment(
              resolveAssetUrlAgainstPage(css.href, input.url)
            );
            addEvidence(
              {
                type: css.evidenceType,
                name: css.evidenceType === 'css-comment' ? 'CSSファイルコメント' : 'CSSファイルURL',
                value: css.inferredVersion ? `${css.filename} (v${css.inferredVersion})` : css.filename,
                source: resolvedCssHref || css.href,
                detail: `読み込まれたCSSアセットから${rule.name}の特徴を検出`,
                confidence: css.inferredVersion ? 'high' : css.confidence,
                weight: cssWeight,
              },
              css.inferredVersion || null,
              css.inferredVersion ? css.evidenceType : undefined
            );
          }
        }
      }

      // --- C. ルール照合 (HTTPヘッダー, Cookie, meta, script等) ---
      for (const signal of rule.signals) {
        switch (signal.type) {
          case 'header': {
            if (input.network?.responseHeaders) {
              const headerKey = signal.target.toLowerCase();
              const headerValues = input.network.responseHeaders[headerKey] || [];
              for (const val of headerValues) {
                if (this.matchPattern(val, signal.pattern)) {
                  let headerVer: string | null = null;
                  if (signal.versionRegex) {
                    const v = this.extractVersion(val, signal.versionRegex);
                    if (v) {
                      headerVer =
                        rule.id === 'aspnet' && headerKey === 'x-aspnet-version'
                          ? formatAspNetClrVersion(v)
                          : v;
                      if (!detectedVersion) {
                        detectedVersion = headerVer;
                        versionSource = 'response-header';
                      }
                    }
                  }

                  // ディストリビューション版ヒントの判定 (T04 / SPEC-02, v1.7.1 T08 N6: Server と X-Powered-By のみ対象)
                  let hint: string | undefined;
                  if (headerKey === 'server' || headerKey === 'x-powered-by') {
                    hint = this.detectDistroHint(val, headerVer);
                    if (!distroHint && hint) {
                      distroHint = hint;
                    }
                  }

                  addEvidence(
                    {
                      type: 'response-header',
                      name: signal.target,
                      value: val,
                      source: input.url,
                      detail: signal.detail || `HTTPレスポンスヘッダー「${signal.target}」にシグネチャを検出`,
                      weight: signal.weight,
                    },
                    headerVer,
                    headerVer ? 'response-header' : undefined,
                    hint
                  );
                }
              }
            }
            break;
          }

          case 'cookie': {
            if (
              rule.id === 'classic-asp' &&
              signal.target === 'ASPSESSIONID' &&
              (hasAspNetSessionCookie || hasXAspNetVersionHeader)
            ) {
              break;
            }
            for (const name of cookieScopes.keys()) {
              if (matchedCookieNames.has(name)) {
                continue;
              }
              if (this.matchPattern(name, signal.pattern || signal.target)) {
                matchedCookieNames.add(name);
                addEvidence({
                  type: 'cookie-name',
                  name,
                  value: name,
                  source: input.url,
                  detail: signal.detail || `Cookie「${name}」の存在を検出`,
                  weight: signal.weight,
                  cookieScope: cookieScopes.get(name),
                });
              }
            }
            break;
          }

          case 'url': {
            const pathAndQuery = urlObj ? `${urlObj.pathname}${urlObj.search}` : '';
            if (this.matchPattern(pathAndQuery, signal.pattern)) {
              addEvidence({
                type: 'url-pattern',
                name: 'URLパス',
                value: pathAndQuery,
                source: input.url,
                detail: signal.detail || `URLパスに固有のシグネチャ「${signal.pattern}」を検出`,
                weight: signal.weight,
              });
            }
            break;
          }

          case 'meta': {
            if (input.dom?.metaTags) {
              for (const meta of input.dom.metaTags) {
                const targetName = (meta.name || meta.property || '').toLowerCase();
                if (targetName === signal.target.toLowerCase()) {
                  if (this.matchPattern(meta.content, signal.pattern)) {
                    let metaVer: string | null = null;
                    if (signal.versionRegex) {
                      const v = this.extractVersion(meta.content, signal.versionRegex);
                      if (v) {
                        metaVer = v;
                        if (!detectedVersion) {
                          detectedVersion = v;
                          versionSource = 'html';
                        }
                      }
                    }

                    addEvidence(
                      {
                        type: 'html',
                        name: `meta[${targetName}]`,
                        value: meta.content,
                        source: input.url,
                        detail: signal.detail || `metaタグ「${targetName}」にシグネチャを検出`,
                        weight: signal.weight,
                      },
                      metaVer,
                      metaVer ? 'html' : undefined
                    );
                  }
                }
              }
            }
            break;
          }

          case 'script': {
            const scriptCandidates: string[] = [];
            const pushScriptCandidate = (rawSrc: string | undefined) => {
              if (!rawSrc || typeof rawSrc !== 'string') return;
              const resolved = resolveAssetUrlAgainstPage(rawSrc, input.url);
              if (resolved && !scriptCandidates.includes(resolved)) {
                scriptCandidates.push(resolved);
              }
            };
            if (Array.isArray(input.dom?.rawScriptUrls)) {
              for (const rawSrc of input.dom.rawScriptUrls) {
                pushScriptCandidate(rawSrc);
              }
            }
            if (Array.isArray(input.dom?.scriptUrls)) {
              for (const src of input.dom.scriptUrls) {
                pushScriptCandidate(src);
              }
            }
            if (Array.isArray(input.dom?.resourceEntries)) {
              for (const entry of input.dom.resourceEntries) {
                if (
                  entry &&
                  entry.initiatorType === 'script' &&
                  typeof entry.url === 'string' &&
                  entry.url
                ) {
                  pushScriptCandidate(entry.url);
                }
              }
            }

            for (const scriptSrc of scriptCandidates) {
              if (this.matchPattern(scriptSrc, signal.pattern)) {
                let scriptVersion: string | null = null;
                if (signal.versionRegex) {
                  // クエリを消す前に ver 等を取り出す (v1.7.1 T09 / K)
                  const v = this.extractVersion(scriptSrc, signal.versionRegex);
                  if (v) {
                    const isValidVer =
                      rule.id === 'wordpress'
                        ? !isWordPressBundledThirdPartyAsset(scriptSrc) &&
                          !/\/wp-content\/(?:plugins|themes)\//i.test(scriptSrc) &&
                          isValidWordPressCoreVersion(v)
                        : isWpBundledLibraryVersionDistinctFromCore(rule.id, scriptSrc, v, results);
                    if (isValidVer) {
                      // WordPress で既に meta[generator] からバージョンが特定されている場合はそちらを優先
                      if (rule.id === 'wordpress' && detectedVersion && versionSource === 'html' && v !== detectedVersion) {
                        scriptVersion = null;
                      } else {
                        scriptVersion = v;
                        if (!detectedVersion) {
                          detectedVersion = v;
                          versionSource = 'script-url';
                        }
                        if (!jsVersion) {
                          jsVersion = v;
                        }
                      }
                    }
                  }
                }

                const scriptWeight =
                  rule.id === 'bootstrap' && !scriptVersion
                    ? Math.min(signal.weight, 70)
                    : signal.weight;
                const cleanScriptUrl = stripUrlQueryAndFragment(scriptSrc);
                const displayScriptUrl = this.truncateUrl(cleanScriptUrl);

                addEvidence(
                  {
                    type: 'script-url',
                    name: 'script[src]',
                    value: scriptVersion ? `${displayScriptUrl} (v${scriptVersion})` : displayScriptUrl,
                    source: cleanScriptUrl,
                    detail: signal.detail || `読み込まれたスクリプトURLにシグネチャを検出`,
                    weight: scriptWeight,
                  },
                  scriptVersion,
                  scriptVersion ? 'script-url' : undefined
                );
              }
            }
            break;
          }

          case 'link': {
            const linkCandidates: Array<{ rel: string; href: string }> = [];
            const seenLinkKey = new Set<string>();
            const pushLinkCandidate = (rel: string, href: string) => {
              if (!href) return;
              const resolvedHref = resolveAssetUrlAgainstPage(href, input.url);
              if (!resolvedHref) return;
              const key = `${(rel || '').toLowerCase()}\0${resolvedHref}`;
              if (!seenLinkKey.has(key)) {
                seenLinkKey.add(key);
                linkCandidates.push({ rel: rel || 'stylesheet', href: resolvedHref });
              }
            };

            if (Array.isArray(input.dom?.rawLinkUrls)) {
              for (const l of input.dom.rawLinkUrls) {
                if (l && l.href) {
                  pushLinkCandidate(l.rel, l.href);
                }
              }
            }
            if (Array.isArray(input.dom?.linkUrls)) {
              for (const l of input.dom.linkUrls) {
                if (l && l.href) {
                  pushLinkCandidate(l.rel, l.href);
                }
              }
            }
            if (Array.isArray(input.dom?.referenceOnlyUrls)) {
              for (const ref of input.dom.referenceOnlyUrls) {
                if (ref && ref.url && ref.sourceType && ref.sourceType !== 'form') {
                  pushLinkCandidate(ref.sourceType, ref.url);
                }
              }
            }
            if (Array.isArray(input.dom?.resourceEntries)) {
              for (const entry of input.dom.resourceEntries) {
                if (
                  entry &&
                  (entry.initiatorType === 'link' || entry.initiatorType === 'css') &&
                  typeof entry.url === 'string' &&
                  entry.url
                ) {
                  pushLinkCandidate('stylesheet', entry.url);
                }
              }
            }

            for (const link of linkCandidates) {
              if (this.matchPattern(link.href, signal.pattern)) {
                let linkVersion: string | null = null;
                if (signal.versionRegex) {
                  // クエリを消す前に ver 等を取り出す (v1.7.1 T09 / K)
                  const v = this.extractVersion(link.href, signal.versionRegex);
                  if (v) {
                    const isValidVer =
                      rule.id === 'wordpress'
                        ? !isWordPressBundledThirdPartyAsset(link.href) &&
                          !/\/wp-content\/(?:plugins|themes)\//i.test(link.href) &&
                          isValidWordPressCoreVersion(v)
                        : true;
                    if (isValidVer) {
                      if (rule.id === 'wordpress' && detectedVersion && versionSource === 'html' && v !== detectedVersion) {
                        linkVersion = null;
                      } else {
                        linkVersion = v;
                        if (!detectedVersion) {
                          detectedVersion = v;
                          versionSource = 'html';
                        }
                        if (rule.id === 'bootstrap' && !cssVersion) {
                          cssVersion = v;
                        }
                      }
                    }
                  }
                }

                const relTokens = (link.rel || '').toLowerCase().trim().split(/\s+/).filter(Boolean);
                const isStylesheet = relTokens.length === 0 || relTokens.includes('stylesheet');
                const evidenceType: EvidenceType = isStylesheet ? 'css-url' : 'link';
                const linkWeight =
                  rule.id === 'bootstrap' && !linkVersion
                    ? Math.min(signal.weight, 70)
                    : signal.weight;
                const cleanLinkUrl = stripUrlQueryAndFragment(link.href);
                const displayLinkUrl = this.truncateUrl(cleanLinkUrl);

                addEvidence(
                  {
                    type: evidenceType,
                    name: `link[rel="${link.rel}"]`,
                    value: linkVersion ? `${displayLinkUrl} (v${linkVersion})` : displayLinkUrl,
                    source: cleanLinkUrl,
                    detail: signal.detail || `読み込まれたアセットURLにシグネチャを検出`,
                    weight: linkWeight,
                  },
                  linkVersion,
                  linkVersion ? (isStylesheet ? 'css-url' : 'html') : undefined
                );
              }
            }
            break;
          }

          case 'dom': {
            // ページタイトルの検査 (例: FastAPI Swagger UI)
            if (signal.target === 'title' && input.dom?.title) {
              if (this.matchPattern(input.dom.title, signal.pattern)) {
                addEvidence({
                  type: 'html',
                  name: 'ページタイトル',
                  value: input.dom.title,
                  source: input.url,
                  detail: signal.detail || `ページタイトルから特徴を検出`,
                  weight: signal.weight,
                });
              }
            }

            // 特徴的DOMマーカーの検査
            if (input.dom?.domMarkers) {
              for (const marker of input.dom.domMarkers) {
                if (this.matchPattern(marker, signal.pattern)) {
                  let domVer: string | null = null;
                  if (signal.versionRegex) {
                    const v = this.extractVersion(marker, signal.versionRegex);
                    if (v) {
                      domVer = v;
                      if (!detectedVersion) {
                        detectedVersion = v;
                        versionSource = 'html';
                      }
                    }
                  }

                  addEvidence(
                    {
                      type: 'html',
                      name: 'DOMマーカー',
                      value: marker,
                      source: input.url,
                      detail: signal.detail || `DOM構造に特有の属性または要素を検出`,
                      weight: signal.weight,
                    },
                    domVer,
                    domVer ? 'html' : undefined
                  );
                }
              }
            }

            // 要素テキストの検査 (T06 / DOC-01: 例: Spring Boot Whitelabel Error Page)
            if (input.dom?.elementTexts && signal.pattern) {
              for (const text of input.dom.elementTexts) {
                if (this.matchPattern(text, signal.pattern)) {
                  addEvidence({
                    type: 'html',
                    name: `要素テキスト (${signal.target})`,
                    value: text.substring(0, 50),
                    source: input.url,
                    detail: signal.detail || `DOM要素「${signal.target}」のテキストから特徴を検出`,
                    weight: signal.weight,
                  });
                }
              }
            }

            // HTMLスニペット/bodyコンテンツの検査 (属性セレクタ [attr] やフォーム要素は domMarkers でのみ評価)
            const isAttrSelector = signal.target.includes('[') || signal.target.includes('input[') || signal.target.includes('meta[');
            if (input.dom?.htmlSnippets && signal.target !== 'title' && !isAttrSelector) {
              for (const snippet of input.dom.htmlSnippets) {
                if (this.matchPattern(snippet, signal.pattern)) {
                  addEvidence({
                    type: 'html',
                    name: 'HTMLコンテンツ',
                    value: snippet.substring(0, 50),
                    source: input.url,
                    detail: signal.detail || `HTMLコンテンツから特徴を検出`,
                    weight: signal.weight,
                  });
                }
              }
            }
            break;
          }

          case 'css': {
            if (input.dom?.htmlSnippets) {
              for (const snippet of input.dom.htmlSnippets) {
                // Tailwind CSS のクラスパターン判定では Bootstrap 6 のレスポンシブ接頭辞クラスを除外して評価する (v1.7.1 T09 / N5)
                const effectiveSnippet =
                  rule.id === 'tailwind' ? stripBootstrapResponsiveClasses(snippet) : snippet;
                if (effectiveSnippet && this.matchPattern(effectiveSnippet, signal.pattern)) {
                  addEvidence({
                    type: 'pattern',
                    name: 'CSSクラスパターン',
                    value: snippet.substring(0, 100),
                    source: input.url,
                    detail: signal.detail || `HTMLクラスにCSSフレームワークの特徴を検出`,
                    weight: signal.weight,
                  });
                }
              }
            }
            break;
          }
        }
      }

      // エビデンスの重複排除と汎用クラス（.container 等）の省略 (v1.7.1 T09 / J)
      const cleanedEntries = this.deduplicateEvidenceEntries(evidenceEntries);
      const cleanedEvidences = cleanedEntries.map((e) => e.evidence);

      // エビデンスが1件以上検出された場合
      if (cleanedEvidences.length > 0) {
        let { confidence, level } = calculateConfidence(cleanedEvidences);

        // ファイル名だけ（バージョンなし、ほかの根拠なし）で Bootstrap を検出したときは確信度を medium (50〜79) にする (v1.7.1 T09 / E)
        if (
          rule.id === 'bootstrap' &&
          !detectedVersion &&
          !jsVersion &&
          !cssVersion &&
          cleanedEvidences.every((e) => e.type === 'css-url' || e.type === 'script-url')
        ) {
          if (confidence >= 80) {
            confidence = 75;
          }
          level = confidence >= 50 ? 'medium' : 'low';
        }

        // Cookie のスコープによる確信度引き下げ (v1.8.2 T03 / H2)
        // 根拠がすべて cookie-name で、どれも host でない（domain または unknown）場合
        const cookieOnlyNonHost =
          cleanedEvidences.length > 0 &&
          cleanedEvidences.every((e) => e.type === 'cookie-name' && e.cookieScope !== 'host');
        let cookieScopeDowngraded = false;
        if (cookieOnlyNonHost) {
          cookieScopeDowngraded = confidence >= 50; // 従来なら一覧に出ていた
          confidence = Math.min(confidence, 35);
          level = 'low';
        }

        // --- D. CSS・JavaScriptバージョン整合性判定 (ADD-03) ---
        let versionIntegrity: VersionIntegrityInfo | undefined = undefined;
        if (rule.id === 'bootstrap') {
          versionIntegrity = this.evaluateVersionIntegrity(jsVersion, cssVersion);
        }

        // --- E/F. バージョン別インスタンス構築 & オフラインEOL・既知脆弱性 (CVE) 照合 (T08 / SPEC-10) ---
        const instances = this.buildInstances(rule.name, cleanedEntries, distroHint);
        const primaryInstance = instances[0];
        const primaryVersion = primaryInstance ? primaryInstance.version : detectedVersion;
        const primaryVersionSource = primaryInstance?.versionSource || versionSource;
        const primaryDistroHint = primaryInstance?.distroHint || distroHint;

        const offlineResult = matchOfflineAdvisories(rule.name, primaryVersion, undefined, {
          distroHint: primaryDistroHint,
        });
        const eolInfo = primaryInstance ? primaryInstance.eol : offlineResult.eolInfo;

        // 全インスタンスの該当CVEを重複排除して集約
        const mergedAdvisories: SecurityAdvisory[] = [];
        const seenAdvIds = new Set<string>();
        for (const inst of instances) {
          for (const adv of inst.advisories) {
            if (!seenAdvIds.has(adv.id)) {
              seenAdvIds.add(adv.id);
              mergedAdvisories.push(adv);
            }
          }
        }

        let aggregatedMaxCvss: number | null = offlineResult.maxCvss;
        for (const inst of instances) {
          if (typeof inst.maxCvss === 'number') {
            aggregatedMaxCvss =
              aggregatedMaxCvss === null ? inst.maxCvss : Math.max(aggregatedMaxCvss, inst.maxCvss);
          }
        }

        const affectedInstance = instances.find((i) => i.advisoryMatchStatus === 'Potentially Affected');
        const matchedNeedsReviewInstance = instances.find(
          (i) => i.advisoryMatchStatus === 'Needs Review' && (i.advisories?.length ?? 0) > 0
        );
        const effectiveMatchStatus = affectedInstance
          ? 'Potentially Affected'
          : matchedNeedsReviewInstance
            ? 'Needs Review'
            : (primaryInstance?.advisoryMatchStatus ?? offlineResult.matchStatus);
        const effectiveOfflineStatus =
          affectedInstance || matchedNeedsReviewInstance
            ? 'Matched'
            : (primaryInstance?.offlineMatchStatus ?? offlineResult.offlineMatchStatus);
        const effectiveStatusLabel =
          affectedInstance?.advisoryStatusLabel ??
          matchedNeedsReviewInstance?.advisoryStatusLabel ??
          primaryInstance?.advisoryStatusLabel ??
          offlineResult.advisoryStatusLabel;

        // WordPress の場合はプラグインとテーマの一覧を収集して付与 (v1.7.1 T09 / K, v1.8.6 T01)
        const wpExt =
          rule.id === 'wordpress'
            ? extractWordPressExtensions(input.dom, primaryVersion)
            : { wpPlugins: [], wpThemes: [] };

        results.push({
          technology: rule.name,
          category: rule.category,
          detected: true,
          version: primaryVersion,
          versionSource: primaryVersionSource,
          distroHint: primaryDistroHint,
          confidence,
          confidenceLevel: level,
          evidence: cleanedEvidences,
          instances,
          ...(wpExt.wpPlugins.length > 0 ? { wpPlugins: wpExt.wpPlugins } : {}),
          ...(wpExt.wpThemes.length > 0 ? { wpThemes: wpExt.wpThemes } : {}),
          cssVersion,
          jsVersion,
          versionIntegrity,
          supportStatus: eolInfo.status,
          eolDate: eolInfo.eolDate,
          eolInfo,
          advisoryMatchStatus: effectiveMatchStatus,
          offlineMatchStatus: effectiveOfflineStatus,
          isStale: offlineResult.isStale,
          dbFreshness: offlineResult.dbFreshness,
          advisories: mergedAdvisories,
          maxCvss: aggregatedMaxCvss,
          advisoryDataUpdatedAt: offlineResult.updatedAt,
          productAdvisoryCount: offlineResult.productAdvisoryCount,
          productSources: offlineResult.productSources,
          advisoryDataVersion: offlineResult.advisoryDataVersion,
          upstreamAdvisoriesCount: primaryInstance?.upstreamAdvisoriesCount ?? offlineResult.upstreamAdvisoriesCount,
          advisoryStatusLabel: effectiveStatusLabel,
          description: rule.description,
          website: rule.website,
          detectionMethod: 'direct',
          runtimeStatus: level === 'high' ? 'confirmed' : 'possible',
          ...(cookieScopeDowngraded ? { cookieScopeDowngraded: true } : {}),
        });
      }
    }

    // --- 連動検知フェーズ (Implication Resolver) ---
    this.resolveImplications(results, input);

    // --- 複数候補の集約・抑制フェーズ (Candidate Consolidation & Suppression) ---
    this.consolidateCandidates(results, input);

    // --- v1.8.7 T03（H6）: CKEditor 4・5 のどちらかに決まったら、4 か 5 か分からない「CKEditor」を出さない ---
    this.suppressGenericCkeditor(results);

    // --- 採用しきい値フィルタ (確信度50%未満の不確定な単独検出を抑制。ただし複数候補集約は保持、cookieScopeDowngraded は一覧に残す) ---
    const filteredResults = results.filter(
      (r) => r.confidence >= 50 || r.technology.includes('(候補)') || r.cookieScopeDowngraded === true
    );

    // --- T03: OS リリースの推定とライフサイクルによる EOL 判定 ---
    const distro = getActiveDistroSection();
    if (distro) {
      const distroInferences = inferDistroFromHeaders(input.network?.responseHeaders ?? {}, distro);
      for (const tech of filteredResults) {
        const normTech = tech.technology.toLowerCase();
        let productKey: DistroProduct | undefined;
        if (normTech === 'apache') productKey = 'apache';
        else if (normTech === 'nginx') productKey = 'nginx';
        else if (normTech === 'php') productKey = 'php';

        if (productKey && distroInferences[productKey]) {
          const inference = distroInferences[productKey]!;
          tech.distroInference = inference;

          // v1.8.1 T06: CVE ごとのディストリの判定 (distroStatus)
          const upstreamCves = listUpstreamAdvisoryCves(tech.technology, tech.version);
          const assessment = assessDistroAdvisories({
            product: productKey,
            upstreamVersion: tech.version ?? '',
            packageVersion: inference.packageVersion ?? null,
            inference,
            upstreamCves,
            distro,
          });
          if (assessment) {
            tech.distroAdvisories = assessment;
            if (tech.instances) {
              for (const inst of tech.instances) {
                inst.distroAdvisories = assessment;
              }
            }
          }

          const judgement = judgeDistroEol(inference, distro, new Date());
          if (judgement) {
            // 上流版の EOL を参考として保持（数えない）
            const upstreamVer = tech.version || '';
            const rawUpstreamEol = matchUpstreamEol(tech.technology, upstreamVer);
            const upstreamNote = rawUpstreamEol.note || rawUpstreamEol.recommendation || '';
            tech.upstreamEolInfo = {
              ...rawUpstreamEol,
              label: rawUpstreamEol.label
                ? `参考（上流のサポート期間）: ${rawUpstreamEol.label}`
                : `参考（上流のサポート期間）: ${rawUpstreamEol.status}`,
              note: upstreamNote
                ? `参考（上流のサポート期間）: ${upstreamNote}`
                : '参考（上流のサポート期間）',
            };

            tech.eolInfo = judgement.eolInfo;
            tech.supportStatus = judgement.eolInfo.status;
            tech.eolDate = judgement.eolInfo.eolDate;

            if (tech.instances) {
              for (const inst of tech.instances) {
                inst.eol = judgement.eolInfo;
                inst.eolInfo = judgement.eolInfo;
                inst.supportStatus = judgement.eolInfo.status;
                inst.eolDate = judgement.eolInfo.eolDate;
              }
            }
          }
        }
      }
    }

    return filteredResults.sort((a, b) => b.confidence - a.confidence);
  }

  /**
   * CKEditor 4・5 のどちらかに決まった場合、判別不能用の汎用「CKEditor」を抑制する (v1.8.7 T03 / H6)
   */
  private suppressGenericCkeditor(results: DetectedTechnology[]): void {
    const decided = results.some(
      (r) => r.technology === 'CKEditor 4' || r.technology === 'CKEditor 5'
    );
    if (!decided) return;
    for (let i = results.length - 1; i >= 0; i--) {
      if (results[i].technology === 'CKEditor') {
        results.splice(i, 1);
      }
    }
  }

  /**
   * XSRF-TOKEN等による汎用Cookieの複数候補を集約または抑制する
   */
  private consolidateCandidates(results: DetectedTechnology[], input: DetectionInput): void {
    // 0. Laravel の汎用セッションCookie（*_session）の組み合わせ検査
    // XSRF-TOKEN を伴わない単独の *_session は誤検知防止のため抑制
    // *_session と XSRF-TOKEN の両方が揃っている場合は確信度70%として確定
    const laravelIndex = results.findIndex((r) => r.technology === 'Laravel');
    if (laravelIndex >= 0) {
      const laravelItem = results[laravelIndex];
      const hasStrictSignal = laravelItem.evidence.some(
        (e) => e.name === 'laravel_session' || e.name === 'x-powered-by'
      );
      const hasGenericSession = laravelItem.evidence.some(
        (e) => /^[a-zA-Z0-9_-]+_session$/.test(e.name) && e.name !== 'laravel_session'
      );
      const hasXsrfToken = laravelItem.evidence.some((e) => e.name === 'XSRF-TOKEN');

      if (!hasStrictSignal && hasGenericSession) {
        if (!hasXsrfToken) {
          // XSRF-TOKEN を伴わない単独の汎用 *_session は不確定のため抑制
          results.splice(laravelIndex, 1);
        } else {
          // 両方揃っている場合は確信度70%として確定採用
          // ただし根拠がすべて cookie-name で、どれも host でない場合は引き上げない (v1.8.2 T03 / H2)
          const allCookieNonHost =
            laravelItem.evidence.length > 0 &&
            laravelItem.evidence.every(
              (e) => e.type === 'cookie-name' && e.cookieScope !== 'host'
            );
          if (!allCookieNonHost) {
            laravelItem.confidence = 70;
            laravelItem.confidenceLevel = 'medium';
          }
        }
      }
    }

    const candidateTechNames = ['Java', 'Laravel', 'Node.js'];

    // 候補技術のうち、結果に含まれているものを抽出
    const matchedCandidates = results.filter((r) =>
      candidateTechNames.includes(r.technology)
    );

    if (matchedCandidates.length === 0) return;

    // 「XSRF-TOKEN のみの検出（確信度35%かつエビデンスがXSRF-TOKENのみ）」かどうかを判定するヘルパー
    const isOnlyXsrfToken = (tech: DetectedTechnology): boolean => {
      return (
        tech.confidence <= 35 &&
        tech.evidence.length === 1 &&
        tech.evidence[0].name === 'XSRF-TOKEN'
      );
    };

    // 本命シグナル（確信度 > 35% または XSRF-TOKEN以外のシグナルがある）を持つ技術があるか？
    const hasDefinitiveSignal = matchedCandidates.some((r) => !isOnlyXsrfToken(r));

    if (hasDefinitiveSignal) {
      // 本命の技術が存在する場合（例: laravel_session で Laravel が検出された場合など）
      // XSRF-TOKEN のみでヒットした他言語は本命技術のCookie発行とみなして抑制（削除）する
      for (let i = results.length - 1; i >= 0; i--) {
        const item = results[i];
        if (candidateTechNames.includes(item.technology) && isOnlyXsrfToken(item)) {
          results.splice(i, 1);
        }
      }
    } else {
      // どの候補も XSRF-TOKEN のみの場合
      const xsrfOnlyItems = matchedCandidates.filter(isOnlyXsrfToken);

      // 2件以上が XSRF-TOKEN のみで競合している場合、1行に集約
      if (xsrfOnlyItems.length >= 2) {
        const candidateDetailLabelMap: Record<string, string> = {
          Java: 'Java (Spring Boot)',
          Laravel: 'Laravel (PHP)',
          'Node.js': 'Node.js (Express)',
        };
        const matchedTechSet = new Set(xsrfOnlyItems.map((i) => i.technology));
        const matchedNames = candidateTechNames.filter((name) => matchedTechSet.has(name));
        for (const item of xsrfOnlyItems) {
          if (!matchedNames.includes(item.technology)) {
            matchedNames.push(item.technology);
          }
        }
        const groupLabel = `${matchedNames.join(' / ')} (候補)`;
        const candidateTechnologies = matchedNames.map(
          (name) => candidateDetailLabelMap[name] || name
        );

        // 個別の候補を results から削除
        for (let i = results.length - 1; i >= 0; i--) {
          const item = results[i];
          if (candidateTechNames.includes(item.technology) && isOnlyXsrfToken(item)) {
            results.splice(i, 1);
          }
        }

        // 1つの統合された候補技術オブジェクトを追加
        results.push({
          technology: groupLabel,
          category: 'programming-language',
          detected: true,
          version: null,
          versionSource: 'candidate',
          confidence: 35,
          confidenceLevel: 'low',
          isCandidateGroup: true,
          candidateTechnologies,
          detectionMethod: 'associated',
          runtimeStatus: 'possible',
          evidence: [
            {
              type: 'cookie-name',
              name: 'XSRF-TOKEN',
              value: 'XSRF-TOKEN',
              source: input.url,
              detail: `Cookie「XSRF-TOKEN」を検出（${matchedNames.join(' / ')} 等のSPA構成で広く使われるため、いずれかが稼働している可能性あり）`,
              confidence: 'low',
              weight: 35,
            },
          ],
          supportStatus: 'Unknown',
          eolInfo: {
            status: 'Unknown',
            eolDate: null,
            source: '推定候補',
            recommendation: '稼働しているバックエンド環境の特定を推奨',
          },
          advisoryMatchStatus: 'No Data',
          offlineMatchStatus: 'Not Covered',
          description: `SPAと連携するバックエンドフレームワーク（${candidateTechnologies.join(', ')}）で広く採用されているCSRF保護Cookie。いずれかのフレームワークが稼働している可能性があります。`,
        });
      }
    }
  }

  /**
   * 確信度50%以上の技術から連動技術（含意関係）を解決する (Rev.1.2 IMP-17)
   */
  private resolveImplications(results: DetectedTechnology[], input: DetectionInput): void {
    // 循環防止のための訪問履歴 (triggerId -> impliedId)
    const visitedEdges = new Set<string>();

    // 最大2パス実行して連鎖的な連動も解決
    for (let pass = 0; pass < 2; pass++) {
      let addedOrUpdated = false;

      // 確信度50%（Medium以上）の技術のみをトリガーとする
      const eligibleTriggers = results.filter((r) => r.confidence >= 50);

      for (const trigger of eligibleTriggers) {
        const triggerRule = this.rules.find(
          (rule) =>
            rule.name.toLowerCase() === trigger.technology.toLowerCase() ||
            rule.id.toLowerCase() === trigger.technology.toLowerCase()
        );
        if (!triggerRule || !triggerRule.implies || triggerRule.implies.length === 0) {
          continue;
        }

        for (const rawImp of triggerRule.implies) {
          // 文字列またはオブジェクト形式を正規化
          const impDef = typeof rawImp === 'string'
            ? {
                id: rawImp,
                relation: 'runtime-dependency' as const,
                runtimeStatus: 'unknown' as const,
                confidenceFactor: 0.9,
              }
            : {
                id: rawImp.id,
                relation: rawImp.relation || 'runtime-dependency',
                runtimeStatus: rawImp.runtimeStatus || 'unknown',
                confidenceFactor: rawImp.confidenceFactor ?? 0.9,
              };

          const edgeKey = `${triggerRule.id}->${impDef.id}`;
          if (visitedEdges.has(edgeKey)) {
            continue;
          }
          visitedEdges.add(edgeKey);

          // 静的配信（SSG）配慮: Next.js / Nuxt / SvelteKit からの Node.js 推論は、
          // サーバーサイド（SSR）の明確な証拠（HTTPレスポンスヘッダー等）がある場合のみ発火する
          if (
            impDef.id === 'nodejs' &&
            ['nextjs', 'nuxtjs', 'sveltekit'].includes(triggerRule.id)
          ) {
            const headers = input.network?.responseHeaders;
            const hasSsrHeader =
              headers &&
              (Boolean(headers['x-powered-by']?.some((v) => /Next|Nuxt|Node/i.test(v))) ||
                Boolean(headers['x-nextjs-cache']) ||
                Boolean(headers['x-nitro-cache']) ||
                Boolean(headers['server']?.some((v) => /^Node(?:\.js)?(?:\/|$)/i.test(v))));

            if (!hasSsrHeader) {
              // 静的エクスポート（SSG）の可能性が高いため、サーバーサイドNode.jsの連動推論は行わない
              continue;
            }
          }

          const impliedRule = this.rules.find(
            (rule) => rule.id.toLowerCase() === impDef.id.toLowerCase()
          );
          if (!impliedRule) continue;

          // 自己参照はスキップ
          if (impliedRule.name.toLowerCase() === trigger.technology.toLowerCase()) continue;

          // 関係性に応じた表示ラベル
          let relationLabel = '連動判定';
          if (impDef.relation === 'framework-dependency') {
            relationLabel = 'フレームワーク基盤依存';
          } else if (impDef.relation === 'possible-runtime') {
            relationLabel = '実行環境候補（静的配信等の可能性あり）';
          } else if (impDef.relation === 'runtime-dependency') {
            relationLabel = '実行時依存';
          }

          // 連動先確信度（仕様書 4.1 の Score_child = floor(Score_parent * Factor) に統一）
          const impliedWeight = Math.floor(trigger.confidence * impDef.confidenceFactor);

          const impliedEvidence: Evidence = {
            type: 'pattern',
            name: '連動検出 (Implication)',
            value: trigger.technology,
            source: trigger.technology,
            detail: `${trigger.technology}（確信度${trigger.confidence}%）の検出に基づく連動判定 [${relationLabel}]`,
            confidence: impliedWeight >= 80 ? 'high' : impliedWeight >= 50 ? 'medium' : 'low',
            weight: impliedWeight,
          };

          const existingIndex = results.findIndex(
            (r) => r.technology.toLowerCase() === impliedRule.name.toLowerCase()
          );

          if (existingIndex >= 0) {
            // 既に存在する場合：連動エビデンスが未追加なら追加して確信度を再計算
            const existing = results[existingIndex];
            const alreadyHasThisImplication = existing.evidence.some(
              (e) => e.source === trigger.technology && e.type === 'pattern'
            );
            if (!alreadyHasThisImplication) {
              existing.evidence.push(impliedEvidence);
              if (existing.instances && existing.instances.length === 1) {
                existing.instances[0].evidence.push(impliedEvidence);
              }
              const recalculated = calculateConfidence(existing.evidence);
              existing.confidence = Math.max(existing.confidence, recalculated.confidence);
              existing.confidenceLevel = recalculated.level;
              if (existing.detectionMethod !== 'direct') {
                existing.detectionMethod = 'inferred';
              }
              if (existing.runtimeStatus !== 'confirmed') {
                existing.runtimeStatus = impDef.runtimeStatus;
              }
              addedOrUpdated = true;
            }
          } else {
            // 存在しない場合：新規追加
            const { confidence, level } = calculateConfidence([impliedEvidence]);
            const offlineResult = matchOfflineAdvisories(impliedRule.name, null);
            const eolInfo = offlineResult.eolInfo;

            results.push({
              technology: impliedRule.name,
              category: impliedRule.category,
              detected: true,
              version: null,
              versionSource: 'implication',
              confidence,
              confidenceLevel: level,
              evidence: [impliedEvidence],
              instances: [
                {
                  version: null,
                  versionSource: 'implication',
                  evidence: [impliedEvidence],
                  advisories: offlineResult.advisories,
                  eol: eolInfo,
                  eolInfo,
                  supportStatus: eolInfo.status,
                  eolDate: eolInfo.eolDate,
                  advisoryMatchStatus: offlineResult.matchStatus,
                  offlineMatchStatus: offlineResult.offlineMatchStatus,
                  advisoryStatusLabel: offlineResult.advisoryStatusLabel,
                  upstreamAdvisoriesCount: offlineResult.upstreamAdvisoriesCount,
                  maxCvss: offlineResult.maxCvss,
                },
              ],
              supportStatus: eolInfo.status,
              eolDate: eolInfo.eolDate,
              eolInfo,
              advisoryMatchStatus: offlineResult.matchStatus,
              offlineMatchStatus: offlineResult.offlineMatchStatus,
              isStale: offlineResult.isStale,
              dbFreshness: offlineResult.dbFreshness,
              advisories: offlineResult.advisories,
              maxCvss: offlineResult.maxCvss,
              advisoryDataUpdatedAt: offlineResult.updatedAt,
              productAdvisoryCount: offlineResult.productAdvisoryCount,
              productSources: offlineResult.productSources,
              advisoryDataVersion: offlineResult.advisoryDataVersion,
              upstreamAdvisoriesCount: offlineResult.upstreamAdvisoriesCount,
              advisoryStatusLabel: offlineResult.advisoryStatusLabel,
              description: impliedRule.description,
              website: impliedRule.website,
              detectionMethod: 'inferred',
              implicationType: impDef.relation,
              inferredFrom: trigger.technology,
              runtimeStatus: impDef.runtimeStatus,
              inferencePath: [trigger.technology, impliedRule.name],
            });
            addedOrUpdated = true;
          }
        }
      }

      if (!addedOrUpdated) {
        break;
      }
    }
  }

  /**
   * エビデンス一覧からバージョン別の TechnologyInstance を構築する (v1.7.0 T08 / SPEC-10)
   * - 同一バージョンのエビデンスは 1 つのインスタンスに統合
   * - 複数バージョンが存在する場合は古いバージョン順（昇順）にソート
   * - 最大 MAX_TECHNOLOGY_INSTANCES (5) インスタンスまで保持
   */
  private buildInstances(
    technologyName: string,
    entries: EvidenceEntry[],
    fallbackDistroHint?: string
  ): TechnologyInstance[] {
    const versionGroups = new Map<
      string,
      {
        version: string;
        evidences: Evidence[];
        versionSource?: string;
        distroHint?: string;
      }
    >();
    const unversionedEvidences: Evidence[] = [];

    for (const entry of entries) {
      if (entry.version && entry.version.trim() !== '') {
        const ver = entry.version.trim();
        const existing = versionGroups.get(ver);
        if (existing) {
          existing.evidences.push(entry.evidence);
          if (!existing.versionSource && entry.versionSource) {
            existing.versionSource = entry.versionSource;
          }
          if (!existing.distroHint && entry.distroHint) {
            existing.distroHint = entry.distroHint;
          }
        } else {
          versionGroups.set(ver, {
            version: ver,
            evidences: [entry.evidence],
            versionSource: entry.versionSource,
            distroHint: entry.distroHint,
          });
        }
      } else {
        unversionedEvidences.push(entry.evidence);
      }
    }

    if (versionGroups.size > 0) {
      const groups = Array.from(versionGroups.values());
      // 単一バージョン検出時はバージョンなしのエビデンスもそのインスタンスに含める
      if (groups.length === 1 && unversionedEvidences.length > 0) {
        groups[0].evidences.push(...unversionedEvidences);
      }

      // 古いバージョン（リスクが高い方）が先頭になるよう昇順ソート
      groups.sort((a, b) => {
        const cmp = compareVersions(a.version, b.version);
        if (cmp !== null) return cmp;
        return a.version.localeCompare(b.version, undefined, { numeric: true });
      });

      const capped = groups.slice(0, MAX_TECHNOLOGY_INSTANCES);
      return capped.map((grp) => {
        const effectiveDistroHint = grp.distroHint || fallbackDistroHint;
        const advRes = matchOfflineAdvisories(technologyName, grp.version, undefined, {
          distroHint: effectiveDistroHint,
        });
        return {
          version: grp.version,
          versionSource: grp.versionSource,
          distroHint: effectiveDistroHint,
          evidence: grp.evidences,
          advisories: advRes.advisories,
          eol: advRes.eolInfo,
          eolInfo: advRes.eolInfo,
          supportStatus: advRes.eolInfo.status,
          eolDate: advRes.eolInfo.eolDate,
          advisoryMatchStatus: advRes.matchStatus,
          offlineMatchStatus: advRes.offlineMatchStatus,
          advisoryStatusLabel: advRes.advisoryStatusLabel,
          upstreamAdvisoriesCount: advRes.upstreamAdvisoriesCount,
          maxCvss: advRes.maxCvss,
        };
      });
    }

    // バージョンが一切特定できなかった場合は version: null の単一インスタンスを生成
    const advRes = matchOfflineAdvisories(technologyName, null, undefined, {
      distroHint: fallbackDistroHint,
    });
    return [
      {
        version: null,
        distroHint: fallbackDistroHint,
        evidence: unversionedEvidences,
        advisories: advRes.advisories,
        eol: advRes.eolInfo,
        eolInfo: advRes.eolInfo,
        supportStatus: advRes.eolInfo.status,
        eolDate: advRes.eolInfo.eolDate,
        advisoryMatchStatus: advRes.matchStatus,
        offlineMatchStatus: advRes.offlineMatchStatus,
        advisoryStatusLabel: advRes.advisoryStatusLabel,
        upstreamAdvisoriesCount: advRes.upstreamAdvisoriesCount,
        maxCvss: advRes.maxCvss,
      },
    ];
  }

  /**
   * 同一技術内のエビデンスから重複（同じ type と value、または同じアセット URL）を 1 件にまとめ、
   * ほかに根拠がある場合は汎用クラス（.container 等）の根拠を省略する (v1.7.1 T09 / J)
   */
  private deduplicateEvidenceEntries(entries: EvidenceEntry[]): EvidenceEntry[] {
    if (entries.length === 0) return [];

    // 1. ほかに非汎用根拠があるときは汎用クラス根拠を省略
    const hasNonGeneric = entries.some((e) => !isGenericClassEvidence(e.evidence));
    const filtered = hasNonGeneric
      ? entries.filter((e) => !isGenericClassEvidence(e.evidence))
      : entries;

    // 2. 同じ type と value（または同じアセット URL）のエビデンスを 1 件に統合
    const result: EvidenceEntry[] = [];
    const keyToIndex = new Map<string, number>();

    const normalizeAssetKey = (entry: EvidenceEntry): string => {
      const ev = entry.evidence;
      if (ev.type === 'css-url' || ev.type === 'script-url' || ev.type === 'link') {
        const rawSource = (ev.source || ev.value || '').trim();
        const withoutVerSuffix = rawSource.replace(/\s+\(v[^)]+\)$/, '');
        const stripped = stripUrlQueryAndFragment(withoutVerSuffix);
        return `${ev.type}\0${stripped}`;
      }
      return `${ev.type}\0${(ev.value || '').trim()}`;
    };

    for (const entry of filtered) {
      const key = normalizeAssetKey(entry);
      const existingIdx = keyToIndex.get(key);
      if (existingIdx === undefined) {
        keyToIndex.set(key, result.length);
        result.push({
          ...entry,
          evidence: { ...entry.evidence },
        });
      } else {
        const existing = result[existingIdx];
        const existingWeight = existing.evidence.weight ?? 0;
        const incomingWeight = entry.evidence.weight ?? 0;
        const hasExistingVer = Boolean(existing.version);
        const hasIncomingVer = Boolean(entry.version);
        const preferIncomingEvidence =
          (!hasExistingVer && hasIncomingVer) ||
          (hasExistingVer === hasIncomingVer &&
            ((!existing.evidence.value.includes('/') && entry.evidence.value.includes('/')) ||
              incomingWeight > existingWeight));

        if (preferIncomingEvidence) {
          result[existingIdx] = {
            evidence: {
              ...entry.evidence,
              weight: Math.max(existingWeight, incomingWeight),
            },
            version: entry.version || existing.version,
            versionSource: entry.versionSource || existing.versionSource,
            distroHint: entry.distroHint || existing.distroHint,
          };
        } else {
          if (!existing.version && entry.version) {
            existing.version = entry.version;
            existing.versionSource = entry.versionSource || existing.versionSource;
          }
          if ((entry.evidence.weight ?? 0) > (existing.evidence.weight ?? 0)) {
            existing.evidence.weight = entry.evidence.weight;
          }
        }
      }
    }

    return result.slice(0, MAX_EVIDENCE_PER_TECH);
  }

  /**
   * CSSとJSのバージョン整合性を評価する (ADD-03)
   */
  private evaluateVersionIntegrity(
    jsVersion: string | null,
    cssVersion: string | null
  ): VersionIntegrityInfo {
    let status: VersionMismatchStatus = 'indeterminate';
    let detail = 'バージョン情報を両方特定できなかったため、整合性を判定できません。';
    let recommendation = 'CSSおよびJavaScriptのバージョンが正しく揃っているか確認してください。';

    if (jsVersion && cssVersion) {
      if (jsVersion === cssVersion) {
        status = 'match';
        detail = `CSS(${cssVersion}) と JavaScript(${jsVersion}) のバージョンが完全に一致しています。`;
        recommendation = '現状の整合性が保たれています。';
      } else {
        status = 'mismatch';
        detail = `CSS(${cssVersion}) と JavaScript(${jsVersion}) で異なるバージョンが使用されています。`;
        recommendation = 'スタイルの崩れやコンポーネントの挙動不良、潜在的脆弱性を防ぐため、同一バージョンの利用を推奨します。';
      }
    } else if (jsVersion && !cssVersion) {
      detail = `JavaScript(${jsVersion}) は検出されましたが、CSS側のバージョンは特定できませんでした。`;
    } else if (!jsVersion && cssVersion) {
      detail = `CSS(${cssVersion}) は検出されましたが、JavaScript側のバージョンは特定できませんでした。`;
    }

    return {
      jsVersion,
      cssVersion,
      status,
      detail,
      recommendation,
    };
  }

  private matchPattern(value: string | undefined, pattern: string | undefined): boolean {
    if (!value || !pattern) return false;
    try {
      const regex = new RegExp(pattern, 'i');
      return regex.test(value);
    } catch {
      return value.toLowerCase().includes(pattern.toLowerCase());
    }
  }

  private extractVersion(value: string, regexPattern: string): string | null {
    try {
      const regex = new RegExp(regexPattern, 'i');
      const match = value.match(regex);
      if (match && match[1]) {
        const cleaned = match[1].trim().replace(/\.+$/, '');
        return cleaned || null;
      }
    } catch {
      // 正規表現例外防止
    }
    return null;
  }

  private parseUrl(url: string): URL | null {
    try {
      return new URL(url);
    } catch {
      return null;
    }
  }

  private truncateUrl(url: string, maxLength = 80): string {
    if (url.length <= maxLength) return url;
    return url.substring(0, maxLength - 3) + '...';
  }

  /**
   * HTTPヘッダー値からLinuxディストリビューション版ヒントを検出する (T04 / SPEC-02, v1.7.1 T08 N6)
   */
  private detectDistroHint(headerValue: string, extractedVersion: string | null): string | undefined {
    // 1. 括弧内 OS 名の判定
    const osRegex = /\((Ubuntu|Debian|CentOS|Red Hat(?: Enterprise Linux)?|RHEL|Fedora|AlmaLinux|Rocky Linux|Amazon Linux|SUSE|Raspbian)\)/i;
    const osMatch = headerValue.match(osRegex);
    if (osMatch) {
      return this.normalizeDistroName(osMatch[1]);
    }

    // 2. パッケージ版の接尾辞（抽出されたバージョン文字列の直後に続くときだけ一致させる。Fedora の fc は \.fc\d{2}\b のみ）
    if (extractedVersion) {
      const cleanVer = extractedVersion.replace(/\.+$/, '');
      const idx = headerValue.indexOf(cleanVer);
      if (idx !== -1) {
        const afterVer = headerValue.slice(idx + cleanVer.length);
        const pkgMatch = afterVer.match(
          /^(?:[-~+][0-9A-Za-z.~+-]*?(ubuntu|deb\d*|el\d+|amzn\d*|\.fc\d{2}\b)|(\.fc\d{2}\b))/i
        );
        const tag = pkgMatch?.[1] || pkgMatch?.[2];
        if (tag) {
          return this.resolveDistroHintFromSuffix(tag);
        }
      }
    }

    return undefined;
  }

  /**
   * OS名を標準表記に正規化する
   */
  private normalizeDistroName(name: string): string {
    const lower = name.toLowerCase();
    if (lower === 'ubuntu') return 'Ubuntu';
    if (lower === 'debian') return 'Debian';
    if (lower === 'centos') return 'CentOS';
    if (lower.includes('red hat')) return 'Red Hat Enterprise Linux';
    if (lower === 'rhel') return 'RHEL';
    if (lower === 'fedora') return 'Fedora';
    if (lower === 'almalinux') return 'AlmaLinux';
    if (lower === 'rocky linux') return 'Rocky Linux';
    if (lower === 'amazon linux') return 'Amazon Linux';
    if (lower === 'suse') return 'SUSE';
    if (lower === 'raspbian') return 'Raspbian';
    return name;
  }

  /**
   * パッケージ接尾辞のタグ名からディストリビューション名を推定する
   */
  private resolveDistroHintFromSuffix(tag: string): string {
    const lower = tag.toLowerCase().replace(/^\./, '');
    if (lower.startsWith('ubuntu')) return 'Ubuntu';
    if (lower.startsWith('deb')) return 'Debian';
    if (lower.startsWith('el')) return 'RHEL';
    if (lower.startsWith('amzn')) return 'Amazon Linux';
    if (lower.startsWith('fc')) return 'Fedora';
    return `${tag}-package`;
  }
}
