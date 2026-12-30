/**
 * Web Technology & Security Inspector
 * 同梱データの出典とライセンスの共通定義 (src/shared/data-sources.ts) - v1.8.2 T07 (H9, H11, H12, §5.2, §5.4) / v1.8.6 T05 (§4.3)
 */

import wordpressDataNotice from './wordpress-data-notice.json';

export type BundledDataSourceId = 'nvd' | 'ghsa' | 'ubuntu' | 'debian' | 'endoflife' | 'kev' | 'psl';

/**
 * 同梱データソース情報
 */
export interface BundledDataSource {
  id: BundledDataSourceId;
  /** 出典の名前（DB の sources の name と同じ） */
  name: string;
  /** 出典の URL（https。DB の sources の url と同じ） */
  url: string;
  /** SPDX の ID。ライセンスが無い・明記なしは null */
  license: string | null;
  /** 画面と文書に出すライセンスの表記 */
  licenseLabel: string;
  /** ライセンス（NVD は利用規約）の URL。無ければ null */
  licenseUrl: string | null;
  /** 同梱しているもの */
  contents: string;
  /** 加工の有無 */
  modification: string;
}

/**
 * NVD API利用規定に基づく表示文（指示書 §5.2、NVD Terms of Use）
 */
export const NVD_NOTICE = 'This product uses the NVD API but is not endorsed or certified by the NVD.';

/**
 * NVD利用規約の公式URL
 */
export const NVD_TERMS_URL = 'https://nvd.nist.gov/developers/terms-of-use';

/**
 * ダッシュボードのデータ出典ビューのHTML要素ID
 */
export const DATA_SOURCES_VIEW_ID = 'dataSourcesView';

/**
 * 同梱データソースの一覧（7種類）
 */
export const BUNDLED_DATA_SOURCES: readonly BundledDataSource[] = [
  {
    id: 'nvd',
    name: 'NIST National Vulnerability Database (NVD)',
    url: 'https://nvd.nist.gov/',
    license: null,
    licenseLabel: '公有（米国政府の著作物）。NVD API の利用規約に従います',
    licenseUrl: 'https://nvd.nist.gov/developers/terms-of-use',
    contents: 'CVE の CVSS スコア・ベクトル・参照 URL',
    modification: '必要な項目だけを抜き出して加工しています。加工した内容は NVD が提供したものではなく、NVD による承認・認定も受けていません',
  },
  {
    id: 'ghsa',
    name: 'GitHub Advisory Database (OSV.dev 経由: npm / Packagist)',
    url: 'https://github.com/github/advisory-database',
    license: 'CC-BY-4.0',
    licenseLabel: 'CC BY 4.0',
    licenseUrl: 'https://creativecommons.org/licenses/by/4.0/',
    contents: 'GHSA の ID・影響範囲・タイトル',
    modification: 'OSV.dev 経由で取得し、影響範囲・重大度・タイトルを抜き出して加工しています',
  },
  {
    id: 'ubuntu',
    name: 'OSV.dev (Ubuntu Security Notices)',
    url: 'https://github.com/canonical/ubuntu-security-notices',
    license: 'CC-BY-SA-4.0',
    licenseLabel: 'CC BY-SA 4.0（Ubuntu の部分）',
    licenseUrl: 'https://creativecommons.org/licenses/by-sa/4.0/',
    contents: 'CVE ごとの状態・修正版・USN の ID',
    modification: 'OSV.dev 経由で取得し、状態・修正版を抜き出して加工しています。加工した Ubuntu の部分も CC BY-SA 4.0 です',
  },
  {
    id: 'debian',
    name: 'OSV.dev (Debian Security Tracker)',
    url: 'https://osv.dev/list?ecosystem=Debian',
    license: null,
    licenseLabel: 'ライセンスの明記なし（出典のみ表示）',
    licenseUrl: null,
    contents: 'CVE ごとの状態・修正版',
    modification: 'OSV.dev 経由で取得し、状態・修正版を抜き出して加工しています',
  },
  {
    id: 'endoflife',
    name: 'endoflife.date',
    url: 'https://endoflife.date/',
    license: 'MIT',
    licenseLabel: 'MIT License',
    licenseUrl: 'https://github.com/endoflife-date/endoflife.date/blob/master/LICENSE',
    contents: '製品のサポート期間（サイクルごとのサポート終了日）',
    modification: 'サポート期間だけを抜き出して加工しています（製品の説明文は使っていません）',
  },
  {
    id: 'kev',
    name: 'CISA Known Exploited Vulnerabilities Catalog',
    url: 'https://github.com/cisagov/kev-data',
    license: 'CC0-1.0',
    licenseLabel: 'CC0 1.0',
    licenseUrl: 'https://creativecommons.org/publicdomain/zero/1.0/',
    contents: '悪用が確認された CVE の一覧',
    modification: 'CVE の ID だけを使い、該当する脆弱性に印を付けています',
  },
  {
    id: 'psl',
    name: 'Public Suffix List',
    url: 'https://publicsuffix.org/',
    license: 'MPL-2.0',
    licenseLabel: 'MPL 2.0',
    licenseUrl: 'https://mozilla.org/MPL/2.0/',
    contents: 'ドメインの区切りの規則（src/security/psl-rules.generated.ts）',
    modification: '規則を TypeScript の形に変換しています（生成ファイルの先頭に MPL 2.0 の表示を残しています）',
  },
] as const;

/**
 * WordPress プラグイン脆弱性データの著作権表示・許諾文・規約 URL（plugins.json の notice の 1 件分）
 */
export interface WordPressNoticeEntry {
  notice: string;
  license: string;
  licenseUrl: string;
}

/**
 * WordPress プラグイン脆弱性データの著作権表示一覧（Defiant および MITRE）
 */
export interface WordPressDataNotice {
  defiant: WordPressNoticeEntry;
  mitre: WordPressNoticeEntry;
}

/**
 * src/shared/wordpress-data-notice.json の値（plugins.json の notice の写し。CI が一致を確かめる）
 */
export const WORDPRESS_DATA_NOTICE: WordPressDataNotice = wordpressDataNotice;

/**
 * WordPress プラグイン照合用データソース ID
 */
export type WordPressDataSourceId = 'wordfence' | 'mitre';

/**
 * WordPress プラグイン照合用データソース定義
 */
export interface WordPressDataSource {
  id: WordPressDataSourceId;
  /** 出典の名前 */
  name: string;
  /** 出典の URL（https） */
  url: string;
  /** 画面と文書に出すライセンスの表記 */
  licenseLabel: string;
  /** 著作権表示（WORDPRESS_DATA_NOTICE の notice） */
  copyright: string;
  /** 許諾文の全文（WORDPRESS_DATA_NOTICE の license） */
  licenseText: string;
  /** 規約の URL（WORDPRESS_DATA_NOTICE の licenseUrl） */
  termsUrl: string;
  /** 同梱しているもの */
  contents: string;
  /** 加工の内容 */
  modification: string;
}

/**
 * WordPress プラグインの照合に使うデータの出典一覧（2 種類）
 */
export const WORDPRESS_DATA_SOURCES: readonly WordPressDataSource[] = [
  {
    id: 'wordfence',
    name: 'Wordfence Intelligence (Defiant Inc.)',
    url: 'https://www.wordfence.com/threat-intel/vulnerabilities',
    licenseLabel: 'Defiant の許諾（記録へのリンク・著作権表示・許諾文を含めることが条件）',
    copyright: WORDPRESS_DATA_NOTICE.defiant.notice,
    licenseText: WORDPRESS_DATA_NOTICE.defiant.license,
    termsUrl: WORDPRESS_DATA_NOTICE.defiant.licenseUrl,
    contents: 'WordPress のプラグイン・テーマの脆弱性の記録の ID・CVE・CVSS・影響する版の範囲・修正版（data/wordpress-plugins.json、data/wordpress-themes.json）',
    modification:
      'Wordfence Intelligence の脆弱性データフィードから、プラグインとテーマの記録だけを選び、記録の ID・CVE・CVSS・影響する版の範囲・修正版を抜き出して加工しています。記録の文章（題名・説明など）は使っていません。加工した内容は Defiant が提供したものではなく、Defiant による承認・推奨を受けたものでもありません',
  },
  {
    id: 'mitre',
    name: 'CVE (The MITRE Corporation)',
    url: 'https://www.cve.org/',
    licenseLabel: 'MITRE の CVE の利用条件（著作権表示と許諾文を含めることが条件）',
    copyright: WORDPRESS_DATA_NOTICE.mitre.notice,
    licenseText: WORDPRESS_DATA_NOTICE.mitre.license,
    termsUrl: WORDPRESS_DATA_NOTICE.mitre.licenseUrl,
    contents: 'Wordfence Intelligence の記録に含まれる CVE の ID',
    modification:
      'Wordfence Intelligence の記録に含まれる CVE の ID だけを使い、「CVE-」を除いた形で持つように加工しています。表示するときに「CVE-」を付け直しています',
  },
] as const;
