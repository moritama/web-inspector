/**
 * Web Technology & Security Inspector
 * 共通型定義 (src/shared/types.ts) - Version 1.1.0
 */

/**
 * 技術カテゴリ種別
 */
export type TechnologyCategory =
  | 'web-server'             // Webサーバー
  | 'programming-language'    // サーバーサイドプログラミング言語 / ランタイム
  | 'framework'              // バックエンドフレームワーク
  | 'cms'                     // コンテンツ管理システム (CMS)
  | 'js-framework'            // JavaScriptフレームワーク
  | 'js-css-library'          // JavaScript / CSSライブラリ
  | 'cdn-waf'                 // CDN / WAF / リバースプロキシ
  | 'hosting-cloud'           // ホスティング / クラウド基盤 (Vercel, Netlify, AWS ALB等)
  | 'analytics-tracking'      // アクセス解析・タグ管理 (GA, GTM, Clarity等)
  | 'security-service';       // セキュリティ・監視サービス (Sentry, reCAPTCHA等)

/**
 * 連動・推論関係の種別 (Rev.1.2 IMP-17)
 * - runtime-dependency: 実行時依存（例: Laravel → PHP, Express → Node.js）
 * - framework-dependency: フレームワーク基盤依存（例: Next.js → React, Nuxt → Vue）
 * - possible-runtime: 実行環境の候補（例: Next.js → Node.js [静的配信の可能性あり]）
 * - technology-association: 関連技術（例: 特定ホスティングとの親和性）
 */
export type ImplicationType =
  | 'runtime-dependency'
  | 'framework-dependency'
  | 'possible-runtime'
  | 'technology-association';

/**
 * 検出方式の区分 (Rev.1.2 IMP-18)
 * - direct: 直接検出（固有の観測情報あり）
 * - inferred: 連動検知（技術的依存関係から推定）
 * - associated: 関連技術（使用を裏付ける直接証拠なし）
 */
export type DetectionMethod =
  | 'direct'
  | 'inferred'
  | 'associated';

/**
 * ランタイム実行状態 (Rev.1.2 IMP-17)
 * - confirmed: 稼働確認済み（直接シグナルや必須実行環境）
 * - possible: 稼働可能性あり（静的配信等の代替構成があり得る）
 * - unknown: 稼働状態未確認（外部から実行状態を観測できない）
 * - not-applicable: 該当なし（フロントエンドライブラリ等、サーバーランタイムを持たない）
 */
export type RuntimeStatus =
  | 'confirmed'
  | 'possible'
  | 'unknown'
  | 'not-applicable';

/**
 * 確信度レベル (仕様書第5項)
 * - high: 80〜100 (明確な固有シグナルがある)
 * - medium: 50〜79 (複数の間接的な証拠がある)
 * - low: 1〜49 (可能性を示す証拠がある)
 * - none: 0 (判断できる証拠がない)
 */
export type ConfidenceLevel = 'high' | 'medium' | 'low' | 'none';

/**
 * 検出根拠の種別 (Version 1.1 ADD-07)
 */
export type EvidenceType =
  | 'runtime'               // JavaScript実行時情報 (window.jQuery, window.bootstrap等)
  | 'html'                  // HTML要素・属性 (ng-version, data-reactroot等)
  | 'script-url'            // JavaScriptファイルURL
  | 'css-url'               // CSSファイルURL
  | 'link'                  // link要素 (rel=alternate 等)
  | 'css-comment'           // CSSファイル内のコメント
  | 'response-header'       // HTTPレスポンスヘッダー
  | 'cookie-name'           // Cookie名
  | 'url-pattern'           // URLパス・クエリ
  | 'dom-marker'            // DOMマーカー
  | 'pattern';              // その他パターン

/** Cookie のスコープ（v1.8.2 T03 / H1・H3）。host = host-only、domain = Domain 属性あり（親ドメイン・apex を含む）、unknown = document.cookie にだけある */
export type CookieScope = 'host' | 'domain' | 'unknown';

/**
 * 検出根拠 (エビデンス)
 */
export interface Evidence {
  type: EvidenceType;
  /** 検出項目名 */
  name: string;
  /** 観測された値 */
  value: string;
  /** 取得元URLまたは実行時オブジェクトパス */
  source: string;
  /** 補足説明 */
  detail?: string;
  /** 確信度 */
  confidence?: 'high' | 'medium' | 'low';
  /** この単体エビデンスが付与する基礎スコア */
  weight?: number;
  /** Cookie のスコープ (v1.8.2 T03) */
  cookieScope?: CookieScope;
}

/**
 * EOL・サポート状況 (Version 1.1 ADD-04)
 */
export type SupportStatus =
  | 'Supported'     // サポート中
  | 'Maintenance'   // 限定保守・セキュリティ修正のみ
  | 'EOL'           // サポート終了 (End of Life)
  | 'Unknown';      // 情報不足・判定不可

/**
 * EOL詳細情報
 */
export interface EolInfo {
  status: SupportStatus;
  eolDate: string | null;       // YYYY-MM-DD または YYYY-MM
  releaseDate?: string | null;
  supportedUntil?: string | null;
  source: string;               // 公式ポリシーまたはendoflife.date
  sourceUrl?: string;
  recommendation: string;       // 推奨対応
  /** 表示用カスタムラベル (v1.7.0 T14 / D1) */
  label?: string;
  /** カスタム補足説明・推奨文 (v1.7.0 T14 / D1) */
  note?: string;
}

/**
 * オフライン脆弱性DB照合ステータス (Rev.2.1 IMP-06 / 5.5)
 * - Matched: 収録済み脆弱性の影響バージョン範囲に一致
 * - No Match: 収録済み技術だが該当する脆弱性なし (安全を保証するものではない)
 * - Not Covered: DB収録対象外の技術
 * - Unknown Version: バージョンが不明・パース不能
 * - Lookup Error: 照合処理エラー
 */
export type OfflineMatchStatus =
  | 'Matched'
  | 'No Match'
  | 'Not Covered'
  | 'Unknown Version'
  | 'Lookup Error';

/**
 * DB鮮度レベル (Rev.2.1 IMP-06 / 5.8)
 * - fresh: 0〜7日 (最新に近い)
 * - moderate: 8〜30日 (更新確認推奨)
 * - stale: 31日以上 (古い)
 * - unknown: 更新日不明
 */
export type DbFreshnessLevel = 'fresh' | 'moderate' | 'stale' | 'unknown';

/**
 * 製品ごとの脆弱性DB収録情報 (v1.7.0 T04 / SPEC-03)
 */
export interface AdvisoryProductCoverage {
  count: number;
  sources: string[];
}

/** advisory-db.json の sources の要素（v1.8.2 T06。schema 2.3 以前の文字列は名前だけの要素にそろえる） */
export interface AdvisoryDbSourceRecord {
  name: string;
  url: string | null;          // https のみ。古い文字列・不正な値は null
  ecosystem: string | null;
  license: string | null;
  licenseNote?: string;        // 空でない文字列のときだけ
  retrievedAt: string | null;  // Date.parse できる文字列のときだけ
  recordCount: number | null;  // 0 以上の整数のときだけ。古い文字列は null（0 にしない）
}

/**
 * 脆弱性DBスナップショットメタデータ (Rev.2.1 IMP-06 / 5.4)
 */
export interface AdvisoryDbMetadata {
  schemaVersion: string;
  dataVersion: string;
  generatedAt: string;
  sources: string[];
  sourceRecords?: AdvisoryDbSourceRecord[];
  coverage: {
    technologies: string[];
    totalAdvisories?: number;
    byProduct?: Record<string, AdvisoryProductCoverage | number>;
  };
  advisoryCount: number;
  productCount: number;
  syncStatus: 'success' | 'partial' | 'failed';
}

/**
 * 脆弱性照合ステータス (Version 1.1 ADD-05 / 後方互換保持)
 */
export type AdvisoryMatchStatus =
  | 'Potentially Affected'  // 影響バージョン範囲に一致 (Matched)
  | 'Not Affected'          // 対象アドバイザリの影響範囲外 (No Match)
  | 'Needs Review'          // 追加確認が必要 (Unknown Version)
  | 'No Data'               // 該当情報が見つからない (Not Covered)
  | 'Lookup Failed';        // 情報取得に失敗 (Lookup Error)

/**
 * 脆弱性修正版提供ステータス (v1.7.0 T03 / SPEC-13)
 * - fixed: 全影響系列に修正版あり
 * - partial: 一部の系列のみ修正版あり（古い系列には修正版なし）
 * - none: 公式の修正版なし（全バージョン影響またはEOL）
 * - unknown: 修正版の情報がDBになし
 */
export type AdvisoryFixStatus = 'fixed' | 'partial' | 'none' | 'unknown';

/**
 * 脆弱性 (CVE / GHSA) 詳細アイテム
 */
export interface SecurityAdvisory {
  id: string;               // 例: "CVE-2019-8331", "GHSA-xxxx"
  aliases?: string[];       // 関連CVE/GHSA ID
  title: string;
  severity:
    | 'critical'
    | 'high'
    | 'medium'
    | 'low'
    | 'unknown'
    | 'CRITICAL'
    | 'HIGH'
    | 'MEDIUM'
    | 'LOW'
    | 'UNKNOWN';
  cvssScore?: number | null;
  affectedRange: string;    // 例: "< 4.3.1", ">= 4.0.0, < 4.3.1"
  fixedVersion: string | null; // 例: "4.3.1"
  /** 修正版の提供状態 (v1.7.0 T03 / SPEC-13) */
  fixStatus?: AdvisoryFixStatus;
  /** CISA KEV（悪用確認済み脆弱性カタログ）掲載フラグ (v1.7.0 T03 / SPEC-13) */
  kev?: boolean;
  /** CISA KEV 掲載日 (YYYY-MM-DD) (v1.7.0 T03 / SPEC-13) */
  kevDateAdded?: string | null;
  summary: string;
  publishedDate?: string;
  referenceUrls: string[];
}

/**
 * バージョン整合性判定結果 (Version 1.1 ADD-03)
 */
export type VersionMismatchStatus =
  | 'match'           // 一致 (OK)
  | 'mismatch'        // 要確認 (不一致)
  | 'indeterminate'   // 判定不能 (どちらか一方または両方が不明)
  | 'multiple';       // 複数バージョン検出

/**
 * バージョン整合性詳細
 */
export interface VersionIntegrityInfo {
  jsVersion: string | null;
  cssVersion: string | null;
  status: VersionMismatchStatus;
  detail: string;
  recommendation: string;
}

/**
 * 同一技術のバージョン別検出インスタンス (v1.7.0 T08 / SPEC-10)
 */
export interface TechnologyInstance {
  /** 検出されたバージョン（不明な場合は null） */
  version: string | null;
  /** バージョン取得元 */
  versionSource?: string;
  /** Linuxディストリビューション版ヒント */
  distroHint?: string;
  /** このインスタンスの検出根拠リスト */
  evidence: Evidence[];
  /** 技術ごとのディストリでの CVE の判定 (v1.8.1 T06) */
  distroAdvisories?: DistroAdvisoryAssessment;
  /** 該当する既知脆弱性一覧 */
  advisories: SecurityAdvisory[];
  /** EOL詳細情報 */
  eol: EolInfo;
  /** EOL詳細情報（DetectedTechnology互換エイリアス） */
  eolInfo?: EolInfo;
  /** EOLサポート状況 */
  supportStatus?: SupportStatus;
  /** EOL日 */
  eolDate?: string | null;
  /** 脆弱性照合ステータス */
  advisoryMatchStatus?: AdvisoryMatchStatus;
  /** オフライン照合ステータス */
  offlineMatchStatus?: OfflineMatchStatus;
  /** ユーザー向け脆弱性照合ステータス表示ラベル */
  advisoryStatusLabel?: string;
  /** ディストリビューション版のときの上流版での参考該当件数 */
  upstreamAdvisoriesCount?: number;
  /** 最大CVSSスコア */
  maxCvss?: number | null;
}

/** WordPress プラグインの照合状態（v1.8.6 T03） */
export type WpPluginAssessmentStatus =
  | 'needs-review'
  | 'no-match'
  | 'version-unknown'
  | 'not-covered'
  | 'unavailable';

/** 該当した脆弱性記録（v1.8.6 T03） */
export interface WpPluginAdvisoryMatch {
  /** Wordfence 記録の UUID（36 文字） */
  id: string;
  /** CVE-YYYY-N。無ければ null */
  cve: string | null;
  /** CVSS スコア。無ければ（データの 0）null */
  cvss: number | null;
  /** 修正版の一覧（無ければ空配列） */
  patchedVersions: string[];
  /** すべての版が対象か（範囲が * から *） */
  allVersions: boolean;
}

/** プラグインごとの照合結果（v1.8.6 T03。項目の名前は固定） */
export interface WpPluginAssessment {
  status: WpPluginAssessmentStatus;
  /** 収録件数（informational を除く） */
  recordedCount: number;
  /** 該当の総数 */
  matchedCount: number;
  /** 該当した記録（最大 10 件） */
  matched: WpPluginAdvisoryMatch[];
}

/** 著作権およびライセンス表記項目 */
export interface WpAdvisoryNoticeEntry {
  notice: string;
  license: string;
  licenseUrl: string;
}

/** 同梱プラグインデータの notice（§4.1） */
export interface WpAdvisoryNotice {
  /** 記録詳細ページの URL テンプレート */
  recordUrl: string;
  defiant: WpAdvisoryNoticeEntry;
  mitre: WpAdvisoryNoticeEntry;
}

/** レポートに保持する同梱プラグインデータのメタ情報（著作権表示と取得日時） */
export interface WpAdvisoryDataInfo {
  fetchedAt: string;
  notice: WpAdvisoryNotice;
}

/**
 * WordPress プラグイン・テーマの検出情報 (v1.7.1 T09 / K, v1.8.6 T01)
 */
export interface WpExtensionInfo {
  /** プラグインまたはテーマのスラッグ名 */
  name: string;
  /** 推定した版（versionStatus が 'estimated' のときだけ持つ）。保存済みの履歴では ?ver= の値 */
  version?: string | null;
  /** 版の推定の結果（v1.8.6 T01）。保存済みの履歴は持たない */
  versionStatus?: 'estimated' | 'unknown';
  /** 版不明で 2 種類以上残ったときの候補（見つかった順に最大 5） */
  versionCandidates?: string[];
  /** 版の取得元（テーマ用）。'style-css' は style.css ヘッダー、'asset-ver' は ?ver= 推定 */
  versionSource?: 'style-css' | 'asset-ver';
  /** 子テーマの場合の親テーマスラッグ */
  parentTheme?: string;
  /** 同梱プラグインまたはテーマ脆弱性データとの照合結果（v1.8.6 T03、v1.8.8 T03。保存済みの履歴は持たない） */
  assessment?: WpPluginAssessment;
}

/**
 * 検出されたWeb技術 (Version 1.1 拡張)
 */
export interface DetectedTechnology {
  /** 技術名 (例: "jQuery", "Bootstrap", "PHP", "Apache") */
  technology: string;
  /** カテゴリ */
  category: TechnologyCategory;
  /** 検出フラグ */
  detected: boolean;
  /** 特定された代表バージョン（複数バージョン検出時は最も古いバージョン） */
  version: string | null;
  /** バージョン取得元 ('runtime' | 'css-url' | 'css-comment' | 'script-url' | 'header' | 'meta' | 'pattern') */
  versionSource?: string;
  /** Linuxディストリビューション版ヒント (T04 / SPEC-02) (例: 'Ubuntu', 'Debian', 'RHEL', 'ubuntu-package') */
  distroHint?: string;
  /** 確信度スコア (0〜100) */
  confidence: number;
  /** 確信度判定ラベル */
  confidenceLevel: ConfidenceLevel;
  /** 判定根拠リスト */
  evidence: Evidence[];
  /** 同一技術のバージョン別インスタンス一覧（最大5件、古いバージョン順） (v1.7.0 T08 / SPEC-10) */
  instances?: TechnologyInstance[];
  /** WordPress プラグイン一覧（WordPress 検出時のみ。同梱の Wordfence のデータと照合した結果を assessment に持つ。v1.8.6〜） (v1.7.1 T09 / K) */
  wpPlugins?: WpExtensionInfo[];
  /** WordPress テーマ一覧（WordPress 検出時のみ。v1.8.8 から同梱のテーマの脆弱性データと照合した結果を assessment に持つ） (v1.7.1 T09 / K) */
  wpThemes?: WpExtensionInfo[];
  /** WordPress プラグイン脆弱性データの著作権表記と取得日時（v1.8.6 T03。読み込めたときだけ持つ） */
  wpAdvisoryData?: WpAdvisoryDataInfo;
  /** OS リリースの推定 (v1.8.1 T03) */
  distroInference?: DistroInference;
  /** 技術ごとのディストリでの CVE の判定 (v1.8.1 T06) */
  distroAdvisories?: DistroAdvisoryAssessment;
  /** 参考: 上流の版による EOL（数えない） (v1.8.1 T03) */
  upstreamEolInfo?: EolInfo;
  /** Cookie スコープにより確信度を 35 に下げた印 (v1.8.2 T03 / H2) */
  cookieScopeDowngraded?: boolean;

  // --- Version 1.1 追加項目 ---
  /** CSS側から検出されたバージョン */
  cssVersion?: string | null;
  /** JavaScript側から検出されたバージョン */
  jsVersion?: string | null;
  /** CSSとJSのバージョン整合性 */
  versionIntegrity?: VersionIntegrityInfo;
  /** EOLサポート状況 */
  supportStatus?: SupportStatus;
  /** EOL日 */
  eolDate?: string | null;
  /** EOL詳細 */
  eolInfo?: EolInfo;
  /** 脆弱性照合ステータス */
  advisoryMatchStatus?: AdvisoryMatchStatus;
  /** オフライン照合ステータス (Rev.2.1 IMP-06) */
  offlineMatchStatus?: OfflineMatchStatus;
  /** DB鮮度ステータス (Rev.2.1 IMP-06) */
  isStale?: boolean;
  dbFreshness?: DbFreshnessLevel;
  /** 該当する既知脆弱性一覧 */
  advisories?: SecurityAdvisory[];
  /** 最大CVSSスコア */
  maxCvss?: number | null;
  /** 脆弱性データ更新日時 */
  advisoryDataUpdatedAt?: string;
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
  /** 既知の脆弱性に該当したときの、製品ごとの注記（axios・Next.js。advisory-product-policy.ts の findingNote）(v1.8.8 T05) */
  advisoryFindingNote?: string;

  /** 技術の概要 */
  description?: string;
  /** 公式サイトURL */
  website?: string;
  /** アイコン識別子 */
  icon?: string;

  /** 複数技術の推定候補グループであるフラグ (例: XSRF-TOKEN による複数バックエンド候補) */
  isCandidateGroup?: boolean;
  /** 候補に含まれる個別技術名リスト */
  candidateTechnologies?: string[];

  // --- Version 1.6 追加項目 (IMP-17 / IMP-18 / IMP-19) ---
  /** 検出方式区分 ('direct': 直接検出, 'inferred': 連動検知, 'associated': 関連技術) */
  detectionMethod?: DetectionMethod;
  /** 連動・推論関係の種別 */
  implicationType?: ImplicationType;
  /** 推論元の技術名 */
  inferredFrom?: string;
  /** ランタイム実行状態 ('confirmed', 'possible', 'unknown', 'not-applicable') */
  runtimeStatus?: RuntimeStatus;
  /** 推論経路 */
  inferencePath?: string[];
}

/**
 * セキュリティ診断カテゴリ
 */
export type SecurityCategory =
  | 'http-headers'            // HTTPセキュリティヘッダー
  | 'cookies'                 // Cookie属性・セキュリティ
  | 'https-communication'     // HTTPS・混在コンテンツ
  | 'information-disclosure'  // サーバー・言語等の情報漏洩
  | 'cors'                    // CORS設定
  | 'library-security';       // ライブラリEOL・既知脆弱性

/**
 * セキュリティ診断ステータス
 */
export type SecurityStatus = 'pass' | 'warning' | 'fail' | 'info' | 'unknown' | 'not-applicable';

/**
 * セキュリティ診断重大度
 */
export type SecuritySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info' | 'unknown';

/**
 * セキュリティ診断チェック結果
 */
export interface SecurityCheckResult {
  checkId: string;
  category: SecurityCategory;
  name: string;
  status: SecurityStatus;
  severity: SecuritySeverity;
  observed: string;
  description: string;
  recommendation: string;
  referenceUrls: string[];
  scope: string;
  /** Secure 未設定の Cookie のうち、親ドメインのスコープ（hostOnly === false）の件数。1 以上のときだけ付ける (v1.8.2 T04) */
  parentDomainCookieCount?: number;
  /** 安定ID (Rev.2.1 IMP-07 / IMP-10) */
  findingId?: string;
  /** 例外・許容ステータス (Rev.2.1 IMP-10) */
  exceptionStatus?: ExceptionStatus;
  /** 許容設定の理由 (Rev.2.1 IMP-10) */
  exceptionReason?: string;
  /** 許容設定ID (Rev.2.1 IMP-10) */
  exceptionId?: string;
}

/**
 * 差分種別 (Rev.2.1 IMP-09 / 8.2)
 */
export type DiffType =
  | 'Added'      // 新規検出
  | 'Removed'    // 未検出化
  | 'Changed'    // 値や設定の変化
  | 'Resolved'   // 問題の解消を観測
  | 'Regressed'  // 新たな問題を検出
  | 'Unchanged'  // 変化なし
  | 'Unknown';   // 比較不能

/**
 * 差分原因分類 (Rev.2.1 IMP-09 / 8.3)
 */
export type DiffCause =
  | 'site-change'            // サイト側の構成・設定変更
  | 'advisory-update'        // CVE/EOL情報の更新
  | 'rule-update'            // Web Inspectorの診断ルール変更
  | 'inspection-difference'  // 調査権限・対象範囲の違い
  | 'unknown';               // 原因不明・複数候補

/**
 * 詳細差分項目 (Rev.2.1 IMP-09)
 */
export interface DetailedDiffItem {
  id: string;
  category: 'technology' | 'security' | 'cookie' | 'coverage';
  target: string;
  diffType: DiffType;
  diffCause: DiffCause;
  causeExplanation: string;
  before: string | null;
  after: string | null;
}

/**
 * 拡張レポート比較結果 (Rev.2.1 IMP-09)
 */
export interface EnhancedReportComparison {
  reportA: InspectionReport;
  reportB: InspectionReport;
  diffItems: DetailedDiffItem[];
  summary: {
    addedCount: number;
    removedCount: number;
    changedCount: number;
    resolvedCount: number;
    regressedCount: number;
    causes: Record<DiffCause, number>;
  };
  addedTechnologies: string[];
  removedTechnologies: string[];
  versionChanges: Array<{ technology: string; before: string | null; after: string | null }>;
  newSecurityIssues: string[];
  resolvedSecurityIssues: string[];
}

/**
 * 診断項目の例外状態 (Rev.2.1 IMP-10 / 9.2)
 */
export type ExceptionStatus =
  | 'active'          // 通常表示 (例外未設定)
  | 'accepted'        // リスク許容
  | 'false-positive'  // 誤検知
  | 'muted'           // 通知抑制
  | 'expired';        // 許容期限切れ

/**
 * 診断項目の許容・除外設定エンティティ (Rev.2.1 IMP-10 / 9.3)
 */
export interface FindingException {
  id: string;               // UUID
  findingId: string;        // 安定ID (FindingIdentity / checkId / checkId:resource)
  checkId?: string;         // 診断項目ID (v1.7.0 T10 / IMPL-09)
  resourceKey?: string;     // リソース識別キー (v1.7.0 T10 / IMPL-09)
  targetUrl?: string;       // 適用対象URL (空ならホスト全体または全サイト)
  targetHost?: string;      // 適用対象ホスト名
  status: 'accepted' | 'false-positive' | 'muted';
  reason: string;           // 許容理由
  createdAt: string;        // ISO日時
  expiresAt?: string;       // 有効期限 (任意)
  ruleVersion?: string;     // 設定時のルールバージョン
}

/**
 * Cookieの用途別カテゴリ (Version 1.2 IMP-01 / v1.7.1 T07)
 */
export type CookieCategory =
  | 'authentication'  // 認証・セッション
  | 'csrf'            // CSRF保護トークン
  | 'analytics'       // トラッキング・アクセス解析
  | 'advertising'     // 広告・マーケティング
  | 'consent'         // 同意管理
  | 'preferences'     // UI・表示設定
  | 'general';        // 一般・その他

/**
 * Cookie診断における個別指摘事項
 */
export interface CookieIssue {
  id: string;
  name: string;
  category: CookieCategory;
  severity: SecuritySeverity;
  missingAttributes: ('Secure' | 'HttpOnly' | 'SameSite' | 'Prefix')[];
  description: string;
  recommendation: string;
}

/**
 * Cookie属性診断用サマリー
 */
export interface CookieAnalysisResult {
  totalCount: number;
  secureCount: number;
  issues: CookieIssue[];
}

/**
 * Chrome API SameSiteStatus の内部正規化表現 (Rev.2.1 IMP-04)
 */
export type NormalizedSameSite =
  | 'none'
  | 'lax'
  | 'strict'
  | 'unspecified'
  | 'unknown';

/**
 * Cookie分類のあいまい性と確信度 (Rev.2.1 IMP-04)
 */
export interface CookieClassification {
  category: CookieCategory;
  confidence: 'high' | 'medium' | 'low' | 'unknown';
  matchedRules: string[];
  ambiguous: boolean;
  overridden: boolean;
}

/**
 * Cookie診断用属性情報 (※値は除外)
 */
export interface InspectedCookieInfo {
  name: string;
  value?: string;
  domain?: string;
  path?: string;
  secure?: boolean;
  httpOnly?: boolean;
  sameSite?: 'no_restriction' | 'lax' | 'strict' | 'unspecified';
  normalizedSameSite?: NormalizedSameSite;
  session?: boolean;
  hostOnly?: boolean;
  partitioned?: boolean;
  partitionKey?: string | null;
  expirationDate?: number;
  hostPrefixValid?: boolean;
  securePrefixValid?: boolean;
  prefixType?: '__Secure-' | '__Host-' | '__Http-' | '__Host-Http-' | null;
  category?: CookieCategory;
  classification?: CookieClassification;
  issues?: string[];
}

/**
 * 安定ID生成用識別子 (Rev.2.1 IMP-07)
 */
export interface FindingIdentity {
  ruleId: string;
  origin: string;
  resourceKey: string;
  targetKey: string;
  scopeKey?: string;
}

/**
 * CSP取得元種別 (Rev.2.1 IMP-05)
 */
export type CSPSource = 'response-header' | 'meta';

/**
 * 独立したCSPポリシー情報 (Rev.2.1 IMP-05)
 */
export interface CSPPolicy {
  id: string;
  source: CSPSource;
  mode: 'enforce' | 'report-only';
  directives: Record<string, string[]>;
  rawValue: string;
  warnings: string[];
  observedAt: string;
}

/**
 * CSP診断指摘事項 (Rev.2.1 IMP-05)
 */
export interface CSPFinding {
  id: string;
  policyId: string;
  directive: string;
  effectiveDirective: string;
  severity: SecuritySeverity;
  confidence: ConfidenceLevel;
  description: string;
  recommendation: string;
  evidence: DetectionEvidence[];
}

/**
 * 調査状態種別 (Rev.2.1 IMP-08)
 */
export type InspectionStatus =
  | 'complete'
  | 'partial'
  | 'unavailable'
  | 'not-applicable';

/**
 * 調査範囲・完全性 (Rev.2.1 IMP-08)
 */
export interface InspectionCoverage {
  dom: InspectionStatus;
  headers: InspectionStatus;
  cookies: InspectionStatus;
  iframes: InspectionStatus;
  network: InspectionStatus;
  overallStatus: InspectionStatus;
  details?: {
    missingPermissions?: string[];
    unobservedPreScan?: boolean;
    pageNavigatedDuringScan?: boolean;
    domItemCount?: number;
    headerCount?: number;
    cookieCount?: number;
    /** 完全性が「部分的 (partial)」となった理由一覧 (v1.7.1 T06) */
    partialReasons?: string[];
  };
}

/**
 * 検出エビデンス詳細 (Rev.2.1 IMP-08)
 */
export interface DetectionEvidence {
  id: string;
  type: string;
  source: string;
  observedValue: string;
  confidence: ConfidenceLevel;
  observedAt: string;
}

/**
 * 混在コンテンツ (Mixed Content)
 */
export interface MixedContentItem {
  resourceType:
    | 'image'
    | 'script'
    | 'stylesheet'
    | 'iframe'
    | 'video'
    | 'audio'
    | 'object'
    | 'embed'
    | 'form'
    | 'fetch'
    | 'other';
  url: string;
  elementHtml?: string;
}

/**
 * CSSファイル解析結果 (Version 1.1 ADD-02)
 */
export interface InspectedCssAsset {
  href: string;
  filename: string;
  inferredLibrary?: string;
  inferredVersion?: string | null;
  commentVersion?: string | null;
  evidenceType: 'css-url' | 'css-comment';
  confidence: 'high' | 'medium' | 'low';
}

/**
 * Performance Resource Timing API から観測された読み込み済みリソース項目 (v1.7.1 T05 / E2)
 */
export interface ObservedResourceEntry {
  /** 解決済みのリソース絶対URL (entry.name) */
  url: string;
  /** 読み込み元種別 (entry.initiatorType: script, link, img, fetch, xmlhttprequest, css, other 等) */
  initiatorType: string;
}

/**
 * 通信先には含めない参照のみのURL項目（alternate, canonical, dns-prefetch, preconnect, form action 等）(v1.7.1 T05)
 */
export interface ReferenceOnlyUrlItem {
  /** 参照種別 (alternate, canonical, prev, next, dns-prefetch, preconnect, form 等) */
  sourceType: string;
  /** 解決済みの絶対URL */
  url: string;
}

/**
 * SRI の診断に使う script・stylesheet の情報（integrity の値は持たない）(v1.8.0 T08)
 */
export interface SriResourceItem {
  kind: 'script' | 'stylesheet';
  /** 絶対 URL */
  url: string;
  /** integrity 属性があるか（値は集めない） */
  hasIntegrity: boolean;
}

/**
 * Content ScriptおよびMAIN WorldがDOMから収集するシグナル
 */
export interface DomSignals {
  url: string;
  title: string;
  metaTags: Array<{ name?: string; property?: string; content: string }>;
  scriptUrls: string[];
  linkUrls: Array<{ rel: string; href: string }>;
  /** script要素のsrc属性の元の属性値一覧（検出ルール・互換用）(v1.7.1 T05) */
  rawScriptUrls?: string[];
  /** link要素のrel/href属性の元の属性値一覧（検出ルール・互換用）(v1.7.1 T05) */
  rawLinkUrls?: Array<{ rel: string; href: string }>;
  /** Performance Resource Timing API で観測された読み込み済みリソース一覧 (v1.7.1 T05 / E2) */
  resourceEntries?: ObservedResourceEntry[];
  /** DOM要素（script, 対象link, img, iframe, media等）から解決されたサブリソースURL一覧（補完用）(v1.7.1 T05) */
  domResourceUrls?: string[];
  /** 通信先には含めない参照のみURL一覧（alternate, canonical, form action 等）(v1.7.1 T05) */
  referenceOnlyUrls?: ReferenceOnlyUrlItem[];
  domMarkers: string[];
  htmlSnippets: string[];
  mixedContent: MixedContentItem[];
  cookiesFromDocument: string[];
  // Version 1.1 追加
  cssAssets: InspectedCssAsset[];
  runtimeVersions?: Record<string, string | null>; // window.jQuery, window.bootstrap等
  // Rev.2.1 追加
  metaCsp?: string[];
  // v1.7.0 T06 (SPEC-07): meta 要素の Content-Security-Policy-Report-Only（仕様上無効な指定）
  metaCspReportOnly?: string[];
  // T06 / DOC-01 追加: 特定DOM要素のテキスト先頭200文字 (例: Spring Boot Whitelabel Error Page)
  elementTexts?: string[];
  /** Content Script のシグナル収集が途中で失敗またはフォールバックしたか (v1.7.1 T06) */
  collectionPartial?: boolean;
  /** Content Script の収集が部分的になった理由一覧 (v1.7.1 T06) */
  collectionErrors?: string[];
  /** WAF・ボット確認画面のDOMマーカー (v1.8.0 T04 / G6) */
  interstitialMarkers?: string[];
  /** SRI の診断に使う script・stylesheet の情報（integrity の値は持たない）(v1.8.0 T08) */
  sriResources?: SriResourceItem[];
}

/**
 * ネットワーク生シグナル
 */
export interface NetworkSignals {
  url: string;
  statusCode?: number;
  responseHeaders: Record<string, string[]>;
  cookies: InspectedCookieInfo[];
}

/**
 * 通信先ドメインの所属種別 (Rev.2.1 IMP-11 / 10.2)
 */
export type DomainPartyType = 'first-party' | 'third-party' | 'local';

/**
 * 外部サービスの推定カテゴリ (Rev.2.1 IMP-11 / 10.5)
 */
export type ExternalServiceCategory =
  | 'cdn'           // コンテンツ配信・静的アセット (cdnjs, unpkg, jsdelivr等)
  | 'analytics'     // アクセス解析・トラッキング (GA, GTM, Clarity, Hotjar等)
  | 'advertising'   // 広告・マーケティング配信 (DoubleClick, Ads等)
  | 'fonts'         // Webフォント (Google Fonts, Adobe Typekit等)
  | 'social'        // SNSウィジェット・埋め込み (X/Twitter, Facebook等)
  | 'security'      // セキュリティ・CAPTCHA・Bot対策 (reCAPTCHA等)
  | 'api'           // 外部API・バックエンドサービス
  | 'other';        // その他

/**
 * 接続先ドメイン情報 (Rev.2.1 IMP-11)
 */
export interface ExternalConnectionItem {
  hostname: string;
  registrableDomain: string; // eTLD+1
  publicSuffix: string;
  partyType: DomainPartyType;
  category: ExternalServiceCategory;
  resourceCount: number;
  sampleUrls: string[];
}

/**
 * 外部通信先・サードパーティ総合分析 (Rev.2.1 IMP-11)
 */
export interface ExternalConnectionsAnalysis {
  totalConnections: number;
  /** Local（localhost・IP アドレスなど）のホスト数。総数 = firstPartyCount + thirdPartyCount + localCount (v1.8.2 T05 / H8) */
  localCount?: number;
  firstPartyCount: number;
  thirdPartyCount: number;
  categoryBreakdown: Record<Exclude<ExternalServiceCategory, 'security'>, number> & { security?: number };
  connections: ExternalConnectionItem[];
}

/**
 * WAF・ボット確認画面のベンダー種別 (v1.8.0 T04 / G6)
 */
export type InterstitialVendor = 'Cloudflare' | 'AWS WAF' | 'Fastly';

/**
 * WAF・ボット対策の確認画面検出情報 (v1.8.0 T04 / G6)
 */
export interface InterstitialInfo {
  /** 検出されたベンダー名 */
  vendor: InterstitialVendor;
  /** 判定に使った印（例: 'title: Client Challenge', 'id="fastlyLogo"', 'cf-mitigated: challenge'） */
  evidence: string[];
}

/**
 * CSP の追加項目（v1.8.0 T07）の評価に使う、CSP 以外の観測結果
 */
export interface CspExtrasContext {
  /** DOM で混在コンテンツが 1 件以上検出されたか */
  mixedContentDetected: boolean;
  /** Reporting-Endpoints ヘッダーの値（受け取った行のまま）。ヘッダーが無ければ空配列か undefined */
  reportingEndpoints?: string[];
}

/**
 * 総合調査レポート (Version 1.2 / Rev.2.1)
 */
export interface InspectionReport {
  id: string;
  url: string;
  hostname: string;
  inspectedAt: string;
  extensionVersion: string;
  rulesVersion: string;
  advisoryDatabaseVersion?: string;
  coverage?: InspectionCoverage;
  /** WAF・ボット対策の確認画面の検出結果 (v1.8.0 T04 / G6) */
  interstitial?: InterstitialInfo;
  summary: {
    totalTechnologies: number;
    requiresAttentionCount: number;
    securityFindings: {
      critical?: number;
      high: number;
      medium: number;
      low: number;
      info: number;
      unknown: number;
      notApplicable?: number;
    };
    librarySecurity: {
      eolCount: number;
      vulnerableLibraryCount: number;
      mismatchCount: number;
    };
    isHttps: boolean;
    mixedContentCount: number;
  };
  technologies: DetectedTechnology[];
  securityChecks: SecurityCheckResult[];
  cookies: InspectedCookieInfo[];
  cspPolicies?: CSPPolicy[];
  mixedContent: MixedContentItem[];
  /** 外部通信先・サードパーティ分析結果 (Rev.2.1 IMP-11) */
  externalConnections?: ExternalConnectionsAnalysis;
  /** CSP追加項目診断用のコンテキスト (v1.8.0 T07) */
  cspExtrasContext?: CspExtrasContext;
  /** 履歴保存に失敗したかどうかのフラグ (v1.7.0 T10 / IMPL-06) */
  historySaveFailed?: boolean;
  /** 履歴保存失敗などのストレージ関連警告メッセージ (v1.7.0 T10 / IMPL-06) */
  storageWarning?: string;
  /** 履歴に保存しなかった理由（v1.8.4 T01 / H1）。'incognito' はシークレットウィンドウのタブ。保存の失敗（historySaveFailed）とは別 */
  historySkipped?: 'incognito';
}

/**
 * 調査履歴サマリー
 */
export interface HistoryEntrySummary {
  id: string;
  url: string;
  hostname: string;
  inspectedAt: string;
  technologyCount: number;
  requiresAttentionCount: number;
  eolCount?: number;
  vulnerableCount?: number;
  isHttps: boolean;
}

/**
 * 拡張機能の設定
 */
export interface ExtensionSettings {
  maxHistoryEntries: number;
  theme: 'system' | 'dark' | 'light';
  enableOnlineAdvisoryLookup: boolean; // オンライン脆弱性照合 (デフォルト: false)
}

/**
 * メッセージ型定義
 */
export type ExtensionMessage =
  | { type: 'INSPECT_CURRENT_TAB'; tabId?: number }
  | { type: 'INSPECTION_RESULT'; payload: InspectionReport }
  | { type: 'INSPECTION_ERROR'; error: string }
  | { type: 'GET_REPORT_BY_ID'; id: string }
  | { type: 'GET_ALL_REPORTS' }
  | { type: 'GET_HISTORY' }
  | { type: 'DELETE_HISTORY_ITEM'; id: string }
  | { type: 'CLEAR_HISTORY' }
  | { type: 'GET_FINDING_EXCEPTIONS' }
  | { type: 'SAVE_FINDING_EXCEPTION'; exception: FindingException }
  | { type: 'DELETE_FINDING_EXCEPTION'; id: string }
  | { type: 'QUERY_ONLINE_ADVISORY'; technology: string; version: string }
  | { type: 'GET_SETTINGS' }
  | { type: 'SAVE_SETTINGS'; payload: Partial<ExtensionSettings> };

/**
 * ディストリビューション系統 (v1.8.1 T02)
 */
export type DistroFamily = 'ubuntu' | 'debian' | 'rhel' | 'centos' | 'almalinux' | 'rocky';

/**
 * ディストリビューション対象製品 (v1.8.1 T02)
 */
export type DistroProduct = 'apache' | 'nginx' | 'php' | 'openssl';

/**
 * 上流版→OS リリース対応表のエントリ (v1.8.1 T02)
 */
export interface DistroMapEntry {
  family: DistroFamily;
  release: string;            // `${family}:${cycle}` 例 'ubuntu:20.04'
  codename: string | null;    // Debian / Ubuntu は小文字の名前、RHEL 系は null
  product: DistroProduct;
  upstreamVersions: string[];
  sourcePackage: string;
  verifiedAt: string;         // YYYY-MM-DD
  evidenceUrl: string;        // https
}

/**
 * distro-map.json ファイル全体の構造 (v1.8.1 T02)
 */
export interface DistroMapFile {
  _comment?: string;
  schemaVersion: number;
  entries: DistroMapEntry[];
}

/**
 * OS リリースのライフサイクル情報 (v1.8.1 T02)
 */
export interface DistroReleaseLifecycle {
  release: string;
  family: DistroFamily;
  cycle: string;
  codename: string | null;
  lts: boolean;
  releaseDate: string | null;
  standardSupportEnd: string | null;
  extendedSupportEnd: string | null;
}

/**
 * OSV 由来のディストリビューション脆弱性修正ステータス (v1.8.1 T05)
 */
export type DistroAdvisoryStatus = 'fixed' | 'open' | 'not-affected';

/**
 * OSV 由来のディストリビューション脆弱性エントリ (v1.8.1 T05)
 */
export interface DistroAdvisoryEntry {
  cve: string;
  status: DistroAdvisoryStatus;
  fixedVersions: string[];   // dpkg の版。fixed のとき 1 つ以上。並びは文字列の昇順（版の順ではない）
  esm?: true;                // Ubuntu Pro（ESM）だけの修正
  osvIds: string[];          // 元の OSV ID（UBUNTU-CVE-…、USN-…、DEBIAN-CVE-…、DSA-… など）
}

/**
 * ディストリビューション脆弱性DBの出典情報 (v1.8.1 T05)
 */
export interface DistroSourceRecord {
  name: string;
  url: string;
  ecosystem: string | null;  // 'Debian' | 'Ubuntu' | null（endoflife.date）
  license: string | null;
  licenseNote?: string;
  retrievedAt: string | null;
  recordCount: number;
}

/**
 * advisory-db.json 内の distro 節 (v1.8.1 T02, v1.8.1 T05 で拡張)
 */
export interface AdvisoryDistroSection {
  releases: DistroReleaseLifecycle[];
  map: DistroMapEntry[];
  advisories?: Record<string, Record<string, DistroAdvisoryEntry[]>>; // release → sourcePackage → CVE
  _source?: DistroSourceRecord[];
}

/**
 * OS リリースの推定の確信度 (v1.8.1 T03)
 */
export type DistroInferenceConfidence = 'high' | 'medium' | 'low' | 'none';

/**
 * 推定の根拠 (v1.8.1 T03)
 */
export interface DistroInferenceEvidence {
  header: string;   // 小文字のヘッダー名: 'server' | 'x-powered-by'
  value: string;    // ヘッダーの値（受け取ったまま。200 文字で切る）
  token: string;    // 判断に使った文字列（例 '(Ubuntu)'、'+deb11u5'、'deb.sury.org'、'OpenSSL/1.1.1f'）
  detail: string;   // 日本語の説明（例「括弧内の OS 名から系統を判断しました」）
}

/**
 * 第三者リポジトリ・バックポートの印 (v1.8.1 T03 / H5・H9)
 */
export interface DistroThirdPartyInfo {
  kind: 'third-party' | 'backport';
  marker: string;   // 見つけた印（例 'deb.sury.org'、'+ubuntu20.04'、'~bpo10'）
}

/**
 * 製品ごとの OS リリースの推定 (v1.8.1 T03 / §3.1)
 */
export interface DistroInference {
  family: DistroFamily | null;
  release: string | null;          // 1 件に絞れたときだけ（例 'ubuntu:20.04'）。2 件以上・無しは null
  candidates: string[];            // 候補のリリース（例 ['ubuntu:20.04', 'ubuntu:22.04']）。第三者・none は []
  confidence: DistroInferenceConfidence;
  evidence: DistroInferenceEvidence[];
  thirdParty?: DistroThirdPartyInfo;
  packageVersion?: string;         // ヘッダーから取れたパッケージ版 (v1.8.1 T06)
  note?: string;                   // none・第三者のときの注記
}

/** ディストリでの CVE ごとの判定の区分 (v1.8.1 T06 / §4.2) */
export type DistroCveStatus = 'not-fixed' | 'open' | 'unknown-revision' | 'no-data' | 'fixed' | 'not-affected';

/** 候補のリリースごとの判定 (v1.8.1 T06 / §4.1) */
export interface DistroCveReleaseResult {
  release: string;               // 'ubuntu:20.04'
  sourcePackage: string | null;  // 対応表から決めたソースパッケージ。決められなければ null
  distroStatus: DistroCveStatus;
  fixedVersions: string[];       // そのリリースの修正版（データのまま）
  esm?: true;
  osvIds: string[];
}

/** CVE ごとの判定 (v1.8.1 T06 / §4.2) */
export interface DistroCveAssessment {
  cve: string;
  origin: 'upstream' | 'distro';  // 上流の照合で出た CVE か、ディストリのデータにだけある CVE か
  distroStatus: DistroCveStatus;   // 採った区分（候補が 2 件以上なら悪いほう）
  counted: boolean;                // 要確認件数に数えるか（H4a）
  release: string | null;          // 採った区分のリリース
  sourcePackage: string | null;
  fixedVersions: string[];         // 採ったリリースの修正版（dpkg の版）
  esm?: true;                      // Ubuntu Pro（ESM）だけの修正
  osvIds: string[];                // 元の OSV ID（採ったリリースのもの。無ければ []）
  message: string;                 // 文言（§4.2 の要旨）
  split?: boolean;                 // 候補ごとの結果が分かれたら true
  perRelease?: DistroCveReleaseResult[]; // 候補が 2 件以上のとき、候補ごとの結果（候補の順）
  // engine が上流の advisory から補ってよい表示用の項目（任意）
  title?: string;
  severity?: string;
  cvssScore?: number | null;
  kev?: boolean;
  upstreamFixedVersion?: string | null;
}

/** 技術ごとのディストリでの CVE の判定 (v1.8.1 T06) */
export interface DistroAdvisoryAssessment {
  family: DistroFamily;            // 'ubuntu' | 'debian'
  releases: string[];              // 照合したリリース（inference.candidates のまま）
  packageVersion: string | null;   // ヘッダーから取れたパッケージ版。取れなければ null
  cves: DistroCveAssessment[];     // 個別に並べる CVE（上流の CVE 全件と、ディストリにだけある not-fixed）
  otherFixedCount: number;         // ディストリにだけある CVE のうち fixed の件数（並べない）
  reviewCount: number;             // cves のうち counted の件数
  splitNote?: string;              // 候補で結果が分かれた CVE があるときの注記
  sources: DistroSourceRecord[];   // distro._source のうち、その系統の要素（ecosystem が 'Ubuntu' / 'Debian'）
}
