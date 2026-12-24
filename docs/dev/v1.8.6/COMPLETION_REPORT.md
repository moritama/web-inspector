# v1.8.6 完了報告書

## 1. サマリー

- 作業期間: 2026-12-23 14:55 〜 2026-12-24 11:38（T00 準備コミット `2327ad0` 以降。夜間キットの稼働: 2026-12-24 00:34 〜 11:38）
- ブランチ / 最終コミット: `feature/v1.8.6` / `d9a3547`（T06 完了時点・本報告書コミット前）（起点は main の `9af8771`、準備コミット `2327ad0`）
- 結果: 完了 6 件 / 一部完了 0 件 / 停止・未完了 0 件（夜間キットのタスク 6 件。T00 は人の作業）
- 総合チェック（`node scripts/dev/check-v1.8.6.mjs`）: PASS 53 件、WARN 1 件（C24: 完了報告書が未作成）、FAIL 1 件（C14: 完了報告書が未作成）。C14 は本報告書の作成で解消（スクリプトが再チェック）。C24 も §8 の画面確認項目すべてに URL を記載したことで解消。
- 実施体制: 夜間（無人）モードで実施。設計とテスト・差分のレビューと、実装を、別々の AI コーディングエージェントが担当。変更範囲の確認・テスト・コミットは夜間スクリプトが実行（エージェントは外部データを取得しない。WordPress 用のデータはスクリプトが手元のフィードから作った。advisory-db.json は準備のコミットから変えない）。
- 一言で: WordPress プラグインの版の推定規則を見直してハッシュ・時刻・同梱ライブラリ・本体版の誤採用を排除し（T01）、Wordfence Intelligence プラグイン脆弱性データの生成・検証・週次更新・サイズ/チャンク検査および `verify-nvd` の弱点修正を実装し（T02）、PHP `version_compare` に準拠した版比較とローカル照合を組み込み（T03）、照合結果の 5 出力統一表示・指摘 `SEC-WP-PLUGIN-CVE`・履歴上限縮小対応を行い（T04）、Wordfence/MITRE 出典表示と国内 CMS セッション Cookie 分類を整備したうえで（T05）、バージョン 1.8.6 への引き上げと関連ドキュメントを更新した（T06）。

## 2. 実行環境

| 項目 | 値 |
| --- | --- |
| OS | macOS 27.2.1 |
| Node.js / npm | Node.js: v24.13.0 / npm: 11.6.2 |
| 実装の担当 / モデル | AI コーディングエージェント CLI 1.6.3 / 実装用モデル: Gemini Hydrogen (High) / レビュー用モデル: Gemini Neon (High) |
| 設計・レビューの担当 / モデル | AI コーディングエージェント CLI 2.1.352 (AI agent) / モデル: 既定（未指定） |

## 3. タスク別結果

| ID | 内容 | 結果 | 実装のコミット | 実装の試行 / retry | 所要（分） | テストレビューの指摘（採用 / 却下） | 期待値を変えた既存テスト | 備考 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | WordPress のプラグインの版の推定を直す（A） | 完了 | `b3fb459` | 2 / 1 | 19 | 2 件（2 / 0） | `tests/detection.test.ts`（1 件） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High)。実装 2 回目で完了 |
| T02 | プラグインの脆弱性データの生成・検証・週次の取得と、verify-nvd の弱点（B・D） | 完了 | `3784aee` | 1 / 0 | 29 | 4 件（4 / 0） | なし（前提のみ変更: `tests/ci-db-chunks.test.ts`, `tests/content-script-iife-build.test.ts`） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High)。実装後にスクリプトが `[T02][data]`（`64542ae`）を作成 |
| T03 | プラグインの版の比較と、同梱データとの照合（C） | 完了 | `88c3f01` | 1 / 0 | 21 | 3 件（3 / 0） | なし | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T04 | プラグインの照合の表示・指摘・書き出し・履歴（C） | 完了 | `e9e9234` | 1 / 0 | 195 | 3 件（3 / 0） | なし | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T05 | 出典・著作権の表示と Cookie の用途の分類（D） | 完了 | `982a6e9` | 1 / 0 | 21 | 3 件（3 / 0） | `tests/release-docs-privacy-notices.test.ts`（1 件） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T06 | 版上げ 1.8.6・文書（README・MAINTENANCE_GUIDE・DETECTION_SPECIFICATION など） | 完了 | `d9a3547` | 1 / 0 | 10 | レビュー省略 | なし | モデル: 設計・差分レビュー=既定（未指定）, 実装=Gemini Hydrogen (High) |

- 設計で書いたテストが実装の前から通っていたタスク（夜間ログの red-check。無ければ「なし」）: なし（T01〜T05 はいずれも新規要件のテストが実装前に失敗することを WORKLOG で確認済み。なお T06〔レビュー省略〕は文書・版上げテスト 65 件のうち 50 件が文書未更新のため失敗・15 件が陰性/衛生/既存節維持として通過）。
- テストレビューで、指摘 0 件だったタスクの「検討した観点」（consideredPoints）の要点: なし（レビューを実施した T01〜T05 はいずれも指摘あり〔採用 2〜4 件・却下 0 件〕、T06 はレビュー省略）。

## 4. テスト結果

| コマンド | 結果 | 件数・要点 |
| --- | --- | --- |
| `npm test`（vitest） | 合格 | passed 6029 / skipped 0 / failed 0 |
| `npm run reports:lint` | 合格 | 回帰用フィクスチャ全 4 件合格（合格: 4 件 / 不合格: 0 件 / 保留: 0、`check-result.json` C10: PASS） |
| `npm run build` | 合格 | content-script: 12.14 KB、service-worker: 992.14 KB、dist 合計: 5038.36 KB（`REPORT_DATA.json`。`dist/data/wordpress-plugins.json` を含む）。popup が読み込むチャンク（4 件）合計: 81.35 KB、dashboard が読み込むチャンク（4 件）合計: 152.74 KB（重複を除いた popup・dashboard 合計 6 件: 185.95 KB、いずれも DB・WordPress 用データを含まないことを C25・C46 で確認） |
| 同梱 DB（advisory-db.json） | 合格 | 準備のコミット（`2327ad0`、CVE-2026-56449 の範囲を `= 2.4.68` に修正して再生成）から変わっていない（C13: PASS、build-db --check C13b: PASS）。スキーマ 2.4、dataVersion `20261223`、minExtensionVersion `1.7.0`、totalAdvisories 442 件（fixed 325 / none 12 / partial 9 / unknown 96）、distro 22 リリース・74 エントリ・10 脆弱性リリース（310.67 KB）。空白なしの大きさ（`scripts/ci/check-size.mjs` 出力）: `[advisoryDb] OK: 693462 bytes（空白なし。整形済み 1163174 bytes / REPORT_DATA.json sizeKB: 1135.91 KB） (上限: 2097152 bytes)`、`[distro] OK: 318127 bytes (上限: 819200 bytes)`、`[dist] OK: 1264288 bytes (上限: 3145728 bytes)`（`dist/data/wordpress-plugins.json` は除外） |
| WordPress 用のデータ（plugins.json） | 合格 | slug 数 16827・記録数 46419・大きさ 3803.7 KB（`check-size.mjs`: `3894993 bytes`、上限 `8388608 bytes`、C44: `3.71 MiB`）・取得日 `2026-12-16T20:05:57.830Z`（`REPORT_DATA.json` の `wordpressData`、schemaVersion 1）。`[T02][data]` のコミット（`64542ae`）でスクリプトが手元のフィードから作成。`--check` 合格（C44: PASS） |
| `npm run advisories:verify-nvd` | 合格 | 終了コード 0・合計件数 24 件（一致: 19, 既知の逸脱: 5, 要確認差異: 0 件）（`check-result.json` C42b: PASS、C42: PASS） |
| DB だけのリリースの予行（`scripts/ci/rehearse-db-release.mjs`） | 合格 | Tests 6029 passed (6029)（`check-result.json` C04: PASS） |
| `npm run test:e2e` | 未実行（夜間モード。人間が確認） | |
| `node scripts/dev/check-v1.8.6.mjs` | 報告書作成前: PASS 53 / FAIL 1 / WARN 1 | C14（完了報告書が未作成）は本報告書の作成で解消（スクリプトが再チェック）。WARN（C24: 完了報告書が未作成）も本報告書 §8 の画面確認項目すべてに URL を記載したことで解消。その他 C01〜C13b、C15、C18、C20〜C23、C25〜C49、K01、R01〜R04 はすべて PASS |

- 準備のコミットの後のベースライン: passed 5346 前後 / skipped 0 / failed 0（actionlint がある環境）
- skip 中のテスト（`REPORT_DATA.json` の `vitest.skipped` をそのまま転記。0 件なら「なし」）: なし
- 期待値を変えた既存テスト（全件。設計メモの「期待値を変えた既存テスト」から。なければ「なし」）:
  - **T01**: `tests/detection.test.ts`「K & E4: WordPress で generator がなくてもコアの ver から版が出て、…」— `wpPlugins`・`wpThemes` の `toEqual([{ name, version }])` を、`name`・`version`・`versionStatus` を取り出して比べる形にし、`versionStatus: 'estimated'` を期待するよう変更（H1〜H3 で推定の結果に `versionStatus` が付くため。版の値 `5.8.7`・`5.3`・`1.0` は同じ）。
  - **T05**: `tests/release-docs-privacy-notices.test.ts`「前提: 同梱データ … の数だけ「加工の有無」の行がある」— 期待する行数を `BUNDLED_DATA_SOURCES.length` から `BUNDLED_DATA_SOURCES.length + WORDPRESS_DATA_SOURCES.length` に変更（`THIRD_PARTY_NOTICES.md` に Wordfence と MITRE の 2 節が増えるため）。
  - （補足・T02: 期待値そのものは変えていないが、ビルドが WordPress 用のデータを必要とするため、`tests/ci-db-chunks.test.ts` と `tests/content-script-iife-build.test.ts` に合成 dist への `data/wordpress-plugins.json` 追加と `WORDPRESS_PLUGINS_DATA` 環境変数への固定データ指定の前提を追加）。

## 5. 変更の概要（利用者から見た変化）

1. **WordPress プラグイン・テーマの版の推定精度向上（T01: H1〜H3）**
   - `extractWordPressExtensions(dom, coreVersion)`（`src/detection/engine.ts`）で、最初に見つかった `?ver=` を採るのをやめ、slug（小文字正規化）ごとに集めたすべての `?ver=` から、ハッシュ値・英字、点なし数値、先頭 8 桁以上、WordPress 本体の版（`generator` および同梱ライブラリ以外の `/wp-includes/`）、および 9 種の同梱ライブラリフォルダ（`lib`, `libs`, `library`, `libraries`, `vendor`, `vendors`, `node_modules`, `third-party`, `bower_components`）配下を除外する規則を適用しました。本体の版が 1 つも不明な場合は 2 つ以上の slug（プラグイン・テーマ合計）が共通して持つ値も除外します。
   - 残った値が 1 種類なら推定した版（`versionStatus: 'estimated'`、`推定 x.y.z`）、0 種類または 2 種類以上なら版不明（`versionStatus: 'unknown'`、2 種類以上は候補を最大 5 件保持し `version` キーなし）として表示します。テーマにも同じ推定規則を適用し、照合は行いません。`versionStatus` を持たない保存済み履歴は従来の `(ver: x)` 表記のまま維持しています。
   - `test-server/server.mjs` に確認用ページ `/wp-plugins` を追加しました（すべて相対パスで外部通信なし）。

2. **プラグイン脆弱性データの生成・検証・週次更新・CI 検査と `verify-nvd` 弱点修正（T02: H4〜H7・H14）**
   - `scripts/advisories/wordpress-plugins.mjs` を新設し、Wordfence Intelligence v3 フィードからプラグインのみの記録を抽出し（UUID は 22 文字の base64url 化、1 slug 1 行・インデントなし・決定論的バイト列で出力、`copyrights` の一字一句一致検証・CVSS/UUID/件数 80% 下限検証・リトライ・API キーの完全秘匿）、`[T02][data]` コミット（`64542ae`）で `data/advisories/wordpress/plugins.json` を作成しました。
   - `scripts/advisories/diff-wordpress.mjs` と `diff-db.mjs` CLI で、WordPress 用データの差分（追加・削除・変更・修正版変更・サイズ前後・`major`/`minor`/`none` 分類）を PR 本文と分類に統合しました（5% 超の記録減少・1.5 倍超のサイズ増・schemaVersion/notice 変更・取得失敗を `major`）。
   - `vite.config.ts` でビルド時に `dist/data/wordpress-plugins.json` を出力し、`scripts/ci/check-size.mjs`（WordPress 用データ上限 8 MiB・`dist` 3 MiB 判定からの除外）および `scripts/ci/check-db-chunks.mjs`（JS チャンクへの未混入とファイル存在確認）を更新しました。`.github/workflows/advisory-db-update.yml` と `ci.yml` に取得・検証を組み込みました。
   - `scripts/verify-advisories-nvd.mjs` に `verifyCuratedAdvisories` を追加し、NVD データ不在時の `KNOWN_DEVIATIONS` 項目で `expectedDbRange` 不一致時に `DIFF_DEVIATION_MISMATCH` として失敗させるよう修正しました（H14）。

3. **プラグイン版の PHP `version_compare` 準拠比較とローカル照合（T03: H8〜H11）**
   - `src/detection/wordpress-version.ts` に `compareWordPressVersions` を新設し、PHP `version_compare` の順序規則（`< dev < alpha = a < beta = b < RC = rc < # < pl = p`）に従いつつ、末尾の `.0`（例: `1.2` と `1.2.0`）を同じ版とみなす比較を実装しました。
   - `src/detection/wordpress-advisory.ts` に `assessWordPressPlugins` を新設し、WordPress とプラグインを検出したときのみ `src/detection/wordpress-data-loader.ts` が `chrome.runtime.getURL('data/wordpress-plugins.json')` で読み込み（失敗時は `unavailable` として調査継続）、5 つの状態（`needs-review`・`no-match`・`version-unknown`・`not-covered`・`unavailable`）と上位 10 件（CVSS 降順→CVE 新しい順→ID 順）を `assessment` に格納します。版不明時は全版対象（`*` から `*`）のみを該当とし、`informational` 記録は除外し、WordPress 本体の `advisories` や `maxCvss` には加算しません。

4. **照合結果の統一表示・指摘 `SEC-WP-PLUGIN-CVE`・書き出し・履歴対応（T04: H10〜H12）**
   - `src/shared/wp-plugin-display.ts` を新設し、ポップアップ・ダッシュボード・Markdown・CSV・JSON で 6 パターンの統一文面、内訳、Wordfence 記録への `https` リンク（「Wordfence の記録」）、版の注意（1 回）、Defiant および（CVE 表示時の）MITRE の著作権表示・許諾文を出力します（`escapeHtml()`・`safeHref()` 適用、断定表現なし、CSV はリンク列のみ出力し案内を `README.md` に記載）。
   - `src/background/service-worker.ts` にサイト単位 1 件の指摘 `SEC-WP-PLUGIN-CVE`（`library-security` / `warning` / `low`）を追加しました（`HEADER_DEPENDENT_CHECK_PREFIXES` には含めず、`findingId` は該当 `slug@版` のソート済み組から生成）。
   - `src/storage/history.ts` の `enforceReportStorageLimits`（512 KiB 上限）で内訳 `matched` を段階的に縮小（10 → 3 → 0 件、総数は保持）するようにし、保存済み旧履歴の出力互換性を保ちました。`test-server/server.mjs` の `/wp-plugins` に実在 slug（`contact-form-7`・`elementor`）を追加し、`scripts/test-e2e-smoke.mjs` に検証ケースを追加しました。

5. **出典・著作権表示の拡充と国内 CMS セッション Cookie 分類（T05: §4.3・H13）**
   - `src/shared/wordpress-data-notice.json` と `src/shared/data-sources.ts`（`WORDPRESS_DATA_SOURCES`: `wordfence`・`mitre`）を追加し、ダッシュボードの「データの出典とライセンス」欄（`renderWordPressDataSourcesHtml()`）および `THIRD_PARTY_NOTICES.md` に著作権表示・許諾文全文・規約 URL・記録リンク形式・加工内容を追記しました。`scripts/ci/check-data-sources.mjs` で `plugins.json`・`THIRD_PARTY_NOTICES.md`・画面用 JSON の一字一句一致を検証します。
   - `src/security/cookies.ts` の `KNOWN_COOKIES` に `eccube` と `basercms`（大文字・小文字を区別しない完全一致）を `authentication`（認証・セッション）として追加しました。`THEBASE_V1` は一次資料でセッション Cookie と確認できなかったため `general` のままとしています。
   - **`PRIVACY_POLICY.md` 変更要否の確認結果**: WordPress 用データは拡張機能パッケージ同梱であり外部送信が増えず、収集する情報の種類（Cookie は名前・属性のみ、DOM シグナルも変更なし）や権限も増えないため、`PRIVACY_POLICY.md` は変更不要と判断し未変更としました。

6. **バージョン 1.8.6 への更新とドキュメント整備（T06）**
   - `package.json`・`package-lock.json`（ルートと `packages[""]` の 2 か所のみ）・`public/manifest.json`（`1.8.6`）・`RULES_VERSION`・各フォールバック文字列・HTML バッジ・`README.md`・`docs/DETECTION_SPECIFICATION.md` を `1.8.6` へ更新しました。
   - `README.md`（WordPress プラグイン照合の節・CSV 著作権表示の案内）、`docs/DETECTION_SPECIFICATION.md`（§6.1 改訂・§6.7 新設・`SEC-WP-PLUGIN-CVE` 定義）、`docs/MAINTENANCE_GUIDE.md`（2.11 WordPress データ更新・`WORDFENCE_API_KEY`・失敗時/規約変更時対応、3.8 `github-actions[bot]` 案内、5.3 8 MiB 上限と除外）、`docs/CHROME_WEB_STORE_GUIDE.md`（説明文追記案）を更新しました。

```mermaid
flowchart TD
    subgraph T01["T01: 版推定の修正"]
        DOM["DOM シグナル (?ver=)"] --> EST["extractWordPressExtensions<br/>ハッシュ/時刻/本体版/9種ライブラリフォルダ除外"]
        EST -->|"1種類"| EST_OK["estimated (推定 x.y.z)"]
        EST -->|"0または2種類以上"| EST_UNK["unknown (版不明 / 候補最大5件)"]
    end

    subgraph T02["T02: Wordfence データ・CI・verify-nvd"]
        FEED["Wordfence v3 フィード<br/>(スクリプト / 週次 Actions)"] -->|"wordpress-plugins.mjs"| JSON["data/advisories/wordpress/plugins.json<br/>(1 slug 1行・base64url id22・notice)"]
        JSON -->|"Vite build"| DIST["dist/data/wordpress-plugins.json<br/>(check-size 8MiB / check-db-chunks)"]
        NVD["verify-advisories-nvd.mjs"] -->|"NVD不在時 expectedDbRange照合"| DEV["KNOWN_DEVIATIONS 不一致検出"]
    end

    subgraph T03_T04["T03 & T04: ローカル照合・表示・指摘・履歴"]
        SW["service-worker.ts<br/>(プラグイン検出時のみ getURL で読込)"] -->|"compareWordPressVersions"| ASSESS["wordpress-advisory.ts<br/>5状態判定 / 上位10件 / 全版対象"]
        DIST -.->|"chrome.runtime.getURL"| SW
        ASSESS --> DISP["shared/wp-plugin-display.ts<br/>Popup / Dashboard / MD / CSV / JSON"]
        ASSESS -->|"matchedCount > 0"| FIND["SEC-WP-PLUGIN-CVE (warning / low)"]
        ASSESS -->|"512 KiB 超過時"| HIST["history.ts (10→3→0件縮小)"]
    end

    subgraph T05_T06["T05 & T06: 出典・Cookie・版上げ・文書"]
        DS["data-sources.ts / wordpress-data-notice.json<br/>THIRD_PARTY_NOTICES.md / check-data-sources.mjs"]
        CK["cookies.ts (eccube / basercms → authentication)"]
        VER["1.8.6 版上げ & README / 仕様書 / 保守ガイド / ストア案内"]
    end
```

## 6. 指示からの逸脱・判断事項

| 箇所 | 指示 | 実際に行ったこと | 理由 |
| --- | --- | --- | --- |
| `src/detection/engine.ts`（T01: §3.1） | 規則 1〜5 と本体不明時の共通値除外を実装し、版不明時は `version` を持たない | 規則 1 の「点で区切った数字の形」を点を 1 つ以上含む形（`1.2.3-1` のような数字のみの後置きも安全側で除外）とし、規則 5 は `/plugins/<slug>/` 以降のフォルダ名のみ判定、本体不明時の共通値除外は規則 1〜3・5 通過後の値でプラグインとテーマを別 slug として計上した。版不明時は `version` キー自体を削除し、保存済み履歴（`versionStatus` なし）は従来の `(ver: x)` 表示を維持した | 短いハッシュ断片の誤採用を防ぎつつ安全側に倒すため、および保存済み履歴フィクスチャとの全体比較互換性を保つため |
| `scripts/advisories/wordpress-plugins.mjs`・`diff-wordpress.mjs`・`check-size.mjs`（T02: §4.1〜§4.4・H6） | データ生成・検証・差分・サイズ検査・`verify-nvd` 弱点修正を実装する | 著作権文の一致検証は `copyrights.defiant` / `mitre` を持つ記録間で行い、全記録で欠如していれば失敗とした。id と CVSS の検証対象はプラグイン記録のみとし、5% 以下の記録削除は `minor` 分類とした。`check-size.mjs` は WordPress 用ファイルが無い合成 dist では判定対象に含めず（ファイル有無は `check-db-chunks.mjs` とビルドで検証）、`verifyCuratedAdvisories` を export して NVD 不在時の `expectedDbRange` 一致時のみ `KNOWN_DEVIATION` 扱いとした | CVE の無い記録での MITRE 欠如やテーマ記録形式差異による偽陰性/過剰停止を防ぎつつ、既存テスト（合成 dist でのサイズテスト等）との両立および `verify-nvd` 単独インポート時の副作用防止のため |
| `src/background/service-worker.ts`・`src/detection/wordpress-advisory.ts`（T03: §5.2・H8〜H11） | 同期の `detect()` は変えず、`executeInspection` で読み込み関数を差し替えられる形で照合する | `InspectionDependencies.loadWordPressPluginData`（任意）を追加し、未指定時は照合をスキップ、本番入口 `runInspection` では必ず注入する形とした。`informational` のみの slug は `not-covered`、版不明で全版対象該当があっても `status` は `version-unknown` のまま維持し、Service Worker で `Buffer` が使えないため `atob` で 22 文字 → UUID 変換を実装した | 読み込み関数を渡さない既存テスト 30 ファイルおよび保存済み比較への影響を防ぎつつ、Service Worker 制約に適合させるため |
| `src/shared/wp-plugin-display.ts`・`src/export/csv.ts`（T04: §5.3・H10〜H12） | 5 出力で文面をそろえ、著作権表示・リンク・注意を表示し、CSV の著作権表示は設計で決める | 記録リンクは `notice.recordUrl` を使わず UUID 検証付き `buildWordfenceRecordUrl` で固定 URL を生成し、HTML リンク文字列を「Wordfence の記録」に固定した。T04 で `README.md` が変更許可範囲外であったため CSV 本体にはリンク列のみを入れ、著作権表示添付案内は T06 の `README.md` へ申し送った。また `WP_PLUGIN_VERSION_CAUTION` は指摘の `description` には含めない形とした | 保存済みデータの URL 改ざん対策、ポップアップ幅 450px での横はみ出し防止、変更禁止範囲の遵守、および Markdown 出力時の注意文重複防止のため |
| `src/shared/data-sources.ts`・`wordpress-data-notice.json`・`check-data-sources.mjs`・`PRIVACY_POLICY.md`（T05: §4.3・H13） | 出典一覧に 2 件を追加し、文は `plugins.json` と同じにし、`PRIVACY_POLICY.md` の変更要否を確認する | 既存の `BUNDLED_DATA_SOURCES`・`renderDataSourcesHtml()`・Markdown §16 は変更せず `WORDPRESS_DATA_SOURCES` と `renderWordPressDataSourcesHtml()` を新設した。ダッシュボードが `plugins.json` を読めない（H8）ため `src/shared/wordpress-data-notice.json` を写しとして持ち、`check-data-sources.mjs` の引数なし実行（`ci.yml`）で一字一句照合し、`--db`/`--notices` 指定時は従来どおり動作させた。`THEBASE_V1` は一次資料未確認のため `general` を維持し、`PRIVACY_POLICY.md` は収集情報・外部送信不変のため未変更とした | 保存済み HTML/Markdown 出力の全体比較および既存 CLI テストの互換性を維持しつつ、H8・§4.3・H13 の要件を満たすため |
| `README.md`・`DETECTION_SPECIFICATION.md`・`MAINTENANCE_GUIDE.md`（T06） | 版上げ（1.8.6）と各ドキュメントを更新する | 生成部分（カバレッジ表・§3 カタログ）の外に節を追加し、README の CSV 著作権案内では年号の直書きを避けて `THIRD_PARTY_NOTICES.md` 参照とした。`MAINTENANCE_GUIDE.md` の `github-actions[bot]` 案内では未確認の GitHub App PR 作成者表示名を書かず、`test-hygiene` はパッケージ版と次パッチ版の両方で検証した | `spec:generate` による上書き回避、年次更新による文言不一致防止、未確認外部事実の推測記述回避のため |

## 7. 未解決の問題・既知の制限

- 停止・未完了のタスクはなし（全 6 タスク完了、退避変更・失敗テストなし）。
- **Cookie `THEBASE_V1` の用途（T05: H13）**: 公開された一次資料（ソースコード・公式文書）でセッション Cookie と確認できず `general` のまま維持している（一次資料が確認できれば `KNOWN_COOKIES` へ追加可能）。
- **Wordfence API 実エンドポイントの `copyrights` 構造と週次自動取得の実地確認（T02）**: T02 設計時の Web 取得では詳細文書本文が開けず検索抜粋と指示書 §4.1・§4.3 に依拠した。手元フィードからの `[T02][data]` 生成は完了しているが、本番 API からの `--fetch` および `WORDFENCE_API_KEY` 連携は GitHub Actions 上での人の手動実行による確認が必要。
- **GitHub App による PR 作成者の表示名（T06）**: `GITHUB_TOKEN` 使用時の `github-actions[bot]` 表示は一次資料で確認したが、GitHub App トークンで作成した PR の作成者表示名は未確認のため `MAINTENANCE_GUIDE.md` には未記載。
- **実サイトでの推定版と管理画面の版の一致確認（T01・T04）**: URL の `?ver=` からの推定であり、実際の管理画面の版との一致は受動的調査では確認できないため、人が実サイトで確認する。
- **E2E テスト（`npm run test:e2e`）**: 夜間モードのため未実行。

## 8. 人間の確認が必要な事項

> 画面を見る項目は、確認する URL と、そこで何が見えるべきかを記載しています。

- [ ] E2E（`KIT_SRC=~/patches/v1.8.6-kit node scripts/dev/check-v1.8.6.mjs --e2e`）の実行
- [ ] T01: `http://localhost:3000/wp-plugins`（設計メモで決めたページ）をポップアップ（幅 450px）で調査して WordPress の詳細を開き、`wpi-hash-build`（推定 24.3.1）・`wpi-bundled-lib`（推定 2.3.1）・`wpi-vendor-lib`（推定 1.133.1）・`wpi-v-prefix`（推定 v1.2）・`wpi-timestamp`・`wpi-build-number`・`wpi-no-ver`（版不明）・`wpi-many-candidates`（版不明・候補 1.0.0・1.3.9・4.0.1）・テーマ `wpi-theme`（推定 3.2.0）が表示され、ハッシュ（`6cd6345c25ad7329ab4f`）・時刻（`1797402700`）・ビルド番号（`894`）・同梱ライブラリの版（`11.0.5`・`14.0.6`）が版として出ず、候補の並びが折り返されて幅 450px で横にはみ出さないこと。またダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`）の技術詳細および Markdown レポート §14 でも同じ推定版・版不明・候補が出ること
- [ ] T01: v1.8.6 より前に保存した WordPress のサイトの履歴を `chrome-extension://<拡張機能の ID>/dashboard.html` で開き、プラグインの欄が従来どおり `(ver: x)` で出て「推定」「版不明」が出ないこと
- [ ] T02: `git log --oneline` に `[T02][data]`（`64542ae`）があること。マージの後、GitHub の Actions で `advisory-db-update.yml` を手動実行し、WordPress 用のデータの取得が成功して、ログに API キーが出ていないこと
- [ ] T04: `http://localhost:3000/wp-plugins` をポップアップ（幅 450px）で調査して WordPress の詳細を開き、`contact-form-7` に「要確認 n 件（推定した版 5.3.1 と照合）」と内訳（CVE・CVSS・修正版）・各件の「Wordfence の記録」のリンク、`elementor` に「版不明のため照合できません（収録 n 件）」、`wpi-*`（架空の slug）に「この名前のプラグインの脆弱性は収録していません」が出、版の注意が 1 回、Defiant と MITRE の著作権表示と許諾文が 1 か所に出ること。リンクを押して新しいタブで `https://www.wordfence.com/threat-intel/vulnerabilities/id/…` の記録が開くこと。ポップアップのセキュリティの一覧に `SEC-WP-PLUGIN-CVE`（`WordPress プラグインの既知の脆弱性（要確認）`）が LOW でちょうど 1 件出ること。詳細のモーダルとページ全体が幅 450px で横にはみ出さないこと。また `chrome-extension://<拡張機能の ID>/dashboard.html` で同じ文とリンクが出、Markdown（同じ文・`[Wordfence の記録](https://…)`・著作権表示）・JSON（内訳に `url`）・CSV（プラグインごとの行とリンク列）に書き出せること。WordPress 以外のページ `http://localhost:3000/cms-eccube` では何も増えないこと
- [ ] T04: 管理画面で版が分かる WordPress のサイト（`https://<確認対象の WordPress サイト>/wp-admin/plugins.php`）で、推定した版と本当の版を比べる（サイト名は報告書に書かない）
- [ ] T05: `chrome-extension://<拡張機能の ID>/dashboard.html#dataSourcesView`（ポップアップの「出典」のリンクからも開ける）で、「データの出典とライセンス」欄の既存の 7 種類の後ろに「Wordfence Intelligence (Defiant Inc.)」と「CVE (The MITRE Corporation)」のカードが増え、各カードに著作権表示・許諾文の全文・規約へのリンク、Wordfence のカードに記録へのリンクの形（`…/vulnerabilities/id/…`）の説明が読め、長い文と URL が折り返されて横にはみ出さず、承認・推奨と読める文が無いこと。また `http://localhost:3000/cms-eccube` を調べた結果（ポップアップ 幅 450px・横にはみ出さない、またはダッシュボードの Cookie の表）で Cookie `eccube` の用途が「認証・セッション」になること（HttpOnly 付きのため欠落指摘なし）
- [ ] T06: `chrome://extensions` で版が `1.8.6`（4 つ目の数字なし）であること。`http://localhost:3000/` をポップアップ（幅 450px で横にはみ出さない）で調査して見出しのバッジが `v1.8.6` であること、`http://localhost:3000/wp-plugins` の調査結果をダッシュボードから Markdown 書き出しして冒頭（§2 の前の「Inspector バージョン」行）の拡張機能の版が `1.8.6` であること、および GitHub リポジトリの `README.md` でバッジ `version-1.8.6` と「WordPress のプラグインの照合」の節が読めること
- [ ] Wordfence の規約の更新日が `2026-01-26` のままか（https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/ ）。変わっていれば、公開の前に読み直す
- [ ] T05 `PRIVACY_POLICY.md`: T05 で集める情報の種類（Cookie は名前・属性のみ）・権限・外部送信が増えないため未変更とした判断に過不足がないか確認する
- [ ] 外部の事実に基づく判定の根拠（事実・URL・確認日）:

| タスク | 事実・値 | 一次資料の URL | 確認日 |
| --- | --- | --- | --- |
| T01 | `wp_enqueue_script` / `wp_enqueue_style` の `$ver` 既定値は `false` で、`false` 指定時に現在の WordPress 本体の版が自動付与される（`null` なら付かない） | https://developer.wordpress.org/reference/functions/wp_enqueue_script/ 、https://developer.wordpress.org/reference/functions/wp_enqueue_style/ | 2026-12-24 |
| T02 | Wordfence Intelligence v3 production フィードの URL（`https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production`）、Bearer 認証、`affected_versions`・`patched`・`patched_versions` 構造、`copyrights`（オブジェクトまたは `null`）、v1/v2 廃止予定 | https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ 、https://www.wordfence.com/help/wordfence-intelligence/accessing-and-consuming-the-vulnerability-data-feed/ （検索抜粋および指示書 §4.1〜§4.3・§7.1 併用） | 2026-12-23（指示書）／2026-12-24（抜粋確認） |
| T02 | Node.js `Buffer` の `base64url` 符号化（16 バイト → 22 文字、`=` なし） | https://nodejs.org/api/buffer.html#buffers-and-character-encodings | 2026-12-24 |
| T02・T04・T05 | Wordfence Intelligence の許諾条件（2026-01-26 版: 記録へのハイパーリンク、Defiant の著作権表示・許諾文、CVE 表示時は MITRE 表示、記録 URL 形式 `https://www.wordfence.com/threat-intel/vulnerabilities/id/<UUID>`、一覧 URL `https://www.wordfence.com/threat-intel/vulnerabilities`） | https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/ 、https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ 、https://www.wordfence.com/threat-intel/vulnerabilities | 2026-12-23（指示書 §4.3 原文確認）／2026-12-24（`plugins.json` の `notice` 等で再確認） |
| T03 | PHP `version_compare` の正規化規則（`-`/`_`/`+` 等を `.` 化、数字と英字の境界区切り）、特別な語の表と前方一致順位（`< dev < alpha = a < beta = b < RC = rc < # < pl = p`）、末尾・余り部分の扱い（PHP 本体との差異は §5.1 に基づき設計） | https://www.php.net/manual/en/function.version-compare.php 、https://www.php.net/manual/ja/function.version-compare.php 、https://github.com/php/php-src/blob/master/ext/standard/versioning.c | 2026-12-24 |
| T03 | `chrome.runtime.getURL(path)` の仕様（拡張インストール先相対パスを完全 URL に変換）、拡張 Service Worker で動的 `import()` が使えない仕様 | https://developer.chrome.com/docs/extensions/reference/api/runtime#method-getURL 、https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/basics | 2026-12-24 |
| T05 | MITRE CVE 利用条件（著作権表示と許諾文の同梱義務） | https://www.cve.org/Legal/TermsOfUse （およびソース https://raw.githubusercontent.com/CVEProject/cve-website/main/src/views/Legal/TermsOfUse.vue ） | 2026-12-24 |
| T05 | EC-CUBE 4 既定セッション Cookie 名 `eccube`（`framework.yaml` / `.env.dist`） | https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/app/config/eccube/packages/framework.yaml 、https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/.env.dist | 2026-12-24 |
| T05 | baserCMS 5 セッション Cookie 名 `BASERCMS`（`setting.php`） | https://raw.githubusercontent.com/baserproject/basercms/master/plugins/baser-core/config/setting.php | 2026-12-24 |
| T05 | `THEBASE_V1`（BASE）がセッション Cookie であることを示す一次資料は検索で確認できず（`general` 維持） | 公開ソース・公式文書該当なし | 2026-12-24 |
| T06 | `GITHUB_TOKEN` によるイベントで新規ワークフロー実行が作られない仕様（承認待ち等）、`GITHUB_TOKEN` による PR 作成者が `github-actions[bot]` と表示される仕様（GitHub App PR の表示名は未確認） | https://docs.github.com/en/actions/concepts/security/github_token 、https://docs.github.com/en/enterprise-server@3.23/admin/release-notes | 2026-12-24 |

## 9. 変更ファイル一覧

```
 .github/workflows/advisory-db-update.yml        |    26 +-
 .github/workflows/ci.yml                        |     3 +
 README.md                                       |    16 +-
 THIRD_PARTY_NOTICES.md                          |    26 +
 dashboard.html                                  |     2 +-
 data/advisories/build-report.json               |     4 +-
 data/advisories/curated.json                    |     4 +-
 data/advisories/wordpress/plugins.json          | 16837 ++++++++++++++++++++++
 data/nvd-snapshot.json                          |    15 +
 docs/CHROME_WEB_STORE_GUIDE.md                  |     7 +
 docs/DETECTION_SPECIFICATION.md                 |    34 +-
 docs/MAINTENANCE_GUIDE.md                       |    17 +-
 docs/dev/v1.8.6/WORKLOG.md                      |   202 +
 docs/dev/v1.8.6/design/T01.md                   |   229 +
 docs/dev/v1.8.6/design/T02.md                   |   366 +
 docs/dev/v1.8.6/design/T03.md                   |   327 +
 docs/dev/v1.8.6/design/T04.md                   |   268 +
 docs/dev/v1.8.6/design/T05.md                   |   292 +
 docs/dev/v1.8.6/design/T06.md                   |   258 +
 package-lock.json                               |     4 +-
 package.json                                    |     2 +-
 popup.html                                      |     2 +-
 public/manifest.json                            |     2 +-
 scripts/advisories/diff-db.mjs                  |    53 +-
 scripts/advisories/diff-wordpress.mjs           |   201 +
 scripts/advisories/wordpress-plugins.mjs        |   814 ++
 scripts/ci/check-data-sources.mjs               |   147 +-
 scripts/ci/check-db-chunks.mjs                  |   107 +-
 scripts/ci/check-size.mjs                       |    44 +-
 scripts/test-e2e-smoke.mjs                      |   113 +
 scripts/verify-advisories-nvd.mjs               |   119 +-
 src/background/service-worker.ts                |    76 +-
 src/dashboard/dashboard.ts                      |     5 +-
 src/dashboard/render.ts                         |   113 +-
 src/detection/advisory-db.json                  |     6 +-
 src/detection/engine.ts                         |   196 +-
 src/detection/rules/index.ts                    |     2 +-
 src/detection/wordpress-advisory.ts             |   279 +
 src/detection/wordpress-data-loader.ts          |    68 +
 src/detection/wordpress-version.ts              |   129 +
 src/export/csv.ts                               |    48 +-
 src/export/json.ts                              |    25 +
 src/export/markdown.ts                          |    96 +-
 src/popup/popup.ts                              |     2 +-
 src/popup/render.ts                             |    47 +-
 src/security/cookies.ts                         |     2 +
 src/shared/data-sources.ts                      |    84 +-
 src/shared/types.ts                             |    66 +-
 src/shared/wordpress-data-notice.json           |    12 +
 src/shared/wp-plugin-display.ts                 |   176 +
 src/storage/history.ts                          |    81 +-
 test-server/server.mjs                          |    59 +
 tests/ci-db-chunks.test.ts                      |    13 +
 tests/content-script-iife-build.test.ts         |     7 +
 tests/cookie-domestic-session.test.ts           |   115 +
 tests/detection.test.ts                         |    16 +-
 tests/fixtures/wordpress/feed-small.json        |   364 +
 tests/fixtures/wordpress/plugins.fixture.json   |    14 +
 tests/release-docs-privacy-notices.test.ts      |     8 +-
 tests/release-docs-wordpress.test.ts            |   420 +
 tests/test-server-wp-plugins-assessment.test.ts |   252 +
 tests/test-server-wp-plugins.test.ts            |   250 +
 tests/verify-nvd-known-deviations.test.ts       |   150 +
 tests/wordpress-data-sources.test.ts            |   651 +
 tests/wordpress-plugin-assessment.test.ts       |   637 +
 tests/wordpress-plugin-inspection.test.ts       |   497 +
 tests/wordpress-plugins-ci.test.ts              |   535 +
 tests/wordpress-plugins-data.test.ts            |   848 ++
 tests/wordpress-plugins-diff.test.ts            |   404 +
 tests/wordpress-version-compare.test.ts         |   204 +
 tests/wp-plugin-display.test.ts                 |   875 ++
 tests/wp-plugin-finding.test.ts                 |   369 +
 tests/wp-plugin-history.test.ts                 |   270 +
 tests/wp-plugin-version-estimate.test.ts        |   677 +
 vite.config.ts                                  |    34 +-
 75 files changed, 29516 insertions(+), 207 deletions(-)
```

## 10. 次の版への申し送り

- 夜間に止まったタスクごとの原因と対処（WORKLOG の自動記録と kit-summary.json から 1 件ずつ。無ければ「なし」）: なし（`WORKLOG.md` に停止・未完了の記録はなく、`kit-summary.json` でも T01〜T06 の全 6 タスクが `result: "done"` で完了している。なお、T01 は `implAttempts: 2 / retries: 1`〔同一夜間実行枠 19 分内の再試行で解消・完了〕、T04 は所要 `195 分`〔`implAttempts: 1 / retries: 0`、設計メモに前回途中の実行で残っていたテスト 3 ファイルを見直して使った旨の記録あり〕となっているが、停止記録は無い）。
- 版の推定（指示書の要点: URL の `?ver=` からの推定で、管理画面の版とは限らない。規則は実サイト 10 件で確かめただけ）で、規則を直した方がよいと気づいたこと:
  - URL の `?ver=` からの推定であり、管理画面の実際の版とは限らない（規則は実サイト 10 件で確かめただけ）。実サイトでの確認（§8）の結果次第で、安全側に除外している規則 1（`1.2.3-1` のような数字のみの後置き）や規則 5 のフォルダ名一覧の過不足を見直す余地がある。
- WordPress の検出漏れ（指示書の要点: 画像だけ WordPress から読むサイトと、CSS をページに埋め込んだサイトは検出できない。v1.8.6 では扱わない）に関係して気づいたこと（無ければ「なし」）:
  - なし（v1.8.6 では指示書のとおり WordPress 本体の検出対象・検出規則そのものは変更していない）。
- テーマと WordPress 本体（指示書の要点: Wordfence のデータには両方あるが、v1.8.6 で照合するのはプラグインだけ）:
  - v1.8.6 では `data/advisories/wordpress/plugins.json` にプラグイン（`type === 'plugin'`）のみを収録し、テーマは版推定と表示のみ（照合対象外）、本体は従来の NVD ベース DB で照合している。次版以降でテーマ等を Wordfence データで照合する場合は、テーマ・本体のデータ追加によるサイズ上限（8 MiB）への影響を含めた設計が必要。
- Cookie `THEBASE_V1`（指示書の要点: セッションの Cookie だと一次資料で確かめられなければ general のまま）の結果と根拠:
  - T05 で検索・調査を行ったが、`THEBASE_V1`（BASE）がセッション Cookie であることを示す公開されたソースコード・公式文書などの一次資料が確認できなかったため、`general` のまま維持した（§8 の根拠一覧参照）。今後、一次資料で確認できた場合は `src/security/cookies.ts` の `KNOWN_COOKIES` へ追加する。
- 週次の取得（指示書の要点: notice の文が変わったら major として人が規約を読み直す）の保守:
  - 週次の自動更新（`.github/workflows/advisory-db-update.yml`）で WordPress 用データの `notice`（著作権表示・許諾文・規約 URL）が変更された場合は `major` に分類され、PR 本文に規約読み直しの案内が出る。人が Wordfence Intelligence の利用規約（https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/ ）を読み直し、`src/shared/wordpress-data-notice.json` と `THIRD_PARTY_NOTICES.md` を更新してマージする（`scripts/ci/check-data-sources.mjs` が一字一句一致を検査する。エージェントの作業ではない）。また、`WORDFENCE_API_KEY` 未設定や取得失敗（終了コード 2）時も `major` となるため、Secrets 設定や取得状況の保守を人が行う。
- 作業中に気づいた改善点・リスク（夜間キットの改善点も含む）:
  - **Wordfence API 実エンドポイントおよび GitHub App PR 作成者名の実地確認**: T02 で詳細文書本文が開けず検索抜粋と指示書に依拠した点と、T06 で GitHub App トークンによる PR 作成者表示名が未確認だった点は、マージ後の Actions 手動実行・運用確認（§8）で確認することが望ましい。
  - **CSV 書き出し時の著作権表示の導線**: T04 で `README.md` や HTML が変更許可範囲外であったため CSV 本体には記録リンク列のみを出力し、T06 で `README.md` に著作権表示添付の案内を記載する構成とした。利用者が CSV ファイルを単独で共有する際の注意喚起が十分か目視確認（§8）で確かめるとよい。
  - **`test-server/server.mjs` の保守性**: 各版で検証ページが増えているため、今後の確認ページ追加にあたってはルート定義の整理を検討する余地がある。
  - **夜間キットの所要時間・再試行ログの可視性**: T04 の経過時間が `kit-summary.json` 上で `195 分`（`implAttempts: 1 / retries: 0`）、T01 が `implAttempts: 2 / retries: 1` となっているが、リポジトリ内に停止記録や前回再試行の原因要約が残らない場合があるため、完了報告書作成時に参照できる簡易サマリがキット側に残ると原因の転記がより確実になる。
