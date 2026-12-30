# v1.8.7 完了報告書

## 1. サマリー

- 作業期間: 2026-12-30 05:12 〜 2026-12-30 14:16（T00 準備コミット `79f0741` 以降。夜間キットの稼働: 2026-12-30 06:32 〜 14:16）
- ブランチ / 最終コミット: `feature/v1.8.7` / `b69ed4a`（T07 完了時点・本報告書コミット前）（起点は main の `3969f1c`、準備コミット `79f0741`）
- 結果: 完了 7 件 / 一部完了 0 件 / 停止・未完了 0 件（夜間キットのタスク 7 件。T00 は人の作業）
- 総合チェック（`node scripts/dev/check-v1.8.7.mjs`。報告書を作る前の値。C14 の FAIL を含む）: PASS 59 件 / FAIL 2 件（C04: DB だけのリリースの予行で `tests/ci-mermaid-check.test.ts` が 1 件失敗、C14: 完了報告書が未作成） / WARN 1 件（C24: 完了報告書が未作成）。C14 は本報告書の作成で解消（スクリプトが再チェック）。C24 も §8 の画面確認項目すべてに URL を記載したことで解消。**C04 は、報告書の作成の後に人がテストを直して解消した**（§7）。
- 実施体制: 夜間（無人）モードで実施。設計とテスト・差分のレビューと、実装を、別々の AI コーディングエージェントが担当。変更範囲の確認・テスト・コミットは夜間スクリプトが実行（エージェントは外部データを取得しない。脆弱性のデータは準備のコミットで人が取得し、advisory-db.json は T01 でスクリプトが作り直した）。
- 一言で: CVSS の値が無い GHSA 脆弱性記録を点数を推測・作成せず重大度のみで収録・表示し（T01）、JS ライブラリの版を 11 個の実行時変数および配布元の決まった形の URL から取得できるようにしたうえで（T02）、JS ライブラリ 8 技術の検出追加と CKEditor 4・5・不明の分離（T03）、13 製品の照合・CKEditor 4 の `-lts` 比較・axios の要確認（low）扱い・Next.js 注記・版不明の非照合表示（T04）、根拠 URL の `%20` 修正・WordPress 認証 Cookie 分類・Shopify 自サイト検出（T05）、週次ジョブの `verify-nvd` 組み込みと CI の Mermaid 構文検査（T06）、バージョン 1.8.7 への引き上げと関連ドキュメント更新（T07）を実施した。

## 2. 実行環境

| 項目 | 値 |
| --- | --- |
| OS | macOS 27.3.1 |
| Node.js / npm | Node.js: v24.13.0 / npm: 11.6.2 |
| 実装の担当 / モデル | AI コーディングエージェント CLI 1.6.6 / 実装用モデル: Gemini Hydrogen (High) / レビュー用モデル: Gemini Neon (High) |
| 設計・レビューの担当 / モデル | AI コーディングエージェント CLI 2.1.352 (AI agent) / モデル: 既定（未指定） |

## 3. タスク別結果

| ID | 内容 | 結果 | 実装のコミット | 実装の試行 / retry | 所要（分） | テストレビューの指摘（採用 / 却下） | 期待値を変えた既存テスト | 備考 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | CVSS の値が無い脆弱性の記録を収録し、値を作らずに示す（A） | 完了 | `60ca67f` | 1 / 0 | 22 | 6 件（6 / 0） | `tests/advisory-db-invariants.test.ts`（1 件）、`tests/advisory-pipeline.test.mjs`（2 件） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High)。実装後にスクリプトが `build-db.mjs` で DB を再生成（CVSS なし記録 49 件増） |
| T02 | JS ライブラリの版を、実行時の変数と配布元の URL から取る（B） | 完了 | `21f7644` | 1 / 0 | 23 | 5 件（5 / 0） | なし | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T03 | JS ライブラリの検出ルールの追加と、CKEditor 4・5 の分離（C） | 完了 | `716b1a7` | 1 / 0 | 68 | 4 件（4 / 0） | なし（`tests/fixtures/dom-signal-fixtures.ts` にフィクスチャ追加のみ） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T04 | JS ライブラリの照合と表示（CKEditor の -lts、axios の要確認、Next.js の注記）（C） | 完了 | `78dd7ac`（補足修正 `8ad5ad3`） | 1 / 0 | 19 | 0 件（0 / 0） | `tests/fixtures/display-outputs/cve-mixed.csv`（PHP 行 1 セル） | モデル: 設計・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High)。指摘 0 件のためロック省略。T04 の後に人による補足修正 `8ad5ad3`（axios の一覧とダッシュボード概要を「要確認 n 件」に統一）をコミット |
| T05 | 根拠の URL の %20、WordPress の認証の Cookie、Shopify の検出（D） | 完了 | `472cb68` | 1 / 0 | 17 | 2 件（2 / 0） | `tests/hosted-ec-detection.test.ts`（1 件）、`tests/fixtures/display-outputs/wordpress-legacy-ga.json`・`.csv`（各 2 か所・計 4 ケース） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T06 | CI：週次ジョブの verify-nvd と、Mermaid の図の構文検査（D） | 完了 | `b01533a` | 1 / 0 | 18 | 6 件（6 / 0） | なし | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T07 | 版上げ 1.8.7・文書（README・DETECTION_SPECIFICATION・MAINTENANCE_GUIDE など） | 完了 | `b69ed4a` | 1 / 0 | 12 | レビュー省略 | `tests/spec-integrity.test.ts`（1 件: `runtimeVersionTechIds` に 11 ID 追加） | モデル: 設計・差分レビュー=既定（未指定）, 実装=Gemini Hydrogen (High)。実装後にスクリプトが `npm run spec:generate` を実行 |

- 設計で書いたテストが実装の前から通っていたタスク（夜間ログの red-check。無ければ「なし」）: なし（T01〜T06 はいずれも新規要件のテストが実装前に失敗することを WORKLOG および設計メモで確認済み。なお `expectRed: false` の T07〔レビュー省略〕は文書・版上げテスト 146 件のうち 116 件が文書未更新のため失敗・30 件が陰性・衛生・既存行維持として通過）。
- テストレビューで、指摘 0 件だったタスクの「検討した観点」（consideredPoints）の要点: T04 はテストレビューを実施し指摘 0 件（`lock` 工程省略）であったが、`consideredPoints` の詳細は後続タスクのレビュー実行時に `.agy-out/review.json` が上書きされ、リポジトリ外ログにのみ保存されているためリポジトリ内からは確認不可（不明。夜間ログで確認）。

## 4. テスト結果

| コマンド | 結果 | 件数・要点 |
| --- | --- | --- |
| `npm test`（vitest） | 合格 | passed 6820 / skipped 0 / failed 0 |
| `npm run reports:lint` | 合格 | 回帰用フィクスチャ全 4 件合格（合格: 4 件 / 不合格: 0 件 / 保留: 0、`check-result.json` C10: PASS） |
| `npm run build` | 合格 | content-script: 12.14 KB、service-worker: 1127.51 KB、dist 合計: 5182.9 KB（`REPORT_DATA.json`。`dist/data/wordpress-plugins.json` を含む）。popup が読み込むチャンク（4 件）合計: 82.65 KB、dashboard が読み込むチャンク（4 件）合計: 154.22 KB（重複を除いた popup・dashboard 合計 6 件: 187.81 KB、いずれも DB・WordPress 用データを含まないことを C25・C46 で確認） |
| 同梱 DB（advisory-db.json） | 合格 | T00 準備コミット（`79f0741`）で 13 製品データを取得して作成後、T01 でスクリプトが手元のスナップショットから再生成（CVSS なし記録増）。スキーマ 2.4、dataVersion `20261229`、minExtensionVersion `1.7.0`、totalAdvisories 708 件（fixed 584 / none 13 / partial 15 / unknown 96）、CVSS の値が無い記録（`REPORT_DATA.json` の `advisoryDb.unscored`）: 49 件、distro 22 リリース・74 エントリ・10 脆弱性リリース（310.98 KB）。前からある記録がすべて変わっていないこと（C13: PASS）、`build-db --check` 合格（C13b: PASS）。空白なしの大きさ（`scripts/ci/check-size.mjs` 出力）: `[advisoryDb] OK: 830085 bytes（空白なし。整形済み 1359927 bytes / REPORT_DATA.json sizeKB: 1328.05 KB） (上限: 2097152 bytes)`、`[distro] OK: 318446 bytes (上限: 819200 bytes)`、`[dist] OK: 1404811 bytes (上限: 3145728 bytes)`、`[wordpressPlugins] OK: 3902474 bytes (上限: 8388608 bytes)`（WordPress 用データ: schemaVersion 1・取得日 `2026-12-28T00:00:30.444Z`・slug 数 16834・記録数 46512・3811.01 KB） |
| `npm run advisories:verify-nvd` | 合格 | 終了コード 0・合計件数 24 件（一致: 19, 既知の逸脱: 5, 要確認差異: 0 件）（`check-result.json` C42b: PASS、C42: PASS） |
| DB だけのリリースの予行（`scripts/ci/rehearse-db-release.mjs`） | 報告書の作成時は不合格（FAIL）→ 修正後は合格（§7） | `Tests 1 failed \| 6819 passed (6820)`（予行失敗: 終了コード 1、`check-result.json` C04: FAIL）。`tests/ci-mermaid-check.test.ts:341`（`runCli(REPO_ROOT)`）において、`rehearse-db-release.mjs` が `.git` を除外して一時ディレクトリに作業ツリーをコピーしてテストを実行するため、`.git` が無いディレクトリで `git ls-files` が失敗し終了コード 2 を返した |
| `npm run test:e2e` | 未実行（夜間モード。人間が確認） | |
| `node scripts/dev/check-v1.8.7.mjs`（報告書を作る前の値） | 報告書作成前: PASS 59 / FAIL 2 / WARN 1 | C14（完了報告書が未作成）は本報告書の作成で解消（スクリプトが再チェック）。WARN（C24: 完了報告書が未作成）も本報告書 §8 の画面確認項目すべてに URL を記載したことで解消。C04（DB だけのリリースの予行）は上記理由により FAIL。その他 C01〜C03b、C05〜C13b、C15、C18、C20〜C23、C25〜C56、K01、R01〜R04 はすべて PASS |

- 準備のコミットの後のベースライン: passed 6032 前後 / skipped 0 / failed 0（actionlint がある環境）
- skip 中のテスト（`REPORT_DATA.json` の `vitest.skipped` をそのまま転記。0 件なら「なし」）: なし
- 期待値を変えた既存テスト（全件。設計メモの「期待値を変えた既存テスト」から。なければ「なし」）:
  - **T01**: `tests/advisory-db-invariants.test.ts`「同梱 advisory-db.json の全エントリの必須項目が揃い、すべての range が構文検証を通ること」— `cvssScore` が数値である必須条件を、`cvssScore === null` かつ `scoreSource === 'GHSA severity (no CVSS v3)'` の場合は許容するよう変更（H1・§3.2 で点数の無い記録を収録するため）。
  - **T01**: `tests/advisory-pipeline.test.mjs`「取り下げ・スコア無し・除外指定のアドバイザリは収録しない」— CVSS v4 と `CRITICAL` だけを持つ CVE-2099-0002 を「収録しない（unscored 1）」から「`cvssScore: null`・`severity: 'critical'`・上記 `scoreSource` で収録（unscored 0）」へ変更し、重大度も無い場合は収録せず `unscored: 1` になる確認を追加（§3.2）。
  - **T01**: `tests/advisory-pipeline.test.mjs`「T04 (SPEC-03): coverage.byProduct に製品ごとの収録件数と取得元が出力される」— jquery の件数を `3 → 4` に変更（CVE-2099-0002 が収録されるため）。
  - **T04**: `tests/fixtures/display-outputs/cve-mixed.csv`（`tests/display-output-golden.test.ts` の「cve-mixed の csv が保存済みの出力と一致すること」「空の DB でも cve-mixed の csv が…」の 2 件が参照）— PHP（バージョン不明・`Needs Review`）行の「該当CVE/GHSA識別子」列を `収録 DB 上は該当なし` から同じ行の「脆弱性照合状態」列と同じ `要確認（バージョン未特定・収録 2 件・取得元: curated / NVD・dataVersion: 20261031）` へ変更（H5「版が取れないときは『該当なし』と書かない」）。
  - **T05**: `tests/hosted-ec-detection.test.ts`「T03: Shopify のルールは変えない（§4.2）」→「T03: Shopify のルールの元の手がかりは変えない（§4.2）」— `signals` の 3 件完全一致（`toEqual`）を、ID・名前・カテゴリ一致と元の 3 シグナルが残っていること（`expect.arrayContaining`）へ変更（H11 で自サイト `/cdn/shop/` と `_shopify_essential` の 3 シグナルを追加するため）。
  - **T05**: `tests/fixtures/display-outputs/wordpress-legacy-ga.json`・`tests/fixtures/display-outputs/wordpress-legacy-ga.csv`（`tests/display-output-golden.test.ts` の json / csv 計 4 件が参照）— WordPress 根拠 2 件の `…/wp-embed.min.js%20(v6.4.3)`・`…/style.min.css%20(v6.4.3)` を `…/wp-embed.min.js (v6.4.3)`・`…/style.min.css (v6.4.3)` へ変更（JSON・CSV 書き出しも `sanitizeReportUrls` を通るため H10 の修正で `%20` が付かなくなるため）。
  - **T07**: `tests/spec-integrity.test.ts`「README.md のカバレッジ表がルール定義（generate-spec-catalog.mjs の生成結果）と完全に一致していること」— テスト内の `runtimeVersionTechIds` 一覧に §4.1 の 11 技術 ID を追加（6 → 17）（T02 で 11 変数に対応したため生成側 `RUNTIME_VERSION_TECH_IDS` と合わせる）。

## 5. 変更の概要（利用者から見た変化）

1. **CVSS の値が無い脆弱性記録の収録と非推測表示（T01: H1・§3.2）**
   - `scripts/advisories/lib/osv.mjs`・`build-db.mjs`・`validate-advisories.mjs`・`diff-db.mjs` を改訂し、`MAL-` 接頭辞の悪意あるパッケージ記録をグループ化前に `malware` として除外したうえで、NVD スコアおよび CVSS v3 ベクターが無く `databaseSeverity` が `CRITICAL` / `HIGH` / `MODERATE` / `LOW` の記録を `cvssScore: null`・`scoreSource: "GHSA severity (no CVSS v3)"` として収録できるようにしました（CVSS v4 からのスコア算出は行いません）。
   - `src/detection/advisory.ts`・`src/shared/advisory-display.ts`・`src/popup/render.ts`・`src/dashboard/render.ts` で、従来の仮点数（9.8 / 7.5 / 6.0 / 3.5 / 5.0 やダッシュボードの 6.1）の生成を廃止し、ポップアップの記録カードでは `CVSS なし（重大度 高）` などの形式で表示し、最大値無しの場合は件数のみ表示するよう修正しました（`CVSS null`・`CVSS 0`・`NaN` を出力しません）。

2. **JS ライブラリの版取得（実行時変数・配布元 URL）の拡充（T02: H2〜H4・§4）**
   - `src/background/service-worker.ts` の `fetchRuntimeVersions`（named export）で、既存 7 キーに加え 11 技術（`nextjs`, `axios`, `tinymce`, `ckeditor4`, `datatables`, `chartjs`, `jquery-ui`, `jquery-migrate`, `handlebars`, `dompurify`, `underscore`）の版を読み取るようにしました。各読み取りを個別に `try` で囲み、`typeof v === 'string'` だけを返すことで、ページ関数非呼び出し・値非書き換え・例外切り分けを確保し、`executeInspection` からは検証済みの `validatedVersions` のみをエンジンに渡すよう修正しました。
   - `src/detection/engine.ts` の `RUNTIME_VERSION_SPECS` で 11 キーの `runtime` 根拠（重み 100・確信度 high）を付与し、`src/detection/rules/frontend.json` の既存 4 技術（`axios`, `chartjs`, `datatables`, `tinymce`）に配布元限定 URL の `versionRegex` を追加しました。変数と URL で版が異なる場合は複数版インスタンス（H4）として保持します。

3. **JS ライブラリ 8 技術の検出追加と CKEditor 4・5・不明の分離（T03: H6・H9・§5.1）**
   - `src/detection/rules/frontend.json` に `ckeditor4`, `ckeditor5` および 8 技術（`jquery-ui`, `jquery-migrate`, `jquery-validation`, `handlebars`, `dompurify`, `underscore`, `select2`, `swiper`）のルールを追加し、既存の `ckeditor` は `ckeditor.js` 検出のみ（版不明・照合対象外）としました。`ckeditor5` は `.ck-editor` / `/ckeditor5/` で検出のみ行い版は取りません。
   - `src/detection/engine.ts` で、CKEditor 4 または 5 が検出された場合に汎用の `CKEditor` を除外する処理と、`/wp-includes/js/` 配下の jQuery UI・jQuery Migrate・Underscore の `?ver=` がページ内の WordPress 本体の版と一致する場合に版として採用しない処理を追加しました。`test-server/server.mjs` に確認用ページ `/js-libraries` と `/js-libraries-unknown` を追加しました。

4. **13 製品の照合と表示・`-lts` 比較・axios 要確認・Next.js 注記（T04: H5・H7・H8・§5.2〜§5.4）**
   - `src/detection/advisory-product-policy.ts` を新設して製品キー単位のポリシーを集約し、`src/detection/advisory.ts` で `ckeditor4` のみ照合比較時に検出版の末尾 `-lts` を除いて比較するよう対応しました（表示版・DB の修正版・`version-matcher.ts` は不変）。
   - `axios` は該当 1 件以上で `Needs Review`（文面 `要確認 n 件`）・指摘は 1 版につき 1 件 `warning` / `low`（KEV があっても low、Node.js 利用に関する注記付き、`vulnerableLibraryCount` には非加算）とし、Next.js の指摘には設定やホスティング対策により影響しない場合がある旨の注記を追加しました。
   - `src/export/csv.ts` で、版不明（Needs Review / Unknown Version）の技術の「該当CVE/GHSA識別子」列に `収録 DB 上は該当なし` ではなく `displayInfo.statusLabel` を出すよう修正し、`scripts/test-e2e-smoke.mjs` に `/js-libraries` のポップアップ表示・横はみ出し検証を追加しました。

5. **根拠 URL の `%20` 修正・WordPress 認証 Cookie 分類・Shopify 自サイト検出（T05: H10・H11）**
   - `src/storage/history.ts` の `maskUrlsInText` で `http(s)://` で始まる文字列は最初の空白の前までを URL として `stripUrlQueryAndFragment` に通し、後ろの ` (v版)` 等の注記をそのまま残すようにしました（既保存履歴の `%20(v…)` は書き換えず維持）。
   - `src/security/cookies.ts` で `^wordpress_(?:logged_in_|sec_)?[0-9a-f]{32}$`（小文字化後）を `authentication` に分類し、`src/detection/rules/cms.json` の `shopify` に自サイト `/cdn/shop/` の script/link および `_shopify_essential` Cookie の 3 シグナルを追加しました（確認用ページ `/cms-shopify-own-domain` を追加）。

6. **週次ジョブの `verify-nvd` 追加と CI の Mermaid 構文検査（T06: H12）**
   - `.github/workflows/advisory-db-update.yml` の「Test & build」内で `npm run advisories:verify-nvd`（`--online` なし）をパイプを使わず独立実行し、失敗時も `tests_passed=false` として `db:tests-failing` 付きで PR を作成してジョブを失敗にするよう改訂し、出力を `$RUNNER_TEMP/test-output.log` へ追記しました。
   - `scripts/ci/check-mermaid.mjs` を新設し、Git 管理下の `*.md` の Mermaid ブロックをブラウザを使わず `happy-dom` 上の `mermaid.parse()` で検査し（`npm run test:mermaid`）、`.github/workflows/ci.yml` の `verify` ジョブに追加しました（`mermaid` は `devDependencies` のまま配布物に含めません）。

7. **バージョン 1.8.7 への更新・ドキュメント整備・`PRIVACY_POLICY.md` 更新確認結果（T07）**
   - `package.json`・`package-lock.json`・`public/manifest.json`（`1.8.7`）・`RULES_VERSION`・HTML バッジ・フォールバック文字列・`README.md`・`docs/DETECTION_SPECIFICATION.md` を `1.8.7` へ統一し、`scripts/generate-spec-catalog.mjs` の `RUNTIME_VERSION_TECH_IDS` に 11 技術を追加してカバレッジ表を再生成しました。
   - `README.md`・`docs/DETECTION_SPECIFICATION.md`（§6.8）・`docs/MAINTENANCE_GUIDE.md`（2.2 ⑤・2.12・3.9・5.6）・`docs/CHROME_WEB_STORE_GUIDE.md`（追記案）を更新しました。
   - **`PRIVACY_POLICY.md` の変更確認結果（T07）**: 既存の記載（DOM・Resource Timing）ではページの JavaScript 変数から既知ライブラリの版の文字列を読み取る記述が不足していたため、第 2 章の日英それぞれに、調査実行時に版の文字列だけを読み取り、関数呼び出し・値書き換え・外部送信を行わない旨の 1 項を追加しました（第 4 章の権限表は変更なし。文面は §8 で人の承認を待ちます）。

```mermaid
flowchart TD
    subgraph T01["T01: CVSSなし記録の収録と非推測表示"]
        OSV["OSV スナップショット<br/>(MAL- 除外 / databaseSeverity 4段階)"] -->|"osv.mjs / build-db.mjs"| DB["advisory-db.json<br/>(cvssScore: null / unscored 49件)"]
        DB -->|"advisory.ts"| DISP1["Popup / Dashboard / 書き出し<br/>(仮点数廃止 / CVSS なし表示)"]
    end

    subgraph T02_T03["T02 & T03: JS ライブラリの版取得と検出分離"]
        RT["service-worker.ts<br/>(11変数 MAIN world 読取・検証)"] -->|"validatedVersions"| ENG["engine.ts & frontend.json<br/>(8技術追加 / 配布元URL / CKEditor 4・5分離)"]
        WP["WordPress 本体の版"] -->|"同値 ?ver= 除外"| ENG
    end

    subgraph T04["T04: 13製品の照合・ポリシー別表示"]
        ENG -->|"advisory-product-policy.ts"| MATCH["advisory.ts (-lts末尾除去比較)"]
        MATCH -->|"axios"| AX["Needs Review / warning・low"]
        MATCH -->|"Next.js 等"| NX["注記追記 / 版不明は非照合・CSV修正"]
    end

    subgraph T05_T07["T05〜T07: 小修正・CI・版上げ"]
        FIX["history.ts (%20修正) / cookies.ts / cms.json (Shopify)"]
        CI["check-mermaid.mjs (ci.yml) / verify-nvd (週次ジョブ)"]
        DOC["1.8.7 版上げ / PRIVACY_POLICY.md 1項追加 / 文書群"]
    end
```

## 6. 指示からの逸脱・判断事項

| 箇所 | 指示 | 実際に行ったこと | 理由 |
| --- | --- | --- | --- |
| `scripts/advisories/lib/osv.mjs`・`src/shared/advisory-display.ts`（T01: §3.2） | CVSS の値が無い記録を収録し、仮の点数を作らず「CVSS なし（重大度 …）」で示す | 重大度 4 段階以外の `UNKNOWN` は `unscored`、別名を含む `MAL-` はグループ化前に `malware` として除外、同一代表 ID 複数記録は重い方の重大度を採用。重大度の日本語は `critical`「緊急」・`high`「高」・`medium`「中」・`low`「低」とし、点数を出しているポップアップカードのみに「CVSS なし（重大度 …）」を出した（Markdown・CSV の点数あり出力は不変） | 曖昧な境界の安全側処理および保存済みレポート出力との全体比較互換性を維持するため |
| `src/background/service-worker.ts`・`src/detection/rules/frontend.json`（T02: §4.1・§4.2） | 11 の実行時変数と配布元 URL から版を取る | `CKEDITOR.version` の空白前切り出しはページ側の `split` 書き換えの影響を避けるため拡張側で行い、`executeInspection` が検証済み `validatedVersions` のみをエンジンへ渡すよう修正。DataTables の版変数・公式 URL 形は一次資料で文字確認できなかったため指示書 §4.1・§4.2 の確認値を採用し、T02 では既存 4 技術の script URL のみに `versionRegex` を追加 | ページ改変耐性・未検証値の遮断および T03（CKEditor 分離・8 技術追加）との役割境界を守るため |
| `src/detection/rules/frontend.json`・`src/detection/engine.ts`（T03: §5.1・§4.2） | 8 技術の追加と CKEditor 4・5・不明の分離、`/wp-includes/js/` の `?ver=` 例外 | `ckeditor5` は誤認防止のため版を取らず検出のみとし、`ckeditor` から `.ck-editor, .cke` を外して 4・5 検出時は汎用の `CKEditor` を除去。`/wp-includes/js/` 配下の `?ver=` は 3 つの数のみを対象とし、WordPress 本体の版と同値時は除外 | 版表示による誤照合誤認を防ぎ、到達性テストおよび WordPress 同梱ライブラリ規則と整合させるため |
| `src/detection/advisory-product-policy.ts`・`src/background/service-worker.ts`・`src/export/csv.ts`（T04: §5.2〜§5.4） | CKEditor 4 の `-lts`、axios 要確認・low、Next.js 注記、版不明表示 | 製品ポリシーを独立モジュールに集約し、`axios` の指摘は `vulnerableLibraryCount` に加算せず、`src/export/csv.ts` の版不明行の識別子列を `displayInfo.statusLabel` に変更。T04 完了後、人による補足修正 `8ad5ad3` でポップアップ一覧とダッシュボード概要の axios 表示を「要確認 n 件」に揃えた | 既存の要確認指摘（ディストリ・WordPress プラグイン）との整合性および H5（版不明で「該当なし」を出さない）・H8 要件を満たすため |
| `src/storage/history.ts`・`src/detection/rules/cms.json`（T05: H10・H11） | URL の `%20` 修正（既保存履歴不変）、Shopify 自サイト `/cdn/shop/` 検出 | `maskUrlsInText` で先頭空白の前までを URL として `stripUrlQueryAndFragment` に通し、後ろの文注記は文中置換後に結合（既保存 `%20(v…)` は保持）。`cms.json` の正規表現でページホストとの一致比較ができないため「URL パスの先頭が `/cdn/shop/`」として判定 | クエリ内の `+` 等を確実に除去しつつ注記欠落・既保存履歴書き換えを防ぎ、ルール JSON の制約内で Shopify アセット仕様に沿うため |
| `scripts/ci/check-mermaid.mjs`・`.github/workflows/advisory-db-update.yml`（T06: H12） | Git 管理下の `*.md` の Mermaid 検査と週次 `verify-nvd` 組み込み | Mermaid エラー行番号は開き〜閉じの囲みの範囲（開き囲みの行）を出力し、図 0 件時は終了コード 0、`git` 失敗時は終了コード 2 を返却。週次ログは `$RUNNER_TEMP/test-output.log` へ追記して既存 `pr-plan.mjs` を無変更で活用 | ライブラリ版差による行番号ずれや変更禁止スクリプト改変を避けつつ、既定シェル `bash -e` で確実に失敗を検知するため |
| `PRIVACY_POLICY.md`・`scripts/generate-spec-catalog.mjs`（T07） | 版上げ 1.8.7、文書更新、`PRIVACY_POLICY.md` の変更要否確認 | 既存 `PRIVACY_POLICY.md` にページ JS 変数からの版読み取りの記述が無いと判断し、第 2 章の日英各 1 項を追加。また T02 で増えた 11 技術を `RUNTIME_VERSION_TECH_IDS` へ追加し `spec:generate` でカバレッジ表を実態と一致させた | プライバシー開示の正確性確保および README カバレッジ表と実装の一致を保つため |

## 7. 未解決の問題・既知の制限

- **停止・未完了のタスク**: なし（夜間キットの全 7 タスク T01〜T07 が `result: "done"` で完了。退避した変更なし）。
- **（解消済み）総合チェック C04（`scripts/ci/rehearse-db-release.mjs`）の FAIL**: 報告書の作成の後に、人が `tests/ci-mermaid-check.test.ts` を直した。`.git` が無いときは、同じ `*.md` を一時の Git リポジトリに入れて検査する（検査は飛ばさない）。以下は作成時の記録。 `Tests 1 failed | 6819 passed (6820)`（`tests/ci-mermaid-check.test.ts:341`）。`rehearse-db-release.mjs` は `.git` を除外して一時ディレクトリに作業ツリーをコピーして `npm test` を実行するため、`.git` の無いコピー先で `scripts/ci/check-mermaid.mjs` が `git ls-files` に失敗し終了コード `2` を返している。通常のリポジトリ上での `npm test`（6820 passed）および `node scripts/ci/check-mermaid.mjs`（35 図すべて通過）は合格しているが、DB リリース予行および今後の週次テストでの CI 動作に影響するため、マージ・リリース前に人の判断・修正が必要。
- **T04 テストレビューの `consideredPoints` 詳細記録**: T04 はテストレビュー指摘 0 件（`lock` 工程省略）となったが、`.agy-out/review.json` が後続タスクにより上書きされリポジトリ内に詳細が残っていないため、必要時はリポジトリ外の夜間ログで確認する。
- **DataTables の一次資料文字確認（T02）**: 設計時に公式ドキュメントページが 404 であったため、版変数および公式配布元 URL 形は指示書 §4.1・§4.2 の確認値に依拠した。
- **`PRIVACY_POLICY.md` 追加項の承認待ち（T07）**: 第 2 章の日英各 1 項について、人間による文面承認が必要（§8）。
- **E2E テスト・実サイト動作確認・Actions 手動実行**: 夜間モードのため E2E（`npm run test:e2e`）、実サイトでの版・照合・WordPress ログイン Cookie の確認、およびマージ後の `advisory-db-update.yml` 手動実行は未実行（§8）。

## 8. 人間の確認が必要な事項

> 画面を見る項目は、確認する URL と、そこで何が見えるべきかを記載しています。

- [ ] E2E（`KIT_SRC=~/patches/v1.8.7-kit node scripts/dev/check-v1.8.7.mjs --e2e`）の実行
- [x] （解消済み。§7）C04 失敗の対処確認: `scripts/ci/rehearse-db-release.mjs` 実行時に `.git` 無しの一時ディレクトリで `tests/ci-mermaid-check.test.ts:341`（`runCli(REPO_ROOT)`）が終了コード 2 で失敗する問題の修正方針の決定（§7・§10）
- [ ] T03: `http://localhost:3000/js-libraries` で、ポップアップの技術一覧に Next.js 15.1.8・Axios 1.6.0・TinyMCE 5.10.0・CKEditor 4 4.16.0・DataTables 1.13.6・Chart.js 4.4.1・jQuery 3.7.1・jQuery UI 1.12.1・jQuery Migrate 3.4.1・jQuery Validation 1.19.3・Handlebars 4.7.7・DOMPurify 2.0.17・Underscore.js 1.12.0・Select2 4.0.13・Swiper 6.8.4 がそれぞれの版で出て、CKEditor 5 も版なしで出ること、「CKEditor」（4 か 5 か不明）と Lodash が出ないこと。ポップアップ（幅 450px）で「jQuery Validation」「Underscore.js」などが横にはみ出さないこと
- [ ] T03 / T04: `http://localhost:3000/js-libraries-unknown` で、14 技術（Next.js・Axios・TinyMCE・CKEditor・DataTables・Chart.js・jQuery UI・jQuery Migrate・jQuery Validation・Handlebars・DOMPurify・Underscore.js・Select2・Swiper）が出て、どれにも版が出ず（「版不明」「Needs Review (Unknown Version)」の表示）、CKEditor 4・5 が出ず、どの技術にも既知の脆弱性・CVE バッジが出ず、「該当なし」「安全」と書かれていないこと。またダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`）から CSV を書き出しても、これらの技術の行に「収録 DB 上は該当なし」と出ないこと
- [ ] T04: `http://localhost:3000/js-libraries` で、jQuery UI 1.12.1 に既知の脆弱性（CVE バッジと詳細内訳）、Axios 1.6.0 の詳細に「要確認 n 件」（「既知脆弱性あり」は出ない）・セキュリティ一覧の指摘は LOW（ポップアップは「注意」、ダッシュボードは LOW）・指摘詳細に「Node.js で動くときだけ影響するもの」の注記が出ること。点数の無い記録が「CVSS なし（重大度 …）」と出て「CVSS null」「CVSS 0」が出ないこと。Next.js 15.1.8 の詳細に上位 5 件と「ほか n 件を表示」、指摘詳細に「設定やホスティング側の対策によっては影響しないもの」の注記が出ること。ポップアップ（幅 450px）で技術一覧・Axios の詳細・Axios の指摘の詳細が横にはみ出さないこと
- [ ] T05: `http://localhost:3000/cms-shopify-own-domain` でポップアップの技術一覧に Shopify が出て（cms）、詳細の根拠に自サイトの `/cdn/shop/` の script・link か Cookie `_shopify_essential` があり、ポップアップ（幅 450px）で横にはみ出さないこと
- [ ] T05: `http://localhost:3000/wp-plugins` を調査し、ポップアップの WordPress 詳細と、ダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`）から書き出した JSON・CSV を確認して、WordPress の根拠が `http://localhost:3000/wp-includes/js/wp-embed.min.js (v<版>)` の形であり、`%20(v` も `?ver=` も無く、幅 450px で横にはみ出さないこと
- [ ] T05: 自分の WordPress のサイトにログインした状態（`https://<確認対象の WordPress サイト>/`、サイト名は書かない）で調査し、Cookie 一覧で `wordpress_logged_in_*`（HTTPS 時は `wordpress_sec_*` も）の用途が「認証・セッション」になり、`wordpress_test_cookie`・`wp-settings-*` が従来どおりの用途（一般・未分類）であること
- [ ] T06: マージの後、GitHub の Actions で `advisory-db-update.yml` を手動実行し、`verify-nvd` の結果がログに出ること
- [ ] T07: `chrome://extensions` で拡張機能の版が `1.8.7`（4 つ目の数字なし）であること。`http://localhost:3000/js-libraries` のポップアップ（幅 450px で横にはみ出さない）の見出しバッジと、ダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`）から書き出した Markdown レポート冒頭（「Inspector バージョン」行）の拡張機能の版が `1.8.7` であること。また GitHub 上の `README.md` でバッジ `version-1.8.7` と「JS ライブラリの版の取得と照合」節、カバレッジ表で Next.js などの「バージョン特定」が ✅ になっていること
- [ ] T07: `PRIVACY_POLICY.md` 第 2 章の日英に追加した 1 項（ページの変数から既知 JS ライブラリの版の文字列だけを読み取り、外部に送信しない旨）の文面を承認する
- [ ] 実サイト（`https://<確認対象のサイト>/`、サイト名は書かない）で、jQuery UI・Next.js の版と照合の結果を 1〜2 件ずつ確かめる
- [ ] 外部の事実に基づく判定の根拠（事実・URL・確認日）:

| タスク | 事実・値 | 一次資料の URL | 確認日 |
| --- | --- | --- | --- |
| T01 | GitHub Advisory Database の OSV 形式の記録では、GitHub の重大度を `database_specific.severity` に入れ、重大度は 4 段階（Low・Moderate・High・Critical） | https://github.com/github/advisory-database 、https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database/about-the-github-advisory-database | 2026-12-30 |
| T01 | OSV の `severity[].type` は `CVSS_V2`・`CVSS_V3`・`CVSS_V4`・`Ubuntu`。ID 接頭辞 `MAL` は Malicious Packages Repository（`MAL-<ENTRYID>`）。手元スナップショット内 `MAL-` は axios の 1 件（別名 GHSA あり） | https://ossf.github.io/osv-schema/ | 2026-12-30 |
| T02 | `chrome.scripting.executeScript` の `func` は直列化注入（束縛引数・実行文脈は失われる）、`args` は JSON 可能値のみ、`world: 'MAIN'` はページ側実行環境 | https://developer.chrome.com/docs/extensions/reference/api/scripting | 2026-12-30 |
| T02 | 11 技術の実行時版変数: `window.next.version` / `window.axios.VERSION` / `tinymce.majorVersion` + `minorVersion` / `CKEDITOR.version` / `DataTable.version` (`jQuery.fn.dataTable.version`) / `Chart.version` / `jQuery.ui.version` / `jQuery.migrateVersion` / `Handlebars.VERSION` / `DOMPurify.version` / `_.VERSION` | https://raw.githubusercontent.com/vercel/next.js/canary/packages/next/src/client/next.ts 、https://github.com/axios/axios/blob/v1.x/lib/axios.js 、https://www.tiny.cloud/docs/tinymce/latest/apis/tinymce.root/ 、https://ckeditor.com/docs/ckeditor4/latest/api/CKEDITOR.html 、https://raw.githubusercontent.com/DataTables/Dist-DataTables/master/js/dataTables.js 、https://github.com/chartjs/Chart.js/blob/master/src/core/core.controller.js 、https://github.com/jquery/jquery-ui/blob/main/ui/version.js 、https://github.com/jquery/jquery-migrate/blob/main/src/version.js 、https://github.com/handlebars-lang/handlebars.js/blob/master/lib/handlebars/base.js 、https://raw.githubusercontent.com/cure53/DOMPurify/main/src/purify.ts 、https://underscorejs.org/ （および指示書 §4.1 の実物確認値） | 2026-12-30 |
| T02 | CDN URL 形式（jsDelivr・unpkg の `/package@version/` と範囲指定転送、cdnjs の `/ajax/libs/<名前>/<版>/`、Tiny Cloud のメジャー単位 URL、DataTables 公式 CDN 形） | https://raw.githubusercontent.com/jsdelivr/jsdelivr/master/README.md 、https://unpkg.com/ 、https://cdnjs.com/libraries/Chart.js 、https://cdnjs.com/libraries/axios 、https://cdnjs.com/libraries/tinymce 、https://cdnjs.com/libraries/datatables 、https://www.tiny.cloud/docs/tinymce/latest/cloud-quick-start/ 、https://cdn.datatables.net/ | 2026-12-30 |
| T03 | CKEditor 4 外枠 class `.cke`・`cke_*`、CKEditor 5 外枠 class `.ck-editor`・CDN `/ckeditor5/`、CKEditor 4 CDN・cdnjs・jsDelivr の形 | https://raw.githubusercontent.com/ckeditor/ckeditor4/master/core/creators/themedui.js 、https://raw.githubusercontent.com/ckeditor/ckeditor5/master/packages/ckeditor5-ui/src/editorui/boxed/boxededitoruiview.ts 、https://ckeditor.com/docs/ckeditor5/latest/getting-started/installation/cloud/quick-start.html 、https://cdn.ckeditor.com/ 、https://cdnjs.com/libraries/ckeditor 、https://cdn.jsdelivr.net/npm/ckeditor4@4.22.1/ | 2026-12-30 |
| T03 | 8 技術の cdnjs・jQuery 公式配布元・jsDelivr 配布ファイル名、および WordPress 同梱ライブラリ（`jquery-migrate`・`jquery-ui-core`・`underscore`）の `/wp-includes/js/` 登録 | https://cdnjs.com/libraries/jqueryui 、https://cdnjs.com/libraries/jquery-migrate 、https://cdnjs.com/libraries/jquery-validate 、https://cdnjs.com/libraries/handlebars.js 、https://cdnjs.com/libraries/dompurify 、https://cdnjs.com/libraries/underscore.js 、https://cdnjs.com/libraries/select2 、https://cdnjs.com/libraries/Swiper 、https://releases.jquery.com/ui/ 、https://releases.jquery.com/ 、https://raw.githubusercontent.com/WordPress/WordPress/master/wp-includes/script-loader.php 、https://cdn.jsdelivr.net/npm/select2@4.0.13/dist/js/ 等 | 2026-12-30 |
| T04 | CKEditor 4 LTS 版表記（`4.23.0-lts`〜`4.25.2-lts`、OSS 最終版 4.22.x） | https://raw.githubusercontent.com/ckeditor/ckeditor4/refs/heads/master/CHANGES.md | 2026-12-30 |
| T05 | WordPress Cookie 名前規則（`COOKIEHASH = md5(siteurl)`、`AUTH_COOKIE = 'wordpress_' . COOKIEHASH`、`SECURE_AUTH_COOKIE = 'wordpress_sec_' . COOKIEHASH`、`LOGGED_IN_COOKIE = 'wordpress_logged_in_' . COOKIEHASH`、`TEST_COOKIE = 'wordpress_test_cookie'`）および PHP `md5()` の 32 桁 16 進文字列返却仕様 | https://raw.githubusercontent.com/WordPress/WordPress/master/wp-includes/default-constants.php 、https://www.php.net/manual/en/function.md5.php 、https://developer.wordpress.org/advanced-administration/wordpress/cookies/ | 2026-12-30 |
| T05 | Shopify ストア Cookie `_shopify_essential` およびテーマアセットの `/cdn/shop/` パス仕様 | https://www.shopify.com/legal/cookies 、https://shopify.dev/docs/storefronts/themes/best-practices/performance/platform 、https://shopify.dev/docs/api/liquid/filters/asset_url | 2026-12-30 |
| T06 | GitHub Actions 既定シェル `bash -e {0}`（pipefail なし）・`$GITHUB_OUTPUT` 書式、`mermaid.parse()` 例外仕様、`happy-dom` `Window`、CommonMark 0.31.2 フェンス規則、`git ls-files -z` と pathspec | https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax 、https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands 、https://mermaid.js.org/config/usage.html 、https://github.com/capricorn86/happy-dom/wiki/Window 、https://spec.commonmark.org/0.31.2/#fenced-code-blocks 、https://git-scm.com/docs/git-ls-files | 2026-12-30 |

## 9. 変更ファイル一覧

```
 .github/workflows/advisory-db-update.yml           |    8 +-
 .github/workflows/ci.yml                           |    3 +
 PRIVACY_POLICY.md                                  |    2 +
 README.md                                          |   40 +-
 dashboard.html                                     |    2 +-
 data/advisories/build-report.json                  |  137 +-
 data/advisories/catalog.json                       |   53 +
 data/advisories/upstream/kev.json                  |   13 +-
 data/advisories/upstream/manifest.json             |   75 +-
 data/advisories/upstream/nvd-scores.json           | 3035 ++++++++--
 data/advisories/upstream/osv/npm__axios.json       | 2947 ++++++++++
 data/advisories/upstream/osv/npm__chart.js.json    |   51 +
 data/advisories/upstream/osv/npm__ckeditor4.json   |  684 +++
 .../upstream/osv/npm__datatables.net.json          |   99 +
 data/advisories/upstream/osv/npm__dompurify.json   | 1483 +++++
 data/advisories/upstream/osv/npm__handlebars.json  | 1014 ++++
 data/advisories/upstream/osv/npm__jquery-ui.json   |  329 ++
 .../upstream/osv/npm__jquery-validation.json       |  177 +
 data/advisories/upstream/osv/npm__next.json        | 5049 ++++++++++++++++
 data/advisories/upstream/osv/npm__select2.json     |   50 +
 data/advisories/upstream/osv/npm__swiper.json      |   95 +
 data/advisories/upstream/osv/npm__tinymce.json     | 1127 ++++
 data/advisories/upstream/osv/npm__underscore.json  |  104 +
 docs/CHROME_WEB_STORE_GUIDE.md                     |    7 +
 docs/DETECTION_SPECIFICATION.md                    |   57 +-
 docs/MAINTENANCE_GUIDE.md                          |   31 +
 docs/dev/v1.8.7/WORKLOG.md                         |  208 +
 docs/dev/v1.8.7/design/T01.md                      |  191 +
 docs/dev/v1.8.7/design/T02.md                      |  296 +
 docs/dev/v1.8.7/design/T03.md                      |  571 ++
 docs/dev/v1.8.7/design/T04.md                      |  266 +
 docs/dev/v1.8.7/design/T05.md                      |  217 +
 docs/dev/v1.8.7/design/T06.md                      |  239 +
 docs/dev/v1.8.7/design/T07.md                      |  325 ++
 package-lock.json                                  |  570 +-
 package.json                                       |    4 +-
 popup.html                                         |    2 +-
 public/manifest.json                               |    2 +-
 scripts/advisories/build-db.mjs                    |   34 +-
 scripts/advisories/diff-db.mjs                     |    2 +-
 scripts/advisories/lib/osv.mjs                     |   45 +-
 scripts/ci/check-mermaid.mjs                       |  244 +
 scripts/generate-spec-catalog.mjs                  |   13 +-
 scripts/test-e2e-smoke.mjs                         |  120 +
 scripts/validate-advisories.mjs                    |   26 +-
 src/background/service-worker.ts                   |  121 +-
 src/dashboard/dashboard.ts                         |    2 +-
 src/dashboard/render.ts                            |   27 +-
 src/detection/advisory-db.json                     | 6044 ++++++++++++++++++--
 src/detection/advisory-product-policy.ts           |   50 +
 src/detection/advisory.ts                          |   74 +-
 src/detection/engine.ts                            |  204 +-
 src/detection/rules/cms.json                       |   21 +
 src/detection/rules/frontend.json                  |  235 +-
 src/detection/rules/index.ts                       |    2 +-
 src/export/csv.ts                                  |    8 +-
 src/export/markdown.ts                             |    2 +-
 src/popup/popup.ts                                 |    2 +-
 src/popup/render.ts                                |   24 +-
 src/security/cookies.ts                            |   22 +
 src/shared/advisory-display.ts                     |   40 +-
 src/storage/history.ts                             |   19 +-
 test-server/server.mjs                             |   88 +
 tests/advisory-db-invariants.test.ts               |   18 +-
 tests/advisory-db-update-verify-nvd.test.ts        |  321 ++
 tests/advisory-pipeline.test.mjs                   |   30 +-
 tests/advisory-range-suffix.test.mjs               |   51 +
 tests/advisory-unscored-display.test.ts            |  461 ++
 tests/advisory-unscored-pipeline.test.mjs          |  405 ++
 tests/ci-mermaid-check.test.ts                     |  579 ++
 tests/display-output-golden.test.ts                |    8 +
 tests/evidence-url-version-suffix.test.ts          |  308 +
 tests/fixtures/display-outputs/cve-mixed.csv       |    2 +-
 .../display-outputs/wordpress-legacy-ga.csv        |    2 +-
 .../display-outputs/wordpress-legacy-ga.json       |    4 +-
 tests/fixtures/dom-signal-fixtures.ts              |    9 +
 .../js-library-versions/snapshot-detections.json   |  205 +
 tests/helpers/page-runtime.ts                      |   92 +
 tests/hosted-ec-detection.test.ts                  |   16 +-
 tests/js-library-advisory-matching.test.ts         |  837 +++
 tests/js-library-detection-rules.test.ts           |  831 +++
 tests/js-library-runtime-versions.test.ts          |  648 +++
 tests/js-library-url-versions.test.ts              |  156 +
 tests/js-library-version-snapshots.test.ts         |   99 +
 tests/release-docs-js-libraries.test.ts            |  631 ++
 tests/shopify-own-domain-detection.test.ts         |  273 +
 tests/spec-integrity.test.ts                       |   12 +
 tests/test-server-js-libraries.test.ts             |  365 ++
 tests/test-server-shopify-own-domain.test.ts       |  308 +
 tests/wordpress-auth-cookie.test.ts                |  149 +
 90 files changed, 32838 insertions(+), 1014 deletions(-)
```

## 10. 次の版への申し送り

- 夜間に止まったタスクごとの原因と対処（WORKLOG の自動記録と kit-summary.json から 1 件ずつ。無ければ「なし」）: なし（`WORKLOG.md` に停止・未完了の記録はなく、`kit-summary.json` でも T01〜T07 の全 7 タスクが `result: "done"`、`implAttempts: 1 / retries: 0` で完了している。なお、T04 と T05 の間に人による補足修正コミット `8ad5ad3`〔axios の一覧とダッシュボード概要を「要確認 n 件」にそろえる〕が追加され、最終総合チェックでは C04〔DB だけのリリースの予行〕が FAIL となった）。
- 版が取れないライブラリ（指示書の要点: jQuery Validation・Select2・Swiper は版の変数が無く、URL だけが頼り。バンドルされた axios などは見つけられない）に関係して気づいたこと:
  - jQuery Validation・Select2・Swiper はページの実行時変数が無いため配布元 URL からのみ版を取れる構成であり、バンドルされた axios・jQuery Validation・Select2・Swiper 等では検出や版の取得ができない場合がある（版不明時は照合しない仕様を維持）。今後これらのライブラリで版の特定範囲を広げる場合は、受け身の調査原則および誤検知回避（自サイト任意パスからの誤抽出防止）との両立を設計する必要がある。
- axios の要確認（指示書の要点: Node.js で動くときだけ影響する記録が多く、データから機械的に分けられないので、KEV があっても low に抑えた）:
  - OSV データからは Node.js 環境限定かブラウザ利用にも影響するかを機械的に分けられないため、axios は KEV 記録を含めて一律で `Needs Review`（`warning` / `low`）に抑えている。データ側や上流分類の運用変更がない限り、次版以降も同方針を維持するか、あるいは利用者の目視・確認結果（§8）を踏まえて注記文言を調整する余地がある。
- CVSS の値が無い記録（指示書の要点: GitHub の重大度だけで収録し、点数は作らない。CVSS v4 からは計算しない）で、続けて直した方がよいこと:
  - v1.8.7 では OSV の `database_specific.severity`（4 段階）のみを用いて `cvssScore: null` で収録し、CVSS v4 ベクターからのスコア算出や点数推測は行っていない。今後、CVSS v4 の普及や表示上の優先順・ソート（同一重大度内で点数ありを先・点数なしを後とする現行順）の扱いを見直す場合は、v4 ベクターの正規計算対応や重大度ベース表示の一貫性（ポップアップのカード以外での見せ方等）を検討する必要がある。
- WordPress のテーマの照合（指示書の要点: 次の版で行う。Wordfence のデータにテーマが 2,247 slug ある）:
  - v1.8.7 では対象外（次の版で対応）。Wordfence データに収録されているテーマ 2,247 slug を対象に加える際は、既存のプラグイン用データ構造・サイズ上限（8 MiB）・版推定との整合を含めて設計する必要がある。
- 週次の更新（指示書の要点: verify-nvd が失敗しても PR は作り、ジョブを失敗にする）の保守:
  - 週次の自動更新（`.github/workflows/advisory-db-update.yml`）では、`npm run advisories:verify-nvd` が失敗した場合も PR を作成して `db:tests-failing` ラベルを付け、ジョブを失敗終了させる。人が `$RUNNER_TEMP/test-output.log`（PR 本文に出力されたログ）を確認し、どの記録が NVD と食い違っているかを確かめて対処する（エージェントの作業ではなく人の運用作業）。
- 作業中に気づいた改善点・リスク（夜間キットの改善点も含む）:
  - **DB リリース予行（C04）の FAIL（解消済み。§7）**: 新しいテストを足すときは、`.git` の無いコピーでも通ることを確かめる。以下は作成時の記録。 `scripts/ci/rehearse-db-release.mjs` が `.git` を除外して一時ディレクトリに作業ツリーをコピーして `npm test` を実行するため、`.git` が無いディレクトリで `tests/ci-mermaid-check.test.ts:341`（`runCli(REPO_ROOT)`）を実行すると `git ls-files` が失敗し終了コード 2 で落ちる。T06 テスト側の前提条件（`.git` 無し環境時の扱い）または `rehearse-db-release.mjs` 側の対処について、人が修正方針を決めて解消する必要がある。
  - **テストレビュー指摘 0 件時のログ保持（夜間キット）**: T04 のテストレビューは指摘 0 件で `lock` 工程が省略されたが、`.agy-out/review.json` が後続タスクにより上書きされるため、完了報告書作成時点で `consideredPoints` の要約をリポジトリ内の材料から転記できなかった。`kit-summary.json` 等にタスクごとのレビュー要約（`consideredPoints`）が残ると報告書への転記がより確実になる。
