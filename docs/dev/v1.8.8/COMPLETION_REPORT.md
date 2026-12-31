# v1.8.8 完了報告書

## 1. サマリー

- 作業期間: 2026-12-31 00:25 〜 2026-12-31 08:56（T00 準備コミット `a301540` 以降、T06 完了・総合チェック実行まで）
- ブランチ / 最終コミット: `feature/v1.8.8` / `8c2f439`（T06 完了時点・本報告書コミット前）（起点は main の `4a3c164`、準備コミット `a301540`）
- 結果: 完了 6 件 / 一部完了 0 件 / 停止・未完了 0 件（夜間キットのタスク 6 件。T00 は人の作業。作業中に T03 で 1 回・T04 で 2 回の停止があったが、設計修正後に再開・完了）
- 総合チェック（`node scripts/dev/check-v1.8.8.mjs`。報告書を作る前の値。C14 の FAIL を含む）: PASS 68 件 / FAIL 1 件（C14: 完了報告書が未作成） / WARN 1 件（C24: 完了報告書が未作成）。C14 は本報告書の作成で解消（スクリプトが再チェック）。C24 も §8 の画面確認項目すべてに確認する URL を記載したことで解消。
- 実施体制: 夜間（無人）モードで実施。設計とテスト・差分のレビューと、実装を、別々の AI コーディングエージェントが担当。変更範囲の確認・テスト・コミットは夜間スクリプトが実行（エージェントは外部データを取得しない。WordPress のデータは、人が取得したフィードから T02 の後にスクリプトが作った。advisory-db.json は変えていない）。
- 一言で: ページが読み込み済みの WordPress テーマの `style.css` 先頭 8 KB をブラウザのキャッシュだけから読み取って版と親子関係を決定し（T01）、Wordfence フィードからテーマの脆弱性データ `themes.json` を生成・検証・週次更新対象に組み込んで範囲と修正版を昇順に並べ替えたうえで（T02）、同梱データによるテーマ照合と `SEC-WP-THEME-CVE` 指摘・5 出力表示・履歴縮小を実装し（T03〜T04）、さらに既知脆弱性指摘名の ID 短縮・§13 全文表示・§6 製品別注記・重複要約省略などの表示改善（T05）および 1.8.8 への版上げと関連文書更新（T06）を実施した。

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
| T01 | テーマの style.css の読み取りと、テーマの版・親子の決め方（A） | 完了 | `9a59778` | 1 / 0 | 26 | 2 件（2 / 0） | なし | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T02 | テーマの脆弱性データの生成・検証・週次の更新と、範囲の並べ替え（B） | 完了 | `750fd1d`（データ作成 `77bc79d`） | 1 / 0 | 27 | 5 件（5 / 0） | `tests/wordpress-plugins-ci.test.ts`（1 件） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High)。実装後にスクリプトが `plugins.json`・`themes.json` を作成し `[T02][data]`（`77bc79d`）としてコミット |
| T03 | テーマの照合（C） | 完了 | `7d24428` | 3 / 2 | 19 | 0 件（0 / 0） | `tests/wordpress-themes-data.test.ts`（2 件）、`tests/wordpress-themes-ci.test.ts`（3 件＋冒頭コメント）、`tests/wordpress-plugins-ci.test.ts`・`tests/ci-db-chunks.test.ts`（偽 dist への合成データ追加）、`tests/wordpress-data-sources.test.ts`（停止後に人が設計コミット `e74f3af` で追加） | モデル: 設計・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High)。指摘 0 件のためロック省略。実装中に 1 回停止（`e3bbab1`）→ 設計修正後に再開・完了 |
| T04 | テーマの照合結果の表示・指摘・書き出し・履歴（C） | 完了 | `27815c0` | 3 / 2 | 29 | 2 件（2 / 0） | なし | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High)。設計後 L1 停止（`253466d`）および実装中停止（`72473a0`）を経て、設計修正（`d4f84c7`・`9048753`）後に再開・完了 |
| T05 | 表示の改善（指摘名の ID・§13・注記・題名と要約）（D） | 完了 | `47b8d14` | 1 / 0 | 18 | 0 件（0 / 0） | `tests/fixtures/display-outputs/cve-mixed.popup.html`（21 行削除・2 件）、`tests/display-output-golden.test.ts`（冒頭記録）、`tests/markdown.test.ts`（E3 1 件） | モデル: 設計・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High)。指摘 0 件のためロック省略 |
| T06 | 版上げ 1.8.8・文書（README・PRIVACY_POLICY・DETECTION_SPECIFICATION など） | 完了 | `8c2f439` | 1 / 0 | 13 | レビュー省略 | `tests/release-docs-wordpress.test.ts`（2 件）、`tests/advisory-pipeline.test.mjs`（1 件） | モデル: 設計・差分レビュー=既定（未指定）, 実装=Gemini Hydrogen (High)。実装後にスクリプトが `npm run spec:generate` 等を実行 |

- 設計で書いたテストが実装の前から通っていたタスク（夜間ログの red-check。無ければ「なし」）: なし（T01〜T05 はいずれも新規要件のテストが実装前に失敗することを WORKLOG および設計メモで確認済み。なおレビュー省略の T06 は文書・版上げテスト 61 件中 46 件が実装前に失敗・15 件が前提・陰性・権限等で通過し、期待値を変えた既存テスト 2 件も実装前に失敗）。
- テストレビューで、指摘 0 件だったタスクごとの「検討した観点」:
  - **T03**: テストレビュー指摘 0 件（`9ccc064`・ロック省略）。`.agy-out/review.json` は後続タスクにより上書きされたためレビュー時の `consideredPoints` 原文はリポジトリ内に残っていないが、設計メモ `docs/dev/v1.8.8/design/T03.md` および `WORKLOG.md` で確かめた観点は、(1) 5 つの状態・全版対象・informational 除外・上位 10 件＋総数が `assessWordPressPlugins` の結果と一致すること、(2) プラグイン 0 件・テーマありサイトでの 1 回読み込みと片方読み込み失敗時の他方非影響、(3) 同じ slug のプラグインとテーマの非混同（`plugins.json` 渡し時は `unavailable`）・規則 4 適用後の照合順序（style.css → resolve → 照合）・本体 CVE や `SEC-WP-PLUGIN-CVE` 非加算、(4) `themes.json` 不在時に失敗へ切り替える 4 箇所の挙動。
  - **T05**: テストレビュー指摘 0 件（`8c6a514`・ロック省略。`.agy-out/review.json` の `consideredPoints` 5 件を確認）: (1) 指摘名の ID が 3 件と 4 件の境界で切り替わり、`findingId`・`observed`・KEV の列挙が変わらないこと（旧形式許容・§6 や詳細画面の全件表示含む）、(2) §13 で全文を出すのは `SEC-CVE-` の指摘だけで、ほか（`SEC-EOL-`・ヘッダー・別 checkId）は最初の 1 文のままであること、(3) 注記が製品ごとに 1 回だけで、該当の無い axios・Next.js や版不明・保存済みレポートには出ないこと、(4) 題名と要約が空白だけ違うときは 1 回、中身や大文字小文字が違うときは両方出ること（「ほか n 件」折りたたみ内・全体比較含む）、(5) 保存済みの古いレポートの指摘名を書き換えないことと、全体比較フィクスチャ・既存テスト変更箇所が設計メモに全件あること。

## 4. テスト結果

| コマンド | 結果 | 件数・要点 |
| --- | --- | --- |
| `npm test`（vitest） | 合格 | passed 7501 / skipped 0 / failed 0 |
| `npm run reports:lint` | 合格 | 回帰用フィクスチャ全 4 件合格（合格: 4 件 / 不合格: 0 件 / 保留: 0、`check-result.json` C10: PASS） |
| `npm run build` | 合格 | content-script: 12.14 KB、service-worker: 1135.1 KB、dist 合計: 5467.47 KB（`REPORT_DATA.json`。`dist/data/wordpress-plugins.json`・`dist/data/wordpress-themes.json` を含む）。popup が読み込むチャンク（4 件）合計: 84.87 KB、dashboard が読み込むチャンク（4 件）合計: 157.25 KB（重複を除いた popup・dashboard 合計 6 件: 190.49 KB、いずれも DB・WordPress 用データを含まないことを C25・C46・C63 で確認） |
| 同梱 DB（advisory-db.json） | 合格 | スキーマ 2.4、dataVersion `20261230`、minExtensionVersion `1.7.0`、totalAdvisories 708 件（fixed 584 / none 13 / partial 15 / unknown 96）、unscored 49 件、distro 22 リリース・74 エントリ・10 脆弱性リリース（310.98 KB）。準備のコミット `a301540` から変わっていないこと（C13: PASS）、`build-db --check` 合格（C13b: PASS）。空白なしの大きさ（`scripts/ci/check-size.mjs` 出力）: `[advisoryDb] OK: 830144 bytes（空白なし。整形済み 1359998 bytes / REPORT_DATA.json sizeKB: 1328.12 KB） (上限: 2097152 bytes)`、`[distro] OK: 318446 bytes (上限: 819200 bytes)`、`[dist] OK: 1415325 bytes (上限: 3145728 bytes)` |
| WordPress のデータ（plugins.json・themes.json） | 合格 | 準備で人が取得したフィードから T02 の後にスクリプトが作成（`[T02][data]` コミット `77bc79d`）。プラグイン（`wordpressData`）: schemaVersion 1・slug 数 16834・記録数 46512・大きさ 3811.01 KB（`check-size`: 3902475 bytes / 上限 8388608 bytes）・取得日時 `2026-12-30T15:25:42.445Z`（C44: PASS）。テーマ（`wordpressThemeData`）: schemaVersion 1・slug 数 2245・記録数 3432・大きさ 274.3 KB（`check-size`: 280887 bytes / 上限 1048576 bytes）・取得日時 `2026-12-30T15:25:42.445Z`（C59: PASS） |
| `npm run advisories:verify-nvd` | 合格 | 終了コード 0・合計件数 24 件（一致: 19, 既知の逸脱: 5, 要確認差異: 0 件）（`check-result.json` C42b: PASS、C42: PASS） |
| DB だけのリリースの予行（`scripts/ci/rehearse-db-release.mjs`） | 合格 | `Tests  7501 passed (7501) (13s)`（`check-result.json` C04: PASS） |
| `npm run test:e2e` | 未実行（夜間モード。人間が確認） | |
| `node scripts/dev/check-v1.8.8.mjs`（報告書を作る前の値） | 報告書作成前: PASS 68 / FAIL 1 / WARN 1 | FAIL 1 件（C14: 完了報告書が未作成）は本報告書の作成で解消（スクリプトが再チェック）。WARN 1 件（C24: 完了報告書が未作成）も本報告書 §8 の画面確認項目すべてに確認する URL を記載したことで解消。その他 C01〜C13b、C15、C18、C20〜C23、C25〜C64、K01、R01〜R04 はすべて PASS |

- 準備のコミットの後のベースライン: passed 6820 前後 / skipped 0 / failed 0（actionlint がある環境）
- skip 中のテスト（`REPORT_DATA.json` の `vitest.skipped` をそのまま転記。0 件なら「なし」）: なし
- 期待値を変えた既存テスト（全件。設計メモの「期待値を変えた既存テスト」から。なければ「なし」）:
  - **T02**: `tests/wordpress-plugins-ci.test.ts`「ビルドの出力の大きさの判定で、WordPress 用のファイルが dist から除かれ、別に判定されること」— dist の期待値を「全体 − プラグイン用」から「全体 − プラグイン用 − テーマ用（`dist/data/wordpress-themes.json` があればその大きさ、無ければ 0）」へ変更（テーマ用ファイルも dist の 3 MiB から除く仕様であり、`[T02][data]` 後のビルドで写された分だけ食い違うのを防ぐため）。
  - **T03**: `tests/wordpress-themes-data.test.ts`（2 件: `--check --themes-output` および引数なし `--check` で `themes.json` が無いときの終了コード `0 → 1`）、`tests/wordpress-themes-ci.test.ts`（3 件＋冒頭コメント: `check-db-chunks`・`check-data-sources` 引数なし・元のデータ無しのビルドを、T02 の「飛ばす／警告で成功」から T03 の「失敗」へ変更）— §4「T03 で失敗にする」に従う切り替え。
  - **T03**: `tests/wordpress-plugins-ci.test.ts`（`makeChunksDist`）、`tests/ci-db-chunks.test.ts`（`makeDist`）、`tests/wordpress-data-sources.test.ts`（`makeRepoLayout`、停止 `e3bbab1` 後に追加）— 各合格用偽レイアウトに合成の `data/wordpress-themes.json` または `data/advisories/wordpress/themes.json` を追加（各ケースの期待値自体は不変）。
  - **T05**: `tests/fixtures/display-outputs/cve-mixed.popup.html`（`tests/display-output-golden.test.ts` の 2 件が参照）— CVE カードのうち題名と要約が同じ 21 枚から要約の行を改行ごと削除し、`tests/display-output-golden.test.ts` 冒頭に変更記録を追記（H9「題名と要約が同じなら 1 回だけ出す」）。
  - **T05**: `tests/markdown.test.ts`（E3）— `SEC-CVE-JQUERY` の §13 の行を「1 文目だけ」から「全文（2 文目まで）」に変更（H9「§13 で既知の脆弱性の推奨対応を途中で切らない」）。
  - **T06**: `tests/release-docs-wordpress.test.ts`（2 件＋冒頭コメント）— README の `###` 照合節および仕様書 6.7 の期待を、旧 H3「テーマは照合しない」から H6・H7「テーマも照合する」へ変更。
  - **T06**: `tests/advisory-pipeline.test.mjs`「T16 (D4): schemaVersion 変更、minExtensionVersion 変更、…」— 変更後 `minExtensionVersion` の合成値を次のパッチ版と重ならない `99.0.0` に変更（期待値の major は不変、版上げ時の衛生検査 `current-version-literal` 回避のため）。

## 5. 変更の概要（利用者から見た変化）

1. **WordPress テーマの `style.css` 読み取りと版・親子関係の決定（T01: H1〜H4・§3）**
   - `src/detection/wordpress-theme.ts`（`parseThemeStyleHeader`・`resolveWordPressThemes`）および `src/background/service-worker.ts`（`fetchThemeStyleHeaders`）を追加し、WordPress 検出時にページと同じオリジンの `/wp-content/themes/<slug>/style.css`（最大 5 件）の先頭 8,192 バイトを、`chrome.scripting.executeScript`（ISOLATED world）から `cache: 'only-if-cached'`・`mode: 'same-origin'`・`credentials: 'same-origin'`・`accept: text/css,*/*;q=0.1` で読み取ります。追加の通信や再試行は行わず、本文は解析後に即座に破棄します。
   - `Version:` と `Template:`（無い場合は WordPress 6.8 以降の body class `wp-theme-*`・`wp-child-theme-*`）から版の出どころ（`versionSource`: `'style-css'` / `'asset-ver'`）と親テーマ（`parentTheme`）を決定し、`?ver=` のみで親テーマの版が子テーマのものと見分けられない場合は「版不明」（`versionStatus: 'unknown'`）とします。確認用ページ `/wp-themes`・`/wp-themes-nostore` と記録 `/__wp-themes/style-requests` を `test-server/server.mjs` に追加しました。

2. **テーマ脆弱性データの生成・検証・週次更新と範囲の並べ替え（T02: H5・H8・§4）**
   - `scripts/advisories/wordpress-plugins.mjs` でプラグインとテーマの生成・検証・直列化を共通化し、`buildWordPressThemeData`・`checkWordPressThemeDataText`・`--themes-output` を追加しました。両方を扱う際は検証と前回 80% 判定をすべて通してから一時ファイル経由で原子的に書き込み、片方の失敗時は両方を変更しません。あわせて範囲と修正版を版の昇順（`*` 先頭、数値部分は数比較）に並べる H8 をプラグイン・テーマの両方に適用しました。
   - `scripts/advisories/diff-wordpress.mjs`・`diff-db.mjs`・`scripts/ci/check-size.mjs`（テーマ上限 1 MiB、`dist` 3 MiB 判定から除外）・`check-db-chunks.mjs`・`check-data-sources.mjs`・`vite.config.ts`・`.github/workflows/advisory-db-update.yml`・`src/shared/data-sources.ts`・`THIRD_PARTY_NOTICES.md` を更新しました。

3. **テーマの脆弱性照合と表示・指摘・書き出し・履歴縮小（T03〜T04: H6・H7・§5）**
   - `src/detection/wordpress-advisory.ts`（`assessWordPressThemes`）・`src/detection/wordpress-data-loader.ts`（`createWordPressThemeDataLoader`）・`src/background/service-worker.ts`（`InspectionDependencies.loadWordPressThemeData`）を追加し、`resolveWordPressThemes` の後にテーマを照合するようにしました。プラグインとテーマのデータは取り違えず、片方が読めなくても他方の照合を続けます。
   - `src/shared/wp-plugin-display.ts`・`src/popup/render.ts`・`src/dashboard/render.ts`・`src/export/markdown.ts`・`src/export/csv.ts`・`src/export/json.ts`・`src/storage/history.ts` を更新し、5 つの出力で状態ごとの文・`style.css の版` / `推定した版`・`（親テーマ: p）`・Wordfence 記録へのリンク・注意文（`WP_THEME_VERSION_CAUTION`）・1 回だけの著作権表示・履歴内訳の段階縮小（3 件 → 0 件）に対応しました。
   - `src/background/service-worker.ts` に `SEC-WP-THEME-CVE`（`library-security` / `warning` / `low`）を追加し、`SEC-WP-PLUGIN-CVE` の文面と `findingId` は変更していません。

4. **表示の改善（T05: H9）**
   - `src/shared/advisory-display.ts`（`formatAdvisoryIdListForName`）と `src/background/service-worker.ts` で、`SEC-CVE-` 指摘名のかっこ内の ID が 4 件以上のときは上位 3 件＋「ほか n 件」に短縮しました（`findingId`・KEV 列挙は不変で、許容照合には短縮前の名前を渡して旧形式の許容を維持）。
   - `src/export/markdown.ts` で、§13 推奨対応は `SEC-CVE-` の指摘のみ 1 行の全文とし、§6 表の後に該当した技術（axios・Next.js）の `findingNote` を製品ごと 1 回出力するようにしました。また `src/popup/render.ts` で題名と要約が前後空白を除いて同一なら要約行を省略するようにしました。

5. **バージョン 1.8.8 への更新・ドキュメント整備・`PRIVACY_POLICY.md` 更新（T06）**
   - `package.json`・`package-lock.json`・`public/manifest.json`（`1.8.8`、4 つ目の数字なし）・`RULES_VERSION`・HTML バッジ・フォールバック文字列・`README.md`・`docs/DETECTION_SPECIFICATION.md` を `1.8.8` へ統一し、`README.md`・`docs/DETECTION_SPECIFICATION.md`（6.7 節と DOC-06）・`docs/MAINTENANCE_GUIDE.md`（2.13 節・5.3 節）・`docs/CHROME_WEB_STORE_GUIDE.md`・`src/shared/types.ts` のコメントを更新しました。
   - **`PRIVACY_POLICY.md` 第 2 章に追記した文（日本語・英語。承認待ち）**:
     - 英語: `- **Version of WordPress themes (v1.8.8 and later)**: When you start an inspection, the Extension reads only the first 8 KB of the theme's `style.css` that the page has already loaded, from the browser cache only, and uses only the version and the parent theme name. It makes no network requests for this, and it does not store or send the file contents.`
     - 日本語: `- **WordPress のテーマの版（v1.8.8以降）**: 調査を実行したとき、ページが読み込み済みのテーマの `style.css` の先頭（8 KB まで）をブラウザのキャッシュからだけ読み、版と親テーマの名前だけを使います。このための通信は行わず、ファイルの内容を保存・送信しません。`

```mermaid
flowchart TD
    subgraph T01["T01: テーマ style.css 読み取りと版・親子解決"]
        DOM["DOM シグナル<br/>(wpThemes / linkUrls / htmlSnippets)"] -->|"ISOLATED world / only-if-cached"| CSS["fetchThemeStyleHeaders<br/>(先頭 8 KB / Version・Template)"]
        CSS --> RES["resolveWordPressThemes<br/>(style-css > asset-ver > 版不明 / parentTheme)"]
    end

    subgraph T02_T03["T02 & T03: テーマデータ生成と照合"]
        WF["Wordfence フィード<br/>(wordpress-plugins.mjs + H8 並べ替え)"] -->|"T02 後スクリプト生成"| DATA["themes.json / plugins.json<br/>(dist/data/wordpress-themes.json)"]
        RES -->|"テーマ 1 件以上時のみ読込"| MATCH["assessWordPressThemes<br/>(本体 CVE / プラグインと非混同)"]
        DATA --> MATCH
    end

    subgraph T04_T06["T04〜T06: 表示・指摘・表示改善・版上げ"]
        MATCH --> OUT["5 出力表示・SEC-WP-THEME-CVE (low)・履歴縮小"]
        CVE["SEC-CVE- 指摘名短縮 (ほか n 件)<br/>§13 全文 / §6 注記 / 要約重複省略"] --> REL["1.8.8 版上げ・DOC-06・PRIVACY_POLICY 追記"]
    end
```

## 6. 指示からの逸脱・判断事項

| 箇所 | 指示 | 実際に行ったこと | 理由 |
| --- | --- | --- | --- |
| `src/detection/wordpress-theme.ts`（T01: §3.3） | 規則 4c「親子が分からず 2 つ以上のテーマが同じ版を持つ（全部を版不明）」 | 規則 4 の前提どおり、style.css の版が無く `?ver=` の推定しか無いテーマのみを版不明とし、推定だけの版が他テーマの style.css 版と同じ場合も推定側を版不明にした | style.css から読めた確実な側の版まで消さず、子テーマの版を親が `?ver=` に流用している曖昧な推定のみを安全側に倒すため |
| `src/detection/wordpress-theme.ts`（T01: §3.3） | body の class による親子判定と、テーマ 0 件時の扱い | `wp-theme-*` または `wp-child-theme-*` が 2 種類以上ある場合は class から親子を決めず、検出テーマが 0 件なら class があってもテーマを追加しない | 複数候補から誤って親子を結び付けないため、および指示書 §1「テーマの検出の拡大はしない」を守るため |
| `src/detection/wordpress-theme.ts`・`service-worker.ts`（T01: §3.1〜§3.2） | 同一 slug の複数 `style.css` 読み取りと、キャッシュ不在時の応答（504 等） | 同じ slug で異なる版が読めた場合は style.css の版を使わず、200〜299 以外の応答（MDN が記す 504 等を含む）は読めなかったものとして扱った | 異なるパスの版食い違いや仕様・実装差による非 2xx 応答を安全側（「読めなかった」）に統一するため |
| `scripts/advisories/wordpress-plugins.mjs`・`scripts/ci/check-size.mjs`（T02〜T03: §4） | H8 並べ替えの `--check` 扱い、および T03 での「無ければ失敗」切り替え | `--check` には範囲・修正版の並び順検査を入れず（T02 時点の既存 `plugins.json` 互換のため）、T03 切り替えで `check-size.mjs` はプラグイン同様にファイル有無自体は必須化しなかった（有無は `check-db-chunks` とビルドが検証） | T02 時点の未ソート `plugins.json` による誤失敗と、テーマ用ファイルを置かない既存サイズテストの無用な失敗を防ぐため |
| `src/shared/wp-plugin-display.ts`・`src/export/csv.ts`（T04: §5.2） | 5 つの出力での著作権表示（1 回だけ）および一覧の版表記 | 著作権表示はプラグインと同様 CSV には含めず「重ねて出さない」とし、ポップアップ・ダッシュボード・Markdown でプラグインとテーマを合わせて 1 回出力。照合結果が無い一覧行でも `style.css の版 x` を出した | v1.8.6 の CSV 設計踏襲、および T01 申し送り事項（一覧での版の出どころ明示）を満たすため |
| `src/background/service-worker.ts`・`src/export/markdown.ts`・`src/popup/render.ts`（T05: H9） | 指摘名の短縮、§13・§6 注記、題名と要約の重複省略 | かっこ・区切りは既存の半角を維持し、`matchFindingException` には短縮前の名前を渡して旧形式（v1.6.6 以前）の許容が外れないようにした。題名と要約の比較は前後空白除去の完全一致（大文字小文字区別）とし、省略時は改行ごと削除した | 旧形式許容の破壊防止と、保存済みフィクスチャとの 1 バイト一致維持のため |
| `docs/DETECTION_SPECIFICATION.md`・`src/shared/types.ts`（T06） | DOC-06 の説明および古いコメントの修正 | 仕様書 6.1 表の直後に DOC-06 の節（外部 CSS 非読込とテーマ `style.css` の例外）を追記し、`src/shared/types.ts` の「脆弱性DBとは照合しない」は `wpThemes` と `wpPlugins` の両方の JSDoc を更新した | 仕様書への DOC-06 明記と、v1.8.6 以降照合済みであるプラグイン側コメントの不整合解消のため |

## 7. 未解決の問題・既知の制限

- **停止・未完了のタスク**: なし（夜間キットの全 6 タスク T01〜T06 が `result: "done"` で完了。退避中の変更なし）。
- **履歴の差分比較（`src/storage/diff.ts`）における旧版レポートとの比較（T05）**: `src/storage/diff.ts` は指摘を名前で比較するため、v1.8.8 より前のレポート（ID 全件入りの長い指摘名）と v1.8.8 のレポート（4 件以上で短縮された指摘名）を比較すると、該当指摘が「新しい問題」と「解消」に 1 回だけ出ることがある（T05 の変更許可範囲外のため未変更。次版以降で人の判断対象）。
- **T03 テストレビューの `consideredPoints` 原文（T03）**: T03 はテストレビュー指摘 0 件でロック省略となったが、`.agy-out/review.json` が後続タスクで上書きされたため原文はリポジトリ外ログにのみ存在する。
- **`_cleanup_header_comment` および Wordfence v3 文書の確認範囲（T01・T02・T04）**: T01 の `_cleanup_header_comment` 本文は要約での確認（`get_file_data` 参照ページと整合）、T02 の Wordfence v3 公式文書は要約確認（`type: "theme"` 文字列の文書内確認不可・HTTP 202 空応答のため指示書 §7.1 の人の確認値を根拠採用）、T04 の記録 URL プレフィックスは版 1.8.6 確認済み定数を流用した（今回再取得は空応答）。
- **`PRIVACY_POLICY.md` 追加項の承認待ち（T06）**: 第 2 章の日英各 1 項について、人間による文面承認が必要（§8）。
- **E2E テスト・幅 450px 実測・実サイト確認・Actions 手動実行**: 夜間モードのため E2E（`npm run test:e2e`）、ポップアップ幅 450px での実ブラウザ表示確認、実サイトでの確認、およびマージ後の `advisory-db-update.yml` 手動実行は未実行（§8）。

## 8. 人間の確認が必要な事項

- [ ] E2E（`KIT_SRC=~/patches/v1.8.8-kit node scripts/dev/check-v1.8.8.mjs --e2e`）の実行
- [ ] T01: `http://localhost:3000/wp-themes` で、親テーマ `astra`（`style.css` の版 `4.0.0`）と子テーマ `wpi-child-theme`（推定 `1.2.0`、親 `astra`）の版が設計メモのとおりに出る。`http://localhost:3000/wp-themes-nostore` では親テーマ `astra` が版不明になり、「該当なし」と書かれていない
- [ ] T04: `http://localhost:3000/wp-themes` で、ポップアップの WordPress 詳細の「テーマ:」に親 `astra` が「style.css の版 4.0.0」、子 `wpi-child-theme` に「（親テーマ: astra）」が出る。その下に `astra` の「要確認 n 件（style.css の版 4.0.0 と照合）」・内訳と「Wordfence の記録」へのリンク、`wpi-child-theme` の「この名前のテーマの脆弱性は収録していません」、テーマの注意文 1 回、Defiant（と CVE があれば MITRE）の著作権表示 1 回が出る。指摘は `SEC-WP-THEME-CVE` が 1 件（LOW）で、プラグインの指摘は出ない。ポップアップ（幅 450px）で横にはみ出さない。ダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`）の詳細と書き出した Markdown §14 にも同じ内訳・親テーマ・注意文・著作権表示が出る
- [ ] T04: `http://localhost:3000/wp-plugins` で、プラグインの表示と指摘（`SEC-WP-PLUGIN-CVE`）が版 1.8.7 と同じ（テーマの指摘は出ない）
- [ ] T05: `http://localhost:3000/js-libraries` を調査してダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`）から書き出した Markdown で、§5・§13 の Next.js の指摘名が「ほか n 件」で短く（§6 には ID 全件）、TinyMCE の §13 推奨対応に修正版があり、§6 に Axios と Next.js の注記が各 1 回ある。ポップアップ（幅 450px）の指摘一覧の Next.js 行と Axios・jQuery UI 詳細の CVE カードで横にはみ出さず、題名と同じ要約が 2 回並ばない。`http://localhost:3000/js-libraries-unknown` では Markdown の §6 に注記が出ない
- [ ] T06: `chrome://extensions` で版が `1.8.8`（4 つ目の数字なし）。`http://localhost:3000/wp-themes` のポップアップ（幅 450px）の見出しバッジとダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`）から書き出した Markdown レポート §2 の「Inspector バージョン」が `1.8.8`。GitHub 上の README（`https://github.com/moritama/web-inspector/blob/feature/v1.8.8/README.md`）でバッジ `version-1.8.8`・F03 の行・WordPress 照合の節から「テーマは…照合しません」が消えてテーマ照合と `style.css` キャッシュ読み取り・版不明の扱いが読める
- [ ] T06: `PRIVACY_POLICY.md`（`https://github.com/moritama/web-inspector/blob/feature/v1.8.8/PRIVACY_POLICY.md`）に足した文（日本語・英語）の承認。足した文:
  - 英語: `- **Version of WordPress themes (v1.8.8 and later)**: When you start an inspection, the Extension reads only the first 8 KB of the theme's `style.css` that the page has already loaded, from the browser cache only, and uses only the version and the parent theme name. It makes no network requests for this, and it does not store or send the file contents.`
  - 日本語: `- **WordPress のテーマの版（v1.8.8以降）**: 調査を実行したとき、ページが読み込み済みのテーマの `style.css` の先頭（8 KB まで）をブラウザのキャッシュからだけ読み、版と親テーマの名前だけを使います。このための通信は行わず、ファイルの内容を保存・送信しません。`
- [ ] 実サイト（`https://<確認対象の WordPress サイト>/`、サイト名は書かない）で、テーマの版と照合の結果を確かめる。1 件は管理画面の版と比べる。Edge でも 1 件確かめる
- [ ] マージの後、GitHub の Actions で `advisory-db-update.yml` を手動実行し、PR の本文にテーマの行が出る
- [ ] 外部の事実に基づく判定の根拠（事実・URL・確認日）:

| タスク | 事実・値 | 一次資料の URL | 確認日 |
| --- | --- | --- | --- |
| T01 | `get_file_data` は先頭 8 KB（`8 * KB_IN_BYTES`）のみを読み、CR を `\n` へ揃え、正規表現 `^(?:[ \t]*<\?(?:php)?)?[ \t/*#@]*<Name>:(.*)$`（大文字小文字無視・最初の 1 つ）でヘッダーを取る | https://developer.wordpress.org/reference/functions/get_file_data/ | 2026-12-31 |
| T01 | `_cleanup_header_comment` は `*/` または `?>` 以降と前後空白を除く（要約での確認）。テーマのヘッダー項目名は `'Version'` と `'Template'`（`WP_Theme::$file_headers`） | https://raw.githubusercontent.com/WordPress/wordpress-develop/trunk/src/wp-includes/functions.php 、 https://raw.githubusercontent.com/WordPress/wordpress-develop/trunk/src/wp-includes/class-wp-theme.php | 2026-12-31 |
| T01 | body の class `wp-theme-` は無条件、`wp-child-theme-` は子テーマ時のみ（6.8 以降、6.7 の `get_body_class()` には無し）。`sanitize_html_class` は小文字化しない | https://raw.githubusercontent.com/WordPress/wordpress-develop/trunk/src/wp-includes/post-template.php 、 https://raw.githubusercontent.com/WordPress/wordpress-develop/6.7/src/wp-includes/post-template.php 、 https://developer.wordpress.org/reference/functions/sanitize_html_class/ | 2026-12-31 |
| T01 | Fetch の cache mode `only-if-cached` はキャッシュ応答のみを使い無ければネットワークエラー（`same-origin` のみ許可）。MDN は 504 を返すと記載（どちらも `!res.ok` で読めない扱い） | https://fetch.spec.whatwg.org/ 、 https://developer.mozilla.org/en-US/docs/Web/API/Request/cache | 2026-12-31 |
| T01 | 拡張機能の `executeScript` から `only-if-cached` 3 指定で max-age・no-cache・`Vary: Accept` 等を読み通信 0 件（no-store・別オリジンは失敗）、および親テーマが有効テーマの版を `?ver=` に使う実態 | 指示書 §3.1・§3.3（人による試験・trunk 公式テーマ確認） | 2026-12-30 |
| T02 | Wordfence Intelligence API v3 production URL（`/api/intelligence/v3/vulnerabilities/production`）・Bearer 認証・`software[]` の `affected_versions`・`patched_versions` 構造（要約での確認。本文取得は空応答） | https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ | 2026-12-31 |
| T02 | `software[].type` の値（`plugin`・`theme`・`core`）、`copyrights`（`defiant`・`mitre`）の構造、2026-12-17 取得フィードでのテーマ件数・重複 slug 20 個（上限 1 MiB 根拠） | 指示書 §7.1（2026-12-17 取得フィードでの人の確認） | 2026-12-30 |
| T04 | Wordfence 記録 URL 接頭辞 `https://www.wordfence.com/threat-intel/vulnerabilities/id/`（版 1.8.6 T04 で確認済み。今回再取得は HTTP 202 空応答）と、同梱 `themes.json` の `astra` 4.0.0 収録（目視・E2E 根拠） | https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ （版 1.8.6 確認済み） | 2026-12-31 |

## 9. 変更ファイル一覧

```
 .github/workflows/advisory-db-update.yml           |    3 +-
 PRIVACY_POLICY.md                                  |    2 +
 README.md                                          |   13 +-
 THIRD_PARTY_NOTICES.md                             |    8 +-
 dashboard.html                                     |    2 +-
 data/advisories/wordpress/plugins.json             |   30 +-
 data/advisories/wordpress/themes.json              | 2255 ++++++++++++++++++++
 docs/CHROME_WEB_STORE_GUIDE.md                     |    7 +
 docs/DETECTION_SPECIFICATION.md                    |   32 +-
 docs/MAINTENANCE_GUIDE.md                          |   11 +
 docs/dev/v1.8.8/WORKLOG.md                         |  260 +++
 docs/dev/v1.8.8/design/T01.md                      |  271 +++
 docs/dev/v1.8.8/design/T02.md                      |  256 +++
 docs/dev/v1.8.8/design/T03.md                      |  260 +++
 docs/dev/v1.8.8/design/T04.md                      |  259 +++
 docs/dev/v1.8.8/design/T05.md                      |  215 ++
 docs/dev/v1.8.8/design/T06.md                      |  330 +++
 package-lock.json                                  |    4 +-
 package.json                                       |    2 +-
 popup.html                                         |    2 +-
 public/manifest.json                               |    2 +-
 scripts/advisories/diff-db.mjs                     |   46 +-
 scripts/advisories/diff-wordpress.mjs              |  119 +-
 scripts/advisories/wordpress-plugins.mjs           |  398 +++-
 scripts/ci/check-data-sources.mjs                  |   75 +-
 scripts/ci/check-db-chunks.mjs                     |   65 +-
 scripts/ci/check-size.mjs                          |   35 +-
 scripts/test-e2e-smoke.mjs                         |  226 +-
 src/background/service-worker.ts                   |  276 ++-
 src/content/content-script.ts                      |    1 +
 src/dashboard/dashboard.ts                         |    2 +-
 src/dashboard/render.ts                            |   35 +-
 src/detection/rules/index.ts                       |    2 +-
 src/detection/wordpress-advisory.ts                |  121 +-
 src/detection/wordpress-data-loader.ts             |   41 +-
 src/detection/wordpress-theme.ts                   |  314 +++
 src/export/csv.ts                                  |   83 +-
 src/export/json.ts                                 |   55 +-
 src/export/markdown.ts                             |  181 +-
 src/popup/popup.ts                                 |    2 +-
 src/popup/render.ts                                |   43 +-
 src/shared/advisory-display.ts                     |    9 +
 src/shared/data-sources.ts                         |    4 +-
 src/shared/types.ts                                |   12 +-
 src/shared/wp-plugin-display.ts                    |  219 +-
 src/storage/history.ts                             |   38 +-
 test-server/server.mjs                             |   70 +
 tests/advisory-pipeline.test.mjs                   |    3 +-
 tests/ci-db-chunks.test.ts                         |    3 +
 tests/display-output-golden.test.ts                |    4 +
 tests/finding-display-improvements.test.ts         |  876 ++++++++
 tests/fixtures/cve-finding-baseline.json           |  125 ++
 .../fixtures/display-outputs/cve-mixed.popup.html  |   21 -
 .../wordpress/plugin-finding-baseline.json         |   45 +
 tests/helpers/theme-style-page.ts                  |  184 ++
 tests/helpers/wp-theme-data.ts                     |  219 ++
 tests/markdown.test.ts                             |    4 +-
 tests/release-docs-wordpress-themes.test.ts        |  539 +++++
 tests/release-docs-wordpress.test.ts               |   28 +-
 tests/test-server-wp-themes-display.test.ts        |  230 ++
 tests/test-server-wp-themes.test.ts                |  425 ++++
 tests/wordpress-data-sources.test.ts               |    3 +
 tests/wordpress-plugins-ci.test.ts                 |    9 +-
 .../wordpress-theme-assessment-inspection.test.ts  |  579 +++++
 tests/wordpress-theme-assessment.test.ts           |  453 ++++
 tests/wordpress-theme-inspection.test.ts           |  407 ++++
 tests/wordpress-theme-resolve.test.ts              |  338 +++
 tests/wordpress-theme-style-header.test.ts         |  184 ++
 tests/wordpress-theme-style-reader.test.ts         |  296 +++
 tests/wordpress-themes-ci.test.ts                  |  584 +++++
 tests/wordpress-themes-data.test.ts                |  898 ++++++++
 tests/wordpress-themes-diff.test.ts                |  345 +++
 tests/wp-theme-display.test.ts                     |  795 +++++++
 tests/wp-theme-finding.test.ts                     |  568 +++++
 tests/wp-theme-history.test.ts                     |  256 +++
 vite.config.ts                                     |   33 +-
 76 files changed, 14658 insertions(+), 492 deletions(-)
```

## 10. 次の版への申し送り

- 夜間に止まったタスクごとの原因と対処（WORKLOG の自動記録と `kit-summary.json` から 1 件ずつ）:
  1. **T03 実装中の停止（`e3bbab1`、`2026-12-31 02:05`）**:
     - **原因**: T03 で引数なし `scripts/ci/check-data-sources.mjs` の実行を「`themes.json` が無ければ失敗」に切り替えた際、既存の `tests/wordpress-data-sources.test.ts` の `makeRepoLayout()` に合成の `data/advisories/wordpress/themes.json` が置かれておらず、同テストの 2 件が失敗した。実装の担当は `tests/` を変更できないため `needsTestChange=true` で停止した。
     - **対処**: 設計メモ `docs/dev/v1.8.8/design/T03.md` に記録のうえ、設計コミット（`e74f3af`）で `tests/wordpress-data-sources.test.ts` の `makeRepoLayout()` に合成 `data/advisories/wordpress/themes.json` を追加し、T03 実装を再開・完了（`7d24428`）した。
  2. **T04 設計後の L1 停止（`253466d`、`2026-12-31 02:31`）**:
     - **原因**: T04 設計メモ `docs/dev/v1.8.8/design/T04.md` 内のコード書式 `[Wordfence の記録](https://…)` 等を `scripts/check-links.mjs` が相対リンクと判定したため、設計で変更していない既存テスト `tests/release-docs-privacy-notices.test.ts`（`npm run test:links`）が失敗し、L1 停止となった。
     - **対処**: 設計とテストの担当が `docs/dev/v1.8.8/design/T04.md` の 3 か所の置き場表記を `https://…` に修正するやり直し（`d4f84c7`）を行い、再開した。
  3. **T04 実装中の停止（`72473a0`、`2026-12-31 08:16`）**:
     - **原因**: `tests/wp-theme-display.test.ts` 553 行目の陰性テスト（「該当の無い状態…には内訳のリンクを出さない」）が JSON 出力に対しても `https://www.wordfence.com/threat-intel/vulnerabilities/id/` を含まないことを検査していたが、レポートの `wpAdvisoryData.notice.recordUrl` に同接頭辞が含まれる仕様と矛盾したため、実装の担当が `needsTestChange=true` で停止した。
     - **対処**: 設計コミット（`9048753`）で `tests/wp-theme-display.test.ts` の同テストにおいて JSON 出力の検査対象から `wpAdvisoryData` を除いて検証するよう修正し、T04 実装を再開・完了（`27815c0`）した。
  （※なお、T06 設計の時点でも次パッチ版の衛生検査で `tests/advisory-pipeline.test.mjs` の合成値が `current-version-literal` に該当したが、停止前のやり直しコミット `bfed6cc` で `99.0.0` に直して解消済み）。
- style.css から版が取れないテーマ（指示書の要点: no-store・別ドメインの配信・style.css を結合したサイト・ブロックテーマでは読めず、版不明になる）に関係して気づいたこと:
  - テーマの `style.css` 読み取りは `cache: 'only-if-cached'`・`mode: 'same-origin'` かつ `/wp-content/themes/<slug>/style.css` パス限定としているため、`Cache-Control: no-store` のサイト、別オリジン（外部 CDN 等）で配信するサイト、CSS 結合プラグインで単一ファイル化されテーマの `style.css` 自体が読み込まれないサイト、また CSS 読み込み構造が異なるブロックテーマ等では読み取れず「版不明」となる（指示書 §7.1 の実サイト確認でも、テーマ検出 5 サイト中 2 サイトが同一オリジンの `style.css` を読み込んでいなかった）。これらは受動的調査の原則（追加通信なし・推測で断定しない）を保つための設計上の境界であり、実サイト検証（§8）での見え方を踏まえて今後も注意文・ドキュメントで誤認を防ぐ運用とする。
- 親テーマの版（指示書の要点: WordPress 6.8 より前で、親テーマの資産だけが見え、style.css も読めないときは、子テーマの版と見分けられない）:
  - body の class `wp-theme-*`・`wp-child-theme-*` は WordPress 6.8 の `get_body_class()` で追加されたものであり、WordPress 6.7 以前では出力されない。そのため 6.8 より前のサイトで、かつ親テーマの資産（`?ver=`）だけが見え `style.css` もキャッシュから読めない場合は、子テーマの版が親テーマの `?ver=` に流用されていても親子を見分けられない。画面の注意文および `docs/DETECTION_SPECIFICATION.md` 6.7 節に制限を記載済みだが、次版以降でも推定版による誤照合を防ぐうえで留意が必要。
- 独自テーマの名前の重なり（指示書の要点: 独自に作ったテーマが、公開されているテーマとたまたま同じ slug だと、別のテーマの記録に当たる。注意文で示す）:
  - 照合キーはテーマのディレクトリ名由来の slug（小文字）のみであるため、独自テーマが Wordfence に収録された公開テーマと偶然同じ slug を持つ場合、別テーマの脆弱性記録に該当する可能性がある。T04 で表示・出力ごとにテーマ用の注意文 `WP_THEME_VERSION_CAUTION` を追加し、すべて Needs Review として扱う設計とした。実サイト確認や利用者フィードバックで衝突事例が多い場合は、注意文や表示の強調を人が検討する。
- 範囲の並べ替え（指示書の要点: 次の週次の更新から、順番だけの変化は「変更あり」にならないはず）の保守:
  - T02（H8）でプラグイン・テーマの両データ生成時に範囲および修正版を昇順へソートするようになり、初回データ生成コミット `77bc79d` で `plugins.json` と `themes.json` の両方がソート済みの状態になった。次の週次更新（`advisory-db-update.yml`）以降では、フィード内の配列順序だけの揺れによって不要な「変更あり」差分が発生しないことを人が確認・保守する（なお既存データ互換のため `--check` にはソート順の検査を入れていない点も把握しておく）。
- 見送った候補（指示書の要点: React の版、CVSS v4 の点数、国内 CMS / EC の照合。人が次の版で判断する）:
  - React の版の取得、CVSS v4 ベクターからの点数扱い、国内 CMS / EC（EC-CUBE・Movable Type・baserCMS・a-blog cms・カラーミーショップ・MakeShop・futureshop・BASE・STORES）の脆弱性照合は v1.8.8 では実施せず見送っている。これらを次版以降で取り上げるかどうかは、エージェントの作業ではなく人が次の版で判断する。
- 作業中に気づいた改善点・リスク（夜間キットの改善点も含む）:
  - **テストレビュー指摘 0 件時の `consideredPoints` 保存（夜間キット）**: T03 はテストレビュー指摘 0 件でロック工程が省略されたが、`.agy-out/review.json` が後続タスクで上書きされるため、完了報告書作成時に T03 の `consideredPoints` 原文をリポジトリ内から参照できなかった。`kit-summary.json` やタスク別ファイル（`review-Txx.json` 等）にタスク単位で残ると転記の確実性が上がる。
  - **設計メモ内の外部参照とリンク検査の干渉（夜間キット）**: T04 設計時に設計メモ内のコード書式を `scripts/check-links.mjs` が相対リンクと誤認して L1 停止が発生した（`253466d`）。設計メモに URL 記法例を書く際は `https://…` を直接書く運用を徹底すると無駄な停止を防げる。
  - **DB 変更を伴わない場合の旧レポート差分（`src/storage/diff.ts`）**: T05 で `SEC-CVE-` 指摘名を短縮したため、v1.8.8 以前の履歴レポートとの差分比較で名前不一致により 4 件以上の指摘が「新規」「解消」として 1 回出力される制限がある（必要に応じ次版で `diff.ts` の照合キーを `findingId` 基準へ見直すかを人が判断する）。
