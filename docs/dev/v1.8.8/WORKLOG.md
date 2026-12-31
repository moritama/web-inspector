# v1.8.8 作業記録

各工程の終わりに、次の形式で追記してください。完了報告書の材料になります。このファイルはコミットされるので、作業者のユーザー名・ローカルパス・ツールの製品名は書かないでください（担当は「設計とテストの担当」「実装の担当」と書く）。

```
## T00 設計  (YYYY-MM-DD HH:MM)
- 変更ファイル: <path>, <path>
- 判断したこと: <指示書に書かれていなかったことをどう決めたか>
- 外部の事実: <事実 — 一次資料の URL（確認日）。無ければ「なし」>
- 未解決: <あれば>

## T00 実装  (YYYY-MM-DD HH:MM)
- 変更ファイル: <path>, <path>
- 判断したこと: <…>
- 未解決: <あれば>
```

---

## T01 設計  (2026-12-31 00:45)
- 変更ファイル: docs/dev/v1.8.8/design/T01.md, tests/wordpress-theme-style-header.test.ts, tests/wordpress-theme-resolve.test.ts, tests/wordpress-theme-style-reader.test.ts, tests/wordpress-theme-inspection.test.ts, tests/test-server-wp-themes.test.ts, tests/helpers/theme-style-page.ts
- 判断したこと:
  - 規則 4c の「全部」は、style.css の版の無いテーマだけ。推定だけのテーマの版が、ほかのテーマの style.css の版と同じなら、推定だけのほうを版不明にする（断定しない側）
  - `wp-theme-*` か `wp-child-theme-*` の class が 2 種類以上あれば、class から親子を決めない。`wp-theme-*` だけ（子テーマでないサイトにも付く）では決めない・足さない
  - style.css の読み取りで同じ slug の版が食い違えば、style.css の版を使わない
  - テーマが 0 件なら class があっても足さない（テーマの検出を広げない）
  - 200〜299 でない応答（MDN の 504 など）は読めなかったものとする
  - 本物の読み取り `fetchThemeStyleHeaders` は `service-worker.ts` から export し、ページの関数は URL と同じ順の「先頭の文字列か null」の配列だけを返す。解釈は service worker の側
  - test-server は親 `astra`（style.css 4.0.0）・子 `wpi-child-theme`（1.2.0、Template astra）。`?ver=` は両方とも子の版。E2E 用に style.css への通信の回数を返す `/__wp-themes/style-requests` を足す
  - 表示の文言は変えない（T04）
- 外部の事実:
  - get_file_data（8 KB・CR の置き換え・行の正規表現・最初の 1 つ）— https://developer.wordpress.org/reference/functions/get_file_data/ （2026-12-31）
  - _cleanup_header_comment — https://raw.githubusercontent.com/WordPress/wordpress-develop/trunk/src/wp-includes/functions.php （2026-12-31、要約での確認）
  - テーマのヘッダーの項目名 Version・Template — https://raw.githubusercontent.com/WordPress/wordpress-develop/trunk/src/wp-includes/class-wp-theme.php （2026-12-31）
  - body の class（`wp-theme-` は無条件、`wp-child-theme-` は子テーマのときだけ。6.7 には無い）— https://raw.githubusercontent.com/WordPress/wordpress-develop/trunk/src/wp-includes/post-template.php （2026-12-31）
  - sanitize_html_class（小文字にしない）— https://developer.wordpress.org/reference/functions/sanitize_html_class/ （2026-12-31）
  - only-if-cached（無ければネットワークエラー、same-origin のときだけ）— https://fetch.spec.whatwg.org/ （2026-12-31）。MDN は 504 と書く — https://developer.mozilla.org/en-US/docs/Web/API/Request/cache （2026-12-31）
- 確かめたこと: 新しいテストは実装の前に、モジュールと関数が無いことで失敗する（陰性のケースの一部は今でも通る）。作業用の参照の実装（コミットしない）では新しいテストが全件通り、既存の WordPress 関係のテストも通った。`tests/test-hygiene.test.ts` は通る
- 未解決: `_cleanup_header_comment` の本文は要約での確認（逐語では未確認）。値は get_file_data の参照ページの説明と合う
- テストレビューへの対応（工程 3）: 採用 2 件・却下 0 件
  - C58 の静的検査を、コードの形 `cache: 'only-if-cached'` のあるファイルのうち 1 つ以上に指定がそろっていればよい形にした（コメントだけのファイル・読み取りを別のファイルに分ける構成を落とさない）
  - 偽のページの文脈に `performance` を足した（`performance.now()` で時間を測る実装も動く）

## T01 実装  (2026-12-31 00:58)
- 変更ファイル: src/shared/types.ts, src/detection/wordpress-theme.ts, src/background/service-worker.ts, src/content/content-script.ts, test-server/server.mjs, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - `src/detection/wordpress-theme.ts` を新設し、`parseThemeStyleHeader`・`resolveWordPressThemes`・対象 URL 選択 (`selectThemeStyleUrls`)・スラッグ抽出 (`extractThemeSlugFromStyleUrl`) を実装した。`resolveWordPressThemes` では規則 4 の判定を書き換え前のスナップショット値で行い、規則 4 適用時は `version`・`versionCandidates`・`versionSource` のプロパティを削除して未設定にそろえた
  - `fetchThemeStyleHeaders` を `src/background/service-worker.ts` に実装して export し、`chrome.scripting.executeScript`（ISOLATED world）内で完結する関数から `cache: 'only-if-cached'`・`mode: 'same-origin'`・`credentials: 'same-origin'`・`accept: text/css,*/*;q=0.1` の 1 回限りの fetch を行い、ストリームで先頭 8,192 バイトまで読み取って残りをキャンセルするようにした。1 URL あたり 1 秒・全体 2 秒のタイムアウトを `AbortController` で管理し、本文の生文字列はヘッダー解析後すぐに破棄して保持・出力しない
  - `executeInspection` では WordPress の `wpThemes` が 1 件以上ある場合に対象 URL を選んで読み取り、`fetchThemeStyleHeaders` を渡さない場合や対象 URL が無い場合でも `resolveWordPressThemes` を通して規則 2〜5 が効くようにした
  - `test-server/server.mjs` に `/wp-themes`・`/wp-themes-nostore`・両ページの style.css エンドポイント・リクエスト数記録 `/__wp-themes/style-requests` を追加し、`scripts/test-e2e-smoke.mjs` に調査前後で通信数が増えないことの検証（検証 16）を追加した
  - 実行確認: `./node_modules/.bin/tsc --noEmit` がエラー 0 で通過した（Vitest 全件実行と E2E はスクリプト・人が実行）
- 外部の事実: 設計メモ（`docs/dev/v1.8.8/design/T01.md`）の「外部の事実」の表にある値のみを使用（`get_file_data`・`WP_Theme`・`get_body_class`・Fetch 仕様の `only-if-cached` — いずれも 2026-12-31 確認）
- 未解決: なし

## T02 設計  (2026-12-31 01:08)
- 変更ファイル: docs/dev/v1.8.8/design/T02.md, tests/wordpress-themes-data.test.ts, tests/wordpress-themes-diff.test.ts, tests/wordpress-themes-ci.test.ts, tests/helpers/wp-theme-data.ts
- 判断したこと:
  - テーマの生成・検証の export は `buildWordPressThemeData`・`checkWordPressThemeDataText`（指示書の固定の名前）。CLI は `--themes-output` を足し、`--output` だけのときはテーマを読み書きしない。既定（出力先の指定なし）は plugins.json と themes.json の両方
  - 片方の生成・検証・80% の判定に失敗したら、両方とも書かない（終了コードは前回の plugins.json の有無で 2 か 1。themes.json の有無では変えない）
  - H8 の並べ方: `*` が最初、数字の続きは数として、それ以外は文字コードで比べ、同じなら文字列全体で比べる。範囲は from → to → 範囲の JSON の順。総合チェック C59 の期待（`["*","2.0","10.0"]`・`["2.0","2.11","10.3"]`）と一致
  - `--check` には範囲・修正版の並び順の検査を入れない（T02 の時点の plugins.json は並べ替える前のため）。themes.json が無ければ警告で合格（T02）
  - 差分は `diffWordPressThemeData`・`renderWordPressThemeDiffMarkdown` と、diff-db の `--wp-theme-base`・`--wp-theme-head`。前の themes.json が無いときはプラグインと同じく minor。テーマの指定だけのときはプラグインの差を計算しない
  - check-size はテーマ用 1 MiB（80% で警告）で、dist から除く。check-db-chunks・check-data-sources・ビルドは themes.json（dist の写し）が無ければ T02 では飛ばす（ビルドは警告）
  - `classify-release.mjs` は変えない（`data/advisories/**` は DB だけとすでに扱う。テストで確認）
  - 既定の出力先のテストは、`scripts/advisories/` を一時フォルダに写して実行する（リポジトリの data/ に触れない）
- 外部の事実:
  - Wordfence Intelligence API v3（production の URL・Bearer 認証・`software[]` の `affected_versions`・`patched_versions` の形）— https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ （2026-12-31、検索結果の要約で確認。本文の取得は空の応答）
  - `type` の値 `theme` と copyrights の形は、指示書 §7.1 の人の確認（2026-12-30）に従う
- 確かめたこと: 新しい 3 つのテストは実装の前に 111 件中 90 件が機能の無いことで失敗し、21 件（今の動きを変えない陰性・前提）が通る。`npx tsc --noEmit` はエラー 0。`tests/test-hygiene.test.ts` と既存の WordPress・CI の関係のテスト（6 ファイル 223 件）は通る。既存テストの期待値は変えていない
- 未解決: v3 の文書で `type: "theme"` の文字列は確認できていない（文書の例は plugin だけ）。人の確認（§7.1）を根拠にした
- テストレビューへの対応: 採用 5 件・却下 0 件（詳細は設計メモ「テストレビューへの対応」）
  - 片方の失敗のテストで、失敗させる実行に前回と違う取得日時を渡す（成功側を先に書き換える実装を検知する）
  - 既存テストの期待値を 1 件変えた: `tests/wordpress-plugins-ci.test.ts`「ビルドの出力の大きさの判定で、WordPress 用のファイルが dist から除かれ、別に判定されること」で、`dist/data/wordpress-themes.json` があればその大きさも dist から引く（データのコミットの後に themes.json が写されて落ちるのを防ぐ。T02 の時点では引く量は 0）
  - ci.yml の権限のテストを、permissions の全スコープを見る形にした
  - advisory-db-update.yml の diff-db の引数のテストを、バックスラッシュの折り返しをつないだ論理行で見る形にした（1 行に収める決まりは仕様に無い）
  - テーマのデータが無いときのビルドで、警告が 1 件以上出ることを確かめるようにした
  - 確かめたこと: `npx tsc --noEmit` はエラー 0。テーマの 3 ファイルの失敗は 91 件（機能が無いことによる）。`tests/wordpress-plugins-ci.test.ts` と `tests/test-hygiene.test.ts` はすべて合格

## T02 実装  (2026-12-31 01:28)
- 変更ファイル: scripts/advisories/wordpress-plugins.mjs, scripts/advisories/diff-wordpress.mjs, scripts/advisories/diff-db.mjs, scripts/ci/check-size.mjs, scripts/ci/check-db-chunks.mjs, scripts/ci/check-data-sources.mjs, vite.config.ts, .github/workflows/advisory-db-update.yml, src/shared/data-sources.ts, THIRD_PARTY_NOTICES.md
- 判断したこと:
  - `scripts/advisories/wordpress-plugins.mjs` でプラグインとテーマの生成・検証・直列化を共通化し、`buildWordPressThemeData`・`checkWordPressThemeDataText`・`serializeWordPressThemeData`・`DEFAULT_THEMES_OUTPUT` を追加した。H8 の並べ替え（`*` 先頭、数値部分の数としての比較、範囲は `from` → `to` → `JSON.stringify` の昇順）は生成時に重複排除後へ適用し、`--check` では既存 `plugins.json` 互換のため範囲・修正版の並び順検査を行わない設計とした
  - `--themes-output` を追加し、`--output` のみ指定時はテーマを読み書きしない。両方扱う場合は生成・検証・80% チェックを両方完了してから一時ファイル経由で原子的に書き込み、失敗時は両ファイルを一切変更せずロールバック・一時ファイル削除を行う。失敗時の終了コードはプラグインの前回ファイル有無のみで判定する（2 または 1）
  - `scripts/advisories/diff-wordpress.mjs` に `diffWordPressThemeData`・`renderWordPressThemeDiffMarkdown` を追加し、`diff-db.mjs` に `--wp-theme-base`・`--wp-theme-head` を追加（`--json` に `wordpressThemes` を出力。テーマ指定のみ時はプラグイン差分を計算しない）
  - `scripts/ci/check-size.mjs` に `wordpressThemes`（上限 1 MiB、80% 警告）を追加して `dist` から除外、`scripts/ci/check-db-chunks.mjs` で `themes` 由来の印抽出と混入検知を追加、`scripts/ci/check-data-sources.mjs` に `wordpressThemesData` および `--wordpress-themes-data` 照合を追加。T02 時点の未存在時はそれぞれスキップ・警告で継続するよう分岐を明示した
  - `vite.config.ts` に `WORDPRESS_THEMES_DATA`（既定 `data/advisories/wordpress/themes.json`）から `dist/data/wordpress-themes.json` を出力するプラグインを追加し、未存在時は `this.warn` で継続するようにした
  - `.github/workflows/advisory-db-update.yml` の差分ステップで `origin/main` の `themes.json` を取得して `diff-db.mjs` へ渡すようにした。`src/shared/data-sources.ts` と `THIRD_PARTY_NOTICES.md` の Wordfence 項目にテーマの記述を追加した
  - 実行確認: `./node_modules/.bin/tsc --noEmit` がエラー 0 で通過した（Vitest 全件実行および実データ生成はスクリプト側で実行）
- 外部の事実: 設計メモ（`docs/dev/v1.8.8/design/T02.md`）の「外部の事実」の表にある値のみを使用（Wordfence Intelligence API v3 — 2026-12-31 確認、および 2026-12-30 の人の確認による `type: "theme"` と `copyrights` の形）
- 未解決: なし

## T03 設計  (2026-12-31 01:56)
- 変更ファイル: docs/dev/v1.8.8/design/T03.md, tests/wordpress-theme-assessment.test.ts（新）, tests/wordpress-theme-assessment-inspection.test.ts（新）, tests/wordpress-themes-data.test.ts, tests/wordpress-themes-ci.test.ts, tests/wordpress-plugins-ci.test.ts, tests/ci-db-chunks.test.ts
- 判断したこと:
  - 照合は `assessWordPressThemes(themes, data)`（指示書の固定の名前）。中身は `assessWordPressPlugins` と共通にし、同じ記録をプラグインのデータに置いたときと結果が一致することで「決まりはプラグインと同じ」を確かめる。`data` は `themes` を持つ形だけを受け、`plugins.json` の形は unavailable
  - 読み込みは `InspectionDependencies.loadWordPressThemeData?: () => Promise<unknown>`（固定）と `createWordPressThemeDataLoader`（`data/wordpress-themes.json`）。WordPress でテーマが 1 つ以上のときだけ 1 回読む（プラグインが 0 でも読む）
  - 照合は `resolveWordPressThemes` の後（§5.1 の順番）。規則 4 の 3 通りで版不明になった親が古い版の記録に当たらないことを、関数の組み合わせと executeInspection の両方で確かめる
  - `wpAdvisoryData` は、プラグインのデータが読めればその値（今のまま）、読めなければテーマの値、両方読めなければ付けない（プラグインの結果を変えないため）
  - §4「T03 で失敗にする」に従い、`--check`・check-db-chunks・check-data-sources・ビルドを「themes.json が無ければ失敗」に切り替える。check-size は、プラグインと同じく有無を見ない（有無は check-db-chunks とビルドが見る）ので変えない
  - 指摘 `SEC-WP-THEME-CVE`・表示・書き出し・履歴の縮小は T04。T03 ではテーマの該当を `SEC-WP-PLUGIN-CVE` に数えないことだけを確かめる
- 期待値を変えた既存テスト（理由は設計メモ「期待値を変えた既存テスト」）:
  - `tests/wordpress-themes-data.test.ts` の 2 件（themes.json が無いときの `--check` を 0 → 1）
  - `tests/wordpress-themes-ci.test.ts` の 3 件（check-db-chunks・check-data-sources・ビルドを「無ければ失敗」に。check-db-chunks の CLI の 1 件を足した）と冒頭のコメント
  - `tests/wordpress-plugins-ci.test.ts`・`tests/ci-db-chunks.test.ts` の合格する形の偽の dist に、合成のテーマのデータを足した（各ケースの期待値は変えていない）
- 外部の事実: 新しく頼るものは無い（データの形は T02 と指示書 §4、同じ slug が 20 個あることは指示書 §7.1 の人の確認 2026-12-30）
- 確かめたこと: 新しい 2 ファイルは実装の前に 77 件中 68 件が機能の無いことで失敗し、9 件（読まない条件・本体に足さないなどの陰性・前提）が通る。`vi.mock` で参照の実装を差し込んだ一時のテスト（確認の後に消した）で、静的な確認の 3 件のほかの 74 件が通ることを確かめた。既存を変えた 4 ファイルと既存の WordPress の照合・テーマのテスト・`tests/test-hygiene.test.ts`（9 ファイル 329 件）では、失敗は切り替えの 6 件だけ。`npx tsc --noEmit` はエラー 0
- 未解決: T03 の後・T04 の前は、JSON の書き出しと履歴にテーマの `assessment` がそのまま入る（表示用の項目なし・縮小なし）。T04 で直す（設計メモ「同じ値を出す画面の場所」）

## T03 停止（夜間スクリプトによる自動記録）  (2026-12-31 02:05)
- 理由: 実装の担当が、テストの期待値の変更が必要と判断した: tests/wordpress-data-sources.test.ts の makeRepoLayout() が data/advisories/wordpress/themes.json を配置しておらず、引数なし check-data-sources.mjs 実行で 2 件失敗します。一方、T03 の tests/wordpress-themes-ci.test.ts は同一条件（引数なし・themes.json なし）で終了コード非 0 を期待しているため、実装だけで両方のテストを満たすことは不可能です。tests/wordpress-data-sources.test.ts の makeRepoLayout() に合成の data/advisories/wordpress/themes.json を追加する必要があります。
- 変更の退避先: git stash の「v1.8.8 T03 stop 20261231-014730」（記録時点で stash@{0}。番号はずれるので git stash list で名前を確認）。夜間ログのフォルダにパッチもある
- 人間に判断してほしいこと: 設計メモとテストを読み、期待値を変えるべきか判断する。変えるなら人がテストを直してコミットし、RETRY_STOPPED=1 で再実行

## T03 実装  (2026-12-31 02:14)
- 担当: 実装の担当
- 変更ファイル:
  - `src/detection/wordpress-advisory.ts`: `WordPressThemeData`・`isWordPressThemeData`・`assessWordPressThemes` を追加し、単体照合ロジックを共通化（`assessWordPressPlugins` の出力と既存仕様は維持）
  - `src/detection/wordpress-data-loader.ts`: `WORDPRESS_THEME_DATA_PATH`（`data/wordpress-themes.json`）と `createWordPressThemeDataLoader` を追加し、同梱 JSON ローダーを共通化
  - `src/shared/types.ts`: `WpExtensionInfo.assessment` のコメントにテーマ照合を追記
  - `src/background/service-worker.ts`: `InspectionDependencies.loadWordPressThemeData` を追加し、`executeInspection` で `resolveWordPressThemes` の後にテーマを照合・`wpAdvisoryData` を補完（プラグイン側データがある場合はプラグイン優先）、`runInspection` で同梱テーマデータローダーを注入
  - `scripts/advisories/wordpress-plugins.mjs`: `--check` 時に `themes.json` が無ければ終了コード 1 で失敗するよう切り替え
  - `scripts/ci/check-db-chunks.mjs`: `dist/data/wordpress-themes.json` が無ければ不合格とするよう切り替え
  - `scripts/ci/check-data-sources.mjs`: 引数なし実行時も `themes.json` が無ければ失敗するよう切り替え
  - `vite.config.ts`: `wordpressThemesDataPlugin` で元のテーマデータが無ければビルドエラーにするよう切り替え
- 判断したこと:
  - `wpAdvisoryData` は設計メモ T03 の方針に従い、プラグインのデータが読めた場合はプラグインの値を維持し、プラグインのデータが無い（プラグイン 0 件または読み込み失敗・無効形式）場合のみテーマのデータの `{ fetchedAt, notice }` を設定した
  - 既存の `assessWordPressPlugins` と `createWordPressPluginDataLoader` の引数・戻り値・挙動を変えないため、内部ヘルパー（`assessSingleExtension` / `hasValidWordPressAdvisoryHeader` / `cloneExtensionWithAssessment` / `markAllUnavailable` / `createBundledJsonLoader`）のみを抽出した
  - サンドボックス制約により `npx tsc --noEmit` は終了コード 255 で実行不可、全テスト（`npm test`）およびビルドは夜間スクリプト実行となるため、差分の静的な目視確認を実施した
- 外部の事実: 新しく頼る外部の事実は無し（設計メモ `docs/dev/v1.8.8/design/T03.md` のとおり、T02 のデータ形式・v1.8.6 の照合規則およびローダー仕様に基づく）
- 未解決: サンドボックス内での型検査・Vitest 実行は未実施（後続スクリプトの実行待ち）。表示・指摘 `SEC-WP-THEME-CVE`・書き出し・履歴縮小は T04 で対応

## T04 設計  (2026-12-31 02:30)
- 変更ファイル: docs/dev/v1.8.8/design/T04.md（新）, tests/wp-theme-display.test.ts（新）, tests/wp-theme-finding.test.ts（新）, tests/wp-theme-history.test.ts（新）, tests/test-server-wp-themes-display.test.ts（新）, tests/fixtures/wordpress/plugin-finding-baseline.json（新）
- 判断したこと:
  - テーマの状態ごとの文は新しい共有の関数 `formatWpThemeAssessmentSummary`（`src/shared/wp-plugin-display.ts`）で作り、5 つの出力で同じ文を使う。プラグインの文の「プラグイン」を「テーマ」にし、style.css の版は「style.css の版 x」、それ以外は今までどおり「推定した版 x」。テーマ用の注意文 `WP_THEME_VERSION_CAUTION` は §5.2 の趣旨の文をそのまま定数にした
  - 子テーマには「（親テーマ: p）」をポップアップ・ダッシュボード・Markdown に出し、CSV は「親テーマ」の列、JSON は `parentTheme` をそのまま残す。照合の結果が無くても、一覧で style.css の版と親テーマを出す（T01 で T04 に回した表示）
  - 著作権表示はプラグインとテーマを合わせて WordPress の節で 1 回。CSV には v1.8.6 の設計どおり入れない（テストは「1 回以下」だけ）
  - 指摘 `SEC-WP-THEME-CVE` はプラグインの指摘と同じ作り（observed の並び・最大 5 つ・findingId の式）で、指摘の一覧ではプラグインの指摘のすぐ後。プラグインの指摘のコードは変えない
  - 「プラグインだけのサイトで `SEC-WP-PLUGIN-CVE` の文面と findingId が 1.8.7 と同じ」を確かめるため、T04 の設計の時点（テーマの指摘を足す前）の実装で 2 通りの指摘を `tests/fixtures/wordpress/plugin-finding-baseline.json` に記録し、テストで一字一句比べる（記録に使った一時のテストファイルは記録の後に消した）
  - 履歴の縮小はプラグインと同じ（段階 1 で 3 件、最後の段階で 0 件）。合成の大きいレポートの大きさは式で決めず、テストの中で前提を測る
  - test-server は変えない（T01 の `/wp-themes` に親 `astra`（style.css の版 4.0.0）がある）。目視の土台として、test-server のハンドラーと合成のデータで表示を確かめるテストを足し、E2E に足すケースの仕様を設計メモに書いた
- 期待値を変えた既存テスト: なし（影響を探した 9 ファイル 333 件が変えずに通ることを確かめた。設計メモ「期待値を変えた既存テスト」）
- 外部の事実: 新しく頼るものは無い。Wordfence の記録の URL の接頭辞は今のコードの定数（版 1.8.6 で確認済み。2026-12-31 に文書を読もうとしたが空の応答で再確認できず）。著作権表示の形は指示書 §7.1 と T02。同梱の `themes.json` に `astra` 4.0.0 に当たる記録があることは、目視の期待の根拠としてリポジトリの中のデータで確かめた（テストは頼らない）
- 確かめたこと: 新しい 4 ファイル 225 件のうち 139 件が機能の無いことで失敗し、86 件（陰性・前提・保存済みの履歴・今も満たすエスケープなど）が通る。`tests/test-hygiene.test.ts` は通る。`npx tsc --noEmit` はエラー 0
- 未解決: 幅 450px のはみ出しの実測は E2E（人が実行）。`docs/DETECTION_SPECIFICATION.md` の `SEC-WP-THEME-CVE` の説明は T06
- テストレビューへの対応（2026-12-31）: 採用 2 件・却下 0 件
  - 採用: `tests/wp-theme-history.test.ts` の合成の大きいレポートを 400 個から 300 個にした（400 個では内訳を 3 件に切っても 575,907 バイトで 524,288 バイトを超え、前提の行が実装にかかわらず落ちていた）
  - 採用: `tests/wp-theme-finding.test.ts` に、`SEC-WP-THEME-CVE` の observed のテーマの並び（名前の小文字の昇順。逆順の読み込み・7 つの逆順・大文字を含む名前）のテストを 3 件足した
  - 確かめたこと: 4 ファイル 228 件のうち 142 件が機能の無いことで失敗し、86 件が通る（足した 3 件の前提の行は通る）。`npx tsc --noEmit` はエラー 0。期待値を変えた既存テスト: なし

## T04 設計（やり直し 1）  (2026-12-31 02:31)
- 原因: 設計メモの中のコードの書式の `[Wordfence の記録](https://…)` と `](https://…)` を、リンク検査（`scripts/check-links.mjs`）が相対リンク `URL` とみなし、`tests/release-docs-privacy-notices.test.ts` のリンク検査のテストが落ちた。リンク検査はコードの書式の中も見る
- 直したこと: 設計メモの 3 か所の置き場の文字を `https://…` に変えた（リンク検査は `https:` で始まる先を調べない）。設計の中身とテストは変えていない
- 確かめたこと: `npx vitest run tests/release-docs-privacy-notices.test.ts` は 31 件すべて通る。`tests/test-hygiene.test.ts` も通る。ほかの失敗は T04 の新しいテスト（機能がまだ無いため。expectRed どおり）だけ
- 期待値を変えた既存テスト: なし

## T04 停止（夜間スクリプトによる自動記録）  (2026-12-31 02:31)
- 理由: 設計の後に、設計で変えていない既存のテストが落ちる（L1）: 設計で変えていない既存のテストが落ちている: tests/release-docs-privacy-notices.test.ts — tests/release-docs-privacy-notices.test.ts > T05: リンク検査 > scripts/check-links.mjs（npm run test:links）が成功すること — AssertionError: [check-links] ドキュメント内の相対リンクを検証中... tests/test-server-wp-themes-display.test.ts > T04 test-server /wp-themes: 要確認の内訳と「親テーマ」 > ポップアップの詳細・ダッシュボード・Markdown に、要確認 1 件（style.css の版と照合）と記録へのリンクが出る — AssertionError: ポップアップの詳細: expected '基本情報確信度スコア:100(HIGH)代表バージョン:6.8.1[取得元…' to match /要確認1件（style\.cssの版[0-9.]+と照合）/ tests/test-server-wp-themes-display.test.ts > T04 test-server /wp-themes: 要確認の内訳と「親テーマ」 > ポップアップの詳細・ダッシュボード・Markdown に、子テーマの「（親テーマ: astra）」と、テーマの収録なしの文が出る — AssertionError: ポップアップの詳細: expected '基本情報確信度スコア:100(HIGH)代表バージョン:6.8.1[取得元…' to contain '（親テーマ:astra）' tests/test-server-wp-themes-display.test.ts > T04 test-server /wp-themes: 要確認の内訳と「親テーマ」 > SEC-WP-THEME-CVE が 1 件（low）、SEC-WP-PLUGIN-CVE は無い — AssertionError: expected +0 to be 1 // Object.is equality tests/wp-theme-display.test.ts > 共有の表示の関数: formatWpThemeAssessmentSummary（§5.2。プラグインと同じ形で「テーマ」） > needs-review（推定した版） の文面 
- 変更の退避先: git stash の「v1.8.8 T04 stop 20261231-021126」（記録時点で stash@{0}。番号はずれるので git stash list で名前を確認）。夜間ログのフォルダにパッチもある
- 人間に判断してほしいこと: 退避した変更の設計メモとテストを読み、壊れる既存テストの扱い（期待値を変えるか、設計を変えるか）を決める。人がテストを直して Phase: design でコミットし、RETRY_STOPPED=1 で再実行

## T04 停止（夜間スクリプトによる自動記録）  (2026-12-31 08:16)
- 理由: 実装の担当が、テストの期待値の変更が必要と判断した: tests/wp-theme-display.test.ts 553行目の「該当の無い状態…には内訳のリンクを出さない（陰性）」が OUTPUT_NAMES（json を含む）に対して not.toContain(RECORD_URL_PREFIX) を検証していますが、reportWith() が付与する wpAdvisoryData.notice.recordUrl が https://www.wordfence.com/threat-intel/vulnerabilities/id/{id} であるため JSON 出力に必ず含まれます。設計メモ（src/export/json.ts）および tests/wp-plugin-display.test.ts（wpAdvisoryData をそのまま残し、同陰性テストでは popup/dashboard/markdown/csv のみ検証）と矛盾するため、json.ts で recordUrl を削らず needsTestChange=true としました。
- 変更の退避先: git stash の「v1.8.8 T04 stop 20261231-080318」（記録時点で stash@{0}。番号はずれるので git stash list で名前を確認）。夜間ログのフォルダにパッチもある
- 人間に判断してほしいこと: 設計メモとテストを読み、期待値を変えるべきか判断する。変えるなら人がテストを直してコミットし、RETRY_STOPPED=1 で再実行

## T04 実装  (2026-12-31 08:25)
- 担当: 実装の担当
- 変更ファイル: src/shared/wp-plugin-display.ts, src/popup/render.ts, src/dashboard/render.ts, src/export/markdown.ts, src/export/csv.ts, src/export/json.ts, src/storage/history.ts, src/background/service-worker.ts, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - `src/shared/wp-plugin-display.ts` に `WP_THEME_VERSION_CAUTION`・`formatWpThemeAssessmentSummary`・`formatWpExtensionHtml`・`renderWpThemeAssessmentHtml`・`renderWpAdvisoryNoticeHtml`・`shouldShowWpExtensionMatches` を追加し、プラグインとテーマのサマリー文・HTML ブロック生成を共通化した。著作権表示（Defiant / MITRE）は `renderWpPluginAssessmentHtml` から `renderWpAdvisoryNoticeHtml` に分離してプラグインとテーマを合わせて 1 回だけ出力するようにした（保存済み履歴では空文字を返し互換性を維持）
  - `src/popup/render.ts` と `src/dashboard/render.ts` で共有の `formatWpExtensionHtml` を使うように統一し、`versionSource === 'style-css'` の `style.css の版 x` 表記・`parentTheme` の `（親テーマ: p）` 表記・テーマの照合結果と著作権表示を追加した
  - `src/popup/render.ts` と `src/dashboard/render.ts` で `${renderWpAdvisoryNoticeHtml(...)}` の前の改行・インデントが空文字時にも余分な空白として出力されないよう直前の `${ ... : '' }` の直後に繋げ、保存済みレポートの全体比較（`tests/display-output-golden.test.ts`）への影響を防いだ
  - `src/export/markdown.ts` の `formatWpExtensionMarkdown` と `formatTechEvidenceSection` を更新し、テーマの `style.css の版`・`（親テーマ: p）`・`テーマの照合（要確認）` 節・注意文・Wordfence 記録リンクを追加し、著作権表示をプラグインとテーマの節の後に 1 回だけ出すようにした
  - `src/export/csv.ts` にテーマ照合の節（列: `テーマ, 親テーマ, 版, 版の出どころ, 照合の状態, 収録件数, 該当件数, 内訳, 記録へのリンク`）を追加し、照合結果を持つテーマが無いレポートでは従来と行数が変わらないようにした
  - `src/export/json.ts` で `wpThemes` にも `assessment.statusLabel` と `matched[].url` を補完し、照合結果を持たない要素はそのまま維持した
  - `src/storage/history.ts` の `enforceReportStorageLimits` で内訳の段階縮小（3 件 → 0 件）を `wpThemes` にも適用し、総数・状態・収録件数・`versionSource`・`parentTheme`・`wpAdvisoryData` を保持した
  - `src/background/service-worker.ts` に `SEC-WP-THEME-CVE`（`library-security` / `warning` / `low`）を `SEC-WP-PLUGIN-CVE` の直後に追加し、既存の `SEC-WP-PLUGIN-CVE` 生成コードは変更しなかった
  - `scripts/test-e2e-smoke.mjs` に検証 17（`/wp-themes` の 450px ポップアップ表示・記録リンク・横はみ出し無し・`SEC-WP-THEME-CVE` 1 件 low・`SEC-WP-PLUGIN-CVE` 無し）を追加した
  - `tests/wp-theme-display.test.ts` の陰性のテスト（該当の無い状態にはリンクなし）は、`[T04][design]` コミットで `wpAdvisoryData` を除く形に修正済みであることを確認し、`src/export/json.ts` は変更しなかった
  - 実行確認: `./node_modules/.bin/tsc --noEmit` および `node --check scripts/test-e2e-smoke.mjs` がエラー 0 で通過した（Vitest 全件実行および E2E はスクリプト・人が実行）
- 外部の事実: 設計メモ（`docs/dev/v1.8.8/design/T04.md`）の「外部の事実」の表にある値のみを使用（Wordfence の記録 URL プレフィックス `https://www.wordfence.com/threat-intel/vulnerabilities/id/` — 版 1.8.6 T04 で https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ にて確認済み、著作権表示の形 — 指示書 §7.1 および T02 2026-12-30 確認、同梱 `themes.json` の `astra` 4.0.0 収録 — 2026-12-31 確認）
- 未解決: ビルド・E2E の実機確認は人の実行待ち

## T05 設計  (2026-12-31 08:36)
- 担当: 設計とテストの担当
- 変更ファイル: `docs/dev/v1.8.8/design/T05.md`（新）、`tests/finding-display-improvements.test.ts`（新）、`tests/fixtures/cve-finding-baseline.json`（新。T05 の設計の時点の実装で記録した `SEC-CVE-` の指摘 8 件）、`tests/fixtures/display-outputs/cve-mixed.popup.html`（保存済みの出力を変えた）、`tests/display-output-golden.test.ts`（冒頭の変更の記録だけ）、`tests/markdown.test.ts`（E3 の期待値を変えた）
- 判断したこと:
  - 指摘名は、かっこの中の ID が 1〜3 件なら今と同じ、4 件以上なら「(ID1, ID2, ID3 ほか n 件)」。かっこと区切りは今の半角のまま（指示書の「かっこと区切りは今の書き方」）。並べ替えない（今の照合の順の先頭 3 件）
  - 名前のほか（findingId・observed・description・recommendation など）は、設計の時点の実装で記録した値と `toEqual` で比べる（記録は合成のページ `https://findings.example.test/` と合成の DB）
  - 許容・除外の照合（`matchFindingException`）は、旧形式（v1.6.6 以前）の ID を名前から作って照合している。名前を短くすると旧形式の許容が外れるので、照合には短くする前の名前を渡すことにした（K3 の趣旨。安全側）。旧形式の許容が当たり続けるテストを足した
  - §13 は checkId が `SEC-CVE-` で始まる指摘だけ全文（改行は空白にして 1 行）。`SEC-EOL-`・`SEC-WP-PLUGIN-CVE`・ヘッダーは 1 文目のまま
  - 注記は Markdown が DB を引かずに出せるよう、service worker が該当のある技術に注記の項目（任意）を付け、Markdown の §6 の表の後に製品ごとに 1 回出す方針にした（テストは項目名に頼らず、調査の全体から確かめる）
  - ポップアップの題名と要約は、前後の空白を除いた完全一致で同じとみなす（大文字と小文字は区別）。出さないときは要約の行を改行ごと除く形に決め、HTML の形を設計メモに空白まで書いた
- 期待値を変えた既存テスト（全件）:
  - `tests/fixtures/display-outputs/cve-mixed.popup.html`（`tests/display-output-golden.test.ts` の保存済みの出力）: 題名と要約が同じ 21 枚のカードから要約の行を除いた（26 − 5 = 21。要約が違う 5 枚とほかの出力は変えていない）。理由: H9「題名と要約が同じなら 1 回だけ出す」。今の出力から題名と同じ要約の行を除いたものと一字一句同じことを、一時的なテストで確かめた（確かめた後に消した）
  - `tests/markdown.test.ts` の E3: `SEC-CVE-JQUERY` の §13 の行を、1 文目だけから全文に変えた。ヘッダーの行が 1 文目だけである期待は変えていない。理由: H9「§13 で既知の脆弱性の推奨対応を途中で切らない」
- 外部の事実: なし（注記の文は `src/detection/advisory-product-policy.ts` の今の値）
- 確かめたこと: `tests/finding-display-improvements.test.ts` の 53 件のうち 18 件が機能の無いことで失敗し、35 件（前提・陰性・記録と同じ値・許容・全件の表示・保存済みのレポート）が通る。期待値を変えた既存テスト 3 件（golden の popup.html 2 件・markdown の E3 1 件）も実装の前は失敗する。影響を探した既存テスト（report-lint・js-library-advisory-matching・service-worker・security・ui-escaping・legacy-advisory・advisory-unscored-display・exceptions・test-hygiene）は通る。`npx tsc --noEmit` はエラー 0
- 未解決:
  - 履歴の差分（`src/storage/diff.ts`）は指摘を名前で比べるので、版 1.8.8 より前のレポートと比べると、4 件以上の指摘が「新しい問題」と「解消」に 1 回だけ出ることがある。T05 で変えてよい場所に無いので変えない（人の判断）
  - 幅 450px のはみ出しの実測は E2E（設計メモの「実装の方針」7。人が実行）

## T05 実装  (2026-12-31 08:45)
- 担当: 実装の担当
- 変更ファイル: `src/shared/types.ts`, `src/shared/advisory-display.ts`, `src/background/service-worker.ts`, `src/export/markdown.ts`, `src/popup/render.ts`, `scripts/test-e2e-smoke.mjs`
- 判断したこと:
  - `src/shared/advisory-display.ts` に `formatAdvisoryIdListForName` を追加し、1〜3 件は全件、4 件以上は先頭 3 件＋「ほか n 件」へ整形した
  - `src/background/service-worker.ts` で `cveName` の作成に `formatAdvisoryIdListForName` を使いつつ、短縮前の名前を `legacyCheckNames`（`Map<SecurityCheckResult, string>`）に保持し、6.1 の `matchFindingException` の `checkContext.name` に渡すことで旧形式（v1.6.6 以前）の許容が外れないようにした。`cveFindingId`・KEV 列挙・`description`・`recommendation` は変更していない
  - `DetectedTechnology`（`src/shared/types.ts`）に任意の `advisoryFindingNote?: string` を追加し、該当した CVE 指摘の生成時に `productPolicy?.findingNote` があれば付与するようにした。該当が無い場合や保存済みの古いレポートには付かない
  - `src/export/markdown.ts` の `buildRoadmapSectionBody` で、`checkId` が `SEC-CVE-` で始まる指摘のみ推奨対応の全文（改行は空白置換して 1 行）を出力し、それ以外は従来どおり 1 文目を出力するようにした。また §6 の表の後に `report.technologies` 順で製品ごとの注記（同じ技術名・同じ文は 1 回）を `> [!NOTE]` として出力した
  - `src/popup/render.ts` の `renderAdvisoryItemHtml` で `String(adv.summary ?? '').trim() !== String(adv.title ?? '').trim()` のときだけ要約の `div` を出力し、同じ場合は改行ごと省いて保存済み出力（`cve-mixed.popup.html`）と一致させた
  - `scripts/test-e2e-smoke.mjs` の検証 15（`/js-libraries`）に、`#securityList` の横はみ出し確認、既知脆弱性指摘名での 4 件以上並び禁止確認、Axios・jQuery UI 詳細モーダルの `.advisory-card` 内重複 `div` 確認および `#modalBody` の横はみ出し確認を追加した
  - 実行確認: `./node_modules/.bin/tsc --noEmit` および `node --check scripts/test-e2e-smoke.mjs` がエラー 0 で通過した（Vitest 全件実行と E2E はスクリプト・人が実行）
- 外部の事実: なし（設計メモ `docs/dev/v1.8.8/design/T05.md` のとおり、`src/detection/advisory-product-policy.ts` の既存の `findingNote` 値のみを使用）
- 未解決:
  - 履歴の差分（`src/storage/diff.ts`）は名前比較のため、版 1.8.8 より前のレポートとの差分で 4 件以上の指摘が新規・解消に 1 回出ることがある（T05 の変更許可範囲外のため未変更）
  - 幅 450px での実ブラウザ E2E 検証は人による実行待ち

## T06 設計  (2026-12-31 08:55)
- 担当: 設計とテストの担当
- 変更ファイル: `docs/dev/v1.8.8/design/T06.md`（新）、`tests/release-docs-wordpress-themes.test.ts`（新、61 件）、`tests/release-docs-wordpress.test.ts`（2 件の期待値と先頭のコメント）
- 判断したこと:
  - 「衛生チェックが 1.8.8 で通る」は、版 1.8.7 の T07 と同じく、package.json の版と次のパッチ版の両方で違反 0 件と言い直した。版の一致は既存の `tests/spec-integrity.test.ts`・`tests/release-docs.test.ts`・`tests/release-version.test.ts` が見る（今の manifest は 4 つ目の数字つきなので、全部そろえて上げる必要がある）。test:links と Mermaid は既存のテストに任せた
  - 「DOC-06 の説明」は、版 1.7.0 の DOC-06（外部 CSS のコメントからは版を取らない）に、テーマの style.css だけはキャッシュから先頭を読むという例外を書き足すこと、と読んだ。仕様書には今 DOC-06 の記述が無いので、`DOC-06` を含む節を足す形にした
  - 旧い書き方「テーマは照合しません」「テーマは…表示するだけで、照合しません」は、README と仕様書の 6.1・6.7 の 3 か所にある。陰性はこの 2 つの形だけを見る（「版不明のテーマは照合できません」は H6 の正しい説明なので拾わない）
  - README の照合の節は `###` の節だけを見る。`##` の機能一覧の F03 の行が「Wordfence」「プラグイン」を含むため、節ごと拾うと今の文書でもテストが通ってしまった（弱いテストを直した）
  - `src/shared/types.ts` の「脆弱性DBとは照合しない」は、プラグインのコメントにもある（v1.8.6 から照合している）ので、2 か所とも直す対象にした
  - PRIVACY_POLICY は、今の書き方に合わせて日本語と英語の 1 行ずつとし、版の注記（v1.8.8 以降）はテストしない（テストに版を書けない）。文面は人が承認する
  - 権限は、manifest の 5 つの権限と `<all_urls>`、任意の権限が無いことで確かめる
- 期待値を変えた既存テスト（全件）:
  - `tests/release-docs-wordpress.test.ts` の README「テーマは照合しないことが書かれていること（H3）」→「テーマも照合することが書かれていること」。理由: v1.8.6 の H3 が v1.8.8 の H6・H7 で変わり、指示書 T06 が README の「テーマは…照合しません」の行を直すよう求めている
  - 同じファイルの仕様書「テーマの版の表示にも同じ推定を使い、テーマは照合しないことが書かれていること（H3）」→「テーマの版にも ?ver= の推定を使い、テーマも照合することが書かれていること」。理由: 同上（指示書 T06 の 6.7）
- 外部の事実: 新しく確かめた値は無い（T01 の設計メモの `get_file_data`・`WP_Theme` のヘッダー・body の class・Fetch の `only-if-cached` と、リポジトリのコードだけを文書に書く）
- 確かめたこと: 新しいテストの 61 件のうち 46 件が文書・コメントがまだ無いことで落ち、15 件（前提・陰性・権限・衛生・既存の案）が通る。期待値を変えた既存テスト 2 件も実装の前は落ちる。`tests/test-hygiene.test.ts`・`tests/release-docs-privacy-notices.test.ts`（リンク検査）・`tests/ci-mermaid-check.test.ts`・`tests/spec-integrity.test.ts`・`tests/release-docs.test.ts`・`tests/release-version.test.ts`・`tests/release-docs-js-libraries.test.ts` は通る。`npx tsc --noEmit` はエラー 0
- 未解決:
  - PRIVACY_POLICY の新しい項の文面は人が承認する（完了報告書の人の確認）
  - manifest に 4 つ目の数字が無いことは総合チェック（C12）が見る（テストでは確かめない）

## T06 設計（やり直し）  (2026-12-31 08:58)
- 担当: 設計とテストの担当
- 原因: 前回の設計の後、新しい版を前提にした test-hygiene の検査で、`tests/advisory-pipeline.test.mjs` の T16 (D4) の `minExtensionVersion` の合成の値が次のパッチ版と同じ文字列で、current-version-literal に掛かった
- 変更ファイル: `tests/advisory-pipeline.test.mjs`（合成の値を、拡張機能の版と重ならない `99.0.0` に変えた。期待値の major は変えない）、`docs/dev/v1.8.8/design/T06.md`（「期待値を変えた既存テスト」に 1 行追加）
- 確かめたこと: package.json の版から計算した次の 3 つのパッチ版で、リポジトリのテストの current-version-literal が 0 件（一時的な確認用のテストで実行し、確認後に削除した）。`tests/advisory-pipeline.test.mjs`（59 件）と `tests/test-hygiene.test.ts`（30 件）が通る
- 未解決: なし（前回の節の未解決はそのまま）

## T06 実装  (2026-12-31 09:05)
- 担当: 実装の担当
- 変更ファイル: `package.json`, `package-lock.json`, `public/manifest.json`, `popup.html`, `dashboard.html`, `src/detection/rules/index.ts`, `src/background/service-worker.ts`, `src/popup/popup.ts`, `src/dashboard/dashboard.ts`, `src/export/markdown.ts`, `src/export/csv.ts`, `src/shared/types.ts`, `README.md`, `docs/DETECTION_SPECIFICATION.md`, `docs/MAINTENANCE_GUIDE.md`, `docs/CHROME_WEB_STORE_GUIDE.md`, `PRIVACY_POLICY.md`
- 判断したこと:
  - 版上げ（`1.8.7` / manifest `1.8.7.1` → `1.8.8`）では `package.json`・`package-lock.json`（2 か所のみ）・`public/manifest.json`（4 つ目の数字なし、権限変更なし）・HTML バッジ・`RULES_VERSION`・`src/` の予備の文字列・`README.md` のバッジ/目次/見出し・`docs/DETECTION_SPECIFICATION.md` の対象バージョンをすべてそろえて更新した（コード中の `v1.8.7` 履歴コメントや技術の版は維持）
  - `src/shared/types.ts` の `wpPlugins`・`wpThemes` の直前コメントを 1 行の JSDoc のまま更新し、古い「脆弱性DBとは照合しない」を除去した
  - `README.md` の F03 行と WordPress 照合節（`###` 見出し、Wordfence・プラグインの語を維持）を更新し、style.css のキャッシュ読み取り・通信なし・テーマ照合（要確認、`SEC-WP-THEME-CVE`）・「版不明」の扱いを追記して旧「テーマは…照合しません」を削除した
  - `docs/DETECTION_SPECIFICATION.md` の 6.1 表を更新し、6.1 表の直後に DOC-06（外部 CSS の中身は読まないこととテーマの style.css の例外）を追記した。6.7 節では「テーマも照合しない」の旧記述を改め、`####` としてテーマの版の決め方（`parseThemeStyleHeader` / `resolveWordPressThemes`）・照合（`assessWordPressThemes`）・`SEC-WP-THEME-CVE`（`warning` / `low`、`SEC-WP-PLUGIN-CVE` は変えない）を追記した
  - `docs/MAINTENANCE_GUIDE.md` に 2.13 節（`themes.json` の生成・H8 並べ替えの共通化・1 MiB 上限）を追加し、5.3 節のサイズ上限一覧にもテーマデータ 1 MiB と `dist/` 3 MiB 判定からの除外を追記した（既存の 2.11〜3.x 見出しや 8 MiB / 2 MB / 3 MB は維持）
  - `docs/CHROME_WEB_STORE_GUIDE.md` に v1.8.8 の WordPress テーマ照合追記案（「プラグイン」を含めず、断定を避けた「要確認」「場合があります」表現）を追加した
  - `PRIVACY_POLICY.md` 第 2 章の英語・日本語それぞれの箇条書き末尾（v1.8.7 項の直後）に、テーマの `style.css` 先頭 8 KB をキャッシュからのみ読み版と親テーマ名だけを使うこと・通信/保存/送信しないことを 1 行ずつ追記した（第 1 章と第 4 章の権限表は未変更）
  - 実行確認: `./node_modules/.bin/tsc --noEmit` がエラー 0 で通過した（`npm test`・`npm run spec:generate`・`npm run reports:lint` はスクリプトが実行）
- 外部の事実: 設計メモ（`docs/dev/v1.8.8/design/T06.md`）の「外部の事実」の表にある値のみを使用（`get_file_data`・`WP_Theme` ヘッダー項目名・WordPress 6.8 `get_body_class()`・Fetch `only-if-cached` — いずれも 2026-12-31 確認）
- 未解決: `PRIVACY_POLICY.md` の新規追加項目の文面は人の承認待ち。`npm test`・`npm run build`・総合チェックおよび実機目視確認は後続スクリプト・人の実行待ち
