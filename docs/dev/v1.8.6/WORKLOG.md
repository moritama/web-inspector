# v1.8.6 作業記録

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

## T01 設計  (2026-12-24 00:44)
- 変更ファイル: docs/dev/v1.8.6/design/T01.md, tests/wp-plugin-version-estimate.test.ts（新規）, tests/test-server-wp-plugins.test.ts（新規）, tests/detection.test.ts（期待値を変更）
- 判断したこと:
  - 規則 1 の「点で区切った数字の形」は点を 1 つ以上含む形と解釈した（短いハッシュの断片を版にしないため。`1.2.3-1` のような後置きの数字も版不明になる＝安全側）
  - 規則 5 はフォルダ名だけを見る（ファイル名・名前の一部・slug より前のフォルダは見ない）。テーマにも同じ規則を使う（H3）
  - 本体の版が不明なときの「2 つ以上の slug が同じ値」は、規則 1〜3 と 5 を通った値で数え、プラグインとテーマを別の slug として数える。相対と絶対の同じ URL・大文字小文字だけ違う slug は 1 つの slug
  - 版不明のときは `version` のキーを持たない。推定のときは候補を持たない（テストは推定した版だけの候補も許す）
  - 表示は `versionStatus` があるときだけ「推定 x.y.z」「版不明（候補）」にし、無い保存済みの履歴は今の書き方のまま（全体比較の fixtures が変わらない）
  - ポップアップ 450px は目視確認に入れた。E2E の台本は T01 の変更してよい場所に無いため、T04 で `/wp-plugins` の確認を足す
  - test-server `/wp-plugins` の中身（slug・URL・期待する結果）を設計メモで固定した
- 期待値を変えた既存テスト: tests/detection.test.ts「K & E4: WordPress で generator がなくても…」— wpPlugins・wpThemes の全体比較に versionStatus: 'estimated' を足した（H1〜H3 で項目が増えるため。版の値は同じ）
- 外部の事実: wp_enqueue_script・wp_enqueue_style の `$ver` が false のとき本体の版が付く — https://developer.wordpress.org/reference/functions/wp_enqueue_script/ ・ https://developer.wordpress.org/reference/functions/wp_enqueue_style/ （2026-12-24）
- 確かめたこと: 新しいテストは実装の前に失敗する（理由は versionStatus が無い・2 つ目の引数が無い・/wp-plugins が無い）。test-hygiene は通る。型検査の失敗は新しい項目と引数に関するものだけ
- 未解決: なし
- テストレビューへの対応: 採用 2 件・却下 0 件（テーマの版不明の表示のテストを追加。/wp-includes/ の ?ver=（coreVersion が null）のテストを、2 slug 共通値の規則と区別できる形に変更。詳細は設計メモ T01 の「テストレビューへの対応」）

## T01 実装  (2026-12-24 00:57)
- 変更ファイル: src/shared/types.ts, src/detection/engine.ts, src/popup/render.ts, src/dashboard/render.ts, src/export/markdown.ts, test-server/server.mjs
- 判断したこと:
  - `WpExtensionInfo` に任意の `versionStatus` と `versionCandidates` を追加し、保存済み履歴（`versionStatus` 未設定）との後方互換を維持した
  - `extractWordPressExtensions(dom, coreVersion)` に規則 1〜6 を実装し、版不明時は `version` キーを持たないオブジェクトを返すようにした（`detect()` から `primaryVersion` を渡す）
  - ポップアップ・ダッシュボード・Markdown の各表示処理で、`versionStatus` がある場合のみ「推定 x.y.z」「版不明（候補）」を出力し、無い履歴は従来どおり `(ver: x)` とした。ポップアップ 450px 向けの `overflow-wrap:anywhere;` も `versionStatus` を持つ要素がある場合のみに限定し、保存済み出力との 1 文字不一致を防いだ
  - `test-server/server.mjs` に `/wp-plugins`（相対パスのみ）と `TEST_PAGES` 登録、および既存の個別ルートと競合しない `/wp-content/`・`/wp-includes/` の空スタブ応答を追加した
- 外部の事実: wp_enqueue_script・wp_enqueue_style の `$ver` が false のとき本体の版が付く — https://developer.wordpress.org/reference/functions/wp_enqueue_script/ ・ https://developer.wordpress.org/reference/functions/wp_enqueue_style/ （2026-12-24、設計メモ T01 から引用）
- 未解決: サンドボックス環境では `npx tsc --noEmit` が終了コード 255 となり未実行（後続スクリプトの型検査・Vitest 全件実行で確認予定）

## T02 設計  (2026-12-24 01:12)
- 変更ファイル: docs/dev/v1.8.6/design/T02.md（新規）, tests/wordpress-plugins-data.test.ts（新規）, tests/wordpress-plugins-diff.test.ts（新規）, tests/wordpress-plugins-ci.test.ts（新規）, tests/verify-nvd-known-deviations.test.ts（新規）, tests/fixtures/wordpress/feed-small.json（新規。合成のフィード）, tests/fixtures/wordpress/plugins.fixture.json（新規。その出力）, tests/ci-db-chunks.test.ts（前提を変更）, tests/content-script-iife-build.test.ts（前提を変更）
- 判断したこと:
  - 生成スクリプト `scripts/advisories/wordpress-plugins.mjs` の公開 API（生成・serialize・--check・取得・runWordPressPlugins）と、ファイルの書式（インデントなし、1 slug 1 行）を設計メモで固定した。digest は `sha256(JSON.stringify(plugins))`、記録は 22 文字の id の文字コード順
  - 「全件で同じ文」は copyrights の defiant・mitre を持つ記録の間で比べ、どの記録にも無ければ notice が空として失敗にした。id と CVSS の検証はプラグインの記録だけ
  - 再試行は「最大 3 回の再試行（最初を含めて最大 4 回）」とし、テストは 2〜4 回を許す
  - 差分の分類は、major の条件の列挙以外の変化（5% 以下の削除を含む）を minor とした。取得日時と digest だけの違いは none。取得の失敗は中身が同じでも major（既存の syncStatus=partial と同じ扱い）。diff-db の CLI に `--wp-base`・`--wp-head`・`--wp-fetch-failed` を足して分類を合わせる（diffDatabases の形は変えない）
  - check-size は WordPress 用のファイル（既定は dist の中）を 8 MiB で判定し、無いときは判定しない（既存のテストの合成の dist を壊さない）。dist の 3 MiB から除く。有無は check-db-chunks とビルドが確かめる
  - check-db-chunks は digest と記録の id を印にして、popup・dashboard・service worker のどの JS にも無いことを確かめる
  - ビルドは環境変数 WORDPRESS_PLUGINS_DATA でテスト用のデータを指定できる。vite のプラグインは apply: 'build' にし、vitest に影響させない
  - verify-nvd は verifyCuratedAdvisories を export し、NVD のデータが無いとき DB の範囲が expectedDbRange と同じ場合だけ合格にする。import しただけでは実行しない
- 期待値を変えた既存テスト: 期待値は変えていない。tests/ci-db-chunks.test.ts の合成の dist に data/wordpress-plugins.json を足し、実際のビルドの前に環境変数で固定データを指定した。tests/content-script-iife-build.test.ts の実際のビルドの前に同じ環境変数を指定した（ビルドが WordPress 用のデータを要るようになるため）。どちらも実装の前で合格することを確かめた
- 外部の事実: production のフィードの URL と Bearer の認証、affected_versions の項目、patched・patched_versions — https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ （2026-12-24。本文は空の応答で開けず、検索結果の抜粋で確認）。copyrights はオブジェクトか null — https://www.wordfence.com/help/wordfence-intelligence/accessing-and-consuming-the-vulnerability-data-feed/ （2026-12-24、同じく抜粋）。copyrights の中の項目名とフィードの全体の形は指示書 §4.1・§4.3・§7.1（2026-12-23 の人とチャット側の確認）に頼った（このセッションでは未確認）
- 確かめたこと: 新しいテストは実装の前に失敗する（理由はスクリプト・export・手順が無いこと）。変えた既存の 2 ファイルは実装の前でも合格する。test-hygiene は通る。npx tsc --noEmit は通る。今の verify-nvd は終了コード 0・要確認差異 0 件
- 未解決: Wordfence の文書の本文をこのセッションでは開けなかったため、copyrights の中の項目名（defiant・mitre の notice・license・license_url）は指示書の記述に頼っている。実データと違えば `[T02][data]` の生成が検証の失敗（終了コード 2・1）で止まるので、そのときは人が確かめる
- テストレビューへの対応: 採用 4 件・却下 0 件（詳細は設計メモ T02.md の「テストレビューへの対応」）
  - 大きさ: WordPress 用 7 MiB に ok を期待していた矛盾を直した（6 MiB で ok、7 MiB で warn の 2 ケースに分けた。どちらも dist の判定から除かれる）
  - キーの漏れ: 再試行の途中の応答の本文にキーを入れて出力・ファイルを確かめ、fetchWordfenceFeed が投げる Error の message・stack・cause にキーが無いことを直接確かめるテストを足した
  - --check: 陰性のテストを 1 slug 1 行の書式のまま項目だけを壊したテキストで確かめるようにした（書式の写しが固定データと同じバイト列であることも確かめる）。書式だけが違うと不合格のテストを足した
  - 差分: 各件数（slug の削除を含む）と、Markdown に件数・大きさ（バイト数）・分類・「不明」が入るテストを足した。設計メモの Markdown の方針に「件数は数字だけ、大きさはバイト数」を足した
  - 変えたテストは実装の前に（スクリプトが無いため）失敗することを確かめた。npx tsc --noEmit で、変えたファイルに型の誤りは無い

## T02 実装  (2026-12-24 01:23)
- 変更ファイル: scripts/advisories/wordpress-plugins.mjs（新規）, scripts/advisories/diff-wordpress.mjs（新規）, scripts/advisories/diff-db.mjs, scripts/ci/check-size.mjs, scripts/ci/check-db-chunks.mjs, scripts/verify-advisories-nvd.mjs, vite.config.ts, .github/workflows/advisory-db-update.yml, .github/workflows/ci.yml
- 判断したこと:
  - `wordpress-plugins.mjs` で `serializeWordPressPluginData` により 1 slug 1 行・インデントなし・固定キー順の決定的出力を実装し、一時ファイル書き込み後に `renameSync` で原子的に置換するようにした（検証失敗時は前回ファイルを保持し一時ファイルを残さない）
  - `fetchWordfenceFeed` は 429 と 5xx のみ最大 3 回指数バックオフ再試行し、401/404 は即時失敗、タイムアウトは `AbortController` で打ち切り、投げられる `Error` の `message`・`cause` 等に API キーや応答本文・元の例外を含めないようにした
  - `diff-wordpress.mjs` で `fetchedAt` / `digest` のみの差分を `none`、5% 以下の削除を含む通常変更を `minor`、5% 超の記録減少・1.5 倍超のサイズ増加・schemaVersion/notice 変更・取得失敗を `major` とし、`diff-db.mjs` の CLI でのみ統合分類するようにした（`diffDatabases` / `renderMarkdown` の既存 API は不変）
  - `check-size.mjs` は `wordpressPlugins` の上限を 8 MiB とし、`<dist>/data/wordpress-plugins.json` の存在時のみ判定して `dist` 合計から同ファイルのみを除外した。`check-db-chunks.mjs` は `digest` と先頭・末尾 slug の先頭 id22 を印として JS チャンク混入を検査するようにした
  - `vite.config.ts` の `wordpressPluginsDataPlugin` は `apply: 'build'` とし、ビルド時のフック内で `WORDPRESS_PLUGINS_DATA` または既定パスの存在検証とアセット出力を行うようにした
  - `verify-advisories-nvd.mjs` は `verifyCuratedAdvisories` を export し、NVD データ不在時の `KNOWN_DEVIATIONS` について `expectedDbRange` 一致時のみ `KNOWN_DEVIATION`、不一致時は `DIFF_DEVIATION_MISMATCH` として要確認差異に計上するよう修正した
- 外部の事実: Wordfence Intelligence v3 production フィードの URL・Bearer 認証・`affected_versions`・`patched_versions`・`copyrights`・`recordUrl` 形式（https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/、https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/、2026-12-23〜24 確認、設計メモ T02 から引用）
- 未解決: サンドボックス環境では `npx tsc --noEmit` が終了コード 255 となり未実行（後続スクリプトの型検査・build-db・Vitest 全件実行で確認予定）

## T03 設計  (2026-12-24 02:27)
- 変更ファイル: docs/dev/v1.8.6/design/T03.md（新規）, tests/wordpress-version-compare.test.ts（新規）, tests/wordpress-plugin-assessment.test.ts（新規）, tests/wordpress-plugin-inspection.test.ts（新規）
- 判断したこと:
  - 新しいファイルは 3 つ: `src/detection/wordpress-version.ts`（`compareWordPressVersions`）、`src/detection/wordpress-advisory.ts`（`isWordPressPluginData`・`assessWordPressPlugins`。通信も chrome の API も使わない）、`src/detection/wordpress-data-loader.ts`（`createWordPressPluginDataLoader`。`chrome.runtime.getURL('data/wordpress-plugins.json')` だけを fetch する）。型は `src/shared/types.ts` に省略可で足す（`WpExtensionInfo.assessment`・`DetectedTechnology.wpAdvisoryData`）
  - 読み込みは `InspectionDependencies.loadWordPressPluginData`（任意）で差し替えられる形にした。渡さない呼び出し元（既存のテスト 30 ファイル）では照合しない。本番の入口 `runInspection` は必ず渡す（静的なテストで確かめる）。既存の全体比較のテストを変えずに済み、テストの環境で chrome や fetch の偽物によって結果が変わることもない
  - 版の比較は PHP の version_compare（前方一致の特別な語の表、数字と特別な語は数字を `#` として比べる）に合わせ、指示書 §5.1 のとおり末尾の `.0` を同じにする（足りない部分が 0 なら次へ、0 でない数字なら長いほうが新しい、文字列なら `#` と比べる）。かっこの中・先頭の v・空白を除き、小文字にそろえる。数は `Number` にせず桁で比べる
  - 状態の判定の順は unavailable → not-covered → version-unknown → needs-review／no-match。informational しか無い slug は not-covered（収録件数 0）。版不明で全版対象の該当があっても状態は version-unknown のまま（§5.3 の表が分けているため。T04 が matchedCount で文面を分ける）
  - 並び順は CVSS の降順、CVE の新しい順（年 → 番号を数として）、CVE なしは後ろ、最後に id。上位 10 件と総数
  - 読み込みの失敗（拒否・null・形の違い）では、すべて unavailable、wpAdvisoryData なし。照合の項目を除いたレポートは、読み込みの関数を渡さないときと同じ
- 期待値を変えた既存テスト: なし（調べた範囲は設計メモの同じ節）
- 外部の事実: PHP の version_compare の規則 — https://www.php.net/manual/en/function.version-compare.php （2026-12-24）。正規化・特別な語の表（前方一致）・余った部分の扱い — https://github.com/php/php-src/blob/master/ext/standard/versioning.c （2026-12-24）。chrome.runtime.getURL — https://developer.chrome.com/docs/extensions/reference/api/runtime#method-getURL （2026-12-24。URL の形はページに無く、テストは形に頼らない）。service worker では動的な import() が使えない — https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/basics （2026-12-24）
- テストレビューへの対応: 採用 3 件・却下 0 件（`1.*` をワイルドカードとして扱わない陰性テストを追加／CVSS なし・CVE なしが混ざるときの並びのテストを追加／静的な確認をコメントを除いて行い、runInspection の省略の書き方も許す。詳細は設計メモの「テストレビューへの対応」）。直した後も、3 ファイルは実装の前に失敗する（理由はモジュールが無いこと）。test-hygiene は通る
- 確かめたこと: 新しいテスト 3 ファイルは実装の前に失敗する（理由はモジュールが無いこと）。比較と照合の 2 ファイルは、テストの中の一時的な参照実装（確かめた後に消した）で、実装のファイルを読む静的な確認 1 件を除いて通った（テスト自身の誤り 1 件（+0 と -0 の比較）を直した）。調査の統括の前提（固定 DB で本体 5.8.2 に CVE が当たる、同じ DOM の 2 回の調査が id・inspectedAt を除いて同じ、WordPress ではないページとテーマだけのページの扱い）を一時的なテストで確かめた（消した）。test-hygiene は通る。npx tsc --noEmit の新しいテストの誤りは、実装が足す型とモジュールが無いことによるものだけ
- 未解決: なし


## T03 実装  (2026-12-24 02:38)
- 変更ファイル: src/shared/types.ts, src/detection/wordpress-version.ts（新規）, src/detection/wordpress-advisory.ts（新規）, src/detection/wordpress-data-loader.ts（新規）, src/background/service-worker.ts
- 判断したこと:
  - `src/detection/wordpress-version.ts` の `compareWordPressVersions` は PHP の `version_compare` の特別な語の順位（小文字正規化後の前方一致、数字は `#` 扱い）に合わせ、末尾の `.0` の扱いは設計メモ T03 のとおり余り部分が 0 のみの場合に読み飛ばす方式とした。数値部分は先頭 0 を除いた桁数＋文字列比較とし、精度落ちを防いだ
  - `src/detection/wordpress-advisory.ts` は通信や拡張 API を一切使わず、`atob` により 22 文字の base64url を 36 文字の小文字 UUID へ変換するようにした。状態判定の優先順を `unavailable` → `not-covered` → `version-unknown` → `needs-review` / `no-match` とし、`*` のみの範囲だけを全版対象（`allVersions`）として `1.*` 等は通常文字列として比較する実装とした
  - `src/detection/wordpress-data-loader.ts` の `createWordPressPluginDataLoader` は生成時点では `chrome` や `fetch` を参照せず、呼び出し時に `chrome.runtime.getURL('data/wordpress-plugins.json')` が返したパッケージ内 URL だけを fetch し、成功値のみキャッシュして失敗時は次回再試行できるよう保持しない設計とした
  - `src/background/service-worker.ts` では `InspectionDependencies.loadWordPressPluginData` が渡され、かつ `wpPlugins` が 1 件以上ある場合のみ最大 1 回データを読み込み、読み込み失敗時は `unavailable` を付与して調査を継続する。本体の `advisories` や `SEC-CVE-*` には一切混在させない（H10）。`runInspection` には `loadBundledWordPressPluginData` を注入した
- 外部の事実: PHP の version_compare の規則および正規化・特別な語の表・余り部分の扱い（https://www.php.net/manual/en/function.version-compare.php、https://github.com/php/php-src/blob/master/ext/standard/versioning.c、2026-12-24 確認、設計メモ T03 から引用）、`chrome.runtime.getURL`（https://developer.chrome.com/docs/extensions/reference/api/runtime#method-getURL、2026-12-24 確認、設計メモ T03 から引用）、拡張の service worker での動的 `import()` 不可（https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/basics、2026-12-24 確認、設計メモ T03 から引用）
- 未解決: サンドボックス環境では `npx tsc --noEmit` が終了コード 255 となり未実行（後続スクリプトの型検査・Vitest 全件実行で確認予定）


## T04 設計  (2026-12-24 05:40)
- 変更ファイル: docs/dev/v1.8.6/design/T04.md（新規）, tests/wp-plugin-display.test.ts（新規）, tests/wp-plugin-finding.test.ts（新規）, tests/wp-plugin-history.test.ts（新規）, tests/test-server-wp-plugins-assessment.test.ts（新規）
- 判断したこと:
  - 6 つの状態の文は、新しい共有のモジュール `src/shared/wp-plugin-display.ts` の `formatWpPluginAssessmentSummary` が 1 か所で作り、ポップアップ・ダッシュボード・Markdown・CSV・JSON（`statusLabel`）が同じ文を使う。文は §5.3 の表の趣旨をそのまま文にした（設計メモの「仕様の解釈」1）。版不明で全版対象の該当があるかは `matchedCount` で分ける
  - 記録へのリンクは `buildWordfenceRecordUrl`（UUID の形のときだけ、固定の https の URL）で作り、データの `notice.recordUrl` は使わない。HTML のリンクの文字列は「Wordfence の記録」にして、URL をそのまま出さない（450px ではみ出さないため）
  - 著作権表示は内訳を出す所に技術ごとに 1 か所（Defiant。出した内訳に CVE があれば MITRE も）。文はデータの値だけを使う。版の注意は照合の結果があるときだけ 1 回で、指摘の説明にはそのまま入れない
  - CSV は 1 プラグイン 1 行の節を、照合の結果があるときだけ足す。CSV の著作権表示は README に書くことにした（T04 の変更してよい場所に README と popup.html・dashboard.html が無いため）。T06 の README の「データの出典」で扱うよう申し送る
  - 指摘 SEC-WP-PLUGIN-CVE はヘッダーに依存しない（アセットの URL からの推定）ので `HEADER_DEPENDENT_CHECK_PREFIXES` に足さない。findingId は該当のあるプラグインの「slug（小文字）@版」を並べ替えてつないだ値から作る
  - 512 KiB の上限は、既存の 3 段階に合わせて内訳を 10 → 3 → 0 件にする。差分（diff.ts）は今 `wpPlugins` を見ていないので変えない（回帰を守るテストだけ）
  - test-server の `/wp-plugins` に contact-form-7（推定できる版）と elementor（版不明）を足す。架空の slug は T01 の `wpi-*` が収録なしになる。テストは合成のデータで確かめ、同梱のデータに頼らない
  - 前回の途中の実行で残っていたテスト 3 ファイルを見直して使った。未定義の識別子の参照（版の注意の定数）、既存の文面と重なる語（「収録していません」）、Evidence の型、CVSS の区切りの全角のコロンを直し、リンクの文字列・指摘の説明・test-server のテストを足した
- 期待値を変えた既存テスト: なし（全体比較のテスト・T01 と T03 のテストを調べた。設計メモの同じ節）
- 外部の事実: Wordfence Intelligence の許諾の条件（記録へのリンク・Defiant と MITRE の著作権表示と許諾文）と記録の URL の形は、指示書 §4.3（2026-12-23 に人が原文で確認）のものを使った。新しく Web で確かめた事実は無い
- 確かめたこと: 新しいテスト 4 ファイルは実装の前に失敗し、理由はモジュール・文面・リンク・指摘・内訳の縮小が無いこと（テスト自身の誤りではない）。回帰を守るケースは今も通る。test-hygiene・display-output-golden・T01 と T03 のテストは通る。`npx tsc --noEmit` は誤りなし
- 未解決: CSV の著作権表示を README に書くこと（T06 へ申し送り）
- テストレビューへの対応: 採用 3 件・却下 0 件（履歴の上限のテストの evidence が重複排除で 1 件にまとまり上限を超えなかったのを直し、前提のテストを追加／利用条件のリンクが http:・data: ならリンクにしないことと、出力の href がすべて https であることのテストを追加／<img onerror> の確認を、正規表現から DOM（既存の開発用の依存 happy-dom）での確認に変更。詳細は設計メモの「テストレビューへの対応」）。直した後も、新しいテストは実装の前に失敗する（理由はモジュール・文面・リンク・内訳の縮小が無いこと）。前提のテストは通る


## T04 実装  (2026-12-24 05:56)
- 変更ファイル: src/shared/wp-plugin-display.ts（新規）, src/popup/render.ts, src/dashboard/render.ts, src/export/markdown.ts, src/export/csv.ts, src/export/json.ts, src/storage/history.ts, src/background/service-worker.ts, test-server/server.mjs, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - 共有モジュール `src/shared/wp-plugin-display.ts` に §5.3 の 6 状態の文面生成（`formatWpPluginAssessmentSummary`）、UUID 検証に基づく記録 URL 生成（`buildWordfenceRecordUrl`）、版の注意定数（`WP_PLUGIN_VERSION_CAUTION`）、内訳フォーマット、ポップアップ・ダッシュボード共通 HTML レンダリング（`renderWpPluginAssessmentHtml`）を集約し、データや DB を一切 import しない構成とした
  - `renderWpPluginAssessmentHtml`・Markdown・CSV・JSON のすべてで、`assessment` を持たない保存済み履歴・テーマに対しては文面・要素・行・キーを一切追加せず、既存出力とのバイト単位の後方互換を維持した
  - 著作権表示（Defiant および CVE 表示時の MITRE）と利用条件リンクは内訳を 1 件以上表示したときだけ出力し、リンク先はすべて `safeHref()` で https のみ許可した。CSV の著作権表示は変更許可範囲に README が含まれないため、設計メモどおり T06 の README で扱うものとして見送った
  - `enforceReportStorageLimits` では `limitWpPluginMatches` により 2 段階目で内訳を上位 3 件、最終段階で 0 件に縮小し、`matchedCount`・`status`・`recordedCount`・`wpAdvisoryData`・プラグイン名は保持し、入力オブジェクトを変更しないようにした
  - `service-worker.ts` に `SEC-WP-PLUGIN-CVE`（`library-security` / `warning` / `low`）を追加し、`HEADER_DEPENDENT_CHECK_PREFIXES` および `summary.librarySecurity` は変更しないままとした。`findingId` 用の識別キーは該当プラグインの `${name.toLowerCase()}@${version ?? 'unknown'}` を重複排除・ソートして結合した
  - `test-server/server.mjs` の `/wp-plugins` に `contact-form-7`（推定 5.3.1）と `elementor`（タイムスタンプ除外による版不明）を相対パスで追加し、`scripts/test-e2e-smoke.mjs` に 450px 表示・記録リンク・`scrollWidth > clientWidth + 1` 判定・`SEC-WP-PLUGIN-CVE` 確認の E2E ケースを追加した
- 外部の事実: Wordfence Intelligence 記録 URL の形式と著作権・許諾表示要件（https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/、https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/、2026-12-23 確認、設計メモ T04 から引用）
- 未解決: サンドボックス環境では `npx tsc --noEmit` が終了コード 255 となり未実行（後続スクリプトの型検査・Vitest 全件実行・レポート lint で確認予定）。CSV の著作権表示の README 追記は T06 へ申し送り


## T05 設計  (2026-12-24 11:14)
- 変更ファイル: docs/dev/v1.8.6/design/T05.md（新規）, tests/wordpress-data-sources.test.ts（新規）, tests/cookie-domestic-session.test.ts（新規）, tests/release-docs-privacy-notices.test.ts（期待値の変更 1 件）
- 判断したこと:
  - 既存の `BUNDLED_DATA_SOURCES`（DB の出典 7 種類）は変えず、新しい一覧 `WORDPRESS_DATA_SOURCES`（wordfence・mitre）を足す。ダッシュボードの欄には新しい関数 `renderWordPressDataSourcesHtml()` のカードを既存の欄の後に足す。Markdown の §16 と `renderDataSourcesHtml()` を変えないので、保存済みの出力との全体比較（display-output-golden・report-lint）は変わらない
  - 画面の著作権表示・許諾文・規約の URL は、plugins.json の notice の写しを `src/shared/wordpress-data-notice.json` に置く（ダッシュボードは H8 で plugins.json を読めず、欄は調査結果が無くても出すため）。文の正本はフィードで、CI の `check-data-sources.mjs` が plugins.json・THIRD_PARTY_NOTICES.md・画面の JSON の一致を一字一句で確かめる。引数なしの CLI（ci.yml の呼び方）でこの照合が入り、`--db`・`--notices` だけの既存の呼び方は今までどおり
  - 承認・推奨と読める文は、語（承認・推奨・endorse など）を含む文に否定が無いものとして検出する。断り書きは許す。フィードから写した許諾文は対象外
  - `eccube`・`basercms` を `KNOWN_COOKIES`（完全一致・小文字）に足す。`eccube_test`・`my_eccube` などは変わらない
  - `THEBASE_V1` は、セッションの Cookie だと示す一次資料が見つからなかったので general のまま（H13）
  - PRIVACY_POLICY は、集める情報・権限・通信が増えないので変えない（報告書に書く）
  - T05 はポップアップの文字列を増やさない。ダッシュボードの欄のはみ出しは目視と E2E の任意のケースで見る
- 期待値を変えた既存テスト: `tests/release-docs-privacy-notices.test.ts` の「加工の有無」の行の数を、`BUNDLED_DATA_SOURCES.length + WORDPRESS_DATA_SOURCES.length` に（NOTICES に 2 つの節が増えるため）。ほかは調べて変更不要（設計メモの同じ節）
- 外部の事実: EC-CUBE 4 のセッション名の既定 `eccube`（https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/app/config/eccube/packages/framework.yaml 、https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/.env.dist 、2026-12-24 確認）、baserCMS のセッションの Cookie 名 `BASERCMS`（https://raw.githubusercontent.com/baserproject/basercms/master/plugins/baser-core/config/setting.php 、2026-12-24 確認）、CVE の利用条件（https://www.cve.org/Legal/TermsOfUse の本文を cve-website のソースで確認、2026-12-24）、Wordfence の許諾の条件は指示書 §4.3（2026-12-23 に人が原文で確認）と plugins.json の notice。THEBASE_V1 は一次資料なし
- 確かめたこと: 新しいテストは実装の前に失敗し、理由は一覧・JSON・カード・NOTICES の節・検査の照合・Cookie の分類が無いこと（テスト自身の誤りではない）。陰性と互換のケースは今も通る。関係する既存テスト 10 ファイルは通る。`npx tsc --noEmit` は誤りなし
- 未解決: THEBASE_V1 の用途（一次資料が見つかれば authentication にできる。人の確認）
- テストレビューへの対応: 採用 3 件・却下 0 件（承認・推奨の検査で改行を潰していたのを直し、行とカードのブロック要素ごとに文を区切るようにして、合成の文での検出の確かめを追加／NOTICES の著作権表示・許諾文の一致を、空白・改行をそろえない一字一句の比較に変更／画面の文の不一致のケースに Defiant の規約の URL と MITRE の許諾文を足して 6 文すべてに。詳細は設計メモの「テストレビューへの対応」）。直した後も、新しいテストは実装の前に失敗する（理由は一覧・JSON・カード・NOTICES の節・検査の照合が無いこと）。検出の確かめのケースと test-hygiene は通る


## T05 実装  (2026-12-24 11:32)
- 変更ファイル: src/shared/wordpress-data-notice.json（新規）, src/shared/data-sources.ts, src/dashboard/render.ts, src/dashboard/dashboard.ts, THIRD_PARTY_NOTICES.md, scripts/ci/check-data-sources.mjs, src/security/cookies.ts, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - `data/advisories/wordpress/plugins.json` の `notice` から `recordUrl` を除いた 6 項目をそのまま `src/shared/wordpress-data-notice.json` に複製し、`src/shared/data-sources.ts` に `WORDPRESS_DATA_NOTICE` と `WORDPRESS_DATA_SOURCES`（`wordfence`・`mitre`）を追加した。既存の `BUNDLED_DATA_SOURCES`（7 種類）と `renderDataSourcesHtml()` および Markdown の §16 は変更せず、保存済み出力との後方互換を維持した
  - `src/dashboard/render.ts` に `renderWordPressDataSourcesHtml()` を追加し、`src/dashboard/dashboard.ts` の `initDashboard` で `renderDataSourcesHtml()` の後に続けて描画した。全リンクは `renderSafeExternalLink`（内部で `safeHref`・`escapeHtml` を使用）で `https:` のみ許可し、カード本体とバッジに `overflow-wrap: anywhere` と `flex-wrap: wrap` を指定して長い許諾文や URL が横にはみ出さないようにした。Wordfence カードには記録 URL 形式（`https://www.wordfence.com/threat-intel/vulnerabilities/id/<記録の ID>`）と内訳表示の説明をテキストとして記載し、承認・推奨と読める表現を避けた（加工欄の否定の断り書きのみ）
  - `THIRD_PARTY_NOTICES.md` の末尾に Wordfence Intelligence（Defiant Inc.）と CVE（The MITRE Corporation）の節を追加し、著作権表示と許諾文を `plugins.json` と一字一句一致するよう折り返しなしの引用 1 行で記載した
  - `scripts/ci/check-data-sources.mjs` の `checkDataSources` に任意引数 `wordpressData`・`displayedWordPressNotice` を追加し、`wordpressData !== undefined` のときのみ 6 項目を `THIRD_PARTY_NOTICES.md`（`includes`）および画面用 JSON（`===`）と一字一句照合して Defiant / MITRE 両方の問題を網羅的に報告するようにした（`wordpressData === undefined` のときは警告も issue も足さない）。CLI は引数なし（または `--wordpress-data` 指定時）にリポジトリ既定パスで照合し、`--db` / `--notices` のみ指定時は既存どおり WordPress 照合を行わない
  - `src/security/cookies.ts` の `KNOWN_COOKIES`（完全一致・小文字）に `eccube: 'authentication'` と `basercms: 'authentication'` を追加した。`KNOWN_COOKIE_PREFIXES` とパターン判定は変更せず、`eccube_test`・`my_eccube`・`eccube2` 等および一次資料で確認できなかった `THEBASE_V1` は `general` のままとした
  - `PRIVACY_POLICY.md` は収集する情報の種類や外部送信が増えないため変更不要と判断した（Wordfence データは同梱ファイルで外部送信なし、`eccube`/`basercms` は既存 Cookie 収集分の分類更新のみ）
  - `scripts/test-e2e-smoke.mjs` の `dashboard.html#dataSourcesView` 検証箇所に、`[data-source-id="wordfence"]` と `[data-source-id="mitre"]` の存在および `scrollWidth <= clientWidth + 1` の確認を追加した
- 外部の事実:
  - Wordfence Intelligence 利用規約・記録リンク形式・著作権表示・許諾文 — https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/ 、https://www.wordfence.com/help/wordfence-intelligence/v3-accessing-and-consuming-the-vulnerability-data-feed/ 、`data/advisories/wordpress/plugins.json`（2026-12-23〜24 確認、設計メモ T05 から引用）
  - MITRE CVE 利用条件・著作権表示・許諾文 — https://www.cve.org/Legal/TermsOfUse （2026-12-24 確認、設計メモ T05 から引用）
  - EC-CUBE 4 既定セッション Cookie 名 `eccube` — https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/app/config/eccube/packages/framework.yaml 、https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/.env.dist （2026-12-24 確認、設計メモ T05 から引用）
  - baserCMS 5 セッション Cookie 名 `BASERCMS` — https://raw.githubusercontent.com/baserproject/basercms/master/plugins/baser-core/config/setting.php （2026-12-24 確認、設計メモ T05 から引用）
  - `THEBASE_V1` は一次資料でセッション Cookie と確認できず `general` 維持（2026-12-24 確認、設計メモ T05 から引用）
- 確かめたこと: `node ./node_modules/typescript/bin/tsc --noEmit`（終了コード 0）、`node scripts/ci/check-data-sources.mjs`（合格）、`node scripts/check-links.mjs`（合格）、`src/shared/wordpress-data-notice.json` と `plugins.json` の `notice` の完全一致。Vitest 全件実行と E2E は未実行（後続スクリプトで確認予定）
- 未解決: なし

## T06 設計  (2026-12-24 11:33)
- 変更ファイル: docs/dev/v1.8.6/design/T06.md（新規）, tests/release-docs-wordpress.test.ts（新規、65 件）
- 判断したこと:
  - 版上げは版 1.8.5 の T05 と同じ範囲（package.json・lock の 2 か所・manifest（4 つ目の数字なし）・RULES_VERSION・予備の文字列（service-worker・popup・dashboard・markdown・csv）・バッジ・README のバッジと見出しと目次・仕様書の対象バージョン）。版の一致は既存のテストが package.json の版で見る。manifest に 4 つ目の数字が無いことはテストに書けない（DB だけのリリースの後に付くため）ので、総合チェック C12 に任せる
  - 衛生チェックは「package.json の版」と「次のパッチ版」の両方で、リポジトリの違反 0 件（陽性）と、一時ディレクトリの印の無い 2 行だけの検出（陰性）を確かめる。版上げの前後のどちらでも今回の版を検査できる
  - 「仕様書のカタログに新しいチェック ID がある」は、DETECTION_SPECIFICATION の生成部分（§3）の外に `SEC-WP-PLUGIN-CVE` が `warning`・`low` と同じ行で書かれていること、と読んだ（§3 は spec:generate が技術のルールから作り直すため）
  - README に、T04 から申し送られた CSV の著作権表示の扱い（CSV にはリンクだけを入れ、著作権表示と許諾文は THIRD_PARTY_NOTICES.md のものを添える）を書かせる。著作権表示の文（年を含む）を README に写すかは実装の担当に任せた（年がフィードの値で変わるため、案内だけのほうが安全）
  - 断定する語の検査は、文書に「安全設計」「安全側」などの語があるので、プラグインの照合について書いた行だけを対象にし、「安全です」「安全と判定」「該当なし」「脆弱性があります」「脆弱性はありません」に絞った。「…」と `…` の中は言及として除く
  - MAINTENANCE_GUIDE の github-actions[bot] の案内は、同じ行に「GitHub App」「未設定」と今ある節（3.5・3.8）への案内を書かせる。3.5・3.8 の見出しの番号は変えさせない
  - ポップアップの文字列は版のバッジだけで文字数も変わらないので、450px の新しい条件と E2E の追加は無い
- 外部の事実: `GITHUB_TOKEN` で起きたイベントは新しい実行を作らない（https://docs.github.com/en/actions/concepts/security/github_token 、2026-12-24 確認）。`GITHUB_TOKEN` で作った PR の作成者が github-actions[bot] と表示されること（https://docs.github.com/en/enterprise-server@3.23/admin/release-notes 、2026-12-24 確認）。GitHub App のトークンで作った PR の作成者の表示名は未確認のため、文書には書かせない
- 確かめたこと: 新しいテスト 65 件のうち 50 件が、文書がまだ無いことで落ち、15 件（陰性・衛生・既存の節が残ること）が通る。`tests/test-hygiene.test.ts` は通る。関係する既存テスト 7 ファイル（spec-integrity・release-docs・release-version・release-docs-privacy-notices・release-docs-resubmit-domestic・report-lint・display-output-golden）は 223 件すべて通る。`npx tsc --noEmit` は誤りなし
- 未解決: なし

## T06 実装  (2026-12-24 11:45)
- 変更ファイル: package.json, package-lock.json, public/manifest.json, src/detection/rules/index.ts, src/background/service-worker.ts, src/popup/popup.ts, src/dashboard/dashboard.ts, src/export/markdown.ts, src/export/csv.ts, popup.html, dashboard.html, README.md, docs/DETECTION_SPECIFICATION.md, docs/MAINTENANCE_GUIDE.md, docs/CHROME_WEB_STORE_GUIDE.md
- 判断したこと:
  - `package.json`・`package-lock.json`（ルートと `packages[""]` の 2 か所のみ）・`public/manifest.json`（4 つ目の数字なし）・`RULES_VERSION`・各所の予備の文字列・HTML バッジ・`README.md` のバッジ/目次/見出し・`docs/DETECTION_SPECIFICATION.md` の対象バージョンを `1.8.6` へ統一した。技術の版（AngularJS の `1.8.3` 等）およびコメント内の `v1.8.5` 参照は変更していない
  - `README.md` の生成部分（カバレッジ表）の外かつ `## セキュリティ・プライバシー設計` の末尾に「WordPress のプラグインの照合（Wordfence Intelligence のデータ）」の節を設け、アセット URL（`?ver=`）からの版推定、要確認（Needs Review）表示、テーマ非照合、同梱データによるローカル照合、出典（Wordfence Intelligence・Defiant・MITRE・`THIRD_PARTY_NOTICES.md`）、および CSV 書き出しにおける著作権表示の扱い（リンク列のみ出力し共有時は `THIRD_PARTY_NOTICES.md` の表示を添える旨）を記載した。F03 行も合わせて更新した
  - `docs/DETECTION_SPECIFICATION.md` の生成部分（§3）の外について、§6.1 の WordPress 行から「脆弱性DB照合は対象外」を除去して §6.7 参照とテーマ非照合に書き直し、新しく `### 6.7 WordPress のプラグインの版の推定と照合（v1.8.6）` を追加して、版の推定規則 1〜6（9 つの同梱ライブラリ置き場、`?ver=`、多数決・最大値不使用等）、`compareWordPressVersions`（`version_compare` 順序と末尾 `.0` 同値扱い）、Service Worker での `chrome.runtime.getURL('data/wordpress-plugins.json')` 読み込み、5 状態・`informational` 除外・上位 10 件・全版対象・本体への非加算、および `SEC-WP-PLUGIN-CVE`（`warning` / `low`・`library-security`・`findingId` 順不同）を記載した
  - `docs/MAINTENANCE_GUIDE.md` に `### 2.11 WordPress のプラグインの脆弱性データ（plugins.json）の更新 (v1.8.6)`（`wordpress-plugins.mjs` の `--fetch` / `--input` / `--check`、Secret `WORDFENCE_API_KEY`、失敗時の前回保持と終了コード 2・`major` 分類、`notice` 変更時の規約読み直し等）を追加し、3.8 に `github-actions[bot]` 時の GitHub App 未設定と 3.5・3.8 への案内を追記し、5.3 に `8 MiB`（80% 警告）および `dist/` の 3 MB 上限からの WordPress 用データ除外を追記した（既存見出し 3.5・3.8 や 2 MB・3 MB の記載は維持）
  - `docs/CHROME_WEB_STORE_GUIDE.md` の詳細な説明直下に、推定した版による要確認表示を断定せず説明する 1 文の追記案を追加した（既存の CMS の例は維持）
  - `PRIVACY_POLICY.md` および `THIRD_PARTY_NOTICES.md` は T05 で確認・更新済みのため変更しなかった
- 外部の事実:
  - `GITHUB_TOKEN` による PR の作成者表示（`github-actions[bot]`）と後続ワークフローの扱い — https://docs.github.com/en/actions/concepts/security/github_token 、https://docs.github.com/en/enterprise-server@3.23/admin/release-notes （2026-12-24、設計メモ T06 から引用）
  - `wordpress-plugins.mjs` の終了コード・`major` 条件・8 MiB 上限と Wordfence Intelligence / MITRE の利用条件 — https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/ （2026-12-23〜24、設計メモ T06 から引用）
  - PHP `version_compare` の順序規則 — https://www.php.net/manual/ja/function.version-compare.php （設計メモ T03・T06 から引用）
- 確かめたこと: `node ./node_modules/typescript/bin/tsc --noEmit`（終了コード 0）、`node scripts/check-links.mjs`（合格）。Vitest 全件実行・ビルド・`spec:generate`・`reports:lint` は未実行（後続スクリプトで確認予定）
- 未解決: なし

## REPORT 完了報告書  (2026-12-24 11:48)
- 変更ファイル: docs/dev/v1.8.6/COMPLETION_REPORT.md（新規）
- 判断したこと:
  - `docs/dev/v1.8.6/REPORT_TEMPLATE.md` をもとに `docs/dev/v1.8.6/COMPLETION_REPORT.md` を作成し、`TODO(報告書)` をすべて解消した
  - 数値・件数・サイズ・DB 情報・WordPress 用データ・モデル名は `REPORT_DATA.json`・`check-result.json`・`.agy-out/kit-summary.json`・`.agy-out/env.txt`・`.agy-out/diffstat.txt`・`scripts/ci/check-size.mjs` 出力から正確に転記した（モデル名は `env.txt` の一般名表記に統一し製品名を使用せず）
  - §8 の画面確認項目すべてに確認用 URL と期待表示を設計メモ・指示書 §6 から転記し、外部の事実の URL・確認日一覧も §8 に転記した
  - §10 の夜間停止タスクは `WORKLOG.md`・`kit-summary.json` より「なし」と記録し、T01 の再試行（`implAttempts: 2 / retries: 1`）および T04 の所要時間（`195 分`）の事実を併記した。各申し送り項目はテンプレートの要点に沿って記載した
- 外部の事実: なし（既存の設計メモ・WORKLOG・計測結果からの転記のみ）
- 未解決: なし（E2E 実行および §8 の目視・未解決確認事項は人間が確認）
