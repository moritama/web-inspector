# v1.8.7 作業記録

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

## T01 設計  (2026-12-30 06:42)
- 変更ファイル: docs/dev/v1.8.7/design/T01.md, tests/advisory-unscored-pipeline.test.mjs（新規）, tests/advisory-unscored-display.test.ts（新規）, tests/advisory-pipeline.test.mjs, tests/advisory-db-invariants.test.ts
- 判断したこと:
  - 生成の 7 通り（重大度 4 種類・重大度なし・MAL-・点数あり）を合成のスナップショットで確かめる。重大度が 4 種類以外（UNKNOWN）は「重大度なし」と同じ扱い（unscored）。MAL- は別名の GHSA の ID でも入らず、重大度・点数が無くても unscored ではなく malware で数える。CVSS v4 だけの記録は v4 から計算せず重大度だけで収録する
  - 重大度の日本語は critical「緊急」・high「高」・medium「中」・low「低」。テストが文字どおりに見るのは指示書の例の「高」だけ
  - 「CVSS なし（重大度 …）」は、点数を出している所（ポップアップの記録のカード）だけに出す。Markdown（点数を出していない）と CSV（最大値の列）は、仮の点数・null・NaN を出さないことだけを確かめる（点数のある記録の出力を変えず、保存済みの出力を守るため）
  - ダッシュボードのバッジは、最大の点数が無いとき件数だけ（今の仮の 6.1 をやめる）
  - 「準備のコミットの DB の記録が変わらない」は、手元のスナップショットから重大度を消した DB と消さない DB を作って比べるテストにした（Vitest から Git の履歴は読まない）
  - 既存テストの期待値の変更は、指示書が挙げた 3 件だけ（設計メモ「期待値を変えた既存テスト」）
- 外部の事実: GHSA の OSV 形式の重大度は database_specific.severity — https://github.com/github/advisory-database（2026-12-30）／重大度は Low・Moderate・High・Critical の 4 段階 — https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database/about-the-github-advisory-database（2026-12-30）／OSV の ID 接頭辞 MAL は Malicious Packages、severity の type は CVSS_V2・V3・V4・Ubuntu — https://ossf.github.io/osv-schema/（2026-12-30）
- 未解決: 準備のコミットの DB そのものとの比較は総合チェック C13・C13b と人の確認に任せる。ポップアップ 450px の E2E は、点数の無い記録のページが test-server に入る T04 で足す（仕様は T01 の設計メモ）
- テストレビューへの対応: 採用 6 件・却下 0 件（詳細は設計メモ「テストレビューへの対応」）
  - 並び順の境界（点数 0 と点数なし）のテストを、照合・sortAdvisoriesByPriority・生成に足した
  - 出力の検査で、小数点の落ちた仮の点数（CVSS 5・CVSS 6・"maxCvss": 5）も探すようにし、点数の無い medium だけの通りを足した。検査の関数自体のテストも足した
  - 検証で、点数が null で重大度が無い（undefined・null・空文字）記録を拒否するテストを足した
  - ダッシュボードのライブラリのセキュリティの表のバッジを直接確かめるテストを足した
  - 設計メモ「仕様の解釈 5」を直した（生成の並べ替えは今のまま KEV を見ない。準備のコミットの DB の順を変えないため）
  - 既存テストの期待値はこれ以上変えていない

## T01 実装  (2026-12-30 06:54)
- 変更ファイル: scripts/advisories/lib/osv.mjs, scripts/advisories/build-db.mjs, scripts/advisories/diff-db.mjs, scripts/validate-advisories.mjs, src/detection/advisory.ts, src/shared/advisory-display.ts, src/popup/render.ts, src/dashboard/render.ts
- 判断したこと:
  - `osv.mjs` でグループ化前に `MAL-` 接頭辞（`id` と `aliases`）を `malware` として除外し、点数が無く `databaseSeverity` が `CRITICAL` / `HIGH` / `MODERATE` / `LOW` の記録は `cvssScore: null`・`scoreSource: 'GHSA severity (no CVSS v3)'` で収録する（同一代表 ID に複数記録がある場合は最も重い重大度を採用）
  - `build-db.mjs` では `cvssScore === null` のとき `deriveSeverity` を呼ばず記録の `severity` を使い、点数ありの記録のキー順は維持した。並べ替えは `compareCvssScoreDesc` で数値あり（`0` を含む）を先・`null` を後にし、KEV 比較は追加しない
  - `diff-db.mjs` の Markdown 出力で `cvssScore ?? 'なし'` とし、`validate-advisories.mjs` では `cvssScore === null` に対して 4 種の重大度と決まった `scoreSource` のみ検証する
  - `advisory.ts` で仮の点数（9.8 / 7.5 / 6.0 / 3.5 / 5.0）を廃止して `cvssScore: null` のまま返し、`maxCvss` は有限数値の最大値（無ければ `null`）にした
  - `advisory-display.ts` に `formatAdvisoryCvssLabel` を追加し、`sortAdvisoriesByPriority` で数値あり（`0` を含む）を `null` / `undefined` より先にした
  - `popup/render.ts` の記録カードで `cvssScore` が無い場合は `CVSS なし（重大度 …）` を出し（`0` の扱いは変更しない）、`dashboard/render.ts` の技術一覧バッジは仮の `6.1` をやめて `maxCvss > 0` のときだけ `(CVSS x)` を出すようにした
- 外部の事実: 設計メモ T01 の記載を引用 — OSV `database_specific.severity`（https://github.com/github/advisory-database 2026-12-30）／4 段階の重大度（https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database/about-the-github-advisory-database 2026-12-30）／OSV スキーマと `MAL-` 接頭辞（https://ossf.github.io/osv-schema/ 2026-12-30）
- 未解決: なし（DB 再生成・全体テスト・lint は後続スクリプトが実行。`./node_modules/.bin/tsc --noEmit` は通過）

## T02 設計  (2026-12-30 07:08)
- 変更ファイル: docs/dev/v1.8.7/design/T02.md（新規）、tests/js-library-runtime-versions.test.ts（新規）、tests/js-library-url-versions.test.ts（新規）、tests/js-library-version-snapshots.test.ts（新規）、tests/fixtures/js-library-versions/snapshot-detections.json（新規。スナップショットの検出結果の期待値）
- 判断したこと:
  - 本物の `fetchRuntimeVersions` を呼び、`chrome.scripting.executeScript` の偽物が `func` をソースの文字列から作り直して `node:vm` の偽のページで実行する。ページのライブラリは呼び出しと書き換えを記録する Proxy で包み、戻り値は `structuredClone` を通す（1 つで完結・呼ばない・書き換えない・通信しない・文字列か null だけを返す、を確かめる）
  - 実装の方針として `fetchRuntimeVersions` を named export にする。テストは名前で取り出すので、実装の前も型検査は通る
  - 11 の変数のキーは §5.1 の ID。エンジンは `rule.id` で引く。T03 で足す 6 技術は、同じ ID の合成のルールで確かめた。ID `ckeditor` の「CKEditor」には `ckeditor4` の版を付けない（§5.1）
  - URL の版は、今ある技術（Axios・Chart.js・DataTables・TinyMCE）の script の URL だけを T02 で扱う（jsDelivr・unpkg・cdnjs・DataTables の公式の配布元）。§4.3 の URL の行は T03 の技術なので T03 で確かめる。CKEditor の URL の版も T03
  - H4 は、今ある技術（Chart.js・Axios）で、変数と URL の版が違えば 2 つの版になることを確かめた
  - スナップショットの検出結果の期待値は、実装の前のコードで同じ手順から作った（13 サイト。対象のライブラリの URL・変数は無いので、変わらないのが正しい）
  - 既存テストの期待値は変えていない。`tests/service-worker.test.ts` の検証の `toEqual`（キーを足さない）と、`tests/spec-integrity.test.ts` の `RUNTIME_VERSION_TECH_IDS` の写し（生成スクリプトの一覧を T02 で変えない）を、実装の担当への注意に書いた
  - expectRed: runtime のテストは 48 件すべて失敗（export が無い）。export だけを一時的に足すと 25 件失敗・30 件成功で、失敗の理由は機能が無いこと（一時的な変更は戻した）。URL のテストは 15 件失敗・11 件（陰性）成功。スナップショットのテストは 14 件成功
- 外部の事実: Chrome の `executeScript`（https://developer.chrome.com/docs/extensions/reference/api/scripting 2026-12-30）、各ライブラリの版の変数（TinyMCE・CKEditor 4・Chart.js・axios・jQuery UI・jQuery Migrate・Handlebars・DOMPurify・Underscore・Next.js の公式の文書とソース 2026-12-30）、CDN の URL の形（jsDelivr・unpkg・cdnjs・Tiny Cloud・CKEditor CDN 2026-12-30）。URL は設計メモの「外部の事実」の表
- 未解決: README のカバレッジ表の「実行時バージョン取得 (MAIN world)」は、生成スクリプトとテストの写しが今の 6 技術のまま（T03 か T07 で同時に直す）。DataTables の版の変数と公式の配布元の URL の形は、一次資料の文字で確かめられず、指示書 §4.1・§4.2 に従った。`InjectionResult.result` に直列化できない値を返したときの扱いは文書に無く、文字列か null だけを返す設計にした
- テストレビューへの対応: 採用 5 件・却下 0 件。異常な値のテストに正しい版を持つ技術を置いた（2 件）、自サイトの任意のパスの URL の陰性 3 件を足した、注入の回数が 1 回であることを確かめた、`executeInspection` がエンジンに検証済みの `validatedVersions` を渡すことを設計メモに明記した。既存テストの期待値は変えていない。対応の後の実装前の結果は、runtime のテストが 48 件失敗・7 件成功、URL のテストが 15 件失敗・14 件成功（詳細は設計メモの「テストレビューへの対応」）

## T02 実装  (2026-12-30 07:17)
- 変更ファイル: src/background/service-worker.ts, src/detection/engine.ts, src/detection/rules/frontend.json
- 判断したこと:
  - `fetchRuntimeVersions` を named export とし、MAIN world に渡す `func` 内で完結する `str` / `isFn` ヘルパーで各読み取りを個別に `try` で囲み、`typeof v === 'string'` だけを返すことで、getter・Proxy 例外の切り分けとページ関数非呼び出し・非書き換えを保証した
  - 既存 7 キーに加え 11 キー（`nextjs`, `axios`, `tinymce`, `ckeditor4`, `datatables`, `chartjs`, `jquery-ui`, `jquery-migrate`, `handlebars`, `dompurify`, `underscore`）を読み取り、`tinymce` は両方が文字列のときだけ連結、`underscore` と `lodash` は `_.cloneDeep` の有無で切り分けた
  - `CKEDITOR.version` の最初の空白より前の切り出しは拡張側（`fetchRuntimeVersions` の戻り値処理）で行い、空になれば `null` にした
  - `executeInspection` から `detectionEngine.detect` へ未検証の `runtimeInfo.versions` ではなく検証済みの `validatedVersions` を渡すように変更した（検証パターン・キー一覧は既存の `toEqual` テストを守るため変更なし）
  - `engine.ts` の実行時バージョンチェックを `RUNTIME_VERSION_SPECS` で整理し、既存 6 技術の根拠名・表示ラベル・重みを維持したまま 11 キーの `runtime` 根拠（重み 100・確信度 `high`）を追加した（`ckeditor` には `ckeditor4` の値を付けない）
  - `frontend.json` の既存 4 技術（`datatables`, `chartjs`, `axios`, `tinymce`）の `script` シグナルにのみ、配布元の決まった URL 形式（`/@<版>/`、`/ajax/libs/<名前>/<版>/`、`//cdn.datatables.net/<版>/`）に限定した `versionRegex` を追加した
- 外部の事実: 設計メモ T02 の記載を引用 — Chrome `executeScript`（https://developer.chrome.com/docs/extensions/reference/api/scripting 2026-12-30）／各ライブラリの版変数（TinyMCE・CKEditor 4・Chart.js・axios・jQuery UI・jQuery Migrate・Handlebars・DOMPurify・Underscore・Next.js の公式文書とソース 2026-12-30）／CDN URL の形（jsDelivr・unpkg・cdnjs・Tiny Cloud 2026-12-30）。DataTables の版変数と公式配布元 URL は設計メモに従い指示書 §4.1・§4.2 の確認値を使用
- 未解決: なし（`./node_modules/.bin/tsc --noEmit` は通過。`npm run spec:generate` と全体テストは後続スクリプトが実行）

## T03 設計  (2026-12-30 07:49)
- 変更ファイル: docs/dev/v1.8.7/design/T03.md（新規）、tests/js-library-detection-rules.test.ts（新規）、tests/test-server-js-libraries.test.ts（新規）、tests/helpers/page-runtime.ts（新規。ページの inline script を node:vm の偽のページで実行し、本物の fetchRuntimeVersions で読む補助）、tests/fixtures/dom-signal-fixtures.ts（ckeditor4・ckeditor5 のフィクスチャを追加）
- 判断したこと:
  - 新しいルールは 10（ckeditor4・ckeditor5・jquery-ui・jquery-migrate・jquery-validation・handlebars・dompurify・underscore・select2・swiper）。ID と表示名は §5.1 の表のとおり。照合は今の aliases の仕組み（表示名の小文字）で効くことを catalog.json で確かめた。CKEditor 5・jQuery Migrate・「CKEditor」はどの製品にも当たらない
  - 「CKEditor」（ID ckeditor）は dom のシグナルを持たず ckeditor.js の script だけにする（.cke は CKEditor 4、.ck-editor は CKEditor 5 に移す）。CKEditor 4 か 5 が出たら「CKEditor」を出さない処理を engine.ts に足す。CKEditor 5 は版を取らない（検出だけ。版を見せると照合したと誤解されるおそれ）
  - 版は §4.2 の配布元の形（cdnjs・jsDelivr・unpkg・code.jquery.com・cdn.ckeditor.com）と `<名前>-<版>.js` から。メジャーだけ・メジャーとマイナーだけは版にしない。?ver= は /wp-includes/js/ の下の jQuery UI・jQuery Migrate・Underscore だけで、WordPress 本体の版（同じページで WordPress として出た版）と同じ値は使わない（engine.ts に足す）
  - CSS のファイル名（jquery-ui・select2・swiper）は重み 40 の補助。単独では確信度 40 < 50 で一覧に出ない。script と一緒なら 85 + round(40 × 0.2) = 93
  - 提案のルールの JSON を設計メモに全文で載せた。src/ を変えずに、テストの側でルールの一覧を差し替えて流し、新しいテスト 133 件のうち 123 件が通り、残り 10 件はエンジンの変更（「CKEditor」を出さない・WordPress 本体の版）が要るものだけであることを確かめた。試作のページで test-server のテスト 42 件が通った。影響しそうな既存のテスト（rule-reachability・js-library-*・detection・interstitial・review-v1.6.5-acceptance・wp-plugin-version-estimate・service-worker・test-server-wp-plugins*）も通った
  - 既存のスナップショット 13 件には、足すシグナルの文字列が 1 つも無い（検索して 0 件）。増える検出は 0 件で、T02 のスナップショットの期待値は変えない。test-server の既存のページ /wp-plugins では Swiper（版不明）が新しく出るが、そのページのテストは WordPress だけを見るので変わらない
  - test-server の 2 ページの本文（HTML）を設計メモに書いた。ヘッダーは Content-Type だけ、script[src] はすべて type="text/plain"、外部の link・img などは置かない。/js-libraries の jQuery UI 1.12.1・Axios 1.6.0 は T04 の目視にもそのまま使える
  - 既存テストの期待値は変えていない
  - expectRed: tests/js-library-detection-rules.test.ts は 100 件失敗・33 件成功（失敗はルールが無い・CKEditor が分かれていないため。成功は陰性と aliases の確認）。tests/test-server-js-libraries.test.ts は 35 件失敗・7 件成功（失敗はページが無いため）
- 外部の事実: CKEditor 4 の外枠の class（ckeditor4 の core/creators/themedui.js 2026-12-30）、CKEditor 5 の外枠の class（ckeditor5 の boxededitoruiview.ts 2026-12-30）、CKEditor 5 の CDN の形（ckeditor.com のクイックスタート 2026-12-30）、cdnjs の名前と URL の形（cdnjs.com 2026-12-30）、jQuery の公式の配布元（releases.jquery.com 2026-12-30）、npm の配布物のファイル名（jsDelivr 2026-12-30）、WordPress 本体の同梱ライブラリのパスと版（WordPress の script-loader.php 2026-12-30）。URL は設計メモの「外部の事実」の表
- 未解決: README のカバレッジ表の「実行時バージョン取得 (MAIN world)」は、生成スクリプトの RUNTIME_VERSION_TECH_IDS と tests/spec-integrity.test.ts の写しが今の 6 技術のまま（T03 の変更してよい場所に生成スクリプトが無い。T07 で同時に直す）。E2E（scripts/test-e2e-smoke.mjs）は T03 の変更してよい場所に無いため、/js-libraries をポップアップで開いて横にはみ出さない（scrollWidth > clientWidth + 1 が偽）ことを確かめるケースは T04 で足す案とした
- テストレビューへの対応: 採用 4 件・却下 0 件。名前の前に別の語が付いた別のパッケージ（my-jquery-migrate・my-jquery-ui・vue-select2・vue-awesome-swiper・select2-bootstrap-5-theme）の版を付けない陰性と、候補が複数のケースを足し、提案の jQuery UI・jQuery Migrate の正規表現に名前の境界を足した。WordPress 同梱と同じファイル名をテーマ・プラグインの下に置いた `?ver=` の陰性と、`/wp-includes/js/` の下の 2 つの数だけの `?ver=` の陰性を足した。8 技術それぞれに、自サイトの版付きのディレクトリから版を取らない陰性を足し、jQuery UI・jQuery Migrate の `versionRegex` がディレクトリ名から版を取らないように直した。自サイトの `/ckeditor/4.16.0/ckeditor.js` が「CKEditor」（版不明）として出て、CKEditor 4・5 にならないことを足した。既存テストの期待値は変えていない。対応の後の実装前の結果は、tests/js-library-detection-rules.test.ts が 115 件失敗・40 件成功。提案のルールでは 145 件が通り、残る 10 件はエンジンの変更が要るもの（詳細は設計メモの「テストレビューへの対応」）

## T03 実装  (2026-12-30 08:40)
- 変更ファイル: src/detection/rules/frontend.json, src/detection/engine.ts, test-server/server.mjs
- 判断したこと:
  - `src/detection/rules/frontend.json` の `ckeditor` ルールから `dom` シグナル（`.ck-editor, .cke`）を削除し、`ckeditor.js` の `script` シグナルのみを残したうえで、`ckeditor4`・`ckeditor5` および 8 技術（`jquery-ui`・`jquery-migrate`・`jquery-validation`・`handlebars`・`dompurify`・`underscore`・`select2`・`swiper`）のルールを追加した（設計メモの JSON 仕様どおり。`ckeditor5` に `versionRegex` は付けず、補助 CSS シグナルは重み 40 とした）
  - `src/detection/engine.ts` に `suppressGenericCkeditor` を追加し、`consolidateCandidates` の直後・50% しきい値フィルタの前で、`CKEditor 4` または `CKEditor 5` が検出された場合は判別不能用の「CKEditor」を除去するようにした
  - `src/detection/engine.ts` に `isWpBundledLibraryVersionDistinctFromCore` を追加し、`jquery-ui`・`jquery-migrate`・`underscore` の `/wp-includes/js/` 配下の `?ver=` が同じページで検出された `WordPress` 本体の版と一致する場合は `scriptVersion` として採用しない（検出のみ・版不明とする）ようにした（`cms.json` が `frontend.json` より先に評価されるルール順を前提）
  - `test-server/server.mjs` の `TEST_PAGES` とリクエストハンドラーに `/js-libraries` と `/js-libraries-unknown` を追加した。ヘッダーは `Content-Type: text/html; charset=UTF-8` のみとし、外部ホストのスクリプトは `type="text/plain"`、版定義は `/js-libraries` の inline script のみに置いた
- 外部の事実: 設計メモ T03 の記載を引用 — CKEditor 4 の外枠 class（https://raw.githubusercontent.com/ckeditor/ckeditor4/master/core/creators/themedui.js 2026-12-30）、CKEditor 5 の外枠 class（https://raw.githubusercontent.com/ckeditor/ckeditor5/master/packages/ckeditor5-ui/src/editorui/boxed/boxededitoruiview.ts 2026-12-30）、CKEditor 5 CDN（https://ckeditor.com/docs/ckeditor5/latest/getting-started/installation/cloud/quick-start.html 2026-12-30）、CKEditor 4 CDN・cdnjs・jsDelivr（https://cdn.ckeditor.com/ 、https://cdnjs.com/libraries/ckeditor 、https://cdn.jsdelivr.net/npm/ckeditor4@4.22.1/ 2026-12-30）、各ライブラリの cdnjs / jsDelivr / jQuery 公式配布元（https://cdnjs.com/ 、https://releases.jquery.com/ 、https://cdn.jsdelivr.net/npm/ 2026-12-30）、WordPress 同梱ライブラリ登録（https://raw.githubusercontent.com/WordPress/WordPress/master/wp-includes/script-loader.php 2026-12-30）
- 未解決: なし（`./node_modules/.bin/tsc --noEmit`、`frontend.json` の JSON 構文検査、`node --check test-server/server.mjs` は通過。`npm run spec:generate`・全体テスト・`reports:lint` は後続スクリプトが実行）

## T04 設計  (2026-12-30 08:49)
- 変更ファイル: docs/dev/v1.8.7/design/T04.md（新規）、tests/js-library-advisory-matching.test.ts（新規。114 件）、tests/fixtures/display-outputs/cve-mixed.csv（PHP の行の 1 セル）、tests/display-output-golden.test.ts（先頭のコメントに保存済みの出力を変えた記録を足しただけ。期待値の処理は変えていない）
- 判断したこと:
  - CKEditor 4 の -lts は、照合の関数の中で、製品の設定（DB のキー ckeditor4 に detectedVersionSuffix: '-lts'）がある製品だけ、比べるときに版の末尾の -lts を除く。戻り値の版・記録の中身は元のまま。version-matcher は変えない。§5.2 の表は、元の範囲を準備のコミットの stripRangeSuffix に通して DB の範囲にしてから確かめる。ほかの 12 製品と jQuery は、該当する記録が satisfiesVersionRange とちょうど同じことで「変更の前後で同じ」を確かめる
  - axios は製品の設定（needsReviewOnMatch）で、該当 1 件以上のとき Needs Review・「要確認 n 件」。指摘は今の SEC-CVE-<技術名> の付け方で 1 つの版につき 1 件、warning / low（KEV があっても low。KEV の印は残す）。内訳の重大度・CVSS は元のまま。候補が複数（2 つの版）のとき、技術の状態は Needs Review にする（今は一番古い版の状態になる）
  - Next.js は製品の設定の findingNote で、指摘の description に注記を足す。39 件の合成の DB で、上位 5 件＋「ほか 34 件」（39 − 5 = 34）と、履歴に保存するレポートが 512 × 1024 = 524,288 バイト以内で 39 件を落とさないことを確かめる（今の実装で通る）
  - 版不明（H5）: 今の CSV の「該当CVE/GHSA識別子」の列が、版不明（Needs Review）でも「収録 DB 上は該当なし」と出していることを見つけた（13 製品すべてで再現）。T04 で直す（同じ行の statusLabel を入れる）。保存済みの出力 cve-mixed.csv の PHP の行も同じ文面に直した（期待値を変えた既存テスト）。display-output-golden の cve-mixed の csv の 2 件は実装の後に通る
  - 「照合した製品の数・出典」は、製品ごとの「収録 n 件・取得元」が DB と合うことと解釈した。13 製品に 1〜13 件の別々の件数を入れた DB で確かめる
  - axios を CVE の件数（vulnerableLibraryCount）に数えるかは指示書に無い。今の要確認の指摘（ディストリ・WordPress プラグイン）に合わせて数えないことを推奨し、テストでは見ない
  - 製品ごとの設定（axios・ckeditor4・nextjs）の値を設計メモの JSON に書いた。catalog.json は変更禁止なので、設定は src に置く
  - E2E（/js-libraries のポップアップで技術一覧・Axios の詳細・Axios の指摘の詳細がはみ出さない）の仕様を設計メモに書いた（実装の工程で足す。実行は人）
  - expectRed: tests/js-library-advisory-matching.test.ts は 27 件失敗・87 件成功（失敗は -lts 4・axios 9・版不明の CSV 13・Next.js の注記 1。成功は陰性・今の動きの固定・表示とサイズ）。tsc --noEmit と test-hygiene は通る
- 外部の事実: CKEditor 4 の LTS の版の形（4.23.0-lts〜4.25.2-lts）と、4.22.x がオープンソースの最後の版であること（https://raw.githubusercontent.com/ckeditor/ckeditor4/refs/heads/master/CHANGES.md 2026-12-30）。範囲の書き方の混在と今の比較の誤りは指示書 §5.2（人とチャット側で確認）
- 未解決: なし（axios を vulnerableLibraryCount に数えるかは推奨だけ。人が別の扱いを望むならテストは影響しない）

## T04 実装  (2026-12-30 08:56)
- 変更ファイル: src/detection/advisory-product-policy.ts（新規）, src/detection/advisory.ts, src/detection/engine.ts, src/shared/advisory-display.ts, src/export/csv.ts, src/popup/render.ts, src/dashboard/render.ts, src/background/service-worker.ts, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - `src/detection/advisory-product-policy.ts` に製品キー（`ckeditor4` / `axios` / `nextjs`）ごとの照合ポリシー（`detectedVersionSuffix` / `needsReviewOnMatch` / `findingNote`）を集約し、`advisory.ts` に DB キーを引く `getAdvisoryProductPolicy` を追加した（テスト用 DB 差し替え `setTestAdvisoryDatabase` に対応）
  - `src/detection/advisory.ts` の `matchOfflineAdvisories` 手順 4 で、`ckeditor4` のみ比較時に検出版の末尾 `-lts` を除いて `satisfiesVersionRange` に渡し、戻り値の `version`・EOL 照合・記録内容は元のまま維持した。`version-matcher.ts` は変更していない
  - `axios` など `needsReviewOnMatch: true` の製品で該当が 1 件以上あるときは `matchStatus` を `'Needs Review'`、`advisoryStatusLabel` を `要確認 ${count} 件（収録 ...）` とし、該当 0 件は `'Not Affected'`、版不明は従来のまま維持した
  - `src/detection/engine.ts` の `detect()` で、`Potentially Affected` のインスタンスが無い場合は `Needs Review` かつ `advisories.length > 0` のインスタンスを優先して技術の状態・ラベルを組み立てるようにした
  - `src/shared/advisory-display.ts` で `advisories.length > 0` かつ `advisoryMatchStatus === 'Needs Review'` のときに `要確認 ${count} 件` を返すようにし、`popup/render.ts` と `dashboard/render.ts` で「既知脆弱性あり」「該当なし」「安全」を出さずに要確認表示となるよう更新した
  - `src/export/csv.ts` で、該当記録が無くディストリ版・古い形式・収録対象外のいずれでもない場合に `Needs Review` / `Unknown Version` / 版不明なら `displayInfo.statusLabel` を「該当CVE/GHSA識別子」列へ出力し、「収録 DB 上は該当なし」が出ないように修正した
  - `src/background/service-worker.ts` の `executeInspection` で、`Needs Review` かつ該当記録あり（axios）のときは 1 版につき 1 件の指摘を `status: 'warning'`・`severity: 'low'`・`observed` に「要確認」と記録の最大重大度（KEV があれば KEV 表記）を含めて生成し、`vulnerableLibraryCount` には加算しないようにした。また `Potentially Affected` を含む該当指摘の `description` 末尾に `findingNote`（axios・Next.js）を追記した
  - `scripts/test-e2e-smoke.mjs` に `/js-libraries` のポップアップ表示・モーダル・セキュリティ一覧（Axios の low バッジ）・横はみ出し検証（`scrollWidth > clientWidth + 1`）を追加した
- 外部の事実: 設計メモ T04 の記載を引用 — CKEditor 4 の LTS 版表記（https://raw.githubusercontent.com/ckeditor/ckeditor4/refs/heads/master/CHANGES.md 2026-12-30）
- 未解決: なし（`./node_modules/.bin/tsc --noEmit` および `node --check scripts/test-e2e-smoke.mjs` は通過。`npm test`・`npm run build`・`npm run reports:lint`・E2E 実機実行は後続スクリプト・確認工程で実施）

## T05 設計  (2026-12-30 13:38)
- 変更ファイル: docs/dev/v1.8.7/design/T05.md（新規）、tests/evidence-url-version-suffix.test.ts（新規。24 件）、tests/wordpress-auth-cookie.test.ts（新規。30 件）、tests/shopify-own-domain-detection.test.ts（新規。43 件）、tests/test-server-shopify-own-domain.test.ts（新規。7 件）、tests/hosted-ec-detection.test.ts（Shopify のルールの全体一致を、元の 3 つのシグナルが残ることに変えた）、tests/fixtures/display-outputs/wordpress-legacy-ga.json・wordpress-legacy-ga.csv（根拠 2 件の `%20(v6.4.3)` を ` (v6.4.3)` に）、tests/display-output-golden.test.ts（先頭のコメントに記録を足しただけ）
- 判断したこと:
  - H10 の原因は `src/storage/history.ts` の `maskUrlsInText` が「URL で始まる文字列」全体を `new URL()` に通すこと。クエリが無いと空白が `%20` になり、クエリがあると「 (v版)」ごと消える。最初の空白の前までを URL として扱い、後ろは残す仕様にした。JSON・CSV の書き出しも `sanitizeReportUrls` を通るので、保存済みの出力 wordpress-legacy-ga の json・csv が変わる（ポップアップ・ダッシュボード・Markdown はもとから「URL (v6.4.3)」）。期待値を変えた既存テストとして記録した
  - 「保存済みの履歴は書き換えない」は、読み込み時に直して書き戻す移行をしないことと解釈した。読むだけでは storage に書かない、新しく保存しても前からある履歴の `%20(v…)` は前のまま、をテストする（直した後の仕様では空白の無い文字列は変わらないので自然に満たす）
  - WordPress の Cookie は本体の `wp_cookie_constants()` で名前の規則を確かめ、`^wordpress_(?:logged_in_|sec_)?[0-9a-f]{32}$` を authentication にする。`wordpress_rec_`・`wordpressuser_`・`wordpresspass_` は指示書に無いので範囲の外（変えない）。陰性の 4 つは今 general で、テストで確かめた
  - Shopify の「自サイトの /cdn/shop/」は、ルールの正規表現でページのホストと比べられないため「URL のパスの先頭が /cdn/shop/」と解釈した（Shopify の文書「ページを返したドメインの /cdn のパス」）。重みはカラーミーショップにそろえた（script 85・link 80・Cookie 75。単独で 50% 以上）
  - 画面の新しい文言は無い。E2E は足さない。450px の見え方は目視確認に入れた
  - expectRed: 新しい 4 ファイルは 48 件失敗・58 件成功（失敗は機能が無いこと。成功は陰性と今の動きの固定）。display-output-golden の wordpress-legacy-ga の json・csv の 4 件も実装の前は落ちる。hosted-ec-detection（153 件）・test-hygiene・report-lint・cookies・wp-plugin-display・wp-plugin-history は通る。`tsc --noEmit` は通る
- 外部の事実: WordPress の Cookie の名前の規則（https://raw.githubusercontent.com/WordPress/WordPress/master/wp-includes/default-constants.php 2026-12-30）、PHP の md5 の返り値（https://www.php.net/manual/en/function.md5.php 2026-12-30）、WordPress の Cookie の説明（https://developer.wordpress.org/advanced-administration/wordpress/cookies/ 2026-12-30）、Shopify の Cookie `_shopify_essential`（https://www.shopify.com/legal/cookies 2026-12-30）、Shopify のアセットの `/cdn` のパス（https://shopify.dev/docs/storefronts/themes/best-practices/performance/platform 、https://shopify.dev/docs/api/liquid/filters/asset_url 2026-12-30）
- 未解決: なし（ほかのホストの `/cdn/shop/` を読み込むページも Shopify と出るが、それも Shopify の店のアセットなので誤検知としない。テストでは決めていない）
- テストレビューへの対応: 採用 2 件・却下 0 件。shopify-own-domain-detection の script の陽性で、ページと別のホストの `/cdn/shop/` を期待していた 1 件を、ページと同じホストに替えた（仕様の「自サイト」に合わせ、ほかのホストはテストで決めない）。wordpress-auth-cookie の陰性に `wordpress_`・`wordpress_foo_<hex32>`・`wordpress_other_<hex32>`・`wordpress_test_cookie_<hex32>` を足した（緩い判定を弾く）


## T05 実装  (2026-12-30 13:48)
- 変更ファイル: src/storage/history.ts, src/security/cookies.ts, src/detection/rules/cms.json, test-server/server.mjs
- 判断したこと:
  - `src/storage/history.ts` の `maskUrlsInText` で、前後の空白を除いた文字列が `http(s)://` で始まる場合は最初の空白文字の前までを URL として `stripUrlQueryAndFragment` に通し、空白から後ろ（注記や文中の後続 URL）には文中の URL 置き換えだけを適用して結合するようにした（空白が無い場合は全体を通すため、既保存履歴の `%20(v…)` やパス中の `%20` はデコードせず保持され、クエリ内の `+` 等も従来どおり除去される）
  - `src/security/cookies.ts` に `KNOWN_COOKIE_NAME_PATTERNS` を追加し、小文字化した Cookie 名に対して `/^wordpress_(?:logged_in_|sec_)?[0-9a-f]{32}$/` が一致する場合に `authentication`（`confidence: 'high'`、`ambiguous: false`、`matchedRules: ['known-pattern:authentication']`）を返すようにした（`wordpress_` プレフィックスは追加せず、`wordpress_test_cookie`・`wordpress_foo`・`wp-settings-*`・32 桁以外の境界値は従来どおり `authentication` にしない）
  - `src/detection/rules/cms.json` の `shopify` ルールの `signals` 末尾に、自サイトの `/cdn/shop/` 配下の `script`（重み 85）・`link`（重み 80）と Cookie `_shopify_essential`（重み 75）の 3 シグナルを追加した（既存の 3 シグナルおよび description 等は変更していない）
  - `test-server/server.mjs` の `TEST_PAGES` とリクエストハンドラーに `/cms-shopify-own-domain` を追加した。`Set-Cookie: _shopify_essential=…; Path=/cms-shopify-own-domain; HttpOnly; SameSite=Lax`（Domain 属性なし）と自サイトの `/cdn/shop/` の `link`・`script`（`type="text/plain"`）を配置し、`cdn.shopify.com` や外部ホストへの参照を含めないようにした
- 外部の事実: 設計メモ T05 の記載を引用 — WordPress の Cookie 定数規則（https://raw.githubusercontent.com/WordPress/WordPress/master/wp-includes/default-constants.php 2026-12-30）／PHP の `md5()` の返り値（https://www.php.net/manual/en/function.md5.php 2026-12-30）／WordPress の Cookie 説明（https://developer.wordpress.org/advanced-administration/wordpress/cookies/ 2026-12-30）／Shopify ストアの Cookie `_shopify_essential`（https://www.shopify.com/legal/cookies 2026-12-30）／Shopify アセットの `/cdn/shop/` パス（https://shopify.dev/docs/storefronts/themes/best-practices/performance/platform 、https://shopify.dev/docs/api/liquid/filters/asset_url 2026-12-30）
- 未解決: なし（`./node_modules/.bin/tsc --noEmit`、`cms.json` の JSON 構文検査、`node --check test-server/server.mjs` は通過。`npm run spec:generate`・全体テスト・`reports:lint` は後続スクリプトが実行）

## T06 設計  (2026-12-30 13:54)
- 変更ファイル: docs/dev/v1.8.7/design/T06.md（新規）、tests/ci-mermaid-check.test.ts（新規。25 件）、tests/advisory-db-update-verify-nvd.test.ts（新規。18 件）。既存テストの期待値は変えていない
- 判断したこと:
  - verify-nvd は「Test & build」の `run:` の中で、npm test・build と独立に実行し、どれかが 0 以外なら `tests_passed=false`（ステップは 0 で終わり、PR の作成に進む。ジョブの失敗は今の SHOULD_FAIL_JOB のまま）。「PR の本文に使うログ」は pr-plan の `--test-log` に渡す `$RUNNER_TEMP/test-output.log` と解釈し、そこに verify-nvd の標準出力と標準エラーを追記する。pr-plan は T06 で変えてよい場所に無いので変えない（tests_passed=false なら db:tests-failing を付ける今の動きをテストで固定）
  - 週次の手順は、run: の中身をワークフローから取り出し、偽の npm・node を PATH に置いて、本番の既定のシェルと同じ `bash -e`（pipefail なし）で実行して確かめる。`| tee` で終了コードを取る書き方は本番で失敗が見えなくなるので、テストで落ちる
  - Mermaid の検査は `scripts/ci/check-mermaid.mjs`。公開 API は `extractMermaidBlocks`・`checkMermaidSources`。対象は `git ls-files -z -- '*.md'`。行は図の開きの囲みから閉じの囲みまでの範囲を許す（mermaid のエラーの行の数え方に頼らない）。図が 0 個なら 0 で終わる
  - 設計の時点で、happy-dom の上の mermaid 13.0.0 の `parse` が指示書の NG の例を拒否し、OK の例を通すこと、リポジトリの管理下の 35 図（100 ファイル中 19 ファイル）がすべて通ることを実測した（過去の版の記録を直す必要は無い）
  - mermaid が配布物に入らないことは、devDependencies のままであることと、拡張機能のソースが読み込まないことで確かめる。dist の中身は古い dist が残ると誤るのでテストでは見ず、総合チェック C56 に任せる
  - expectRed: ci-mermaid-check は 18 件失敗・7 件成功、advisory-db-update-verify-nvd は 7 件失敗・11 件成功（失敗はどれも機能が無いこと）。ci-workflow・advisory-db-update-workflow・wordpress-plugins-ci・advisory-db-size-diff-workflow・ci-db-chunks・test-hygiene は通る。`tsc --noEmit` は通る
- 外部の事実: GitHub Actions の既定のシェル `bash -e {0}`（https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax 2026-12-30）、`$GITHUB_OUTPUT` の書式（https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands 2026-12-30）、mermaid.parse の戻り値と例外（https://mermaid.js.org/config/usage.html 2026-12-30）、happy-dom の Window（https://github.com/capricorn86/happy-dom/wiki/Window 2026-12-30）、CommonMark のコードの囲み（https://spec.commonmark.org/0.31.2/#fenced-code-blocks 2026-12-30）、git ls-files の -z と pathspec（https://git-scm.com/docs/git-ls-files 、https://git-scm.com/docs/gitglossary 2026-12-30）
- 未解決: なし（actionlint は既存の ci-workflow・advisory-db-update-workflow のテストが実行する。設計の時点のこの環境では actionlint があり、今の 2 つのワークフローで通った）
- テストレビューへの対応: 採用 6 件・却下 0 件
  - 採用: 検査のスクリプトがブラウザ・ネットワークを使わず happy-dom と動的な import('mermaid') を使うことの静的なテスト（3 件）／自己確認で globalThis に置いた値を afterAll で戻し、checkMermaidSources の前に戻っていることを確かめる前提のテスト／CLI の誤りの終了コードを 1 で確かめる（2 件）／図の無い Markdown だけのリポジトリで CLI が 0 で終わるテスト／HTML の script src・public/ の確認と、os.tmpdir() への実際の Vite ビルドの出力に mermaid の目印が無いことのテスト（目印の自己確認つき）／verify-nvd に --online を付けないテスト（偽のコマンドも --online 付きなら失敗する）
  - 上の「dist の中身はテストでは見ない」の判断は、os.tmpdir() に作ったビルドの出力を見ることで改めた（古い dist は見ない）
  - expectRed（対応の後）: ci-mermaid-check は 22 件失敗・11 件成功、advisory-db-update-verify-nvd は 8 件失敗・11 件成功。test-hygiene は通る。`tsc --noEmit` は通る

## T06 実装  (2026-12-30 14:06)
- 変更ファイル: scripts/ci/check-mermaid.mjs（新規）, package.json, .github/workflows/ci.yml, .github/workflows/advisory-db-update.yml
- 判断したこと:
  - `scripts/ci/check-mermaid.mjs` に `extractMermaidBlocks`（CommonMark 0.31.2 のコードフェンス規則に準拠し、別言語フェンス内の記述を除外、字下げ・BOM・CRLF を処理）と `checkMermaidSources`（初回のみ `happy-dom` の `Window` / `Document` 等を `globalThis` に設定して `import('mermaid')` を動的に読み込み、`mermaid.parse()` を実行）を実装した。図が 0 件のときは `happy-dom` / `mermaid` を読み込まずに空配列を返すようにした
  - CLI では `git ls-files -z -- '*.md'` で日本語パスを含む管理下の Markdown のみを対象とし、構文エラーがあれば `<file>:<line>: <message>` を標準エラーに出して終了コード 1（`git` 失敗時は 2）、誤り無しなら 0 とし、終了時に `activeWindow?.happyDOM?.close?.()` で後始末するようにした
  - `package.json` の `scripts` に `"test:mermaid": "node scripts/ci/check-mermaid.mjs"` を追加し、`mermaid` は `devDependencies` のまま・`src/` 等からは読み込まない構成を維持した
  - `.github/workflows/ci.yml` の `verify` ジョブにおいて `Check bundled data sources and licenses` の後・`CI-01 Guard` の前に `Check Mermaid diagrams in Markdown` ステップを追加した（`continue-on-error` や `|| true` なし、`db-release-rehearsal` には追加せず、`permissions` も不変）
  - `.github/workflows/advisory-db-update.yml` の `Test & build` ステップ内で `npm test` の後・`npm run build` の前に `npm run advisories:verify-nvd`（`--online` なし）をパイプを使わず独立実行し、出力を `$RUNNER_TEMP/test-output.log` に追記、3 つとも 0 のときだけ `tests_passed=true`（それ以外は `tests_passed=false`）を `$GITHUB_OUTPUT` に 1 回出力するようにした
- 外部の事実: 設計メモ T06 の記載を引用 — GitHub Actions の既定シェル `bash -e {0}`（https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-syntax 2026-12-30）／`$GITHUB_OUTPUT` の書式（https://docs.github.com/en/actions/reference/workflows-and-actions/workflow-commands 2026-12-30）／`mermaid.parse()` の戻り値と例外（https://mermaid.js.org/config/usage.html 2026-12-30）／`happy-dom` の `Window`（https://github.com/capricorn86/happy-dom/wiki/Window 2026-12-30）／CommonMark コードフェンス規則（https://spec.commonmark.org/0.31.2/#fenced-code-blocks 2026-12-30）／`git ls-files -z` と pathspec（https://git-scm.com/docs/git-ls-files 、https://git-scm.com/docs/gitglossary 2026-12-30）
- 未解決: なし（`./node_modules/.bin/tsc --noEmit`、`node --check scripts/ci/check-mermaid.mjs`、`actionlint .github/workflows/ci.yml .github/workflows/advisory-db-update.yml`、および対象ファイル群に対する `checkMermaidSources`（35 図すべて通過）は確認済み。CLI の `git ls-files` はサンドボックス内の制約で `EPERM` となるため、`vitest` 全体実行は後続スクリプトが実施）

## T07 設計  (2026-12-30 14:20)
- 変更ファイル: docs/dev/v1.8.7/design/T07.md（新規）、tests/release-docs-js-libraries.test.ts（新規。146 件）、tests/spec-integrity.test.ts（カバレッジ表の比較の中の、実行時の版を取る技術の一覧に 11 の ID を追加）
- 判断したこと:
  - 衛生チェックの「1.8.7 で通る」は、版 1.8.6 の T06 と同じく、package.json の版と次のパッチ版の両方でリポジトリのテストの違反が 0 件、と言い直した。版の一致は既存のテスト（spec-integrity・release-docs・release-version）が見る。test:links は release-docs-privacy-notices、Mermaid の検査は ci-mermaid-check の既存のテストが見る（重ねて書かない）
  - `scripts/generate-spec-catalog.mjs` の `RUNTIME_VERSION_TECH_IDS` が版 1.8.6 までの 6 つのままで、README のカバレッジ表で Next.js などの「バージョン特定」が `-` になり、表の注記と合わない。指示書の「カバレッジ表は spec:generate」を、生成された表が実際と合うこと、と読み、§4.1 の 11 の技術を足すことを実装の方針にした。既存の spec-integrity の同じ一覧も 11 足した（期待値の変更。実装で生成の一覧を直すまで 1 件落ちる）
  - README は生成部分の外に「CVSS なし」と axios を含む節を求め、13 製品・変数と URL・版不明は照合しない・axios は要確認で low と Node.js・「CVSS なし（重大度」・点数を作らない・CKEditor 5 は照合しない、と陰性（断定する語・「CVSS null」「CVSS 0」）を見る
  - DETECTION_SPECIFICATION は §3 の外で、`jQuery.ui.version`（変数）・`/ajax/libs/`（URL）・`-lts`・`ckeditor5` を含む節にそれぞれの要点の語があることを見る
  - MAINTENANCE_GUIDE は、製品の足し方（catalog.json と aliases の節）、2.2 の CVSS の無い記録の決まり、verify-nvd の失敗（コードブロックの外）、Mermaid の検査を見る
  - PRIVACY_POLICY の今の文は、ページの JavaScript の変数から版を読むことを書いていないので足りないと判断し、日本語と英語で 1 項ずつ足す方針にした（文面は人が承認する）。陰性として、第 4 章の権限の表が manifest と同じことを見る
  - 設計の時点の実行: 新しいファイルは 116 件失敗・30 件成功（失敗は文書と生成の一覧がまだ無いこと）。spec-integrity はカバレッジ表の 1 件が失敗。release-docs 系・release-version・test-hygiene の 293 件は通る。`npx tsc --noEmit` は通る
- 外部の事実: 新しく確かめた外部の値は無い。文書に書く値は T01〜T06 の設計メモの表（GitHub の重大度と `database_specific.severity`、OSV の `MAL`、11 の変数、jsDelivr・unpkg の範囲、CKEditor 4 の `-lts`、CKEditor 5 の class と CDN、mermaid.parse）とリポジトリのコードから取る
- 未解決: PRIVACY_POLICY に足す 1 項の文面は人の承認が要る（完了報告書の人の確認に書く）

## T07 実装  (2026-12-30 14:25)
- 変更ファイル: package.json, package-lock.json, public/manifest.json, popup.html, dashboard.html, src/detection/rules/index.ts, src/background/service-worker.ts, src/popup/popup.ts, src/dashboard/dashboard.ts, src/export/markdown.ts, src/export/csv.ts, scripts/generate-spec-catalog.mjs, README.md, docs/DETECTION_SPECIFICATION.md, docs/MAINTENANCE_GUIDE.md, PRIVACY_POLICY.md, docs/CHROME_WEB_STORE_GUIDE.md
- 判断したこと:
  - 拡張機能の版を `1.8.7` に統一した（`package.json`、`package-lock.json` の 2 箇所、`public/manifest.json` は 4 つ目の数字なしの `1.8.7`、`RULES_VERSION`、各フォールバック文字列、HTML バッジ、README のバッジ・目次・見出し、仕様書の対象バージョン。コメントの `v1.8.6` や AngularJS の版 `1.8.3` は変更していない）
  - `scripts/generate-spec-catalog.mjs` の `RUNTIME_VERSION_TECH_IDS` に実行時変数対応の 11 技術（`nextjs`, `axios`, `tinymce`, `ckeditor4`, `datatables`, `chartjs`, `jquery-ui`, `jquery-migrate`, `handlebars`, `dompurify`, `underscore`）を追加し、コメントを `src/background/service-worker.ts` の `fetchRuntimeVersions` に合わせた（生成部分の表は後続スクリプトの `npm run spec:generate` で再生成するため手編集していない）
  - `README.md` の「セキュリティ・プライバシー設計」配下に「JS ライブラリの版の取得と照合（v1.8.7）」の節を追加し、照合 13 製品、変数・URL からの取得、版不明・CKEditor 5・jQuery Migrate の非照合、Axios の要確認（low）と Node.js 関連の理由、「CVSS なし（重大度 …）」で点数を作らない方針を記載した（断定する語と仮の CVSS 表記は「」で囲み、地の文での断定を避けた）
  - `docs/DETECTION_SPECIFICATION.md` の §6.8 として、11 技術の実行時変数と例外捕捉・検証規則（1〜32 文字・文字列・非呼び出し・非書き換え）、`CKEDITOR.version` の空白前切り出し、`_.cloneDeep` による Underscore/Lodash 区別、配布元 URL パターン・メジャー指定除外・名前境界・`?ver=` と `/wp-includes/js/` 例外、複数版と版不明、CKEditor 4/5 の区別と `-lts` 末尾除去比較を追記した
  - `docs/MAINTENANCE_GUIDE.md` に 2.2 ⑤（CVSS なし記録の採用順・4 段階変換・CVSS v4 非計算・`MAL-` 除外）、2.12（照合する製品の足し方）、3.9（週次ジョブの `verify-nvd` 失敗時の PR 作成とログ・`db:tests-failing`）、5.6（`scripts/ci/check-mermaid.mjs` と `test:mermaid`・引用符による修正例）を追記した
  - `PRIVACY_POLICY.md` 第 2 章の日英それぞれに、調査実行時にページの変数から既知の JS ライブラリの版の文字列だけを読み取り、関数呼び出し・値書き換え・外部送信を行わない旨の 1 項を追加した（第 4 章の権限の表は変更していない）
  - `docs/CHROME_WEB_STORE_GUIDE.md` に、JS ライブラリの照合について断定を避けた説明文追記案（1 文）を追加した
- 外部の事実: 設計メモ T07 および T01〜T06 の記載を引用 — GitHub Advisory Database OSV `database_specific.severity`（https://github.com/github/advisory-database 2026-12-30）／4 段階の重大度（https://docs.github.com/en/code-security/security-advisories/working-with-global-security-advisories-from-the-github-advisory-database/about-the-github-advisory-database 2026-12-30）／OSV スキーマ `MAL-`（https://ossf.github.io/osv-schema/ 2026-12-30）／各ライブラリの実行時変数・CDN URL・CKEditor 4 `-lts`・CKEditor 5 class・`mermaid.parse` の仕様（各 URL は設計メモ T07「外部の事実」の表 2026-12-30）
- 未解決: `PRIVACY_POLICY.md` に追記した 1 項の文面は人の承認が必要（`npm run spec:generate`・全体テスト・`reports:lint` は後続スクリプトが実行）
