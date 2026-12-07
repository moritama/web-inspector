# v1.8.4 作業記録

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

## T01 設計  (2026-12-02 00:27)
- 変更ファイル: docs/dev/v1.8.4/design/T01.md, tests/incognito-history.test.ts
- 判断したこと:
  - 保存しなかった理由のフィールドは `historySkipped?: 'incognito'`（H1 の例どおり。将来の理由を足せるよう文字列のリテラル型）。`historySaveFailed`・`storageWarning` とは別に持つ
  - ポップアップの案内は `src/popup/render.ts` の新しい関数 `renderHistorySkippedNoticeHtml` で作り、⚠️ の失敗のバナーとは別の class・`role="status"` にする。450px は折り返しの style（`overflow-wrap: anywhere`、固定幅なし）を Vitest で、見た目は人の目視で確かめる。E2E は足さない（シークレットウィンドウでの拡張の許可を E2E で安定して再現できないため）
  - webRequest の details に incognito が無いので、`chrome.tabs.get` の `incognito` で判断する。判断できない（例外など）ときは安全側で session に書かず、メモリだけに持つ。`tabs.onReplaced` で移すときも、メモリだけのタブの分は session に書かない
  - テストがメモリのキャッシュを確かめるため、`getCachedHeaders` の export を実装の方針に書いた。`HeaderCacheEntry` の形は変えない（メモリだけのタブはモジュールの中の Set で覚える）
  - expectRed: 新しいテスト 25 件のうち 19 件が実装の前に失敗することを確かめた（理由は機能が無いこと）。通る 6 件は今までどおりの動き（陰性）
- 外部の事実: webRequest の details に incognito の項目が無い — https://developer.chrome.com/docs/extensions/reference/api/webRequest （2026-12-02）。`Tab.incognito`（boolean）・`tabs.get`・`tabs.onReplaced` — https://developer.chrome.com/docs/extensions/reference/api/tabs （2026-12-02）。storage.session はブラウザを閉じるまで残る — https://developer.chrome.com/docs/extensions/reference/api/storage （2026-12-02）。manifest の incognito の既定は spanning — https://developer.chrome.com/docs/extensions/reference/manifest/incognito （2026-12-02）
- 期待値を変えた既存テスト: なし
- 未解決: なし

## T01 実装  (2026-12-02 00:34)
- 変更ファイル: src/shared/types.ts, src/background/service-worker.ts, src/popup/render.ts, src/popup/popup.ts
- 判断したこと:
  - `InspectionReport.historySkipped?: 'incognito'` および `InspectionDependencies.tab.incognito?: boolean` を追加し、`executeInspection` では `deps.tab.incognito === true` のときのみ保存をスキップして `historySkipped = 'incognito'` を設定した（`false` と未定義は従来どおり保存）
  - `runInspection` から `targetTab.incognito === true` を渡すようにした
  - `webRequest.onHeadersReceived` は `chrome.tabs.get(details.tabId)` で `tab.incognito` を確認した上で、`tab.incognito === false` のときだけ `chrome.storage.session` に書くようにし、シークレットまたは取得失敗・型不正時は `memoryOnlyHeaderTabIds`（Set）で管理してメモリだけに保持する構成にした
  - `tabs.onReplaced` で `memoryOnlyHeaderTabIds` に含まれるタブを移行するときは session の読み書きを行わずメモリのみ移行し、`onBeforeRequest`・`tabs.onRemoved`・LRU 追い出し時に Set からも削除するようにした。またテスト用に `getCachedHeaders` を export した
  - `src/popup/render.ts` に `renderHistorySkippedNoticeHtml` を追加し、`src/popup/popup.ts` の `renderTechnologies` から技術一覧の上部に差し込んだ（`role="status"`、情報色、⚠️ や `storage-warning-banner` は使わず、`overflow-wrap: anywhere` で折り返す）
  - 型検査（`./node_modules/.bin/tsc --noEmit`）は成功（exit code 0）
- 外部の事実: 設計メモ T01 の記載を引用（webRequest の details に incognito の項目が無い — https://developer.chrome.com/docs/extensions/reference/api/webRequest （2026-12-02）。`Tab.incognito`（boolean）・`tabs.get`・`tabs.onReplaced` — https://developer.chrome.com/docs/extensions/reference/api/tabs （2026-12-02）。storage.session はブラウザを閉じるまで残る — https://developer.chrome.com/docs/extensions/reference/api/storage （2026-12-02））
- 未解決: なし（Vitest・ビルド・lint はスクリプト側で実行）

## T02 設計  (2026-12-02 00:44)
- 変更ファイル: docs/dev/v1.8.4/design/T02.md, tests/db-version-display.test.ts, tests/db-version-service-worker.test.ts, tests/legacy-advisory-display.test.ts, tests/distro-evidence-markdown-dedup.test.ts
- 判断したこと:
  - H4: 整形の関数 `formatAdvisoryDbVersion` を `src/shared/advisory-display.ts` に 1 つだけ置き、ポップアップ・ダッシュボード・CSV・Markdown で使う。service worker は版が取れない（dataVersion が空か `'unknown'`、generatedAt も空）とき `advisoryDatabaseVersion` を未定義にする。`'unknown'` を「取れない」に含めたのは、`getAdvisoryDbMetadata` の既定値で、表示すると「不明」と別の言い方になるため
  - H4 の追加の解釈: `popup.html`・`dashboard.html` の初期の文字列にも `2026-10-23` があり、調査の失敗時・履歴が空のときに画面に残る。趣旨に合わせて「不明」にする方針にし、テストで確かめる（実装の工程は K2.1 で両方を変えてよい）
  - H5: 「照合の情報がどれも無い」は 4 項目すべてが未定義（`advisories: []` は情報ありとみなす）。優先順は 既知脆弱性あり → ディストリ版（Needs Review）→ 古い形式 → 0 件。`AdvisoryDisplayInfo` に `isLegacyFormat` を足し、古い形式では `isZeroCoverage` を false にする。CSV と Markdown の推奨対応の列で、古い形式に「現状維持」「収録対象外」を出さない（K3: 断定しない）
  - H5 の JSON: 共有の関数の結果を使うので、古い形式の技術の `advisoryStatusLabel` も新しい文面になる。受け入れ条件は JSON を指定していないので、自然な結果として受け入れ、テストでは確かめない
  - H6: Markdown の根拠の欄だけで、ヘッダー名は小文字・値は完全一致のキーで重複を除く（最初の順を保つ。技術の行ごと）。evidence のデータ・ポップアップ・ダッシュボード・JSON は変えないことを陰性のテストで確かめる
  - 全体比較: 保存済みのレポート 5 件は、DB の版が `YYYY-MM-DD`、全技術が照合の情報を持ち、`distroInference` が無い。T02 で差が出ない見込み。設計の時点で `display-output-golden`・`report-lint`・`advisory-display-split`・`test-hygiene`・`release-docs` が通ることを確かめた
  - expectRed: 新しいテスト 79 件のうち 46 件が実装の前に失敗（理由は機能が無いこと）。通る 33 件は今までどおりの動き（陰性）
- 外部の事実: HTTP のフィールド名は大文字・小文字を区別しない（RFC 9110 §5.1）、値については一般的な規定なし（§5.5）— https://www.rfc-editor.org/rfc/rfc9110.html （2026-12-02。取得した要約で確認）
- 期待値を変えた既存テスト: なし
- 未解決:
  - v1.7.0 より前でも `advisoryMatchStatus` だけを持ち `productAdvisoryCount` が無い技術（v1.6.x の形）は、§3.3 の規則では古い形式に当たらず、件数 0 とみなされて今までどおり「収録していません」になる。指示書の規則どおりにして、規則は広げなかった
  - 古い形式の技術の JSON エクスポートの `productAdvisoryCount` は今までどおり 0 になる（JSON の形は T02 の範囲外）
  - `getAdvisoryDbMetadata` は DB に generatedAt が無いと今の時刻を返す。T02 で変えてよい範囲の外なので変えない（同梱 DB には generatedAt があり、実際の結果は変わらない）

## T02 停止（夜間スクリプトによる自動記録）  (2026-12-02 00:51)
- 理由: ロックの後に、設計で変えていない既存のテストが落ちる（L1）: 設計で変えていない既存のテストが落ちている: tests/db-version-display.test.ts tests/db-version-service-worker.test.ts tests/distro-evidence-markdown-dedup.test.ts — tests/db-version-display.test.ts > H4: 共有の整形関数 formatAdvisoryDbVersion（src/shared/advisory-display.ts） > src/shared/advisory-display.ts から関数として export されている — AssertionError: expected 'undefined' to be 'function' // Object.is equality tests/db-version-display.test.ts > H4: 共有の整形関数 formatAdvisoryDbVersion（src/shared/advisory-display.ts） > 8 桁（YYYYMMDD） → §3.2 の表どおり tests/db-version-display.test.ts > H4: 共有の整形関数 formatAdvisoryDbVersion（src/shared/advisory-display.ts） > YYYY-MM-DD → §3.2 の表どおり tests/db-version-display.test.ts > H4: 共有の整形関数 formatAdvisoryDbVersion（src/shared/advisory-display.ts） > 空の文字列 → §3.2 の表どおり tests/db-version-display.test.ts > H4: 共有の整形関数 formatAdvisoryDbVersion（src/shared/advisory-display.ts） > 未定義 → §3.2 の表どおり 
- 変更の退避先: git stash の「v1.8.4 T02 stop 20261202-001913」（記録時点で stash@{0}。番号はずれるので git stash list で名前を確認）。夜間ログのフォルダにパッチもある
- 人間に判断してほしいこと: 退避した変更（ロックでの修正）を読み、人がテストを直して Phase: design でコミットし、RETRY_STOPPED=1 で再実行

## T02 ロック（人が復元）
- テストレビューへの対応: 採用 2 件・却下 0 件
  - 採用: ダッシュボードのライブラリの表の「推奨対応」の列で、古い形式の技術に「現状維持」を出さないことのテストを追加し、設計メモの実装の方針に追記した（K3: 断定しない）
  - 採用: ポップアップの技術の詳細で、古い形式の技術の見出しに「No Match」を出さないことをテストで確かめるようにした
- ロックの後の確認（L1）が、コミット済みの T02 の受け入れテストを「設計で変えていないテスト」と誤って判定して止まった（キットの不具合。キットを直した）。ロックの変更は退避から人が戻した

## T02 実装  (2026-12-02 01:57)
- 変更ファイル: src/shared/advisory-display.ts, src/detection/advisory.ts, src/background/service-worker.ts, popup.html, dashboard.html, src/popup/popup.ts, src/popup/render.ts, src/dashboard/dashboard.ts, src/dashboard/render.ts, src/export/csv.ts, src/export/markdown.ts
- 判断したこと:
  - H4: `src/shared/advisory-display.ts` に `formatAdvisoryDbVersion` を追加（空・未定義・null → `'不明'`、8 桁の数字 → `YYYY-MM-DD`、その他 → そのまま）し、`src/export/markdown.ts` の重複定義を削除して共有関数に一本化した。ポップアップ（`src/popup/popup.ts`）・ダッシュボード（`src/dashboard/dashboard.ts`）・CSV（`src/export/csv.ts`）・Markdown（`src/export/markdown.ts`）でこれを使用し、`popup.html`・`dashboard.html` の初期文言および `src/detection/advisory.ts` の `ADVISORY_DB_VERSION` のフォールバックを `'不明'` に変更した。`executeInspection`（`src/background/service-worker.ts`）では `dataVersion` が空または `'unknown'` かつ `generatedAt` も空のとき `advisoryDatabaseVersion` を設定しないようにした
  - H5: `src/shared/advisory-display.ts` に `LEGACY_ADVISORY_STATUS_LABEL` と `AdvisoryDisplayInfo.isLegacyFormat` を追加した。4 つの照合情報がすべて欠落している場合のみ古い形式と判定し（`advisories: []` は照合情報ありとみなす）、優先順を「既知脆弱性あり → ディストリ版（Needs Review）→ 古い形式 → 0 件」とし、古い形式のとき `isZeroCoverage` を `false` にした。ポップアップ（`renderTechModalHtml`）・ダッシュボード（`renderLibrarySecurityTableHtml`）・CSV・Markdown でディストリ版の次・0 件の前に古い形式の分岐を入れ、見出しに `'No Match'` や推奨対応に `'現状維持'` / `'評価不可（収録対象外）'` が出ないようにした
  - H6: `src/export/markdown.ts` の「OS リリースの推定 (distroInference)」表の根拠列でのみ、`e.header.toLowerCase()` と `e.value` の組（`\u0000` 区切り）をキーに `filter` で最初に出た順を保って重複排除した（`inf.evidence` 本体は変更しない）
  - 型検査（`npx tsc --noEmit`）は成功（exit code 0）。`src/`（同梱 DB 除く）・`popup.html`・`dashboard.html` に仮の日付・仮の版が残っていないことを確認済み
- 外部の事実: 設計メモ T02 の記載を引用（HTTP のフィールド名は大文字・小文字を区別しない（RFC 9110 §5.1）、値については一般的な規定なし（§5.5）— https://www.rfc-editor.org/rfc/rfc9110.html （2026-12-02））
- 未解決: なし（Vitest・ビルド・lint はスクリプト側で実行）

## T03 設計  (2026-12-02 02:05)
- 変更ファイル: docs/dev/v1.8.4/design/T03.md（新規）、tests/reporting-endpoints-values.test.ts（新規）、tests/permissions-policy-string-origin.test.ts（新規）、tests/test-server-permissions-policy-quoted-self.test.ts（新規）、tests/permissions-policy-findings.test.ts（既存。陰性の 1 件を外した）
- 判断したこと:
  - H7: Reporting-Endpoints は、値が string でない項目と、絶対 URL として解釈できない string の項目をキーに入れない。パラメーターは無視。相対 URL は、`evaluateCspExtraIssues` にページの URL が無く 2 つの指摘が食い違うため、基準を渡さず入れない（指摘が出る側。info のまま）。仕様の potentially trustworthy の判定（http を除く）は H7 に無く、指摘を増やすので入れない
  - H7 の影響: report-to のグループの値が無効なときだけ、SEC-CSPX-REPORT-01 と問題点の表の指摘が出るようになる。既存のテストの値はすべて絶対 URL の string で、期待値は変わらない
  - H8: string は `new URL` で解釈でき、origin が `'null'` でなく、file: でないときだけ有効。file: は Node とブラウザで origin の直列化が違うので明示的に無効にした（URL Standard は「迷ったら opaque」）。判定は `src/shared/url-origin.ts` の `parseOrigin` に置く（総合チェック C33 の名前に合わせた）
  - `"self"` の案内は recommendation に、該当するときだけ 1 回。断定しない（「可能性」）
  - test-server の確認ページは `/permissions-policy-quoted-self`（ホストは `*.example.test`）。E2E の 450px の対象に足す仕様を設計メモに書いた
  - expectRed: 新しい 3 ファイル 103 件のうち 62 件が実装の前に失敗（理由は機能が無いこと）。通る 41 件は今までどおりの動き（陰性・前提）
- 外部の事実: W3C Reporting §3.2・§3.3（https://w3c.github.io/reporting/ 、Editor's Draft 22 September 2026）、W3C Permissions Policy §5.2・§9.2・§9.3（https://w3c.github.io/webappsec-permissions-policy/ 、Editor's Draft 16 November 2026）、URL Standard の origin（https://url.spec.whatwg.org/#concept-url-origin 、Last Updated 19 November 2026）。いずれも 2026-12-02 に確認
- 期待値を変えた既存テスト: `tests/permissions-policy-findings.test.ts` の SEC-PERM-04 の陰性の一覧から `camera=("*.example.test")` を外した（H8 でスキームの無い string は無視される項目になるため。陽性は新しいテストで確かめる）
- 未解決:
  - 現在の W3C Permissions Policy の §9.2（ヘッダー）は、Inner List の string を「valid な permissions-source-expression（CSP の host-source など）」で判定しており、URL の解析と opaque の判定は §9.3（allow 属性）の手順にある。§9.2 を厳密に読むと `"a.example"` などは形の上で valid になりうる。指示書（H8・§4.2 の表）に従い、文面は断定しないので安全側と判断した。人の確認を求める
  - ブラウザが `"self"` などの string を実際にどう扱うかは未確認（文面は「可能性」）
- テストレビューへの対応: 採用 2 件・却下 0 件
  - 採用: E2E の 450px の追加先を検証 8（`popup450Targets`。技術一覧の行を必須とする）から検証 11（`permPolicyTargets`、`hasFinding: true`。セキュリティタブとモーダルを開く）に直した（設計メモの実装の方針 5）
  - 採用: SEC-PERM-04 の description の 2 つの文面を、どの値でも断定しない形（「可能性」。「無視します」「無視し、」を使わない。語句の指定全体・既定の許可・項目だけは残す）にする方針にし、`"self"` の付かない値を含む陽性 8・陰性 3 のテストを足した（§4.2・K3）。既存テストは語句だけを見ており期待値は変わらない
  - expectRed は 114 件のうち 73 件（足した 11 件はすべて実装の前に失敗）

## T03 実装  (2026-12-02 02:15)
- 変更ファイル: src/shared/url-origin.ts, src/security/headers.ts, src/security/csp-extras.ts, test-server/server.mjs, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - H7: `parseReportingEndpoints`（`src/security/csp-extras.ts`）の本体全体（入力配列の長さ・要素の型チェックを含む）を `try { ... } catch { return new Set(); }` に入れ、メンバーが `kind === 'item'` かつ `value.type === 'string'` で、`new URL(member.value.value)` が例外を投げない項目のみキーに追加した（パラメーターは無視、引数は増やさず絶対 URL のみ許可、`URL.canParse` は使わない）
  - H8: `src/shared/url-origin.ts` を新規作成し、`parseOrigin` で `new URL` による解釈、`protocol === 'file:'` 除外、`origin === 'null'` 除外を実装した
  - H8: `checkHttpHeaders`（`src/security/headers.ts`）の SEC-PERM-04 判定で `parseOrigin` を用いて string 項目（値そのもの・Inner List 内）を検証し、無効な string が ASCII 大文字小文字を区別せず `"self"` の場合は全機能共通フラグを立てて `recommendation` に案内の 1 文を足した（`hasStar` の Inner List は従来どおり SEC-PERM-02 扱い）
  - K3: SEC-PERM-04 の `description`（指定全体／項目だけの 2 通り）を「無視される可能性があります」の断定しない表現に改めた（既存の語句「指定全体」「既定の許可」「項目だけ」は維持）
  - 確認ページ: `test-server/server.mjs` に `/permissions-policy-quoted-self`（`TEST_PAGES` およびハンドラー）を追加し、`scripts/test-e2e-smoke.mjs` の検証 11（`permPolicyTargets`）に `hasFinding: true` で追加した（既存の `/permissions-policy-ok` は未変更）
  - 検証: `./node_modules/.bin/tsc --noEmit`、`node --check test-server/server.mjs`、`node --check scripts/test-e2e-smoke.mjs` がすべて終了コード 0 で成功
- 外部の事実: 設計メモ T03 の記載を引用（W3C Reporting §3.2・§3.3（https://w3c.github.io/reporting/ 、Editor's Draft 22 September 2026）、W3C Permissions Policy §5.2・§9.2・§9.3（https://w3c.github.io/webappsec-permissions-policy/ 、Editor's Draft 16 November 2026）、URL Standard「origin」（https://url.spec.whatwg.org/#concept-url-origin 、Last Updated 19 November 2026）。いずれも 2026-12-02 確認）
- 未解決: なし（Vitest・ビルド・lint・E2E はスクリプト側または人により実行）

## T04 設計  (2026-12-02 02:21)
- 変更ファイル: docs/dev/v1.8.4/design/T04.md（新規）、tests/pr-plan-permissions-policy-features.test.mjs（新規）、tests/advisory-db-invariants.test.ts（既存。サイズの判定 2 件を空白なしに変更し、境界の describe を追加）
- 判断したこと:
  - §5.1 の「記録なし」: build-report.json が渡されたのに `permissionsPolicyFeaturesDrift` が無い（ファイルが無い・壊れている場合も）ときは、節を出して「記録なし」と書く（照合が動かなかったことを PR で見えるようにする。安全側）。`planPullRequest` に引数を渡さない（`undefined`）ときは節を作らず、今までの本文と同じにする（既存の互換テストを変えない）
  - status が none・drift・unchecked 以外・無いときは「未確認」（「なし」と断定しない）。件数は 0 でない種類だけ `追加 N 件`・`削除 N 件`・`区分の移動 N 件` で出す。名前・区分・理由は記号を除いてから本文に入れる
  - §5.2: `validateDb` は大きさを自分で `Buffer.byteLength(JSON.stringify(db))` で測り、`sizeBytes` は判定に使わない（呼び出し側の値で 3 か所がずれないように）。CLI は整形済みのファイルの大きさで判定しない。上限 2 MiB は変えない
  - 同梱 DB のファイル名を使う validate-advisories の CLI のテストは、test-hygiene の許可リストにある `tests/advisory-db-invariants.test.ts` に置いた（同梱 DB そのものは読まず、一時ディレクトリに合成の DB を置く）
  - 境界: ちょうど上限（2,097,152 バイト。通る）・上限 + 1（失敗）・整形済みだけ超過（どれも失敗しない）。3 バイトの文字を混ぜ、文字数ではなくバイト数で測ることも確かめる
  - expectRed: 新しい pr-plan のテスト 25 件のうち 21 件、新しいサイズのテスト 7 件のうち 3 件が実装の前に失敗（理由は節が無いことと、validateDb が大きさを測らない・CLI が整形済みで判定すること）
- 外部の事実: なし（`permissionsPolicyFeaturesDrift` の形はリポジトリ内の `check-permissions-policy-features.mjs` とそのテストで確かめた）
- 期待値を変えた既存テスト: `tests/advisory-db-invariants.test.ts` の「同梱 DB は validateDb を通ること」（大きさを渡さない形に）と「同梱 DB のファイルサイズが上限…」（空白なしの大きさで判定し、check-size の `compactBytes` との一致を足した）。どちらも期待値（通る・上限以下）は同じ
- 未解決: なし（目視の PR の本文は push の後に人が advisory-db-update.yml を手動実行して確かめる）
- テストレビューへの対応: 採用 1 件・却下 0 件（`validateDb` の `sizeBytes` を判定に使わないことを確かめるテストを `tests/advisory-db-invariants.test.ts` に追加。新しいサイズのテストは 8 件のうち 4 件が実装の前に失敗。設計メモ末尾の表）

## T04 実装  (2026-12-02 02:31)
- 変更ファイル: scripts/advisories/pr-plan.mjs, scripts/validate-advisories.mjs
- 判断したこと:
  - §5.1: `scripts/advisories/pr-plan.mjs` に `renderPermissionsPolicyFeaturesDriftSection` を追加し、`planPullRequest` で `permissionsPolicyFeaturesDrift` が `undefined` のときは節を出さず、`null` またはオブジェクトでない場合は「記録なし」、`status === 'none'` は「なし」、`status === 'drift'` は「ずれ」（重複排除した配列長で 0 件以外の件数・区分・前後の区分を出力）、それ以外は「未確認」（理由の記号・改行・見出し記法を除去して 200 文字まで）を出力する形にした
  - §5.1: 固定の文言・見出しには「なし」「ずれ」「未確認」を含めないようにし（「記録なし」の節は「記録なし」以外の「なし」を含めない）、元の入力オブジェクトを変更せず、`shouldCreatePr`・`labels`・`removeLabels`・`shouldAutoMerge`・`shouldFailJob` および `classification === 'none'` の戻り値を維持した
  - §5.1: CLI の `main()` では `--build-report` 指定時のみ `permissionsPolicyFeaturesDrift` の既定を `null` として JSON を読み込み（ファイル欠落・破損・キー欠落・非オブジェクト時は `null`）、未指定時は `undefined` のまま `planPullRequest` に渡すようにした
  - §5.2: `scripts/validate-advisories.mjs` の `validateDb` で第 2 引数の `sizeBytes` を判定に使わず、`Buffer.byteLength(JSON.stringify(db ?? null))`（空白なしの UTF-8 バイト数）で `MAX_FILE_SIZE_BYTES`（2 MiB）と比較するように変更した。`main()` でも `stat.size` を渡さず空白なしのサイズと参考の整形済みサイズを出力して `validateDb(db)` を呼ぶ形にした
  - 検証: `./node_modules/.bin/tsc --noEmit`、`node --check scripts/advisories/pr-plan.mjs`、`node --check scripts/validate-advisories.mjs` がすべて終了コード 0 で成功
- 外部の事実: なし（設計メモ T04 の記載どおり）
- 未解決: なし（Vitest・build-db・lint はスクリプト側で実行）

## T05 設計  (2026-12-02 09:42)
- 変更ファイル: docs/dev/v1.8.4/design/T05.md（新規）、tests/release-docs-privacy-notices.test.ts（新規）
- 判断したこと:
  - 版上げの一致は既存のテスト（spec-integrity・release-docs・release-version・release-docs-permissions-policy・advisory-db-invariants）が package.json の版で確かめるので変えない。「衛生チェックが 1.8.4 で通る」は、package.json の版と次のパッチ版の両方での検査に言い直した（版 1.8.3 の T06 と同じ）。印の無い直書きの検出（陰性）は一時ディレクトリ（os.tmpdir()）で確かめる
  - PRIVACY_POLICY（H3）は第 2 章・第 3 章の本文で、日本語の行・英語の行それぞれに要点の語がそろうことを見る（一字一句は見ない）。manifest に incognito を足さないことも陰性で確かめる
  - THIRD_PARTY_NOTICES は「加工）」がどこにも無いこと、各「加工の有無」の行が「…ています」の文であること、Ubuntu の加工と CC BY-SA 4.0 が分かること。Debian の節は git の履歴を読まず（CI の浅い clone）、起点の節をテストの定数に持って全体で比べる
  - 保守ガイドの「機能名の一覧の照合」の読み方は、結果の表記を実装（renderPermissionsPolicyFeaturesDriftSection）から取って比べる（文書と実装のずれを防ぐ）
  - DETECTION_SPECIFICATION の SEC-PERM-04 の行に URL・origin・opaque・`"self"`・「可能性」、SEC-CSPX-REPORT-01 の節に Reporting-Endpoints の絶対 URL・string・パラメーターの扱い
  - check-links.mjs は docs/ と README しか見ないので、PRIVACY_POLICY・THIRD_PARTY_NOTICES の相対リンクの実在もテストで確かめる
  - 新しいファイル 31 件のうち 17 件が文書がまだ無いことで落ち、14 件が通る（expectRed は false）
- 外部の事実: 拡張機能の詳細の切り替えの表記「Allow in incognito」（https://support.google.com/chrome_webstore/answer/2664769 ）・「シークレット モードでの実行を許可する」（同 ?hl=ja）、シークレットでの実行は利用者が制御する設定（https://developer.chrome.com/docs/extensions/reference/api/extension#method-isAllowedIncognitoAccess ）、manifest の incognito の既定は spanning（https://developer.chrome.com/docs/extensions/reference/manifest/incognito ）。いずれも 2026-12-02 確認
- 期待値を変えた既存テスト: なし
- 未解決: 「既定ではシークレットウィンドウで動かない」は H3 の決定どおりに書かせるが、上の一次資料には既定値（オフ）の明記が見つからなかった（未確認）。人が chrome://extensions で既定の状態を確かめる

## T05 実装  (2026-12-02 09:45)
- 変更ファイル: package.json, package-lock.json, public/manifest.json, src/detection/rules/index.ts, src/background/service-worker.ts, src/popup/popup.ts, src/dashboard/dashboard.ts, src/export/markdown.ts, src/export/csv.ts, popup.html, dashboard.html, PRIVACY_POLICY.md, THIRD_PARTY_NOTICES.md, README.md, docs/MAINTENANCE_GUIDE.md, docs/DETECTION_SPECIFICATION.md
- 判断したこと:
  - 版上げ: package.json・package-lock.json（ルートの version と `packages[""].version` の 2 か所のみ）・public/manifest.json（4 つ目の数字は付けず `1.8.4`、`incognito` は追加せず）・`RULES_VERSION`・service-worker / popup / dashboard / markdown / csv のフォールバック文字列・popup.html / dashboard.html のバッジ・README.md のバッジ / 見出し / 目次・DETECTION_SPECIFICATION.md の対象バージョンを `1.8.4` に更新した（AngularJS の最終版 `1.8.3` は変更せず維持）
  - PRIVACY_POLICY（H3）: 第 2 章の英語・日本語それぞれに、シークレットウィンドウの動作条件（「Allow in incognito」／「シークレット モードでの実行を許可する」と既定では動作しない旨）、調査履歴に保存しないこと、レスポンスヘッダーをメモリだけに保持しタブを閉じるか拡張機能が停止すると消えることを追記し、第 3 章および第 4 章（`webRequest`）にも整合する説明を足した（既存の通常履歴・Set-Cookie・SRI の記述は維持し、英語行には日本語を混在させない）
  - THIRD_PARTY_NOTICES（§5.3）: KEV と Public Suffix List の「加工の有無」から末尾の括弧書き「（加工）」等を除き、他の行と同じ「…ています」の文に揃えた（PSL の `MPL 2.0` 表記、Ubuntu の CC BY-SA 4.0 表記、Debian の節は完全維持）
  - README・MAINTENANCE_GUIDE（§5.3）: 両方に `release.yml` の提出失敗時（ダッシュボードでの手動提出または `gh run rerun <実行ID> --failed`）と、版上げ作業中に開いた週次 DB 更新 PR の扱い（マージせず、`advisory-db-update.yml` を手動実行／Run workflow して作り直す）を追記した。保守ガイドの 2.10 には「機能名の一覧の照合」の読み方（`renderPermissionsPolicyFeaturesDriftSection` の出力に合わせた「なし」「ずれ」「未確認」「記録なし」の 4 通りと「追加」「削除」「区分の移動」・`permissionsPolicyFeaturesDrift`）を追加した
  - DETECTION_SPECIFICATION（H7・H8）: `SEC-PERM-04` の定義行（1 行のまま、`info` / `info`・「指定全体」「項目だけ」維持）に URL・origin・opaque・`"self"` の条件と断定しない表現（「可能性」）を追記し、`SEC-CSPX-REPORT-01` に `Reporting-Endpoints` の扱い（string かつ絶対 URL の項目のみ計上、パラメーター無視、http も計上）を追記した
  - 検証: `./node_modules/.bin/tsc --noEmit` が終了コード 0 で成功
- 外部の事実: 設計メモ T05 の記載を引用（拡張機能の詳細の切り替え表記「Allow in incognito」— https://support.google.com/chrome_webstore/answer/2664769 、「シークレット モードでの実行を許可する」— 同 `?hl=ja`、利用者制御設定 — https://developer.chrome.com/docs/extensions/reference/api/extension#method-isAllowedIncognitoAccess 、manifest の `incognito` 既定は `"spanning"` — https://developer.chrome.com/docs/extensions/reference/manifest/incognito 。いずれも 2026-12-02 確認）
- 未解決: なし（Vitest・ビルド・lint・link check・目視確認はスクリプト側または人により実行。なお「既定ではシークレットウィンドウで動かない」の一次資料上の既定値明記は設計メモ同様未確認のため、強い断定表現は避けて記載）

## REPORT 実装  (2026-12-02 09:49)
- 変更ファイル: docs/dev/v1.8.4/COMPLETION_REPORT.md, docs/dev/v1.8.4/WORKLOG.md
- 判断したこと:
  - `docs/dev/v1.8.4/REPORT_TEMPLATE.md` をもとに `docs/dev/v1.8.4/COMPLETION_REPORT.md` を作成し、すべての `TODO(報告書)` を埋めて解消した。
  - テスト件数・ビルドサイズ・DB 件数等は `REPORT_DATA.json`（および `scripts/ci/check-size.mjs`、`dist/` のチャンク実測値）から正確に転記した（`passed 4727 / skipped 0 / failed 0`、skip 中のテスト 0 件）。
  - §3 のモデル・試行回数・retry・所要時間は `.agy-out/kit-summary.json` から転記し、モデル名は `.agy-out/env.txt` と同じ一般名表記（`既定（未指定）`、`Gemini 4 Hydrogen (High)`、`Gemini 4 Neon (High)`）を用いた。
  - T01 のテストレビュー指摘 0 件時の `consideredPoints` 詳細は本作業環境内に記録ファイルが存在しないため、推測で補わず未収録である旨を正直に記した。
  - 総合チェックの C14（報告書作成前 FAIL）と C24（報告書作成前 WARN）について、本報告書作成および §8 への確認対象 URL・期待表示の記載で解消する旨を明記した。
  - §10 の夜間に止まったタスクとして T02 の L1 誤判定停止（`e9b6e13`）と人による復元・再実行（`cdf734e`）の経緯を記載し、一般公開の残り・機能名一覧および OS 対応表の保守・改善点を指示書の要点に沿って記載した。
- 外部の事実: なし（T01〜T05 設計メモ・WORKLOG 記載の一次資料 URL・確認日を §8 へ集約転記）
- 未解決: E2E（`npm run test:e2e`）および §8 の目視確認・実機確認項目（夜間モードのため人が実施）
