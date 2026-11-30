# v1.8.3 作業記録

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

## T01 設計  (2026-11-25 05:36)
- 変更ファイル: docs/dev/v1.8.3/design/T01.md, tests/structured-fields.test.ts, tests/sf-header-consumers.test.ts
- 判断したこと:
  - 共通パーサーの公開 API は `parseSfItem`・`parseSfList`・`parseSfDictionary`（引数は 1 つの文字列、失敗と文字列でない入力は null、例外を外に出さない）。型は `SfBareItem`（type で 8 種）、`SfItem`（kind: 'item'）、`SfInnerList`（kind: 'innerlist'）、Parameters と Dictionary は順序つきの Map
  - `parsePermissionsPolicy` と `parseReportingEndpoints` は名前と戻り値の形を保つ。`PermissionsPolicyAllowlist` に `member`（共通パーサーの結果）を足し、T03 が token と string を区別できるようにした。既存テストで直接使うものは無く、全体比較にも影響しない
  - 公式のテストケースは直下の *.json をすべて流し、除外の一覧は空。作業用の参照実装（コミットしない）で、全ケースが通ることとテストの側の変換（base32、-0）の正しさを確かめた
  - Reporting-Endpoints は解析に失敗したら定義なし（§3.1）。既存の SEC-CSPX-REPORT-01 のテストの入力はすべて正しい値で期待値は変わらないため、stop の条件に当たらない
  - Date・Display String は RFC 9651 どおりに解析するが、ブラウザの対応を確かめていないので、SEC-PERM-03 になるかどうかは checkHttpHeaders のテストで確かめない
  - SEC-PERM-01〜03 を比べるテストは 01〜03 だけを集めて比べ、T03 で 04・05 が増えても壊れないようにした
- 外部の事実: RFC 9651 §3.3.1・§4.2〜§4.2.10 — https://www.rfc-editor.org/rfc/rfc9651 （2026-11-25）／W3C Permissions Policy §5.2・§9.1・§9.2 — https://w3c.github.io/webappsec-permissions-policy/ （2026-11-25）／W3C Reporting §3.2・§3.3 — https://w3c.github.io/reporting/ （2026-11-25）／TextDecoder の fatal・ignoreBOM — https://encoding.spec.whatwg.org/#interface-textdecoder （2026-11-25）
- 期待値を変えた既存テスト: なし
- 未解決: W3C Reporting §3.3 では値が string でない Reporting-Endpoints の項目は読み飛ばされるが、T01 では警告を増やさないよう、解析できたキーはすべて定義ありとした（今と同じ）。仕様に合わせるかは人が判断する

## T01 実装  (2026-11-25 05:46)
- 変更ファイル: src/shared/structured-fields.ts, src/security/headers.ts, src/security/csp-extras.ts
- 判断したこと:
  - 設計メモ docs/dev/v1.8.3/design/T01.md に従い、RFC 9651 準拠の共通パーサー（`parseSfItem`, `parseSfList`, `parseSfDictionary`）を `src/shared/structured-fields.ts` に実装。
  - 入力検証（ASCII 検証、型検査、try/catch による例外の遮断）を徹底し、不正な入力や例外発生時は null（Reporting-Endpoints は空 Set）を返すようにした。
  - Base64 復号はビットストリーム展開を自前で実装し、パディングなしやパディング余剰等の can_fail / must_fail を RFC 9651 仕様に準拠させた。
  - `src/security/headers.ts` の `parsePermissionsPolicy` および `src/security/csp-extras.ts` の `parseReportingEndpoints` を共通パーサーを利用する形に置き換え、構文解析処理を一本化した。
- 未解決: なし

## T02 設計  (2026-11-25 06:01)
- 変更ファイル: docs/dev/v1.8.3/design/T02.md（新規）, tests/advisory-display-split.test.ts（新規）, tests/display-output-golden.test.ts（新規）, tests/ci-db-chunks.test.ts（新規）, tests/helpers/display-outputs.ts（新規）, tests/fixtures/display-outputs/（新規。合成レポート 1 件と、5 件のレポート × 5 種類の保存済み出力）
- 判断したこと:
  - 移す先は `src/shared/advisory-display.ts`（resolveTechAdvisoryDisplayInfo・formatAdvisoryRecommendation・getEffectiveFixStatus・resolveRecommendedVersion・sortAdvisoriesByPriority）と `src/shared/evidence-display.ts`（filterDisplayEvidences・isGenericClassEvidence）。advisory.ts・engine.ts は同じ関数を再 export する
  - `sortAdvisoriesByPriority` は引数の配列だけを並べる純粋関数で DB を引かないので、そのまま移す
  - `resolveTechAdvisoryDisplayInfo` は、技術が収録件数などを持たないときに DB から補っていた（指示書 §4.1 の表は「使わない」としていた点と違う）。H7 を守るため DB からの補いをやめ、値が無ければ収録件数 0・dataVersion「不明」とする。v1.7.0 以降のレポートは値を持つので表示は変わらない。作業用の実験（コミットしない）で、DB を引かない形にしても画面・出力に関係する既存テスト 25 ファイルがすべて通ることを確かめた
  - Markdown の DB の版は、レポートが持つ版だけを使い、無ければ「不明」（`ADVISORY_DB_VERSION` と固定の日付への後退をやめる）
  - 出力が今と同じことは、移す前のコードで作った保存済み出力（ポップアップの一覧とモーダル、ダッシュボードの 4 つの描画、CSV、JSON、Markdown）との全体比較で確かめる。CVE が複数出る合成レポートは固定 DB の照合結果から作った（ホスト名は *.example.test）。照合の DB を空にしても同じ出力になることも確かめる
  - CI のチェックは `scripts/ci/check-db-chunks.mjs`。DB の見分け方は、チェックのときに DB のファイルから読む `integrity.digest`・`integrity.distroDigest`（64 桁の 16 進）。DB の更新で値が変わっても壊れない。service worker に印が無いときも不合格にする
  - チェックのテストは、偽の DB と偽の dist（os.tmpdir）での陽性・陰性と、テストの中で `vite.config.ts` を使って os.tmpdir にビルドした実際の出力の両方で行う。作業用の参照実装（コミットしない）でテストの写しを流し、偽の dist と CLI のケースがすべて通ること、今のビルドでは service worker の DB を見分けられ、ポップアップとダッシュボードが DB を読むので不合格になることを確かめた
- 外部の事実: Vite 5 の json.stringify・json.namedExports の既定 — https://v5.vite.dev/config/shared-options （2026-11-25）／JSON の import と modulepreload の自動生成 — https://v5.vite.dev/guide/features （2026-11-25）
- 期待値を変えた既存テスト: なし
- 未解決:
  - v1.7.0 より前の履歴のレポート（収録件数などを持たない）は、DB からの補いが無くなるため「この技術の脆弱性は収録していません」と出る（今は同梱 DB から補った件数が出る）。新しい文言を作らないためこの形にした。より断定しない文言にするかは人が判断する
  - popup.ts・dashboard.ts（`'2026-10-23'`）と csv.ts（`'2026.10'`）の DB の版の後退は、DB を import していないので H7 の対象外として変えない。markdown.ts と同じく「不明」にそろえるかは人が判断する

## T02 実装  (2026-11-25 06:14)
- 変更ファイル: src/shared/advisory-display.ts (新規), src/shared/evidence-display.ts (新規), scripts/ci/check-db-chunks.mjs (新規), src/detection/advisory.ts, src/detection/engine.ts, src/popup/render.ts, src/dashboard/render.ts, src/export/csv.ts, src/export/json.ts, src/export/markdown.ts, .github/workflows/ci.yml
- 判断したこと:
  - 設計メモ docs/dev/v1.8.3/design/T02.md に従い、脆弱性 DB を import しない表示・エクスポート用関数群（`resolveTechAdvisoryDisplayInfo`, `formatAdvisoryRecommendation`, `getEffectiveFixStatus`, `resolveRecommendedVersion`, `sortAdvisoriesByPriority`）を `src/shared/advisory-display.ts` に、表示用エビデンスフィルタ関数群（`filterDisplayEvidences`, `isGenericClassEvidence`）を `src/shared/evidence-display.ts` に新設した。
  - `src/detection/advisory.ts` および `src/detection/engine.ts` からは該当関数を再 export し、既存の参照元モジュールとの後方互換性を維持した。また `src/detection/advisory.ts` で関数移動に伴い未使用となった `DetectedTechnology` の import を削除し、TypeScript の strict 型検査をパスさせた。
  - `src/popup/render.ts`、`src/dashboard/render.ts`、`src/export/{csv,json,markdown}.ts` の import 元を新設の shared モジュールに切り替え、脆弱性 DB および検出ルールが推移的にバンドルされないようにした。
  - `src/export/markdown.ts` の `formatAdvisoryDbVersion` における `ADVISORY_DB_VERSION` および固定日付への後退を撤廃し、レポートに版情報が無い場合は「不明」を表示するように変更した。
  - `scripts/ci/check-db-chunks.mjs` を作成し、DB の `integrity.digest` / `distroDigest`（64桁の16進ハッシュ）を印として、popup/dashboard チャンクへの混入がないことおよび service worker への含有を検証可能とした。また `.github/workflows/ci.yml` の build 後に当検証ステップを追加した。
- 未解決: なし

## T03 設計  (2026-11-25 11:06)
- 変更ファイル: docs/dev/v1.8.3/design/T03.md（新規）, tests/permissions-policy-features.test.ts（新規）, tests/permissions-policy-findings.test.ts（新規）, tests/test-server-permissions-policy.test.ts（新規）
- 判断したこと:
  - 機能名の一覧は `src/shared/permissions-policy-features.json`（データ。T04 の照合スクリプトが読みやすい形）と `src/shared/permissions-policy-features.ts`（`PERMISSIONS_POLICY_FEATURES`・`PERMISSIONS_POLICY_FEATURES_SOURCE_URL`・`PERMISSIONS_POLICY_FEATURES_CHECKED_AT`・`getPermissionsPolicyFeatureCategory`）に分ける。確認日は指示書 §3.3 の 2026-11-24 のまま
  - SEC-PERM-04 は値の形（token・string・それ以外、Item か Inner List か）だけで判定し、Parameters は見ない。string の中身（オリジンとして正しいか）は、仕様が CSP の source expression を参照するだけで手順が無く、ブラウザの扱いも未確認なので判定しない（§3.2 の「設計で決める」行。`camera=("*.example")` は指摘なし）
  - Inner List に token の `*` があれば、ほかの項目が無視されても結果は `*` なので SEC-PERM-04 にしない（SEC-PERM-02 の対象。警告を増やしすぎない）
  - SEC-PERM-04・05 の observed は該当したものだけを並べる。文面は一字一句ではなく、語句（指定全体・既定の許可・項目だけ・ブラウザが認識しない可能性・廃止・確認日）をテストで確かめる
  - SEC-PERM-03 の案内は recommendation に入れ、当てはまるものをすべて並べる。検出の規則と、案内ごとの見分けの語句（単引用符・機能ごとに・小文字・余分なカンマ）を設計メモに書いた
  - `src/storage/exceptions.ts` は変えない。04・05 は今の checkId の照合で許容でき、`KNOWN_SECURITY_CHECK_SPECS` に足すと項目名「Permissions-Policy」の旧形式の許容設定が一意に移行できなくなるため。これを確かめるテストを置いた
  - ポップアップ 450px は Vitest で確かめられないので、E2E の検証 9 の仕様を設計メモに書いた（実装の工程で足し、実行は人）
  - 参照実装で確かめる一時ディレクトリの作成は許可されなかったため行っていない。代わりに共通パーサーのコードを読み、テストの入力が意図どおりに解析される（単引用符・大文字のキー・`;` 区切りは失敗、`https://…` は token）ことを確かめた。新しいテストは、モジュールと確認ページが無いことだけが理由で失敗することを `npx vitest run` で確かめた。影響しそうな既存テスト 5 ファイルは通る
- 外部の事実: W3C Permissions Policy §4.7・§5.2・§9.1・§9.2 — https://w3c.github.io/webappsec-permissions-policy/ （Editor's Draft, 16 November 2026。2026-11-25）／features.md の 4 区分の機能名が §3.3 と一致 — https://github.com/w3c/webappsec-permissions-policy/blob/main/features.md （2026-11-25）／RFC 9651 §4.2.2・§4.2.3.3・§4.2.6 — https://www.rfc-editor.org/rfc/rfc9651 （T01 の設計で確認、2026-11-25）
- 期待値を変えた既存テスト: なし
- 未解決: string の中身がオリジンとして不正な場合（`"*.example"` など）のブラウザごとの扱いは未確認のため判定しない。指摘するかは人が判断する

## T03 実装  (2026-11-25 11:15)
- 変更ファイル: src/shared/permissions-policy-features.json（新規）, src/shared/permissions-policy-features.ts（新規）, src/security/headers.ts, test-server/server.mjs, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - 設計メモ docs/dev/v1.8.3/design/T03.md に従い、機能名一覧データ `src/shared/permissions-policy-features.json` および公開 API `src/shared/permissions-policy-features.ts` を新設した（脆弱性 DB は import せず、照合には Map を用いてプロトタイプ汚染を防止）。
  - `src/security/headers.ts` において、`checkHttpHeaders` 内の Permissions-Policy 診断を拡張：
    - SEC-PERM-02: 強い権限を H5 の 9 つ（camera, microphone, geolocation, payment, usb, hid, serial, bluetooth, display-capture）に拡大し、文面を「端末や画面に触れる権限」に修正（「カメラ・マイク・位置情報等」を除外）。
    - SEC-PERM-03: 構文エラー時の recommendation について、単引用符（'）・旧 Feature-Policy 構文（; 区切り/空白区切り）・大文字キー・余分なカンマのパターンを検出し、該当する個別案内を順に提示（該当なし時は既存の Dictionary 構文案内）。
    - SEC-PERM-04: 無視される許可項目（指定全体が無視される bare token/primitive 等、および inner list 内で無視される項目）を検出し、info / info で出力。observed には該当メンバーのみを抽出。
    - SEC-PERM-05: 廃止された機能名（retired）および一覧にない機能名を検出し、確認日（2026-11-24）を明記した上で断定を避けた文面（「ブラウザが認識しない可能性」）で info / info で出力。referenceUrls に出典 URL を追加。
  - `test-server/server.mjs` に確認ページ 4 つ（`/permissions-policy-unquoted-origin`, `/permissions-policy-retired`, `/permissions-policy-csp-style`, `/permissions-policy-ok`）を追加し、`TEST_PAGES` に登録して起動時の一覧へ出力されるようにした。
  - `scripts/test-e2e-smoke.mjs` に「検証 11: Permissions-Policy の確認ページ」を追加し、幅 450px・横スクロールなし・モーダル表示・要確認件数の不変を検証可能とした。
  - `src/storage/exceptions.ts` は設計メモの指示どおり変更せず（既存の checkId マッチングで許容可能かつ旧形式移行の一意性を維持）。
- 外部の事実: 設計メモ記載のとおり（W3C Permissions Policy §4.7・§5.2・§9.1・§9.2, features.md, RFC 9651）。
- 未解決: なし

## T04 設計  (2026-11-25 11:23)
- 変更ファイル: docs/dev/v1.8.3/design/T04.md（新規）, tests/permissions-policy-features-drift.test.mjs（新規）, tests/permissions-policy-features-workflow.test.ts（新規）
- 判断したこと:
  - 照合スクリプトは `scripts/advisories/check-permissions-policy-features.mjs`。check-distro-map.mjs と同じ形にする: 純粋な突き合わせ関数（`checkPermissionsPolicyFeatures`）と、ファイルを読み build-report.json に記録する関数（`runPermissionsPolicyFeaturesCheck`）を分け、CLI は状態の 1 行と `::warning::` を出して必ず 0 で終わる。結果は build-report.json の `permissionsPolicyFeaturesDrift`
  - ボット PR の本文には載せない（本文を作る pr-plan.mjs は既存のスクリプトで、K2.2 により変えない）。ずれはワークフローの警告の注釈と build-report.json で見る
  - 4 区分のどれか 1 つでも見出しが無い・名前が 0 件なら全体を「未確認」にする（部分的に比べると、欠けた区分の名前が「消えた」と誤報されるため。安全側）
  - 取得先は原文の Markdown（raw.githubusercontent.com）。再試行しない。取得関数は `createFetchText({ fetchImpl })` で、テストは偽の fetch を渡す。CLI のテストは一時ディレクトリにコピーし、preload で globalThis.fetch を差し替える
  - 名前は 1 列目のバッククォートの中だけを数え、前後の空白を除き、`^[a-z0-9]+(?:-[a-z0-9]+)*$` に合うものだけを残す（原文の `conversion-measurement ` の形と、任意の文字列を報告に載せないため）
  - ワークフローは「Check distro map drift」の直後に 1 ステップを足すだけ。`if:`・`continue-on-error`・`|| true`・`set +e` は使わない
  - 新しいテストが、モジュールとステップが無いことだけが理由で失敗することを `npx vitest run` で確かめた。既存の tests/advisory-db-update-workflow.test.ts・tests/test-hygiene.test.ts は通る。参照実装で確かめる一時ディレクトリの作成は許可されなかったため行っていない（テストの入力と期待値は手で見直した）
- 外部の事実: features.md の見出し・表の形・注の印・4 区分の機能名（src の一覧と一致）— https://raw.githubusercontent.com/w3c/webappsec-permissions-policy/main/features.md （2026-11-25）／features.md の最後の変更のコミット 8f465be（2026-10-26）— https://api.github.com/repos/w3c/webappsec-permissions-policy/commits?path=features.md&per_page=1 （2026-11-25）
- 期待値を変えた既存テスト: なし
- 未解決: ボット PR の本文に照合の結果の節を足すには pr-plan.mjs の変更が要る（次の版で人が判断する）。raw.githubusercontent.com の応答の Content-Type は未確認（実装は見ない）

## T04 実装  (2026-11-25 11:30)
- 変更ファイル: scripts/advisories/check-permissions-policy-features.mjs（新規）, .github/workflows/advisory-db-update.yml
- 判断したこと:
  - 設計メモ docs/dev/v1.8.3/design/T04.md に従い、週次の機能名一覧照合スクリプト `scripts/advisories/check-permissions-policy-features.mjs` を新規作成した。
  - `parseFeaturesMarkdown` では `## (Standardized|Proposed|Experimental|Retired) Features` の各見出し配下の表の1列目からバッククォートで囲まれた機能名を抽出し、前後の空白を除去して正規表現（`^[a-z0-9]+(?:-[a-z0-9]+)*$`）に合致するもののみを区分ごとに分類・格納するようにした。見出し未検出時や不正入力時は `missingHeadings` に記録。
  - `compareFeatureLists` では local と upstream の一覧を比較し、`added`・`removed`・`moved` の3キーのみを持つ差分オブジェクトを生成するようにした。
  - `createFetchText` では最大 5 MiB 制限と 60 秒タイムアウトを設け、再試行は行わず、HTTP エラー時は例外を投げるように実装した。
  - `checkPermissionsPolicyFeatures` および `runPermissionsPolicyFeaturesCheck` では、例外を外に漏らさず安全に捕捉して「未確認」（status: unchecked）として処理し、src 側の一覧は一切書き換えず `build-report.json` の `permissionsPolicyFeaturesDrift` に結果を記録するようにした。
  - CLI 実行部では終了コードを常に 0 とし、結果に応じて状態や警告メッセージ（`::warning::`）を出力するようにした。
  - `.github/workflows/advisory-db-update.yml` に「Check Permissions-Policy feature list drift」ステップを「Check distro map drift」の直後・「Diff against main」の直前に追加した（`if:`、`continue-on-error`、`|| true`、`set +e` は不使用）。
- 外部の事実: 設計メモ記載のとおり（https://raw.githubusercontent.com/w3c/webappsec-permissions-policy/main/features.md, 2026-11-25）。
- 未解決: なし

## T05 設計  (2026-11-25 13:24)
- 変更ファイル: docs/dev/v1.8.3/design/T05.md（新規）, tests/ci-check-size-compact.test.ts（新規）, tests/advisory-db-size-diff-workflow.test.ts（新規）, tests/ci-check-size.test.ts（補助関数 makeTree の合成 DB を JSON に。期待値は変えていない）
- 判断したこと:
  - DB は JSON.parse してから JSON.stringify（空白なし）の UTF-8 のバイト数（Buffer.byteLength）で判定する。整形済みの大きさは checkSizes の結果の `fileBytes` と CLI の `[advisoryDb]` の行に記録だけ。上限の値・WARN_RATIO・classifySize は変えない
  - 「上限ちょうどは ok」は、今の classifySize の境界（ちょうど上限は warn、fail ではない）に合わせ、「失敗にしない（全体の ok が true）」と読んだ
  - distro 節は今もすでに JSON.stringify(db.distro) で空白なし。測り方は変えない
  - DB が JSON として読めないときは、大きさを推測せず advisoryDb を fail にする（安全側）
  - 新しい export: measureDbText・compareSize・renderSizeDiffMarkdown。CLI に --base-db（前回の DB）と --md（差の表）を足す。前回が分からないときは「不明」と書き、「同じ」と断定しない。差は判定に使わず、終了コードは今のまま。--md は終了コード 1 のときも書く
  - PR の本文は今の手順どおり pr-plan.mjs が作る（T05 の範囲外なので変えない）。advisory-db-update.yml の pr-plan の後・PR の作成の前に 1 ステップを足し、`git show origin/main:src/detection/advisory-db.json` で前回の DB を取り出して check-size に渡し、差の表を pr-body.md に追記する。上限超えの判定は PR の CI（ci.yml）に任せ、このステップは set +e で終了コードを受けて ::warning を出す（continue-on-error・終了コードの握りつぶしは使わない）
  - 既存の tests/ci-check-size.test.ts は合成 DB が JSON でない（0x61 の連続）ため、T05 の実装後に 5 件（checkSizes の 3 件と CLI の 2 件）が落ちる。同じバイト数の空白なしの JSON に変えた（ファイルの大きさ＝空白なしの大きさなので、期待値はそのまま）。変更後も今の実装で通ることを確かめた
  - 新しいテストが、機能（export・引数・ワークフローのステップ）が無いことだけを理由に失敗することを `npx vitest run` で確かめた（ci-check-size-compact 32 件・size-diff-workflow 6 件が失敗。残りは今の実装でも成り立つ陰性・境界の確認）。tests/ci-check-size.test.ts・ci-check-size-distro・ci-workflow・advisory-db-update-workflow・permissions-policy-features-workflow・test-hygiene は通る。`npx tsc --noEmit` も通る
- 外部の事実: JSON.stringify は space を渡さないと空白を入れない — https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/stringify （2026-11-25）／Buffer.byteLength の既定は utf8 でバイト数を返す — https://nodejs.org/api/buffer.html （2026-11-25）。ECMAScript の仕様書の該当する手順は未確認（判定はテストで実際の大きさを確かめる形にした）
- 期待値を変えた既存テスト: なし（tests/ci-check-size.test.ts は合成データの作り方だけを変えた。設計メモの「期待値を変えた既存テスト」に記載）
- 未解決: scripts/validate-advisories.mjs（週次ワークフローの Validate advisory DB）と tests/advisory-db-invariants.test.ts は、今も整形済みのファイルの大きさを 2 MiB と比べている。今の DB の整形済みは上限の約半分なので当面は問題ないが、整形済みだけが 2 MiB を超えると、H9 に反してこちらで落ちる。validate-advisories.mjs は T05 の変更範囲（scripts/ci/ と advisory-db-update.yml）の外なので変えていない。次の版で人が判断する





## T05 停止（夜間スクリプトによる自動記録）  (2026-11-25 13:33)
- 理由: 実装の担当が、テストの期待値の変更が必要と判断した: tests/ci-check-size-compact.test.ts L191 で 900 KiB の DB に対し advisoryDb の level が warn と期待されていますが、2 MiB の 80% 未満のため仕様上 ok が正しく、テスト側の期待値修正が必要です。
- 変更の退避先: git stash の「v1.8.3 T05 stop 20261125-131518」（記録時点で stash@{0}。番号はずれるので git stash list で名前を確認）。夜間ログのフォルダにパッチもある
- 人間に判断してほしいこと: 設計メモとテストを読み、期待値を変えるべきか判断する。変えるなら人がテストを直してコミットし、RETRY_STOPPED=1 で再実行

## T05 実装  (2026-11-25 15:05)
- 変更ファイル: scripts/ci/check-size.mjs, .github/workflows/advisory-db-update.yml
- 判断したこと:
  - 設計メモ docs/dev/v1.8.3/design/T05.md に従い、`scripts/ci/check-size.mjs` を改修：
    - 公開 API `measureDbText`, `compareSize`, `renderSizeDiffMarkdown` を新設 export し、DB の大きさを JSON.stringify（空白なし）の UTF-8 バイト数で判定するようにした。
    - `checkSizes` において、整形済みファイルのバイト数を `fileBytes` に記録し、DB が JSON として解析できない場合は例外を捕捉して `advisoryDb` を `fail` とする安全側の処理を実装した。
    - CLI に `--base-db` および `--md` 引数を追加し、`[advisoryDb]` のログ出力行に空白なしの大きさと整形済みの大きさの両方を出力するようにした。また、`--md` 指定時は終了コード 1 の場合も含め Markdown 差分表を出力するようにした。
    - 前回の DB が未指定または破損している場合は差分や前回値を「不明」とし、差分の正負に関わらず判定には影響させないようにした。
  - `.github/workflows/advisory-db-update.yml` に「Append DB size diff to PR body」ステップを追加：
    - `pr-plan.mjs` の後・PR 作成の前に配置し、`git show origin/main:src/detection/advisory-db.json` で取得した前回 DB との差分を `--md` で生成して `pr-body.md` へ追記するようにした。
    - `set +e` と `::warning::` により、上限超過時でも PR 作成を阻害せず CI（`ci.yml`）側で判定させるようにした（`|| true` や `continue-on-error` は不使用）。
- 外部の事実: 設計メモ記載のとおり（JSON.stringify の空白なし挙動、Buffer.byteLength の UTF-8 バイト数）。
- 未解決: なし

## T06 設計  (2026-11-25 15:52)
- 変更ファイル: docs/dev/v1.8.3/design/T06.md（新規）, tests/helpers/test-hygiene.ts（行ごとの印と規則 version-allow-mark）, tests/test-hygiene.test.ts（印のケースを追加）, tests/advisory.test.ts（AngularJS の最終版を照合する行の末尾に印）, tests/release-docs-permissions-policy.test.ts（新規）
- 判断したこと:
  - 印は行末の二重スラッシュのコメントで、印の文字列の直後が空白か行末のときだけ印とする。理由があり、印より前に版らしい文字列がある印だけが有効で、その行だけを current-version-literal から外す。理由の無い印・版の文字列の無い行の印（理由の中にしか版が無いものを含む）は version-allow-mark の違反で、その行は外さない。同梱 DB の検査には使わない。VERSION_LITERAL_ALLOWLIST は空のまま
  - 「衛生チェックが 1.8.3 で通る」は、テストに版を書けないので「package.json の版と、その次のパッチ版の両方で違反 0 件」と言い直した。版上げの前でも上げた後の検査を先取りでき、上げた後もそのまま成り立つ
  - 印は tests/advisory.test.ts の 1 行だけに付けた（今の tests/ で、引用符で囲んで書いた行はこの 1 行だけ）
  - 版を書く場所（package.json・lock の 2 か所・manifest・RULES_VERSION・予備の文字列 5 ファイル・バッジ 2 つ・README のバッジと見出しと目次・仕様書の対象バージョン）を設計メモに全件書いた。既存の版の一致のテストは package.json から読むので変えない
  - 文書の ID と重さは、仕様書の SEC-PERM-02〜05 の定義の行の (`status` / `severity`) を、checkHttpHeaders を実際に動かした結果と比べて確かめる
  - PRIVACY_POLICY は変えない（読むヘッダーも通信も増えない）。テストは Feature-Policy・Permissions-Policy-Report-Only を読むヘッダーに加えていないことだけを確かめる
  - 目視の「レポート §2 の拡張機能の版」は、今のレポートでは冒頭の「Inspector バージョン」の行にある。レポートの形は変えず、冒頭の行を見ることにした
  - `npx vitest run` で、tests/test-hygiene.test.ts（30 件）・tests/advisory.test.ts は通り、tests/release-docs-permissions-policy.test.ts は文書がまだ無いことが理由で 15 件落ちる（8 件は通る）ことを確かめた。版の一致の既存テスト（spec-integrity・release-docs・release-docs-spec-guide・release-docs-distro・release-version）は通る。`npx tsc --noEmit` も通る
- 外部の事実: なし（文書に書く値は指示書 §2 と T03〜T05 の実装から取る）
- 期待値を変えた既存テスト: なし（tests/advisory.test.ts は行末に印のコメントを足しただけ）
- 未解決: 指示書の「レポート §2 の拡張機能の版」と今のレポートの形（版は冒頭）が合わない。冒頭の行を見ることにしたが、§2 に版を出すべきかは人が判断する

## T06 実装  (2026-11-25 15:56)
- 変更ファイル: package.json, package-lock.json, public/manifest.json, src/detection/rules/index.ts, src/background/service-worker.ts, src/popup/popup.ts, src/dashboard/dashboard.ts, src/export/markdown.ts, src/export/csv.ts, popup.html, dashboard.html, README.md, docs/DETECTION_SPECIFICATION.md, docs/MAINTENANCE_GUIDE.md
- 判断したこと:
  - 設計メモ docs/dev/v1.8.3/design/T06.md に従い、各ファイルの拡張機能バージョン表記を 1.8.2（manifest は 1.8.2.1）から 1.8.3 に引き上げた。
  - `package-lock.json` はルートの version と `packages[""].version` の 2 か所のみを更新し、依存ライブラリのバージョンには手を加えなかった。
  - `public/manifest.json` は 4 つ目の数字を付けず `1.8.3` とした。
  - `docs/DETECTION_SPECIFICATION.md` において、`SEC-PERM-02`〜`05` の定義行を `- \`SEC-PERM-0N\` (\`status\` / \`severity\`):` の形式でそれぞれ 1 行で記述。強い権限 9 つ（`camera`, `microphone`, `geolocation`, `payment`, `usb`, `hid`, `serial`, `bluetooth`, `display-capture`）、無視される許可の項目（「指定全体」と「項目だけ」）、廃止（Retired）および一覧外機能名の扱い（Proposed・Experimental は非対象、一覧外は「認識しない可能性」と表現し「無効」と断定しない）を明記した。また同じ節に機能名一覧ファイルパスおよび出典 URL（W3C features.md）を記載した。
  - `docs/MAINTENANCE_GUIDE.md` に機能名一覧の更新手順（節 2.10）、衛生チェックの行ごとの印（節 5.1）、およびサイズ上限検査（空白なしでの判定、--base-db、--md による差分出力）（節 5.3）を追記した。
  - `README.md` のバージョンバッジ、機能一覧見出し、目次のリンク先（アンカー `#機能一覧-v183`）を更新した。
  - `PRIVACY_POLICY.md` は通信・取得ヘッダーに変更がないため変更を行わなかった。
- 未解決: なし



## REPORT 実装  (2026-11-25 16:05)
- 変更ファイル: docs/dev/v1.8.3/COMPLETION_REPORT.md, docs/dev/v1.8.3/WORKLOG.md
- 判断したこと:
  - `docs/dev/v1.8.3/REPORT_TEMPLATE.md` をもとに `docs/dev/v1.8.3/COMPLETION_REPORT.md` を作成し、すべての `TODO(報告書)` を解消。
  - テスト件数・ビルドサイズ・DB 件数等は `REPORT_DATA.json` から正確に転記（passed 4445 / skipped 0 / failed 0、skip 中 0 件）。
  - モデル名・試行回数・retry・所要時間は `.agy-out/kit-summary.json` より転記（製品名を含まない一般名表記）。
  - 総合チェック C14 の解消および C24 に適合するよう、§8 の目視確認項目に確認対象 URL と期待表示を漏れなく網羅。
  - 外部の事実に基づく判定根拠（事実・一次資料 URL・確認日）を各タスクの設計メモから集約して一覧化。
  - PRIVACY_POLICY.md の変更要否（通信・権限・ヘッダーの増加なしのため変更不要）および次回への申し送り事項（夜間停止の経緯、一般公開に向けた残り事項、保守手順等）を明記。
- 未解決: なし
