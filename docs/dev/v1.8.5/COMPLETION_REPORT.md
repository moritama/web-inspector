# v1.8.5 完了報告書

## 1. サマリー

- 作業期間: 2026-12-22 02:00 〜 2026-12-23 08:49（T00 準備コミット `224466d` 以降。夜間キットの稼働: 2026-12-22 02:16 〜 2026-12-23 08:49）
- ブランチ / 最終コミット: `feature/v1.8.5` / `05cc1d7`（T05 完了時点・本報告書コミット前）（起点は main の `c127307`、準備コミット `224466d`）
- 結果: 完了 5 件 / 一部完了 0 件 / 停止・未完了 0 件（夜間キットのタスク 5 件。T00 は人の作業）
- 総合チェック（`node scripts/dev/check-v1.8.5.mjs`）: PASS 43 件、WARN 2 件（C24: 報告書作成前、C33: `headers.ts` 静的検出の目安）、FAIL 1 件（C14: 報告書未作成）。C14 は本報告書の作成で解消（スクリプトが再チェック）。C24 も §8 の画面確認項目すべてに URL を明記したことで解消。
- 実施体制: 夜間（無人）モードで実施。設計とテスト・差分のレビューと、実装を、別々の AI コーディングエージェントが担当。変更範囲の確認・テスト・コミットは夜間スクリプトが実行（v1.8.5 は外部データを取得しない。DB は起点から変えない）。
- 一言で: Permissions-Policy の判定と説明を Chrome 158 の挙動に合わせる改修（T01）、国内 CMS 4 製品（EC-CUBE・Movable Type・baserCMS・a-blog cms）の検出追加（T02）、ホステッド EC 5 サービス（カラーミーショップ・MakeShop・futureshop・BASE・STORES）の検出追加（T03）、古い形式の履歴判定の拡張と JSON の `null` 出力（T04）、バージョン 1.8.5 への引き上げおよび `README.md`・保守ガイド・検出仕様書・ストア案内の更新（T05）の 5 タスクをすべて完了。

## 2. 実行環境

| 項目 | 値 |
| --- | --- |
| OS | macOS 27.2.1 |
| Node.js / npm | Node.js: v24.13.0 / npm: 11.6.2 |
| 実装の担当 / モデル | AI コーディングエージェント CLI 1.6.2 / 実装用モデル: Gemini Hydrogen (High) / レビュー用モデル: Gemini Neon (High) |
| 設計・レビューの担当 / モデル | AI コーディングエージェント CLI 2.1.311 (AI agent) / モデル: 既定（未指定） |

## 3. タスク別結果

| ID | 内容 | 結果 | 実装のコミット | 実装の試行 / retry | 所要（分） | テストレビューの指摘（採用 / 却下） | 期待値を変えた既存テスト | 備考 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | Permissions-Policy の判定と説明を Chrome の挙動に合わせる（A） | 完了 | `3342235` | 1 / 0 | 16 | 2 件（2 / 0） | `tests/permissions-policy-string-origin.test.ts`（8 項目）、`tests/permissions-policy-findings.test.ts`（3 項目） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T02 | 国内 CMS の検出（EC-CUBE・Movable Type・baserCMS・a-blog cms）（B） | 完了 | `bfb77d4` | 1 / 0 | 267 | 0 件（0 / 0） | `tests/spec-integrity.test.ts`（件数 75 直書き廃止）、`tests/rule-reachability.test.ts`（シグナル単位許可リスト化）、`tests/fixtures/dom-signal-fixtures.ts`（入力追加） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T03 | ホステッド EC の検出（カラーミーショップ・MakeShop・futureshop・BASE・STORES）（B） | 完了 | `825e34f` | 2 / 1 | 18 | 2 件（2 / 0） | なし | 差分レビュー指摘（`test-server/server.mjs` の重複ブロック削除）を 2 回目で修正。モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T04 | 古い形式の履歴の判定を広げる（C） | 完了 | `e21d87a` | 1 / 0 | 16 | 3 件（3 / 0） | `tests/legacy-advisory-display.test.ts`（1 件） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini Neon (High), 実装=Gemini Hydrogen (High) |
| T05 | 版上げ 1.8.5・文書（README・MAINTENANCE_GUIDE・DETECTION_SPECIFICATION など） | 完了 | `05cc1d7` | 2 / 1 | 10 | レビュー省略 | なし | テスト失敗 1 件（`docs/DETECTION_SPECIFICATION.md` SEC-PERM-04 行の「ポート」表記漏れ）を 2 回目で修正。モデル: 設計・差分レビュー=既定（未指定）, 実装=Gemini Hydrogen (High) |

- 設計で書いたテストが実装の前から通っていたタスク（夜間ログの red-check。無ければ「なし」）: なし（`expectRed: true` の T01〜T04 はいずれも新規要件のテストが実装前に失敗することを確認済み: T03 は `hosted-ec-detection` 53 件・`test-server-hosted-ec` 18 件が失敗、T04 は `legacy-advisory-match-status` 63 件が失敗・陰性 74 件が通過、T01・T02 も新仕様のテストが失敗。なお `expectRed: false` の T05 は新規 66 件のうち 20 件が文書未更新のため失敗・46 件が前提/陰性として通過）。
- テストレビューで、指摘 0 件だったタスクの「検討した観点」（consideredPoints）の要点:
  - **T02**: テストレビューは指摘 0 件（コミット `378f614` にて確定）。検討した観点（`consideredPoints`）の詳細はリポジトリ外の夜間キット側ログに記録されており、本環境内のファイルには未収録のため転記なし（T05 はレビュー省略）。

## 4. テスト結果

| コマンド | 結果 | 件数・要点 |
| --- | --- | --- |
| `npm test`（vitest） | 合格 | passed 5346 / skipped 0 / failed 0 |
| `npm run reports:lint` | 合格 | 回帰用フィクスチャで全項目合格（`check-result.json` C10: PASS） |
| `npm run build` | 合格 | content-script: 12.14 KB、service-worker: 982.42 KB、dist 合計: 1213.46 KB（`REPORT_DATA.json`）。popup が読み込むチャンク（4 件）合計: 74.15 KB、dashboard が読み込むチャンク（4 件）合計: 141.72 KB（重複を除いた popup・dashboard 合計: 174.48 KB、いずれも DB を含まないことを C25 で確認） |
| 同梱 DB | 合格 | 起点（`c127307`）および T00 の準備のコミット（`224466d`）から変わっていない（C13: PASS、build-db --check C13b: PASS）。スキーマ 2.4、dataVersion `20261220`、minExtensionVersion `1.7.0`、totalAdvisories 442 件（fixed 325 / none 12 / partial 9 / unknown 96）、distro 22 リリース・74 エントリ・10 脆弱性リリース（308.13 KB）。空白なしの大きさ（`scripts/ci/check-size.mjs` 出力）: `[advisoryDb] OK: 690972 bytes（空白なし。整形済み 1157540 bytes / REPORT_DATA.json sizeKB: 1130.41 KB） (上限: 2097152 bytes)`、`[distro] OK: 315521 bytes (上限: 819200 bytes)`、`[dist] OK: 1242582 bytes (上限: 3145728 bytes)` |
| DB だけのリリースの予行（`scripts/ci/rehearse-db-release.mjs`） | 合格 | Tests 5346 passed (5346)（`check-result.json` C04: PASS） |
| `npm run test:e2e` | 未実行（夜間モード。人間が確認） | |
| `node scripts/dev/check-v1.8.5.mjs` | 報告書作成前: FAIL 1 / WARN 2 / PASS 43 | FAIL（C14: 完了報告書が未作成）は本報告書の作成で解消（スクリプトが再チェック）。WARN 1 件目（C24: 完了報告書が未作成）は本報告書 §8 の画面確認項目すべてに URL を記載したことで解消。WARN 2 件目（C33: `Permissions-Policy の string の項目をオリジンとして確かめている箇所が見当たらない（headers.ts）`）は、T01（H3）でオリジン判定を `src/security/headers.ts` から新設ファイル `src/shared/permissions-policy-allowlist.ts`（`parseOrigin` 呼び出し）へ分離したため `headers.ts` 単体の静的検査が反応したものであり、実際の判定と動作は単体テストおよび C36（28 行すべて一致）で合格を確認済み。その他 C01〜C13b、C15〜C32、C34〜C41、K01、R01〜R04 はすべて PASS |

- 起点（v1.8.4.3 のマージ後）のベースライン: passed 4727 前後 / skipped 0 / failed 0（actionlint がある環境）
- skip 中のテスト（`REPORT_DATA.json` の `vitest.skipped` をそのまま転記。0 件なら「なし」）: なし
- 期待値を変えた既存テスト（全件。設計メモの「期待値を変えた既存テスト」から。なければ「なし」）:
  - **T01**: `tests/permissions-policy-string-origin.test.ts`（8 項目）
    - 「Inner List の中の string が…（項目だけ無視）」: `("self")`・`("*")`・`("a.example.test")`・`("*.example.test")`・`("data:…")` を外し、一部だけ無効な値（`("self" "https://…")`・`(self "a.example.test")`・`(self "data:…")`）へ変更（H1 で `("*")` は 02、H4 で全項目無効は「すべて無効」の文面となるため）。
    - 同（新設 `describe`「すべて無効」）: `("self")`・`("a.example.test")`・`("*.example.test")`・`("data:…")` で SEC-PERM-04 が 1 件、「指定全体」「残りの項目で許可が決まります」を含まない期待に変更（H4）。
    - 「値そのものが string で…（指定全体が無視）」: `camera="*"` の行を除外（H1 で 02 になるため）。
    - 「説明は…断定しない」: `("*")`・`"*"` を外し `(self "a.example.test")` を追加、ラベルを「すべて無効」へ修正（H1・H4）。
    - 「"self" の案内は…（陰性）」: `camera=("*")` の行を除外（H1 で 04 が出ないため）。
    - 「候補が複数」: `geolocation="*"` を `geolocation="a.example.test"` へ変更（H1 で `"*"` は 04 ではなく 02 となるため）。
    - 「指定全体の無視（値そのものが string）と項目だけの無視（Inner List）が混ざると…」: `microphone=("a.example.test")` を `microphone=(self "a.example.test")` へ変更し、説明に `camera` と `microphone` があることを追加（H4・テストレビュー指摘採用）。
    - 「SEC-PERM-01〜03・05 の判定は変わらない」: `camera=("*")` の行を外し、「"*" という string は SEC-PERM-02 にならない」を「token の * と同じく 02 になり、04 は出ない」へ反転（H1）。
  - **T01**: `tests/permissions-policy-findings.test.ts`（3 項目）
    - 「その項目だけが無視される値」: `camera=(https://…)` を `camera=("https://…" https://…)` へ変更（H4 で全項目無効は「すべて無効」の文面となるため）。
    - 「前 2 つと 3 つ目で説明の文面が違う」: 比較対象の値を `camera=(https://…)` から `camera=(self https://…)` へ変更（期待文面は同じ、H4）。
    - 「指定全体の無視と項目だけの無視が混ざると…」: `geolocation=(https://…)` を `geolocation=(self https://…)` へ変更（H4）。
  - **T02**: `tests/spec-integrity.test.ts`（「ルール定義と仕様書カタログの登録技術数が完全に一致すること」）: 題名の「(全75技術)」と件数 75 の直書きを廃止し、ルール数と仕様書数の一致・ID 重複なし・75 以上を確かめる形へ変更（T02・T03 での技術追加と件数直書き禁止ルールのため）。
  - **T02**: `tests/rule-reachability.test.ts`: 弱いシグナルの許可リスト `lowConfidenceAllowedRuleIds`（ルール ID 集合・`.container` 固定）を、キーがルール ID または `ルール ID::target`・値が期待マーカーの表へ変更し、`ec-cube::.ec-headerNav` → `.ec-headerNav` を追加（H6 により `.ec-headerNav` は補助で単独検出されないため、シグナル単位で許可）。
  - **T02**: `tests/fixtures/dom-signal-fixtures.ts`: `ec-cube`（meta）・`ec-cube::.ec-headerNav`・`movable-type`（検索フォーム）の入力フィクスチャを追加（期待値ではなくテスト入力）。
  - **T04**: `tests/legacy-advisory-display.test.ts`（「陰性: advisories が空の配列でも「照合の情報がある」とみなし、古い形式の文面にしない」→「advisories が空の配列だけ（件数も照合の状態も無い）の技術は古い形式の文面にする」）: 件数・状態が無く `advisories: []` のみの技術を古い形式の文面（`isLegacyFormat: true`）に変更（§5.1 の設計決定による）。

## 5. 変更の概要（利用者から見た変化）

1. **Permissions-Policy の判定と説明を Chrome の実挙動に合わせる（T01: H1〜H4）**
   - 二重引用符付きの `"*"`（`camera="*"`・`camera=("*")`・`camera=("*" self)`）を `*` と同じ全許可として扱い、強い権限 9 つなら `SEC-PERM-02`（warning / low）を出力し、`SEC-PERM-04` は出さないようにしました。
   - `"https:"`・`"https://*"`・`"https://*:*"`（単独・リスト内とも）を「https のすべてのオリジン」への全許可として `SEC-PERM-02`（warning / low）の対象にし、`SEC-PERM-02` の文面で `*` と `https` を機能ごとに分けて出力します（`"http:"` と `"https:"` の両方が並ぶ場合は `*` と同じ扱い）。
   - `src/shared/permissions-policy-allowlist.ts` を新設して Permissions-Policy の許可項目判定を分離し（`parseOrigin` 自体の意味および Reporting-Endpoints の判定は変更なし）、ポートのワイルドカード（`"https://a.example:*"`）・サブドメインのワイルドカード（`"https://*.example.test"`）・パス付き（`"https://a.example/path"`）を有効として `SEC-PERM-04` の誤検知を解消しました。
   - 値全体の形が違う記述（`camera=none`・`camera="self"` 等）に対する `SEC-PERM-04` の説明に、W3C §5.2 の解釈（既定の許可のまま）と Chrome 158 の実挙動（自サイトを含めて無効）を併記して断定を避けました。また括弧内の項目がすべて無効な場合は「許可が残らず自サイトを含めて無効になる可能性」を説明する専用文面を出します。
   - `test-server/server.mjs` に `/permissions-policy-quoted-star` を追加し、`scripts/test-e2e-smoke.mjs` の検証 11 へ追加しました。

2. **国内 CMS 4 製品の検出を追加（T02: H5・H6）**
   - `src/detection/rules/cms.json` に `ec-cube`（EC-CUBE 4 系）・`movable-type`（Movable Type）・`basercms`（baserCMS）・`a-blog-cms`（a-blog cms）の 4 ルールを追加しました（カテゴリは `cms`、EC-CUBE・baserCMS・a-blog cms は PHP への `implies` 付き）。
   - 検出のみを行い脆弱性・EOL の照合は行わないため（`catalog.json`・`advisory-db.json` は不変）、脆弱性欄には「この技術の脆弱性は収録していません」と表示されます。Movable Type は `meta generator` からバージョン（例 `8.0.2`）を抽出します。
   - 製品固有の強い手がかりは 1 つで確信度 50% 以上、他製品と共通しうる手がかり（`/html/template/`・`.ec-headerNav`・`/mt-static/`・`/themes/system/` 等）は重み 30 の補助とし、補助だけでは 50% 未満で一覧に出ません。
   - EC-CUBE の CSRF トークン（`meta[name='eccube-csrf-token']`）は `meta` 型ではなく `dom` 型（セレクタの存在のみ）で検出し、トークン値を根拠・履歴・エクスポートのどこにも残さないようにしました。
   - `test-server/server.mjs` に `/cms-eccube`・`/cms-movabletype`・`/cms-basercms`・`/cms-ablogcms`・`/cms-hints-only` を追加し、`scripts/test-e2e-smoke.mjs` に検証 12 を追加しました。

3. **ホステッド EC 5 サービスの検出を追加（T03: H7）**
   - `src/detection/rules/cms.json` に `colorme-shop`（カラーミーショップ）・`makeshop`（MakeShop）・`futureshop`（futureshop）・`base-ec`（BASE）・`stores`（STORES）の 5 ルールを追加しました（カテゴリは `cms`、連動なし、照合なし）。
   - script / link のホスト判定は `^https?://...(?::[0-9]+)?(?:[/?#]|$)` で境界を閉じて似たドメインやパス/クエリ内の誤一致を防ぎ、Cookie 名にも `pattern` を指定しました。他サイトからの `<a href>` や画像だけでは検出せず、親ドメインのみの Cookie は既存の仕組みで `low` へ降格します。
   - 説明文は「このページで〇〇の利用を検出」とし、サイト全体への断定や安全表示を行いません。
   - `test-server/server.mjs` に `/ec-colorme`・`/ec-makeshop`・`/ec-futureshop`・`/ec-base`・`/ec-stores`・`/ec-links-only`・`/ec-lookalike`（外部通信抑止のため外部 script は `type="text/plain"`）を追加し、`scripts/test-e2e-smoke.mjs` に検証 13 を追加しました。

4. **古い形式の履歴判定の拡張と JSON 出力修正（T04: H8・H9）**
   - `resolveTechAdvisoryDisplayInfo`（`src/shared/advisory-display.ts`）で、`productAdvisoryCount` が無く、`advisoryMatchStatus === 'No Data'` でも `offlineMatchStatus === 'Not Covered'` でもなく、`advisories` 1 件以上・ディストリ版のいずれにも該当しない技術（v1.6.x の一部形式および `advisories: []` のみを含む）を `isLegacyFormat: true` とし、ポップアップ・ダッシュボード・CSV・Markdown で統一して古い形式の文面を表示します。
   - 現行エンジンが生成する XSRF-TOKEN の候補（件数なし・`No Data`・`Not Covered`）は引き続き「この技術の脆弱性は収録していません」のまま保持します。
   - `exportReportToJson`（`src/export/json.ts`）で、`isLegacyFormat` が `true` の技術のみ `productAdvisoryCount` を `null` としました（既知脆弱性あり・ディストリ版・収録なし・現行形式は従来どおり数値）。

5. **バージョン 1.8.5 への更新とドキュメント整備（T05: §5.2）**
   - `package.json`・`package-lock.json`（自パッケージの 2 か所）・`public/manifest.json`（`1.8.5`）・`RULES_VERSION`・各フォールバック文字列・HTML バッジ・`README.md`・`docs/DETECTION_SPECIFICATION.md` を `1.8.5` へ更新しました。
   - `README.md` から他製品名（「Wappalyzer」）と「完全オフライン」を削除し、外部へ送信しない旨へ言い換えました。また `README.md` と `docs/MAINTENANCE_GUIDE.md` に、提出承認待ち取り消し・全体再実行時の手順および DB 更新 PR で CI が起動しないときの手順を追記しました。
   - `docs/DETECTION_SPECIFICATION.md` の `SEC-PERM-02`・`SEC-PERM-04` を H1〜H4 に合わせて更新し、§6.6 に国内 CMS / EC 検出の仕様（検出のみ・CSRF トークン非保存）を追記しました。`docs/CHROME_WEB_STORE_GUIDE.md` の CMS 例に国内 4 製品を追記しました（`PRIVACY_POLICY.md`・`THIRD_PARTY_NOTICES.md` は収集情報が増えないため変更なし）。

```mermaid
flowchart TD
    subgraph T01["T01: Permissions-Policy Chrome 挙動整合"]
        PP["shared/permissions-policy-allowlist.ts<br/>classifyPermissionsPolicyItem / assessPermissionsPolicyMember"] --> HDR["security/headers.ts<br/>SEC-PERM-02 (*/https分離) & SEC-PERM-04 (W3C/Chrome併記・全無効)"]
    end

    subgraph T02_T03["T02 & T03: 国内 CMS / ホステッド EC 検出"]
        RULES["detection/rules/cms.json<br/>国内 CMS 4種 + ホステッド EC 5種 (検出のみ)"] --> GEN["npm run spec:generate<br/>カタログ表・dom-selectors.generated.ts"]
        ECCUBE["EC-CUBE CSRF meta<br/>dom セレクタで有無のみ (値非保存)"] --> RULES
    end

    subgraph T04["T04: 古い形式の履歴判定拡張"]
        AD["shared/advisory-display.ts<br/>No Data/Not Covered 以外の件数なしを isLegacyFormat=true"] --> UI["Popup / Dashboard / CSV / Markdown"]
        AD --> JSON["export/json.ts<br/>isLegacyFormat 時 productAdvisoryCount=null"]
    end

    subgraph T05["T05: 版上げ 1.8.5 & 文書整備"]
        VER["1.8.5 版上げ (manifest/package/UI)"]
        DOCS["README / MAINTENANCE_GUIDE / DETECTION_SPECIFICATION / STORE_GUIDE"]
    end
```

## 6. 指示からの逸脱・判断事項

| 箇所 | 指示 | 実際に行ったこと | 理由 |
| --- | --- | --- | --- |
| `src/shared/permissions-policy-allowlist.ts`（T01: H1〜H3） | `parseOrigin` を変えず、Permissions-Policy 用の判定関数を新設する。ポートの `:*` 除去や `"http:"` 単独などの境界 | `parseOrigin` は不変とし、`<scheme>://<host>:*` の後ろが末尾または `/`・`?`・`#` の場合のみ `:*` を除いて `parseOrigin` に渡す関数を新設。`"http:"` 単独など指示書に無い値は 02 も 04 も出さず、`"https:"` と無効項目が並ぶリストは 02 のみ出力する安全側とした | Reporting-Endpoints への影響を避けるため（H3）。また Chrome で未確認の表現や http オリジン単独で過剰警告を出さない安全側方針のため |
| `src/security/headers.ts`（T01: H4） | 値全体の形が違う場合の文面で、W3C 仕様と Chrome 挙動の違いを示す | 既存テストが文面識別に使っている「指定全体」「既定の許可」を残しつつ、W3C §5.2 と Chrome 158（2026-12 確認）の挙動を併記し「どちらの場合も意図どおりに効いていない可能性」と断定を避けた。括弧内全項目無効の文面は「自サイト」「無効」「可能性」を含め「指定全体」「残りの項目で許可が決まります」を含めない形にした | W3C 仕様内でも §5.2 と §9.2 が一致しておらず、かつ既存テスト互換性を保ちながら断定回避（K3）を守るため |
| `src/detection/rules/cms.json`（T02: H6） | 補助手がかりは単独で 50% 未満にする | 補助シグナル（`.ec-headerNav`・`/html/template/`・`/mt-static/`・`/themes/system/` 等）の重みをすべて 30 に統一。また `dom` シグナルの `pattern` は `^…$` 完全一致とし、`Cookie` シグナルにも `^eccube$`・`^BASERCMS$` を必須付与した。`versionRegex` は Movable Type のみに設定 | EC-CUBE では最大 4 種類の根拠が重なり重み 35 だと `35+7×3=56≥50` となるため 30（最大 48）に抑えた。また見出しテキスト（`elementTexts`）への部分一致誤検知や、Cookie 名の部分一致誤検知、根拠未確認の版正規表現追加を防ぐため |
| `docs/DETECTION_SPECIFICATION.md` §4（T02） | `spec:generate` でカタログを更新する | §4 の連動推論図・表は生成対象外のため、`ec-cube`・`basercms`・`a-blog-cms` から `php` への 3 行ずつを手動追加した | `tests/spec-integrity.test.ts` が §4 と `implies` の一致を検証するため |
| `src/detection/rules/cms.json`（T03: §4.2） | ドメイン境界を閉じ、自サイトの `makeshop_bxslider` パスを補助とする | ホスト正規表現を `^https?://` 〜 `(?::[0-9]+)?(?:[/?#]|$)` で閉じ（`makeshop`・`futureshop` はサブドメインのみ、`colorme-shop`・`base-ec` は apex 可、`stores` は `st-cdn.net` のみ）、`makeshop_bxslider` はパス一致の重み 30 とした | パスやクエリ内のドメイン・類似ドメイン誤検知を防ぎつつ、エンジンにページ同一オリジン比較が無いため補助重みで安全側に倒した |
| `test-server/server.mjs`（T02・T03） | 確認ページを追加し、外部通信させない | T02・T03 の Cookie に Domain 属性を付けず `Path` を当該ページに限定。T03 の外部ホスト script は HTML 仕様に基づき `type="text/plain"` とし、外部 link/img 等を一切配置しなかった | localhost 上の他ページへ Cookie が漏れるのを防ぐため、および test-server 閲覧時の外部通信ゼロを守るため |
| `src/shared/advisory-display.ts`（T04: §5.1） | `advisories: []` のみを持つ技術の扱いを設計で決め、§5.1 の表を満たす | `advisories: []` のみ（件数・状態なし）を古い形式と判定し、既存テスト 1 件を変更した。表示側（popup・dashboard・CSV・Markdown）は変更せず共有関数に集約。§5.1 の 1・2 行目の JSON `productAdvisoryCount` は従来どおり数値（0 以上）、`offlineMatchStatus` の `No Match` 変換も H9 範囲外として維持 | v1.6.x は `advisories: []` と状態のみを出力し件数を持たないため（現行エンジンは件数または `No Data` / `Not Covered` を必ず持つ）。また既存仕様の範囲外を不用意に変えないため |
| `README.md`・`docs/DETECTION_SPECIFICATION.md`・`PRIVACY_POLICY.md`（T05: §5.2） | 提出やり直し手順・CI 手順・国内 CMS/EC 説明を追加し、`PRIVACY_POLICY.md` の変更要否を確認 | 提出やり直し手順は既存節内に `####` で追記し、CI 手順は「承認待ちのまま動かないときを含む」趣旨で広く記述。国内 CMS/EC 説明は `spec:generate` で上書きされる §3 の外の §6.6 に記載。`PRIVACY_POLICY.md` と `THIRD_PARTY_NOTICES.md` は未変更 | テストおよび `spec:generate` との整合、GitHub の `GITHUB_TOKEN` PR の実挙動への安全側配慮、および収集情報の種類が増えないため |

## 7. 未解決の問題・既知の制限

- 停止・未完了のタスクはなし（全 5 タスク完了、退避変更・失敗テストなし）。
- **W3C Permissions Policy §5.2 と §9.2 の仕様不整合（T01）**: 値全体の形が違う場合の扱いが W3C Editor's Draft 内で §5.2（Member 無視＝既定の許可）と §9.2（許可リスト空＝無効）とで食い違っている。`SEC-PERM-04` 文面では両方を記載して断定を避けており、人が一次資料を確認する対象。
- **国内 CMS / EC の一部手がかりの一次資料確認（T02・T03）**: Movable Type の `generator` 書式、baserCMS の `generator`・Cookie `BASERCMS`、a-blog cms の `generator`・`/themes/system/`・`acms.js`、およびホステッド EC 5 サービスのドメイン・Cookie 名は 2026-12-20 の人の実サイト確認（改修指示書 §4）に依拠しており、公開一次資料での完全な裏付けは未了。
- **古い形式レポートの `offlineMatchStatus` 変換（T04）**: `exportReportToJson` において v1.6.x の `offlineMatchStatus: 'No Match'` を「収録 DB 上は該当なし (No Match)」へ変換する現行挙動を H9 の範囲外として残している（古い形式の技術への出力可否は人が判断）。
- **`GITHUB_TOKEN` で作成した PR の CI 挙動と `shasum` 一次資料（T05）**: GitHub の現行仕様上、`GITHUB_TOKEN` による PR の CI は「起動しない」のではなく「承認待ち」で作られる場合があるため、実運用上の挙動は人が確認する。また `shasum -a 256` の一次資料（man ページ）は未確認で指示書の記述をそのまま採用した。
- **E2E テスト（`npm run test:e2e`）**: 夜間モードのため未実行。

## 8. 人間の確認が必要な事項

> 画面を見る項目は、確認する URL と、そこで何が見えるべきかを記載しています。

- [ ] E2E（`KIT_SRC=~/patches/v1.8.5-kit node scripts/dev/check-v1.8.5.mjs --e2e`）の実行
- [ ] T01: `http://localhost:3000/permissions-policy-quoted-star` でポップアップ（幅 450px）を開き、セキュリティタブに Permissions-Policy の指摘が 2 件出ることを確認する（SEC-PERM-02 が LOW で出て、`camera`（すべてのオリジン（*））と `geolocation`（https のすべてのオリジン）が分かれて書かれ、ポートのワイルドカード `microphone` と `usb` は書かれない。SEC-PERM-04 が情報で `usb` について出て、「W3C の仕様では…既定の許可のまま」「Chrome では、自サイトを含めてこの機能が無効になる」旨がある。行とモーダルが横にはみ出さない）。
- [ ] T01: `http://localhost:3000/permissions-policy-ok` で Permissions-Policy の指摘が 1 件も無いこと、`http://localhost:3000/permissions-policy-unquoted-origin` で SEC-PERM-04 が H4 の文面（W3C と Chrome の違い）になり幅 450px で崩れないこと、`http://localhost:3000/permissions-policy-quoted-self` で SEC-PERM-04 が「すべて無効」の文面（自サイトを含めて無効になる可能性、「残りの項目で許可が決まります」無し、`"self"` 案内あり）になることを確認する。
- [ ] T02: `http://localhost:3000/cms-eccube` で技術一覧に「EC-CUBE」（と連動の PHP）が出て、根拠に `meta[name='eccube-csrf-token']` の名前はあるが CSRF トークンの値（ページの meta の content）はどこにも無いこと、脆弱性欄が「この技術の脆弱性は収録していません」であること、幅 450px で横にはみ出さないこと、および `chrome-extension://<拡張機能の ID>/dashboard.html` で `/cms-eccube` の履歴を開いて保存した Markdown・CSV・JSON のいずれにもトークンの値が無いことを確認する。
- [ ] T02: `http://localhost:3000/cms-movabletype` で「Movable Type」が版 `8.0.2` で出て PHP が連動しないこと、`http://localhost:3000/cms-basercms` で「baserCMS」（と PHP）が出ること、`http://localhost:3000/cms-ablogcms` で「a-blog cms」（と PHP）が出ること（いずれも幅 450px で崩れない）、および `http://localhost:3000/cms-hints-only` で 4 製品のどれも一覧に出ないことを確認する。
- [ ] T03: `http://localhost:3000/ec-colorme`（カラーミーショップ）、`http://localhost:3000/ec-makeshop`（MakeShop）、`http://localhost:3000/ec-futureshop`（futureshop）、`http://localhost:3000/ec-base`（BASE）、`http://localhost:3000/ec-stores`（STORES と Ruby on Rails）の各確認ページで該当サービスが一覧に出て、説明に「このページで〇〇の利用を検出」の趣旨、脆弱性欄が「この技術の脆弱性は収録していません」であり幅 450px で崩れないこと、`http://localhost:3000/ec-links-only` と `http://localhost:3000/ec-lookalike` で 5 サービスのどれも出ないこと、および開発者ツールの Network で外部ホストへのリクエストが無い（localhost のみ）ことを確認する。
- [ ] T04: `chrome-extension://<拡張機能の ID>/dashboard.html`（ダッシュボードの履歴）に v1.6.x 形式のレポートがあれば開き、技術の脆弱性の欄（ライブラリの表・技術の一覧）とポップアップ相当表示に「この履歴には脆弱性の照合結果がありません（古い形式のレポート）」が出て「収録 DB 上は該当なし」「収録していません」「現状維持」が出ないこと、JSON エクスポートの `productAdvisoryCount` が `null` であることを確かめる（無ければ「該当する履歴なし」）。
- [ ] T04: 今の版で `http://localhost:3000/` を調べ（ポップアップ 幅 450px・`chrome-extension://<拡張機能の ID>/dashboard.html`・Markdown／CSV／JSON エクスポート）、技術の脆弱性の欄が v1.8.4 と同じ（古い形式の文面が出ず JSON に `null` が無い）こと、および `http://localhost:3000/insecure-cookie` を調べて `chrome-extension://<拡張機能の ID>/dashboard.html` のライブラリの表で「… (候補)」行（出ない組み合わせ時は「候補の行なし」）の脆弱性欄が「この技術の脆弱性は収録していません」であることを確認する。
- [ ] T05: `chrome://extensions` で版が `1.8.5` であり、任意ページ（例 `http://localhost:3000/permissions-policy-ok`）のポップアップ（幅 450px で崩れない）と `chrome-extension://<拡張機能の ID>/dashboard.html` のバッジが `v1.8.5`、同ダッシュボードから出力した Markdown レポート冒頭の `**Inspector バージョン:** v1.8.5 (Manifest V3)`（指示書の「レポート §2 の拡張機能の版」）が `1.8.5` であることを確認する。
- [ ] T05: `https://github.com/moritama/web-inspector/blob/feature/v1.8.5/README.md` を開き、「Wappalyzer」「完全オフライン」が無く外部へ送信しない旨があること、提出のやり直し手順（`gh release download v<版> --pattern '*.zip'`・`shasum -a 256` 照合・手動提出、またはタグとドラフト削除後再実行）と CI が起動しないときの手順（`gh pr close <番号> && gh pr reopen <番号>`）があること、対応技術一覧に国内 CMS / EC の 9 つがあること、および `https://github.com/moritama/web-inspector/blob/feature/v1.8.5/docs/MAINTENANCE_GUIDE.md` の 3 章と `https://github.com/moritama/web-inspector/blob/feature/v1.8.5/docs/DETECTION_SPECIFICATION.md`（SEC-PERM-02・04 および §6.6）の内容を確認する。
- [ ] T05: `https://github.com/moritama/web-inspector/blob/feature/v1.8.5/PRIVACY_POLICY.md` について、v1.8.5 では T02・T03 で集める情報の種類（Cookie は名前のみ、EC-CUBE の meta は dom で存在のみ）および外部送信が増えないため未変更とした（T01・T05〔v1.8.4〕で追記したシークレットウィンドウの扱いを含め現行記述に過不足がないか確認する）。
- [ ] 未解決判断事項（§7）の確認: (1) W3C Permissions-Policy §5.2 と §9.2 の仕様差に対する H4 文面、(2) 実サイト確認に依拠した国内 CMS/EC の手がかり、(3) JSON エクスポートでの古い形式における `offlineMatchStatus: 'No Match'` 変換の維持可否、(4) `GITHUB_TOKEN` PR での CI 承認待ち挙動の実地確認。
- [ ] 外部の事実に基づく判定の根拠（事実・URL・確認日）:

| タスク | 事実・値 | 一次資料の URL | 確認日 |
| --- | --- | --- | --- |
| T01 | Permissions-Policy 構文（`sf-dictionary`、§5.2 Member Value 無視＝既定許可、§9.2 許可リスト空＝無効という仕様間の食い違い、§4.7 `permissions-source-expression`、§2 サブドメイン・ポートのワイルドカード例） | https://w3c.github.io/webappsec-permissions-policy/ （Editor's Draft, 16 November 2026） | 2026-12-22 |
| T01 | Chrome 158.0.8127.107 での測定挙動（`"*"`・`("http:" "https:")` 全許可、`("https:")`・`("https://*")`・`("https://*:*")` は https のみ許可、`none`・`"self"` 全不可、`:*`・サブドメイン`*`・パス付き有効、スキーム無し無効） | 改修指示書 §7.1（Chrome 158 測定記録） | 2026-12-18（測定）／2026-12-22（転記） |
| T01 | WHATWG URL の origin 解釈（ホスト `*` を受け付ける、`data:` は opaque、ポート `*` は解釈不可） | https://url.spec.whatwg.org/ | 2026-12-22 |
| T02 | EC-CUBE 4.3 標準テンプレートの `meta[name="eccube-csrf-token"]` と `.ec-headerNav`、公開パス `/html/template/`、Cookie 名例 `#ECCUBE_COOKIE_NAME=eccube` | https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/src/Eccube/Resource/template/default/default_frame.twig 、https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/src/Eccube/Resource/template/default/Block/login.twig 、https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/app/config/eccube/packages/framework.yaml 、https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/.env.dist | 2026-12-22 |
| T02 | Movable Type の `mt-search.cgi` および公式サイト（`website`） | https://github.com/movabletype/movabletype 、https://www.sixapart.jp/movabletype/ | 2026-12-22 |
| T02 | EC-CUBE 公式リポジトリ、baserCMS・a-blog cms 公式サイト（`website`）および baserCMS 5.4.x 設定確認 | https://github.com/EC-CUBE/ec-cube 、https://basercms.net/ 、https://github.com/baserproject/basercms/blob/5.4.x/config/app.php 、https://www.a-blogcms.jp/ | 2026-12-22 |
| T03 | ホステッド EC 5 サービスの公式サイト（`website`。STORES は `stores.fun` へ 301 転送） | https://shop-pro.jp/ 、https://www.makeshop.jp/ 、https://www.future-shop.jp/ 、https://thebase.com/ 、https://stores.jp/ | 2026-12-22 |
| T03 | HTML 仕様「prepare the script element」（`type="text/plain"` の script は `src` を取得しない）および `<a href>` のハイパーリンク仕様 | https://html.spec.whatwg.org/multipage/scripting.html#prepare-the-script-element 、https://html.spec.whatwg.org/multipage/links.html#following-hyperlinks | 2026-12-22 |
| T05 | `GITHUB_TOKEN` によるイベントは新規ワークフロー実行を作らない（PR は承認待ち実行になる場合あり）、`pull_request` の既定 activity type（`opened`・`synchronize`・`reopened`） | https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow 、https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows | 2026-12-23 |
| T05 | `gh release download`（ドラフトリリースも予定タグ名で探索）・`gh pr close`・`gh pr reopen` の仕様 | https://cli.github.com/manual/gh_release_download 、https://github.com/cli/cli/blob/trunk/pkg/cmd/release/shared/fetch.go 、https://cli.github.com/manual/gh_pr_close 、https://cli.github.com/manual/gh_pr_reopen | 2026-12-23 |

## 9. 変更ファイル一覧

```
 README.md                                          |  32 +-
 dashboard.html                                     |   2 +-
 docs/CHROME_WEB_STORE_GUIDE.md                     |   2 +-
 docs/DETECTION_SPECIFICATION.md                    |  29 +-
 docs/MAINTENANCE_GUIDE.md                          |  11 +
 docs/dev/v1.8.5/WORKLOG.md                         | 190 ++++++
 docs/dev/v1.8.5/design/T01.md                      | 267 ++++++++
 docs/dev/v1.8.5/design/T02.md                      | 373 +++++++++++
 docs/dev/v1.8.5/design/T03.md                      | 366 +++++++++++
 docs/dev/v1.8.5/design/T04.md                      | 151 +++++
 docs/dev/v1.8.5/design/T05.md                      | 237 +++++++
 package-lock.json                                  |   4 +-
 package.json                                       |   2 +-
 popup.html                                         |   2 +-
 public/manifest.json                               |   2 +-
 scripts/test-e2e-smoke.mjs                         | 247 +++++++-
 src/background/service-worker.ts                   |   2 +-
 src/content/dom-selectors.generated.ts             |   3 +
 src/dashboard/dashboard.ts                         |   2 +-
 src/detection/rules/cms.json                       | 327 ++++++++++
 src/detection/rules/index.ts                       |   2 +-
 src/export/csv.ts                                  |   4 +-
 src/export/json.ts                                 |   3 +-
 src/export/markdown.ts                             |   2 +-
 src/popup/popup.ts                                 |   2 +-
 src/security/headers.ts                            |  92 +--
 src/shared/advisory-display.ts                     |  21 +-
 src/shared/permissions-policy-allowlist.ts         | 108 ++++
 test-server/server.mjs                             | 314 +++++++++
 tests/domestic-cms-detection.test.ts               | 630 ++++++++++++++++++
 tests/eccube-csrf-token-leak.test.ts               | 160 +++++
 tests/fixtures/dom-signal-fixtures.ts              |  10 +
 tests/hosted-ec-detection.test.ts                  | 701 +++++++++++++++++++++
 tests/legacy-advisory-display.test.ts              |   8 +-
 tests/legacy-advisory-match-status.test.ts         | 556 ++++++++++++++++
 tests/permissions-policy-chrome-behavior.test.ts   | 546 ++++++++++++++++
 tests/permissions-policy-findings.test.ts            |   9 +-
 tests/permissions-policy-string-origin.test.ts       |  53 +-
 tests/release-docs-resubmit-domestic.test.ts       | 391 ++++++++++++
 tests/rule-reachability.test.ts                    |  16 +-
 tests/spec-integrity.test.ts                       |  10 +-
 tests/test-server-domestic-cms.test.ts             | 289 +++++++++
 tests/test-server-hosted-ec.test.ts                | 361 +++++++++++
 ...t-server-permissions-policy-quoted-star.test.ts | 234 +++++++
 44 files changed, 6660 insertions(+), 113 deletions(-)
```

## 10. 次回（v1.8.6 等）への申し送り

- 夜間に止まったタスクごとの原因と対処（WORKLOG の自動記録と kit-summary.json から 1 件ずつ。無ければ「なし」）: なし（`WORKLOG.md` に停止・未完了の記録はなく、`kit-summary.json` でも T01〜T05 の全 5 タスクが `result: "done"` で完了している。なお T03・T05 は実装の試行が 2 回〔retry 1 回〕となったが、それぞれ差分レビュー指摘対応およびテスト失敗 1 件の文言修正を同実行内で解決し完了しており、夜間停止は発生していない）。
- 国内 CMS / EC（指示書の要点: v1.8.5 は検出だけ。脆弱性・EOL の照合と JVN の取得元は後の版。版が取れるサイトは少ない）の次の段階で気づいたこと:
  - v1.8.5 は検出のみで `data/advisories/catalog.json` に追加しておらず、脆弱性・EOL の照合および JVN の取得元追加は後の版で対応する。
  - T02 で一次資料を確認した範囲でも、Movable Type 以外の国内 CMS（baserCMS・a-blog cms）は `generator` に版が付く書式を確認できず、EC-CUBE（4 系）やホステッド EC 5 サービスも含め、受動的調査で版を取れるサイトは少ない。将来の照合検討時は版取得の可否と JVN 等の取得元仕様の精査を前提とする必要がある。
- WordPress のプラグインの照合（指示書の要点: WEB INSPECTOR に統合する方向だが v1.8.5 では見送り）に関係して気づいたこと（無ければ「なし」）: なし
- 機能名の一覧（指示書の要点: W3C の features.md と src の一覧のずれを CI が週次で報告し、人が一覧を更新する）の保守:
  - 週次 CI（`.github/workflows/advisory-db-update.yml` / `scripts/advisories/check-permissions-policy-features.mjs`）が W3C の `features.md` と `src/shared/permissions-policy-features.json` のずれを検出し、DB 更新 PR 本文の「機能名の一覧の照合」節で報告する。ずれが報告された場合は、人が一次資料（`features.md`）を確認し、一覧と確認日（`checkedAt`）を手動で更新する（エージェントの作業ではない）。
- Shopify のルールの改善（指示書の要点: 資産を自ドメインの /cdn/shop/ から読む店があった。v1.8.5 では変えない）:
  - T03 でも既存の Shopify ルールは変更せずテストで定義を固定した。自ドメインの `/cdn/shop/` から資産を読み込む店舗に対応する際は、他サービス・汎用静的サイトとの誤検知を防ぐ条件を設計したうえで次版以降の候補として検討する。
- 作業中に気づいた改善点・リスク（夜間キットの改善点も含む）:
  - **総合チェック C33 の静的検査改善**: Permissions-Policy のオリジン判定を `src/shared/permissions-policy-allowlist.ts` へ分離した結果、`src/security/headers.ts` 単体を正規表現で見る C33 が WARN となった。共有モジュール経由の呼び出しも把握できるよう C33 の検査条件を調整するとよい。
  - **`test-server/server.mjs` の保守性（T03 retry 要因）**: 確認ページの増加に伴い `createRequestHandler` が肥大化し、T03 で 7 ページ分の重複ブロック混入（差分レビューで検出・修正）が起きた。ルートテーブル方式等への整理またはルート重複チェックの導入が望ましい。
  - **未解決確認事項のフォローアップ**: §7 に記した W3C Permissions-Policy §5.2 と §9.2 の仕様差、古い形式レポートの `offlineMatchStatus: 'No Match'` 変換の是非、`GITHUB_TOKEN` で開いた PR の CI 挙動（起動しないか承認待ちか）の実環境確認を人の確認結果に応じて整理する。
  - **T02 の所要時間（267 分）**: `kit-summary.json` 上で T02 の経過時間が 267 分と他タスク（10〜18 分）より長くなっている（試行 1 回・retry 0 回で完了）。夜間のタイムアウト・待ち時間設計の参考として記録する。
