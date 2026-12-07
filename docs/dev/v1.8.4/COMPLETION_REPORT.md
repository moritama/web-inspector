# v1.8.4 完了報告書

## 1. サマリー

- 作業期間: 2026-12-01 21:49 〜 2026-12-02 09:47（T00 準備コミット `d773137` 以降。夜間キットの稼働: 2026-12-02 00:19 〜 09:47）
- ブランチ / 最終コミット: `feature/v1.8.4` / `614736e`（T05 完了時点・本報告書コミット前）（起点は main の `f4444bd`、準備コミット `d773137`）
- 結果: 完了 5 件 / 一部完了 0 件 / 停止・未完了 0 件（夜間キットのタスク 5 件。T00 は人の作業）
- 総合チェック（`node scripts/dev/check-v1.8.4.mjs`）: PASS 38 件、WARN 1 件（C24: 報告書作成前）、FAIL 1 件（C14: 報告書未作成）。C14 は本報告書の作成で解消（スクリプトが再チェック）。C24 も §8 の画面確認項目に URL を明記したことで解消。
- 実施体制: 夜間（無人）モードで実施。設計とテスト・差分のレビューと、実装を、別々の AI コーディングエージェントが担当。変更範囲の確認・テスト・コミットは夜間スクリプトが実行（v1.8.4 は外部データを取得しない。DB は T00 の準備のコミットで人が distro-map.json を直して作り直したものから変えない）。
- 一言で: シークレットウィンドウでの調査履歴非保存とメモリ限定ヘッダー保持（T01）、DB 版表示の仮日付撤廃・古い形式履歴の文面統一・Markdown OS 推定根拠の重複排除（T02）、Reporting-Endpoints の string/URL 検証と Permissions-Policy の string オリジン判定・`"self"` 案内追加（T03）、週次 DB 更新 PR 本文への機能名照合節追加と DB サイズ空白なし判定統一（T04）、バージョン 1.8.4 への引き上げと `PRIVACY_POLICY.md`・`THIRD_PARTY_NOTICES.md`・各種ドキュメント更新（T05）の 5 タスクをすべて完了。

## 2. 実行環境

| 項目 | 値 |
| --- | --- |
| OS | macOS 27.2.1 |
| Node.js / npm | Node.js: v24.13.0 / npm: 11.6.2 |
| 実装の担当 / モデル | AI コーディングエージェント CLI 1.5.21 / Gemini 4 Hydrogen (High)（レビュー用: Gemini 4 Neon (High)） |
| 設計・レビューの担当 / モデル | AI コーディングエージェント CLI 2.1.311 (AI agent) / 既定（未指定） |

## 3. タスク別結果

| ID | 内容 | 結果 | 実装のコミット | 実装の試行 / retry | 所要（分） | テストレビューの指摘（採用 / 却下） | 期待値を変えた既存テスト | 備考 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | シークレットのタブでは調査結果を履歴に保存しない（A） | 完了 | `93cb48c` | 1 / 0 | 13 | 0 件（0 / 0） | なし | モデル: 設計・差分レビュー=既定（未指定）, テストレビュー=Gemini 4 Neon (High), 実装=Gemini 4 Hydrogen (High) |
| T02 | 表示のずれ（DB の版の仮の日付・古い形式の履歴の文面・OS リリースの推定の根拠の重複）（B） | 完了 | `b28b9cb` | 1 / 0 | 20 | 2 件（2 / 0） | なし | ロック後 L1 誤判定で一度停止し人が復元（§10 参照）。モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini 4 Neon (High), 実装=Gemini 4 Hydrogen (High) |
| T03 | Reporting-Endpoints と Permissions-Policy の string の項目（C） | 完了 | `a4ff55f` | 1 / 0 | 18 | 2 件（2 / 0） | `tests/permissions-policy-findings.test.ts`（1 件除外） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini 4 Neon (High), 実装=Gemini 4 Hydrogen (High) |
| T04 | CI（DB 更新 PR の本文に機能名の照合・DB のサイズの判定を揃える）（D） | 完了 | `778ae5b` | 1 / 0 | 15 | 1 件（1 / 0） | `tests/advisory-db-invariants.test.ts`（サイズ判定 2 件） | モデル: 設計・ロック・差分レビュー=既定（未指定）, テストレビュー=Gemini 4 Neon (High), 実装=Gemini 4 Hydrogen (High) |
| T05 | 版上げ 1.8.4・文書（PRIVACY_POLICY・THIRD_PARTY_NOTICES・README など） | 完了 | `614736e` | 1 / 0 | 9 | レビュー省略 | なし | モデル: 設計・差分レビュー=既定（未指定）, 実装=Gemini 4 Hydrogen (High) |

- 設計で書いたテストが実装の前から通っていたタスク（夜間ログの red-check。無ければ「なし」）: なし（全タスクで新規機能・新仕様のテストが実装前に失敗することを確認済み。陰性・互換・前提のケースのみ実装前から通過: T01 は 25 件中 19 件失敗・6 件通過、T02 は 79 件中 46 件失敗・33 件通過、T03 は 114 件中 73 件失敗・41 件通過、T04 は pr-plan 25 件中 21 件失敗・サイズ 8 件中 4 件失敗、T05 は 31 件中 17 件失敗・14 件通過）。
- テストレビューで、指摘 0 件だったタスクの「検討した観点」（consideredPoints）の要点:
  - **T01**: テストレビューは指摘 0 件（コミット `96c67fd` にて確定）。検討した観点（`consideredPoints`）の詳細はリポジトリ外の夜間キット側ログに記録されており、本環境内のファイルには未収録のため転記なし（T05 はレビュー省略）。

## 4. テスト結果

| コマンド | 結果 | 件数・要点 |
| --- | --- | --- |
| `npm test`（vitest） | 合格 | passed 4727 / skipped 0 / failed 0 |
| `npm run reports:lint` | 合格 | 回帰用フィクスチャで全項目合格（check-result.json C10: PASS） |
| `npm run build` | 合格 | content-script: 12.06 KB、service-worker: 932.03 KB、dist 合計: 1163.01 KB（`REPORT_DATA.json`）。popup が読み込むチャンク（4 件）合計: 74.18 KB、dashboard が読み込むチャンク（4 件）合計: 141.74 KB（重複を除いた popup・dashboard 合計: 174.51 KB、いずれも DB を含まないことを C25 で確認） |
| 同梱 DB | 合格 | T00 の準備のコミット（`d773137`）から変わっていない（C13: PASS、build-db --check C13b: PASS）。スキーマ 2.4、dataVersion `20261130`、minExtensionVersion `1.7.0`、totalAdvisories 418 件（fixed 301 / none 12 / partial 9 / unknown 96）、distro 22 リリース・74 エントリ・10 脆弱性リリース（278.31 KB）。空白なしの大きさ（`scripts/ci/check-size.mjs` 出力）: `[advisoryDb] OK: 647092 bytes（空白なし。整形済み 1073887 bytes / REPORT_DATA.json sizeKB: 1048.72 KB） (上限: 2097152 bytes)`、`[distro] OK: 284992 bytes (上限: 819200 bytes)`、`[dist] OK: 1190922 bytes (上限: 3145728 bytes)` |
| DB だけのリリースの予行（`scripts/ci/rehearse-db-release.mjs`） | 合格 | Tests 4727 passed (4727)（check-result.json C04: PASS） |
| `npm run test:e2e` | 未実行（夜間モード。人間が確認） | |
| `node scripts/dev/check-v1.8.4.mjs` | 報告書作成前: FAIL 1 / WARN 1 / PASS 38 | FAIL（C14: 完了報告書が未作成）は本報告書の作成で解消（スクリプトが再チェック）。WARN（C24: 完了報告書が未作成）は本報告書 §8 の画面確認項目への URL 記載により解消。その他 C01〜C13b、C15〜C35、K01、R01〜R04 はすべて PASS |

- 起点（v1.8.3.1 のマージ後＋準備のコミット）のベースライン: passed 4445 前後 / skipped 0 / failed 0（actionlint がある環境）
- skip 中のテスト（REPORT_DATA.json の vitest.skipped をそのまま転記。0 件なら「なし」）: なし
- 期待値を変えた既存テスト（全件。設計メモの「期待値を変えた既存テスト」から。なければ「なし」）:
  - `tests/permissions-policy-findings.test.ts`（「v1.8.3 T03: SEC-PERM-04 — 陰性（ブラウザが受け付ける書き方）」）: 陰性の一覧から `'camera=("*.example.test")'` を外した（T03 / H8 でスキームの無い string は URL にならず無視される項目となり SEC-PERM-04 が出るのが正しいため。陽性側は `tests/permissions-policy-string-origin.test.ts` で検証）。
  - `tests/advisory-db-invariants.test.ts`（「同梱 DB は validateDb を通ること（スキーマ 2.4 の検査を含む）」および「同梱 DB の空白なしの大きさ（JSON.stringify）が上限…」）: `validateDb` への `sizeBytes` 引数渡しを廃止し、サイズ比較を `JSON.parse` → `JSON.stringify` の空白なしバイト数比較および `check-size` の `compactBytes` との一致確認に変更（T04 / §5.2。期待値である「合格」「上限以下」自体は不変）。

## 5. 変更の概要（利用者から見た変化）

1. **シークレットウィンドウでの履歴非保存とメモリ限定ヘッダー保持（T01: H1〜H3）**
   - シークレットウィンドウのタブ（`tab.incognito === true`）で調査を実行した場合、調査履歴（`chrome.storage.local`）には保存せず、レポートに `historySkipped: 'incognito'` を設定します。
   - ポップアップに「シークレットウィンドウのため、履歴に保存していません。」という情報バナー（⚠️ のエラー表示ではなく `role="status"`、幅 450px で折り返し表示）を出します。調査結果の表示・JSON/CSV/Markdown エクスポート・バッジ更新は従来どおり利用できます。
   - シークレットのタブ（および種別が取得できないタブ）のレスポンスヘッダーは `chrome.storage.session` には書き込まずメモリ上（`memoryOnlyHeaderTabIds`）にのみ保持し、タブを閉じるか拡張機能が停止した時点で破棄されます。

2. **表示のずれの解消（T02: H4〜H6）**
   - DB の版が不明なときの仮の日付（`'2026-10-23'`）および仮の版（`'2026.10'`）を廃止し、共有関数 `formatAdvisoryDbVersion`（`src/shared/advisory-display.ts`）に一本化して「不明」と表示するようにしました（`popup.html` / `dashboard.html` の初期表示も `'不明'` へ統一）。
   - v1.7.0 より前に保存された照合情報（`productAdvisoryCount`・`advisoryMatchStatus`・`offlineMatchStatus`・`advisories`）を持たない古い形式の履歴レポートについて、「この技術の脆弱性は収録していません」「No Match」「現状維持」等と断定表示せず、「この履歴には脆弱性の照合結果がありません（古い形式のレポート）」と表示するよう統一しました。
   - Markdown レポートの「OS リリースの推定 (distroInference)」表の根拠列において、同一の「ヘッダー: 値」（ヘッダー名は大文字・小文字を区別せず、値は完全一致）が複数並ばないよう重複排除しました（`distroInference.evidence` 本体やポップアップ・ダッシュボード・JSON 出力は不変）。

3. **Reporting-Endpoints と Permissions-Policy の string 項目判定の改善（T03: H7〜H8）**
   - `parseReportingEndpoints`（`src/security/csp-extras.ts`）で、値が string でない項目および絶対 URL として解釈できない項目を読み飛ばすようにし、入力確認ループも `try` 内に収めました（パラメーターは無視、http も計上）。
   - `src/shared/url-origin.ts` に `parseOrigin` を新設し、`checkHttpHeaders`（`src/security/headers.ts`）の `SEC-PERM-04` で Permissions-Policy の string 項目が絶対 URL かつ opaque でない origin（`file:` は無効）のときのみ有効とみなすよう拡張しました。`"self"` のように二重引用符で囲まれた `self` がある場合は、引用符なしで書く案内を `recommendation` に追加し、説明文全般を「無視される可能性があります」の断定しない表現に統一しました（重大度は info のまま、要確認件数は増えません）。
   - `test-server/server.mjs` に確認ページ `/permissions-policy-quoted-self` を追加し、`scripts/test-e2e-smoke.mjs` の検証 11（`permPolicyTargets`）へ追加しました。

4. **週次 CI 報告の改善と DB サイズ判定の統一（T04: H9）**
   - `scripts/advisories/pr-plan.mjs` に `renderPermissionsPolicyFeaturesDriftSection` を追加し、`build-report.json` の `permissionsPolicyFeaturesDrift` に応じて DB 更新 PR 本文へ「機能名の一覧の照合」節（なし・ずれ・未確認・記録なしの 4 通り）を出力するようにしました。
   - `scripts/validate-advisories.mjs` の `validateDb` および CLI と `tests/advisory-db-invariants.test.ts` のサイズ判定を、`scripts/ci/check-size.mjs` と同じ空白なし JSON（`Buffer.byteLength(JSON.stringify(db))`、上限 2 MiB）に統一しました。

5. **バージョン 1.8.4 への引き上げと文書の整備（T05: §5.3）**
   - 拡張機能のバージョンを `1.8.4` に更新しました（`package.json`、`package-lock.json`、`public/manifest.json`、`RULES_VERSION`、各フォールバック文字列、HTML バッジ、`README.md`、`docs/DETECTION_SPECIFICATION.md`）。
   - `PRIVACY_POLICY.md`（日本語・英語）にシークレットウィンドウの動作条件・履歴非保存・メモリ限定ヘッダー保持を追記しました。
   - `THIRD_PARTY_NOTICES.md` の KEV・Public Suffix List 行から末尾の括弧書き「（加工）」を取り除き言い回しを揃えました（Debian 節は変更なし）。
   - `README.md` と `docs/MAINTENANCE_GUIDE.md` に `release.yml` 提出失敗時の手順・版上げ中の週次 DB 更新 PR の扱い・機能名照合節の読み方を追記し、`docs/DETECTION_SPECIFICATION.md` に `SEC-PERM-04` と `Reporting-Endpoints` の仕様を追記しました。

```mermaid
flowchart TD
    subgraph T01["T01: シークレットウィンドウ対応"]
        TAB["chrome.tabs / Tab.incognito"] --> SW["service-worker.ts<br/>executeInspection / webRequest"]
        SW -->|incognito: true| MEM["メモリ限定ヘッダー保持<br/>(memoryOnlyHeaderTabIds)"]
        SW -->|incognito: true| SKIP["historySkipped: 'incognito'<br/>(storage.local 非保存)"]
        SKIP --> POP_NOTICE["ポップアップ案内バナー<br/>(renderHistorySkippedNoticeHtml)"]
    end

    subgraph T02["T02: 表示のずれ解消"]
        AD["shared/advisory-display.ts<br/>formatAdvisoryDbVersion / isLegacyFormat"] --> UI["Popup / Dashboard / CSV / Markdown"]
        MD_DEDUP["export/markdown.ts<br/>OS推定根拠の重複排除"] --> UI
    end

    subgraph T03["T03: ヘッダー検証強化"]
        UO["shared/url-origin.ts<br/>parseOrigin (non-opaque, non-file)"] --> HDR["security/headers.ts<br/>SEC-PERM-04 + self案内"]
        CSPX["security/csp-extras.ts<br/>parseReportingEndpoints (string & 絶対URL)"]
    end

    subgraph T04["T04: CI & サイズ判定統一"]
        PR["pr-plan.mjs<br/>機能名の一覧の照合節 (4通り)"]
        VAL["validate-advisories.mjs<br/>空白なしバイト数判定 (2 MiB)"]
    end
```

## 6. 指示からの逸脱・判断事項

| 箇所 | 指示 | 実際に行ったこと | 理由 |
| --- | --- | --- | --- |
| `src/background/service-worker.ts`（T01: H2） | `webRequest` のイベントからシークレットかどうか判断できない場合は `chrome.tabs.get` で判断する | `chrome.tabs.get(details.tabId)` で確認し、取得失敗・結果不正時も安全側として `chrome.storage.session` に書かずメモリ（`memoryOnlyHeaderTabIds`）のみに保持し、`tabs.onReplaced` でも同様に session へ漏らさない実装とした | `webRequest` の `details` に `incognito` 項目が存在しないため（一次資料で確認）。判定不能時に session へ書くとブラウザ終了までシークレットタブの情報が残るおそれがあるため安全側に倒した |
| `scripts/test-e2e-smoke.mjs`（T01） | 画面文字列を増やすタスクは 450px での見え方を確かめる | 450px 折り返し（`overflow-wrap: anywhere`・固定幅なし）を Vitest で検証し、E2E へのシークレットタブケース追加は見送った | Playwright の拡張機能実行環境ではシークレットウィンドウでの拡張許可手順が安定しないため、実機目視確認（§8）と単体テストで担保した |
| `popup.html` / `dashboard.html`・`advisory.ts`（T02: H4） | 指示書 H4 は `popup.ts`・`dashboard.ts`・`csv.ts`・`service-worker.ts`・`advisory.ts` 後退値を対象として記載 | ルートの `popup.html`（`#advisoryDbBar`）と `dashboard.html`（`#dashAdvisoryDbDate`）の初期文字列の `2026-10-23` も `'不明'` に改めた。一方 `getAdvisoryDbMetadata` 自体は変更せず、`executeInspection` 側で `'unknown'` かつ `generatedAt` 空時に `advisoryDatabaseVersion` を未定義とした | 初期 HTML の仮日付が調査失敗時等に画面に残るのを防ぐため（H4 の趣旨に適合）。また `getAdvisoryDbMetadata` の既定値変更は範囲外のため呼び出し側で制御した |
| `src/shared/advisory-display.ts`（T02: H5） | 照合の情報 4 つが無い古い形式を「古い形式のレポート」表示にする | `advisories: []`（空配列）は照合情報ありとみなし、4 項目すべて欠落時のみ `isLegacyFormat: true` とした。JSON 出力の `advisoryStatusLabel` も共有関数の戻り値により新文面となることを許容した | v1.1.0 以降で照合済みの技術には `advisories: []` が入るため、誤って古い形式扱いになるのを防いだ |
| `src/security/csp-extras.ts`（T03: H7） | 相対 URL の扱いと W3C Reporting §3.3 の適用範囲を設計で決める | 引数を増やさず絶対 URL のみをキーに入れ、§3.3 step 1・5.3（potentially trustworthy 判定）は採らなかった | 呼び出し元の `evaluateCspExtraIssues` にページ URL が無く結果が食い違うのを防ぐため（H7 第一案）。また http エンドポイントへの警告増加を避けた |
| `src/security/headers.ts`（T03: H8） | W3C Permissions Policy 仕様と H8・§4.2 の表に沿って実装する | 現行 Editor's Draft §9.2 では `permissions-source-expression` で判定されるところ、指示書 H8・§4.2（および §9.3 相当）に従い `parseOrigin`（`file:` は環境差吸収のため除外）で判定し、SEC-PERM-04 の description 全体も「無視される可能性があります」の断定しない文面へ統一した | ブラウザ実機挙動が未確認であり仕様上の解釈差もあるため、指示書の指定を優先しつつ K3（断定しない）を厳守した |
| `scripts/advisories/pr-plan.mjs`（T04: §5.1） | `permissionsPolicyFeaturesDrift` の節が無い（古い build-report.json）ときは節を出さないか「記録なし」とする（設計で決定） | `--build-report` が渡されたのにキー欠落・破損がある場合は「記録なし」の節を出し、`planPullRequest` に引数未指定（`undefined`）の場合は節を出さない形にした | 照合手順の実行漏れを PR 上で可視化する安全側設計と、既存呼び出しの後方互換性の両立のため |
| `scripts/validate-advisories.mjs`（T04: §5.2） | 3 か所で空白なしバイト数判定を揃える | `validateDb(db, options)` の第 2 引数 `{ sizeBytes }` は既存互換のためシグネチャに残しつつ判定には使用せず、関数内で `Buffer.byteLength(JSON.stringify(db))` を計測するよう統一した | 呼び出し側の値（整形済みファイルサイズ等）による判定ずれを根本的に防ぐため |
| `PRIVACY_POLICY.md`（T05: H3） | 「既定ではシークレットウィンドウで動かない」旨を書く | 一次資料で既定値オフの明記を確認できなかったため、強い断定表現（「必ず」等）を避けて H3 の決定どおり記載した | 根拠未確認の部分について過剰な断定を避けるため（§8 で実機確認を依頼） |

## 7. 未解決の問題・既知の制限

- 停止・未完了のタスクはなし（全 5 タスク完了、退避変更・失敗テストなし）。
- **v1.6.x 形式の一部履歴の扱い（T02）**: v1.7.0 より前でも `advisoryMatchStatus` だけを持ち `productAdvisoryCount` が無い技術（v1.6.x の一部形式）は、§3.3 の 4 項目欠落条件に該当しないため 0 件扱いの「この技術の脆弱性は収録していません」と表示される。また古い形式の技術の JSON エクスポートにおける `productAdvisoryCount` は従来どおり `0` となる（いずれも T02 の仕様範囲外）。
- **`getAdvisoryDbMetadata` のフォールバック（T02）**: `generatedAt` が無い DB に対して現在時刻を返す実装のまま（同梱 DB には `generatedAt` が含まれるため実運用上は影響なし）。
- **W3C Permissions Policy §9.2 / §9.3 の仕様差とブラウザ実機挙動（T03）**: W3C Permissions Policy Editor's Draft §9.2（ヘッダー）は `permissions-source-expression` で判定し、URL/opaque 判定は §9.3（`allow` 属性）に書かれている。また Chromium / Firefox / Safari の実機ブラウザが `"self"` 等をどう解釈するかの実測確認は未実施（そのため文面は「可能性」と断定しない表現に留めている）。
- **シークレットウィンドウ許可の既定値表記の一次資料（T05）**: Chrome 公式ヘルプおよび拡張機能 API リファレンスでは「利用者が制御する設定」であることは確認できたが、既定値がオフである旨の明記は一次資料上で確認できていない（§8 で `chrome://extensions` の実機確認を実施）。
- **E2E テスト（`npm run test:e2e`）**: 夜間モードのため未実行。

## 8. 人間の確認が必要な事項

> 画面を見る項目は、確認する URL と期待する表示を明記しています。

- [ ] E2E（`KIT_SRC=~/patches/v1.8.4-kit node scripts/dev/check-v1.8.4.mjs --e2e`）の実行（`scripts/test-e2e-smoke.mjs` の検証 11 に追加した `/permissions-policy-quoted-self` を含む全 E2E ケースの合格確認）
- [ ] T01: `chrome://extensions` で拡張の「詳細」→「シークレット モードでの実行を許可する」が既定でオフであることを確認したうえで有効にし、シークレットウィンドウで `http://localhost:3000/` を開いてポップアップで調べる → ポップアップの技術一覧の上に「シークレットウィンドウのため、履歴に保存していません。」が出る。⚠️ や「履歴の保存に失敗しました」は出ない。幅 450px のポップアップで案内が折り返され、横スクロールが出ない。技術・セキュリティ・Cookie の結果と JSON・CSV のエクスポートのボタンは今までどおり使える
- [ ] T01: 通常のウィンドウで `chrome-extension://<拡張機能の ID>/dashboard.html` を開く → 上のシークレットウィンドウでの調査の前後で、履歴の件数が増えていない
- [ ] T01: 通常のウィンドウで `http://localhost:3000/` をポップアップで調べ、`chrome-extension://<拡張機能の ID>/dashboard.html` を開き直す → ポップアップに上の案内が出ない。ダッシュボードの履歴が 1 件増える
- [ ] T02: `http://localhost:3000/` で拡張のポップアップを開く → ポップアップの下の「🛡️ 脆弱性DB更新日:」の後ろが日付（`YYYY-MM-DD`）で、`2026-10-23` の固定の日付や 8 桁の数字ではない。幅 450px で 1 行に収まる
- [ ] T02: `chrome-extension://<拡張機能の ID>/dashboard.html`（ダッシュボード）を開く → 上部の「🛡️ 脆弱性DB:」の後ろが日付（`YYYY-MM-DD`）。また履歴から v1.7.0 より前に保存したレポートがあれば開き（無ければ「該当する履歴なし」と確認）、ライブラリの表と技術の一覧の脆弱性の欄に「この履歴には脆弱性の照合結果がありません（古い形式のレポート）」が出る（「収録していません」ではない）
- [ ] T02: `http://localhost:3000/distro-ubuntu-apache-php` を調査の後、`chrome-extension://<拡張機能の ID>/dashboard.html` から Markdown レポートを書き出す → 「OS リリースの推定 (distroInference)」の表の「推定根拠 (ヘッダー: 値)」の欄に、同じ「`server`: `Apache/… (Ubuntu)`」や「`x-powered-by`: `PHP/…`」が 2 回並ばない。ポップアップとダッシュボードの「推定根拠」は今までどおり判断トークンつきで全件出る
- [ ] T03: `http://localhost:3000/permissions-policy-quoted-self` を調べる → ポップアップのセキュリティ診断で、Permissions-Policy に SEC-PERM-04 が INFO で出る。根拠に `camera` があり（`microphone` は無い）、推奨対応（案内）に `"self"` を二重引用符で囲むと無視される可能性があり、self は引用符なしで書く旨の説明がある。幅 450px のポップアップで項目の行・モーダルに横スクロールが出ない
- [ ] T03: `http://localhost:3000/permissions-policy-ok` を調べる → Permissions-Policy の指摘（SEC-PERM-01〜05）が出ない。また `http://localhost:3000/permissions-policy-quoted-self` と `http://localhost:3000/permissions-policy-ok` の 2 つのページとも、ポップアップの「要確認」の件数が Permissions-Policy の指摘で増えない（SEC-PERM-04 は INFO で要確認に数えず、要確認の一覧に Permissions-Policy の行が無い）
- [ ] T04: push の後、GitHub の Actions で `advisory-db-update.yml` を手動実行（Run workflow）し、作られた DB 更新の PR の本文に「機能名の一覧の照合」の見出しの節があり、結果（なし・ずれ・未確認のどれか。ずれのときは追加・削除・区分の移動の件数と名前）が出ている（`https://github.com/moritama/web-inspector/pulls`）。DB に差が無く PR が作られなかった場合は「PR なし（DB の差なし）」
- [ ] T05: `chrome://extensions` で Web Technology & Security Inspector の版が `1.8.4` であり、任意のページ（例 `http://localhost:3000/permissions-policy-ok`）でポップアップを開くとヘッダーの版のバッジが `v1.8.4`（幅 450px で崩れない）、`chrome-extension://<拡張機能の ID>/dashboard.html` の版のバッジが `v1.8.4`、ダッシュボードから出力した Markdown レポート冒頭の `**Inspector バージョン:** v1.8.4 (Manifest V3)`（指示書の「レポート §2 の拡張機能の版」）が `v1.8.4` である
- [ ] T05: `https://github.com/moritama/web-inspector/blob/feature/v1.8.4/PRIVACY_POLICY.md` を開き、第 2 章（および第 3 章・第 4 章）にシークレットウィンドウの扱い（履歴に保存しないこと、シークレットのタブのヘッダーはメモリだけでタブを閉じるか拡張機能が止まると消えること、既定では動かず「シークレット モードでの実行を許可する」（Allow in incognito）を有効にしたときだけ動くこと）が日本語と英語で書かれており、読むヘッダーも通信も増えていないことを確認する
- [ ] T05: `https://github.com/moritama/web-inspector/blob/feature/v1.8.4/THIRD_PARTY_NOTICES.md` を開き、KEV と Public Suffix List の「加工の有無」に括弧書きの「（加工）」が無く、Debian の節が前と同じであることを確認する
- [ ] 外部の事実に基づく判定の根拠（事実・URL・確認日）:

| タスク | 事実・値 | 一次資料の URL | 確認日 |
| --- | --- | --- | --- |
| T01 | `chrome.webRequest` の `onBeforeRequest`・`onHeadersReceived` の `details` には `incognito` の項目が無い（`@types/chrome` の型定義でも確認） | https://developer.chrome.com/docs/extensions/reference/api/webRequest | 2026-12-02 |
| T01 | `tabs.Tab.incognito`（boolean）、`tabs.get(tabId)`、`tabs.onReplaced(addedTabId, removedTabId)` の仕様 | https://developer.chrome.com/docs/extensions/reference/api/tabs | 2026-12-02 |
| T01 | `chrome.storage.session` は拡張機能の無効化・再読み込み・更新およびブラウザ終了まで保持される（シークレットウィンドウを閉じても残る） | https://developer.chrome.com/docs/extensions/reference/api/storage | 2026-12-02 |
| T01, T05 | manifest の `incognito` 既定は `"spanning"` であり、`chrome.storage.local` / `sync` は通常とシークレットで常に共有される | https://developer.chrome.com/docs/extensions/reference/manifest/incognito | 2026-12-02 |
| T02 | HTTP のフィールド名は大文字・小文字を区別しない（RFC 9110 §5.1 Field Names） | https://www.rfc-editor.org/rfc/rfc9110.html#name-field-names | 2026-12-02 |
| T02 | HTTP のフィールドの値に一般的な大文字・小文字区別の規定は無い（RFC 9110 §5.5 Field Values） | https://www.rfc-editor.org/rfc/rfc9110.html#name-field-values | 2026-12-02 |
| T03 | W3C Reporting §3.2・§3.3（Editor's Draft, 22 September 2026）: `Reporting-Endpoints` は Dictionary でエントリ値は string、URI-reference として解釈不可なメンバーや string 以外はスキップ、パラメーターは無視 | https://w3c.github.io/reporting/ | 2026-12-02 |
| T03 | W3C Permissions Policy §5.2・§9.2・§9.3（Editor's Draft, 16 November 2026）: メンバー構文・ポリシー構築（§9.2）・`allow` 属性の URL/opaque origin 判定（§9.3） | https://w3c.github.io/webappsec-permissions-policy/ | 2026-12-02 |
| T03 | WHATWG URL Standard「origin」（Last Updated 19 November 2026）: ftp/http/https/ws/wss は tuple origin、`file:` は実装依存（迷ったら opaque）、`data:` 等は opaque origin（直列化は `"null"`） | https://url.spec.whatwg.org/#concept-url-origin | 2026-12-02 |
| T03 | RFC 9651 §4.2.2 Dictionary（重複キーは後の値で上書き） | https://www.rfc-editor.org/rfc/rfc9651 | 2026-12-02 |
| T05 | 拡張機能詳細ページの切り替え表記（英語「Allow in incognito」） | https://support.google.com/chrome_webstore/answer/2664769 | 2026-12-02 |
| T05 | 拡張機能詳細ページの切り替え表記（日本語「シークレット モードでの実行を許可する」） | https://support.google.com/chrome_webstore/answer/2664769?hl=ja | 2026-12-02 |
| T05 | シークレットでの実行は `chrome://extensions` 上で利用者が拡張機能ごとに制御する設定（`extension.isAllowedIncognitoAccess`） | https://developer.chrome.com/docs/extensions/reference/api/extension#method-isAllowedIncognitoAccess | 2026-12-02 |

## 9. 変更ファイル一覧

```
 PRIVACY_POLICY.md                                  |  11 +-
 README.md                                          |  14 +-
 THIRD_PARTY_NOTICES.md                             |   4 +-
 dashboard.html                                     |   4 +-
 data/advisories/distro-map.json                    |   2 +-
 docs/DETECTION_SPECIFICATION.md                    |   6 +-
 docs/MAINTENANCE_GUIDE.md                          |  17 +
 docs/dev/v1.8.4/WORKLOG.md                         | 162 ++++++
 docs/dev/v1.8.4/design/T01.md                      | 167 ++++++
 docs/dev/v1.8.4/design/T02.md                      | 210 ++++++++
 docs/dev/v1.8.4/design/T03.md                      | 197 ++++++++
 docs/dev/v1.8.4/design/T04.md                      | 214 ++++++++
 docs/dev/v1.8.4/design/T05.md                      | 197 ++++++++
 package-lock.json                                  |   4 +-
 package.json                                       |   2 +-
 popup.html                                         |   4 +-
 public/manifest.json                               |   2 +-
 scripts/advisories/pr-plan.mjs                     | 144 +++++-
 scripts/test-e2e-smoke.mjs                         |   1 +
 scripts/validate-advisories.mjs                    |  16 +-
 src/background/service-worker.ts                   |  91 +++-
 src/dashboard/dashboard.ts                         |   5 +-
 src/dashboard/render.ts                            |   4 +
 src/detection/advisory-db.json                     |   9 +-
 src/detection/advisory.ts                          |   2 +-
 src/detection/rules/index.ts                       |   2 +-
 src/export/csv.ts                                  |  15 +-
 src/export/markdown.ts                             |  26 +-
 src/popup/popup.ts                                 |  19 +-
 src/popup/render.ts                                |  19 +
 src/security/csp-extras.ts                         |  32 +-
 src/security/headers.ts                            |  45 +-
 src/shared/advisory-display.ts                     |  41 +-
 src/shared/types.ts                                |   2 +
 src/shared/url-origin.ts                           |  20 +
 test-server/server.mjs                             |  13 +
 tests/advisory-db-invariants.test.ts               | 187 ++++++-
 tests/db-version-display.test.ts                   | 293 +++++++++++
 tests/db-version-service-worker.test.ts            | 120 +++++
 tests/distro-evidence-markdown-dedup.test.ts       | 235 +++++++++
 tests/incognito-history.test.ts                    | 559 +++++++++++++++++++++
 tests/legacy-advisory-display.test.ts              | 293 +++++++++++
 tests/permissions-policy-findings.test.ts          |   4 +-
 tests/permissions-policy-string-origin.test.ts     | 382 ++++++++++++++
 tests/pr-plan-permissions-policy-features.test.mjs | 418 +++++++++++++++
 tests/release-docs-privacy-notices.test.ts         | 383 ++++++++++++++
 tests/reporting-endpoints-values.test.ts           | 174 +++++++
 ...t-server-permissions-policy-quoted-self.test.ts | 203 ++++++++
 48 files changed, 4859 insertions(+), 115 deletions(-)
```

## 10. 次回（v1.8.5）への申し送り

- 夜間に止まったタスクごとの原因と対処（WORKLOG の自動記録と kit-summary.json から 1 件ずつ。無ければ「なし」）:
  - **T02（表示のずれ（DB の版の仮の日付・古い形式の履歴の文面・OS リリースの推定の根拠の重複）（B））**:
    - **原因（何が食い違ったか）**: テストレビュー後のロック工程において、夜間スクリプトのロック後確認（L1: 「設計で変えていない既存のテストが落ちていないか」）が、すでに設計フェーズでコミット済みだった T02 の受け入れテスト 3 ファイル（`tests/db-version-display.test.ts`・`tests/db-version-service-worker.test.ts`・`tests/distro-evidence-markdown-dedup.test.ts`）を「設計で変えていない既存のテスト」と誤判定した。まだ実装前のためこれら新規テスト（`formatAdvisoryDbVersion` が `undefined` 等）が失敗し、L1 停止条件に該当して自動停止（コミット `e9b6e13 [T02][stop] 停止（自動記録）`、変更の退避先: `git stash` の「`v1.8.4 T02 stop 20261202-001913`」）となった。
    - **解決方法**: 人が夜間キットの L1 判定ロジックの不具合を修正したうえで、stash に退避されていたロック時の変更（テストレビュー指摘 2 件の反映）を復元してコミット `cdf734e [T02][design] テスト確定`（`Phase: design`）を作成し、`RETRY_STOPPED=1` で再実行した。その後の T02 実装は試行 1 回・retry 0 回で全テストに合格し、コミット `b28b9cb` にて完了した。
  - （T01、T03、T04、T05 には夜間の停止はなく、全 5 タスクが実装試行 1 回・retry 0 回で完了した。）
- 一般公開の残り（指示書の要点: v1.8.4 は限定公開のままリリースする。Debian Security Tracker のデータの利用条件を Debian に問い合わせており、期限〔仮 2026-12-15〕までに返事が来たら THIRD_PARTY_NOTICES.md とダッシュボードの「データの出典とライセンス」の Debian の表記を直し、来なければ今の表記のまま。公開範囲の切り替えは人がストアのダッシュボードで行う。エージェントの作業ではない）:
  - v1.8.4 は限定公開のままリリースする。
  - Debian Security Tracker のデータの利用条件を Debian へ問い合わせ済みであり、期限（仮 2026-12-15）までに返事が来た場合、その内容に応じて `THIRD_PARTY_NOTICES.md` およびダッシュボードの「データの出典とライセンス」欄（関連するデータ出典定義）の Debian の表記を人が更新する。期限までに返事が来ない場合は、現行表記（ライセンスの明記なし・出典のみ表示）のまま維持する。
  - Chrome Web Store / Edge アドオンストアの公開範囲の切り替えおよびストア掲載情報の更新は、人がストアのデベロッパー ダッシュボードで行う（エージェントの作業ではない）。
- 機能名の一覧（指示書の要点: W3C の features.md と src の一覧のずれを CI が週次で報告し、人が一覧を更新する）の保守:
  - 週次 CI（`advisory-db-update.yml` / `scripts/advisories/check-permissions-policy-features.mjs`）が W3C の `features.md` と `src/shared/permissions-policy-features.json` のずれを検出し、T04 で実装した `pr-plan.mjs` により DB 更新 PR の本文「機能名の一覧の照合 (permissions-policy-features.json)」節および `build-report.json` に結果（なし・ずれ・未確認・記録なし）を報告する。ずれが報告された場合は、人が一次資料（`features.md`）を確認し、一覧ファイルと確認日（`checkedAt`）を手動で更新する。
- OS の対応表（指示書の要点: data/advisories/distro-map.json の上流版とリリースの対応。CI が週次でずれを報告し、人が一次資料で確かめて直す）の保守:
  - 週次 CI（`advisory-db-update.yml` / `scripts/advisories/check-distro-map.mjs`）が `data/advisories/distro-map.json` の上流版とリリースの対応のずれを検査し、PR 本文「対応表のずれ」節で報告する。ずれが報告された場合は、人が一次資料（Launchpad / Debian Tracker 等）を確認して `distro-map.json`（`evidenceUrl`・`verifiedAt`）を手動で修正する（なお `REPORT_DATA.json` の `distroMapDrift` に記録された 2026-11-30 時点の `debian:13` `openssl` `3.5.9` のずれは T00 で人が `distro-map.json` へ反映し DB を再生成済み。v1.8.4 では外部データ取得を行っていないため前日の `build-report.json` 値が残っている）。
- 作業中に気づいた改善点・リスク（夜間キットの改善点も含む）:
  - 夜間キットの L1（ロック後確認）が設計工程で追加・コミット済みの新規テストファイルを「設計で変えていない既存テスト」と誤判定した不具合については人が修正済みだが、今後同様のフェーズ間判定で誤停止が起きないよう、設計フェーズ全体（設計初回〜ロック）の変更ファイル集合を基準に判定する運用を継続すること。
  - T02 設計時に調査用一時スクリプト（`.agy-out/t02-inspect.mjs`）が未使用のまま残った例があったため、不要一時ファイルの整理手順があるとよい。
  - §7 に記した W3C Permissions Policy §9.2 と §9.3 の仕様差および主要ブラウザにおける `"self"` 等の実機挙動、v1.6.x 一部形式の古い履歴表示、`chrome://extensions` におけるシークレット許可の既定値の一次資料確認については、必要に応じて次期版（v1.8.5）以降で再確認・見直しを検討する。
