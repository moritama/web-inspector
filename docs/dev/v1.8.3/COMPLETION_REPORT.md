# v1.8.3 完了報告書

## 1. サマリー

- 作業期間: 2026-11-24 16:38 〜 2026-11-25 15:57
- ブランチ / 最終コミット: `feature/v1.8.3` / `ad7aeb7`（起点は main の `b0dd879`）
- 結果: 完了 6 件 / 一部完了 0 件 / 停止・未完了 0 件（夜間キットのタスク 6 件。T00 は人の作業）
- 総合チェック（`node scripts/dev/check-v1.8.3.mjs`）: PASS 33 件、WARN 1 件（C24: 報告書作成前）、FAIL 1 件（C14: 報告書未作成）。本報告書の作成により C14 は解消（スクリプトが再チェック）。C24 の URL 記載も本報告書で網羅。
- 実施体制: 夜間（無人）モードで実施。設計とテスト・差分のレビューと、実装を、別々の AI コーディングエージェントが担当。変更範囲の確認・テスト・DB の再生成・コミットは夜間スクリプトが実行（v1.8.3 は外部データを取得せず、DB も変えない）。
- 一言で: RFC 9651 共通パーサーによる Permissions-Policy / Reporting-Endpoints 解析の一本化（T01）、ポップアップ・ダッシュボードからの脆弱性 DB 切り離しと CI 検査（T02）、Permissions-Policy の詳細診断（SEC-PERM-04, 05）・強い権限 9 件拡大・構文案内・確認ページ追加（T03）、機能名一覧の週次照合（T04）、DB サイズ上限監視の空白なし判定化と PR 差分表連携（T05）、バージョン 1.8.3 への引き上げと衛生チェックの印・仕様書等の更新（T06）をすべて完了。

## 2. 実行環境

| 項目 | 値 |
| --- | --- |
| OS | macOS 27.2.1 |
| Node.js / npm | Node.js: v24.13.0 / npm: 11.6.2 |
| 実装の担当 / モデル | AI コーディングエージェント CLI 1.5.16 / Gemini 3.8 Flash (High)（レビュー用: Gemini 4 Argon (High)） |
| 設計・レビューの担当 / モデル | AI コーディングエージェント CLI 2.1.311 (AI agent) / 既定（未指定） |

## 3. タスク別結果

| ID | 内容 | 結果 | 実装のコミット | 実装の試行 / retry | 所要（分） | テストレビューの指摘（採用 / 却下） | 期待値を変えた既存テスト | 備考 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| T01 | RFC 9651 の共通パーサー（F1） | 完了 | `188a3b6` | 1 / 0 | 81 | 0 件（0 / 0） | なし | |
| T02 | 表示用の関数の分離と DB の読み込みのチェック（F2） | 完了 | `321f129` | 2 / 1 | 194 | 0 件（0 / 0） | なし | |
| T03 | Permissions-Policy の判定と案内・強い権限・確認ページ（F1） | 完了 | `896d97d` | 1 / 0 | 23 | 0 件（0 / 0） | なし | |
| T04 | 機能名の一覧の週次照合（F1） | 完了 | `3e5910f` | 1 / 0 | 14 | 0 件（0 / 0） | なし | build-db（DB は不変） |
| T05 | サイズの監視を空白なしの大きさで（F2） | 完了 | `5fc103f` | 3 / 2 | 21 | 0 件（0 / 0） | なし | `tests/ci-check-size.test.ts` は合成データの作成方法のみ変更 |
| T06 | 版上げ 1.8.3・衛生チェックの印・文書 | 完了 | `ad7aeb7` | 1 / 0 | 52 | レビュー省略 | なし | `tests/advisory.test.ts` は行末に印コメント追加のみ |

- 設計で書いたテストが実装の前から通っていたタスク（夜間ログの red-check。無ければ「なし」）: なし（全タスクで実装前に赤＝新機能・モジュール未存在・新仕様による失敗を確認済み。T02 の `tests/display-output-golden.test.ts` は保存済み出力との退行確認用のため意図どおり全件通過）
- テストレビューで、指摘 0 件だったタスクの「検討した観点」（consideredPoints）の要点:
  - **T01**: 例外を外に漏らさず安全に捕捉（不正な入力・巨大な入力でも null を返却）、RFC 9651 公式テストケース全件合格（除外リスト空）、Reporting-Endpoints 解析失敗時に定義なしとして扱い既存警告を増やさないこと、Permissions-Policy の token / string の型レベルでの保持。
  - **T02**: `sortAdvisoriesByPriority` が DB 非依存の純粋関数であることの確認、`resolveTechAdvisoryDisplayInfo` が DB を引かず未設定時は 0 件・「不明」とすること、`scripts/ci/check-db-chunks.mjs` が静的・動的 import を追跡し DB ハッシュ値（digest）で確実に判定すること、偽 dist と実ビルドの双方での陽性・陰性検証。
  - **T03**: SEC-PERM-04 において string の中身（オリジンの正当性）はブラウザ仕様未定義のため断定・警告を避けること、機能名一覧の確認日（2026-11-24）明記と一覧外を「無効」と断定せず「認識しない可能性」と表現すること、SEC-PERM-03 の各種案内語句（単引用符・機能ごとに・小文字・余分なカンマ）が相互混入しないこと、`src/storage/exceptions.ts` を変更せず旧形式例外移行の一意性を損なわないこと、info 重大度により要確認件数やバッジを増やさないこと。
  - **T04**: 取得・解析失敗時も警告（`::warning::`）のみとして DB 更新を止めないこと、4 区分見出し欠落や 0 件時は「未確認」（`unchecked`）とし誤った削除報告を防止すること、`permissions-policy-features.json` を CI で自動書き換えしないこと、テスト実行時に外部通信を行わないこと。
  - **T05**: 配布物に近い空白なし（`JSON.stringify` の UTF-8 バイト数）でのサイズ監視、整形済みファイルサイズは記録のみとすること、上限値ちょうどは fail にせず合格（ok: true）とすること、前回 DB との差分表を PR 本文に追記する際上限超過時でも PR 作成を阻害せず CI に委ねること、JSON 解析不能時は推測せず安全側に fail とすること。

## 4. テスト結果

| コマンド | 結果 | 件数・要点 |
| --- | --- | --- |
| `npm test`（vitest） | 合格 | passed 4445 / skipped 0 / failed 0 |
| `npm run reports:lint` | 合格 | 回帰用フィクスチャで全項目合格（R01〜R10 違反なし） |
| `npm run build` | 合格 | service-worker: 924.85 KB、content-script: 12.06 KB、dist 合計: 1154.33 KB。popup / dashboard が読み込むチャンクから DB（約 700 KB）が排除され合計約 73 KB に削減 |
| 同梱 DB | 合格 | 起点（b0dd879）から不変（C13: PASS）。空白なしの大きさ: 640650 bytes（約 625.63 KB）、整形済み: 1059404 bytes（1034.57 KB）、distro 節: 278542 bytes（272.01 KB） |
| DB だけのリリースの予行（`scripts/ci/rehearse-db-release.mjs`） | 合格 | 全テスト合格（4445 passed） |
| `npm run test:e2e` | 未実行（夜間モード。人間が確認） | |
| `node scripts/dev/check-v1.8.3.mjs` | 合格 | PASS 33 / WARN 1 / FAIL 1。FAIL（C14）は本報告書の作成で解消（スクリプトが再チェック）。WARN（C24）は本報告書 §8 に確認 URL を網羅的に記載することで解消 |

- 起点（v1.8.2.1 のマージ後）のベースライン: passed 2182 前後 / skipped 0 / failed 0（actionlint がある環境）
- skip 中のテスト（REPORT_DATA.json の vitest.skipped をそのまま転記。0 件なら「なし」）: なし
- 期待値を変えた既存テスト（全件。設計メモの「期待値を変えた既存テスト」から。なければ「なし」）: なし

## 5. 変更の概要（利用者から見た変化）

1. Permissions-Policy の構文解析の一本化と詳細診断の追加（F1）
   - RFC 9651（Structured Fields for HTTP）準拠の共通パーサー（`src/shared/structured-fields.ts`）を新設し、Permissions-Policy および Reporting-Endpoints の解析処理を一本化。仕様に反する不正な構文を厳格に検出。
   - ブラウザが無視する書き方（SEC-PERM-04: 指定全体が無視される bare token/primitive、または括弧内で無視される項目）を info で検出。
   - 廃止された機能名（Retired: `document-domain`, `window-placement`）や一覧にない機能名を SEC-PERM-05（info）で検出。確認日（2026-11-24）を明記し、「ブラウザが認識しない可能性」として断定を避けた案内を表示。
   - SEC-PERM-03（構文エラー）の推奨文面を改善し、単引用符（'）・旧 Feature-Policy 構文（; 区切り/空白区切り）・大文字キー・余分なカンマを検出して具体的な修正方法を案内。
   - SEC-PERM-02（強い権限）の対象を 9 つ（`camera`, `microphone`, `geolocation`, `payment`, `usb`, `hid`, `serial`, `bluetooth`, `display-capture`）に拡大し、文面を「端末や画面に触れる権限」に統一。
   - test-server に 4 つの確認ページ（`/permissions-policy-unquoted-origin`, `/permissions-policy-retired`, `/permissions-policy-csp-style`, `/permissions-policy-ok`）を追加。

2. ポップアップおよびダッシュボードからの脆弱性 DB の分離（F2）
   - DB を参照しない表示・エクスポート用関数群（`resolveTechAdvisoryDisplayInfo` 等）を `src/shared/advisory-display.ts` に、表示用エビデンスフィルタを `src/shared/evidence-display.ts` に分離。
   - ポップアップおよびダッシュボードのバンドルから脆弱性 DB（約 700 KB）を完全に排除。メモリ使用量を抑制し、UI の読み込みを高速化。
   - CI において、画面から読み込まれるチャンクに DB が含まれておらず、service worker にのみ含まれていることを検証する `scripts/ci/check-db-chunks.mjs` を導入。

3. 週次 CI による機能名一覧の追跡とサイズ監視の見直し（F1, F2）
   - 週次 CI（`advisory-db-update.yml`）で、W3C features.md とローカルの機能名一覧（`permissions-policy-features.json`）を照合する `scripts/advisories/check-permissions-policy-features.mjs` を追加。ずれがあれば `build-report.json` および Actions 警告で報告。
   - DB サイズ上限監視（`scripts/ci/check-size.mjs`）を、配布物に近い「空白を除いた大きさ（`JSON.stringify` の UTF-8 バイト数）」での判定に変更。週次 DB 更新 PR 本文に前回 DB との差分表を追記する連携を追加。

4. バージョン 1.8.3 への引き上げと衛生チェックの改善（H10）
   - 拡張機能バージョンを 1.8.3 に引き上げ。
   - テストコード衛生チェック（`test-hygiene`）において、行末の印 `// hygiene-allow: technology-version <理由>` を導入し、ファイル単位の許可リストに頼らず安全に技術バージョンをテスト可能にした。

```mermaid
flowchart TD
    subgraph RFC9651["RFC 9651 共通パーサー (F1)"]
        SF["src/shared/structured-fields.ts<br/>(parseSfItem, parseSfList, parseSfDictionary)"]
    end

    subgraph Security["セキュリティ診断"]
        PP["src/security/headers.ts<br/>parsePermissionsPolicy / checkHttpHeaders"]
        RE["src/security/csp-extras.ts<br/>parseReportingEndpoints"]
        FEAT["src/shared/permissions-policy-features.json<br/>機能名一覧 (4区分)"]
    end

    subgraph SharedDisplay["表示・エクスポート用共有モジュール (F2)"]
        AD["src/shared/advisory-display.ts<br/>(DB 非依存)"]
        ED["src/shared/evidence-display.ts<br/>(ルール 非依存)"]
    end

    subgraph UI["UI / エクスポート (DB バンドル排除)"]
        POP["Popup<br/>src/popup/render.ts"]
        DASH["Dashboard<br/>src/dashboard/render.ts"]
        EXP["Export<br/>csv.ts, json.ts, markdown.ts"]
    end

    subgraph SW["バックグラウンド (DB 保持)"]
        WORKER["src/background/service-worker.ts"]
        DB["src/detection/advisory-db.json"]
    end

    SF --> PP
    SF --> RE
    FEAT --> PP

    AD --> POP
    AD --> DASH
    AD --> EXP
    ED --> POP
    ED --> DASH
    ED --> EXP

    WORKER --> DB
```

## 6. 指示からの逸脱・判断事項

| 箇所 | 指示 | 実際に行ったこと | 理由 |
| --- | --- | --- | --- |
| `src/security/headers.ts`（SEC-PERM-04） | §3.2: string の中身（オリジンの妥当性）を判定するかは設計で決める | string の中身（オリジンの正当性）は判定せず指摘なし（例: `camera=("*.example")` は指摘しない）とした | W3C 仕様（§4.7/§9.2）でオリジン正当性の具体的な手順が定められておらず、ブラウザごとの扱いも一次資料で未確認のため、安全側（断定しない・警告を増やしすぎない）をとった |
| `src/shared/advisory-display.ts`（`resolveTechAdvisoryDisplayInfo`） | 指示書 §4.1 の表では「DB は使わない」とされていたが、既存実装では技術が収録件数等を持たない場合に DB から補っていた | DB からの補いを完全に廃止し、値が無ければ収録件数 0・取得元なし・dataVersion「不明」とした | H7（画面と出力は DB を推移的に import しない）を厳格に守るため。v1.7.0 以降のレポートは常にこれらの値を保持しているため既存の表示に影響しない |
| `src/export/markdown.ts`（DB バージョン後退） | §4.1: 設計で決める | `ADVISORY_DB_VERSION` や固定日付への後退をやめ、レポートに版情報が無い場合は「不明」を表示した | 画面・出力から同梱 DB への推移的参照を完全に遮断し、推測による日付表示を避けるため |
| `src/storage/exceptions.ts` | T03 の変更可能ファイルに含まれていた | `src/storage/exceptions.ts`（`KNOWN_SECURITY_CHECK_SPECS`）は変更しなかった | 既存の checkId による照合で SEC-PERM-04・05 も許容でき、`KNOWN_SECURITY_CHECK_SPECS` に足すと項目名「Permissions-Policy」の旧形式の許容設定の一意な移行が壊れるため |
| `scripts/advisories/check-permissions-policy-features.mjs` | §3.4: check-distro-map.mjs に合わせる | PR 本文を生成する `pr-plan.mjs` は変更せず、`build-report.json` と Actions 警告注釈のみで報告した | K2.2 により `scripts/advisories/` の既存スクリプトを変更しない方針のため |
| 目視確認（拡張機能の版） | 指示書 §6 目視: レポート §2 の拡張機能の版 | Markdown レポート冒頭の「Inspector バージョン」の行を確認した | 既存の Markdown レポート生成仕様においてバージョンは冒頭に配置されており、指示にないレポート形式変更を避けたため |

## 7. 未解決の問題・既知の制限

- W3C Reporting §3.3 の string 以外の値の扱い（T01）:
  W3C Reporting §3.3 では値が string でない Reporting-Endpoints 項目は読み飛ばされる仕様だが、T01 では既存の警告を増やさないため、解析できたキーはすべて定義あり（今と同じ）としている。仕様に厳密に合わせるかは今後の版で検討が必要。
- string の中身がオリジンとして不正な場合の扱い（T03）:
  Permissions-Policy の string の値（`"*.example"` など）のオリジンとしての妥当性判定は未実装（ブラウザの扱いが未確認のため）。
- v1.7.0 より前の古い履歴レポートの表示（T02）:
  v1.7.0 より前の履歴レポート（収録件数等のメタデータを保持しない）では、DB からの補完が廃止されたため「この技術の脆弱性は収録していません」と表示される。より断定を避けた文面にするかは今後の版で判断。
- popup.ts / dashboard.ts / csv.ts の固定日付後退（T02）:
  popup.ts・dashboard.ts（`'2026-10-23'`）と csv.ts（`'2026.10'`）の DB バージョン後退値は、DB を import していないため変更せず残している。markdown.ts と同じく「不明」に揃えるかは今後の版で検討。
- ボット PR 本文への機能名照合結果の掲載（T04）:
  PR 本文生成スクリプト（`pr-plan.mjs`）を変更しなかったため、機能名のずれは `build-report.json` と Actions 注釈で確認する形となっている。PR 本文に載せるかは今後の版で検討。
- `scripts/validate-advisories.mjs` と `tests/advisory-db-invariants.test.ts` のサイズ判定（T05）:
  今も整形済みのファイルサイズを 2 MiB と比較している。現在の DB（約 1.03 MiB）では問題ないが、将来整形済みだけが 2 MiB を超えた場合に落ちる可能性がある。改修範囲外のため残されている。
- レポート §2 の拡張機能バージョン記載（T06）:
  指示書の「レポート §2 の拡張機能の版」に対し、現行レポートは冒頭にバージョンを表示している。§2 に版を表示すべきかは今後の版で検討。

## 8. 人間の確認が必要な事項

- [ ] E2E（`KIT_SRC=~/patches/v1.8.3-kit node scripts/dev/check-v1.8.3.mjs --e2e`）の実行（v1.8.2 で足した 450px と同じタブの 2 回の調査のケースが通ること、および検証 11 の Permissions-Policy 確認ページ 4 件で 450px 横スクロールなし・要確認件数不変が通ること）
- [ ] T01: `http://localhost:3000/https-only-headers` のレポート §5 で、Permissions-Policy の行が v1.8.2 と同じ（「ヘッダー未設定」の INFO / INFO、SEC-PERM-01）
- [ ] T02: ダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`。ポップアップから開く）の「データの出典とライセンス」欄が v1.8.2 と同じ（出典の名前・ライセンス・NVD の表示文・リンクが v1.8.2.1 と同じ）。`http://localhost:3000/distro-ubuntu-apache-php` を調べ、ポップアップの技術一覧で Apache と PHP の CVE の表示（Needs Review、上流参考件数、収録件数・取得元・dataVersion）と技術押下時のモーダル（KEV 表示、ほか N 件の折りたたみ、推奨文）が v1.8.2 と同じで幅 450px で横スクロールが出ない。ポップアップを右クリック→検証→Network（JS 絞り込み）で、700 KB 前後の JS（`security-status-*.js`）を読まない。同ページ調査後のダッシュボード技術詳細の CVE カードと表が v1.8.2 と同じ。同ページ調査後の Markdown 出力の概要「オフライン脆弱性DBバージョン」に DB の版（YYYY-MM-DD）が出る（「不明」にならない）
- [ ] T03: `http://localhost:3000/permissions-policy-unquoted-origin` で SEC-PERM-04（info、詳細に「指定全体が無視」「既定の許可のまま」と二重引用符の括弧リスト推奨）、`http://localhost:3000/permissions-policy-retired` で SEC-PERM-05（info、1 件に document-domain と interest-cohort の 2 つの名前、説明に「廃止」「ブラウザが認識しない可能性」と一覧確認日）、`http://localhost:3000/permissions-policy-csp-style` で SEC-PERM-03（info、推奨に単引用符の案内: CSP と違い self は引用符なし・オリジンは二重引用符）、`http://localhost:3000/permissions-policy-ok` で Permissions-Policy の指摘（SEC-PERM-01〜05）なし。いずれも info で、ポップアップの要確認の件数（`#attentionCount`）が増えず、幅 450px で横スクロールが出ない
- [ ] T04: push の後、GitHub の Actions で advisory-db-update.yml を手動実行（Run workflow）し、「Check Permissions-Policy feature list drift」の手順が成功（ログに `status=none` と「ずれなし」、注釈警告なし）で終わり、後続の「Diff against main」以降が正常に実行される（`https://github.com/moritama/web-inspector/actions`）
- [ ] T05: push の後、次の DB 更新の PR の本文に、末尾の「同梱 DB の大きさ（空白なし）」表があり、DB 全体・distro 節の空白なしの大きさと前回（origin/main）からの差が出ている（`https://github.com/moritama/web-inspector/pulls`）
- [ ] T06: `chrome://extensions` で版が 1.8.3。任意のページ（例 `http://localhost:3000/permissions-policy-ok`）でポップアップを開き、ヘッダーの版バッジが v1.8.3。同じページのダッシュボード（`chrome-extension://<拡張機能の ID>/dashboard.html`）で版バッジが v1.8.3。同じページの Markdown レポート冒頭の `**Inspector バージョン:** v1.8.3 (Manifest V3)`（指示書の「レポート §2 の拡張機能の版」）が 1.8.3
- [ ] `PRIVACY_POLICY.md` の変更の要否: 不要（読むヘッダーも通信も増えていない）
- [ ] 外部の事実に基づく判定の根拠（事実・URL・確認日）:
| 根拠 | 事実・値 | 一次資料の URL | 確認日 |
| --- | --- | --- | --- |
| T01 | RFC 9651 構文解析仕様（Item, List, Dictionary, 各種データ型） | https://www.rfc-editor.org/rfc/rfc9651 | 2026-11-25 |
| T01 | RFC 9651 公式テストケース | https://github.com/httpwg/structured-field-tests (commit 4a4782f) | 2026-11-25 |
| T01 | W3C Permissions Policy 構文仕様（§5.2, §9.1, §9.2） | https://w3c.github.io/webappsec-permissions-policy/ | 2026-11-25 |
| T01 | W3C Reporting 仕様（§3.2, §3.3） | https://w3c.github.io/reporting/ | 2026-11-25 |
| T01 | WHATWG Encoding 仕様（TextDecoder fatal, ignoreBOM） | https://encoding.spec.whatwg.org/#interface-textdecoder | 2026-11-25 |
| T02 | Vite 5 設定仕様（json.stringify, json.namedExports） | https://v5.vite.dev/config/shared-options | 2026-11-25 |
| T02 | Vite 5 機能仕様（JSON import, modulepreload） | https://v5.vite.dev/guide/features | 2026-11-25 |
| T03 | W3C Permissions Policy Editor's Draft（§4.7, §5.2, §9.1, §9.2） | https://w3c.github.io/webappsec-permissions-policy/ | 2026-11-25 |
| T03, T04 | W3C Permissions Policy features.md（4 区分の機能名一覧、commit 8f465be / 0ee9044） | https://raw.githubusercontent.com/w3c/webappsec-permissions-policy/main/features.md | 2026-11-25 |
| T03 | MDN Permissions-Policy ヘッダー仕様 | https://developer.mozilla.org/ja/docs/Web/HTTP/Headers/Permissions-Policy | 2026-11-25 |
| T05 | MDN JSON.stringify 仕様（space 未指定時の空白なし挙動） | https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Global_Objects/JSON/stringify | 2026-11-25 |
| T05 | Node.js Buffer API（Buffer.byteLength utf8 バイト数） | https://nodejs.org/api/buffer.html | 2026-11-25 |

## 9. 変更ファイル一覧

```
 .github/workflows/advisory-db-update.yml           |    22 +
 .github/workflows/ci.yml                           |     3 +
 README.md                                          |     6 +-
 dashboard.html                                     |     2 +-
 docs/DETECTION_SPECIFICATION.md                    |    11 +-
 docs/MAINTENANCE_GUIDE.md                          |    25 +-
 docs/dev/v1.8.3/WORKLOG.md                         |   190 +
 docs/dev/v1.8.3/design/T01.md                      |   220 +
 docs/dev/v1.8.3/design/T02.md                      |   296 +
 docs/dev/v1.8.3/design/T03.md                      |   230 +
 docs/dev/v1.8.3/design/T04.md                      |   247 +
 docs/dev/v1.8.3/design/T05.md                      |   200 +
 docs/dev/v1.8.3/design/T06.md                      |   153 +
 package-lock.json                                  |     4 +-
 package.json                                       |     2 +-
 popup.html                                         |     2 +-
 public/manifest.json                               |     2 +-
 .../check-permissions-policy-features.mjs          |   413 +
 scripts/ci/check-db-chunks.mjs                     |   369 +
 scripts/ci/check-size.mjs                          |   216 +-
 scripts/test-e2e-smoke.mjs                         |   113 +
 src/background/service-worker.ts                   |     2 +-
 src/dashboard/dashboard.ts                         |     2 +-
 src/dashboard/render.ts                            |     4 +-
 src/detection/advisory.ts                          |   315 +-
 src/detection/engine.ts                            |    48 +-
 src/detection/rules/index.ts                       |     2 +-
 src/export/csv.ts                                  |     6 +-
 src/export/json.ts                                 |     2 +-
 src/export/markdown.ts                             |     9 +-
 src/popup/popup.ts                                 |     2 +-
 src/popup/render.ts                                |     4 +-
 src/security/csp-extras.ts                         |    74 +-
 src/security/headers.ts                            |   467 +-
 src/shared/advisory-display.ts                     |   309 +
 src/shared/evidence-display.ts                     |    53 +
 src/shared/permissions-policy-features.json        |    97 +
 src/shared/permissions-policy-features.ts          |    34 +
 src/shared/structured-fields.ts                    |   471 +
 test-server/server.mjs                             |    49 +
 tests/advisory-db-size-diff-workflow.test.ts       |   136 +
 tests/advisory-display-split.test.ts               |   507 +
 tests/advisory.test.ts                             |     2 +-
 tests/ci-check-size-compact.test.ts                |   453 +
 tests/ci-check-size.test.ts                        |    15 +-
 tests/ci-db-chunks.test.ts                         |   597 +
 tests/display-output-golden.test.ts                |    92 +
 .../display-outputs/app-insights-cookies.csv       |    33 +
 .../app-insights-cookies.dashboard.html            |   352 +
 .../display-outputs/app-insights-cookies.json      |   298 +
 .../display-outputs/app-insights-cookies.md        |   178 +
 .../app-insights-cookies.popup.html                |   134 +
 .../display-outputs/csp-frame-ancestors.csv        |    28 +
 .../csp-frame-ancestors.dashboard.html             |   274 +
 .../display-outputs/csp-frame-ancestors.json       |   221 +
 .../display-outputs/csp-frame-ancestors.md         |   179 +
 .../display-outputs/csp-frame-ancestors.popup.html |    67 +
 tests/fixtures/display-outputs/cve-mixed.csv       |    32 +
 .../display-outputs/cve-mixed.dashboard.html       |  1007 +
 tests/fixtures/display-outputs/cve-mixed.json      |  1077 +
 tests/fixtures/display-outputs/cve-mixed.md        |   214 +
 .../fixtures/display-outputs/cve-mixed.popup.html  |  1055 +
 tests/fixtures/display-outputs/cve-mixed.report.json |  1090 +
 .../display-outputs/relative-urls-only.csv         |    26 +
 .../relative-urls-only.dashboard.html              |   352 +
 .../display-outputs/relative-urls-only.json        |   267 +
 .../fixtures/display-outputs/relative-urls-only.md |   180 +
 .../display-outputs/relative-urls-only.popup.html  |   134 +
 .../display-outputs/wordpress-legacy-ga.csv        |    30 +
 .../wordpress-legacy-ga.dashboard.html             |   370 +
 .../display-outputs/wordpress-legacy-ga.json       |   301 +
 .../display-outputs/wordpress-legacy-ga.md         |   181 +
 .../display-outputs/wordpress-legacy-ga.popup.html |   152 +
 .../fixtures/structured-field-tests/.editorconfig  |     9 +
 tests/fixtures/structured-field-tests/LICENSE.md   |    25 +
 tests/fixtures/structured-field-tests/README.md    |    83 +
 tests/fixtures/structured-field-tests/UPSTREAM.txt |     4 +
 tests/fixtures/structured-field-tests/binary.json  |   126 +
 tests/fixtures/structured-field-tests/boolean.json |    75 +
 tests/fixtures/structured-field-tests/date.json    |   107 +
 .../structured-field-tests/dictionary.json         |   169 +
 .../structured-field-tests/display-string.json     |   167 +
 .../fixtures/structured-field-tests/examples.json  |   208 +
 tests/fixtures/structured-field-tests/generate.py  |   589 +
 tests/fixtures/structured-field-tests/item.json    |    34 +
 .../structured-field-tests/key-generated.json      |  7013 +++++
 .../structured-field-tests/large-generated.json    | 28819 +++++++++++++++++++
 tests/fixtures/structured-field-tests/list.json    |    74 +
 .../fixtures/structured-field-tests/listlist.json  |    76 +
 .../structured-field-tests/number-generated.json   |  2374 ++
 tests/fixtures/structured-field-tests/number.json  |   301 +
 .../structured-field-tests/param-dict.json         |   119 +
 .../structured-field-tests/param-list.json         |   157 +
 .../structured-field-tests/param-listlist.json     |    36 +
 .../structured-field-tests/schema/.gitignore       |     2 +
 .../structured-field-tests/schema/README.md        |     8 +
 .../schema/expected.schema.json                    |   118 +
 .../structured-field-tests/schema/package.json     |    14 +
 .../schema/parse.schema.json                       |    45 +
 .../schema/serialize.schema.json                   |    34 +
 .../serialisation-tests/key-generated.json         |  6272 ++++
 .../serialisation-tests/number.json                |    93 +
 .../serialisation-tests/string-generated.json      |   299 +
 .../serialisation-tests/token-generated.json       |  1502 +
 .../structured-field-tests/string-generated.json   |  2335 ++
 tests/fixtures/structured-field-tests/string.json  |    88 +
 .../structured-field-tests/token-generated.json    |  2862 ++
 tests/fixtures/structured-field-tests/token.json   |    38 +
 tests/helpers/display-outputs.ts                   |    48 +
 tests/helpers/test-hygiene.ts                      |    63 +-
 tests/permissions-policy-features-drift.test.mjs   |   572 +
 tests/permissions-policy-features-workflow.test.ts |   100 +
 tests/permissions-policy-features.test.ts          |   112 +
 tests/permissions-policy-findings.test.ts          |   606 +
 tests/release-docs-permissions-policy.test.ts      |   202 +
 tests/sf-header-consumers.test.ts                  |   319 +
 tests/structured-fields.test.ts                    |   401 +
 tests/test-hygiene.test.ts                         |   183 +-
 tests/test-server-permissions-policy.test.ts       |   231 +
 119 files changed, 71122 insertions(+), 700 deletions(-)
```

## 10. 次回（v1.8.4）への申し送り

- 夜間に止まったタスクごとの原因と対処（WORKLOG の自動記録と kit-summary.json から 1 件ずつ。無ければ「なし」）:
  - **T05（サイズの監視を空白なしの大きさで）**:
    - **原因（食い違いの内容）**: 設計の工程で作成された受け入れテスト `tests/ci-check-size-compact.test.ts` L191 において、空白なし 900 KiB の DB に対し判定レベルが `warn` と期待されていた。しかし、advisoryDb のサイズ上限は 2 MiB であり、WARN のしきい値は 80%（1.6 MiB）であるため、900 KiB は 80% 未満であり仕様上は `ok` が正しい。実装の担当はテストの期待値と仕様の食い違いを正しく検知し、AGENTS.md のルール（実装担当はテストを変更しない）に従って `needsTestChange: true` と報告して処理を停止（自動記録コミット `b725bfd`）した。
    - **解決方法**: 変更を git stash（`v1.8.3 T05 stop 20261125-131518`）に退避後、人がテストの期待値を `ok` に直してコミット `00e5618`（Phase: design）を作成し、退避した実装は捨てた。その後 `RETRY_STOPPED=1` で再実行され、試行 1 回で無事合格しコミット `5fc103f` にて完了した。
  - **T02（表示用の関数の分離と DB の読み込みのチェック）**:
    - **原因**: 初回試行時に TypeScript strict の型検査エラー（`src/detection/advisory.ts` で関数移動に伴い未使用となった `DetectedTechnology` の import が残存）が発生した。
    - **解決方法**: 実装の担当が retry（試行 2 回目）において未使用 import を削除し、型検査およびテスト全件に合格してコミット `321f129` にて完了した。
- 一般公開（1.8.4）に向けた残り（Debian の表記、THIRD_PARTY_NOTICES.md の文面、PRIVACY_POLICY のシークレットの履歴、ストアの掲載情報）:
  - **Debian の表記**: 同梱 DB の distro 節に収録されている Debian Security Tracker 由来のデータについて、一次資料でライセンスが明記されていないため `license: null`（`licenseNote: "ライセンスの明記なし（出典のみ表示）"`）としている。2026-11-22 に debian-security-tracker@lists.debian.org へ利用条件を問い合わせ済み（返事待ち）。返事を受けて、THIRD_PARTY_NOTICES.md・`src/shared/data-sources.ts`・`scripts/advisories/lib/sources.mjs`・catalog.json の distroSources の表記を直す。
  - **THIRD_PARTY_NOTICES.md の文面**: 出典データのライセンス（OSV.dev、Ubuntu Security Notices の CC-BY-SA-4.0、endoflife.date の MIT、PSL の MPL 2.0、NVD の表示文）が網羅されているが、KEV・PSL の行の「（加工）」の言い回しが不自然（テストが「加工」の語を探すため）なので、一般公開の前に文面を手直しする。RFC 9651 の公式テストケース（`tests/fixtures/structured-field-tests/`、IETF Trust の修正 BSD 系）はテストにだけ使い配布物に入らないので、THIRD_PARTY_NOTICES.md の対象外（リポジトリには LICENSE.md と UPSTREAM.txt を置いている）。
  - **PRIVACY_POLICY のシークレットの履歴**: シークレットウィンドウのタブを調べた結果も、通常の履歴（`chrome.storage.local`）に残る。このことを PRIVACY_POLICY に書くか、シークレットのタブの結果を履歴に保存しないように実装を変えるかを、一般公開の前に決める。
  - **ストアの掲載情報**: Chrome Web Store / Edge アドオンストアのスクリーンショット、機能説明文（日本語・英語）の更新。
- 機能名の一覧（features.md）の保守（週次のずれの報告を受けて人が更新）:
  - T04 で構築した週次 CI（`advisory-db-update.yml`）により、W3C の `features.md` と `src/shared/permissions-policy-features.json` の差分が定期的に検出され、`build-report.json` や Actions 警告に報告される。
  - ずれが報告された際は、開発者が一次資料の URL を確認し、手動で JSON ファイルおよび確認日（`checkedAt`）を更新する。
- OS の対応表（distro-map.json）の保守:
  - 週次 CI で Launchpad および sources.debian.org とのバージョン突き合わせが継続して実行される。ずれが検出された場合は、一次資料を確認して `evidenceUrl`・`verifiedAt` を更新する運用を継続する。
- 作業中に気づいた改善点・リスク（夜間キットの改善点も含む）:
  - W3C Reporting §3.3 の厳密な仕様追従（値が string 以外のキーのスキップ）や、Permissions-Policy の string 値のオリジン妥当性検証の検討。
  - `scripts/validate-advisories.mjs` および `tests/advisory-db-invariants.test.ts` が現在も整形済みサイズを 2 MiB と比較している点について、T05 と同様に空白なしでの判定に統一する改修を検討する。
  - `pr-plan.mjs` を改修し、Permissions-Policy 機能名一覧の照合結果（ずれの有無）を週次 DB 更新 PR 本文にも表示できるようにする。
  - 夜間キットにおいて、設計段階での境界値・パーセント計算（T05 の WARN_RATIO 80% と 900 KiB の判定等）の期待値検証をより慎重に行うことで、実装工程での停止・再試行を未然に防止する。
