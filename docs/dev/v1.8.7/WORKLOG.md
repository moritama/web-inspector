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
