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
