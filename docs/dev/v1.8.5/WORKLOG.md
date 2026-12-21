# v1.8.5 作業記録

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

## T01 設計  (2026-12-22 02:26)
- 変更ファイル: docs/dev/v1.8.5/design/T01.md（新規）, tests/permissions-policy-chrome-behavior.test.ts（新規）, tests/test-server-permissions-policy-quoted-star.test.ts（新規）, tests/permissions-policy-string-origin.test.ts（期待値の変更）, tests/permissions-policy-findings.test.ts（値の差し替え）
- 判断したこと:
  - 許可リストの項目を star / https-all / http-all / self / origin / invalid に分け、機能ごとに SEC-PERM-02 の対象（all / https-all）と SEC-PERM-04 の分類（whole / all-items / some-items）を決める関数を `src/shared/` に新しく作る方針にした。`parseOrigin` と `parsePermissionsPolicy` の `all` の意味は変えない（H3、既存テスト）
  - ポートの `:*` は取り除いてから `parseOrigin` に渡す。サブドメインの `*` とパス付きは今の `parseOrigin` で有効
  - H4 の文面に、既存テストが見分けに使う `指定全体`・`既定の許可` を残す（趣旨は変えない）。「すべて無効」の文面は `自サイト`・`無効`・`可能性` を含め、「残りの項目で許可が決まります」と `指定全体` を書かない
  - SEC-PERM-02 が両方の種類のとき、`*` の機能群 → 「すべてのオリジン（*）」 → https の機能群 → 「https のすべてのオリジン」の順に書く（指示書の例の順）
  - 指示書に無い値（安全側。テストしない）: `"http:"` だけは 02 も 04 も出さない。`("https:" none)` のように 02 の対象のリストは 04 を見ない（今の `(* none)` と同じ）。`"HTTPS:"` のような大文字は広げない
  - E2E の検証 11 は ok のページと要確認の件数が同じことを確かめているので、新しいページ（02 が出て 1 件多い）には `attentionDelta: 1` を足す仕様にした
  - 既存テストの期待値の変更は設計メモ「期待値を変えた既存テスト」に全件（H1 で `"*"` が 02 に、H4 で項目がすべて無効なリストの文面が変わるため）
- 外部の事実: Permissions-Policy の §5.2（他の形の Member Value は Member 全体を無視）と §9.2（値そのものが string・他の token なら許可リストが空＝無効）は一致していない。§4.7 で permissions-source-expression は CSP の scheme-source / host-source、§2 の例にサブドメインとポートのワイルドカード — https://w3c.github.io/webappsec-permissions-policy/ （Editor's Draft, 16 November 2026。2026-12-22 確認）。Chrome の挙動は指示書 §7.1 の測定（Chrome 158、2026-12-18）をそのまま使った（やり直していない）
- 未解決: H4 の文面は「W3C の仕様では…既定の許可のまま」と書くが、仕様の中で §5.2 と §9.2 が食い違っている（§9.2 の手順は Chrome と同じく無効になる）。文面は §5.2 に沿い「どちらの場合も意図どおりに効いていない可能性」で断定を避けた。人が一次資料を確かめるときに見てほしい（K5）
- テストレビューへの対応: 採用 2 件・却下 0 件（混在のテストの入力がすべて無効のリストになっていた誤りを一部だけ無効に直した。複数分類の混在で説明に機能名があることを足した。詳細は設計メモ「テストレビューへの対応」）
