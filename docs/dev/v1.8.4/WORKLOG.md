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
