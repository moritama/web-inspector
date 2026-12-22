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

## T01 実装  (2026-12-22 02:35)
- 変更ファイル: src/shared/permissions-policy-allowlist.ts（新規）, src/security/headers.ts, test-server/server.mjs, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - 設計メモに従い、`src/shared/permissions-policy-allowlist.ts` に `classifyPermissionsPolicyItem` と `assessPermissionsPolicyMember` を新設し、`src/security/headers.ts` の SEC-PERM-02 / SEC-PERM-04 判定を置き換えた。`parseOrigin`（`src/shared/url-origin.ts`）と `parsePermissionsPolicy` の `all` の意味は変えていない
  - ポートの `:*` 除去は設計メモの正規表現に従い、`<scheme>://<host>:*` の後ろが末尾または `/` `?` `#` のときのみ除去して `parseOrigin` に渡すようにした
  - SEC-PERM-02 は `POWERFUL_FEATURES` の順で `all` と `https-all` の機能群に分け、両方が該当する場合は `*` の機能群 → 「すべてのオリジン（*）」 → `https-all` の機能群 → 「https のすべてのオリジン」の順で 1 件にまとめた
  - SEC-PERM-04 は `whole` / `all-items` / `some-items` の 3 分類をそれぞれ機能名で始め、空白区切りで連結した。`whole` の文面には設計メモどおり `指定全体`・`既定の許可` と Chrome 確認情報（`Chrome 158、2026-12 確認`）を含め、「どちらの場合も意図どおりに効いていない可能性」で断定を避けた
  - `test-server/server.mjs` に `/permissions-policy-quoted-star` を追加し、`scripts/test-e2e-smoke.mjs` の検証 11 に `attentionDelta: 1` を導入して期待件数を比較するようにした
  - ローカルでは `./node_modules/.bin/tsc --noEmit` と `node --check` による型検査・構文検査まで確認済み（Vitest 全体実行・build・reports:lint はスクリプト側で実行）
- 外部の事実:
  - Permissions-Policy の構文・解釈（§4.7, §5.2, §6.1, §9.2）— https://w3c.github.io/webappsec-permissions-policy/ （Editor's Draft, 16 November 2026。設計メモより引用、2026-12-22 確認）
  - Chrome 158 の測定挙動（`"*"`、`("https:")`、`("http:" "https:")`、`:*`、`none`、`"self"` 等）— 設計メモ（指示書 §7.1、2026-12-18 測定）より引用
  - WHATWG URL の origin 解釈 — https://url.spec.whatwg.org/ （設計メモより引用、2026-12-22 確認）
- 未解決: なし（設計メモの未解決事項にある W3C §5.2 と §9.2 の食い違いは、設計メモどおり両方を併記して断定を避けた）

## T02 設計  (2026-12-22 06:50)
- 変更ファイル: docs/dev/v1.8.5/design/T02.md（新規）, tests/domestic-cms-detection.test.ts（新規）, tests/eccube-csrf-token-leak.test.ts（新規）, tests/test-server-domestic-cms.test.ts（新規）, tests/fixtures/dom-signal-fixtures.ts（フィクスチャの追加）, tests/rule-reachability.test.ts（弱いシグナルの許可リストをシグナル単位に）, tests/spec-integrity.test.ts（技術数の直書きをやめた）
- 判断したこと:
  - 4 製品のルールを cms.json にそのまま写せる JSON で設計メモに書いた。強い手がかりは 75〜95、補助は 30。EC-CUBE の補助だけのページは根拠の種類が最大 4 つ（script-url・css-url・link・html）になるので、`30 + 6 + 6 + 6 = 48 < 50`。補助を 35 にすると 56 で H6 に反するため、補助は 30 以下とした
  - エンジンは dom のシグナルの pattern を h1・h2 のテキストとも照合するため、部分一致だと「eccube-csrf-token の解説」のような見出しで EC-CUBE を強く出してしまう。§4.1 の陰性（本文の文字だけでは出さない）の趣旨から、dom の pattern はセレクタの文字列全体に `^…$` で合わせる方針にし、見出しの陰性テストを足した
  - Cookie のシグナルは pattern が無いと target がそのまま正規表現になる（`eccube` が `eccube_test` に当たる）ため、`^eccube$`・`^BASERCMS$` を必須とした
  - generator の版は Movable Type だけ取る（指示書が決めているのは MT だけ）。baserCMS・a-blog cms の generator に版が付く形は一次資料で確かめられず、versionRegex を付けない
  - EC-CUBE のトークンの経路: content-script は meta の content を metaTags に入れるが、executeInspection は DomSignals をレポートに保存せず、metaTags を読むのはエンジンの meta 型と coverage（件数）だけ。meta 型で取らなければ履歴・出力に入らない。今の版で metaTags の content が履歴・エクスポートに入る経路は無かった（申し送りなし）
  - DETECTION_SPECIFICATION §4（連動推論の図と表）は spec:generate の範囲外で、spec-integrity が implies と比べるため、実装の担当が 3 行ずつ手で足す仕様にした
  - test-server の `eccube`・`BASERCMS` の Cookie は Path をそのページに限る（localhost のほかのページで出ないように）
  - 既存テストの変更 2 件（spec-integrity の 75 の直書き、rule-reachability の許可リスト）とフィクスチャの追加は、設計メモ「期待値を変えた既存テスト」に理由とともに書いた
- 外部の事実:
  - EC-CUBE 4.3 の標準テンプレートの `eccube-csrf-token` の meta — https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/src/Eccube/Resource/template/default/default_frame.twig （2026-12-22 確認）
  - EC-CUBE 4.3 の `.ec-headerNav` — https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/src/Eccube/Resource/template/default/Block/login.twig （2026-12-22 確認）
  - EC-CUBE の Cookie の名前は環境変数で、`.env.dist` の例は `#ECCUBE_COOKIE_NAME=eccube` — https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/.env.dist （2026-12-22 確認。既定値は未確認）
  - Movable Type の `mt-search.cgi` — https://github.com/movabletype/movabletype （2026-12-22 確認）
  - 公式サイト（website）: https://www.sixapart.jp/movabletype/ 、https://basercms.net/ 、https://www.a-blogcms.jp/ （2026-12-22 確認）。EC-CUBE の公式サイトは自動取得を拒否したため https://github.com/EC-CUBE/ec-cube を使う
  - 未確認: MT の generator の書式、baserCMS の generator・Cookie `BASERCMS`、a-blog cms の generator・`/themes/system/`・`acms.js`。指示書 §4.1（人の実サイトの確認、2026-12-20）に従う
- 未解決: 上の「未確認」の手がかりは公式の一次資料で裏付けられなかった（指示書 §4.1 の実サイトの確認に依る）。人が朝の確認で見てほしい

## T02 実装  (2026-12-22 06:59)
- 変更ファイル: src/detection/rules/cms.json, docs/DETECTION_SPECIFICATION.md, test-server/server.mjs, scripts/test-e2e-smoke.mjs
- 判断したこと:
  - 設計メモに従い、`src/detection/rules/cms.json` の Joomla の後・Shopify の前に `ec-cube`・`movable-type`・`basercms`・`a-blog-cms` の 4 ルールを追加した。EC-CUBE の `eccube-csrf-token` は `meta` 型ではなく `dom` 型（`pattern` は `^meta\[name='eccube-csrf-token'\]$`）で存在のみを検出し、トークン値を根拠に残さないようにした。また Cookie の `pattern`（`^eccube$`・`^BASERCMS$`）と、見出しテキストへの誤一致を防ぐための `dom` 完全一致パターン（`^...$`）を設計メモどおりに設定し、補助シグナルの重みはすべて 30 とした
  - `docs/DETECTION_SPECIFICATION.md` §4 の Mermaid 図と連動推論マトリクス表に、`ec-cube`・`basercms`・`a-blog-cms` から `php`（`runtime-dependency`, `unknown`, `0.95`）への 3 行ずつを手動で追加した（§3 のカタログ・README の表・`src/content/dom-selectors.generated.ts` はスクリプト側の `npm run spec:generate` で生成されるため未編集）
  - `test-server/server.mjs` の `TEST_PAGES` とリクエストハンドラーに `/cms-eccube`・`/cms-movabletype`・`/cms-basercms`・`/cms-ablogcms`・`/cms-hints-only` の 5 ページと、各ページが参照する静的パス用のローカルスタブ（外部ホスト参照なし）を追加した。`/cms-eccube` と `/cms-basercms` の Cookie は `Domain` 属性なし（host-only）・`Path` を各ページに限定した。`/cms-eccube` の CSRF トークン文字列は `<meta>` の `content` 1 か所のみに配置し、`/cms-hints-only` には強い手がかりとなる文字列や Cookie を含めないようにした
  - `scripts/test-e2e-smoke.mjs` に検証 12 を追加し、4 製品の確認ページでの検出・Movable Type の版 `8.0.2` 表示・`/cms-eccube` でポップアップに CSRF トークンが表示されないこと・`/cms-hints-only` で 4 製品が未検出であること・450px 幅で横にはみ出さないことを検証する手順を追加した（`/cms-hints-only` は検出 0 件時に `.empty-state` が描画されるため `.item-row, .empty-state` を待機する形にした）
  - ローカルでは `./node_modules/.bin/tsc --noEmit`・`node --check`・`cms.json` の JSON パース検査まで確認済み（`spec:generate`・Vitest 全体実行・build・`reports:lint` はスクリプト側で実行）
- 外部の事実:
  - EC-CUBE 4.3 標準テンプレートの `eccube-csrf-token` meta 要素 — https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/src/Eccube/Resource/template/default/default_frame.twig （設計メモより引用、2026-12-22 確認）
  - EC-CUBE 4.3 標準テンプレートの `.ec-headerNav` — https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/src/Eccube/Resource/template/default/Block/login.twig （設計メモより引用、2026-12-22 確認）
  - EC-CUBE 4.3 テンプレートの公開パス `/html/template/` — https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/app/config/eccube/packages/framework.yaml （設計メモより引用、2026-12-22 確認）
  - EC-CUBE 4.3 の Cookie 名例 `#ECCUBE_COOKIE_NAME=eccube` — https://raw.githubusercontent.com/EC-CUBE/ec-cube/4.3/.env.dist （設計メモより引用、2026-12-22 確認。既定値は未確認）
  - Movable Type の `mt-search.cgi` — https://github.com/movabletype/movabletype （設計メモより引用、2026-12-22 確認）
  - 公式サイト（website）: https://github.com/EC-CUBE/ec-cube 、https://www.sixapart.jp/movabletype/ 、https://basercms.net/ 、https://www.a-blogcms.jp/ （設計メモより引用、2026-12-22 確認）
  - 未確認の手がかり（Movable Type の generator 書式、baserCMS の generator と Cookie `BASERCMS`、a-blog cms の generator・`/themes/system/`・`acms.js`）は設計メモ（指示書 §4.1 の実サイト確認、2026-12-20）に従った
- 未解決: なし（`spec:generate` による §3・README・`dom-selectors.generated.ts` の同期と Vitest 全体実行は後続スクリプトにて実施）

## T03 設計  (2026-12-22 09:03)
- 変更ファイル: docs/dev/v1.8.5/design/T03.md（新規）、tests/hosted-ec-detection.test.ts（新規）、tests/test-server-hosted-ec.test.ts（新規）
- 判断したこと:
  - 5 つのルール（`colorme-shop`・`makeshop`・`futureshop`・`base-ec`・`stores`）を cms.json に足す JSON を設計メモに書いた。ホストの正規表現は `^https?://` で始めてホストの後ろを `(?::[0-9]+)?(?:[/?#]|$)` で閉じ、パスやクエリの中のドメイン・似たドメイン（`notshop-pro.jp`・`shop-pro.jp.example.test`・`xmakeshop.jp`・`thebase.info`・`future-shop.network` など）に当たらないようにした
  - §4.2 の書き分けどおり、カラーミーショップ・BASE は apex とサブドメイン、MakeShop・futureshop はサブドメインだけ、STORES は `st-cdn.net` そのものだけ。決まっていない部分（MakeShop・futureshop の apex、STORES のサブドメイン）はテストしない
  - Cookie だけで出すのは 4 つ（§6 T03）。STORES の `shop_sid`、MakeShop の `tempid`・`slvd`・`makeshop_bxslider`、futureshop の `cma-shopkey` は補助（重み 30）。補助だけの最大は MakeShop の `30 + 6 + 6 = 42 < 50`
  - 親ドメインだけの Cookie は既存の降格（v1.8.2 T03）で `min(75, 35) = 35`、low。新しい仕組みは要らない
  - 説明文は「このページで〇〇の利用を検出」を含め、「このサイトは」「サイト全体」「該当なし」「安全」を使わない（H7。テストする）。implies は付けない（DETECTION_SPECIFICATION §4 は変わらない）
  - test-server の確認ページ 7 つ（5 サービス・`<a href>` だけ・似たドメインだけ）。外部ホストの script は `type="text/plain"`（HTML の仕様で取得されない）、外部ホストの link・img などは置かない。今の test-server に Shopify の確認ページは無いので、この方法を新しく決めた
  - Shopify のルールの定義をテストで固定し、Shopify・WordPress・Rails（STORES の店の csrf-param）とスナップショットの結果が新しいルールの有無で変わらないことを確かめる
  - 設計メモの JSON をテストの中だけで一時的にルールに足して（`src/` は変えずに）新しいテストを流し、cms.json を直接読むテスト以外がすべて通ることを確かめた。実装の前は新しいテストが「ルールが無い」「確認ページが無い」ことで失敗する（hosted-ec-detection 51 件、test-server-hosted-ec 18 件）
  - 既存テストの期待値の変更はなし
- 外部の事実:
  - 公式サイト（website）: https://shop-pro.jp/ 、https://www.makeshop.jp/ 、https://www.future-shop.jp/ 、https://thebase.com/ 、https://stores.jp/ （stores.fun へ転送）（2026-12-22 確認）
  - `type="text/plain"` の script は src を取得しない — https://html.spec.whatwg.org/multipage/scripting.html#prepare-the-script-element （2026-12-22 確認）
  - ドメインと Cookie の名前は指示書 §4.2（人の実サイトの確認、2026-12-20）に従った。一次資料では未確認
- 未解決:
  - Shopify の自ドメインの `/cdn/shop/` への対応は次の版の候補（§4.2。報告書の申し送りに書く）
- テストレビューへの対応: 採用 2 件・却下 0 件
  - 採用: カラーミーショップと BASE の link の apex ドメイン（`shop-pro.jp`・`thebase.in`）の陽性ケースを追加（§4.2 は link にも apex を含む）
  - 採用: test-server の外部通信の検査で、srcset の全候補を判定するようにした（先頭の候補だけでは 2 件目以降の外部 URL を見逃す）
  - 実装の前の失敗は hosted-ec-detection 53 件、test-server-hosted-ec 18 件（追加したケースもルールが無いことで失敗する）

## T03 実装  (2026-12-22 09:13)
- 変更ファイル: src/detection/rules/cms.json, test-server/server.mjs, scripts/test-e2e-smoke.mjs, README.md（spec:generate 生成）, docs/DETECTION_SPECIFICATION.md（spec:generate 生成）
- 判断したこと:
  - 設計メモに従い、`src/detection/rules/cms.json` の Shopify の後・Wix の前に `colorme-shop`・`makeshop`・`futureshop`・`base-ec`・`stores` の 5 ルールを追加した。ホスト判定は `^https?://` と `(?::[0-9]+)?(?:[/?#]|$)` で境界を閉じ、Cookie シグナルには `pattern`（前方一致 `^colorme_`・後方一致 `_mssvti$`・完全一致 `^...$`）を必須で付けた。補助手がかり（MakeShop の `tempid`・`slvd`・`/makeshop_bxslider/`、futureshop の `cma-shopkey`、STORES の `shop_sid`）の重みは 30 とし、`implies` は付与していない（`docs/DETECTION_SPECIFICATION.md` §4・Shopify ルール・エンジン・`catalog.json` 等は未変更）
  - 説明文（`description`）は全 5 ルールとも「このページで〇〇の利用を検出」を含め、サイト全体の断定や「該当なし」「安全」を避けた
  - `test-server/server.mjs` の `TEST_PAGES` とリクエストハンドラーに `/ec-colorme`・`/ec-makeshop`・`/ec-futureshop`・`/ec-base`・`/ec-stores`・`/ec-links-only`・`/ec-lookalike` の 7 ページを追加した。外部ホストへの通信を抑止するため、外部ホストの script はすべて `type="text/plain"` とし、外部の link・img・iframe 等は配置していない。4 サービスの Cookie は Domain 属性なし（host-only）かつ `Path` を各ページに限定した。`/ec-stores` には Ruby on Rails 検出用の `csrf-param` meta を配置し、`/ec-links-only` には 5 サービスへの `<a href>` のみ、`/ec-lookalike` には各ドメイン文字列を含む別ホストの `type="text/plain"` script のみを配置した
  - 差分レビュー指摘対応（2回目）: `test-server/server.mjs` の `createRequestHandler` で、`// --- ホステッド EC 確認ページ (v1.8.5 T03) ---` の 7 ページの処理ブロックが `/cms-hints-only` の前後で 2 回重複していたため、2 回目（`/cms-hints-only` の後・`// --- 新規確認ページ (v1.8.1 T07) ---` の前の約 150 行）を削除して 1 回のみにした
  - `scripts/test-e2e-smoke.mjs` に検証 13（ホステッド EC の確認ページ）を追加し、5 サービスのページでの検出と 450px 幅のレイアウト検証、および 2 つの陰性ページ（`/ec-links-only`・`/ec-lookalike`）での未検出検証を実装した（`#techsList .item-row, #techsList .empty-state` を待機する方式）
  - ローカルでは `./node_modules/.bin/tsc --noEmit`、`node --check test-server/server.mjs`、`node --check scripts/test-e2e-smoke.mjs` のパスを確認済み（`spec:generate`、Vitest 全体実行、`reports:lint` は後続スクリプト側で実行）
- 外部の事実:
  - 公式サイト（`website`）: https://shop-pro.jp/ 、https://www.makeshop.jp/ 、https://www.future-shop.jp/ 、https://thebase.com/ 、https://stores.jp/ （設計メモより引用、2026-12-22 確認）
  - `type="text/plain"` の script は HTML 仕様の prepare the script element により src を取得しない — https://html.spec.whatwg.org/multipage/scripting.html#prepare-the-script-element （設計メモより引用、2026-12-22 確認）
  - `<a href>` はクリック等が無い限り取得されない — https://html.spec.whatwg.org/multipage/links.html#following-hyperlinks （設計メモより引用、2026-12-22 確認）
  - 各サービスのドメイン・Cookie 名の手がかりは設計メモ（指示書 §4.2、人の実サイト確認 2026-12-20）に従った
- 未解決: なし（`spec:generate` と Vitest 全体実行は後続スクリプトにて実施）

## T04 設計  (2026-12-22 09:21)
- 変更ファイル: docs/dev/v1.8.5/design/T04.md（新規）、tests/legacy-advisory-match-status.test.ts（新規）、tests/legacy-advisory-display.test.ts（期待値 1 件を変更）
- 判断したこと:
  - 古い形式の判定を「件数（`productAdvisoryCount`）が無く、`No Data`・`Not Covered` のどちらも無く、既知脆弱性が 0 件で、ディストリ版でない」にする（H8）。判定は `resolveTechAdvisoryDisplayInfo` の 1 か所。表示側（ポップアップ・ダッシュボード・CSV・Markdown）は今の分岐のまま追従する。JSON は `isLegacyFormat` のときだけ `productAdvisoryCount: null`（H9）
  - `advisories: []` だけの技術は古い形式とした（§5.1 が設計で決めるとした点）。v1.6.x の engine（タグ v1.6.1・v1.6.6.2）は件数を付けず `advisories`（空の配列を含む）と照合の状態を付けていた（件数はコミット c403662、v1.7.0 で追加）。今の版で件数の無い技術は XSRF-TOKEN の候補だけで、`advisories` を持たず `No Data`・`Not Covered` を持つ
  - §5.1 の 1・2 行目（既知脆弱性あり・ディストリ版）の JSON の件数は表のとおり「今まで」（件数なしなら 0）とし、`null` は 4・5 行目だけにした
  - 期待値を変えた既存テスト: `tests/legacy-advisory-display.test.ts` の「陰性: advisories が空の配列でも「照合の情報がある」とみなし、古い形式の文面にしない」→「advisories が空の配列だけ（件数も照合の状態も無い）の技術は古い形式の文面にする」（理由は上の判断）
  - 設計の判定を `vi.mock` で仮に入れて（`src/` は変えずに）新しいテストと、表示・出力・`executeInspection` を使う既存テスト 40 余りのファイルを流した。新しいテストは JSON の `null` 以外すべて通り、既存テストは上の 1 件以外は通った（まとめて流したことによる既存のモックの衝突は、モックなしでも同じく落ちることを確かめて除外）。一時ファイルは消した
  - 実装の前は、新しいテストが 63 件「古い形式の文面にならない」「JSON の件数が 0」で失敗し、陰性の 72 件は通る
- 外部の事実: なし（拡張機能の中のデータの形だけに基づく）
- 未解決:
  - JSON エクスポートの `offlineMatchStatus` は、v1.6.x の `No Match` を「収録 DB 上は該当なし (No Match)」に変換したまま（H9 の範囲外のため変えない）。古い形式の技術にこの文言を出してよいかは人が判断する
- テストレビューへの対応: 採用 3 件・却下 0 件
  - Markdown の混在レポートで 1 行目・2 行目・今の形式の期待文面を足した
  - ダッシュボードの技術の一覧で 1 行目・2 行目の陰性テストを 2 件足した（1 行目は今の表示どおり既知脆弱性の一覧を期待）
  - 今の版の engine のいろいろな技術のテストで、XSRF-TOKEN の候補が本命のシグナルで抑制されていたので `x-powered-by` を外し、候補とディストリ版が含まれることを前提として確かめるようにした
  - 実装の前は、新しいテストが 63 件失敗し、陰性の 74 件が通る（足した 2 件と直した 1 件は今の実装で通る）

## T04 実装  (2026-12-22 09:30)
- 変更ファイル: src/shared/advisory-display.ts, src/export/json.ts
- 判断したこと:
  - 設計メモに従い、`src/shared/advisory-display.ts` の `resolveTechAdvisoryDisplayInfo` で `hasCount`（`typeof tech.productAdvisoryCount === 'number'`）・`hasNotCoveredStatus`（`advisoryMatchStatus === 'No Data' || offlineMatchStatus === 'Not Covered'`）・`lacksCurrentMatchInfo`（`!hasCount && !hasNotCoveredStatus`）を定義し、`isLegacyFormat = lacksCurrentMatchInfo && advList.length === 0 && !isDistro`、`isZeroCoverage = !lacksCurrentMatchInfo && (count === 0 || hasNotCoveredStatus)` とした
  - 表示側（`src/popup/render.ts`・`src/dashboard/render.ts`・`src/export/csv.ts`・`src/export/markdown.ts`）および `src/detection/`・`src/storage/` は設計メモどおり未変更とし、`AdvisoryDisplayInfo.count` も従来どおり数値（件数なしは 0）を保つようにした
  - `src/export/json.ts` の `exportReportToJson` では、`productAdvisoryCount` を `displayInfo.isLegacyFormat ? null : displayInfo.count` とし、古い形式（§5.1 の 4・5 行目）のみ `null` を出力し、1・2 行目・3 行目・現行形式は従来どおり数値（0 または件数）を保つようにした。`offlineMatchStatus` の `No Match` 変換等の他項目は H9 の範囲外として未変更
  - ローカルでは `./node_modules/.bin/tsc --noEmit` による型検査のパスを確認済み（Vitest 全体実行・build・`reports:lint` は後続スクリプト側で実行）
- 外部の事実: なし（拡張機能内部のデータ構造に基づく判定のみ）
- 未解決: なし（`offlineMatchStatus` の `No Match` 変換の扱いは設計メモの申し送りどおり人による判断対象）

## T05 設計  (2026-12-23 08:45)
- 変更ファイル: docs/dev/v1.8.5/design/T05.md（新規）、tests/release-docs-resubmit-domestic.test.ts（新規）
- 判断したこと:
  - 版上げの範囲は版 1.8.4 の T05 と同じ（package.json・lock の 2 か所・manifest を 4 つ目の数字なしで・RULES_VERSION・予備の文字列・バッジ・README のバッジと見出しと目次・仕様書の対象バージョン）。版の一致は既存のテストが package.json の版で確かめるので、新しいテストには版を書かない
  - 衛生チェックは、印の無い行と印のある行を同じ一時ファイル（`os.tmpdir()`）に置き、package.json の版と次のパッチ版で、印の無い行だけが検出されることを確かめる。理由の無い印は行を外さないこと（陰性）と、リポジトリが次のパッチ版で違反 0 件であることも確かめる
  - README の提出のやり直しの手順は、指示書のとおり既存の「リリースの提出（submit）が失敗したとき」の節の中に置くこと（`gh run rerun` と同じ節）をテストで求めた。CI が起動しない PR の手順と、保守ガイドの 2 つの手順は、節の場所を決めない
  - SEC-PERM-04 の行から `"*"` を外すこと（H1 で SEC-PERM-02 に移った）を陰性のテストにした。02 に `"*"`・`"https:"`・https のすべてのオリジン、04 にポート・サブドメイン・パス、W3C・Chrome・無効、項目がすべて無効なときを求めた
  - 国内 CMS / EC の説明は、spec:generate が上書きする §3 の外に書くこととし、テストは §3・表・コードブロックを除いた本文を見る
  - CHROME_WEB_STORE_GUIDE の CMS の例は、国内の CMS が 1 つ以上（数は決めつけない）
  - PRIVACY_POLICY は変えない: 新しい 9 つのルールのシグナルの種類は既存のものだけ、meta は generator だけ（EC-CUBE のトークンの meta は dom で有無だけ）、Cookie は名前の型で照らす。これをテストで確かめた
  - 既存テストの期待値の変更はなし。関係する既存テスト 5 ファイル（120 件）が通ることを確かめた。新しいテストは 66 件のうち 20 件が文書がまだ無いことで落ち、46 件が通る
- 外部の事実:
  - `GITHUB_TOKEN` のイベントは新しい実行を作らない（PR の opened・synchronize・reopened は承認待ちの実行になる）— https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow （2026-12-23 確認）
  - `pull_request` の既定の activity type は opened・synchronize・reopened — https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows （2026-12-23 確認）
  - `gh release download [<tag>]` と `--pattern`、`gh pr close` / `gh pr reopen` の引数 — https://cli.github.com/manual/gh_release_download 、https://cli.github.com/manual/gh_pr_close 、https://cli.github.com/manual/gh_pr_reopen （2026-12-23 確認）
  - gh のリリースの取得はドラフトを予定のタグ名でも探す — https://github.com/cli/cli/blob/trunk/pkg/cmd/release/shared/fetch.go （2026-12-23 確認）
  - `shasum -a 256` は指示書の値（一次資料は未確認）
- 未解決:
  - GitHub の今の文書では、`GITHUB_TOKEN` で作った PR の CI は「起動しない」のではなく「承認待ち」で作られる場合がある。文書の手順は「起動しない（承認待ちのまま動かないときを含む）」のように広めに書いてよいとした。どちらの挙動かは人が確かめる

## T05 実装  (2026-12-23 08:49)
- 変更ファイル: package.json, package-lock.json, public/manifest.json, src/detection/rules/index.ts, src/background/service-worker.ts, src/popup/popup.ts, src/dashboard/dashboard.ts, src/export/markdown.ts, src/export/csv.ts, popup.html, dashboard.html, README.md, docs/MAINTENANCE_GUIDE.md, docs/DETECTION_SPECIFICATION.md, docs/CHROME_WEB_STORE_GUIDE.md
- 判断したこと:
  - 設計メモに従い、`package.json`・`package-lock.json`（自パッケージの 2 か所のみ）・`public/manifest.json`（4 つ目の数字を付けず `1.8.5`）・`RULES_VERSION`・各フォールバック文字列・HTML バッジ・`README.md` のバッジ／見出し／目次・`docs/DETECTION_SPECIFICATION.md` の対象バージョンを `1.8.5` に更新した。AngularJS の最終版 `1.8.3`、既存コメントの版表記、`advisory-db.json` の `minExtensionVersion` は未変更
  - `README.md` 冒頭と「主な特徴・原則」から他製品名「Wappalyzer」と「完全オフライン」の表現を除き、調べた内容を外部へ送信しない旨の表現に置き換えた。また「### リリースの提出（submit）が失敗したとき」の節内に `####` で承認待ち取り消し・全体再実行時の手順（`gh release download v<版> --pattern '*.zip'` と `shasum -a 256` での照合、またはタグとドラフト削除後の再実行）を追加し、新しく「### DB 更新の PR で CI が起動しないとき」の節（`gh pr close <番号> && gh pr reopen <番号>`）を追加した
  - `docs/MAINTENANCE_GUIDE.md` の 3.6 節内および新設の 3.8 節に `README.md` と同じ 2 つの手順を追加し、既存の `gh run rerun` や「作り直」の記述は保持した
  - `docs/DETECTION_SPECIFICATION.md` の `SEC-PERM-02`（1 行のまま `"*"`・`"https:"`・https のすべてのオリジンを追記）と `SEC-PERM-04`（1 行のまま `"*"` を除外し、ポート・サブドメイン・パス付きの有効条件、W3C と Chrome の差異、括弧内項目すべて無効時の挙動を追記。Firefox・Safari は未記載）を更新した。さらに §3 の外である §6 末尾に `6.6 国内の CMS・ホステッド EC の検出（v1.8.5）` を新設し、9 製品が検出のみで脆弱性・EOL を照合しないこと、`eccube-csrf-token` は要素の有無のみを見てトークンを残さないこと、安全と断定しないことを記載した
  - `docs/CHROME_WEB_STORE_GUIDE.md` の CMS の例の行に、既存の WordPress・Shopify 等を残したまま国内 CMS 4 製品（EC-CUBE, Movable Type, baserCMS, a-blog cms）を追記した
  - `PRIVACY_POLICY.md`・`THIRD_PARTY_NOTICES.md` は設計メモに従い未変更とした
  - ローカルでは `./node_modules/.bin/tsc --noEmit` による型検査のパスまで確認済み（`spec:generate`・Vitest 全体実行・`test:links`・`reports:lint`・build は後続スクリプト側で実行）
- 外部の事実:
  - `GITHUB_TOKEN` による PR イベントの挙動 — https://docs.github.com/en/actions/how-tos/write-workflows/choose-when-workflows-run/trigger-a-workflow （設計メモより引用、2026-12-23 確認）
  - `pull_request` の既定 activity type（`opened`・`synchronize`・`reopened`）— https://docs.github.com/en/actions/reference/workflows-and-actions/events-that-trigger-workflows （設計メモより引用、2026-12-23 確認）
  - `gh release download`・`gh pr close`・`gh pr reopen` のコマンド仕様およびドラフト取得仕様 — https://cli.github.com/manual/gh_release_download 、https://cli.github.com/manual/gh_pr_close 、https://cli.github.com/manual/gh_pr_reopen 、https://github.com/cli/cli/blob/trunk/pkg/cmd/release/shared/fetch.go （設計メモより引用、2026-12-23 確認）
  - `shasum -a 256` は設計メモ（指示書 §5.2）記載のコマンドをそのまま使用（一次資料未確認）
  - SEC-PERM-02・04 の W3C Permissions-Policy 仕様および Chrome 158 測定挙動 — https://w3c.github.io/webappsec-permissions-policy/ （T01 設計メモより引用、2026-12-22 確認）
- 未解決: なし（`GITHUB_TOKEN` で作成した PR の CI 挙動が「起動しない」か「承認待ち」かの実環境確認は設計メモの申し送りどおり人による確認対象）

## REPORT 完了報告書  (2026-12-23 08:55)
- 変更ファイル: docs/dev/v1.8.5/COMPLETION_REPORT.md（新規）
- 判断したこと:
  - `docs/dev/v1.8.5/REPORT_TEMPLATE.md` をもとに `docs/dev/v1.8.5/COMPLETION_REPORT.md` を作成し、`TODO(報告書)` をすべて解消した
  - 数値・件数・サイズ・DB 情報・モデルは `REPORT_DATA.json`・`check-result.json`・`.agy-out/kit-summary.json`・`.agy-out/env.txt`・`.agy-out/diffstat.txt`・`scripts/ci/check-size.mjs` 出力から正確に転記した（モデル名は `env.txt` の一般名表記に統一し製品名を使用せず）
  - §8 の画面確認項目すべてに確認用 URL と期待表示を設計メモ・指示書 §6 から転記し、外部の事実の URL・確認日一覧も §8 に転記した
  - §10 の夜間停止タスクは WORKLOG・kit-summary.json より「なし」と記録し、各申し送り項目はテンプレートの要点に沿って記載した
- 外部の事実: なし（既存の設計メモ・WORKLOG・計測結果からの転記のみ）
- 未解決: なし（E2E 実行および §8 の目視・設計上の未解決確認事項は人間が確認）
