# Privacy Policy for Web Technology & Security Inspector

Last updated: December 2, 2026

**Web Technology & Security Inspector** (hereinafter referred to as "the Extension") is committed to protecting your privacy. This Privacy Policy explains our practices regarding user information and data collection.

---

## 1. No Data Transmission (外部送信ゼロ)

The Extension performs all technology detection and security evaluations **locally on your device**. 
- We do **not** transmit, share, or sell any personal data, browsing history, IP addresses, or analytical data, either to us or to any third party. Data the Extension handles to perform its inspections (e.g., the URLs of pages you inspect, kept in your inspection history) stays on your device. See Sections 2 and 3.
- The Extension makes **no external network connections** to third-party tracking, analytics, or remote servers. All operations happen strictly within the browser environment.
- **v1.8.1 and later**: The bundled offline database now also includes OS distribution security fix data (Debian / Ubuntu package versions in which each CVE was fixed, from OSV) and OS release support periods (from endoflife.date). This data is bundled with the Extension and used only for local matching; the Extension does not send the Server header, detected versions, or any other data to OSV, Debian, Ubuntu, or any other service. The information the Extension collects does not increase: no new response headers, permissions, or page data are collected.

本拡張機能は、すべての技術検出およびセキュリティ診断を**ご利用の端末（ブラウザ内）ローカル**で実行します。個人情報、閲覧履歴、通信内容を、開発者や第三者へ送信・共有・販売することは一切ありません。調査したページのURL（調査履歴）など、診断のために扱うデータは端末内にのみ保存します（第2章・第3章）。外部の解析サーバー等への通信も一切行いません。
- **v1.8.1以降**: 同梱のオフラインデータベースに、OS ディストリビューションの修正情報（OSV の Debian / Ubuntu データにもとづく、CVE ごとの修正済みパッケージ版）と OS リリースのサポート期間（endoflife.date）を加えました。これらは拡張機能に同梱され、端末内での照合にだけ使います。Server ヘッダーや検出したバージョンなどを OSV・Debian・Ubuntu その他の外部サービスへ送信することはありません。収集する情報は増えていません（取得するレスポンスヘッダー・権限・ページの情報の追加はありません）。

---

## 2. Handling of Cookies and Sensitive Data (Cookieおよび機密情報の取り扱い)

- **Handling of Cookie Values**: Due to browser API specifications (`chrome.cookies` and `document.cookie`), cookie values are temporarily read into memory when attributes are retrieved. However, all data except cookie names and security attributes (e.g., `Secure`, `HttpOnly`, `SameSite`, expiration date, and prefixes like `__Host-` or `__Secure-`) is immediately discarded and is never stored, displayed, or transmitted.
- **Handling of Response Headers & URLs (webRequest)**:
  - **v1.6.4 and earlier**: HTTP response headers (which may include `Set-Cookie`) are temporarily cached in memory for the active browser session only. These headers are never transmitted externally.
  - **v1.6.5 and later**: Credential-bearing headers such as `Set-Cookie` are completely excluded and never cached. For all visited pages, only response headers of the main frame that are included in the [allowlist](src/background/service-worker.ts) ([view on GitHub](https://github.com/moritama/web-inspector/blob/main/src/background/service-worker.ts)) are retained in session storage until the tab is closed or the browser is terminated. Stored URLs in the temporary header cache exclude query strings and fragments. Secrets embedded in the URL path (e.g., tokens in path segments) are not removed.
  - **v1.8.0 and later**: To support enhanced passive diagnostics and technology detection, the response header allowlist includes the following headers for specific purposes:
    - `Cache-Control`: for cache security evaluation (SEC-CACHE-*)
    - `X-XSS-Protection`: for legacy browser XSS filter evaluation (SEC-XXSS-01)
    - `Server-Timing`: for internal processing information disclosure evaluation (SEC-DISC-05)
    - `X-AspNetMvc-Version`: for framework technology and version inference
    - `Reporting-Endpoints` & `Report-To`: for CSP reporting destination and configuration verification
    - `cf-mitigated` & `x-amzn-waf-action`: for Cloudflare and AWS WAF interstitial and challenge page detection
- **Content Scripts & No Page Content Scraping**: Content scripts are injected on demand via `chrome.scripting.executeScript` only when the user initiates an inspection, and only analyze the DOM and the browser's Performance Resource Timing API (`performance.getEntriesByType('resource')`) at that time. The full HTML text and user input forms are never saved. Only technical signatures (meta tags, script/stylesheet/resource URLs and initiator types, presence of integrity attributes for Subresource Integrity evaluation without capturing integrity values, CSS utility class names) are evaluated in memory, and sample resource URLs stored in reports have query strings and fragments removed.
- **Version strings of JavaScript libraries (v1.8.7 and later)**: When you start an inspection, the Extension reads only the version strings of known JavaScript libraries from page variables (e.g., `jQuery.ui.version`). It does not call page functions or change page values, and it does not send these version strings or any other data outside your device.
- **Version of WordPress themes (v1.8.8 and later)**: When you start an inspection, the Extension reads only the first 8 KB of the theme's `style.css` that the page has already loaded, from the browser cache only, and uses only the version and the parent theme name. It makes no network requests for this, and it does not store or send the file contents.
- **Inspection history and exports**: The URL of each page you inspect is stored in your local inspection history and included in reports you export (query strings and fragments are removed before saving). History stays on your device and can be deleted at any time.
- **Incognito windows (v1.8.4 and later)**: By default, the Extension does not run in Incognito windows; it runs there only if you turn on "Allow in incognito" in the Extension's details page. Inspection results from Incognito tabs are not saved to your inspection history (you can still view and export them).
- **Response headers of Incognito tabs**: Response headers of Incognito tabs (and tabs whose type cannot be verified) are kept in memory only and are never written to session storage; they are discarded when the tab is closed or the extension stops (for example, when its service worker is terminated or the browser is closed).
- **No Passwords or Form Inputs**: Passwords and form inputs are never captured. HTTP `Authorization` headers are request headers and are outside the scope of response header observation.

- **Cookieの値の取り扱い**: ブラウザAPI（`chrome.cookies` および `document.cookie`）の仕様上、属性取得時に値も一時的にメモリへ読み込まれますが、名前と属性（Secure, HttpOnly, SameSite, 有効期限, `__Host-`/`__Secure-` プレフィックス, `Partitioned` / CHIPS 属性等）以外は即座に破棄し、保存・表示・送信しません。
- **レスポンスヘッダーおよびURLの取り扱い（webRequest）**:
  - **v1.6.4以前**: HTTPレスポンスヘッダー（`Set-Cookie` を含む場合がある）をブラウザのメモリ上（セッション限り）に一時保持します。外部への送信は一切行いません。
  - **v1.6.5以降**: `Set-Cookie` など認証情報を含みうるヘッダーは一切保持しません。閲覧中のすべてのページのメインフレームのレスポンスヘッダーのうち、[許可リスト（一覧）](src/background/service-worker.ts)（[GitHub](https://github.com/moritama/web-inspector/blob/main/src/background/service-worker.ts)）に含まれるもののみを、タブを閉じるかブラウザを終了するまでセッションストレージに保持します。ヘッダーの一時保持に使うURLからクエリとフラグメントは除きますが、パスに含まれる値（パスセグメント内のトークン等）は除去しません。
  - **v1.8.0以降**: 受動的診断の強化および技術検出のため、以下のレスポンスヘッダーを許可リストに含めています：
    - `Cache-Control`: キャッシュ設定のセキュリティ診断（SEC-CACHE-*）
    - `X-XSS-Protection`: レガシーXSSフィルター設定の診断（SEC-XXSS-01）
    - `Server-Timing`: サーバー内部処理情報の露出診断（SEC-DISC-05）
    - `X-AspNetMvc-Version`: バックエンドフレームワークの技術・バージョン推定
    - `Reporting-Endpoints` / `Report-To`: CSP違反レポート送信先エンドポイント設定の確認
    - `cf-mitigated` / `x-amzn-waf-action`: Cloudflare / AWS WAF 等のボット確認・ブロック画面（インタースティシャル）の検出
- **コンテンツスクリプトとページ本文の非保存**: コンテンツスクリプトはユーザーが調査を実行したときにのみ `chrome.scripting.executeScript` によって対象タブへオンデマンド注入され、その時点でのみ DOM および Performance Resource Timing API（`performance.getEntriesByType('resource')`）による読み込み済みサブリソース一覧（URLおよび `initiatorType`）を解析します。ページのHTML全文やユーザーの入力フォームは保存せず、技術的な特徴（metaタグ、スクリプト・スタイルシート・読み込み済みリソースのURL、SRI診断のためのintegrity属性の有無［値そのものは一切取得・保持しません］、CSSクラス名など）のみをメモリ上で受動的に評価します（外部通信先のサンプルURLをレポートへ記録する際もクエリ文字列とフラグメントは除去・マスクされます）。
- **JavaScript ライブラリの版の文字列（v1.8.7以降）**: 調査を実行したときに、既知の JavaScript ライブラリの版の文字列だけをページの変数（`jQuery.ui.version` など）から読み取ります。ページの関数を呼び出したり値を書き換えたりはせず、読み取った版の文字列やほかのデータを外部へ送信しません。
- **WordPress のテーマの版（v1.8.8以降）**: 調査を実行したとき、ページが読み込み済みのテーマの `style.css` の先頭（8 KB まで）をブラウザのキャッシュからだけ読み、版と親テーマの名前だけを使います。このための通信は行わず、ファイルの内容を保存・送信しません。
- **調査履歴とエクスポート**: 調査したページのURLは、端末内の調査履歴に保存され、エクスポートしたレポートにも含まれます（保存時にURLのクエリ文字列とフラグメントは除去・マスクされます）。履歴は端末内にのみ保存され、いつでも削除できます。
- **シークレットウィンドウ（v1.8.4以降）**: 本拡張機能は既定ではシークレットウィンドウで動作せず、拡張機能の「詳細」で「シークレット モードでの実行を許可する」を有効にしたときだけ動作します。シークレットウィンドウのタブで調査した結果は、調査履歴に保存しません（表示とエクスポートはできます）。
- **シークレットのタブのレスポンスヘッダー**: シークレットウィンドウのタブ（および種別を確かめられないタブ）のレスポンスヘッダーはメモリ上にだけ保持し、セッションストレージには書き込みません。タブを閉じるか、拡張機能が停止する（Service Worker の停止やブラウザの終了など）と消えます。
- **パスワードおよび入力フォームの完全非取得**: パスワードやフォーム入力値を取得することは一切ありません。なお、HTTP `Authorization` ヘッダーはリクエストヘッダーであり、本拡張機能のレスポンスヘッダー観測の対象外です。

---

## 3. Storage and Data Retention (ローカルストレージとデータ保持)

- Inspection reports generated by the Extension are saved locally in your browser using `chrome.storage.local`.
- These stored reports remain solely on your local device.
- You can delete individual reports or clear the entire history at any time through the Extension's Dashboard or Settings.
- Inspection results from Incognito tabs are not saved to your inspection history (`chrome.storage.local`).

調査レポートは、ユーザー自身の利便性（履歴確認や差分比較）のためにお使いのブラウザ内（`chrome.storage.local`）にのみ保存されます。履歴はユーザーの操作によりいつでも個別削除または一括クリアが可能です。なお、シークレットウィンドウのタブで調査した結果は `chrome.storage.local` に保存しません。

---

## 4. Permissions Requested (要求する権限とその利用目的)

| Permission | Purpose / 用途 |
|---|---|
| `webRequest` | To inspect HTTP response headers for security evaluation. Passively observes response headers of the main frame across all visited pages, retaining only headers included in the [allowlist](src/background/service-worker.ts) in session storage until the tab is closed or the browser is terminated (for Incognito tabs and tabs whose type cannot be verified, headers are kept in memory only and discarded when the tab is closed or the extension stops).<br>セキュリティ診断のためHTTPレスポンスヘッダーを受動的に観測します。閲覧中のすべてのページのメインフレームのレスポンスヘッダーのうち、[許可リスト（一覧）](src/background/service-worker.ts)に含まれるもののみを、タブを閉じるかブラウザを終了するまでセッションストレージに保持します（シークレットウィンドウのタブおよび種別を確かめられないタブではメモリ上にだけ保持し、タブを閉じるか拡張機能が停止すると消えます）。 |
| `cookies` | To evaluate Cookie security attributes (Secure, HttpOnly, SameSite). Due to browser API specifications, values are temporarily read into memory when attributes are retrieved, but are immediately discarded and never stored, displayed, or transmitted.<br>Cookieのセキュリティ属性を検査します（ブラウザAPIの仕様上、属性取得時に値も一時的にメモリへ読み込まれますが、名前と属性以外は即座に破棄し、保存・表示・送信しません）。 |
| `activeTab` / `scripting` | To analyze DOM signatures (meta tags, script URLs, mixed content) and loaded resource URLs via the Performance Resource Timing API (`performance.getEntriesByType('resource')`) of the active tab. Content scripts are injected on demand only when the user initiates an inspection.<br>アクティブなタブのDOM特徴、混在コンテンツ、および Performance Resource Timing API（`performance.getEntriesByType('resource')`）で観測された読み込み済みリソースURLを受動的に分析します。コンテンツスクリプトはユーザーが調査を実行したときにのみオンデマンドで注入され、DOM を解析します。 |
| `storage` | To store inspection history locally on your device.<br>調査履歴を端末内にローカル保存します。 |
| `<all_urls>` | To allow inspecting web technologies and observing response headers on visited websites.<br>閲覧・調査するWebサイトで技術検出の実行およびレスポンスヘッダーの受動的観測を行えるようにします。 |

---

## 5. Contact (お問い合わせ)

If you have any questions or feedback regarding this Privacy Policy, please open an issue on GitHub:
- GitHub Repository: [https://github.com/moritama/web-inspector](https://github.com/moritama/web-inspector)
