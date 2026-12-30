# Web Technology & Security Inspector 技術検出仕様および判定基準書

**対象バージョン：** v1.8.8  
**最終更新日：** 2026年12月31日  
**対象コンポーネント：** `src/detection/` (ルール定義・判定エンジン・推論エンジン・オフライン脆弱性照合), `src/security/` (セキュリティ診断・CSP解析・Cookie診断・PSLドメイン分析・バージョン比較), `src/shared/` (ステータス・要確認件数集計・完全性評価)

---

## 1. 基本設計方針と判定アーキテクチャ

本ツール（Web Inspector）は、Webサイトの閲覧時に発生するHTTP通信やDOM構造、Performance Resource Timing、JavaScript実行環境の情報を**完全に受動的（パッシブ）に観測**し、背後で稼働または利用されている技術スタックとセキュリティ設定を特定します。

### 1.1 受動的調査の原則（Passive Inspection Only）
- **追加リクエストの非送信**: 脆弱性探索やプロービング（`/admin/`, `/login.action` 等への能動的アクセス）は一切行わず、ユーザーが通常閲覧したページの応答データのみを利用します。
- **オンデマンドContent Script注入**: 閲覧中の全ページに常時スクリプトを配置せず、ユーザーが調査を実行した対象タブに対してのみ `chrome.scripting.executeScript` で Content Script を注入します（二重注入防止ガード付き）。
- **同梱データの出典とライセンス (v1.8.2 / E)**: 同梱データ（NVD・GitHub Advisory Database・Ubuntu・Debian・endoflife.date・CISA KEV・Public Suffix List）の出典とライセンスは `THIRD_PARTY_NOTICES.md` とダッシュボードの「データの出典とライセンス」欄に載せます。
- **ローカル完結**: 判定ロジックおよび正規表現照合はすべてブラウザ内部で完結し、外部サーバーへの通信は一切行いません。
- **エビデンス（根拠）の保持**: すべての検出結果は「どのヘッダー」「どのCookie」「どのDOM要素」から判定されたかを必ず保持・明示します。

```mermaid
flowchart TD
    subgraph Browser["ブラウザ観測レイヤー (受動的収集)"]
        H["HTTPレスポンスヘッダー<br/>(許可リスト対象のみ一時保持)"]
        C["Cookie一覧<br/>(名前・属性のみ、値は非保持)"]
        D["DOM & Resource Timing<br/>(Meta, Script/Link絶対URL, 特有属性, 読み込み済みリソース)"]
        R["JS実行時グローバル変数<br/>(window.bootstrap, window.jQuery等)"]
    end

    subgraph Pass1["第1パス：直接検出エンジン (Direct Detection)"]
        DirectMatch["シグナル別正規表現・パターン照合<br/>(重みスコア加算 & バージョン抽出)"]
    end

    subgraph Pass2["第2パス：連動検知エンジン (Implication Engine)"]
        ParentChild["親技術から子技術への推論<br/>(Next.js → React, Laravel → PHP)"]
        CandidateGroup["複数候補集約<br/>(XSRF-TOKEN → Laravel/Spring/Node)"]
        StatusAssign["ランタイム状態の付与<br/>(confirmed / possible / unknown / N/A)"]
    end

    subgraph Result["判定出力 (3層モデル)"]
        O_Direct["直接検出 (direct)<br/>確信度 高/中/低"]
        O_Inferred["連動検知 (inferred)<br/>確信度 親に準拠"]
        O_Assoc["複数候補 (associated)<br/>集約1行表示"]
    end

    Browser --> DirectMatch
    DirectMatch --> ParentChild
    ParentChild --> CandidateGroup
    CandidateGroup --> StatusAssign
    StatusAssign --> O_Direct
    StatusAssign --> O_Inferred
    StatusAssign --> O_Assoc
```

---

## 2. 判定シグナルの種類と確信度計算

### 2.1 9種類の検出シグナル分類
各技術の検出ルールは、以下の9種類のシグナル（`RuleSignal`）を組み合わせて定義されています。

| シグナル種別 (`type`) | 観測対象 (`target`) | 特徴と判定精度 |
| :--- | :--- | :--- |
| **`header`** | HTTPレスポンスヘッダー名 | `Server`, `X-Powered-By` など。明示的に宣言されている場合、極めて確信度が高い（重み 85〜95）。`target` が末尾ハイフン（例: `x-fastify-`）で終わる場合はヘッダー名の前方一致（`startsWith`）として照合する。 |
| **`cookie`** | Cookieの名前 | `PHPSESSID`, `laravel_session`, `JSESSIONID`, `AWSALB` など。セッション命名規則から高い確度で特定可能。 |
| **`script`** | `<script>` タグの `src` URL | 外部CDN（cdnjs, jsdelivr等）やライブラリ特有のファイルパス。バージョン特定にも寄与。 |
| **`link`** | `<link>` タグの `href` URL | スタイルシート（CSS）やアイコン、WordPress REST APIリンクなど。 |
| **`meta`** | `<meta>` タグの `name` / `content` | `<meta name="generator" content="WordPress 6.4">` など。CMSやSSGの直接エビデンス。 |
| **`dom`** | DOMセレクタ / HTML要素 | 特有の属性（`[data-reactroot]`, `[ng-version]`）、CSRF隠しフィールド、固有classなど。セレクタ一覧はルール定義から `src/content/dom-selectors.generated.ts` へ自動生成される。 |
| **`runtime`** | JavaScript実行時オブジェクト | `window.bootstrap.Modal.VERSION` など、ブラウザ実行メモリから直接抽出（MAINワールド注入・型および長さ検証付き）。 |
| **`url`** | ページURLパス / 拡張子 | `\.php$` や `\.aspx$` など、リクエストされたパス自体の特徴。 |
| **`css`** | スタイルシート / クラスパターン | Tailwind CSS 等のユーティリティクラス群の出現パターン。 |

### 2.2 確信度スコア（Confidence Score）の計算基準
本ツールは、単なる累積加算ではなく、**最大重みをベースに異なる種別のシグナルを逓減加算（Diminishing Returns）する合成ロジック**（`src/detection/confidence.ts`）を採用しています。

1. **ベーススコアの決定**: 観測されたエビデンス種別（header, cookie, html等）ごとに最大の weight を集約し、その中の最大値をベーススコアとします。
2. **追加シグナルによるボーナス加算**: 異なる種別のシグナルが存在する場合、それぞれの最大重みの **20%** をボーナスとして加算します（同種シグナルの重複カウントによる過剰加算を防止）。
3. **確信度帯（レベル）**:
   - **高 (High / 80〜100%)**: 明確な決定打シグナル（`Server` ヘッダーや `generator` メタ、実行時シンボル等）が存在する。
   - **中 (Medium / 50〜79%)**: Cookie単体（例: `PHPSESSID` 55点）や、複数の間接的シグナルが存在する。
   - **低 (Low / 1〜49%)**: 補助的なクラス名や汎用Cookie（例: `XSRF-TOKEN` 35点）など、可能性を示すシグナルのみが存在する。
   - ※エビデンスが観測された技術は、低確信度であってもノイズ抑制（複数候補集約等）を適用した上でレポートに提示されます。

### 2.3 ランタイム稼働状態（Runtime Status）の4区分と検出根拠の整理
v1.6.0で導入され、v1.7.1で確信度連動が強化されたImplication Engineでは、「検出方式（直接検出か連動推論か）」とは独立した軸として、技術の性質と確信度に応じた以下の稼働状態を明記します。

| 状態値 | ラベル表示 | 定義・判定基準 | 代表例 |
| :--- | :--- | :--- | :--- |
| **`confirmed`** | 稼働確認済 | 確信度が **高 (`high`: 80〜100%)** で、ブラウザ上で直接DOMマーカーや実行時変数・明確な固有シグナルが観測された技術 | React（直接検出・高確信度時）, Vue.js, jQuery |
| **`possible`** | 稼働可能性あり | 直接検出だが確信度が **中 (`medium`) 以下** の技術（例: バージョンを含まないファイル名のみの Bootstrap や `_csrf` 単体の Spring Security）、またはプロキシ・静的配信の可能性がある技術 | Spring Security (中確信度時), Bootstrap (ファイル名のみ) |
| **`unknown`** | 稼働未確認 | バックエンド側で実行されているが、クライアントから内部状態を観測できない技術 | PHP, Java, Python, Ruby, .NET, Node.js (SSG考慮) |
| **`not-applicable`**| 対象外 | ランタイムの概念を持たない純粋なクライアントCSS・アセット | Tailwind CSS, Font Awesome |

- **検出根拠（エビデンス）の重複統合と代表表示 (`src/detection/engine.ts` / v1.7.1 T09)**:
  1. 同一種別（`type`）・同一値（またはクエリ文字列除去後の同一ベースURL）の根拠は 1 件に統合します（バージョン付き表記がある場合は優先保持）。
  2. `.container` のような汎用クラス名のみの根拠は、他の明確な根拠が存在する場合に除外します。また `link[rel="alternate"]` や REST API リンク等の非 stylesheet リンクは種別を `'css-url'` ではなく `'link'` として記録します。
  3. JSON レポートには 1 技術あたり上限 20 件（IMPL-06）までの全根拠を保持し、ポップアップ・ダッシュボード・Markdown レポートでは技術ごとに**代表 3 件＋「他 ○ 件」**として簡潔に表示します。

> [!NOTE]
> **Next.js / Nuxt 経由の React / Vue の扱い:**  
> Next.js から連動推論された React は、ブラウザ上で実際に `[data-reactroot]` や `__NEXT_DATA__` 等が直接高確信度で観測されている場合は `confirmed` と判定されます。一方、サーバーサイド側の Node.js は、Vercel 等の静的エクスポート（SSG）で配信されている可能性を考慮し、SSR の明確な証拠がない限り `unknown`（稼働未確認）として安全に扱われます。

---

## 3. 全調査対象技術 判定基準カタログ (計94技術)

> [!NOTE]
> **カタログの自動整合保証:**  
> 本カタログ（第3節）は `src/detection/rules/*.json` のルール定義から直接自動生成（`npm run spec:generate`）されており、自動整合テスト (`tests/spec-integrity.test.ts`) によって100%の一致が保証されています。

### 3.1 Webサーバー (`web-server`)
Webサーバーは主にHTTPレスポンスの `Server` ヘッダーを主たるエビデンスとして判定します。

| 技術ID | 技術名 | 判定シグナル | 照合パターン / 正規表現 | 重み |
| :--- | :--- | :--- | :--- | :--- |
| `apache` | **Apache** | `header`: `server` | Apache(?![-\w]\|\s+(?:Tomcat\|Coyote))(?:/([0-9.]+))? | 95 |
| `tomcat` | **Tomcat** | `header`: `server` | Apache(?:-Coyote(?:/[0-9.]+)?\|[-\s]+Tomcat(?:(?:/\|\s+)([0-9.]+))?) | 95 |
| `nginx` | **Nginx** | `header`: `server` | nginx(?:/([0-9.]+))? | 95 |
| `iis` | **Microsoft-IIS** | `header`: `server` | Microsoft-IIS(?:/([0-9.]+))? | 95 |
| `litespeed` | **LiteSpeed** | `header`: `server` | LiteSpeed | 95 |
| `caddy` | **Caddy** | `header`: `server` | Caddy | 95 |

> [!TIP]
> **CDN・リバースプロキシによるServerヘッダーの書き換えについて:**  
> Cloudflare 等のCDNを利用している場合、オリジンの `Server: Apache` は `Server: cloudflare` に書き換えられます。一方、Amazon CloudFront 等ではオリジンのヘッダーがそのまま通過します。

---

### 3.2 プログラミング言語・ランタイム (`programming-language`)

| 技術ID | 技術名 | 判定シグナル | 照合パターン / 正規表現 | 重み |
| :--- | :--- | :--- | :--- | :--- |
| `php` | **PHP** | `header`: `x-powered-by`<br>`header`: `server`<br>`cookie`: `PHPSESSID`<br>`url`: `path` | PHP(?:/([0-9.]+))?<br>PHP(?:/([0-9.]+))?<br>^PHPSESSID$<br>\.php(?:$\|\?) | 95<br>85<br>55<br>50 |
| `java` | **Java** | `cookie`: `JSESSIONID`<br>`cookie`: `XSRF-TOKEN`<br>`url`: `path`<br>`header`: `x-powered-by` | ^JSESSIONID$<br>^XSRF-TOKEN$<br>\.(?:jsp\|jspx\|do\|action)(?:$\|\?)<br>(?:Servlet\|JSP\|Tomcat\|JBoss\|WildFly) | 60<br>35<br>55<br>85 |
| `python` | **Python** | `header`: `server` | Python(?:/([0-9.]+))? | 85 |
| `ruby` | **Ruby** | `header`: `x-powered-by` | Phusion Passenger.*Ruby | 85 |
| `python-django` | **Django** | `cookie`: `csrftoken`<br>`dom`: `input[name='csrfmiddlewaretoken']` | ^csrftoken$<br>csrfmiddlewaretoken | 40<br>80 |
| `ruby-on-rails` | **Ruby on Rails** | `dom`: `meta[name='csrf-param']`<br>`header`: `x-powered-by` | csrf-param\|authenticity_token<br>Phusion Passenger | 70<br>40 |
| `laravel` | **Laravel** | `header`: `x-powered-by`<br>`cookie`: `laravel_session`<br>`cookie`: `app_session`<br>`cookie`: `XSRF-TOKEN` | Laravel(?:/([0-9.]+))?<br>^laravel_session$<br>^(?!_)(?!ci_)[a-zA-Z0-9_-]+_session$<br>^XSRF-TOKEN$ | 95<br>85<br>35<br>35 |
| `nodejs` | **Node.js** | `header`: `x-powered-by`<br>`header`: `server`<br>`cookie`: `connect.sid`<br>`cookie`: `XSRF-TOKEN` | Node\.js(?:/([0-9.]+))?<br>Node\.js(?:/([0-9.]+))?<br>^connect\.sid$<br>^XSRF-TOKEN$ | 90<br>90<br>80<br>35 |
| `dotnet` | **.NET** | `header`: `server` | Kestrel | 80 |

> [!NOTE]
> **Node.js のバージョン観測とCVE/EOL照合について:**  
> Node.js のバージョンは通常本番環境のHTTPヘッダーには出力されないため、外部受動調査では「バージョン不明」となります。そのため、Node.js 向けのEOL/CVE照合は誤報防止の安全設計により原則として発火しません。

---

### 3.3 バックエンドフレームワーク (`programming-language` / `framework`)

| 技術ID | 技術名 | 判定シグナル | 照合パターン / 正規表現 | 重み | 連動推論先 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `spring-boot` | **Spring Boot** | `header`: `x-application-context`<br>`dom`: `h1`<br>`script`: `src` | .*<br>Whitelabel Error Page<br>spring-boot | 95<br>90<br>80 | $\rightarrow$ **Java** (`unknown`) |
| `aspnet-core` | **ASP.NET Core** | `cookie`: `.AspNetCore.Antiforgery.`<br>`cookie`: `.AspNetCore.Session`<br>`cookie`: `.AspNetCore.Cookies`<br>`header`: `server` | ^\.AspNetCore\.Antiforgery\.<br>^\.AspNetCore\.Session$<br>^\.AspNetCore\.Cookies$<br>Kestrel | 90<br>90<br>90<br>90 | $\rightarrow$ **.NET** (`unknown`) |
| `express` | **Express** | `header`: `x-powered-by` | Express | 95 | $\rightarrow$ **Node.js** (`unknown`) |
| `fastapi` | **FastAPI** | `dom`: `title`<br>`header`: `x-fastapi` | FastAPI - Swagger UI\|FastAPI - ReDoc<br>.* | 95<br>90 | $\rightarrow$ **Python** (`unknown`) |
| `symfony` | **Symfony** | `cookie`: `symfony`<br>`cookie`: `sf_redirect`<br>`header`: `x-debug-token` | ^symfony$<br>^sf_redirect$<br>.* | 85<br>85<br>80 | $\rightarrow$ **PHP** (`unknown`) |
| `flask` | **Flask** | `header`: `server` | Werkzeug(?:/([0-9.]+))? | 80 | $\rightarrow$ **Python** (`unknown`) |
| `nestjs` | **NestJS** | `header`: `x-powered-by` | Nest(?:/([0-9.]+))? | 90 | $\rightarrow$ **Node.js** (`unknown`) |
| `fastify` | **Fastify** | `header`: `x-fastify-` | .* | 90 | $\rightarrow$ **Node.js** (`unknown`) |
| `cakephp` | **CakePHP** | `cookie`: `CAKEPHP` | ^CAKEPHP$ | 85 | $\rightarrow$ **PHP** (`unknown`) |
| `spring-security` | **Spring Security** | `dom`: `input[name='_csrf']`<br>`cookie`: `SESSION` | _csrf<br>^SESSION$ | 60<br>45 | $\rightarrow$ **Java** (`unknown`) |
| `aspnet` | **ASP.NET** | `header`: `x-aspnet-version`<br>`header`: `x-aspnetmvc-version`<br>`header`: `x-powered-by`<br>`cookie`: `.ASPXAUTH`<br>`cookie`: `ASP.NET_SessionId`<br>`url`: `path` | ^([0-9.]+)$<br>^([0-9.]+)$<br>ASP\.NET<br>^\.ASPXAUTH$<br>^ASP\.NET_SessionId$<br>\.(?:aspx\|axd\|asmx)(?:$\|\?) | 95<br>95<br>90<br>70<br>65<br>60 | - |
| `classic-asp` | **Classic ASP** | `cookie`: `ASPSESSIONID`<br>`url`: `path` | ^ASPSESSIONID[A-Z0-9]*$<br>\.asp(?:$\|\?) | 85<br>60 | - |

---

### 3.4 CMS（コンテンツマネジメントシステム） (`cms`)

| 技術ID | 技術名 | 判定シグナル | 照合パターン / 正規表現 | 重み | 連動推論先 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `wordpress` | **WordPress** | `meta`: `generator`<br>`script`: `src`<br>`link`: `href`<br>`script`: `src`<br>`link`: `href`<br>`header`: `link` | WordPress(?:\s+([0-9.]+))?<br>/wp-includes/(?!js/(?:jquery/\|underscore\|backbone\|lodash\|moment\|tinymce/\|mediaelement/\|twemoji\|clipboard\|hoverIntent\|imagesloaded\|masonry\|plupload/\|swfupload/\|thickbox/\|jcrop/\|imgareaselect/\|codemirror/\|colorpicker/\|farbtastic\|iris\|json2\|sack\|schedule\|suggest\|wp-ajax-response\|dist/))[a-z0-9_./-]+\.js(?:[?&]ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-zA-Z0-9.-]+)?))?<br>/wp-includes/[a-z0-9_./-]+\.css(?:[?&]ver=([0-9]+\.[0-9]+(?:\.[0-9]+)?(?:-[a-zA-Z0-9.-]+)?))?<br>/wp-includes/\|/wp-content/<br>/wp-content/\|/wp-includes/\|/wp-json/<br><https?://[^>]+/wp-json/>; rel="https://api\.w\.org/" | 95<br>90<br>90<br>85<br>80<br>85 | $\rightarrow$ **PHP** (`unknown`) |
| `drupal` | **Drupal** | `meta`: `generator`<br>`header`: `x-generator`<br>`header`: `x-drupal-cache`<br>`header`: `x-drupal-dynamic-cache`<br>`dom`: `[data-drupal-selector], [data-drupal-messages], [data-drupal-link-system-path], script[data-drupal-selector='drupal-settings-json']`<br>`script`: `src`<br>`link`: `href` | Drupal(?:\s+([0-9.]+))?<br>Drupal(?:\s+([0-9.]+))?<br>.*<br>.*<br>data-drupal-<br>/sites/(?:default\|all)/(?:files\|themes\|modules)/\|/misc/drupal\.js\|/core/misc/drupal(?:\.init)?\.js\|/core/assets/vendor/\|/core/modules/<br>/sites/(?:default\|all)/(?:files\|themes\|modules)/\|/core/(?:themes\|modules\|assets)/ | 95<br>95<br>85<br>85<br>85<br>80<br>80 | $\rightarrow$ **PHP** (`unknown`) |
| `joomla` | **Joomla** | `meta`: `generator`<br>`script`: `src` | Joomla!(?:\s+([0-9.]+))?<br>/media/system/js/\|/media/jui/js/ | 95<br>80 | $\rightarrow$ **PHP** (`unknown`) |
| `ec-cube` | **EC-CUBE** | `dom`: `meta[name='eccube-csrf-token']`<br>`cookie`: `eccube`<br>`script`: `src`<br>`link`: `href`<br>`dom`: `.ec-headerNav` | ^meta\[name='eccube-csrf-token'\]$<br>^eccube$<br>/html/(?:template\|user_data)/<br>/html/(?:template\|user_data)/<br>^\.ec-headerNav$ | 85<br>75<br>30<br>30<br>30 | $\rightarrow$ **PHP** (`unknown`) |
| `movable-type` | **Movable Type** | `dom`: `form[action*='mt-search.cgi']`<br>`meta`: `generator`<br>`script`: `src`<br>`link`: `href` | ^form\[action\*='mt-search\.cgi'\]$<br>^Movable Type(?:\s\|$)<br>/mt-static/<br>/mt-static/ | 80<br>95<br>30<br>30 | - |
| `basercms` | **baserCMS** | `meta`: `generator`<br>`cookie`: `BASERCMS` | ^basercms(?:\s\|$)<br>^BASERCMS$ | 95<br>75 | $\rightarrow$ **PHP** (`unknown`) |
| `a-blog-cms` | **a-blog cms** | `meta`: `generator`<br>`link`: `href`<br>`script`: `src` | ^a-blog cms(?:\s\|$)<br>/themes/system/<br>/themes/system/\|/acms\.js(?:[?#]\|$) | 95<br>30<br>30 | $\rightarrow$ **PHP** (`unknown`) |
| `shopify` | **Shopify** | `header`: `server`<br>`script`: `src`<br>`link`: `href`<br>`script`: `src`<br>`link`: `href`<br>`cookie`: `_shopify_essential` | cloudflare.*shopify\|Shopify<br>cdn\.shopify\.com<br>cdn\.shopify\.com<br>^https?://[^/?#]+/cdn/shop/<br>^https?://[^/?#]+/cdn/shop/<br>^_shopify_essential$ | 90<br>90<br>85<br>85<br>80<br>75 | - |
| `colorme-shop` | **カラーミーショップ** | `script`: `src`<br>`link`: `href`<br>`cookie`: `colorme_` | ^https?://(?:[^/?#]+\.)?shop-pro\.jp(?::[0-9]+)?(?:[/?#]\|$)<br>^https?://(?:[^/?#]+\.)?shop-pro\.jp(?::[0-9]+)?(?:[/?#]\|$)<br>^colorme_ | 85<br>80<br>75 | - |
| `makeshop` | **MakeShop** | `script`: `src`<br>`link`: `href`<br>`cookie`: `_mssvti`<br>`cookie`: `tempid`<br>`script`: `src`<br>`link`: `href` | ^https?://[^/?#]+\.makeshop\.jp(?::[0-9]+)?(?:[/?#]\|$)<br>^https?://[^/?#]+\.makeshop\.jp(?::[0-9]+)?(?:[/?#]\|$)<br>_mssvti$<br>^(?:tempid\|slvd)$<br>/makeshop_bxslider/<br>/makeshop_bxslider/ | 85<br>80<br>75<br>30<br>30<br>30 | - |
| `futureshop` | **futureshop** | `script`: `src`<br>`cookie`: `__fs_u_t`<br>`cookie`: `cma-shopkey` | ^https?://[^/?#]+\.future-shop\.(?:jp\|net)(?::[0-9]+)?(?:[/?#]\|$)<br>^__fs_(?:u_t\|c_s)$<br>^cma-shopkey$ | 85<br>75<br>30 | - |
| `base-ec` | **BASE** | `script`: `src`<br>`link`: `href`<br>`cookie`: `THEBASE_V1` | ^https?://(?:[^/?#]+\.)?thebase\.in(?::[0-9]+)?(?:[/?#]\|$)<br>^https?://(?:[^/?#]+\.)?thebase\.in(?::[0-9]+)?(?:[/?#]\|$)<br>^THEBASE_V1$ | 85<br>80<br>75 | - |
| `stores` | **STORES** | `script`: `src`<br>`link`: `href`<br>`cookie`: `shop_sid` | ^https?://st-cdn\.net(?::[0-9]+)?(?:[/?#]\|$)<br>^https?://st-cdn\.net(?::[0-9]+)?(?:[/?#]\|$)<br>^shop_sid$ | 85<br>80<br>30 | - |
| `wix` | **Wix** | `meta`: `generator`<br>`header`: `x-wix-request-id`<br>`script`: `src` | Wix\.com<br>.*<br>static\.wixstatic\.com | 95<br>95<br>90 | - |

---

### 3.5 フロントエンドフレームワーク・UIライブラリ (`js-framework`, `js-css-library`)

| 技術ID | 技術名 | 判定シグナル | 照合パターン / 正規表現 | 重み | 連動推論先 |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `react` | **React** | `dom`: `[data-reactroot], [data-reactid], __reactContainer$`<br>`script`: `src` | data-react\|__reactContainer\|__reactFiber<br>(?<![\w-])react(?:-dom)?(?:@\|/v?)(\d[\d.]*)\|/react(?:\.production\.min\|\.development)?\.js\|react-dom | 90<br>85 | - |
| `nextjs` | **Next.js** | `dom`: `script#__NEXT_DATA__`<br>`script`: `src`<br>`link`: `href`<br>`header`: `x-powered-by` | __NEXT_DATA__<br>/_next/static/<br>/_next/static/<br>Next\.js | 95<br>90<br>85<br>95 | $\rightarrow$ **React** (`possible`)<br>$\rightarrow$ **Node.js** (`unknown`) |
| `vue` | **Vue.js** | `dom`: `[data-v-], [data-v-app], __vue_app__`<br>`script`: `src`<br>`dom`: `#__nuxt` | data-v-\|__vue_app__<br>(?<![\w-])vue(?:@\|/v?)(\d[\d.]*)\|/vue(?:\.runtime)?(?:\.global)?(?:\.min)?\.js<br>__nuxt | 90<br>85<br>70 | - |
| `nuxtjs` | **Nuxt** | `dom`: `#__nuxt, script#__NUXT_DATA__`<br>`script`: `src`<br>`link`: `href` | __nuxt\|__NUXT_DATA__<br>/_nuxt/<br>/_nuxt/ | 95<br>90<br>85 | $\rightarrow$ **Vue.js** (`possible`)<br>$\rightarrow$ **Node.js** (`unknown`) |
| `angular` | **Angular** | `dom`: `[ng-version]`<br>`dom`: `[_nghost-], [_ngcontent-], [ng-server-context]` | ng-version="([0-9]+(?:\.[0-9]+)*(?:[-+][0-9A-Za-z.-]+)?)"<br>_nghost-\|_ngcontent-\|\[ng-server-context\] | 95<br>85 | - |
| `angularjs` | **AngularJS** | `dom`: `[ng-app], [data-ng-app], [ng-controller], [data-ng-controller], [ng-model], [data-ng-model], [ng-bind], [ng-repeat], [ng-cloak], .ng-scope, .ng-binding`<br>`script`: `src` | (?:\b\|data-)ng-(?:app\|controller\|model\|bind\|repeat\|cloak)\b\|\.ng-(?:scope\|binding)\b<br>angular(?:\.min)?\.js | 90<br>85 | - |
| `svelte` | **Svelte** | `dom`: `[class*='svelte-']`<br>`script`: `src` | svelte-<br>/_app/immutable/ | 90<br>75 | - |
| `jquery` | **jQuery** | `script`: `src`<br>`script`: `src` | jquery[.-\]\([0-9.]+)(?:\.min)?\.js<br>jquery(?:\.min)?\.js | 90<br>75 | - |
| `bootstrap` | **Bootstrap** | `link`: `href`<br>`script`: `src`<br>`dom`: `.container, .row, .col-` | bootstrap(?:[.-][0-9]+(?:\.[0-9]+)*(?:-[a-z0-9.]+)?)?(?:\.[A-Za-z0-9_-]+)?(?:\.min)?\.css\|/bootstrap-[0-9]+(?:\.[0-9]+)*[^/]*/.*\.css<br>bootstrap(?:\.bundle)?(?:[.-][0-9]+(?:\.[0-9]+)*(?:-[a-z0-9.]+)?)?(?:\.[A-Za-z0-9_-]+)?(?:\.min)?\.js\|/bootstrap-[0-9]+(?:\.[0-9]+)*[^/]*/.*\.js<br>container\|(?:^\|\s)(?:sm\|md\|lg\|xl\|2xl):(?:d-(?:none\|block\|flex\|inline\|inline-block\|inline-flex\|grid\|table)\|navbar-expand\|col-\d+\|offset-\d+) | 85<br>80<br>40 | - |
| `tailwind` | **Tailwind CSS** | `css`: `class`<br>`script`: `src` | (?:sm\|md\|lg\|xl\|2xl\|hover\|focus\|dark):[a-z0-9_-]+\|[a-z0-9_-]+-\[[^\]]+\]\|(?:text\|bg\|border\|ring\|from\|to\|via)-[a-z]+-(?:50\|[1-9]00\|950)<br>tailwindcss\|cdn\.tailwindcss\.com | 70<br>90 | - |
| `alpine` | **Alpine.js** | `dom`: `[x-data], [x-init], [x-bind]`<br>`script`: `src` | x-data\|x-init\|x-bind<br>alpine(?:\.min)?\.js\|cdn\.jsdelivr\.net/npm/alpinejs | 90<br>85 | - |
| `htmx` | **htmx** | `dom`: `[hx-get], [hx-post], [hx-target], [hx-swap]`<br>`script`: `src` | hx-get\|hx-post\|hx-target\|hx-swap\|hx-trigger<br>htmx(?:\.org)?(?:\.min)?\.js | 90<br>85 | - |
| `datatables` | **DataTables** | `dom`: `table.dataTable, .dataTables_wrapper`<br>`script`: `src`<br>`link`: `href` | dataTable\|dataTables_wrapper<br>(?:jquery\.)?dataTables(?:\.min)?\.js<br>(?:jquery\.)?dataTables.*\.css | 85<br>90<br>80 | - |
| `chartjs` | **Chart.js** | `script`: `src` | (?:^\|/)chart(?:\.umd)?(?:\.min)?\.js\|/chart\.js@\|/npm/chart\.js | 85 | - |
| `axios` | **Axios** | `script`: `src` | axios(?:\.min)?\.js | 85 | - |
| `d3` | **D3.js** | `script`: `src` | (?:^\|/)d3(?:\.v[0-9]+)?(?:\.min)?\.js\|/d3@[0-9] | 85 | - |
| `tinymce` | **TinyMCE** | `dom`: `.tox-tinymce, .mce-tinymce`<br>`script`: `src` | tox-tinymce\|mce-tinymce<br>tinymce(?:\.min)?\.js | 90<br>85 | - |
| `ckeditor` | **CKEditor** | `script`: `src` | ckeditor(?:\.min)?\.js | 85 | - |
| `ckeditor4` | **CKEditor 4** | `script`: `src`<br>`dom`: `.cke` | (?://cdn\.ckeditor\.com/\|/ckeditor4@\|/ajax/libs/ckeditor/)4\.\d+\.\d+(?:-[0-9A-Za-z.]+)?/<br>(?:^\|[\s.])cke(?:$\|[\s_]) | 90<br>90 | - |
| `ckeditor5` | **CKEditor 5** | `dom`: `.ck-editor`<br>`script`: `src` | (?:^\|[\s.])ck-editor(?:$\|\s\|__)<br>/ckeditor5/ | 90<br>85 | - |
| `fontawesome` | **Font Awesome** | `link`: `href`<br>`script`: `src`<br>`dom`: `i[class*='fa-'], [class*='fas '], [class*='fab ']` | font-?awesome\|use\.fontawesome\.com\|kit\.fontawesome\.com<br>kit\.fontawesome\.com\|font-?awesome<br>fa-\|fas \|fab  | 85<br>85<br>70 | - |
| `material-ui` | **Material UI** | `dom`: `[class*='MuiButton-'], [class*='MuiBox-'], [class*='MuiTypography-']` | Mui[A-Z][a-zA-Z]+- | 85 | $\rightarrow$ **React** (`possible`) |
| `astro` | **Astro** | `dom`: `[data-astro-cid-], astro-island`<br>`meta`: `generator` | data-astro-cid-\|astro-island<br>Astro(?:\s+v?([0-9.]+))? | 95<br>95 | - |
| `sveltekit` | **SvelteKit** | `dom`: `script[data-sveltekit-], div#svelte, link[rel='modulepreload'][href*='_app/immutable/']` | data-sveltekit\|__sveltekit\|_app/immutable\|div#svelte | 95 | $\rightarrow$ **Svelte** (`possible`)<br>$\rightarrow$ **Node.js** (`unknown`) |
| `lodash` | **Lodash** | `script`: `src` | (?:^\|/)lodash(?:[.-\]\(\d+(?:\.\d+)*))?(?:\.core)?(?:\.min)?\.js\|/lodash@(\d+(?:\.\d+)*)\|/lodash\.js/(\d+(?:\.\d+)*) | 85 | - |
| `moment` | **Moment.js** | `script`: `src` | (?:^\|/)moment(?:-with-locales)?(?:[.-\]\(\d+(?:\.\d+)*))?(?:\.min)?\.js\|/moment@(\d+(?:\.\d+)*)\|/moment\.js/(\d+(?:\.\d+)*) | 85 | - |
| `jquery-ui` | **jQuery UI** | `script`: `src`<br>`script`: `src`<br>`link`: `href` | (?:^\|/)jquery-ui(?:-\d+\.\d+\.\d+)?(?:\.custom)?(?:\.min)?\.js\|/ajax/libs/jqueryui/\|code\.jquery\.com/ui/\|/jquery-ui@<br>/wp-includes/js/jquery/ui/[a-z0-9_-]+(?:\.min)?\.js<br>jquery-ui(?:\.theme\|\.structure)?(?:\.min)?\.css | 85<br>85<br>40 | - |
| `jquery-migrate` | **jQuery Migrate** | `script`: `src`<br>`script`: `src` | (?:^\|/)jquery-migrate(?:-\d+\.\d+\.\d+)?(?:\.min)?\.js\|/ajax/libs/jquery-migrate/\|/jquery-migrate@<br>/wp-includes/js/jquery/jquery-migrate(?:\.min)?\.js | 85<br>85 | - |
| `jquery-validation` | **jQuery Validation** | `script`: `src` | jquery\.validate(?:\.min)?\.js\|/ajax/libs/jquery-validate/\|/jquery-validation@ | 85 | - |
| `handlebars` | **Handlebars** | `script`: `src` | (?:^\|/)handlebars(?:\.runtime)?(?:\.min)?\.js\|/ajax/libs/handlebars\.js/\|/handlebars@ | 85 | - |
| `dompurify` | **DOMPurify** | `script`: `src` | (?:^\|/)purify(?:\.es\|\.cjs)?(?:\.min)?\.js\|/ajax/libs/dompurify/\|/dompurify@ | 85 | - |
| `underscore` | **Underscore.js** | `script`: `src`<br>`script`: `src` | (?:^\|/)underscore(?:-umd\|-esm)?(?:[.-]min)?\.js\|/ajax/libs/underscore\.js/\|/underscore@<br>/wp-includes/js/underscore(?:\.min)?\.js | 85<br>85 | - |
| `select2` | **Select2** | `script`: `src`<br>`link`: `href` | (?:^\|/)select2(?:\.full)?(?:\.min)?\.js\|/ajax/libs/select2/\|/select2@<br>(?:^\|/)select2(?:\.min)?\.css | 85<br>40 | - |
| `swiper` | **Swiper** | `script`: `src`<br>`link`: `href` | (?:^\|/)swiper(?:-element)?(?:-bundle)?(?:\.min)?\.js\|/ajax/libs/swiper/\|/swiper@<br>(?:^\|/)swiper(?:-bundle)?(?:\.min)?\.css | 85<br>40 | - |

---

### 3.6 クラウドホスティング・外部サービス・解析・セキュリティ (`hosting-cloud`, `analytics-tracking`, `security-service`)

| 技術ID | 技術名 | カテゴリ | 判定シグナル | 照合パターン / 正規表現 | 重み |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `vercel` | **Vercel** | `hosting-cloud` | `header`: `server`<br>`header`: `x-vercel-id`<br>`header`: `x-vercel-cache` | ^Vercel$<br>.*<br>.* | 95<br>95<br>90 |
| `netlify` | **Netlify** | `hosting-cloud` | `header`: `server`<br>`header`: `x-nf-request-id` | ^Netlify$<br>.* | 95<br>95 |
| `firebase-hosting` | **Firebase Hosting** | `hosting-cloud` | `header`: `x-firebase-hosting` | .* | 95 |
| `azure-app-service` | **Azure App Service** | `hosting-cloud` | `cookie`: `ARRAffinity`<br>`cookie`: `ARRAffinitySameSite` | ^ARRAffinity$<br>^ARRAffinitySameSite$ | 90<br>90 |
| `azure-app-gateway` | **Azure Application Gateway** | `hosting-cloud` | `cookie`: `ApplicationGatewayAffinity` | ^ApplicationGatewayAffinity[A-Za-z0-9_-]*$ | 90 |
| `aws-alb` | **AWS Application Load Balancer** | `hosting-cloud` | `cookie`: `AWSALB`<br>`cookie`: `AWSALBCORS` | ^(?:AWSALB\|AWSELB)$<br>^(?:AWSALBCORS\|AWSELBCORS)$ | 90<br>90 |
| `aws-api-gateway` | **AWS API Gateway** | `hosting-cloud` | `header`: `x-amzn-requestid`<br>`header`: `x-amz-apigw-id` | .*<br>.* | 85<br>95 |
| `google-analytics` | **Google Analytics** | `analytics-tracking` | `script`: `src`<br>`cookie`: `_ga` | google-analytics\.com/(?:analytics\|ga)\.js\|googletagmanager\.com/gtag/js<br>^_ga$ | 90<br>85 |
| `google-tag-manager` | **Google Tag Manager** | `analytics-tracking` | `script`: `src`<br>`dom`: `iframe` | googletagmanager\.com/(?:gtm\.js\|gtag/js)<br>googletagmanager\.com/ns\.html | 95<br>95 |
| `facebook-sdk` | **Facebook SDK** | `analytics-tracking` | `script`: `src` | connect\.facebook\.net | 90 |
| `microsoft-clarity` | **Microsoft Clarity** | `analytics-tracking` | `script`: `src`<br>`cookie`: `_clck` | clarity\.ms/tag/<br>^_clck$ | 95<br>85 |
| `application-insights` | **Application Insights** | `analytics-tracking` | `script`: `src`<br>`cookie`: `ai_session`<br>`cookie`: `ai_user` | (?:^\|//)(?:[a-z0-9-]+\.)+vo\.msecnd\.net(?:/\|$)\|(?:^\|//)js\.monitor\.azure\.com(?:/\|$)<br>^ai_session$<br>^ai_user$ | 90<br>85<br>85 |
| `sentry` | **Sentry** | `security-service` | `script`: `src` | browser\.sentry-cdn\.com\|js\.sentry-cdn\.com | 95 |
| `recaptcha` | **reCAPTCHA** | `security-service` | `script`: `src`<br>`dom`: `.g-recaptcha` | google\.com/recaptcha/api\.js\|recaptcha/enterprise\.js<br>g-recaptcha | 95<br>90 |
| `hcaptcha` | **hCaptcha** | `security-service` | `script`: `src`<br>`dom`: `.h-captcha` | hcaptcha\.com/1/api\.js\|js\.hcaptcha\.com<br>h-captcha | 95<br>90 |

---

### 3.7 CDN / WAF (`cdn-waf`)

| 技術ID | 技術名 | 判定シグナル | 照合パターン / 正規表現 | 重み |
| :--- | :--- | :--- | :--- | :--- |
| `cloudflare` | **Cloudflare** | `header`: `server`<br>`header`: `cf-ray`<br>`header`: `cf-cache-status`<br>`cookie`: `__cf_bm` | cloudflare<br>.*<br>.*<br>^__cf_bm$ | 95<br>95<br>90<br>85 |
| `cloudfront` | **Amazon CloudFront** | `header`: `x-amz-cf-id`<br>`header`: `via`<br>`header`: `x-cache` | .*<br>CloudFront<br>(?:Hit\|Miss\|Error) from cloudfront | 95<br>95<br>90 |
| `fastly` | **Fastly** | `header`: `x-served-by`<br>`header`: `fastly-debug-digest`<br>`header`: `x-fastly-request-id` | cache-[a-z0-9]+<br>.*<br>.* | 85<br>95<br>95 |
| `akamai` | **Akamai** | `header`: `x-akamai-transformed`<br>`header`: `server` | .*<br>AkamaiGHost | 95<br>95 |

---

## 4. Implication Engine（連動推論）連動マトリクス

Implication Engine は、親技術が直接検出された際に、依存関係にある子技術を自動的に補完する第2パスエンジンです。

```mermaid
graph LR
    Next["Next.js"] -->|"framework-dependency (possible, 0.9)"| React["React"]
    Next["Next.js"] -->|"possible-runtime (unknown, 0.9)"| Node["Node.js"]
    
    Nuxt["Nuxt"] -->|"framework-dependency (possible, 0.9)"| Vue["Vue.js"]
    Nuxt["Nuxt"] -->|"possible-runtime (unknown, 0.9)"| Node["Node.js"]
    
    SvelteKit["SvelteKit"] -->|"framework-dependency (possible, 0.9)"| Svelte["Svelte"]
    SvelteKit["SvelteKit"] -->|"possible-runtime (unknown, 0.9)"| Node["Node.js"]
    
    MUI["Material UI"] -->|"framework-dependency (possible, 0.9)"| React["React"]
    
    Laravel["Laravel"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    Symfony["Symfony"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    CakePHP["CakePHP"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    WP["WordPress"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    Drupal["Drupal"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    Joomla["Joomla"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    ECCUBE["EC-CUBE"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    BaserCMS["baserCMS"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    ABlog["a-blog cms"] -->|"runtime-dependency (unknown, 0.95)"| PHP["PHP"]
    
    Tomcat["Tomcat"] -->|"runtime-dependency (unknown, 0.95)"| Java["Java"]
    Spring["Spring Boot"] -->|"runtime-dependency (unknown, 0.95)"| Java["Java"]
    SpringSec["Spring Security"] -->|"runtime-dependency (unknown, 0.9)"| Java["Java"]
    FastAPI["FastAPI"] -->|"runtime-dependency (unknown, 0.95)"| Python["Python"]
    Django["Django"] -->|"runtime-dependency (unknown, 0.95)"| Python["Python"]
    Flask["Flask"] -->|"runtime-dependency (unknown, 0.9)"| Python["Python"]
    Rails["Ruby on Rails"] -->|"runtime-dependency (unknown, 0.95)"| Ruby["Ruby"]
    Express["Express"] -->|"runtime-dependency (unknown, 0.95)"| Node["Node.js"]
    Nest["NestJS"] -->|"possible-runtime (unknown, 0.9)"| Node["Node.js"]
    Fastify["Fastify"] -->|"runtime-dependency (unknown, 0.95)"| Node["Node.js"]
    ASPCore["ASP.NET Core"] -->|"runtime-dependency (unknown, 0.95)"| DotNet[".NET"]
```

### 連動推論マトリクス表

| 推論元技術 (Parent) | 推論先技術 (Child) | 推論関係 (`relation`) | 稼働状態 (`runtimeStatus`) | 確信度係数 (`confidenceFactor`) |
| :--- | :--- | :--- | :--- | :--- |
| **Next.js** (`nextjs`) | **React** (`react`) | `framework-dependency` | `possible` | `0.9` |
| **Next.js** (`nextjs`) | **Node.js** (`nodejs`) | `possible-runtime` | `unknown` | `0.9` |
| **Nuxt** (`nuxtjs`) | **Vue.js** (`vue`) | `framework-dependency` | `possible` | `0.9` |
| **Nuxt** (`nuxtjs`) | **Node.js** (`nodejs`) | `possible-runtime` | `unknown` | `0.9` |
| **SvelteKit** (`sveltekit`) | **Svelte** (`svelte`) | `framework-dependency` | `possible` | `0.9` |
| **SvelteKit** (`sveltekit`) | **Node.js** (`nodejs`) | `possible-runtime` | `unknown` | `0.9` |
| **Material UI** (`material-ui`) | **React** (`react`) | `framework-dependency` | `possible` | `0.9` |
| **Laravel** (`laravel`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **Symfony** (`symfony`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **CakePHP** (`cakephp`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **WordPress** (`wordpress`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **Drupal** (`drupal`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **Joomla** (`joomla`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **EC-CUBE** (`ec-cube`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **baserCMS** (`basercms`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **a-blog cms** (`a-blog-cms`) | **PHP** (`php`) | `runtime-dependency` | `unknown` | `0.95` |
| **Tomcat** (`tomcat`) | **Java** (`java`) | `runtime-dependency` | `unknown` | `0.95` |
| **Spring Boot** (`spring-boot`) | **Java** (`java`) | `runtime-dependency` | `unknown` | `0.95` |
| **Spring Security** (`spring-security`) | **Java** (`java`) | `runtime-dependency` | `unknown` | `0.9` |
| **FastAPI** (`fastapi`) | **Python** (`python`) | `runtime-dependency` | `unknown` | `0.95` |
| **Django** (`python-django`) | **Python** (`python`) | `runtime-dependency` | `unknown` | `0.95` |
| **Flask** (`flask`) | **Python** (`python`) | `runtime-dependency` | `unknown` | `0.9` |
| **Ruby on Rails** (`ruby-on-rails`) | **Ruby** (`ruby`) | `runtime-dependency` | `unknown` | `0.95` |
| **Express** (`express`) | **Node.js** (`nodejs`) | `runtime-dependency` | `unknown` | `0.95` |
| **NestJS** (`nestjs`) | **Node.js** (`nodejs`) | `possible-runtime` | `unknown` | `0.9` |
| **Fastify** (`fastify`) | **Node.js** (`nodejs`) | `runtime-dependency` | `unknown` | `0.95` |
| **ASP.NET Core** (`aspnet-core`) | **.NET** (`dotnet`) | `runtime-dependency` | `unknown` | `0.95` |

### 連動推論ルールと設計原則
1. **確信度計算（子 = 親 × 係数）**: 推論先の確信度は、推論元技術の確信度に係数（`confidenceFactor`）を乗じ、端数を切り捨てて算出されます（$Score_{child} = \lfloor Score_{parent} \times Factor \rfloor$）。
2. **循環防止**: `visitedEdges` によるトポロジカル探索を行い、`A -> B -> A` のような無限ループを完全に抑止します。
3. **静的配信への配慮**: Next.js や Nuxt からの Node.js 推論は、静的ホスティング（SSG）で配信されている可能性を考慮し、SSRの明確な証拠がない限り**「稼働未確認 (`unknown`)」**として記録します（※Astro は静的SSG配信が標準であるため、Node.js への自動連動推論は行いません）。

---

## 5. XSRF-TOKEN 等の複数候補集約ロジック (Associated Candidates)

SPA（Single Page Application）構成において、CSRF対策Cookieとして広く採用されている `XSRF-TOKEN` は、単独ではフレームワークを一意に特定できません。

```mermaid
sequenceDiagram
    autonumber
    actor User as ユーザー / ブラウザ
    participant Engine as 判定エンジン
    participant UI as ポップアップ / ダッシュボード

    Note over User,Engine: 状態A: Cookie「XSRF-TOKEN」のみ検出された場合
    User->>Engine: Cookie一覧 { XSRF-TOKEN: ... }
    Engine->>Engine: Java, Laravel, Node.js に低い重み(35点)付与
    Engine->>UI: 一致した候補のみを1行に集約して表示<br/>「Java / Laravel / Node.js (候補)」

    Note over User,Engine: 状態B: Laravel固有のCookieが後から見つかった場合
    User->>Engine: Cookie一覧 { XSRF-TOKEN, laravel_session }
    Engine->>Engine: Laravel の確信度が一気に95%に上昇
    Engine->>Engine: 候補群 (Spring / Node) を自動解消
    Engine->>UI: 「Laravel (直接検出 95%)」に確定昇格
```

- **集約のメリット**: 1つのCookieに対して複数の技術がバラバラに表示されて画面が埋まるノイズを防止します。ラベルには実際に一致した候補技術のみを動的に連結して表示します（例: 2件のみ一致した場合は一致した2件のみを連結）。
- **自動解消（Resolution）**: いずれかの技術に固有のシグナル（例: `laravel_session`, `JSESSIONID`, `X-Powered-By: Express` 等）が検出された瞬間、候補状態は即座に解除され、特定された技術のみが本採用されます。

---

## 6. バージョン特定・隠蔽時の挙動とセキュリティ設計

### 6.1 バージョン特定と技術識別における個別設計
Web Inspector では、受動的調査の原則に従ってバージョンを抽出し、類似技術との誤認を防止します。

| 調査対象 | バージョン特定・識別ルール | バージョンが「不明」または制限される要因 |
| :--- | :--- | :--- |
| **Apache / Tomcat / Nginx** | `Server` ヘッダーの `Apache/2.4.52`、`Apache Tomcat/9.0.x`、`nginx/1.24.0` から抽出。`Apache-Coyote/*` や `Apache Tomcat*` は Tomcat（＋Java連動）とし、Apache httpd と混同しない | `ServerTokens Prod` や `Apache-Coyote/1.1`（コネクタプロトコル版のみ）の場合 |
| **PHP** | `X-Powered-By: PHP/8.2.1` 等から抽出 | `expose_php = Off` によりヘッダーが非表示化されている場合 |
| **ASP.NET / Classic ASP** | `X-AspNet-Version` の値を CLR の版として扱い、`.NET Framework 4.x（CLR 4.0.30319）` / `.NET Framework 2.0〜3.5（CLR 2.0.50727）` と表示。`ASPSESSIONID*` があり `ASP.NET_SessionId` も `X-AspNet-Version` もない場合は `Classic ASP` と識別 | ヘッダーが非表示で Cookie・拡張子のみの場合はバージョン不明 |
| **WordPress** | `<meta name="generator">` および `wp-includes/` 配下のコアアセットの `?ver=` パラメータ（クエリ除去前に抽出、jQuery 等の同梱ライブラリは除外）から特定。`wp-content/plugins/<名前>/` と `wp-content/themes/<名前>/` からプラグイン・テーマ名と `ver` を詳細一覧に表示（プラグインは 6.7 節の規則で版を推定し、同梱の Wordfence のデータと照合。テーマは 6.7 節の規則で style.css か `?ver=` から版を決め、同じく照合） | テーマやCDN最適化で `ver` パラメータや `generator` が除去されている場合 |
| **Bootstrap / Tailwind CSS** | `window.bootstrap.*.VERSION`（実行時）や URL パス（`/bootstrap-4.3.1/`, `/docs/6.0/`, `bootstrap@5.3.3` 等）から特定。Bootstrap 6 の `lg:d-none` 等のレスポンシブクラスは Tailwind CSS の根拠から除外 | バージョンを含まないファイル名（`bootstrap.min.css` 等）のみの場合はバージョン不明かつ確信度 `medium` 上限 |
| **Angular** | DOM の `ng-version="22.2.5+sha-..."` 属性から SemVer 部分を抽出（属性剥離時は `_nghost-*` / `_ngcontent-*` / `[ng-server-context]` で技術のみ検出） | 本番ビルド時に `ng-version` 属性が剥離されている場合 |

- **外部 CSS の中身（DOC-06）**: 外部の CSS の中身（コメントなど）は読みません。ブラウザの CSSOM はコメントを保持しないため、CSS のライブラリの版は `link` の URL から取ります。
- **例外（v1.8.8）**: WordPress のテーマの style.css だけは、先頭をブラウザのキャッシュからだけ読みます（6.7 節。通信は行いません）。

### 6.2 複数バージョン同居時のインスタンス保持 (`instances` / SPEC-10)
- 同一ページ内で同じ技術の複数バージョン（例: レガシープラグインが読み込む `jQuery 1.12.4` とテーマ本体が読み込む `jQuery 3.7.1`）が同時に観測された場合、先に見つかった1件や最新バージョンだけで上書きせず、観測された各バージョンを SemVer 昇順で `DetectedTechnology.instances`（`TechnologyVersionInstance[]`）に保持します。
- 各インスタンスに対して個別に `matchOfflineAdvisories()` を実行し、技術全体の `advisories` は全インスタンスの脆弱性の和集合（ID で重複除去）、`supportStatus` は最も厳しい状態（`EOL > Unknown > Maintenance > Supported`）、代表バージョン（`DetectedTechnology.version`）には脆弱性診断の見逃しを防ぐため**最小 SemVer（最も古いバージョン）**を設定します。

### 6.3 EOL / CVE 照合における安全設計とバックポート・CLR配慮
- **断定の回避**: バージョンが隠蔽されて特定できない場合は、「バージョン不明」として安全に扱い、**無関係なバージョンのCVEを誤報（False Positive）として出さない**安全機構（IMP-19）が働きます。レポート上の推奨対応も「現状維持」ではなく「評価不可（バージョン不明）」または「評価不可（収録対象外）」と明記します。
- **ASP.NET CLR 2.0 / 4.0 バージョンの安全側 `Unknown` 判定 (v1.7.1 T08 / T11)**:
  `X-AspNet-Version: 2.0.50727`（CLR 2.0）は `.NET Framework 2.0 / 3.0`（2011-07-12 サポート終了）と `.NET Framework 3.5 SP1`（2029-01-09 までサポート）で共通の CLR バージョンであり、`4.0.30319`（CLR 4.0）もサポート終了済みの `4.0〜4.6.1` とサポート中の `4.8 / 4.8.1` で共通です。HTTP ヘッダー単体ではサーバー上の正確な .NET Framework バージョンを断定できないため、いずれも EOL と断定せず `status: 'Unknown'` とし、詳細（`eolInfo.note`）に各系列のサポート期限を併記します。
- **Linuxディストリビューション版（バックポート修正）への配慮 (SPEC-02 / v1.7.1 T08)**:
  `Server: Apache/2.4.41 (Ubuntu)` のように OS パッケージ版が使用されている場合、バージョン番号上は古く見えても、セキュリティパッチがバックポート（逆移植）されている可能性があります。そのため、診断レポート上では「バージョン表記上は該当。Linuxディストリビューション版（Ubuntu/RHEL等）の場合はバックポート修正済みの可能性あり（要確認）」と確度を分けてガイダンスします。
  1. **ディストリビューション判定 (`distroHint`)**: `DetectionEngine` において、`Server` および `X-Powered-By` ヘッダー値のみを対象に、括弧内の OS 名（`Ubuntu`, `Debian`, `RHEL`, `CentOS`, `Fedora`, `Amazon Linux` 等）および抽出されたバージョンの直後に続くパッケージ版の接尾辞（`-4ubuntu2.19`, `+deb11u1`, `.fc38` 等。Fedora の `fc` は `\.fc\d{2}\b` のみ）を自動検出し、`DetectedTechnology.distroHint` を設定します（`x-vercel-id` 等の無関係なリクエストIDヘッダーでは発火しません）。
  2. **オフライン脆弱性照合での安全処理と上流件数の併記**: `matchOfflineAdvisories()` は `distroHint` が存在する場合、Linux パッケージ版と判定して照合結果を `matchStatus: 'Needs Review'`, `offlineMatchStatus: 'Unknown Version'` とし、あわせて `distroHint` が無いと仮定した場合（上流版として照合した場合）に一致する脆弱性件数を `upstreamAdvisoriesCount` として算出します。
  3. **UI・エクスポート連携**: ポップアップ画面の一覧ではディストリ版のバッジを「ディストリ版」と短縮表示（全文は title 属性に保持）し、ダッシュボードおよび JSON / CSV / Markdown エクスポートでは全文の「ディストリ版（バックポートの可能性）」バッジと「参考: 上流版として照合すると N 件に該当」の案内を出力します。
- **「収録 DB 上は該当なし」と収録範囲の明示 (SPEC-03)**:
  脆弱性が 0 件だった場合でも、オフライン DB の収録範囲外である可能性を考慮し「安全（影響なし）」とは断定せず、「収録 DB 上は該当なし（収録 N 件・取得元: curated / OSV / NVD・dataVersion: YYYYMMDD）」と表示します。また、DB に脆弱性が 1 件も収録されていない技術については「この技術の脆弱性は収録していません」と区別して表示します。

### 6.4 OS リリースの推定 (`distroInference`、v1.8.1)
- **概要**: 受動的調査で観測された `Server` および `X-Powered-By` ヘッダー値から製品ごとに OS のリリースを推定し（`distroInference`）、推定したリリースの標準サポート期間（endoflife.date 由来のライフサイクルデータ）で EOL を判定します。
- **断定の回避 (H4)**: 推定結果はすべて Needs Review として扱い、「安全」「Supported」等の断定は行いません。
- **上流 EOL の扱い**: OS のライフサイクルで EOL を判定した場合、上流版の EOL は `upstreamEolInfo`（参考表示）とし、EOL 件数・要確認件数には二重に数えません。
- **確信度付きリリース名と表示統一 (v1.8.2 / C)**: `eolInfo.label` は推定したリリースの名前だけで、確信度は表示側で 1 回だけ付けます。指摘文は `formatDistroReleaseWithConfidence`（`src/shared/distro-display.ts`）で「名前（推定・確信度 X）」にします。ポップアップの一覧ではディストリ版のバッジを「ディストリ版」と短く出し、全文は `title` に入れます。
- **DB 互換性**: advisory-db に `distro` 節が無い旧 DB では推定処理を行わず、第1段階の照合結果を維持します。
- **第三者リポジトリ・バックポートの印**:
  - `deb.sury.org`（PPA）や `+ubuntuNN.NN`（例: `+ubuntu20.04.1`）: 第三者リポジトリとして扱い、ディストリのデータによる推定は行わず `thirdParty` を記録します。
  - `~bpo`（例: `~bpo10+1`）: Debian バックポートとして扱い、ディストリのデータによる推定は行わず `thirdParty`（kind: `backport`）を記録します。

#### 推定の規則と印の一覧
`Server` および `X-Powered-By` ヘッダー値（各値の先頭 200 文字）から、次の規則と印に従って推定を行います。

| 種類 | 印 | 結果 |
| --- | --- | --- |
| 括弧内の OS 名 | `(Ubuntu)`・`(Debian)`・`(Red Hat Enterprise Linux)`・`(CentOS)`・`(AlmaLinux)`・`(Rocky Linux)`（大文字小文字を区別しない） | 系統 ubuntu・debian・rhel・centos・almalinux・rocky |
| 対象外の OS 名 | `(Unix)`・`(Win64)`・`(Fedora)`・`(Amazon Linux)`、OS 名なし | 推定を付けない |
| パッケージ版 | `ubuntuN`（例 `-4ubuntu2.19`） | 系統 ubuntu（リリースは対応表で引く） |
| パッケージ版 | `+debNuM`・`~debNuM`（例 `-1+deb11u5`、`-1~deb12u1`） | 系統 debian、リリース `debian:N`、high |
| パッケージ版 | `.elN`・`.elN_M`（例 `-1.el9`、`-1.el9_4`） | 系統は同じヘッダーの OS 名（CentOS/AlmaLinux/Rocky Linux/RHEL）または rhel、リリース `<系統>:N`、high |
| 対象外のパッケージ版 | `.fcNN` など上記以外 | 推定を付けない |
| 第三者 | `deb.sury.org`、`+ubuntuNN.NN`（例 `+ubuntu20.04.1`） | `thirdParty: { kind: 'third-party' }`、推定しない |
| バックポート | `~bpoN`（例 `~bpo10+1`） | `thirdParty: { kind: 'backport' }`、推定しない |

#### 推定・判定の手順の要点
1. **手順 2.1（ヘッダーからの推定手順）**:
   - `Server`・`X-Powered-By` だけを見ます（ほかのヘッダーは使用しません）。
   - 製品ごとに次の順で判定します：
     1. **第三者・バックポートの判定**: 接尾辞に第三者・バックポートの印があれば `thirdParty` を記録して推定終了。
     2. **系統の特定**: 接尾辞の印（`ubuntuN`, `debNuM`, `.elN`）または括弧内の OS 名から系統を特定。どちらも無ければ推定を付けない。
     3. **パッケージ版の印による特定**: `+debNuM`/`~debNuM` → `debian:N`、`.elN`/`.elN_M` → `<系統>:N`（確信度 high）。
     4. **対応表による特定**: `distro.map` から上流版に一致するリリース候補を収集。1 件 → medium、2 件以上 → low、0 件 → none。
     5. **複数製品の積集合**: 候補が 1 件以上ある製品が複数ある場合、候補の積集合を取る（Server ヘッダーの `OpenSSL/<版>` も積集合の手がかりにします）。積集合が 1 件なら high、2 件以上なら low（印由来で high の製品は high のまま）。
2. **手順 2.2（ライフサイクルによる EOL 判定手順）**:
   - 標準サポートの終了日の翌日から EOL と判定し、終了当日まではサポート中と断定せず `status: 'Unknown'` とします（`Supported` にしない）。
   - 候補が 2 件以上ある場合は、最も早く標準サポートが終了する候補で判定し、文言には全候補を併記します。
   - 候補のどれかにライフサイクル情報（`standardSupportEnd`）が無い場合は、判定を行いません（第1段階の照合結果のまま）。

#### 確信度 (confidence) の区分

| 確信度 | 判定条件 |
| --- | --- |
| high | パッケージ版にリリースの印がある（`+deb11u5`, `.el9` 等）、または複数製品の積集合で 1 件に絞れた |
| medium | 対応表で 1 製品から 1 件に絞れた |
| low | 候補が 2 件以上（複数候補がある場合） |
| none | 対応表に無い上流版、または第三者・バックポート |

### 6.5 CVE ごとのディストリの判定 (`distroStatus`、v1.8.1)
- **概要**: Debian / Ubuntu でリリースが推定できた製品について、上流照合で該当した CVE（およびディストリ限定の未修正 CVE）ごとに、ディストリビューションでの修正状況 `distroStatus`（6区分）を判定します。判定結果はすべて Needs Review として扱い、「該当なし」「安全」等の断定は行いません（H4）。
- **判定対象外**: 第三者リポジトリ（PPA等）・Debian バックポート・確信度 none・RHEL 系（第2段階まで）・脆弱性 DB に `distro.advisories` が無い場合は判定を行いません。
- **版の比較**: パッケージ版の比較には Debian Policy に準拠した dpkg バージョン比較（`compareDpkgVersions`）のみを使用し、上流版の比較ロジックは流用しません。

#### distroStatus の 6 区分と要確認件数への算入

| 区分 (`distroStatus`) | 判定条件 | 要確認件数 (H4a) | 文言の要旨 |
| --- | --- | :---: | --- |
| **`not-fixed`** | ディストリに修正版があり、パッケージ版が修正版より古い | 数える | パッケージの版はディストリの修正版より古い可能性があります。更新を検討してください。 |
| **`open`** | ディストリで未修正（修正版がまだない） | 数える | ディストリで未修正です。セキュリティ情報を確認してください。 |
| **`unknown-revision`** | ディストリに修正版があるが、パッケージ版が不明 | 数える | パッケージの版が取れないため判定できません。サーバー側で確かめてください。 |
| **`no-data`** | ディストリのデータにその CVE がない | 数える | ディストリのデータにありません。バックポートの可能性があるため断定できません。 |
| **`fixed`** | パッケージ版がすべてのディストリ修正版以上 | 数えない | ディストリで修正済みの可能性が高いです。 |
| **`not-affected`** | ディストリが影響なしと判断 | 数えない | ディストリは影響なしと判断しています。 |

- **悪いほうの順**: 候補リリースが複数ある場合、各候補で判定した結果のうち最も深刻な区分を採用します。
  `not-fixed` > `open` > `unknown-revision` > `no-data` > `fixed` > `not-affected`
  候補間で結果が分かれた場合は注記文（`splitNote`）を出力します。
- **ディストリ限定 CVE の扱い**: ディストリのデータにのみ存在する CVE は、判定結果が `not-fixed` のもののみ並べて要確認に数え、`fixed` のものは件数（`otherFixedCount`）のみ集計して一覧には並べません（`open` や `not-affected` は対象外）。
- **診断項目 `SEC-DISTRO-CVE-<技術>`**: 数える区分の CVE が 1 件以上ある技術ごとに、新しいセキュリティ診断項目 `SEC-DISTRO-CVE-<技術名の大文字>`（重大度 LOW、ステータス warning）を 1 件生成します（CVE ごとに警告を乱立させないため技術単位で集約）。ヘッダー依存のチェックとして `HEADER_DEPENDENT_CHECK_PREFIXES` に登録されます。

### 6.6 国内の CMS・ホステッド EC の検出（v1.8.5）
- **対象と脆弱性・EOL の非照合**: 国内 CMS 4 製品（EC-CUBE・Movable Type・baserCMS・a-blog cms）および国内ホステッド EC 5 サービス（カラーミーショップ・MakeShop・futureshop・BASE・STORES）は技術検出のみを行い、脆弱性・EOL の照合は行いません（`data/advisories/catalog.json` に収録しておらず、UI・レポートでは「この技術の脆弱性は収録していません」と表示します。脆弱性の有無や安全性を断定するものではありません）。
- **重み付けと誤検知防止**: 製品固有の手がかりは単独で採用閾値（50）以上とし、他製品でも観測されうるパスや補助的な Cookie・DOM 要素は補助シグナル（単独で 50 未満）に留めています。
- **CSRF トークン値の非保持**: EC-CUBE の `meta[name='eccube-csrf-token']` は `dom` シグナルとして要素の有無のみを確認し、`content` 属性に含まれる CSRF トークンの値は検出根拠・調査履歴・エクスポートに一切残しません。
- **ホステッド EC の検出表現**: カラーミーショップ・MakeShop・futureshop・BASE・STORES の説明は「このページで〇〇の利用を検出」というページ単位の観測表現とし、サイト全体が該当サービスであると断定しません。他サイトからショップへ張られた `<a href>` だけでは検出せず、親ドメインスコープの Cookie のみが根拠となった場合は既存の Cookie スコープ規則（8.4 節）に従い確信度を下げます。

### 6.7 WordPress のプラグイン・テーマの版の推定と照合（v1.8.6・v1.8.8）

#### 版の推定の規則（`extractWordPressExtensions`）
- **対象収集と slug の正規化**: ページが読み込んだアセット URL のうち `/wp-content/plugins/<slug>/` および `/wp-content/themes/<slug>/` に含まれるすべての `?ver=` パラメータを集めます。同じプラグイン・テーマは `slug` を小文字にそろえて 1 つにまとめます。
- **無効値の除外（規則 1〜3）**:
  1. 規則 1: 点で区切った数字の形（点を 1 つ以上含むバージョン表記。先頭 `v` や末尾プレリリース印は許容）でないもの（例: ハッシュ文字列）を除きます。
  2. 規則 2: 点を含まない数字だけのもの（例: ビルド連番 `894`）を除きます。
  3. 規則 3: 先頭の数字が 8 桁以上のもの（例: タイムスタンプ `1797402700`）を除きます。
- **本体の版と同じ値の除外（規則 4）**: `meta[name="generator"]` と `/wp-includes/` 配下の `?ver=`（同梱サードパーティライブラリを除く）から得た WordPress 本体の版（プレリリース末尾のビルド番号を除いた値を含む）と同じ値を除きます。
- **同梱ライブラリの版の除外（規則 5）**: `<slug>/` より後ろかつファイル名を除くフォルダ名に、次の 9 つの同梱ライブラリ置き場が含まれる URL の値を除きます（ただし同じ値がそれ以外の URL からも見つかった場合は残します）。
  `lib`・`libs`・`library`・`libraries`・`vendor`・`vendors`・`node_modules`・`third-party`・`bower_components`
- **本体の版が不明なときの共通値除外（規則 6）**: 本体の版が 1 つも分からないときだけ、プラグインとテーマを合わせて 2 つ以上の slug が共通して持つ値を除きます。
- **推定結果の決定とテーマの扱い**: 残った値の重複を除いた数が 1 種類ならその値を推定版（`estimated`）とし、2 種類以上か 0 種類なら「版不明」（`unknown`）とします。2 種類以上のときは候補を最大 5 つまで保持し、多数決や最大値では版を決めません。テーマも `?ver=` の推定規則を使い、下の「テーマの版の決め方」で style.css の版を優先して決めたうえで照合します。

#### テーマの版の決め方（`parseThemeStyleHeader` / `resolveWordPressThemes`、v1.8.8）
- **版の優先順**: テーマの版の優先順は style.css → `?ver=` の推定 → 版不明 です。style.css の版も `versionStatus` は `estimated` のままで、版の出どころを `versionSource`（`style-css`・`asset-ver`）に、子テーマの親の slug を `parentTheme` に入れます。
- **読む対象**: WordPress を検出し、ページの `link` のうち rel に stylesheet を含み、ページと同じオリジンで、パスが `/wp-content/themes/<slug>/style.css` で終わるもの（下の階層は対象外。重複を除いて最大 5 つ）だけを、検出の後に読みます。差し替えは `InspectionDependencies.fetchThemeStyleHeaders` です。
- **読み方**: service worker が `chrome.scripting.executeScript`（ISOLATED world）でページのオリジンから、`cache: 'only-if-cached'`・`mode: 'same-origin'`・`headers: { accept: 'text/css,*/*;q=0.1' }`（`credentials` は `same-origin`、URL は link の href のまま）の fetch で読みます。ブラウザのキャッシュに無ければ読まず、このための通信は行いません。
- **量と時間**: 本文は先頭の 8,192 バイトだけを読み、1 つ 1 秒・全体で 2 秒で打ち切ります。失敗（キャッシュに無い・no-store・別オリジン・時間切れ・例外）は「読めなかった」とだけ扱い、`cache` を変えた再試行や service worker からの fetch で取り直しません。
- **ヘッダーの読み方**: `parseThemeStyleHeader` が WordPress の `get_file_data` に合わせて読みます。使うのは `Version`（最初の空白より前。先頭の `v` を許す数字の形で 32 文字以下）と `Template`（slug の形で 64 文字以下）の 2 つだけです。style.css の本文はレポート・履歴・書き出しに残しません。
- **親子**: `Template:` があればそれで、無ければ body の class（`wp-theme-<親>` と `wp-child-theme-<子>`。WordPress 6.8 以降）で親子を決めます。親と分かったテーマが一覧に無ければ版不明で足します。
- **規則 4**: style.css の版が無く `?ver=` の推定しか無いとき、親と分かっていて推定した版が子の版と同じか子の版が分からないとき、または親子が分からず 2 つ以上のテーマが同じ版を持つときは、親テーマ（後者は全部）を版不明にします（候補も出しません）。多くの親テーマは有効なテーマ（子テーマ）の版を `?ver=` に使うためです。
- **注意**: class の無い古い WordPress で親テーマのアセットだけが見えるときは、親子を見分けられません（画面の注意文に書きます）。

#### テーマの照合（`assessWordPressThemes`、v1.8.8）
- テーマの照合の決まりはプラグインと同じです（5 つの照合状態・全版が対象の記録・informational・上位 10 件と総数）。データはテーマが 1 つ以上あるときだけ `chrome.runtime.getURL('data/wordpress-themes.json')` から読みます（`data/advisories/wordpress/themes.json` を写したもの。差し替えは `InspectionDependencies.loadWordPressThemeData`）。プラグインとテーマのどちらかが読めなくても、もう片方の照合は続けます。
- 親テーマと子テーマのそれぞれで照合します。同じ slug のプラグインとテーマは別のデータで照合します。
- テーマの照合結果は WordPress 本体の `advisories`・`maxCvss`・CVE の件数に足しません。

#### バージョン比較と照合（`compareWordPressVersions` / `assessWordPressPlugins`）
- **版の比較規則**: `compareWordPressVersions`（`src/detection/wordpress-version.ts`）は PHP の `version_compare` に合わせ、小文字正規化と前方一致の特別な語を次の順序で比較します：`それ以外の文字列 < dev < alpha = a < beta = b < RC = rc < # < pl = p`（数字は `#` として扱います）。ただし PHP の `version_compare` と異なり、末尾の `.0` は同じ版とみなします（例: `1.2` と `1.2.0` は同じ）。範囲の `*` はそれだけのときにすべての版に一致します。
- **データの読み込み**: 同梱のプラグイン脆弱性データは、WordPress とプラグインを検出したときだけ Service Worker が拡張機能パッケージ内の `chrome.runtime.getURL('data/wordpress-plugins.json')` から読み込みます（外部への通信や UI チャンクへの同梱は行いません）。
- **5 つの照合状態**: 各プラグインは次の 5 状態のどれかを持ちます。
  - `needs-review`: 推定した版に当てはまる記録が 1 件以上ある（要確認）。
  - `no-match`: 推定した版に当てはまる記録が見つからない。
  - `version-unknown`: 版不明のため範囲の照合ができない。ただし、すべての版（全版）が対象の記録がある場合は版不明でも該当件数に含めて要確認の対象として出します。
  - `not-covered`: 収録されていないプラグイン（有効な記録が 0 件）。
  - `unavailable`: データを読み込めなかったため照合できない。
- **収録件数・表示件数・本体への非加算**: `informational`（配列末尾が `1`）の記録は収録件数（`recordedCount`）にも該当にも入れません。該当記録は CVSS の高い順・CVE の新しい順・ID 順に並べて上位 10 件と総数を保持します。照合結果はすべてプラグイン側の表示に留め、WordPress 本体の `advisories`・`maxCvss`・CVE の件数には足しません。推定にもとづく照合のため、結果欄に「安全です」「該当なし」「脆弱性があります」といった断定的な表現は使いません。

#### 診断項目の出力（`SEC-WP-PLUGIN-CVE` / `SEC-WP-THEME-CVE`）
- `SEC-WP-PLUGIN-CVE` (`warning` / `low`): 該当が 1 件以上のプラグインが 1 つ以上あるとき、サイトで 1 件だけ要確認の指摘として出力します（`category` は `library-security`）。`observed` には該当のあるプラグイン数・該当総数・プラグインごとの版と件数（最大 5 つ）を示し、アセットの URL から推定した版による判定のため断定できない旨と管理画面で版を確認して修正版以上に更新する推奨案内を記載します。例外設定の `findingId` は該当プラグインの `slug`（小文字）と版の組の集合から生成するため、配列の並び順には左右されません。
- `SEC-WP-THEME-CVE` (`warning` / `low`): 該当が 1 件以上のテーマが 1 つ以上あるとき、サイトで 1 件だけ要確認の指摘として出力します（`category` は `library-security`）。文面・並び・`findingId` の作り方は `SEC-WP-PLUGIN-CVE` と同じ形です。
- `SEC-WP-PLUGIN-CVE` の文面と `findingId` の作り方は変えません（利用者が登録した許容・除外を外さないため）。

### 6.8 JS ライブラリの版の取得と CKEditor 4・5 の区別（v1.8.7）

#### 実行時の変数からの版取得（`fetchRuntimeVersions`）
- **読み取り方式と保護**: Service Worker の `fetchRuntimeVersions`（`src/background/service-worker.ts`）が `chrome.scripting.executeScript`（MAIN world）で 1 つの関数として実行し、既存の 6 技術に加えて次の 11 技術（合計 17 キー）の版の文字列だけを読み取ります。各読み取りは個別に `try` で囲んで例外を捕捉するため、1 つの変数読み取りや getter が例外を投げてもほかの版は取得できます。ページの関数を呼び出さず、ページ側の値を書き換えません。
- **検証規則**: MAIN world から返る値は `typeof v === 'string'` の文字列だけを返し、Service Worker 側で文字列であること、長さ 1〜32 文字であること、版の形（`/^\d+(\.\d+){0,3}([-+.][0-9A-Za-z.-]{1,16})?$/`）を満たすことを検証します。変数から版が取れた場合は強い根拠（重み 100・確信度 `high`）として扱います。
- **取得対象の変数一覧**:
  - Next.js (`nextjs`): `next.version`
  - Axios (`axios`): `axios.VERSION`
  - TinyMCE (`tinymce`): `tinymce.majorVersion` と `tinymce.minorVersion`（両方が文字列のとき `<major>.<minor>` として連結）
  - CKEditor 4 (`ckeditor4`): `CKEDITOR.version`（例: `"4.16.0 (Standard)"` は最初の空白より前だけを切り出して使う）
  - DataTables (`datatables`): `DataTable.version`、無ければ `jQuery.fn.dataTable.version`
  - Chart.js (`chartjs`): `Chart.version`
  - jQuery UI (`jquery-ui`): `jQuery.ui.version`
  - jQuery Migrate (`jquery-migrate`): `jQuery.migrateVersion`
  - Handlebars (`handlebars`): `Handlebars.VERSION`
  - DOMPurify (`dompurify`): `DOMPurify.version`
  - Underscore.js (`underscore`): `_.VERSION`（`_.cloneDeep` が関数でないときだけ Underscore とみなし、関数なら Lodash と判定して区別する）
  - （なお、jQuery Validation・Select2・Swiper には実行時の版の変数が無いため URL だけから版を取ります）

#### 配布元の URL からの版取得と複数版・版不明の扱い
- **対象の URL パターン**: `src/detection/rules/frontend.json` の `versionRegex` は、次の決まった形の配布元 URL だけから版を抽出します（自サイトの任意のディレクトリ名や `?ver=` からは原則として取りません）。
  - cdnjs: `/ajax/libs/<名前>/<版>/`
  - jsDelivr・unpkg: `<名前>@<版>`
  - ファイル名形式: `<名前>-<版>.js`（jQuery UI・jQuery Migrate だけ。CSS からは版を取らない）
  - 公式配布元: `code.jquery.com/ui/<版>/`、`cdn.datatables.net/<版>/`、`cdn.ckeditor.com/<版>/`
- **メジャーだけ・マイナーだけの除外**: `swiper@11` や `chart.js@4.4` のようにメジャーだけ、またはメジャーとマイナーだけの指定（範囲指定）は、実際に配られる版が分からないため版にしません。
- **名前の境界の保護**: `jquery.validate.unobtrusive.js`、`underscore.string.js`、`chartjs-plugin-*` などの関連パッケージやプラグイン名から誤って本体の版を取らないよう、パッケージ名の境界を限定しています。
- **`?ver=` と `/wp-includes/js/` の例外**: クエリ `?ver=` は一般のライブラリ URL では使いません。例外として `/wp-includes/js/` の下にある jQuery UI・jQuery Migrate・Underscore のアセットだけは `?ver=` を参照しますが、同じページで検出された WordPress 本体の版と同じ値であれば使いません（WordPress が付与した本体の版と区別するため）。
- **複数の版（`instances`）と「版不明」**: 実行時の変数と配布元の URL で異なる版が観測された場合は、どちらも捨てずに 6.2 節の `instances` として複数の版を保持して照合します。変数と URL のどちらからも版が取れない場合は「版不明」とし、照合しません（「安全」「該当なし」といった断定的な表示も行いません）。

#### CKEditor 4 と CKEditor 5 の区別
- **判別の手がかり**: 共通のファイル名 `ckeditor.js` は 4 と 5 の両方に存在するため、それだけでは版を分けません。URL に 4 系の版（`ckeditor4`）または実行時変数 `CKEDITOR` があれば `ckeditor4`（CKEditor 4）、DOM の `.ck-editor` または CDN パス `/ckeditor5/` があれば `ckeditor5`（CKEditor 5）として区別します。
- **判別不能時の `ckeditor`**: 4 と 5 のどちらの手がかりも無い場合（例: 自サイト配下の `ckeditor.js` のみ）は技術 ID `ckeditor`（表示名「CKEditor」）とし、版不明のまま照合しません（過去に保存された履歴との互換性を保つため `ckeditor` の表示名は書き換えません）。
- **CKEditor 5 の非照合**: CKEditor 5（`ckeditor5`）は検出だけを行い、脆弱性・EOL の照合は行いません（CKEditor 4 のデータで CKEditor 5 を照合しないよう分離しています）。また、`ckeditor4` と `ckeditor5` のいずれかが検出された場合、汎用の「CKEditor」は出力しません。

#### CKEditor 4 の `-lts` 版の比較（`advisory-product-policy.ts`）
- **末尾 `-lts` の除去**: GitHub Advisory Database の CKEditor 4 には `< 4.24.0-lts` と `< 4.25.0` の両方の範囲表記が存在します。CKEditor 4 だけ、比較のときに範囲側（`catalog.json` の `rangeVersionSuffix` と `build-db.mjs`）と検出した版側（`src/detection/advisory-product-policy.ts` の `detectedVersionSuffix` と `matchOfflineAdvisories`）の両方から末尾の `-lts` を除いて比較します。
- **他製品への非影響と表示の維持**: ほかの製品の比較規則は変えません。また、画面やレポートに表示する版は元の表記（例: `4.25.1-lts`）のまま維持します。

---

## 7. オフライン脆弱性・EOL照合およびバージョン比較仕様 (v1.7.1)

### 7.1 SemVer・4要素以上・プレリリース・複数ブランチ範囲の比較 (`src/security/version-matcher.ts`)
- **多要素バージョンの正規化 (SPEC-05, v1.8.0 T03)**: `major.minor.patch` の3要素に加え、第4要素以降（例: `1.2.3.4`）や OpenSSL 型文字サフィックス（例: `1.1.1k`）、プレリリース識別子（SemVer 2.0 書式全般および `-rc1` などの既存表記）を解析し、ビルドメタデータ（`+sha-...` 等）は比較で無視します。辞書順ではなく数値・識別子優先順位に従って比較します。なお脆弱性 DB の range 比較節の版では固定の語（alpha, beta, rc, next 等）のみを受け付けます。
- **プレリリース版の同一ブランチ境界ガード (SPEC-05)**:
  `>= 18.0.0, < 18.2.15 || >= 19.0.0, < 19.2.15` のように `||`（OR）で複数ブランチが連結された範囲式や単一上限（`< 4.0.0` 等）において、プレリリース版（例: `4.0.0-beta.1` や `5.0.0-alpha.1`）は、同じ `major.minor` ブランチを対象とする条件節に対してのみ一致させます。これにより、別メジャー・マイナーのプレリリース版が過去ブランチの `< X` に誤って一致する偽陽性を防止します。
- **複合範囲表現の解釈**: カンマ区切り（`>= 4.0.0, < 4.3.1`）や空白区切り（`>=1.0.0 <1.2.0`）の AND 条件、チルダ範囲（`~1.2.3`）、キャレット範囲（`^1.2.3`）、ワイルドカード（`1.2.x`, `1.2.*`）をすべて解釈します。

### 7.2 修正状況 (`fixStatus`)・CISA KEV名指し・重大度4段階 (`src/detection/advisory.ts`)
- **修正状況 (`fixStatus` / SPEC-13 & v1.7.1 T11)**:
  各脆弱性エントリは `fixStatus: 'fixed' | 'partial' | 'none' | 'unknown'` を持ちます：
  - `'fixed'` / `'partial'`: 修正済みバージョン（`fixedVersion`）が提供されている状態。
  - `'none'`: 上流アドバイザリで修正版が存在しない（EOL 後の未修正脆弱性等）と確認された状態。
  - `'unknown'`: 複数ブランチの上限または上流データから単一の修正版を一意に特定できない状態。
  - **混在時の推奨対応文 (`formatAdvisoryRecommendation`)**: 該当 CVE に修正版あり（`fixed` / `partial`）と修正版なし（`none`）が混在する場合（例: AngularJS 1.5.8）、単一の文言で丸めず「最終版 1.8.3 で ○ 件解消、残り ○ 件は修正版なし（移行か緩和策）」のように解消可能件数と未修正件数を明示し、合計件数が該当 CVE 数と常に一致するように案内します。また EOL 時の推奨表現も、LTS 系列を持つ技術（Node.js, Angular, Laravel 等）のみ「最新LTS系列への移行」とし、Bootstrap 等は「サポート中のメジャーバージョンへの移行」とします。
- **CISA KEV（悪用が確認された脆弱性）の名指し表示 (v1.7.1 T11)**:
  CISA Known Exploited Vulnerabilities カタログに含まれる CVE は `kev: true`（および追加日 `kevDateAdded`）を保持し、セキュリティ診断項目の観測値（`observed`）・説明文および Markdown / CSV の脆弱性表において、`CISA KEV: CVE-2020-11023` のように該当する CVE ID を個別に名指し表示します（同時に検出された非 KEV の CVE が KEV と誤認されるのを防ぎます）。
- **重大度 4 段階 (`critical` / `high` / `medium` / `low` / SPEC-13)**:
  CVSS ベーススコアに基づき `critical`（9.0〜10.0）、`high`（7.0〜8.9）、`medium`（4.0〜6.9）、`low`（0.1〜3.9）の 4 段階で分類し、UIのフィルタ・サマリー集計・エクスポートで一貫して 4 段階を扱います。
- **サポート状態 `Maintenance` と補足説明 (D1)**:
  `Supported` / `EOL` / `Unknown` に加え、機能追加は終了し重大な修正のみが限定的に提供される状態を `Maintenance`（例: React 18 の `Limited Support (Maintenance)`）として定義し、`eolInfo.label` と `eolInfo.note` を UI・エクスポートに表示します。
- **アドバイザリ参照URLの解決 (SPEC-13)**:
  CVE ID（`CVE-YYYY-NNNN`）が存在する場合は NVD 詳細ページ（`https://nvd.nist.gov/vuln/detail/<CVE>`）、GHSA ID（`GHSA-...`）のみの場合は GitHub Advisory Database（`https://github.com/advisories/<GHSA>`）、それ以外は `referenceUrls` を使用し、GHSA ID を NVD URL に連結したリンク切れを防止します。

---

## 8. セキュリティ診断・CSP・Cookie・通信先・件数集計仕様 (v1.7.1)

### 8.1 ステータス表示と「要確認」件数・重大度内訳の定義 (`src/shared/security-status.ts` / T01, T02, T11)
- **「要確認 (`requiresAttentionCount`)」と重大度内訳の一元定義**:
  - 「要確認」となる指摘は、`status` が `'warning'` または `'fail'` であり、かつ許容・除外設定（`FindingException`）によって除外されていない項目です。
  - サマリーの重大度内訳（`securityFindings.critical` / `high` / `medium` / `low`）も**要確認の項目のみ**を集計するため、`CRITICAL + HIGH + MEDIUM + LOW === requiresAttentionCount` が常に成り立ちます。
  - `securityFindings.info` は `status` が `'pass'` または `'info'` の項目数（「参考情報・問題のない項目」）を集計します。
- **ステータス表示の厳密一致**:
  UI（ポップアップ・ダッシュボード）およびエクスポート（Markdown・CSV）のすべてにおいて、`pass` → `PASS`、`info` → `INFO`、`warning` → `WARN`、`fail` → `FAIL`、`unknown` → `UNKNOWN`、`not-applicable` → `N/A`（ラベル「対象外」）として表示します（`info` の項目を `WARN` と表示しません）。
  また「対象外 (`not-applicable`)」は、安全なコンテキスト（HTTPS・localhost など）でないページの COOP・COEP など、ブラウザの仕様によりヘッダーが無視される対象に適用され、要確認件数や重大度内訳（INFO・UNKNOWN 含む）には数えません（`securityFindings.notApplicable` に集計）。なお、ヘッダー未観測の場合は未観測（`unknown`）が優先されます。
- **推奨対応ロードマップの動的生成 (`src/export/markdown.ts` / E3)**:
  Markdown レポートのセクション 13「推奨対応ロードマップ」は固定文を持たず、要確認の指摘のみから重大度別に「至急対応 (CRITICAL / HIGH)」「計画的対応 (MEDIUM)」「継続的改善 (LOW)」を動的に組み立てます（該当のない段は省略し、要確認 0 件の場合は「対応が必要な項目はありません。」と出力します）。
- **診断項目名のステータス間統一 (`R05`)**:
  `X-Frame-Options`、`HSTS (Strict-Transport-Security)`、`X-Content-Type-Options`、`Referrer-Policy`、`Permissions-Policy`、`HTTPS暗号化通信`、`CORS (Cross-Origin Resource Sharing)`、`CSP (Content-Security-Policy)` など、同一検査対象の項目名（`name`）は `status` によらず単一の正規名称に統一し、状態の違いは観測値（`observed`）で表します（`src/storage/exceptions.ts` では旧名称で保存された許容設定も引き続き同じ `checkId` に適用されます）。

### 8.2 CSP（Content Security Policy）の重大度上限・積集合評価・問題点表示 (`src/security/csp-parser.ts` / T10)
- **CSP 指摘の重大度上限（最大 `MEDIUM` / E1）**:
  CSP は多層防御の 1 層であり、「CSP を設定しているページ」が「CSP 未設定（`SEC-CSP-01`: `medium`）」より重い指摘にならないよう、CSP に関する指摘の最大重大度を **`medium`（`MEDIUM`）** とします（`high`・`critical` は出力しません）：
  - **`medium`**: CSP 未設定（`SEC-CSP-01`）、`script-src` / `default-src` の両方が未指定（`CSP-SCRIPT-MISSING`）、nonce・hash なしの `'unsafe-inline'`、`'unsafe-eval'`、任意ホスト許可（`*`, `https:`, ワイルドカードサブドメイン等）、`data:` スキーム許可（Report-Only ポリシーの場合はいずれも `low`）。
  - **`low`**: `object-src` 未指定・`'none'` 以外、`base-uri` 未指定、`frame-ancestors` 未指定。
  - **`info`**: `style-src` のみの `'unsafe-inline'`（`CSP-STYLE-UNSAFE-INLINE`。単独では要確認にならず `SEC-CSP-00`（`PASS`）を維持します）。
- **複数 CSP（HTTP ヘッダー＋`<meta>`）の能力単位積集合評価**:
  複数の強制 `Content-Security-Policy` レスポンスヘッダーおよび `<meta http-equiv="Content-Security-Policy">` が存在する場合、すべての強制ポリシーの能力（Capability）の積集合（AND）で評価します。たとえばレスポンスヘッダーが `frame-ancestors 'self'` のみであっても、`meta` に厳格な `script-src` が設定されていれば「スクリプトの制限なし（`CSP-SCRIPT-MISSING`）」とは判定しません。また `'nonce-...'` や `'sha256-...'` と `'strict-dynamic'` を併用した堅牢なポリシーは `PASS` となります。
- **問題点の要約とポリシー別テーブル出力**:
  `SEC-CSP-03` の観測値（`observed`）には主な問題点の要約（例: `script-src 未指定 / 'unsafe-inline' あり`）を表示し、Markdown レポートのセクション 8 には各ポリシーのコードブロック直下に問題点の表（ディレクティブ・重大度・内容・推奨）を出力します。また `X-Frame-Options` とレスポンスヘッダーの `frame-ancestors` の意味が異なる場合（例: XFO `DENY` と `frame-ancestors 'self'`）は、「実際に効くのは frame-ancestors」という `INFO` 注記（`SEC-CSP-XFO-CONFLICT`）を出力します。
- **CSP の追加項目（v1.8.0 T07 / NEW-03b / `src/security/csp-extras.ts`）**:
  - `SEC-CSPX-TT-01` (`info` / `info`): 強制の CSP が存在し、どの強制ポリシーにも `require-trusted-types-for 'script'` が指定されていない場合に出力します。
  - `SEC-CSPX-UIR-01` (`info` / `info`): 混在コンテンツが検出されていて、強制ポリシーに `upgrade-insecure-requests` が指定されていない場合に出力します（CSP が全くない場合も含みます）。
  - `SEC-CSPX-FORM-01` (`warning` / `low`): 強制の CSP が存在し、どの強制ポリシーにも `form-action` が指定されていない場合に出力します（`default-src` にフォールバックしないため）。
  - `SEC-CSPX-REPORT-01` (`info` / `info`): HTTP レスポンスヘッダーの CSP ポリシーで `report-to` に指定されたエンドポイントグループ名が、`Reporting-Endpoints` ヘッダーに定義されていない場合に出力します（meta タグの CSP は対象外）。`Reporting-Endpoints` は RFC 9651 の Dictionary として解析し、値が string（文字列）で絶対 URL として解釈できる項目だけをエンドポイントとして数えます（相対 URL・string でない値・URL でない値の項目は読み飛ばし、パラメーターは無視します。http のエンドポイントもキーとして数えます）。

### 8.3 HTTPセキュリティヘッダー・HTTPS・混在コンテンツ・廃止済みタグ診断 (`src/security/headers.ts`, `https.ts`, `domain-analyzer.ts`)
- **HSTS (`Strict-Transport-Security` / T11, v1.8.0 T03)**: `max-age` の数値を検証し、未設定・`max-age=0`・不正値・および **1 日（86400 秒）未満**の短期間設定は `warning`（`medium`）、1 日以上 1 年（31536000 秒）未満は `warning`（`low`）とします。`max-age` が 1 年未満で `preload` が指定されている場合は SEC-HSTS-02 の 1 行にまとめ、説明に「preload の登録条件も満たしていない」旨を追記します。`SEC-HSTS-03`（`info`）は、`max-age` が 1 年以上かつ `preload` があり `includeSubDomains` だけが未指定の場合にのみ出力します。
- **`X-Content-Type-Options` / `X-Frame-Options`**: `nosniff` の厳密一致および `DENY` / `SAMEORIGIN` の妥当性を検証します。CSP `frame-ancestors` により保護されている場合は `X-Frame-Options` の観測値に `CSP frame-ancestors により保護` と明記して `info` とします。
- **`Referrer-Policy` (T01)**: 未設定時（`SEC-REF-01`）はモダンブラウザの既定値（`strict-origin-when-cross-origin`）が安全であるため `status: 'info'`, `severity: 'info'` とし、`unsafe-url` 等の危険な値や無効な設定値のみ `warning` とします。
- **技術情報露出 (`SEC-DISC-01`〜`05` / T08, v1.8.0 T06)**: `Server`（詳細版露出時）、`X-Powered-By`、`X-AspNet-Version`（`SEC-DISC-03`）に加え、`X-AspNetMvc-Version`（`SEC-DISC-04` / `warning`・`low`）および `Server-Timing`（`SEC-DISC-05` / `info`・`info`）の露出を報告します。
- **Cross-Origin 系・X-XSS-Protection・Permissions-Policy の追加評価（v1.8.0 T06 / NEW-03a, v1.8.1 T07）**:
  - `SEC-COOP-01` (`info` / `info` または `not-applicable` / `info`): `Cross-Origin-Opener-Policy` が未設定、または `unsafe-none`（あるいは仕様外の値）の場合に出力します。同一オリジン間のコンテキスト分離を促します。なお、安全なコンテキスト（HTTPS・localhost など。`isSecureContextUrl`）でないページではブラウザが COOP を無視するため、設定値によらず `not-applicable`（対象外）として出力します（ヘッダー未観測時は `unknown` が優先）。
  - `SEC-COEP-01` (`info` / `info` または `not-applicable` / `info`): `Cross-Origin-Embedder-Policy` に仕様で定義されていない値（`require-corp`, `credentialless`, `unsafe-none` 以外）が指定されている場合に出力します（COEP 自体の設定は外部リソースを破壊しやすいため未設定時は推奨しません）。なお、安全なコンテキスト（HTTPS・localhost など。`isSecureContextUrl`）でないページで COEP が設定されている場合、ブラウザがこれを無視するため `not-applicable`（対象外）として出力します（未設定時は出力しません。ヘッダー未観測時は `unknown` が優先）。
  - `SEC-CORP-01` (`info` / `info`): `Cross-Origin-Resource-Policy` に仕様で定義されていない値（`same-origin`, `same-site`, `cross-origin` 以外）が指定されている場合に出力します。
  - `SEC-XXSS-01` (`info` / `info`): `X-XSS-Protection` に旧式の値 `1` または `1; mode=block` が指定されている場合に出力します（モダンブラウザでは非推奨であり、`0` またはヘッダー削除を推奨）。
  - `SEC-PERM-02` (`warning` / `low`): `Permissions-Policy` で強い権限 9 つ（`camera`, `microphone`, `geolocation`, `payment`, `usb`, `hid`, `serial`, `bluetooth`, `display-capture`）のいずれかが、すべてのオリジン（`*`、二重引用符で囲んだ `"*"`、`("*" self)`、`("http:" "https:")`）か、https のすべてのオリジン（`"https:"`・`"https://*"`・`"https://*:*"`。括弧のリストの中でも単独でも）に許可されている場合に出力します（複数該当時は 1 件に集約し、説明では `*` と https のすべてのオリジンを機能ごとに分けて書きます）。
  - `SEC-PERM-03` (`info` / `info`): `Permissions-Policy` の構文が RFC 9651 Dictionary として解析できない場合に出力します。案内は見つかった書き方（単引用符・Feature-Policy の書き方・大文字・余分なカンマ）に合わせて提示します。
  - `SEC-PERM-04` (`info` / `info`): `Permissions-Policy` の許可の項目で、ブラウザが無視する可能性のある記述がある場合に出力します。値そのものが許可リストの形でない場合（`camera=none`・`camera="self"` など）、W3C の仕様ではその機能の「指定全体」が無視され既定の許可のままとなり、Chrome では自サイトを含めてその機能が無効になります（Chrome 158 で確認）。どちらの場合も意図どおりに効いていない可能性があります。括弧のリスト内の引用符の無いオリジンや、URL として解釈できない・origin が opaque な string（`"self"`・`"a.example"`・`"data:text/plain,x"` など）は「項目だけ」が無視される可能性があり、括弧のリストの項目がすべて無効なときは許可が残らず、自サイトを含めて無効になる可能性があります。string は URL として解釈でき origin が opaque でないとき（ポートのワイルドカード・サブドメインのワイルドカード・パス付きを含む。パス付きなら origin で判断）だけ有効とみなします。`"self"` のときは、self を引用符なしで書く案内を足します（要確認件数は増やしません）。
  - `SEC-PERM-05` (`info` / `info`): `Permissions-Policy` に機能名の一覧で廃止（Retired）された名前、または一覧に無い名前が指定されている場合に出力します（Proposed・Experimental の名前は指摘しません。一覧に無い名前は断定を避け「ブラウザが認識しない可能性がある」と通知します。要確認件数は増やしません）。
  - ※機能名の判定には機能名一覧ファイル `src/shared/permissions-policy-features.json`（区分・出典 URL・確認日つき）を使用します。出典 URL は `https://github.com/w3c/webappsec-permissions-policy/blob/main/features.md` であり、週次の照合スクリプト（`scripts/advisories/check-permissions-policy-features.mjs`）で追従を確認します。
- **HTTPS と証明書の対象外明示・混在コンテンツ URL 表示 (T06, T11)**:
  - HTTPS 接続時（`SEC-HTTPS-00`）の観測値を `HTTPS で接続（証明書の有効性は対象外）` とし、TLS/SSL 証明書の有効期限や信頼性は受動的拡張機能の診断対象外であることをレポートの制限事項に明記します。
  - アクティブ／パッシブ混在コンテンツ（`SEC-MIXED-ACTIVE` / `SEC-MIXED-PASSIVE`）では、観測値に対象要素とクエリ・フラグメントをマスクした URL（例: `script: http://...`, `form[action]: http://...`）を最大 3 件＋「他 ○ 件」で出力します。
- **廃止済み計測タグの通知 (`SEC-LEGACY-TAG-01` / E5, T09)**:
  廃止済みの旧 Google Analytics タグ（`ga.js`、`analytics.js`）が読み込まれているページでは、`status: 'info'`, `severity: 'info'`（「計測されていない可能性、削除を検討」）を 1 件出力します（要確認件数は増えません）。
- **サブリソース完全性 (SRI) および認証ページのキャッシュ制御（v1.8.0 T08 / NEW-03c）**:
  - `SEC-SRI-01` (`warning` / `low`): サードパーティ（PSL で別サイト）の script および stylesheet（`rel` に `stylesheet` を含む `link`）に integrity 属性が設定されていない場合に出力します。クエリ・フラグメントを除去した URL を最大 10 件まで観測値に表示します（ヘッダー非依存）。
  - `SEC-SRI-02` (`info` / `info`): タグマネージャー（`www.googletagmanager.com`）、Stripe.js（`js.stripe.com`）、PayPal SDK（`www.paypal.com/sdk/js`）、Google Identity Services（`accounts.google.com/gsi/`）など、内容が自動更新され SRI の適用が推奨されない配信元の資源について、CSP 等での読み込み元制限を促す情報として出力します（SEC-SRI-01 とは排他）。
  - `SEC-CACHE-01` (`warning` / `low`): 認証系 Cookie が存在するページにおいて、HTTP レスポンスヘッダーの `Cache-Control` に `no-store` ディレクティブが指定されていない（ヘッダー未設定、または `no-cache` / `private` 等のみで `no-store` が欠落している）場合に出力します（ヘッダー依存）。
- **安全なコンテキストの判定 (v1.8.2 / D-1)**: `isSecureContextUrl`（`src/shared/secure-context.ts`）が真になる範囲は、https・wss・file スキーム、localhost・*.localhost、およびローカルループバックアドレス（`127.0.0.0/8`、`[::1]`）です（`.local` や LAN のプライベート IP は偽）。`isIpOrLocalHost()` は流用せず、COOP および COEP の対象外判定のみをこの安全なコンテキスト判定で切り替えます（CORP・HSTS・Cookie の Secure・混在コンテンツは HTTPS かどうかで判定）。

### 8.4 Cookie の用途分類（6 区分）と一般 Cookie の独立チェック (`src/security/cookies.ts` / T07)
- **6 つの用途分類 (`CookieCategory`) と優先順位**:
  既知の Cookie 名・プレフィックス対応表を汎用パターン一致より優先し、以下の 6 区分に分類します（`ai_session` のような計測用 Cookie が `session` パターンで認証用にならず、`verification` や `forgery` を含むトークンは CSRF に分類されます）：
  1. **`authentication`（認証・セッション）**: `PHPSESSID`, `JSESSIONID`, `ASP.NET_SessionId`, `ASPSESSIONID*`, `_gh_sess`, `__Host-*` セッション等（`Secure`・`HttpOnly` 欠落は `HIGH`）。
  2. **`csrf`（CSRF トークン）**: `__RequestVerificationToken`, `anti_forgery*`, `antiforgery*`, `mw-wp-form-token`, `XSRF-TOKEN` 等（JS 参照前提のため `HttpOnly` 欠落は許容し、`Secure` 欠落は `MEDIUM`）。
  3. **`analytics`（解析・トラッキング）**: `_ga`, `_gid`, `ai_session`, `ai_user`（Application Insights）, `__utma`〜`__utmz`, `_mkto_trk`, `kndctr_*` 等。
  4. **`advertising`（広告・マーケティング）**: `_gcl_*`, `_fbp`, `_twpid`, `_twsid` 等。
  5. **`consent`（同意管理）**: `OptanonConsent`, `OptanonAlertBoxClosed`, `zaraz-consent`, `CookieConsent` 等。
  6. **`preferences` / `general`（UI 設定・一般・未分類）**: テーマ・言語設定および未分類の Cookie（v1.7.0 以前の履歴や未知の用途値も安全に `general` として読み込みます）。
- **一般 Cookie の独立チェック (`SEC-COOKIE-SECURE-GENERAL`) と HTTP 書き分け**:
  - HTTPS ページにおける一般・解析・広告・同意・設定 Cookie の `Secure` 属性欠落チェック（`SEC-COOKIE-SECURE-GENERAL`, `low`）は、認証系 Cookie の指摘（`FAIL` 等）の有無に依存せず独立して出力し、対象 Cookie 名を最大 3 件＋「他 ○ 件」で観測値に表示します。
  - HTTP ページでは `Secure` 属性を付与できないため、Cookie の `PASS` 時の観測値を `HTTP のため Secure は評価対象外` と書き分けます。また親ドメインスコープの Cookie がある場合に備え、Markdown レポートの Cookie 節に「このページが設定したとは限らない」旨の注記を付します。
- **認証系 Cookie の有効期限・SameSite チェック（v1.8.0 T08 / NEW-03c）**:
  - `SEC-COOKIE-EXPIRY` (`warning` / `low`): 認証系 Cookie（`classifyCookieAdvanced` で `authentication` に分類される Cookie）のうち、セッション Cookie ではなく有効期限（`expirationDate`）が調査時刻から 1 年（365 日）を超えるものがある場合に出力します。観測値に対象 Cookie 名を最大 3 件＋「他 ○ 件」で表示します。
  - `SEC-COOKIE-SAMESITE-NONE` (`warning` / `low`): 認証系 Cookie に `SameSite=None`（Chrome API の `no_restriction`）かつ `Secure` 属性が設定されている場合に出力します（Secure なしの SameSite=None はブラウザで保存されないため対象外）。クロスサイトリクエスト時の送信制限（Lax / Strict）を促します。
- **Cookie のスコープと確信度 (`src/detection/engine.ts` / v1.8.2 A)**: Cookie 名の根拠は、名前ごとにスコープ（host / domain / unknown）を持ちます。`chrome.cookies` の `hostOnly === true` と、`Domain` 属性の無い `Set-Cookie` は host、`hostOnly === false` と `Domain` 属性のある `Set-Cookie` は domain、`document.cookie` にだけある名前は unknown です（同じ名前に host が 1 つでもあれば host）。根拠がすべて Cookie 名で、どのスコープも host でない技術は、確信度を 35（low）に下げ、ランタイム状態は「稼働可能性（possible）」になります（検出方式は direct のまま。親ドメインで発行された Cookie の可能性があるため、このホストでの利用は確認できていない扱いです）。他の種類の根拠が 1 つでもあれば下げません。Public Suffix List やドメインの文字列比較は使いません。

### 8.5 外部通信先の定義と調査完全性 (`src/content/content-script.ts`, `src/security/domain-analyzer.ts`, `src/shared/coverage.ts` / T05, T06)
- **外部通信先（読み込まれたリソースの取得元）の定義 (E2)**:
  1. Performance Resource Timing API（`performance.getEntriesByType('resource')`）の `name` と `initiatorType` から取得した**実際に読み込まれたサブリソース**を主とします。
  2. DOM 上の読み込み対象要素（`script[src]`、`rel` が `stylesheet` / `preload` / `modulepreload` / `icon` / `manifest` の `link[href]`、`img`、`iframe`、メディア要素等。`noscript`・`template` 内は除外）を `document.baseURI` 基準の絶対 URL に解決して補完し、メイン文書自身の URL も自ホストの 1 リソースとして計上します。
  3. `<link rel="alternate">`（`hreflang` 等）、`canonical`、`prev`/`next`、`dns-prefetch`、`preconnect`、および `<form action>` の送信先は読み込みを伴わない参照（`referenceOnlyUrls`）として分離し、通信先には含めません。
  4. Public Suffix List（`src/security/psl-rules.generated.ts`）に基づき eTLD+1 単位で First-Party / Third-Party / Local に分類し、用途（`cdn`, `analytics`, `security` 等。Application Insights は `analytics`、reCAPTCHA は `security`）を推定します。保存・出力するサンプル URL からはクエリ文字列とフラグメントをマスクします。通信先の総数は First-Party + Third-Party + Local（`localCount`）の合計です（v1.8.2 / D-2。レポートの lint の R10 が確かめます）。`localCount` の無い保存済みレポートは、総数から First-Party と Third-Party を引いた値を使い、Local の行を 0 と表示しません。
- **調査完全性 (`Coverage`) の判定**:
  `domItemCount` は `meta` とスクリプト URL だけでなく、収集した DOM マーカー・スタイルシート・クラス名の件数も合算します。Content Script の一部ステップで例外が発生した場合（`collectionPartial: true`）や、DOM に読み込み対象リソースの参照があるのに通信先が 0 件となった場合は、完全性を `partial`（一部制限あり）とし、その理由を `partialReasons` に記録・表示します。HTTP レスポンスヘッダーが未観測（拡張機能の起動前・再読み込みの後に開かれたタブ）のときは、Partial の理由に「ページを再読み込みしてから、もう一度調べてください」と添え、ポップアップとダッシュボードにも同じ案内を出します (v1.8.2 / D-3)。

### 8.6 連動推論マージ・URLサニタイズ・Content Script 動的注入
- **直接証拠と連動推論の合算防止 (`src/detection/engine.ts` / SPEC-11)**:
  直接検出の合計重みが採用閾値（50）未満の技術（例: `Passenger` 単独で weight 40 の Ruby on Rails）に対して、連動推論（`implies`）によるスコアが合算されて `detectionMethod: 'direct'` に化けることを防ぎ、スコアが逆転した場合でも `detectionMethod: 'inferred'` と `inferredFrom` を維持します。
- **履歴・エクスポートにおける URL クエリ・フラグメント除去 (`src/storage/history.ts`, `src/export/` / IMPL-07)**:
  `normalizeUrlForStorage()` および `sanitizeReportUrls()` により、保存される履歴データと JSON / CSV / Markdown エクスポート内の URL（`report.url`, `evidence[].value`, `evidence[].source`, `securityChecks[].scope`, `mixedContent[].url`, `externalConnections[].sampleUrls`）からクエリ文字列（`?...`）とフラグメント（`#...`）を除去します。 Markdown 出力ではコードスパン（バッククォート長の自動拡張・バックスラッシュ不使用）と表セル（`|` のみエスケープ）の関数を分離し、記号を含む識別子が崩れないようにします。
- **Content Script のオンデマンド注入 (`src/background/service-worker.ts`, `public/manifest.json` / IMPL-08)**:
  `manifest.json` の常時 `content_scripts` 宣言を廃止し、ユーザーが調査を実行した対象タブに対してのみ `chrome.scripting.executeScript` で `content/content-script.js` を注入（二重注入防止ガード付き）します。
  content/content-script.js は IIFE（即時実行関数式）で出力し、同じフレームに 2 回注入しても重複宣言の SyntaxError にならず、二重注入防止の印で 2 回目を止めます (v1.8.2 / B。`scripts/ci/check-content-script-iife.mjs` が CI で確かめます)。
  Cookie は調べるタブが属する保存先から読みます。`chrome.cookies.getAllCookieStores()` でタブ ID を含む保存先を探し、その `storeId` を `getAll` に渡します（見つからなければ指定なし。manifest の `incognito` は既定の spanning のまま） (v1.8.2 / D-3)。
