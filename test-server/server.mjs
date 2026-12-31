/**
 * Web Technology & Security Inspector
 * テスト検証用ローカルHTTPサーバー (test-server/server.mjs) - Version 1.2.0
 * 
 * 以下のテストシグナル・エンドポイントをシミュレートします:
 * 1. / (デフォルト): v1.1 テストページ (Bootstrap 4.3.1, jQuery 3.6.0, WordPress 6.4.2)
 * 2. /insecure-cookie (IMP-01): 認証Cookieの属性欠落、CSRFトークンの意図的HttpOnly除外、設定・解析Cookie
 * 3. /loose-csp (IMP-02): 'unsafe-inline', 'unsafe-eval', '*', 'data:' 含む危険なCSP
 * 4. /legacy-lib (IMP-03): 古い jQuery 2.2.4 & WordPress 5.2 (既知脆弱性・EOL検知確認用)
 */

import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const PORT = 3000;
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SNAPSHOTS_DIR = path.resolve(__dirname, '..', 'tests', 'fixtures', 'snapshots');

function createLayout(title, content) {
  return `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>${title}</title>
  <style>
    body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #f8fafc; color: #1e293b; margin: 0; padding: 2rem; }
    .container { max-width: 900px; margin: 0 auto; background: #ffffff; border-radius: 12px; padding: 2rem; box-shadow: 0 4px 6px -1px rgba(0,0,0,0.1); }
    nav { display: flex; gap: 1rem; margin-bottom: 2rem; padding-bottom: 1rem; border-bottom: 1px solid #e2e8f0; }
    nav a { color: #2563eb; text-decoration: none; font-weight: 500; padding: 0.5rem 0.75rem; border-radius: 6px; }
    nav a:hover { background: #eff6ff; }
    h1 { font-size: 1.5rem; color: #0f172a; margin-top: 0; }
    .card { background: #f1f5f9; border-radius: 8px; padding: 1.25rem; margin-top: 1rem; }
    ul { margin: 0.5rem 0 0 1.25rem; }
    li { margin-bottom: 0.25rem; }
    code { background: #e2e8f0; padding: 0.2rem 0.4rem; border-radius: 4px; font-size: 0.875rem; }
  </style>
</head>
<body>
  <div class="container">
    <nav>
      <a href="/">デフォルト (v1.1)</a>
      <a href="/apache-positive">/apache-positive (Apache肯定)</a>
      <a href="/laravel-positive">/laravel-positive (Laravel肯定)</a>
      <a href="/angularjs-advisory">/angularjs-advisory (EOL/CVE)</a>
      <a href="/edge-cases">/edge-cases (エッジケース)</a>
      <a href="/rails-session">/rails-session (Rails単独)</a>
      <a href="/react18-app">/react18-app (React 18)</a>
      <a href="/vue3-app">/vue3-app (Vue 3)</a>
      <a href="/bootstrap-only">/bootstrap-only (Bootstrapのみ)</a>
      <a href="/distro-apache">/distro-apache (Distro Apache)</a>
      <a href="/jquery-multi">/jquery-multi (複数jQuery)</a>
      <a href="/csp-frame-ancestors">/csp-frame-ancestors (CSP FAのみ)</a>
      <a href="/app-insights-cookies">/app-insights-cookies (AI Cookie)</a>
      <a href="/relative-urls-only">/relative-urls-only (相対URLのみ)</a>
      <a href="/wordpress-legacy-ga">/wordpress-legacy-ga (WP &amp; ga.js)</a>
      <a href="/spa-settle">/spa-settle (SPA待ち)</a>
      <a href="/parent-cookie-issuer">/parent-cookie-issuer (親Cookie発行)</a>
      <a href="/parent-cookie-target">/parent-cookie-target (親Cookie確認)</a>
      <a href="/clear-cookies" style="color: #dc2626; font-weight: bold;">[Cookie全消去]</a>
    </nav>
    ${content}
  </div>
</body>
</html>`;
}

/** 起動時の一覧に載せるページ（既存の表示していたページ ＋ 新しいページ） (v1.8.1 T07) */
export const TEST_PAGES = [
  { path: '/', label: 'デフォルト' },
  { path: '/insecure-cookie', label: 'Cookie用途別判定 (IMP-01)' },
  { path: '/loose-csp', label: 'CSP構文解析 (IMP-02)' },
  { path: '/legacy-lib', label: 'レガシーライブラリ・EOL照合 (IMP-03)' },
  { path: '/edge-cases', label: 'エッジケース・誤判定防止検証' },
  { path: '/rails-session', label: 'Rails Cookie誤検知防止検証' },
  { path: '/react18-app', label: 'React 18 実機検証' },
  { path: '/vue3-app', label: 'Vue 3 実機検証' },
  { path: '/bootstrap-only', label: 'Bootstrap 5 のみ (Tailwind誤検知防止)' },
  { path: '/distro-apache', label: 'ディストリ版 Apache (バックポート考慮)' },
  { path: '/spa-settle', label: 'SPA 待ち時間検証 (T05)' },
  { path: '/waf-cloudflare-challenge', label: 'WAF Cloudflare Challenge 確認画面' },
  { path: '/waf-aws-captcha', label: 'WAF AWS Captcha 確認画面' },
  { path: '/sri-cdn', label: '外部 CDN の SRI 検証' },
  { path: '/distro-ubuntu-apache-php', label: 'ディストリ版 Ubuntu (Apache + PHP)' },
  { path: '/distro-debian-deb', label: 'ディストリ版 Debian (~debNuM)' },
  { path: '/distro-rhel', label: 'ディストリ版 RHEL 系' },
  { path: '/distro-sury', label: 'ディストリ版 deb.sury.org (PHP)' },
  { path: '/distro-debian-bpo', label: 'ディストリ版 Debian バックポート (~bpo)' },
  { path: '/distro-unmapped', label: 'ディストリ版 対応表に無い版' },
  { path: '/distro-multi-candidate', label: 'ディストリ版 候補が 2 件以上のリリース' },
  { path: '/https-only-headers', label: 'HTTPS 専用ヘッダー (COOP / COEP 対象外検証)' },
  { path: '/parent-cookie-issuer', label: '親ドメインの Cookie の発行（サブドメインをまたぐ確認）' },
  { path: '/parent-cookie-target', label: '親ドメインの Cookie の確認先（別のサブドメイン）' },
  { path: '/permissions-policy-unquoted-origin', label: 'Permissions-Policy 引用符なしオリジン (SEC-PERM-04)' },
  { path: '/permissions-policy-retired', label: 'Permissions-Policy 廃止・一覧外機能名 (SEC-PERM-05)' },
  { path: '/permissions-policy-csp-style', label: 'Permissions-Policy CSP スタイル単引用符 (SEC-PERM-03)' },
  { path: '/permissions-policy-quoted-self', label: 'Permissions-Policy 二重引用符の self・Reporting-Endpoints の値 (SEC-PERM-04)' },
  { path: '/permissions-policy-quoted-star', label: 'Permissions-Policy 二重引用符の * と https: (SEC-PERM-02・04)' },
  { path: '/permissions-policy-ok', label: 'Permissions-Policy 正常設定' },
  { path: '/cms-eccube', label: '国内CMS EC-CUBE（CSRFトークンを根拠に残さない）' },
  { path: '/cms-movabletype', label: '国内CMS Movable Type（generator の版・検索フォーム）' },
  { path: '/cms-basercms', label: '国内CMS baserCMS' },
  { path: '/cms-ablogcms', label: '国内CMS a-blog cms' },
  { path: '/cms-hints-only', label: '国内CMS 補助の手がかりだけ（陰性）' },
  { path: '/ec-colorme', label: 'ホステッドEC カラーミーショップ' },
  { path: '/ec-makeshop', label: 'ホステッドEC MakeShop' },
  { path: '/ec-futureshop', label: 'ホステッドEC futureshop' },
  { path: '/ec-base', label: 'ホステッドEC BASE' },
  { path: '/ec-stores', label: 'ホステッドEC STORES（Rails の csrf-param あり）' },
  { path: '/ec-links-only', label: 'ホステッドEC 店へのリンクだけ（陰性）' },
  { path: '/ec-lookalike', label: 'ホステッドEC 似たドメインだけ（陰性）' },
  { path: '/wp-plugins', label: 'WordPress プラグインの版の推定（ハッシュ・時刻・同梱ライブラリを版にしない）' },
  { path: '/wp-themes', label: 'WordPress 親子テーマの style.css（キャッシュあり）' },
  { path: '/wp-themes-nostore', label: 'WordPress 親子テーマの style.css（no-store）' },
  { path: '/js-libraries', label: 'JS ライブラリの版（実行時の変数と配布元の URL）' },
  { path: '/js-libraries-unknown', label: 'JS ライブラリの版不明だけ（陰性）' },
  { path: '/cms-shopify-own-domain', label: 'Shopify（自サイトの /cdn/shop/ と Cookie _shopify_essential）' },
];

/** 起動時に console.log する行。TEST_PAGES の全ページについて http://localhost:${port}${path} を含む行を返す */
export function getStartupLines(port) {
  const lines = [`[test-server] テストサーバーが起動しました: http://localhost:${port}`];
  for (const page of TEST_PAGES) {
    const p = page.path.startsWith('/') ? page.path : `/${page.path}`;
    lines.push(`  - ${page.label}: http://localhost:${port}${p === '/' ? '/' : p}`);
  }
  lines.push(`  - サブドメイン間Cookie確認 (issuer): http://issuer.localtest.me:${port}/parent-cookie-issuer`);
  lines.push(`  - サブドメイン間Cookie確認 (target): http://app.localtest.me:${port}/parent-cookie-target`);
  return lines;
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

/** distro-map から Ubuntu / Debian / RHEL / 対応表外のバージョンとリリースを抽出する */
function getDistroValues(distroMap) {
  if (!distroMap || !Array.isArray(distroMap.entries)) {
    return null;
  }
  const entries = distroMap.entries;

  // 1. Ubuntu: family === 'ubuntu' で同一 release 内に apache と php の両方がある最初のリリース
  let Ua = null;
  let Up = null;
  let UN = null;

  const uReleases = new Map();
  for (const entry of entries) {
    if (entry.family === 'ubuntu') {
      if (!uReleases.has(entry.release)) {
        uReleases.set(entry.release, {});
      }
      const relObj = uReleases.get(entry.release);
      if (entry.product === 'apache' && !relObj.apache && entry.upstreamVersions?.length > 0) {
        relObj.apache = entry.upstreamVersions[0];
      }
      if (entry.product === 'php' && !relObj.php && entry.upstreamVersions?.length > 0) {
        relObj.php = entry.upstreamVersions[0];
      }
    }
  }
  for (const [rel, obj] of uReleases.entries()) {
    if (obj.apache && obj.php) {
      Ua = obj.apache;
      Up = obj.php;
      UN = rel.includes(':') ? rel.split(':')[1] : rel;
      break;
    }
  }

  // 2. Debian: family === 'debian' で同一 release 内に apache と php の両方がある最初のリリース
  let Da = null;
  let Dp = null;
  let DN = null;

  const dReleases = new Map();
  for (const entry of entries) {
    if (entry.family === 'debian') {
      if (!dReleases.has(entry.release)) {
        dReleases.set(entry.release, {});
      }
      const relObj = dReleases.get(entry.release);
      if (entry.product === 'apache' && !relObj.apache && entry.upstreamVersions?.length > 0) {
        relObj.apache = entry.upstreamVersions[0];
      }
      if (entry.product === 'php' && !relObj.php && entry.upstreamVersions?.length > 0) {
        relObj.php = entry.upstreamVersions[0];
      }
    }
  }
  for (const [rel, obj] of dReleases.entries()) {
    if (obj.apache && obj.php) {
      Da = obj.apache;
      Dp = obj.php;
      DN = rel.includes(':') ? rel.split(':')[1] : rel;
      break;
    }
  }

  // 3. RHEL: family === 'rhel' かつ product === 'apache' の最初の項目の upstreamVersions[0]
  let Ra = null;
  for (const entry of entries) {
    if (entry.family === 'rhel' && entry.product === 'apache' && entry.upstreamVersions?.length > 0) {
      Ra = entry.upstreamVersions[0];
      break;
    }
  }

  // 4. X（対応表に無い版）: Ua を . で分け、最後の数字に 1 を足すことを ubuntu apache のどの upstreamVersions にも無くなるまで繰り返す
  let Xa = null;
  if (Ua) {
    const allUbuntuApacheVersions = new Set();
    for (const entry of entries) {
      if (entry.family === 'ubuntu' && entry.product === 'apache' && Array.isArray(entry.upstreamVersions)) {
        for (const v of entry.upstreamVersions) {
          allUbuntuApacheVersions.add(v);
        }
      }
    }
    const parts = Ua.split('.');
    let lastNum = parseInt(parts[parts.length - 1], 10);
    if (Number.isNaN(lastNum)) lastNum = 999;
    let candidate = Ua;
    while (allUbuntuApacheVersions.has(candidate)) {
      lastNum += 1;
      parts[parts.length - 1] = String(lastNum);
      candidate = parts.join('.');
    }
    Xa = candidate;
  }

  // 5. Multi-candidate (v1.8.2 T01)
  // entries を順に見て、製品が apache か nginx で、同じ family・product の 2 件以上のリリースの upstreamVersions に入っている最初の版
  let Mf = null;
  let Mp = null;
  let Mv = null;
  const multiMap = new Map();
  const multiCandidatesList = [];
  for (const entry of entries) {
    if ((entry.product === 'apache' || entry.product === 'nginx') && Array.isArray(entry.upstreamVersions)) {
      for (const v of entry.upstreamVersions) {
        const k = `${entry.family}|${entry.product}|${v}`;
        if (!multiMap.has(k)) {
          multiMap.set(k, new Set());
          multiCandidatesList.push({ family: entry.family, product: entry.product, version: v, key: k });
        }
        multiMap.get(k).add(entry.release);
      }
    }
  }
  for (const item of multiCandidatesList) {
    if (multiMap.get(item.key).size >= 2) {
      Mf = item.family;
      Mp = item.product;
      Mv = item.version;
      break;
    }
  }

  return { Ua, Up, UN, Da, Dp, DN, Ra, Xa, Mf, Mp, Mv };
}

/** リクエストハンドラーを作る。options.distroMap を省略すると data/advisories/distro-map.json を読む */
export function createRequestHandler(options) {
  let distroMap = options?.distroMap;
  if (!distroMap) {
    try {
      const distroMapPath = path.resolve(__dirname, '..', 'data', 'advisories', 'distro-map.json');
      if (fs.existsSync(distroMapPath)) {
        distroMap = JSON.parse(fs.readFileSync(distroMapPath, 'utf-8'));
      }
    } catch {
      distroMap = { entries: [] };
    }
  }
  const distroVals = getDistroValues(distroMap);
  let wpThemeStyleRequestCount = 0;

  return function requestHandler(req, res) {
    const host = (req.headers && req.headers.host) || 'localhost:3000';
    const url = new URL(req.url, `http://${host}`);
    const pathname = url.pathname;

    // --- サブドメイン間 Cookie 確認ページ (v1.8.2 T04) ---
    const hostHeader = (req.headers && req.headers.host) ? String(req.headers.host) : '';
    const hostParts = hostHeader.split(':');
    const reqHostname = hostParts[0].toLowerCase();
    const reqPort = hostParts[1] || String(PORT);

    let parentDomain = null;
    if (reqHostname === 'localtest.me' || reqHostname.endsWith('.localtest.me')) {
      parentDomain = 'localtest.me';
    } else if (reqHostname === 'example.test' || reqHostname.endsWith('.example.test')) {
      parentDomain = 'example.test';
    }

    if (pathname === '/parent-cookie-issuer') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      if (parentDomain) {
        res.setHeader('Set-Cookie', [
          `_ga=GA1.1.1000000000.1700000000; Domain=${parentDomain}; Path=/; SameSite=Lax`,
        ]);
      }
      res.writeHead(200);

      const content = `
        <h1>親ドメインの Cookie 発行 (/parent-cookie-issuer)</h1>
        ${parentDomain
          ? `<p>親ドメイン（<code>Domain=${parentDomain}</code>）の <code>_ga</code> Cookie を発行しました。</p>`
          : `<p style="color:#d97706;font-weight:bold;">現在のホスト (${escapeHtml(reqHostname)}) は親ドメイン発行の対象外です。Domain 付きの Cookie は発行されません。</p>
             <p>テストを実行するには、<a href="http://issuer.localtest.me:${reqPort}/parent-cookie-issuer">http://issuer.localtest.me:${reqPort}/parent-cookie-issuer</a> から開いてください。</p>`
        }
        <div class="card">
          <h3>確認手順:</h3>
          <ol>
            <li>このページを開いて親ドメイン Cookie を取得します。</li>
            <li>続けてターゲットページ <a href="http://app.localtest.me:${reqPort}/parent-cookie-target">http://app.localtest.me:${reqPort}/parent-cookie-target</a> を開いて調査します。</li>
          </ol>
          <p>期待する結果: ターゲットページで Google Analytics が確信度 low（35%）で検出され、Markdown §14 に注記が表示されます。</p>
        </div>
        <div class="card" style="margin-top:1rem;">
          <h3>DNS リバインディング対策環境での代替手順:</h3>
          <p><code>localtest.me</code> が名前解決できない場合は、<code>/etc/hosts</code> に以下を追加してください:</p>
          <pre><code>127.0.0.1 issuer.example.test
127.0.0.1 app.example.test</code></pre>
          <p>追加後、<a href="http://issuer.example.test:${reqPort}/parent-cookie-issuer">http://issuer.example.test:${reqPort}/parent-cookie-issuer</a> から <a href="http://app.example.test:${reqPort}/parent-cookie-target">http://app.example.test:${reqPort}/parent-cookie-target</a> の順に開いて確認します。</p>
        </div>
      `;
      return res.end(createLayout('親ドメイン Cookie 発行', content));
    }

    if (pathname === '/parent-cookie-target') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.writeHead(200);

      const content = `
        <h1>親ドメイン Cookie 確認ターゲット (/parent-cookie-target)</h1>
        <p>このページ自体は <code>_ga</code> Cookie を発行せず、解析スクリプトも読み込みません。</p>
        <div class="card">
          <p>事前に <a href="http://issuer.localtest.me:${reqPort}/parent-cookie-issuer">http://issuer.localtest.me:${reqPort}/parent-cookie-issuer</a> で親ドメインの Cookie を発行した状態でこのページを調査してください。</p>
          <p>期待する結果: Google Analytics が確信度 low（35%）で検出され、根拠の注記（同一ドメインの別サイトで発行された可能性があり、このホスト単体での利用は確認できていません）が表示されます。</p>
        </div>
      `;
      return res.end(createLayout('親ドメイン Cookie 確認ターゲット', content));
    }

    // --- Permissions-Policy 確認ページ (v1.8.3 T03) ---
    if (pathname === '/permissions-policy-unquoted-origin') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Permissions-Policy', 'camera=https://a.example');
      res.writeHead(200);
      const content = `
        <h1>Permissions-Policy 引用符なしオリジン (/permissions-policy-unquoted-origin)</h1>
        <p>Permissions-Policy に引用符のないオリジン (camera=https://a.example) を指定し、SEC-PERM-04（指定全体が無視）を検証するページです。</p>
      `;
      return res.end(createLayout('Permissions-Policy 引用符なしオリジン', content));
    }

    if (pathname === '/permissions-policy-retired') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Permissions-Policy', 'document-domain=(), interest-cohort=()');
      res.writeHead(200);
      const content = `
        <h1>Permissions-Policy 廃止・一覧外機能名 (/permissions-policy-retired)</h1>
        <p>Permissions-Policy に廃止された機能名 (document-domain) と一覧にない機能名 (interest-cohort) を指定し、SEC-PERM-05 を検証するページです。</p>
      `;
      return res.end(createLayout('Permissions-Policy 廃止・一覧外機能名', content));
    }

    if (pathname === '/permissions-policy-csp-style') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Permissions-Policy', "camera=('self')");
      res.writeHead(200);
      const content = `
        <h1>Permissions-Policy CSP スタイル (/permissions-policy-csp-style)</h1>
        <p>Permissions-Policy に CSP 風の単引用符 (camera=('self')) を指定し、SEC-PERM-03 の案内を検証するページです。</p>
      `;
      return res.end(createLayout('Permissions-Policy CSP スタイル', content));
    }

    if (pathname === '/permissions-policy-quoted-self') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Permissions-Policy', 'camera=("self"), microphone=(self "https://a.example.test")');
      res.setHeader('Reporting-Endpoints', 'default="https://r.example.test/rep", bad=1');
      res.writeHead(200);
      const content = `
        <h1>Permissions-Policy 二重引用符の self (/permissions-policy-quoted-self)</h1>
        <p>Permissions-Policy に二重引用符で囲んだ "self" (camera=("self")) と有効なオリジン (microphone=(self "https://a.example.test"))、および Reporting-Endpoints (default="https://r.example.test/rep", bad=1) を指定し、SEC-PERM-04 と Reporting-Endpoints の値の解析を検証するページです。</p>
      `;
      return res.end(createLayout('Permissions-Policy 二重引用符の self', content));
    }

    if (pathname === '/permissions-policy-quoted-star') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Permissions-Policy', 'camera=("*"), geolocation=("https:"), microphone=("https://a.example:*"), usb=none');
      res.writeHead(200);
      const content = `
        <h1>Permissions-Policy 二重引用符の * と https: (/permissions-policy-quoted-star)</h1>
        <p>Permissions-Policy に二重引用符の "*" や "https:"、ポートの * ("https://a.example:*")、値全体の形が違う usb=none を指定し、SEC-PERM-02・04 を検証するページです。</p>
      `;
      return res.end(createLayout('Permissions-Policy 二重引用符の * と https:', content));
    }

    if (pathname === '/permissions-policy-ok') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=(self "https://a.example"), fullscreen=self');
      res.writeHead(200);
      const content = `
        <h1>Permissions-Policy 正常設定 (/permissions-policy-ok)</h1>
        <p>Permissions-Policy に正しい書式のみを指定し、指摘が 0 件であることを検証するページです。</p>
      `;
      return res.end(createLayout('Permissions-Policy 正常設定', content));
    }

    // --- 国内 CMS 確認ページ (v1.8.5 T02) ---
    if (
      pathname.startsWith('/html/template/') ||
      pathname.startsWith('/html/user_data/') ||
      pathname.startsWith('/mt-static/') ||
      pathname.startsWith('/themes/system/') ||
      pathname === '/acms.js'
    ) {
      const isCss = pathname.endsWith('.css');
      res.setHeader('Content-Type', isCss ? 'text/css; charset=UTF-8' : 'application/javascript; charset=UTF-8');
      res.writeHead(200);
      return res.end(isCss ? '/* domestic cms stub css */' : '/* domestic cms stub js */');
    }

    if (pathname === '/cms-eccube') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Set-Cookie', 'eccube=mock_eccube_session_01; Path=/cms-eccube; HttpOnly; SameSite=Lax');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>国内CMS EC-CUBE 検証 (/cms-eccube)</title>
  <meta name="eccube-csrf-token" content="T02-test-server-csrf-token-0123456789">
  <link rel="stylesheet" href="/html/template/default/assets/css/style.css">
</head>
<body>
  <div class="ec-layoutRole__header">
    <div class="ec-headerNaviRole">
      <div class="ec-headerNav">
        <div class="ec-headerNav__item">ログイン</div>
      </div>
    </div>
  </div>
  <main>
    <h1>国内CMS EC-CUBE 検証 (/cms-eccube)</h1>
    <p>EC-CUBE の CSRF 対策 meta 要素とセッション Cookie（Path=/cms-eccube、host-only）および補助パスを配置した確認ページです。</p>
  </main>
  <script src="/html/template/default/assets/js/function.js"></script>
</body>
</html>`);
    }

    if (pathname === '/cms-movabletype') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>国内CMS Movable Type 検証 (/cms-movabletype)</title>
  <meta name="generator" content="Movable Type Pro 8.0.2">
  <link rel="stylesheet" href="/mt-static/support/theme_static/rainier/css/screen.css">
</head>
<body>
  <main>
    <h1>国内CMS Movable Type 検証 (/cms-movabletype)</h1>
    <p>Movable Type の generator meta（版 8.0.2）と検索フォームを配置した確認ページです。</p>
    <form method="get" action="/cgi-bin/mt/mt-search.cgi">
      <input type="text" name="search" value="">
      <button type="submit">検索</button>
    </form>
  </main>
  <script src="/mt-static/mt.js"></script>
</body>
</html>`);
    }

    if (pathname === '/cms-basercms') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Set-Cookie', 'BASERCMS=mock_basercms_session_01; Path=/cms-basercms; HttpOnly; SameSite=Lax');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>国内CMS baserCMS 検証 (/cms-basercms)</title>
  <meta name="generator" content="basercms">
</head>
<body>
  <main>
    <h1>国内CMS baserCMS 検証 (/cms-basercms)</h1>
    <p>baserCMS の generator meta とセッション Cookie（Path=/cms-basercms、host-only）を配置した確認ページです。</p>
  </main>
</body>
</html>`);
    }

    if (pathname === '/cms-ablogcms') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>国内CMS a-blog cms 検証 (/cms-ablogcms)</title>
  <meta name="generator" content="a-blog cms">
  <link rel="stylesheet" href="/themes/system/css/acms.min.css">
</head>
<body>
  <main>
    <h1>国内CMS a-blog cms 検証 (/cms-ablogcms)</h1>
    <p>a-blog cms の generator meta とシステムテーマの補助パスを配置した確認ページです。</p>
  </main>
  <script src="/themes/system/js/modules.js"></script>
  <script src="/acms.js"></script>
</body>
</html>`);
    }

    // --- ホステッド EC 確認ページ (v1.8.5 T03) ---
    // 外部ホストへの通信を防ぐため、script は type="text/plain" で配置し、外部の link/img/iframe 等は置かない
    if (pathname === '/cms-shopify-own-domain') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader(
        'Set-Cookie',
        '_shopify_essential=mock_shopify_essential_01; Path=/cms-shopify-own-domain; HttpOnly; SameSite=Lax'
      );
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>Shopify 自サイト手がかり検証 (/cms-shopify-own-domain)</title>
  <link rel="stylesheet" href="/cdn/shop/t/1/assets/base.css">
</head>
<body>
  <main>
    <h1>Shopify 自サイト手がかり検証 (/cms-shopify-own-domain)</h1>
    <p>自サイトの /cdn/shop/ の script・link と host-only の Cookie（_shopify_essential、Path=/cms-shopify-own-domain）を配置した確認ページです。</p>
  </main>
  <script type="text/plain" src="/cdn/shop/t/1/assets/theme.js"></script>
</body>
</html>`);
    }

    if (pathname === '/ec-colorme') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Set-Cookie', 'colorme_session=mock_colorme_session_01; Path=/ec-colorme; HttpOnly; SameSite=Lax');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>ホステッドEC カラーミーショップ 検証 (/ec-colorme)</title>
</head>
<body>
  <main>
    <h1>ホステッドEC カラーミーショップ 検証 (/ec-colorme)</h1>
    <p>カラーミーショップの script 手がかり（type="text/plain" で外部通信なし）と host-only Cookie を配置した確認ページです。</p>
  </main>
  <script type="text/plain" src="https://example-test.shop-pro.jp/js/cart.js"></script>
</body>
</html>`);
    }

    if (pathname === '/ec-makeshop') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Set-Cookie', 'exampletest_mssvti=mock_makeshop_session_01; Path=/ec-makeshop; HttpOnly; SameSite=Lax');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>ホステッドEC MakeShop 検証 (/ec-makeshop)</title>
</head>
<body>
  <main>
    <h1>ホステッドEC MakeShop 検証 (/ec-makeshop)</h1>
    <p>MakeShop の script 手がかり（type="text/plain" で外部通信なし）と host-only Cookie を配置した確認ページです。</p>
  </main>
  <script type="text/plain" src="https://example-test.makeshop.jp/js/common.js"></script>
</body>
</html>`);
    }

    if (pathname === '/ec-futureshop') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Set-Cookie', '__fs_u_t=mock_futureshop_session_01; Path=/ec-futureshop; HttpOnly; SameSite=Lax');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>ホステッドEC futureshop 検証 (/ec-futureshop)</title>
</head>
<body>
  <main>
    <h1>ホステッドEC futureshop 検証 (/ec-futureshop)</h1>
    <p>futureshop の script 手がかり（type="text/plain" で外部通信なし）と host-only Cookie を配置した確認ページです。</p>
  </main>
  <script type="text/plain" src="https://example-test.future-shop.jp/js/fs.js"></script>
</body>
</html>`);
    }

    if (pathname === '/ec-base') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Set-Cookie', 'THEBASE_V1=mock_base_session_01; Path=/ec-base; HttpOnly; SameSite=Lax');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>ホステッドEC BASE 検証 (/ec-base)</title>
</head>
<body>
  <main>
    <h1>ホステッドEC BASE 検証 (/ec-base)</h1>
    <p>BASE の script 手がかり（type="text/plain" で外部通信なし）と host-only Cookie を配置した確認ページです。</p>
  </main>
  <script type="text/plain" src="https://example-test.thebase.in/js/shop.js"></script>
</body>
</html>`);
    }

    if (pathname === '/ec-stores') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>ホステッドEC STORES 検証 (/ec-stores)</title>
  <meta name="csrf-param" content="authenticity_token">
</head>
<body>
  <main>
    <h1>ホステッドEC STORES 検証 (/ec-stores)</h1>
    <p>STORES の script 手がかり（type="text/plain" で外部通信なし）と Rails の csrf-param meta を配置した確認ページです。</p>
  </main>
  <script type="text/plain" src="https://st-cdn.net/js/shop.js"></script>
</body>
</html>`);
    }

    if (pathname === '/ec-links-only') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>ホステッドEC 店へのリンクだけ（陰性） (/ec-links-only)</title>
</head>
<body>
  <main>
    <h1>ホステッドEC 店へのリンクだけ（陰性） (/ec-links-only)</h1>
    <p>5 つのホステッド EC サービスへの &lt;a href&gt; リンクのみを配置した陰性確認ページです。</p>
    <ul>
      <li><a href="https://shop-pro.jp/">カラーミーショップのリンク</a></li>
      <li><a href="https://example-test.makeshop.jp/">MakeShopのリンク</a></li>
      <li><a href="https://example-test.future-shop.jp/">futureshopのリンク</a></li>
      <li><a href="https://example-test.thebase.in/">BASEのリンク</a></li>
      <li><a href="https://st-cdn.net/">STORESのリンク</a></li>
    </ul>
  </main>
</body>
</html>`);
    }

    if (pathname === '/ec-lookalike') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>ホステッドEC 似たドメインだけ（陰性） (/ec-lookalike)</title>
</head>
<body>
  <main>
    <h1>ホステッドEC 似たドメインだけ（陰性） (/ec-lookalike)</h1>
    <p>5 つのホステッド EC サービスのドメイン文字列を含む別ホストの script のみを配置した陰性確認ページです。</p>
  </main>
  <script type="text/plain" src="https://notshop-pro.jp/js/cart.js"></script>
  <script type="text/plain" src="https://xmakeshop.jp/js/common.js"></script>
  <script type="text/plain" src="https://example-test.future-shop.network/js/fs.js"></script>
  <script type="text/plain" src="https://thebase.in.example.test/js/shop.js"></script>
  <script type="text/plain" src="https://st-cdn.net.example.test/js/shop.js"></script>
</body>
</html>`);
    }

    if (pathname === '/cms-hints-only') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.writeHead(200);
      return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>国内CMS 補助の手がかりだけ（陰性） (/cms-hints-only)</title>
  <link rel="stylesheet" href="/html/template/default/assets/css/style.css">
  <link rel="stylesheet" href="/html/user_data/assets/css/customize.css">
  <link rel="stylesheet" href="/mt-static/support/theme_static/rainier/css/screen.css">
  <link rel="stylesheet" href="/themes/system/css/acms.min.css">
</head>
<body>
  <div class="ec-headerNav">
    <div class="ec-headerNav__item">メニュー</div>
  </div>
  <main>
    <h1>国内CMS 補助の手がかりだけ（陰性） (/cms-hints-only)</h1>
    <p>補助的なパスと要素のみを配置し、強い手がかりを持たない陰性確認ページです。</p>
  </main>
  <script src="/html/template/default/assets/js/function.js"></script>
  <script src="/html/user_data/assets/js/customize.js"></script>
  <script src="/mt-static/mt.js"></script>
  <script src="/themes/system/js/modules.js"></script>
  <script src="/acms.js"></script>
</body>
</html>`);
    }

    // --- 新規確認ページ (v1.8.1 T07) ---
    // 1. WAF Cloudflare Challenge
    if (pathname === '/waf-cloudflare-challenge') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('cf-mitigated', 'challenge');
      res.writeHead(403);
      const content = `
        <h1>Cloudflare Challenge (/waf-cloudflare-challenge)</h1>
        <p>Cloudflare WAF / Bot 対策確認画面のテストページです。</p>
        <script src="/cdn-cgi/challenge-platform/h/b/orchestrate/chl_page/v1"></script>
      `;
      return res.end(createLayout('Cloudflare Challenge', content));
    }
    if (pathname.startsWith('/cdn-cgi/challenge-platform/')) {
      res.setHeader('Content-Type', 'application/javascript');
      res.writeHead(200);
      return res.end('/* challenge platform stub */');
    }

    // 2. WAF AWS Captcha
    if (pathname === '/waf-aws-captcha') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('x-amzn-waf-action', 'captcha');
      res.writeHead(405);
      const content = `
        <h1>AWS WAF Captcha (/waf-aws-captcha)</h1>
        <p>AWS WAF Captcha / Challenge アクションのテストページです。</p>
      `;
      return res.end(createLayout('AWS WAF Captcha', content));
    }

    // 3. 外部 CDN の SRI 検証
    if (pathname === '/sri-cdn') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.writeHead(200);
      const content = `
        <h1>外部 CDN の SRI 検証 (/sri-cdn)</h1>
        <p>外部 CDN から読み込まれるリソースの SRI 診断テストページです。</p>
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.9/dist/css/bootstrap.min.css" integrity="sha384-yEPZ7jP9S0QKiUQ0m3jjsO4ProIW7wvR9gXkI7JOGa2XVsw53Yke2bsdkBbjmmiX" crossorigin="anonymous">
        <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.9/dist/css/bootstrap-grid.min.css">
        <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.9/dist/js/bootstrap.bundle.min.js" integrity="sha384-WyOxWvTyr1QaMPfiPJSv76iReVthorl5uWlFtZPyK0IEB0hGzo9y5Bp9mYanr8Bu" crossorigin="anonymous"></script>
        <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.9/dist/js/bootstrap.min.js"></script>
      `;
      return res.end(createLayout('外部 CDN の SRI 検証', content));
    }

    // 4. ディストリ版 Ubuntu (Apache + PHP)
    if (pathname === '/distro-ubuntu-apache-php') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      if (distroVals?.Ua && distroVals?.Up) {
        res.setHeader('Server', `Apache/${distroVals.Ua} (Ubuntu)`);
        res.setHeader('X-Powered-By', `PHP/${distroVals.Up}-1ubuntu0.1`);
      }
      res.writeHead(200);
      const content = `
        <h1>ディストリ版 Ubuntu (/distro-ubuntu-apache-php)</h1>
        <p>Ubuntu パッケージ版 Apache (${escapeHtml(distroVals?.Ua ?? '')}) および PHP (${escapeHtml(distroVals?.Up ?? '')}) のバックポート考慮・バージョン推定テストページです。</p>
      `;
      return res.end(createLayout('ディストリ版 Ubuntu', content));
    }

    // 5. ディストリ版 Debian (~debNuM)
    if (pathname === '/distro-debian-deb') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      if (distroVals?.Da && distroVals?.Dp && distroVals?.DN) {
        res.setHeader('Server', `Apache/${distroVals.Da} (Debian)`);
        res.setHeader('X-Powered-By', `PHP/${distroVals.Dp}-1~deb${distroVals.DN}u1`);
      }
      res.writeHead(200);
      const content = `
        <h1>ディストリ版 Debian (/distro-debian-deb)</h1>
        <p>Debian パッケージ版 Apache (${escapeHtml(distroVals?.Da ?? '')}) および PHP (${escapeHtml(distroVals?.Dp ?? '')}) のリリース推定テストページです。</p>
      `;
      return res.end(createLayout('ディストリ版 Debian', content));
    }

    // 6. ディストリ版 RHEL 系
    if (pathname === '/distro-rhel') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      if (distroVals?.Ra) {
        res.setHeader('Server', `Apache/${distroVals.Ra} (Red Hat Enterprise Linux)`);
      }
      res.writeHead(200);
      const content = `
        <h1>ディストリ版 RHEL (/distro-rhel)</h1>
        <p>RHEL 系 OS 名を含む Server ヘッダー (${escapeHtml(distroVals?.Ra ?? '')}) のディストリ推定テストページです。</p>
      `;
      return res.end(createLayout('ディストリ版 RHEL', content));
    }

    // 7. ディストリ版 deb.sury.org (PHP)
    if (pathname === '/distro-sury') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      if (distroVals?.Ua && distroVals?.Up && distroVals?.UN) {
        res.setHeader('Server', `Apache/${distroVals.Ua} (Ubuntu)`);
        res.setHeader('X-Powered-By', `PHP/${distroVals.Up}-1+ubuntu${distroVals.UN}.1+deb.sury.org+1`);
      }
      res.writeHead(200);
      const content = `
        <h1>ディストリ版 deb.sury.org (/distro-sury)</h1>
        <p>第三者リポジトリ deb.sury.org の PHP パッケージ版 (${escapeHtml(distroVals?.Up ?? '')}) テストページです。</p>
      `;
      return res.end(createLayout('ディストリ版 deb.sury.org', content));
    }

    // 8. ディストリ版 Debian バックポート (~bpo)
    if (pathname === '/distro-debian-bpo') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      if (distroVals?.Da && distroVals?.Dp && distroVals?.DN) {
        res.setHeader('Server', `Apache/${distroVals.Da} (Debian)`);
        res.setHeader('X-Powered-By', `PHP/${distroVals.Dp}-1~bpo${distroVals.DN}+1`);
      }
      res.writeHead(200);
      const content = `
        <h1>ディストリ版 Debian バックポート (/distro-debian-bpo)</h1>
        <p>Debian 公式バックポート (~bpo) の PHP パッケージ版 (${escapeHtml(distroVals?.Dp ?? '')}) テストページです。</p>
      `;
      return res.end(createLayout('ディストリ版 Debian バックポート', content));
    }

    // 9. ディストリ版 対応表に無い版
    if (pathname === '/distro-unmapped') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      if (distroVals?.Xa) {
        res.setHeader('Server', `Apache/${distroVals.Xa} (Ubuntu)`);
      }
      res.writeHead(200);
      const content = `
        <h1>ディストリ版 対応表に無い版 (/distro-unmapped)</h1>
        <p>対応表に収録されていないバージョン (${escapeHtml(distroVals?.Xa ?? '')}) のテストページです。</p>
      `;
      return res.end(createLayout('ディストリ版 対応表に無い版', content));
    }

    // ディストリ版 候補が 2 件以上のリリース (v1.8.2 T01)
    if (pathname === '/distro-multi-candidate') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      if (distroVals?.Mf && distroVals?.Mp && distroVals?.Mv) {
        const prodName = distroVals.Mp === 'apache' ? 'Apache' : distroVals.Mp === 'nginx' ? 'nginx' : distroVals.Mp;
        const osMap = {
          ubuntu: 'Ubuntu',
          debian: 'Debian',
          rhel: 'Red Hat Enterprise Linux',
          centos: 'CentOS',
          almalinux: 'AlmaLinux',
          rocky: 'Rocky Linux',
        };
        const osName = osMap[distroVals.Mf] || distroVals.Mf;
        res.setHeader('Server', `${prodName}/${distroVals.Mv} (${osName})`);
      }
      res.writeHead(200);
      const content = `
        <h1>ディストリ版 候補が 2 件以上のリリース (/distro-multi-candidate)</h1>
        <p>同一製品・同一系統で 2 件以上のリリース候補が存在するテストページです。</p>
      `;
      return res.end(createLayout('ディストリ版 候補が 2 件以上のリリース', content));
    }

    // 10. HTTPS 専用ヘッダー (COOP / COEP 対象外検証)
    if (pathname === '/https-only-headers') {
      res.setHeader('Content-Type', 'text/html; charset=UTF-8');
      res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
      res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
      res.writeHead(200);
      const content = `
        <h1>HTTPS 専用ヘッダー (/https-only-headers)</h1>
        <p>http://localhost:3000/https-only-headers で開くと COOP・COEP は通常どおり判定され、LAN の IP（http://&lt;LAN の IP&gt;:3000/https-only-headers）で開くと対象外になります。</p>
      `;
      return res.end(createLayout('HTTPS 専用ヘッダー', content));
    }

  // 目印つきの Set-Cookie を返すページ (Canary テスト用)
  if (pathname === '/cookie-canary') {
    res.setHeader('Set-Cookie', [
      'canary_session=CANARY_VALUE_7f3a91c2; Path=/; HttpOnly; SameSite=Lax',
      'canary_plain=CANARY_PLAIN_55e1b0; Path=/',
    ]);
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><title>cookie canary</title><h1>cookie canary</h1>');
    return;
  }

  // ログイン直後のリダイレクトを模したページ(302 で Set-Cookie を返してから遷移)
  if (pathname === '/login-redirect') {
    res.statusCode = 302;
    res.setHeader('Set-Cookie', 'canary_login=CANARY_LOGIN_a91c33; Path=/; HttpOnly');
    res.setHeader('Location', '/after-login');
    res.end();
    return;
  }
  if (pathname === '/after-login') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><title>after login</title><h1>after login</h1>');
    return;
  }

  // 200 のログイン応答 (Set-Cookie を返す)
  if (pathname === '/login-200') {
    res.setHeader('Set-Cookie', 'canary_200=CANARY_LOGIN_200_ef881b; Path=/; HttpOnly');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><title>login 200</title><h1>login 200</h1>');
    return;
  }

  // Location ヘッダーにトークンを含む 302 リダイレクト
  if (pathname === '/token-redirect') {
    res.statusCode = 302;
    res.setHeader('Location', '/after-token?token=CANARY_TOKEN_99cc22');
    res.end();
    return;
  }
  if (pathname === '/after-token') {
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><title>after token</title><h1>after token</h1>');
    return;
  }

  // 3-1: /next-ssr-positive (X-Powered-By: Next.js と x-nextjs-cache: HIT -> Node.js が推論される)
  if (pathname === '/next-ssr-positive') {
    res.statusCode = 200;
    res.setHeader('X-Powered-By', 'Next.js');
    res.setHeader('x-nextjs-cache', 'HIT');
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><title>Next SSR Positive</title><h1>Next.js SSR Page</h1><script src="/_next/static/chunks/main.js"></script>');
    return;
  }

  // 3-1: /next-static-negative (SSR の指標なし -> Node.js が推論されない)
  if (pathname === '/next-static-negative') {
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end('<!doctype html><title>Next Static Negative</title><h1>Next.js Static Page</h1><script src="/_next/static/chunks/main.js"></script>');
    return;
  }


  // --- 1. /insecure-cookie (IMP-01: Cookie用途別判定テスト) ---
  if (pathname === '/insecure-cookie') {
    res.setHeader('Server', 'nginx/1.24.0');
    res.setHeader('Set-Cookie', [
      'PHPSESSID=insecure_session_token_999; Path=/; SameSite=Lax', // 認証系: Secure/HttpOnly欠落 -> High
      'auth_token=jwt_sample_without_httponly; Path=/; Secure; SameSite=Strict', // 認証系: HttpOnly欠落 -> High
      'XSRF-TOKEN=valid_csrf_token_value; Path=/; Secure; SameSite=Lax', // CSRF系: HttpOnlyなし (意図的) -> 許容/Info
      'theme_mode=dark; Path=/; SameSite=Lax', // UI設定: HttpOnly不要 -> Low/許容
      '_ga=GA1.2.12345678.1700000000; Path=/; SameSite=Lax', // トラッキング: HttpOnly不要 -> Low/許容
    ]);
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'IMP-01 Cookie用途別判定 テスト',
        `<h1>IMP-01: Cookie用途別判定テスト (/insecure-cookie)</h1>
        <p>このページでは以下のCookieを発行しています。Web InspectorでCookie診断を開き、重大度が用途別に適切に判定されるか確認してください。</p>
        <div class="card">
          <h3>発行されたCookieと期待される判定:</h3>
          <ul>
            <li><code>PHPSESSID</code>: 認証系 / Secure・HttpOnly欠落 $\\rightarrow$ <strong>High (重大)</strong></li>
            <li><code>auth_token</code>: 認証系 / HttpOnly欠落 $\\rightarrow$ <strong>High (重大)</strong></li>
            <li><code>XSRF-TOKEN</code>: CSRF系 / HttpOnly意図的欠落 $\\rightarrow$ <strong>Info (意図的・許容)</strong></li>
            <li><code>theme_mode</code>: UI設定系 $\\rightarrow$ <strong>不要な警告なし (ノイズ削減)</strong></li>
            <li><code>_ga</code>: アクセス解析系 $\\rightarrow$ <strong>不要な警告なし (ノイズ削減)</strong></li>
          </ul>
        </div>`
      )
    );
  }

  // --- 2. /loose-csp (IMP-02: CSP構文解析テスト) ---
  if (pathname === '/loose-csp') {
    res.setHeader('Server', 'Apache/2.4.52');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' * data:; style-src 'self' 'unsafe-inline';"
    );
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'IMP-02 CSP構文解析 テスト',
        `<h1>IMP-02: CSP構文解析テスト (/loose-csp)</h1>
        <p>このページでは危険なディレクティブが混在したCSPヘッダーを送信しています。</p>
        <div class="card">
          <h3>設定されているCSPヘッダー:</h3>
          <code>default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' * data:; style-src 'self' 'unsafe-inline';</code>
          <h3>期待される検出結果:</h3>
          <ul>
            <li><code>'unsafe-inline'</code> (script-src) $\\rightarrow$ <strong>High</strong> (XSSリスク)</li>
            <li><code>'unsafe-eval'</code> (script-src) $\\rightarrow$ <strong>Medium</strong> (eval動的コード生成)</li>
            <li><code>*</code> (script-src ワイルドカード) $\\rightarrow$ <strong>High</strong> (外部任意ドメイン許容)</li>
            <li><code>data:</code> (script-src) $\\rightarrow$ <strong>High</strong> (dataスキームインジェクション)</li>
            <li><code>object-src</code> 未指定 $\\rightarrow$ <strong>Medium</strong> (プラグイン未制限)</li>
            <li><code>frame-ancestors</code> 未指定 $\\rightarrow$ <strong>Medium</strong> (クリックジャッキングリスク)</li>
          </ul>
        </div>`
      )
    );
  }

  // --- 3. /legacy-lib (IMP-03: 古いライブラリ & EOL/CVE照合テスト) ---
  if (pathname === '/legacy-lib') {
    res.setHeader('Server', 'Apache/2.2.34 (Unix)'); // Apache 2.2系 (EOL)
    res.setHeader('X-Powered-By', 'PHP/7.4.33'); // PHP 7.4系 (EOL & CVE)
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);

    const legacyHtml = `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <meta name="generator" content="WordPress 5.2.4">
  <title>IMP-03 レガシーライブラリ & EOL照合テスト</title>
  <!-- jQuery 2.2.4 モック -->
  <script>
    window.jQuery = function() {};
    window.jQuery.fn = { jquery: "2.2.4" };
    window.$ = window.jQuery;
  </script>
</head>
<body style="font-family: sans-serif; padding: 2rem; background: #f8fafc;">
  <div style="max-width: 800px; margin: 0 auto; background: white; padding: 2rem; border-radius: 8px;">
    <nav style="margin-bottom: 1.5rem;"><a href="/" style="color: #2563eb;">← テストトップへ戻る</a></nav>
    <h1 style="color: #b91c1c;">IMP-03: レガシーライブラリ照合 (/legacy-lib)</h1>
    <p>このページはサポート終了（EOL）および既知脆弱性を持つ古い技術をシミュレートしています。</p>
    <div style="background: #fef2f2; border: 1px solid #fecaca; padding: 1rem; border-radius: 6px;">
      <h3>検出対象と期待される診断:</h3>
      <ul>
        <li><strong>jQuery 2.2.4:</strong> EOL (2016-06) / CVE-2015-9251, CVE-2020-11022 (Potentially Affected)</li>
        <li><strong>WordPress 5.2.4:</strong> EOL (2024-01) / CVE-2022-21661, CVE-2023-32243 等</li>
        <li><strong>PHP 7.4.33:</strong> EOL (2022-11-28) / CVE-2022-31628</li>
        <li><strong>Apache 2.2.34:</strong> EOL (2017-12-31)</li>
      </ul>
    </div>
  </div>
</body>
</html>`;
    return res.end(legacyHtml);
  }

  // --- 4. /edge-cases (エッジケース・誤判定防止検証テスト) ---
  if (pathname === '/edge-cases') {
    // 1. Apache-Coyote (Tomcat) のレスポンスヘッダー (Apacheと誤認されないこと)
    res.setHeader('Server', 'Apache-Coyote/1.1');
    // 2. AWS Application Load Balancer Cookie
    res.setHeader('Set-Cookie', [
      'AWSALB=mock_alb_session_cookie_xyz789; Path=/; Expires=Wed, 21 Oct 2026 07:28:00 GMT',
      'AWSALBCORS=mock_alb_cors_cookie_xyz789; Path=/; SameSite=None; Secure',
    ]);
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);

    const edgeHtml = createLayout(
      'エッジケース・誤判定防止検証テスト',
      `<h1>エッジケース・誤判定防止検証テスト (/edge-cases)</h1>
      <p>このページでは、レビュアー指摘に基づき以下のエッジケース・特殊シグナルをシミュレートしています。実ブラウザでWeb Inspectorのポップアップを開き、判定結果を確認してください。</p>
      
      <div class="card">
        <h3>1. Vue 3 (scoped CSS 接頭辞属性)</h3>
        <p>以下の要素には <code>data-v-7ba5bd90</code> が付与されています（XPath属性走査で検出）：</p>
        <div data-v-7ba5bd90 style="padding: 0.5rem; background: #e0f2fe; border-radius: 4px; font-weight: bold;">
          Vue 3 Scoped Component Sample
        </div>
      </div>

      <div class="card">
        <h3>2. Google Tag Manager (noscript内iframe)</h3>
        <p>JavaScript有効環境でもnoscript内のtextContent走査によって検出されること：</p>
        <noscript>
          <iframe src="https://www.googletagmanager.com/ns.html?id=GTM-TEST9999" height="0" width="0" style="display:none;visibility:hidden"></iframe>
        </noscript>
        <code>&lt;noscript&gt;&lt;iframe src="https://www.googletagmanager.com/ns.html?id=GTM-TEST9999"&gt;&lt;/iframe&gt;&lt;/noscript&gt;</code>
      </div>

      <div class="card">
        <h3>3. AngularJS (ng-app属性)</h3>
        <p>固有属性セレクタによるAngularJSの検出（loading-spinner等の部分一致誤検知の解消）：</p>
        <div ng-app="sampleApp" ng-controller="SampleController" style="padding: 0.5rem; background: #fef3c7; border-radius: 4px; font-weight: bold;">
          AngularJS Application Component
        </div>
      </div>

      <div class="card">
        <h3>4. HTTPヘッダー・Cookie</h3>
        <ul>
          <li><code>Server: Apache-Coyote/1.1</code> $\\rightarrow$ <strong>Apacheと誤検知されないこと (未検出)</strong></li>
          <li><code>Set-Cookie: AWSALB=...</code> $\\rightarrow$ <strong>AWS Application Load Balancerが検出されること</strong></li>
        </ul>
      </div>`
    );
    return res.end(edgeHtml);
  }

  // --- 5. /rails-session (Rails Cookie単独でLaravelが誤検出されないことの検証) ---
  if (pathname === '/rails-session') {
    res.setHeader('Set-Cookie', [
      '_myapp_session=rails_mock_session_token_12345; Path=/; HttpOnly; SameSite=Lax',
    ]);
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);

    const railsHtml = createLayout(
      'Rails Session 単独テスト',
      `<h1>Rails Session 単独テスト (/rails-session)</h1>
      <p>このページでは、Railsの <code>Set-Cookie: _myapp_session=...</code> のみが発行されています。</p>
      <div class="card">
        <h3>期待される動作:</h3>
        <p><strong>Laravel は検出されないこと（未検出 / 0%）</strong></p>
        <p>先頭アンダースコア（<code>_myapp_session</code>）の除外ルールおよび単独低確信度Cookieの抑制により、Laravelと誤認されないことを確認してください。</p>
      </div>`
    );
    return res.end(railsHtml);
  }

  // --- 6. /react18-app (React 18 実機最小アプリ) ---
  if (pathname === '/react18-app') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);

    const reactHtml = `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>React 18 実機最小アプリ</title>
  <script src="https://unpkg.com/react@18.2.0/umd/react.production.min.js"></script>
  <script src="https://unpkg.com/react-dom@18.2.0/umd/react-dom.production.min.js"></script>
</head>
<body style="font-family: sans-serif; padding: 2rem;">
  <h1>React 18 実機最小アプリ (/react18-app)</h1>
  <div id="root"></div>
  <div style="margin-top: 1.5rem; padding: 1rem; background: #f0fdf4; border: 1px solid #86efac; border-radius: 6px;">
    <strong>期待される動作:</strong>
    <ul>
      <li>React が検出され、バージョンが <code>18.2.0</code> と表示されること</li>
      <li>検出方式が <strong>直接検出 (direct)</strong> となること</li>
      <li>ランタイム状態が <strong>稼働確認済 (confirmed)</strong>（ルート要素の <code>__reactContainer$</code> 探査成功）となること</li>
    </ul>
  </div>
  <script>
    const e = React.createElement;
    function App() {
      return e('div', null, [
        e('h2', { key: '1' }, 'Hello from React 18 Root!'),
        e('p', { key: '2' }, 'ReactDOM.createRoot により #root 要素に __reactContainer$ が付与されています。')
      ]);
    }
    const root = ReactDOM.createRoot(document.getElementById('root'));
    root.render(e(App));
  </script>
</body>
</html>`;
    return res.end(reactHtml);
  }

  // --- 7. /vue3-app (Vue 3 実機最小アプリ) ---
  if (pathname === '/vue3-app') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);

    const vueHtml = `<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>Vue 3 実機最小アプリ</title>
  <script src="https://cdn.jsdelivr.net/npm/vue@3.3.4/dist/vue.global.prod.js"></script>
</head>
<body style="font-family: sans-serif; padding: 2rem;">
  <h1>Vue 3 実機最小アプリ (/vue3-app)</h1>
  <div id="app">
    <h2>{{ title }}</h2>
    <p>{{ description }}</p>
  </div>
  <div style="margin-top: 1.5rem; padding: 1rem; background: #f0fdf4; border: 1px solid #86efac; border-radius: 6px;">
    <strong>期待される動作:</strong>
    <ul>
      <li>Vue.js が検出され、バージョンが <code>3.3.4</code> と表示されること</li>
      <li>検出方式が <strong>直接検出 (direct)</strong> となること</li>
      <li>ランタイム状態が <strong>稼働確認済 (confirmed)</strong>（ルート要素の <code>__vue_app__</code> 探査成功）となること</li>
    </ul>
  </div>
  <script>
    const { createApp } = Vue;
    createApp({
      data() {
        return {
          title: 'Hello from Vue 3 App!',
          description: 'Vue.createApp により #app 要素に __vue_app__ プロパティが付与されています。'
        };
      }
    }).mount('#app');
  </script>
</body>
</html>`;
    return res.end(vueHtml);
  }

  // --- 8. /clear-cookies (全テストCookieの消去) ---
  if (pathname === '/clear-cookies') {
    const clearHostHeader = (req.headers && req.headers.host) ? String(req.headers.host) : '';
    const clearHostOnly = clearHostHeader.split(':')[0].toLowerCase();
    let clearParentDomain = null;
    if (clearHostOnly === 'localtest.me' || clearHostOnly.endsWith('.localtest.me')) {
      clearParentDomain = 'localtest.me';
    } else if (clearHostOnly === 'example.test' || clearHostOnly.endsWith('.example.test')) {
      clearParentDomain = 'example.test';
    }

    const expiredCookies = [
      'AWSALB=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'AWSALBCORS=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0; SameSite=None; Secure',
      'PHPSESSID=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'auth_token=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'XSRF-TOKEN=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'theme_mode=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      '_ga=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      '_myapp_session=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'laravel_session=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'ASP.NET_SessionId=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      '__RequestVerificationToken=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'ai_user=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'ai_session=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      'ApplicationGatewayAffinity=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      '__utma=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
      '__utmz=deleted; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0',
    ];
    if (clearParentDomain) {
      expiredCookies.push(
        `_ga=deleted; Domain=${clearParentDomain}; Path=/; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Max-Age=0`
      );
    }
    res.setHeader('Set-Cookie', expiredCookies);
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'Cookie消去完了',
        `<h1>Cookie消去完了 (/clear-cookies)</h1>
        <p>テストサーバーが発行したすべてのCookie（AWSALB, PHPSESSID, _ga, _myapp_session等）に期限切れ（Max-Age=0）を設定しました。</p>
        <div class="card" style="background:#f0fdf4; border:1px solid #86efac;">
          <p>クリーンな状態で各エンドポイントの個別検証を実施できます。</p>
          <a href="/rails-session" style="color:#16a34a; font-weight:bold;">→ /rails-session (クリーン状態でRails単独確認)</a><br>
          <a href="/apache-positive" style="color:#2563eb; font-weight:bold;">→ /apache-positive (Apache肯定確認)</a><br>
          <a href="/laravel-positive" style="color:#2563eb; font-weight:bold;">→ /laravel-positive (Laravel肯定確認)</a>
        </div>`
      )
    );
  }

  // --- 9. /apache-positive (Apache肯定コントロール) ---
  if (pathname === '/apache-positive') {
    res.setHeader('Server', 'Apache/2.4.58 (Ubuntu)');
    res.setHeader('X-Powered-By', 'PHP/8.2.14');
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'Apache 肯定コントロールテスト',
        `<h1>Apache 肯定コントロールテスト (/apache-positive)</h1>
        <p>このページでは正規のApacheレスポンスヘッダーを送信しています。</p>
        <div class="card">
          <h3>レスポンスヘッダー:</h3>
          <ul>
            <li><code>Server: Apache/2.4.58 (Ubuntu)</code></li>
            <li><code>X-Powered-By: PHP/8.2.14</code></li>
          </ul>
          <h3>期待される検出結果:</h3>
          <ul>
            <li><strong>Apache</strong>: バージョン <code>2.4.58</code>、確信度 <strong>95% (High)</strong>、直接検出</li>
            <li><strong>PHP</strong>: バージョン <code>8.2.14</code>、確信度 <strong>95% (High)</strong>、直接検出</li>
          </ul>
        </div>`
      )
    );
  }

  // --- 10. /laravel-positive (Laravel肯定コントロール) ---
  if (pathname === '/laravel-positive') {
    res.setHeader('Set-Cookie', [
      'XSRF-TOKEN=sample_laravel_csrf_token_value; Path=/; SameSite=Lax',
      'laravel_session=sample_laravel_session_encrypted_value; Path=/; HttpOnly; SameSite=Lax',
    ]);
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'Laravel 肯定コントロールテスト',
        `<h1>Laravel 肯定コントロールテスト (/laravel-positive)</h1>
        <p>このページでは正規のLaravelセッションCookieおよびCSRFトークンを発行しています。</p>
        <div class="card">
          <h3>発行Cookie:</h3>
          <ul>
            <li><code>XSRF-TOKEN</code>: CSRFトークン</li>
            <li><code>laravel_session</code>: LaravelセッションCookie (HttpOnly)</li>
          </ul>
          <h3>期待される検出結果:</h3>
          <ul>
            <li><strong>Laravel</strong>: 検出方式 <strong>直接検出 (direct)</strong>、確信度 <strong>85% (High)</strong></li>
            <li><strong>PHP</strong>: 連動推論 (inferred) または関連技術として検出</li>
          </ul>
        </div>`
      )
    );
  }

  // --- 11. /angularjs-advisory (AngularJS EOL & 修正版なし脆弱性検証) ---
  if (pathname === '/angularjs-advisory') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'AngularJS EOL & 脆弱性検証',
        `<h1>AngularJS EOL & 脆弱性検証 (/angularjs-advisory)</h1>
        <p>このページでは AngularJS 1.8.2（最終系・修正版なしバージョン）をCDNから読み込み、固有属性 <code>ng-app</code> を設定しています。</p>
        <div ng-app="advisoryApp" style="padding:1rem; background:#fef3c7; border-radius:6px; margin: 1rem 0;">
          <strong>AngularJS 1.8.2 アプリケーション領域</strong>
        </div>
        <div class="card">
          <h3>期待される検出結果:</h3>
          <ul>
            <li><strong>AngularJS</strong>: バージョン <code>1.8.2</code>、稼働確認済 (confirmed)</li>
            <li><strong>サポート状況 (EOL)</strong>: <code>EOL (2022-01-01)</code></li>
            <li><strong>既知脆弱性 (CVE-2022-25869)</strong>: 「修正版なし」の明記（修正バージョンへの更新または緩和策の適用を検討してください）</li>
          </ul>
        </div>
        <script src="https://ajax.googleapis.com/ajax/libs/angularjs/1.8.2/angular.min.js"></script>`
      )
    );
  }

  // --- 12. /negative-angular (loading-spinner等によるAngularJS誤検知防止検証) ---
  if (pathname === '/negative-angular') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'AngularJS 誤検知防止検証',
        `<h1>AngularJS 誤検知防止検証 (/negative-angular)</h1>
        <p>このページでは "loading-spinner" や "ng-loading" などの類似クラス名・属性を使用していますが、AngularJSの正規のディレクティブは存在しません。</p>
        <div class="loading-spinner ng-loading-indicator" data-test="spinner" style="padding:1rem; background:#f1f5f9; border-radius:6px; margin: 1rem 0;">
          一般的なスピナー要素（AngularJSではない）
        </div>
        <div class="card">
          <h3>期待される検出結果:</h3>
          <ul>
            <li><strong>AngularJS</strong>: 未検出（0件）であること</li>
          </ul>
        </div>`
      )
    );
  }

  // --- 13. /bootstrap-only (Bootstrap 5 のみ・Tailwind CSS 誤検知防止検証: SPEC-09) ---
  if (pathname === '/bootstrap-only') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'Bootstrap 5 誤検知防止検証',
        `<h1>Bootstrap 5 誤検知防止検証 (/bootstrap-only)</h1>
        <p>このページでは Bootstrap 5 のユーティリティクラス（d-flex justify-content-between align-items-center等）のみを使用し、Tailwind CSS は使用していません。</p>
        <div class="d-flex justify-content-between align-items-center p-3 mb-2 bg-light text-dark" style="border: 1px solid #dee2e6; border-radius: 4px;">
          <span>Bootstrap 5 ユーティリティ要素</span>
          <button type="button" class="btn btn-primary">Primary Button</button>
        </div>
        <div class="card">
          <h3>期待される検出結果:</h3>
          <ul>
            <li><strong>Tailwind CSS</strong>: 未検出（0件）であること</li>
          </ul>
        </div>`
      )
    );
  }

  // --- 13b. /bootstrap6-only (Bootstrap 6 のページで Tailwind CSS 未検出検証: v1.7.1 T09 / N5) ---
  if (pathname === '/docs/6.0/dist/css/bootstrap.min.css') {
    res.setHeader('Content-Type', 'text/css; charset=UTF-8');
    res.writeHead(200);
    return res.end('/*! Bootstrap v6.0.0-alpha.1 */ .d-none { display: none; }');
  }
  if (pathname === '/docs/6.0/assets/bootstrap.bundle.CuYdWjy9.js') {
    res.setHeader('Content-Type', 'application/javascript; charset=UTF-8');
    res.writeHead(200);
    return res.end('/* Bootstrap 6 bundle */');
  }
  if (pathname === '/bootstrap6-only') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(`<!DOCTYPE html>
<html lang="en" data-bs-theme="light">
<head>
  <meta charset="UTF-8">
  <title>Bootstrap 6 誤検知防止検証 (/bootstrap6-only)</title>
  <link rel="stylesheet" href="/docs/6.0/dist/css/bootstrap.min.css">
</head>
<body>
  <header class="navbar lg:navbar-expand bd-navbar">
    <nav class="2xl:container flex-wrap lg:flex-nowrap justify-content-start">
      <div class="d-flex align-items-center gap-2 lg:gap-1">
        <span class="lg:d-none">Menu</span>
        <ul class="nav navbar-nav flex-row d-none lg:d-flex">
          <li class="nav-item"><a class="nav-link px-2" href="/docs/6.0/">Docs</a></li>
        </ul>
      </div>
    </nav>
  </header>
  <main class="xl:container">
    <div class="lg:col-10 mx-auto d-flex flex-column md:flex-row gap-4">
      <h1>Bootstrap 6 Responsive Prefix Test</h1>
    </div>
  </main>
  <script type="module" src="/docs/6.0/assets/bootstrap.bundle.CuYdWjy9.js"></script>
</body>
</html>`);
  }

  // --- 14. /distro-apache (Linuxディストリビューション版バックポート考慮検証: SPEC-02) ---
  if (pathname === '/distro-apache') {
    res.setHeader('Server', 'Apache/2.4.41 (Ubuntu)');
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'Linuxディストリビューション版 Apache 検証',
        `<h1>Linuxディストリビューション版 Apache 検証 (/distro-apache)</h1>
        <p>このページでは <code>Server: Apache/2.4.41 (Ubuntu)</code> レスポンスヘッダーを返却します。</p>
        <div class="card">
          <h3>期待される検出結果:</h3>
          <ul>
            <li><strong>Apache</strong>: 検出方式 direct、バージョン <code>2.4.41</code></li>
            <li><strong>脆弱性照合 (advisoryMatchStatus)</strong>: <code>Needs Review</code>（ディストリビューション版 Ubuntu のためバックポートを考慮）</li>
          </ul>
        </div>`
      )
    );
  }

  // --- 15. /jquery-multi (同一ライブラリの複数バージョン検証: SPEC-10 / T08) ---
  if (pathname === '/js/jquery-1.12.4.min.js') {
    res.setHeader('Content-Type', 'application/javascript; charset=UTF-8');
    res.writeHead(200);
    return res.end('/* jQuery v1.12.4 */ window.__jq1 = "1.12.4";');
  }
  if (pathname === '/js/jquery-3.7.1.min.js') {
    res.setHeader('Content-Type', 'application/javascript; charset=UTF-8');
    res.writeHead(200);
    return res.end('/* jQuery v3.7.1 */ window.jQuery = function() {}; window.jQuery.fn = { jquery: "3.7.1" }; window.$ = window.jQuery;');
  }
  if (pathname === '/jquery-multi') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        '複数バージョン jQuery 検証',
        `<h1>複数バージョン jQuery 検証 (/jquery-multi)</h1>
        <p>このページでは <code>jquery-1.12.4.min.js</code> と <code>jquery-3.7.1.min.js</code> の 2 つのバージョンを同時に読み込んでいます。</p>
        <div class="card">
          <h3>期待される検出結果:</h3>
          <ul>
            <li><strong>jQuery</strong>: <code>instances</code> に <code>1.12.4</code> と <code>3.7.1</code> の 2 件が昇順で保持されること</li>
            <li><strong>代表バージョン (version)</strong>: 古い方の <code>1.12.4</code> が設定されること</li>
            <li><strong>脆弱性照合</strong>: <code>1.12.4</code> インスタンスに対して <code>CVE-2020-11022</code> 等が検出されること</li>
          </ul>
        </div>
        <script src="/js/jquery-1.12.4.min.js"></script>
        <script src="/js/jquery-3.7.1.min.js"></script>`
      )
    );
  }

  // --- 16. /csp-frame-ancestors (v1.7.1 T03: frame-ancestors だけの CSP) ---
  if (pathname === '/csp-frame-ancestors') {
    res.setHeader('Server', 'nginx/1.24.0');
    res.setHeader('Content-Security-Policy', "frame-ancestors 'self'");
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'CSP frame-ancestors 単独検証',
        `<h1>CSP frame-ancestors 単独検証 (/csp-frame-ancestors)</h1>
        <p>このページでは <code>Content-Security-Policy: frame-ancestors 'self'</code> のみを送信し、<code>X-Frame-Options</code> は未設定です。</p>
        <div class="card">
          <h3>期待される診断結果:</h3>
          <ul>
            <li><strong>X-Frame-Options</strong>: <code>PASS</code>（観測値に <code>CSP frame-ancestors により保護</code>）</li>
            <li><strong>CSP (Content-Security-Policy)</strong>: <code>WARN</code>（<code>script-src</code> 等が未指定）</li>
          </ul>
        </div>`
      )
    );
  }

  // --- 17. /app-insights-cookies (v1.7.1 T03: Application Insights の Cookie と CSRF トークン) ---
  if (pathname === '/app-insights-cookies') {
    res.setHeader('Server', 'Microsoft-IIS/10.0');
    res.setHeader('X-AspNet-Version', '4.0.30319');
    res.setHeader('X-Frame-Options', 'SAMEORIGIN');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Set-Cookie', [
      'ASP.NET_SessionId=mock_aspnet_session_01; Path=/; HttpOnly; SameSite=Lax',
      '__RequestVerificationToken=mock_csrf_token_01; Path=/; SameSite=Lax',
      'ai_user=mock_ai_user_01; Path=/; SameSite=Lax',
      'ai_session=mock_ai_session_01; Path=/; SameSite=Lax',
      'ApplicationGatewayAffinity=mock_agw_affinity_01; Path=/; HttpOnly; SameSite=Lax',
    ]);
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(
      createLayout(
        'Application Insights Cookie & CSRF 検証',
        `<h1>Application Insights Cookie &amp; CSRF 検証 (/app-insights-cookies)</h1>
        <p>このページでは Application Insights の計測 Cookie (<code>ai_user</code>, <code>ai_session</code>) や CSRF トークン (<code>__RequestVerificationToken</code>)、<code>ApplicationGatewayAffinity</code> を発行しています。</p>
        <script src="https://js.monitor.azure.com/scripts/b/ai.2.min.js"></script>`
      )
    );
  }

  // --- 18. /relative-urls-only (v1.7.1 T03: 相対 URL だけのページ & 非通信 link/form) ---
  if (pathname === '/assets/js/jquery-3.7.1.min.js') {
    res.setHeader('Content-Type', 'application/javascript; charset=UTF-8');
    res.writeHead(200);
    return res.end('/* jQuery v3.7.1 */ window.jQuery = function() {}; window.jQuery.fn = { jquery: "3.7.1" }; window.$ = window.jQuery;');
  }
  if (pathname === '/assets/css/bootstrap-5.3.3.min.css') {
    res.setHeader('Content-Type', 'text/css; charset=UTF-8');
    res.writeHead(200);
    return res.end('/*! Bootstrap v5.3.3 */ .relative-container { display: block; }');
  }
  if (pathname === '/relative-urls-only') {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader(
      'Content-Security-Policy',
      "default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    );
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>相対 URL のみのリソース読み込み検証</title>
  <link rel="icon" href="data:,">
  <link rel="stylesheet" href="/assets/css/bootstrap-5.3.3.min.css">
  <link rel="alternate" hreflang="en" href="https://en.relative.example.test/">
  <link rel="alternate" hreflang="fr" href="https://fr.relative.example.test/">
  <link rel="canonical" href="https://canonical.relative.example.test/">
</head>
<body>
  <div class="relative-container">
    <h1>相対 URL のみのリソース読み込み検証 (/relative-urls-only)</h1>
    <p>スクリプトとスタイルシートを相対パスのみで読み込み、別ホストの alternate リンクと form[action] を含みます。</p>
    <form action="https://form.relative.example.test/submit" method="post">
      <button type="submit">送信</button>
    </form>
  </div>
  <script src="/assets/js/jquery-3.7.1.min.js"></script>
</body>
</html>`);
  }

  // --- 19. /wordpress-legacy-ga (v1.7.1 T03: WordPress と旧 ga.js) ---
  if (pathname === '/wp-includes/js/wp-embed.min.js') {
    res.setHeader('Content-Type', 'application/javascript; charset=UTF-8');
    res.writeHead(200);
    return res.end('/* wp-embed 6.4.3 */');
  }
  if (pathname === '/wp-includes/css/dist/block-library/style.min.css') {
    res.setHeader('Content-Type', 'text/css; charset=UTF-8');
    res.writeHead(200);
    return res.end('/* wp-block-library 6.4.3 */');
  }
  if (pathname === '/wp-content/plugins/contact-form-7/includes/js/index.js') {
    res.setHeader('Content-Type', 'application/javascript; charset=UTF-8');
    res.writeHead(200);
    return res.end('/* contact-form-7 5.8.7 */');
  }
  if (pathname === '/wp-content/themes/twentytwentyfour/style.css') {
    res.setHeader('Content-Type', 'text/css; charset=UTF-8');
    res.writeHead(200);
    return res.end('/* Theme Name: Twenty Twenty-Four */');
  }
  if (pathname === '/wordpress-legacy-ga') {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Set-Cookie', [
      '__utma=1.123456789.1700000000.1700000000.1700000000.1; Path=/; SameSite=Lax',
      '__utmz=1.1700000000.1.1.utmcsr=(direct)|utmccn=(direct)|utmcmd=(none); Path=/; SameSite=Lax',
    ]);
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>WordPress &amp; 旧 Google Analytics (ga.js) 検証</title>
  <link rel="https://api.w.org/" href="/wp-json/">
  <link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.3">
  <link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.0">
</head>
<body>
  <div class="wp-site-blocks">
    <h1>WordPress &amp; 旧 Google Analytics (ga.js) 検証 (/wordpress-legacy-ga)</h1>
    <p>WordPress コア・プラグイン・テーマの URL と旧 ga.js スクリプトを含みます。</p>
  </div>
  <script src="/wp-includes/js/wp-embed.min.js?ver=6.4.3"></script>
  <script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8.7"></script>
  <script src="https://ssl.google-analytics.com/ga.js"></script>
</body>
</html>`);
  }

  // --- /js-libraries・/js-libraries-unknown (v1.8.7 T03: JS ライブラリの版の取得と陰性) ---
  if (pathname === '/js-libraries') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    const content = `
      <h1>JS ライブラリの版の取得 (/js-libraries)</h1>
      <p>変数はこのページの inline script で定義しています。外部の script は type="text/plain" なので読み込まれません。</p>
      <script>
        window.next = { version: '15.1.8' };
        window.axios = function axios() {};
        window.axios.VERSION = '1.6.0';
        window.tinymce = { majorVersion: '5', minorVersion: '10.0' };
        window.CKEDITOR = { version: '4.16.0 (Standard)' };
        window.DataTable = function DataTable() {};
        window.DataTable.version = '1.13.6';
        window.Chart = function Chart() {};
        window.Chart.version = '4.4.1';
        window.jQuery = function jQuery() {};
        window.jQuery.fn = { jquery: '3.7.1' };
        window.jQuery.ui = { version: '1.12.1' };
        window.jQuery.migrateVersion = '3.4.1';
        window.Handlebars = { VERSION: '4.7.7' };
        window.DOMPurify = function DOMPurify() {};
        window.DOMPurify.version = '2.0.17';
        window._ = function underscore() {};
        window._.VERSION = '1.12.0';
      </script>
      <script type="text/plain" src="/js/jquery-ui.min.js"></script>
      <script type="text/plain" src="https://cdn.jsdelivr.net/npm/jquery-validation@1.19.3/dist/jquery.validate.min.js"></script>
      <script type="text/plain" src="https://cdn.jsdelivr.net/npm/select2@4.0.13/dist/js/select2.min.js"></script>
      <script type="text/plain" src="https://cdn.jsdelivr.net/npm/swiper@6.8.4/swiper-bundle.min.js"></script>
      <div id="cke_editor1" class="cke_1 cke cke_reset cke_chrome cke_editor_editor1 cke_ltr">CKEditor 4 の外枠（見本）</div>
      <div class="ck ck-reset ck-editor ck-rounded-corners" role="application">CKEditor 5 の外枠（見本）</div>
    `;
    return res.end(createLayout('JS ライブラリの版の取得', content));
  }

  if (pathname === '/js-libraries-unknown') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    const content = `
      <h1>JS ライブラリの版不明 (/js-libraries-unknown)</h1>
      <p>版の分からない形の URL だけを置いています（変数は定義しません）。script は type="text/plain" なので読み込まれません。</p>
      <script type="text/plain" src="/_next/static/chunks/main-0123abcd4567ef89.js"></script>
      <script type="text/plain" src="/js/axios.min.js"></script>
      <script type="text/plain" src="/js/tinymce/tinymce.min.js"></script>
      <script type="text/plain" src="/vendor/ckeditor/ckeditor.js"></script>
      <script type="text/plain" src="/js/jquery.dataTables.min.js"></script>
      <script type="text/plain" src="/js/chart.umd.min.js"></script>
      <script type="text/plain" src="/js/jquery-ui.min.js"></script>
      <script type="text/plain" src="/js/jquery-migrate.min.js"></script>
      <script type="text/plain" src="/js/jquery.validate.min.js"></script>
      <script type="text/plain" src="/js/handlebars.min.js"></script>
      <script type="text/plain" src="/js/purify.min.js"></script>
      <script type="text/plain" src="/js/underscore-min.js"></script>
      <script type="text/plain" src="/theme/js/select2.min.js?ver=6.8.1"></script>
      <script type="text/plain" src="https://cdn.jsdelivr.net/npm/swiper@11/swiper-bundle.min.js"></script>
    `;
    return res.end(createLayout('JS ライブラリの版不明', content));
  }

  // --- /wp-plugins (v1.8.6 T01: WordPress プラグイン・テーマの版の推定) ---
  if (pathname === '/wp-plugins') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>WordPress プラグインの版の推定 (/wp-plugins)</title>
  <meta name="generator" content="WordPress 7.1.5">
  <link rel="stylesheet" href="/wp-content/plugins/wpi-hash-build/build/b.css?ver=24.3.1">
  <link rel="stylesheet" href="/wp-content/plugins/wpi-many-candidates/colorbox/colorbox.css?ver=7.1.5">
  <link rel="stylesheet" href="/wp-content/plugins/wpi-many-candidates/a.css?ver=1.0.0">
  <link rel="stylesheet" href="/wp-content/themes/wpi-theme/style.css?ver=3.2.0">
</head>
<body>
  <main>
    <h1>WordPress プラグインの版の推定 (/wp-plugins)</h1>
    <p>WordPress 本体 7.1.5 とプラグイン・テーマの <code>?ver=</code> からの版推定を確認するページです（外部通信なし）。</p>
    <h2>期待する結果</h2>
    <ul>
      <li><code>wpi-hash-build</code>: 推定 <code>24.3.1</code>（ハッシュ <code>6cd6345c25ad7329ab4f</code> は除外）</li>
      <li><code>wpi-bundled-lib</code>: 推定 <code>2.3.1</code>（<code>lib/</code> 配下の <code>11.0.5</code> は除外）</li>
      <li><code>wpi-vendor-lib</code>: 推定 <code>1.133.1</code>（<code>vendor/</code> 配下の <code>14.0.6</code> は除外）</li>
      <li><code>wpi-timestamp</code>: 版不明（UNIX 時刻 <code>1797402700</code> は除外）</li>
      <li><code>wpi-build-number</code>: 版不明（ビルド番号 <code>894</code> は除外）</li>
      <li><code>wpi-many-candidates</code>: 版不明・候補 <code>1.0.0</code>・<code>1.3.9</code>・<code>4.0.1</code>（本体の版 <code>7.1.5</code> は除外）</li>
      <li><code>wpi-v-prefix</code>: 推定 <code>v1.2</code></li>
      <li><code>wpi-no-ver</code>: 版不明</li>
      <li>テーマ <code>wpi-theme</code>: 推定 <code>3.2.0</code></li>
      <li><code>contact-form-7</code>: 推定 <code>5.3.1</code>（要確認）</li>
      <li><code>elementor</code>: 版不明（版不明のため照合できません）</li>
    </ul>
  </main>
  <script src="/wp-includes/js/wp-embed.min.js?ver=7.1.5"></script>
  <script src="/wp-content/plugins/wpi-hash-build/build/a.js?ver=6cd6345c25ad7329ab4f"></script>
  <script src="/wp-content/plugins/wpi-bundled-lib/lib/swiper.min.js?ver=11.0.5"></script>
  <script src="/wp-content/plugins/wpi-bundled-lib/js/foo.js?ver=2.3.1"></script>
  <script src="/wp-content/plugins/wpi-vendor-lib/vendor/x/swiper.js?ver=14.0.6"></script>
  <script src="/wp-content/plugins/wpi-vendor-lib/build/s.js?ver=1.133.1"></script>
  <script src="/wp-content/plugins/wpi-timestamp/app.js?ver=1797402700"></script>
  <script src="/wp-content/plugins/wpi-build-number/lazysizes.min.js?ver=894"></script>
  <script src="/wp-content/plugins/wpi-many-candidates/b.js?ver=1.3.9"></script>
  <script src="/wp-content/plugins/wpi-many-candidates/c.js?ver=4.0.1"></script>
  <script src="/wp-content/plugins/wpi-v-prefix/popup.js?ver=v1.2"></script>
  <script src="/wp-content/plugins/wpi-no-ver/x.js"></script>
  <script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.3.1"></script>
  <script src="/wp-content/plugins/elementor/assets/js/frontend.min.js?ver=1703232000"></script>
</body>
</html>`);
  }
  // --- /wp-themes, /wp-themes-nostore (WordPress 親子テーマの style.css 読み取り検証) ---
  if (pathname === '/__wp-themes/style-requests') {
    res.setHeader('Content-Type', 'application/json; charset=UTF-8');
    res.setHeader('Cache-Control', 'no-store');
    res.writeHead(200);
    return res.end(JSON.stringify({ count: wpThemeStyleRequestCount }));
  }

  if (pathname === '/wp-themes' || pathname === '/wp-themes-nostore') {
    const isNoStore = pathname === '/wp-themes-nostore';
    const querySuffix = isNoStore ? '?ver=1.2.0&nostore=1' : '?ver=1.2.0';
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);
    return res.end(`<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <title>WordPress 親子テーマ (${pathname})</title>
  <meta name="generator" content="WordPress 6.8.1">
  <link rel="stylesheet" href="/wp-content/themes/astra/style.css${querySuffix}">
  <link rel="stylesheet" href="/wp-content/themes/wpi-child-theme/style.css${querySuffix}">
</head>
<body class="home wp-theme-astra wp-child-theme-wpi-child-theme">
  <main>
    <h1>WordPress 親子テーマ (${pathname})</h1>
    <p>親テーマ astra と子テーマ wpi-child-theme の検証ページです。</p>
  </main>
  <script src="/wp-includes/js/wp-embed.min.js?ver=6.8.1"></script>
</body>
</html>`);
  }

  if (
    pathname === '/wp-content/themes/astra/style.css' ||
    pathname === '/wp-content/themes/wpi-child-theme/style.css'
  ) {
    wpThemeStyleRequestCount += 1;
    const isNoStore = url.searchParams.get('nostore') === '1';
    const isChild = pathname === '/wp-content/themes/wpi-child-theme/style.css';
    res.setHeader('Content-Type', 'text/css; charset=UTF-8');
    if (isNoStore) {
      res.setHeader('Cache-Control', 'no-store');
    } else {
      res.setHeader('Cache-Control', 'public, max-age=3600');
      if (isChild) {
        res.setHeader('Vary', 'Accept');
      }
    }
    res.writeHead(200);
    if (isChild) {
      return res.end(`/*
Theme Name: WPI Child Theme
Template: astra
Version: 1.2.0
*/
body { color: #333; }
`);
    }
    return res.end(`/*
Theme Name: Astra
Description: WPI-THEME-STYLE-BODY-MARKER
Version: 4.0.0
*/
body { margin: 0; }
`);
  }

  if (pathname.startsWith('/wp-content/') || pathname.startsWith('/wp-includes/')) {
    const isCss = pathname.endsWith('.css');
    res.setHeader('Content-Type', isCss ? 'text/css; charset=UTF-8' : 'text/javascript; charset=UTF-8');
    res.writeHead(200);
    return res.end('');
  }

  // --- 20. /snapshots/<site> (v1.7.1 T06: 取得済みスナップショットのローカル配信) ---
  if (pathname.startsWith('/snapshots/')) {
    const rawSite = decodeURIComponent(pathname.slice('/snapshots/'.length)).replace(/\/+$/, '');
    if (!rawSite || !/^[a-zA-Z0-9._-]+$/.test(rawSite) || rawSite.includes('..')) {
      res.writeHead(400, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end('Invalid snapshot site name');
    }
    const jsonPath = path.join(SNAPSHOTS_DIR, `${rawSite}.json`);
    const htmlPath = path.join(SNAPSHOTS_DIR, `${rawSite}.html`);
    if (!fs.existsSync(jsonPath)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      return res.end(`Snapshot not found: ${rawSite}`);
    }
    const snap = JSON.parse(fs.readFileSync(jsonPath, 'utf-8'));
    const html =
      typeof snap.html === 'string' && snap.html.length > 0
        ? snap.html
        : fs.existsSync(htmlPath)
          ? fs.readFileSync(htmlPath, 'utf-8')
          : '';
    const skipHeaders = new Set([
      'content-encoding',
      'content-length',
      'transfer-encoding',
      'connection',
    ]);
    if (snap.responseHeaders && typeof snap.responseHeaders === 'object') {
      for (const [k, v] of Object.entries(snap.responseHeaders)) {
        if (skipHeaders.has(k.toLowerCase())) continue;
        if (Array.isArray(v) && v.length > 0) {
          res.setHeader(k, v.length === 1 ? v[0] : v);
        }
      }
    }
    if (!res.getHeader('content-type')) {
      res.setHeader('Content-Type', 'text/html; charset=utf-8');
    }
    res.writeHead(typeof snap.statusCode === 'number' ? snap.statusCode : 200);
    return res.end(html);
  }

  // --- 19. /spa-settle (SPA の遅延遷移・描画検証: T05) ---
  if (pathname === '/spa-settle') {
    res.setHeader('Content-Type', 'text/html; charset=UTF-8');
    res.writeHead(200);

    const spaHtml = `
      <h1>SPA Settle 検証 (/spa-settle)</h1>
      <p>遅延してハッシュ遷移（#/）および技術印の描画を行う SPA 検証ページです。</p>
      <div class="card">
        <p id="status">初期状態: ハッシュなし、技術印なし</p>
        <div id="app"></div>
      </div>
      <script>
        setTimeout(() => {
          location.hash = '#/';
          const status = document.getElementById('status');
          if (status) status.textContent = '300ms 経過: #/ に遷移しました';
        }, 300);

        setTimeout(() => {
          window.jQuery = function() {};
          window.jQuery.fn = {
            jquery: "3.6.0",
            modal: { Constructor: { VERSION: "4.3.1" } }
          };
          window.$ = window.jQuery;
          const link = document.createElement('link');
          link.rel = 'stylesheet';
          link.href = '/lib/bootstrap-4.3.1/css/bootstrap.min.css';
          document.head.appendChild(link);

          const app = document.getElementById('app');
          if (app) {
            app.innerHTML = '<div style="margin-top: 1rem; color: #166534; font-weight: bold;">900ms 経過: jQuery 3.6.0 と Bootstrap 4.3.1 を描画しました</div>';
          }
          const status = document.getElementById('status');
          if (status) status.textContent = '900ms 経過: 技術印描画完了';
        }, 900);
      </script>
    `;
    return res.end(createLayout('SPA Settle 検証', spaHtml));
  }

  // --- 8. デフォルト (v1.1 テストページ) ---
  res.setHeader('Server', 'Apache/2.4.58 (Unix)');
  res.setHeader('X-Powered-By', 'PHP/8.2.14');
  res.setHeader('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'");
  res.setHeader('Set-Cookie', [
    'PHPSESSID=mock_session_token_12345; Path=/; SameSite=Lax',
    'auth_token=sample_jwt_token; Path=/; Secure; HttpOnly; SameSite=Strict',
  ]);
  res.setHeader('Content-Type', 'text/html; charset=UTF-8');
  res.writeHead(200);

  const defaultContent = `
    <h1>Web Inspector テスト検証ハブ</h1>
    <p>Web Inspectorの各改善機能（IMP-01 〜 IMP-03）を検証するためのテストエンドポイントです。</p>
    <div class="card">
      <h3>テスト用エンドポイント一覧:</h3>
      <ul>
        <li><a href="/insecure-cookie"><strong>/insecure-cookie</strong></a>: Cookie用途別判定（認証、CSRF、解析、設定）の誤検知削減確認 (IMP-01)</li>
        <li><a href="/loose-csp"><strong>/loose-csp</strong></a>: CSPディレクティブ構文解析（unsafe-inline, unsafe-eval, ワイルドカード, object-src）確認 (IMP-02)</li>
        <li><a href="/legacy-lib"><strong>/legacy-lib</strong></a>: 古いjQuery 2.2.4, WordPress 5.2, PHP 7.4のオフラインEOL・CVE突合確認 (IMP-03)</li>
        <li><a href="/edge-cases"><strong>/edge-cases</strong></a>: レビュー指摘のエッジケース検証（Vue3 scoped CSS, GTM noscript, AngularJS, Apache-Coyote, AWSALB）</li>
      </ul>
    </div>
    <script>
      window.jQuery = function() {};
      window.jQuery.fn = {
        jquery: "3.6.0",
        modal: { Constructor: { VERSION: "4.3.1" } }
      };
      window.$ = window.jQuery;
    </script>
    <link rel="stylesheet" href="/lib/bootstrap-4.3.1/css/bootstrap.min.css">
  `;

  res.end(createLayout('Web Inspector テスト検証ハブ', defaultContent));
  };
}

const isMain = (() => {
  try {
    return Boolean(process.argv[1]) && fs.realpathSync(process.argv[1]) === fs.realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
})();

if (isMain) {
  http.createServer(createRequestHandler()).listen(PORT, () => {
    for (const line of getStartupLines(PORT)) {
      console.log(line);
    }
  });
}
