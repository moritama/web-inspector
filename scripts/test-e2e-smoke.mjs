/**
 * Web Technology & Security Inspector
 * Playwright 実拡張機能 包括的スモークE2Eテスト (scripts/test-e2e-smoke.mjs)
 * 
 * 実際のdist/ビルド拡張機能をChromiumに読み込み、以下を自動検証します：
 * 1. 肯定コントロール: React 18, Apache 2.4.58, PHP 8.2.14, Laravel (Cookie), Linuxディストリ版Apache (Needs Review)
 * 2. 否定コントロール: Apache-Coyote (Apache未検出), Rails Cookie (Laravel未検出), loading-spinner (AngularJS未検出), Bootstrap 5 (Tailwind未検出)
 * 3. エッジケース: Vue 3 (data-v- scoped CSS), GTM (noscript iframe), AWS ALB (Cookie)
 * 4. AngularJS EOL & 脆弱性診断: EOL表示、CVE-2022-25869 「修正版なし・移行推奨」文言の厳格なassert
 * 5. エクスポート保存 & 調査履歴操作: Markdown / CSV / JSON ダウンロード実動、履歴表示・削除・CSP違反0件
 * 6. 一般外部サイト: GitHub.com 調査 (soft fail)
 */

import path from 'node:path';
import fs from 'node:fs';
import os from 'node:os';
import http from 'node:http';
import { spawn } from 'node:child_process';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { chromium } from 'playwright';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const DIST_PATH = path.join(ROOT_DIR, 'dist');
const TEST_SERVER_PORT = 3000;
const TEST_SERVER_URL = `http://localhost:${TEST_SERVER_PORT}/`;
const TEST_SERVER_SCRIPT = path.join(ROOT_DIR, 'test-server', 'server.mjs');

/**
 * 指定 URL (既定は http://localhost:3000/) が HTTP 応答を返すか確認する
 *
 * @param {string} [url=TEST_SERVER_URL] - 確認先 URL
 * @param {number} [timeoutMs=1000] - タイムアウトミリ秒
 * @returns {Promise<boolean>} 応答があれば true
 */
export function checkServerResponding(url = TEST_SERVER_URL, timeoutMs = 1000) {
  return new Promise((resolve) => {
    const req = http.get(url, { timeout: timeoutMs }, (res) => {
      res.resume();
      resolve(res.statusCode !== undefined && res.statusCode >= 200 && res.statusCode < 500);
    });
    req.on('error', () => resolve(false));
    req.on('timeout', () => {
      req.destroy();
      resolve(false);
    });
  });
}

/**
 * テスト用サーバーが未起動であれば子プロセスで起動し、ポート 3000 の応答を待つ。
 * すでに起動中であれば既存のサーバーをそのまま利用する。
 *
 * @param {object} [options] - 起動オプション
 * @param {string} [options.url=TEST_SERVER_URL] - 応答確認 URL
 * @param {string} [options.scriptPath=TEST_SERVER_SCRIPT] - サーバースクリプトのパス
 * @param {number} [options.timeoutMs=15000] - 起動待機タイムアウトミリ秒
 * @param {number} [options.pollIntervalMs=150] - ポーリング間隔ミリ秒
 * @returns {Promise<{ child: import('node:child_process').ChildProcess | null, reused: boolean, url: string, onExitCleanup?: () => void }>}
 */
export async function ensureTestServer({
  url = TEST_SERVER_URL,
  scriptPath = TEST_SERVER_SCRIPT,
  timeoutMs = 15000,
  pollIntervalMs = 150,
} = {}) {
  if (await checkServerResponding(url)) {
    console.log(`[e2e-smoke] 既存のテスト用サーバー (${url}) が起動中のためそのまま使用します。`);
    return { child: null, reused: true, url };
  }

  console.log(`[e2e-smoke] テスト用サーバーを子プロセスで起動します (${scriptPath})...`);
  const child = spawn(process.execPath, [scriptPath], {
    cwd: ROOT_DIR,
    stdio: ['ignore', 'pipe', 'pipe'],
  });

  let stderrBuf = '';
  child.stdout?.on('data', () => {
    // バッファ詰まりを防ぐため読み捨てる
  });
  child.stderr?.on('data', (chunk) => {
    stderrBuf += String(chunk);
  });

  const onExitCleanup = () => {
    if (child.exitCode === null && !child.killed) {
      try {
        child.kill('SIGTERM');
      } catch {}
    }
  };
  process.once('exit', onExitCleanup);

  const startedAt = Date.now();
  while (Date.now() - startedAt < timeoutMs) {
    if (child.exitCode !== null) {
      process.removeListener('exit', onExitCleanup);
      throw new Error(`テスト用サーバーが応答待機中に終了しました (code=${child.exitCode}): ${stderrBuf.trim()}`);
    }
    if (await checkServerResponding(url)) {
      console.log(`[e2e-smoke] テスト用サーバーの応答を確認しました (${url})。`);
      return { child, reused: false, url, onExitCleanup };
    }
    await new Promise((r) => setTimeout(r, pollIntervalMs));
  }

  await stopTestServer({ child, reused: false, url, onExitCleanup });
  throw new Error(`テスト用サーバーの起動がタイムアウトしました (${timeoutMs}ms): ${stderrBuf.trim()}`);
}

/**
 * 子プロセスで起動したテスト用サーバーを停止し、ポートが閉じるまで待機する。
 * 既存サーバーを再利用した場合 (reused: true) は何もしない。
 *
 * @param {{ child?: import('node:child_process').ChildProcess | null, reused?: boolean, url?: string, onExitCleanup?: () => void } | null | undefined} serverHandle
 */
export async function stopTestServer(serverHandle) {
  if (!serverHandle || !serverHandle.child) return;
  const { child, url = TEST_SERVER_URL, onExitCleanup } = serverHandle;
  if (onExitCleanup) {
    process.removeListener('exit', onExitCleanup);
  }

  if (child.exitCode === null && !child.killed) {
    await new Promise((resolve) => {
      const timer = setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {}
        resolve();
      }, 3000);
      child.once('exit', () => {
        clearTimeout(timer);
        resolve();
      });
      try {
        child.kill('SIGTERM');
      } catch {
        clearTimeout(timer);
        resolve();
      }
    });
  }

  // ポートが完全に解放されるまで待機
  const startedAt = Date.now();
  while (Date.now() - startedAt < 3000) {
    if (!(await checkServerResponding(url, 300))) {
      break;
    }
    await new Promise((r) => setTimeout(r, 50));
  }
  console.log('[e2e-smoke] 子プロセスのテスト用サーバーを停止しました。');
}

export async function runSmokeTest() {
  console.log('[e2e-smoke] 拡張機能 包括的スモークE2Eテストを開始します...');

  if (!fs.existsSync(DIST_PATH)) {
    throw new Error('dist/ ディレクトリが見つかりません。先に npm run build を実行してください。');
  }

  const userDataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'chrome-smoke-'));

  let serverHandle = null;
  let context;
  try {
    serverHandle = await ensureTestServer();
    context = await chromium.launchPersistentContext(userDataDir, {
      headless: false,
      acceptDownloads: true,
      args: [
        `--disable-extensions-except=${DIST_PATH}`,
        `--load-extension=${DIST_PATH}`,
      ],
    });

    console.log('[e2e-smoke] Chromiumを起動し、dist/ 拡張機能をロードしました。');

    // T11 (IMPL-08): 拡張機能の初期化前に既に開かれていた初期タブでのページ読み込み
    const preOpenedPage = context.pages()[0] || (await context.newPage());
    await preOpenedPage.goto('http://localhost:3000/react18-app', { waitUntil: 'networkidle' });

    // 1. Service Worker の起動待機
    let serviceWorker = context.serviceWorkers()[0];
    if (!serviceWorker) {
      serviceWorker = await context.waitForEvent('serviceworker', { timeout: 10000 });
    }
    console.log('[e2e-smoke] Service Workerが正常に起動しました:', serviceWorker.url());

    const extensionId = serviceWorker.url().split('/')[2];
    console.log('[e2e-smoke] 拡張機能ID:', extensionId);

    // T11 (IMPL-08): 初期タブ（既に開かれていたページ）に対してオンデマンド注入で調査が成功することを検証
    await preOpenedPage.waitForTimeout(500);
    const preOpenedReport = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      if (tabs.length === 0) throw new Error('初期タブが見つかりません');
      return await globalThis.runInspection(tabs[0].id);
    });
    const preOpenedReact = preOpenedReport?.technologies?.find((t) => t.technology === 'React');
    if (!preOpenedReact || preOpenedReact.version !== '18.2.0') {
      throw new Error(`初期タブ (/react18-app) のオンデマンド注入調査に失敗しました (実際: ${JSON.stringify(preOpenedReact)})`);
    }
    console.log('  ✓ 初期タブ（読み込み前から開いていたページ）のオンデマンド注入調査が成功');

    // 新規タブ（拡張機能読み込み後に開いたページ）を作成し、初期タブを閉じる
    const page = await context.newPage();
    await preOpenedPage.close();

    // 補助関数: 指定URLに遷移してService WorkerのrunInspectionを実行
    async function inspectUrl(url) {
      await page.goto(url, { waitUntil: 'networkidle' });
      await page.waitForTimeout(800);
      return await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
        if (tabs.length === 0) throw new Error('localhost タブが見つかりません');
        return await globalThis.runInspection(tabs[0].id);
      });
    }

    // 補助関数: 現在のページを再読み込みせずそのまま再調査を実行 (T11: 二重注入防止・evidence重複なし検証用)
    async function inspectCurrentTabAgain() {
      return await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
        if (tabs.length === 0) throw new Error('localhost タブが見つかりません');
        return await globalThis.runInspection(tabs[0].id);
      });
    }

    // -------------------------------------------------------------
    // 検証 1: 肯定コントロール (/react18-app)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [1/6] 肯定コントロール: /react18-app を検証中...');
    // v1.8.2 T02: ページのコンソールエラーを集め、重複宣言エラーが発生しないことを監視
    const pageErrors = [];
    const onPageError = (err) => pageErrors.push(String(err));
    const onConsole = (msg) => {
      if (msg.type() === 'error') pageErrors.push(msg.text());
    };
    page.on('pageerror', onPageError);
    page.on('console', onConsole);

    const reactReport = await inspectUrl('http://localhost:3000/react18-app');
    if (!reactReport || !reactReport.technologies || reactReport.technologies.length === 0) {
      throw new Error('/react18-app: 技術が0件しか検出されませんでした (全滅バグ再発の疑い)。');
    }
    const reactTech = reactReport.technologies.find((t) => t.technology === 'React');
    if (!reactTech || reactTech.version !== '18.2.0' || reactTech.runtimeStatus !== 'confirmed') {
      throw new Error(`/react18-app: React 18.2.0 (confirmed) が検出されませんでした (実際: ${JSON.stringify(reactTech)})`);
    }
    console.log(`  ✓ React 18.2.0 (confirmed) を正常検出`);

    // T11 (IMPL-08) & T02 (v1.8.2 H6): 同じページを2回調査しても evidence が重複せず、二重注入・SyntaxError が起きないこと
    const reactReport2 = await inspectCurrentTabAgain();
    const reactTech2 = reactReport2.technologies.find((t) => t.technology === 'React');
    if (!reactTech2 || reactTech2.evidence.length !== reactTech.evidence.length) {
      throw new Error(
        `/react18-app: 同じページを2回調査した際に React の evidence 件数が変化しました (1回目: ${reactTech.evidence.length}, 2回目: ${reactTech2?.evidence?.length})`
      );
    }
    console.log(`  ✓ 同一ページの2回連続調査で evidence が重複しないことを確認 (${reactTech2.evidence.length}件)`);

    // T02 (v1.8.2 / H6): 2回目の調査結果の確認（二重注入・already been declared の不在確認）
    const report2Str = JSON.stringify(reactReport2);
    if (/注入に失敗/.test(report2Str) || /already been declared/.test(report2Str)) {
      throw new Error(`/react18-app: 2回目の調査結果に二重注入または構文エラーが含まれています: ${report2Str}`);
    }
    if (reactReport.coverage?.domSignals?.reason !== reactReport2.coverage?.domSignals?.reason) {
      throw new Error(`/react18-app: 2回目の調査で DOM 収集理由が変化しました (二重注入の疑い)`);
    }

    // T02 手順3: isolated world の addListener をラップして呼び出し回数を数え、3 回目の調査を実行
    await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      if (tabs.length === 0) throw new Error('localhost タブが見つかりません');
      const tabId = tabs[0].id;
      await chrome.scripting.executeScript({
        target: { tabId },
        func: () => {
          globalThis.__e2eAddListenerCalls = 0;
          const originalAddListener = chrome.runtime.onMessage.addListener.bind(chrome.runtime.onMessage);
          chrome.runtime.onMessage.addListener = (...args) => {
            globalThis.__e2eAddListenerCalls = (globalThis.__e2eAddListenerCalls || 0) + 1;
            return originalAddListener(...args);
          };
        },
      });
    });

    const reactReport3 = await inspectCurrentTabAgain();
    const report3Str = JSON.stringify(reactReport3);
    if (/注入に失敗/.test(report3Str) || /already been declared/.test(report3Str)) {
      throw new Error(`/react18-app: 3回目の調査結果に二重注入または構文エラー (already been declared) が含まれています: ${report3Str}`);
    }

    const check3 = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      const tabId = tabs[0].id;
      const [res] = await chrome.scripting.executeScript({
        target: { tabId },
        func: () => ({
          addListenerCalls: globalThis.__e2eAddListenerCalls,
          injectedGuard: globalThis.__WEB_INSPECTOR_CONTENT_SCRIPT_INJECTED__,
        }),
      });
      return res.result;
    });

    if (check3.addListenerCalls !== 0) {
      throw new Error(`/react18-app: 3回目の調査で addListener が重複登録されました (呼び出し回数: ${check3.addListenerCalls}) 二重注入の印でスキップされていません`);
    }
    if (check3.injectedGuard !== true) {
      throw new Error(`/react18-app: 二重注入防止の印 (__WEB_INSPECTOR_CONTENT_SCRIPT_INJECTED__) が true でありません`);
    }

    // T02 手順4: 2回目が SyntaxError で止まらず本当に実行されていることを確認するため、印を消してから再度注入しリスナー登録が +1 されることを確認
    const addListenerCalls4 = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      const tabId = tabs[0].id;
      await chrome.scripting.executeScript({
        target: { tabId },
        func: () => {
          delete globalThis.__WEB_INSPECTOR_CONTENT_SCRIPT_INJECTED__;
        },
      });
      await chrome.scripting.executeScript({
        target: { tabId },
        files: ['content/content-script.js'],
      });
      const [res] = await chrome.scripting.executeScript({
        target: { tabId },
        func: () => globalThis.__e2eAddListenerCalls,
      });
      return res.result;
    });

    if (addListenerCalls4 !== 1) {
      throw new Error(`/react18-app: 印削除後の content-script 再注入で addListener が実行されませんでした (calls: ${addListenerCalls4}) 二重注入テスト失敗`);
    }

    for (const err of pageErrors) {
      if (/already been declared/.test(err)) {
        throw new Error(`/react18-app: ページのコンソールに already been declared エラーが記録されています: ${err}`);
      }
    }
    page.off('pageerror', onPageError);
    page.off('console', onConsole);
    await page.reload({ waitUntil: 'networkidle' });
    console.log(`  ✓ 同一ページの2回以上の調査（二重注入）で already been declared エラーなくリスナーが重複しないことを確認`);

    // -------------------------------------------------------------
    // 検証 2: 肯定コントロール (/apache-positive, /laravel-positive)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [2/6] 肯定コントロール: /apache-positive & /laravel-positive を検証中...');
    const apacheReport = await inspectUrl('http://localhost:3000/apache-positive');
    const apacheTech = apacheReport.technologies.find((t) => t.technology === 'Apache');
    const phpTech = apacheReport.technologies.find((t) => t.technology === 'PHP');
    if (!apacheTech || apacheTech.version !== '2.4.58') {
      throw new Error(`/apache-positive: Apache 2.4.58 が未検出です (実際: ${JSON.stringify(apacheTech)})`);
    }
    if (!phpTech || phpTech.version !== '8.2.14') {
      throw new Error(`/apache-positive: PHP 8.2.14 が未検出です (実際: ${JSON.stringify(phpTech)})`);
    }
    console.log(`  ✓ Apache 2.4.58 (ヘッダー直接) & PHP 8.2.14 を正常検出`);

    // A2: クエリつき・フラグメントつきURLでの検出 (/apache-positive?x=1#frag)
    const apacheQueryReport = await inspectUrl('http://localhost:3000/apache-positive?x=1#frag');
    const apacheQueryTech = apacheQueryReport.technologies.find((t) => t.technology === 'Apache');
    if (!apacheQueryTech || apacheQueryTech.version !== '2.4.58') {
      throw new Error(`/apache-positive?x=1#frag: クエリ・フラグメント付きURLで Apache 2.4.58 が未検出です (実際: ${JSON.stringify(apacheQueryTech)})`);
    }
    console.log(`  ✓ Apache 2.4.58 (クエリつきURL /apache-positive?x=1#frag) を正常検出`);

    const laravelReport = await inspectUrl('http://localhost:3000/laravel-positive');
    const laravelTech = laravelReport.technologies.find((t) => t.technology === 'Laravel');
    if (!laravelTech || laravelTech.confidence < 80) {
      throw new Error(`/laravel-positive: Laravel が未検出または確信度不足です (実際: ${JSON.stringify(laravelTech)})`);
    }
    // T11 (IMPL-12): Cookie と document.cookie の両方から来ても同名 Cookie の根拠が重複しないこと、および2回調査でも重複しないこと
    const laravelSessionEvidences = laravelTech.evidence.filter(
      (e) => e.type === 'cookie-name' && e.name === 'laravel_session'
    );
    if (laravelSessionEvidences.length !== 1) {
      throw new Error(
        `/laravel-positive: laravel_session の根拠件数が 1 件ではありません (実際: ${laravelSessionEvidences.length})`
      );
    }
    const laravelReport2 = await inspectCurrentTabAgain();
    const laravelTech2 = laravelReport2.technologies.find((t) => t.technology === 'Laravel');
    if (!laravelTech2 || laravelTech2.evidence.length !== laravelTech.evidence.length) {
      throw new Error(
        `/laravel-positive: 2回目の調査で Laravel の根拠件数が変化しました (1回目: ${laravelTech.evidence.length}, 2回目: ${laravelTech2?.evidence?.length})`
      );
    }
    console.log(`  ✓ Laravel (Cookie直接, 確信度=${laravelTech.confidence}%, 根拠重複なし) を正常検出`);

    // 3-1 実機E2E: /next-ssr-positive (X-Powered-By: Next.js + x-nextjs-cache: HIT -> Node.js推論)
    console.log('[e2e-smoke] [3-1] Next.js SSR連動推論 (/next-ssr-positive & /next-static-negative) を検証中...');
    await page.goto('http://localhost:3000/clear-cookies', { waitUntil: 'networkidle' });
    const nextSsrReport = await inspectUrl('http://localhost:3000/next-ssr-positive');
    const ssrNextTech = nextSsrReport.technologies.find((t) => t.technology === 'Next.js');
    const ssrNodeTech = nextSsrReport.technologies.find((t) => t.technology === 'Node.js');
    if (!ssrNextTech) {
      throw new Error(`/next-ssr-positive: Next.js が未検出です (実際: ${JSON.stringify(nextSsrReport.technologies)})`);
    }
    if (!ssrNodeTech || ssrNodeTech.detectionMethod !== 'inferred') {
      throw new Error(`/next-ssr-positive: x-nextjs-cache 経由の Node.js 推論に失敗しました (実際: ${JSON.stringify(ssrNodeTech)})`);
    }
    console.log(`  ✓ Next.js SSR (ヘッダー x-nextjs-cache 経由) で Node.js が正常に連動推論されました`);

    // 3-1 実機E2E: /next-static-negative (Next.js検出あり + SSR指標なし -> Node.js推論なし)
    const nextStaticReport = await inspectUrl('http://localhost:3000/next-static-negative');
    const staticNextTech = nextStaticReport.technologies.find((t) => t.technology === 'Next.js');
    if (!staticNextTech) {
      throw new Error(`/next-static-negative: Next.js 本体が未検出です (実際: ${JSON.stringify(nextStaticReport.technologies)})`);
    }
    const staticNodeTech = nextStaticReport.technologies.find((t) => t.technology === 'Node.js');
    if (staticNodeTech) {
      throw new Error(`/next-static-negative: SSR指標がないにもかかわらず Node.js が誤推論されました (実際: ${JSON.stringify(staticNodeTech)})`);
    }
    console.log(`  ✓ Next.js 静的配信 (Next.js検出あり・SSR指標なし) で Node.js が正しく除外されていることを確認`);

    // 2-2 実機E2E: /distro-apache (Server: Apache/2.4.41 (Ubuntu) -> Needs Review / バックポート考慮: SPEC-02)
    console.log('[e2e-smoke] [2-2] ディストリ版バックポート考慮: /distro-apache を検証中...');
    const distroApacheReport = await inspectUrl('http://localhost:3000/distro-apache');
    const distroApacheTech = distroApacheReport.technologies.find((t) => t.technology === 'Apache');
    if (!distroApacheTech || distroApacheTech.version !== '2.4.41') {
      throw new Error(`/distro-apache: Apache 2.4.41 が未検出です (実際: ${JSON.stringify(distroApacheTech)})`);
    }
    if (distroApacheTech.advisoryMatchStatus !== 'Needs Review') {
      throw new Error(`/distro-apache: Apache の advisoryMatchStatus が 'Needs Review' ではありません (実際: ${distroApacheTech.advisoryMatchStatus})`);
    }
    console.log(`  ✓ Apache 2.4.41 (Server: Apache/2.4.41 (Ubuntu)) が Needs Review (distroHint: ${distroApacheTech.distroHint}) として正常判定されました`);

    // 2-3 実機E2E: /jquery-multi (同一ライブラリの複数バージョン照合: SPEC-10 / T08)
    console.log('[e2e-smoke] [2-3] 複数バージョン照合: /jquery-multi を検証中...');
    const jqMultiReport = await inspectUrl('http://localhost:3000/jquery-multi');
    const jqMultiTech = jqMultiReport.technologies.find((t) => t.technology === 'jQuery');
    if (!jqMultiTech || !Array.isArray(jqMultiTech.instances) || jqMultiTech.instances.length < 2) {
      throw new Error(`/jquery-multi: jQuery の 2 インスタンスが検出されませんでした (実際: ${JSON.stringify(jqMultiTech)})`);
    }
    const instVersions = jqMultiTech.instances.map((i) => i.version);
    if (!instVersions.includes('1.12.4') || !instVersions.includes('3.7.1')) {
      throw new Error(`/jquery-multi: jQuery インスタンスに 1.12.4 と 3.7.1 が含まれていません (実際: ${JSON.stringify(instVersions)})`);
    }
    if (jqMultiTech.version !== '1.12.4') {
      throw new Error(`/jquery-multi: 代表バージョン (version) が古い方の '1.12.4' になっていません (実際: ${jqMultiTech.version})`);
    }
    const inst1124 = jqMultiTech.instances.find((i) => i.version === '1.12.4');
    if (!inst1124 || !Array.isArray(inst1124.advisories) || !inst1124.advisories.some((a) => a.id === 'CVE-2020-11022')) {
      throw new Error(`/jquery-multi: 1.12.4 インスタンスで CVE-2020-11022 が検出されませんでした (実際: ${JSON.stringify(inst1124)})`);
    }
    console.log(`  ✓ jQuery 複数バージョン (${instVersions.join(' / ')}) 検出 & 1.12.4 の CVE-2020-11022 照合を確認`);

    // -------------------------------------------------------------
    // 検証 3: 否定コントロール & エッジケース (/edge-cases, /rails-session, /negative-angular)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [3/6] 否定コントロール & エッジケースを検証中...');
    
    // Cookieをクリアしてクリーンな状態で検証
    await page.goto('http://localhost:3000/clear-cookies', { waitUntil: 'networkidle' });

    const edgeReport = await inspectUrl('http://localhost:3000/edge-cases');
    
    // 否定: Apache-Coyote/1.1 で Apache が誤検出されないこと
    const falseApache = edgeReport.technologies.find((t) => t.technology === 'Apache');
    if (falseApache) {
      throw new Error(`/edge-cases: Apache-Coyote/1.1 から Apache が誤検出されました (検出: ${JSON.stringify(falseApache)})`);
    }
    console.log(`  ✓ 否定: Apache-Coyote から Apache が除外されていることを確認`);

    // エッジケース: Vue 3 (data-v- scoped CSS)
    const vueTech = edgeReport.technologies.find((t) => t.technology === 'Vue.js');
    if (!vueTech) {
      throw new Error(`/edge-cases: Vue.js (data-v- scoped CSS) が未検出です`);
    }
    console.log(`  ✓ エッジケース: Vue.js (data-v- scoped CSS) を正常検出`);

    // エッジケース: GTM (noscript iframe)
    const gtmTech = edgeReport.technologies.find((t) => t.technology === 'Google Tag Manager');
    if (!gtmTech) {
      throw new Error(`/edge-cases: Google Tag Manager (noscript iframe) が未検出です`);
    }
    console.log(`  ✓ エッジケース: GTM (noscript iframe) を正常検出`);

    // エッジケース: AWS ALB (Cookie)
    const albTech = edgeReport.technologies.find((t) => t.technology === 'AWS Application Load Balancer');
    if (!albTech) {
      throw new Error(`/edge-cases: AWS Application Load Balancer (AWSALB Cookie) が未検出です`);
    }
    console.log(`  ✓ エッジケース: AWS ALB (Cookie) を正常検出`);

    // 否定: Rails Cookie 単独 (_myapp_session) で Laravel が誤検出されないこと
    await page.goto('http://localhost:3000/clear-cookies', { waitUntil: 'networkidle' });
    const railsReport = await inspectUrl('http://localhost:3000/rails-session');
    const falseLaravel = railsReport.technologies.find((t) => t.technology === 'Laravel');
    if (falseLaravel) {
      throw new Error(`/rails-session: _myapp_session 単独から Laravel が誤検出されました (検出: ${JSON.stringify(falseLaravel)})`);
    }
    console.log(`  ✓ 否定: _myapp_session 単独から Laravel が除外されていることを確認`);

    // 否定: loading-spinner 等で AngularJS が誤検出されないこと
    const negAngularReport = await inspectUrl('http://localhost:3000/negative-angular');
    const falseAngular = negAngularReport.technologies.find((t) => t.technology === 'AngularJS');
    if (falseAngular) {
      throw new Error(`/negative-angular: loading-spinner から AngularJS が誤検出されました (検出: ${JSON.stringify(falseAngular)})`);
    }
    console.log(`  ✓ 否定: loading-spinner から AngularJS が除外されていることを確認`);

    // 否定: Bootstrap 5 のクラスのみで Tailwind CSS が誤検出されないこと (SPEC-09)
    const bootstrapReport = await inspectUrl('http://localhost:3000/bootstrap-only');
    const falseTailwind = bootstrapReport.technologies.find((t) => t.technology === 'Tailwind CSS');
    if (falseTailwind) {
      throw new Error(`/bootstrap-only: Bootstrap 5 のクラスから Tailwind CSS が誤検出されました (検出: ${JSON.stringify(falseTailwind)})`);
    }
    console.log(`  ✓ 否定: /bootstrap-only から Tailwind CSS が除外されていることを確認`);

    // 否定: Bootstrap 6 のページ (lg:d-none 等のレスポンシブクラス) で Bootstrap 6.0 が検出され、Tailwind CSS が誤検出されないこと (v1.7.1 T09 / N5)
    const bootstrap6Report = await inspectUrl('http://localhost:3000/bootstrap6-only');
    const bs6Tech = bootstrap6Report.technologies.find((t) => t.technology === 'Bootstrap');
    if (!bs6Tech || bs6Tech.version !== '6.0') {
      throw new Error(`/bootstrap6-only: Bootstrap 6.0 が検出されませんでした (実際: ${JSON.stringify(bs6Tech)})`);
    }
    const falseTailwindBs6 = bootstrap6Report.technologies.find((t) => t.technology === 'Tailwind CSS');
    if (falseTailwindBs6) {
      throw new Error(`/bootstrap6-only: Bootstrap 6 のページで Tailwind CSS が誤検出されました (検出: ${JSON.stringify(falseTailwindBs6)})`);
    }
    console.log(`  ✓ 否定: Bootstrap 6 のページ (/bootstrap6-only) で Bootstrap 6.0 検出 & Tailwind CSS 未検出を確認`);

    // -------------------------------------------------------------
    // 検証 4: AngularJS EOL & CVE-2022-25869 修正版なし案内 (assert)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [4/6] AngularJS EOL & CVE案内文のassert検証中...');
    const angularReport = await inspectUrl('http://localhost:3000/angularjs-advisory');
    const ngTech = angularReport.technologies.find((t) => t.technology === 'AngularJS');
    if (!ngTech || ngTech.supportStatus !== 'EOL') {
      throw new Error(`/angularjs-advisory: AngularJS EOL が判定されていません`);
    }

    const cveCheck = angularReport.securityChecks.find((c) => c.checkId.includes('SEC-CVE-ANGULARJS'));
    if (!cveCheck) {
      throw new Error(`/angularjs-advisory: SEC-CVE-ANGULARJS 診断項目が見つかりません`);
    }

    console.log(`  - CVE recommendation: "${cveCheck.recommendation}"`);

    // 厳格なassert: 「移行」を含み、「更新」を含まないこと
    if (!cveCheck.recommendation.includes('移行')) {
      throw new Error(`AngularJS CVE recommendation に「移行」が含まれていません: "${cveCheck.recommendation}"`);
    }
    if (cveCheck.recommendation.includes('更新')) {
      throw new Error(`AngularJS CVE recommendation に誤った「更新」が含まれています: "${cveCheck.recommendation}"`);
    }
    console.log(`  ✓ AngularJS CVE案内文のassert合格: 「移行」を含み「更新」を含まないことを確認`);

    // observed 文言の検証: 不正確な「CVSS: 6」を含まず「重大度」を含むこと
    if (cveCheck.observed.includes('CVSS: 6')) {
      throw new Error(`AngularJS CVE observed に不正確な「CVSS: 6」が含まれています: "${cveCheck.observed}"`);
    }
    if (!cveCheck.observed.includes('重大度')) {
      throw new Error(`AngularJS CVE observed に「重大度」が含まれていません: "${cveCheck.observed}"`);
    }
    console.log(`  ✓ AngularJS CVE observed文言のassert合格: "${cveCheck.observed}"`);

    // -------------------------------------------------------------
    // 検証 4-2: 相対 URL ページ (/relative-urls-only) の外部通信先・非通信参照除外検証 (v1.7.1 T05)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [4-2] 相対URLページ (/relative-urls-only) の通信先集計・非通信参照除外を検証中...');
    const relReport = await inspectUrl('http://localhost:3000/relative-urls-only');
    const selfHost = new URL(relReport.url).hostname;
    const relConnections = relReport?.externalConnections?.connections || [];
    const selfConn = relConnections.find((c) => c.hostname === selfHost);
    if (!selfConn) {
      throw new Error(`/relative-urls-only: 自ホスト (${selfHost}) が externalConnections に含まれていません (実際: ${JSON.stringify(relConnections)})`);
    }
    if (selfConn.resourceCount !== 3) {
      throw new Error(`/relative-urls-only: 自ホスト (${selfHost}) の resourceCount が読み込み数 (3 = ページ本体 + CSS + JS) と一致しません (実際: ${selfConn.resourceCount})`);
    }
    const excludedHosts = [
      'en.relative.example.test',
      'fr.relative.example.test',
      'canonical.relative.example.test',
      'form.relative.example.test',
    ];
    for (const exHost of excludedHosts) {
      if (relConnections.some((c) => c.hostname === exHost)) {
        throw new Error(`/relative-urls-only: 読み込みを伴わない参照 (${exHost}) が externalConnections に混入しています`);
      }
    }
    console.log(`  ✓ /relative-urls-only: 自ホスト (${selfHost}) が resourceCount=3 で通信先に載り、alternate/canonical/form送信先は除外されていることを確認`);

    // -------------------------------------------------------------
    // 検証 5: エクスポート保存 (Markdown, CSV, JSON) 実動テスト
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [5/6] エクスポート保存 (downloads権限廃止・アンカー方式) を検証中...');
    
    // ダッシュボードページを開く
    const dashPage = await context.newPage();

    // コンソールエラー（特にCSP違反）を監視
    const dashboardConsoleErrors = [];
    dashPage.on('console', (msg) => {
      if (msg.type() === 'error') {
        dashboardConsoleErrors.push(msg.text());
      }
    });
    dashPage.on('pageerror', (err) => {
      dashboardConsoleErrors.push(err.message);
    });

    await dashPage.goto(`chrome-extension://${extensionId}/dashboard.html`, { waitUntil: 'networkidle' });
    await dashPage.waitForTimeout(1000);

    // Markdown ダウンロード検証
    const [mdDownload] = await Promise.all([
      dashPage.waitForEvent('download', { timeout: 5000 }),
      dashPage.click('#exportMdBtn'),
    ]);
    const mdFilename = mdDownload.suggestedFilename();
    const mdPath = await mdDownload.path();
    const mdStat = fs.statSync(mdPath);
    console.log(`  ✓ Markdown保存成功: ${mdFilename} (${mdStat.size} bytes)`);
    if (!mdFilename.endsWith('.md') || mdStat.size === 0) {
      throw new Error(`Markdown ダウンロードファイルが不正です: ${mdFilename}, size=${mdStat.size}`);
    }

    // CSV ダウンロード検証
    const [csvDownload] = await Promise.all([
      dashPage.waitForEvent('download', { timeout: 5000 }),
      dashPage.click('#exportCsvBtn'),
    ]);
    const csvFilename = csvDownload.suggestedFilename();
    const csvPath = await csvDownload.path();
    const csvStat = fs.statSync(csvPath);
    console.log(`  ✓ CSV保存成功: ${csvFilename} (${csvStat.size} bytes)`);
    if (!csvFilename.endsWith('.csv') || csvStat.size === 0) {
      throw new Error(`CSV ダウンロードファイルが不正です: ${csvFilename}, size=${csvStat.size}`);
    }

    // JSON ダウンロード検証
    const [jsonDownload] = await Promise.all([
      dashPage.waitForEvent('download', { timeout: 5000 }),
      dashPage.click('#exportJsonBtn'),
    ]);
    const jsonFilename = jsonDownload.suggestedFilename();
    const jsonPath = await jsonDownload.path();
    const jsonStat = fs.statSync(jsonPath);
    console.log(`  ✓ JSON保存成功: ${jsonFilename} (${jsonStat.size} bytes)`);
    if (!jsonFilename.endsWith('.json') || jsonStat.size === 0) {
      throw new Error(`JSON ダウンロードファイルが不正です: ${jsonFilename}, size=${jsonStat.size}`);
    }

    // -------------------------------------------------------------
    // 検証 5-2: ダッシュボード調査履歴操作 (IMPL-01)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [5-2] ダッシュボード調査履歴操作 (表示・削除・CSP違反なし) を検証中...');

    // 調査履歴タブに切り替え
    await dashPage.click('.nav-item[data-view="historyView"]');
    await dashPage.waitForSelector('#historyListContainer');
    await dashPage.waitForTimeout(500);

    // 履歴アイテム（表示ボタン）を取得
    const initialViewBtns = await dashPage.$$('.history-view-btn');
    const initialCount = initialViewBtns.length;
    if (initialCount === 0) {
      throw new Error('ダッシュボードの調査履歴にアイテムが存在しません');
    }
    console.log(`  - 削除前の調査履歴件数: ${initialCount} 件`);

    // 1. 「表示」ボタンをクリックして概要サマリーへ遷移することを確認
    await initialViewBtns[0].click();
    await dashPage.waitForTimeout(500);

    const isOverviewActive = await dashPage.$eval('#overviewView', (el) => el.classList.contains('active'));
    if (!isOverviewActive) {
      throw new Error('履歴の「表示」ボタンをクリックしても概要ビューに遷移しませんでした');
    }
    console.log('  ✓ 履歴「表示」ボタンクリックで概要サマリーへ正常遷移');

    // 再度、調査履歴タブに戻る
    await dashPage.click('.nav-item[data-view="historyView"]');
    await dashPage.waitForTimeout(500);

    // 2. confirm ダイアログを自動承認して「削除」ボタンをクリック
    dashPage.once('dialog', async (dialog) => {
      await dialog.accept();
    });

    const deleteBtns = await dashPage.$$('.history-delete-btn');
    if (deleteBtns.length === 0) {
      throw new Error('履歴の「削除」ボタンが見つかりません');
    }
    await deleteBtns[0].click();
    await dashPage.waitForTimeout(1000);

    // 3. 削除後に履歴件数が減っていることを検証
    const remainingViewBtns = await dashPage.$$('.history-view-btn');
    const remainingCount = remainingViewBtns.length;
    console.log(`  - 削除後の調査履歴件数: ${remainingCount} 件`);
    if (remainingCount !== initialCount - 1) {
      throw new Error(`履歴削除後の件数が不正です (削除前: ${initialCount}, 削除後: ${remainingCount}, 期待値: ${initialCount - 1})`);
    }
    console.log('  ✓ 履歴「削除」ボタンクリックで履歴が1件減少');

    // 4. CSP 違反のコンソールエラーが 0 件であることを確認
    const cspErrors = dashboardConsoleErrors.filter(
      (msg) =>
        msg.toLowerCase().includes('content security policy') ||
        msg.toLowerCase().includes('inline event handler') ||
        msg.toLowerCase().includes('violates') ||
        msg.toLowerCase().includes('refused to execute')
    );
    if (cspErrors.length > 0) {
      throw new Error(`CSP違反エラーが検出されました: ${cspErrors.join(', ')}`);
    }
    console.log('  ✓ 調査履歴の操作中にCSP違反エラーは0件でした');

    // スクリーンショット保存（目視確認用）
    if (!fs.existsSync(path.join(ROOT_DIR, '.tmp'))) {
      fs.mkdirSync(path.join(ROOT_DIR, '.tmp'), { recursive: true });
    }
    await dashPage.screenshot({ path: path.join(ROOT_DIR, '.tmp', 'dashboard-e2e.png') });
    console.log(`  ✓ ダッシュボード画面キャプチャ保存: .tmp/dashboard-e2e.png`);

    await dashPage.close();

    // ポップアップ画面の表示とキャプチャ
    const popupPage = await context.newPage();
    await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });
    await popupPage.waitForTimeout(500);
    await popupPage.screenshot({ path: path.join(ROOT_DIR, '.tmp', 'popup-e2e.png') });
    console.log(`  ✓ ポップアップ画面キャプチャ保存: .tmp/popup-e2e.png`);
    await popupPage.close();

    // -------------------------------------------------------------
    // 検証 6: 一般外部サイト (GitHub.com, optional)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [6/6] 一般外部サイト (https://github.com) を検証中 (optional)...');
    try {
      await page.goto('https://github.com', { waitUntil: 'domcontentloaded', timeout: 15000 });
      await page.waitForTimeout(2000);

      const githubReport = await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: '*://github.com/*' });
        if (tabs.length === 0) return null;
        return await globalThis.runInspection(tabs[0].id);
      });

      if (githubReport && githubReport.technologies.length > 0) {
        console.log(`  ✓ GitHub.com 調査成功: 検出技術数 ${githubReport.technologies.length} 件 (${githubReport.technologies.map((t) => t.technology).join(', ')})`);
      } else {
        console.log('  ⚠️ GitHub.com: 検出0件またはタブ取得スキップ (外部ネットワーク環境による制限)');
      }
    } catch (e) {
      console.warn('  ⚠️ GitHub.com アクセススキップ (ネットワーク制限):', e.message);
    }

    // -------------------------------------------------------------
    // 検証 7: レスポンスヘッダーキャッシュ機密情報保護 (Canary個別テスト: A4対応)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [7/7] レスポンスヘッダーキャッシュ機密情報保護 (Canary個別テスト) を検証中...');

    const canaryEndpoints = [
      { url: 'http://localhost:3000/cookie-canary', label: '/cookie-canary (200 + Set-Cookie)' },
      { url: 'http://localhost:3000/login-redirect', label: '/login-redirect (302 + Set-Cookie + Location)' },
      { url: 'http://localhost:3000/login-200', label: '/login-200 (200 + Set-Cookie ログイン応答)' },
      { url: 'http://localhost:3000/token-redirect', label: '/token-redirect (302 + Location: ?token=CANARY_TOKEN)' },
    ];

    const canaryErrors = [];

    for (const ep of canaryEndpoints) {
      await page.goto(ep.url, { waitUntil: 'networkidle' });
      await page.waitForTimeout(500);

      const sessionDump = await serviceWorker.evaluate(async () => {
        if (!chrome.storage?.session) return {};
        return await chrome.storage.session.get(null);
      });

      const sessionStr = JSON.stringify(sessionDump);
      const matches = sessionStr.match(/CANARY_[A-Za-z0-9_]+/g);
      if (matches && matches.length > 0) {
        const uniqueTokens = [...new Set(matches)].join(', ');
        canaryErrors.push(`${ep.label}: CANARY_ が漏洩・保存されました (${uniqueTokens})`);
        console.log(`  × ${ep.label}: RED - CANARY_ 漏洩検出: ${uniqueTokens}`);
      } else {
        console.log(`  ✓ ${ep.label}: GREEN - sessionストレージに CANARY_ 漏洩なし`);
      }
    }

    // A7: (任意) extraHeaders なしの webRequest リスナーで Set-Cookie 受信有無を実測検証
    console.log('[e2e-smoke] [A7実測] extraHeaders なしの webRequest リスナーで Set-Cookie 受信有無を検証中...');
    await serviceWorker.evaluate(() => {
      globalThis.__seenHeaders = [];
      chrome.webRequest.onHeadersReceived.addListener(
        (d) => {
          if (d.type === 'main_frame' && d.url.includes('/cookie-canary')) {
            globalThis.__seenHeaders.push((d.responseHeaders || []).map((h) => h.name.toLowerCase()));
          }
        },
        { urls: ['<all_urls>'] },
        ['responseHeaders']
      );
    });
    await page.goto('http://localhost:3000/cookie-canary', { waitUntil: 'networkidle' });
    await page.waitForTimeout(500);
    const seenHeaders = await serviceWorker.evaluate(() => globalThis.__seenHeaders || []);
    const hasSetCookieReceived = seenHeaders.some((hList) => hList.includes('set-cookie'));
    if (!hasSetCookieReceived) {
      console.log('  ✓ [A7実測結果] extraHeaders なしの webRequest.onHeadersReceived には Set-Cookie ヘッダーが一切届きません（Chrome側で完全遮断）。');
    } else {
      console.log('  ⚠️ [A7実測結果] extraHeaders なしでも Set-Cookie ヘッダーが届きます（許可リストによるフィルタリングが必須）。');
    }

    if (canaryErrors.length > 0) {
      throw new Error(`Canary機密情報保護テスト失敗:\n  ${canaryErrors.join('\n  ')}`);
    }

    // -------------------------------------------------------------
    // 検証 8: ポップアップ 450px 表示検証 (v1.8.2 T01 / C21)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [8] ポップアップ 450px 表示検証 (v1.8.2 T01) を検証中...');
    const popup450Targets = [
      { url: 'http://localhost:3000/distro-ubuntu-apache-php', label: 'distro-ubuntu-apache-php', checkDistroBadge: true },
      { url: 'http://localhost:3000/distro-multi-candidate', label: 'distro-multi-candidate', checkDistroBadge: true },
      { url: 'http://localhost:3000/distro-unmapped', label: 'distro-unmapped', checkDistroBadge: false },
      { url: 'http://localhost:3000/distro-rhel', label: 'distro-rhel', checkDistroBadge: false },
    ];

    for (const target of popup450Targets) {
      await page.goto(target.url, { waitUntil: 'networkidle' });
      const targetTabId = await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
        return tabs.length > 0 ? tabs[0].id : null;
      });

      const popupPage450 = await context.newPage();
      await popupPage450.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });

      // sendMessage を包み、INSPECT_CURRENT_TAB で tabId が無いときに targetTabId を渡す
      await popupPage450.evaluate((tId) => {
        const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
        chrome.runtime.sendMessage = function (message, ...args) {
          if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
            message.tabId = tId;
          }
          return origSendMessage(message, ...args);
        };
      }, targetTabId);

      // 再スキャンをクリックして結果が出るまで待機
      await popupPage450.click('#rescanBtn');
      await popupPage450.waitForSelector('#techsList .item-row', { timeout: 10000 });

      // 450px 幅とレイアウトを検証
      const evalResult = await popupPage450.evaluate((checkBadge) => {
        const bodyWidth = document.body.getBoundingClientRect().width;
        if (Math.abs(bodyWidth - 450) > 1) {
          return { ok: false, error: `body幅が450pxではありません (実測: ${bodyWidth})` };
        }

        const rows = Array.from(document.querySelectorAll('#techsList .item-row'));
        if (rows.length === 0) {
          return { ok: false, error: '技術一覧の行 (.item-row) が見つかりません' };
        }

        for (const row of rows) {
          const itemMain = row.querySelector('.item-main');
          if (!itemMain || itemMain.getBoundingClientRect().width <= 0) {
            return { ok: false, error: '.item-main の幅が 0 または見つかりません' };
          }
          const itemName = itemMain.querySelector('.item-name');
          if (!itemName || itemName.getBoundingClientRect().width <= 0) {
            return { ok: false, error: '.item-name の幅が 0 または見つかりません' };
          }
          if (row.scrollWidth > row.clientWidth + 1) {
            return { ok: false, error: `.item-row で横スクロールが発生しています (scrollWidth: ${row.scrollWidth}, clientWidth: ${row.clientWidth})` };
          }
        }

        const techsList = document.querySelector('#techsList');
        if (techsList && techsList.scrollWidth > techsList.clientWidth + 1) {
          return { ok: false, error: `#techsList で横スクロールが発生しています (scrollWidth: ${techsList.scrollWidth}, clientWidth: ${techsList.clientWidth})` };
        }

        if (checkBadge) {
          const hasDistroBadge = rows.some((row) => {
            const meta = row.querySelector('.item-meta');
            return meta && Array.from(meta.querySelectorAll('*')).some((el) => (el.textContent || '').trim() === 'ディストリ版');
          });
          if (!hasDistroBadge) {
            return { ok: false, error: '.item-meta に「ディストリ版」バッジが見つかりません' };
          }
        }

        return { ok: true };
      }, target.checkDistroBadge);

      if (!evalResult.ok) {
        const shotPath = path.join(ROOT_DIR, '.tmp', `popup-450-${target.label}.png`);
        try {
          await popupPage450.screenshot({ path: shotPath });
        } catch {}
        await popupPage450.close();
        throw new Error(`[450px 検証エラー] ${target.label}: ${evalResult.error}`);
      }

      console.log(`  ✓ ポップアップ 450px 検証合格: ${target.label} (幅 450px, .item-main幅正常, 横スクロールなし)`);
      await popupPage450.close();
    }

    // -------------------------------------------------------------
    // 検証 9: ポップアップ 450px の出典リンク (v1.8.2 T07 / H11, H12)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [9] ポップアップ 450px の出典リンク (v1.8.2 T07) を検証中...');
    await page.goto('http://localhost:3000/distro-ubuntu-apache-php', { waitUntil: 'networkidle' });
    const targetTabIdForT07 = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      return tabs.length > 0 ? tabs[0].id : null;
    });

    const popupPageT07 = await context.newPage();
    await popupPageT07.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });
    await popupPageT07.evaluate((tId) => {
      const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = function (message, ...args) {
        if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
          message.tabId = tId;
        }
        return origSendMessage(message, ...args);
      };
    }, targetTabIdForT07);

    await popupPageT07.click('#rescanBtn');
    await popupPageT07.waitForSelector('#techsList .item-row', { timeout: 10000 });

    const evalLinkResult = await popupPageT07.evaluate(() => {
      const link = document.getElementById('dataSourcesLink');
      if (!link) return { ok: false, error: '#dataSourcesLink が見つかりません' };
      const rect = link.getBoundingClientRect();
      if (rect.width <= 0) return { ok: false, error: '#dataSourcesLink の幅が 0 以下です' };
      if (rect.right > 450) return { ok: false, error: `#dataSourcesLink が右端をはみ出しています (right: ${rect.right})` };
      const footer = document.querySelector('.footer');
      if (footer && footer.scrollWidth > footer.clientWidth + 1) {
        return { ok: false, error: `.footer で横スクロールが発生しています (scrollWidth: ${footer.scrollWidth}, clientWidth: ${footer.clientWidth})` };
      }
      if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
        return { ok: false, error: `documentElement で横スクロールが発生しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
      }
      return { ok: true };
    });

    if (!evalLinkResult.ok) {
      await popupPageT07.close();
      throw new Error(`[出典リンク検証エラー] ${evalLinkResult.error}`);
    }

    // リンクをクリックして開いたタブの確認
    const [dataSourcesPage] = await Promise.all([
      context.waitForEvent('page'),
      popupPageT07.click('#dataSourcesLink'),
    ]);
    await dataSourcesPage.waitForLoadState('networkidle');

    if (!dataSourcesPage.url().endsWith('dashboard.html#dataSourcesView')) {
      await popupPageT07.close();
      await dataSourcesPage.close();
      throw new Error(`開いたタブの URL が dashboard.html#dataSourcesView で終わりません (実測: ${dataSourcesPage.url()})`);
    }

    const evalDashResult = await dataSourcesPage.evaluate(() => {
      const panel = document.getElementById('dataSourcesView');
      if (!panel) return { ok: false, error: '#dataSourcesView が見つかりません' };
      if (!panel.classList.contains('active')) return { ok: false, error: '#dataSourcesView が .active ではありません' };
      if (!panel.textContent?.includes('This product uses the NVD API but is not endorsed or certified by the NVD.')) {
        return { ok: false, error: 'パネルに NVD の表示文が見つかりません' };
      }
      for (const id of ['wordfence', 'mitre']) {
        const card = panel.querySelector(`[data-source-id="${id}"]`);
        if (!card) return { ok: false, error: `data-source-id="${id}" のカードが見つかりません` };
        if (card.scrollWidth > card.clientWidth + 1) {
          return {
            ok: false,
            error: `data-source-id="${id}" が横にはみ出しています (scrollWidth: ${card.scrollWidth}, clientWidth: ${card.clientWidth})`,
          };
        }
      }
      return { ok: true };
    });

    if (!evalDashResult.ok) {
      await popupPageT07.close();
      await dataSourcesPage.close();
      throw new Error(`[ダッシュボード出典欄検証エラー] ${evalDashResult.error}`);
    }

    console.log('  ✓ ポップアップ 450px の出典リンク検証合格 (幅正常・横スクロールなし・ダッシュボード連携正常)');
    await popupPageT07.close();
    await dataSourcesPage.close();

    // -------------------------------------------------------------
    // 検証 10: ヘッダー未観測の案内のポップアップ 450px 表示 (v1.8.2 T08 / D-3)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [10] ヘッダー未観測の案内のポップアップ 450px 表示 (v1.8.2 T08) を検証中...');
    await page.goto('http://localhost:3000/https-only-headers', { waitUntil: 'networkidle' });
    const targetTabIdForT08 = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      return tabs.length > 0 ? tabs[0].id : null;
    });

    const popupPageT08 = await context.newPage();
    await popupPageT08.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });

    // 応答のレポートの coverage をヘッダー未観測の Partial に差し替える
    await popupPageT08.evaluate((tId) => {
      const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = async function (message, ...args) {
        if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
          message.tabId = tId;
        }
        const res = await origSendMessage(message, ...args);
        if (res && res.report) {
          res.report.coverage = {
            ...(res.report.coverage || {}),
            overallStatus: 'partial',
            headers: 'partial',
            details: {
              ...(res.report.coverage?.details || {}),
              unobservedPreScan: true,
              partialReasons: [
                '拡張機能起動前の通信のため HTTP レスポンスヘッダーが未観測です。ページを再読み込みしてから、もう一度調べてください',
              ],
            },
          };
        }
        return res;
      };
    }, targetTabIdForT08);

    await popupPageT08.click('#rescanBtn');
    await popupPageT08.waitForSelector('#techsList .header-unobserved-banner', { timeout: 10000 });

    const evalT08Result = await popupPageT08.evaluate(() => {
      const bodyWidth = document.body.getBoundingClientRect().width;
      if (Math.abs(bodyWidth - 450) > 1) {
        return { ok: false, error: `body幅が450pxではありません (実測: ${bodyWidth})` };
      }

      const banners = Array.from(document.querySelectorAll('#techsList .header-unobserved-banner'));
      if (banners.length !== 1) {
        return { ok: false, error: `header-unobserved-banner の数が 1 ではありません (実測: ${banners.length})` };
      }

      const banner = banners[0];
      if (!banner.textContent || !banner.textContent.includes('再読み込み')) {
        return { ok: false, error: '案内の文に「再読み込み」が含まれていません' };
      }

      const bannerRect = banner.getBoundingClientRect();
      if (bannerRect.right > 450) {
        return { ok: false, error: `案内バナーが右端をはみ出しています (right: ${bannerRect.right})` };
      }

      const techsList = document.querySelector('#techsList');
      if (techsList && techsList.scrollWidth > techsList.clientWidth + 1) {
        return { ok: false, error: `#techsList で横スクロールが発生しています (scrollWidth: ${techsList.scrollWidth}, clientWidth: ${techsList.clientWidth})` };
      }

      if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
        return { ok: false, error: `documentElement で横スクロールが発生しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
      }

      const rows = Array.from(document.querySelectorAll('#techsList .item-row'));
      for (const row of rows) {
        const itemMain = row.querySelector('.item-main');
        if (!itemMain || itemMain.getBoundingClientRect().width <= 0) {
          return { ok: false, error: '.item-main の幅が 0 または見つかりません' };
        }
      }

      return { ok: true };
    });

    if (!evalT08Result.ok) {
      await popupPageT08.close();
      throw new Error(`[ヘッダー未観測案内検証エラー] ${evalT08Result.error}`);
    }

    // 陰性: 差し替えのない通常の調査では .header-unobserved-banner が無いこと
    const normalPopupPage = await context.newPage();
    await normalPopupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });
    await normalPopupPage.evaluate((tId) => {
      const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = function (message, ...args) {
        if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
          message.tabId = tId;
        }
        return origSendMessage(message, ...args);
      };
    }, targetTabIdForT08);
    await normalPopupPage.click('#rescanBtn');
    await normalPopupPage.waitForSelector('#techsList .item-row', { timeout: 10000 });

    const evalNegative = await normalPopupPage.evaluate(() => {
      const banners = document.querySelectorAll('#techsList .header-unobserved-banner');
      if (banners.length > 0) {
        return { ok: false, error: '通常の調査で .header-unobserved-banner が表示されています' };
      }
      return { ok: true };
    });

    if (!evalNegative.ok) {
      await normalPopupPage.close();
      await popupPageT08.close();
      throw new Error(`[ヘッダー未観測案内陰性検証エラー] ${evalNegative.error}`);
    }

    await normalPopupPage.close();
    await popupPageT08.close();
    console.log('  ✓ ヘッダー未観測の案内のポップアップ 450px 表示検証合格 (幅正常・案内表示・横スクロールなし・陰性正常)');

    // -------------------------------------------------------------
    // 検証 11: Permissions-Policy の確認ページ (v1.8.3 T03)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [11] Permissions-Policy の確認ページ (v1.8.3 T03) を検証中...');
    const permPolicyTargets = [
      { url: 'http://localhost:3000/permissions-policy-ok', label: 'permissions-policy-ok', hasFinding: false },
      { url: 'http://localhost:3000/permissions-policy-unquoted-origin', label: 'permissions-policy-unquoted-origin', hasFinding: true },
      { url: 'http://localhost:3000/permissions-policy-retired', label: 'permissions-policy-retired', hasFinding: true },
      { url: 'http://localhost:3000/permissions-policy-csp-style', label: 'permissions-policy-csp-style', hasFinding: true },
      { url: 'http://localhost:3000/permissions-policy-quoted-self', label: 'permissions-policy-quoted-self', hasFinding: true },
      { url: 'http://localhost:3000/permissions-policy-quoted-star', label: 'permissions-policy-quoted-star', hasFinding: true, attentionDelta: 1 },
    ];

    let okAttentionCount = null;

    for (const target of permPolicyTargets) {
      await page.goto(target.url, { waitUntil: 'networkidle' });
      const targetTabId = await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
        return tabs.length > 0 ? tabs[0].id : null;
      });

      const popupPage = await context.newPage();
      await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });

      await popupPage.evaluate((tId) => {
        const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
        chrome.runtime.sendMessage = function (message, ...args) {
          if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
            message.tabId = tId;
          }
          return origSendMessage(message, ...args);
        };
      }, targetTabId);

      await popupPage.click('#rescanBtn');
      await popupPage.click('[data-tab="securityTab"]');
      await popupPage.waitForSelector('#securityList .item-row', { timeout: 10000 });

      const evalResult = await popupPage.evaluate(async (opts) => {
        const bodyWidth = document.body.getBoundingClientRect().width;
        if (Math.abs(bodyWidth - 450) > 1) {
          return { ok: false, error: `body幅が450pxではありません (実測: ${bodyWidth})` };
        }

        if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
          return { ok: false, error: `documentElement で横スクロールが発生しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
        }

        const securityList = document.querySelector('#securityList');
        if (securityList && securityList.scrollWidth > securityList.clientWidth + 1) {
          return { ok: false, error: `#securityList で横スクロールが発生しています (scrollWidth: ${securityList.scrollWidth}, clientWidth: ${securityList.clientWidth})` };
        }

        const rows = Array.from(document.querySelectorAll('#securityList .item-row'));
        for (const row of rows) {
          if (row.scrollWidth > row.clientWidth + 1) {
            return { ok: false, error: `.item-row で横スクロールが発生しています (scrollWidth: ${row.scrollWidth}, clientWidth: ${row.clientWidth})` };
          }
        }

        const attentionCountEl = document.getElementById('attentionCount');
        const attentionCount = attentionCountEl ? parseInt(attentionCountEl.textContent || '0', 10) : 0;

        if (opts.hasFinding) {
          const ppRow = rows.find((r) => {
            const nameEl = r.querySelector('.item-name');
            return nameEl && (nameEl.textContent || '').includes('Permissions-Policy');
          });
          if (!ppRow) {
            return { ok: false, error: 'Permissions-Policy の行が見つかりません' };
          }
          ppRow.click();

          const modalBody = document.getElementById('modalBody');
          if (!modalBody) {
            return { ok: false, error: '#modalBody が見つかりません' };
          }
          if (modalBody.scrollWidth > modalBody.clientWidth + 1) {
            return { ok: false, error: `#modalBody で横スクロールが発生しています (scrollWidth: ${modalBody.scrollWidth}, clientWidth: ${modalBody.clientWidth})` };
          }
          if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
            return { ok: false, error: `モーダル表示中に documentElement で横スクロールが発生しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
          }
        }

        return { ok: true, attentionCount };
      }, { hasFinding: target.hasFinding });

      if (!evalResult.ok) {
        const shotPath = path.join(ROOT_DIR, '.tmp', `popup-450-${target.label}.png`);
        try {
          await popupPage.screenshot({ path: shotPath });
        } catch {}
        await popupPage.close();
        throw new Error(`[Permissions-Policy 450px 検証エラー] ${target.label}: ${evalResult.error}`);
      }

      if (target.label === 'permissions-policy-ok') {
        okAttentionCount = evalResult.attentionCount;
      } else {
        const expectedAttentionCount = okAttentionCount + (target.attentionDelta ?? 0);
        if (evalResult.attentionCount !== expectedAttentionCount) {
          const shotPath = path.join(ROOT_DIR, '.tmp', `popup-450-${target.label}.png`);
          try {
            await popupPage.screenshot({ path: shotPath });
          } catch {}
          await popupPage.close();
          throw new Error(`[要確認件数不一致] ${target.label}: attentionCount が期待と異なります (期待: ${expectedAttentionCount}, 実際: ${evalResult.attentionCount})`);
        }
      }

      await popupPage.close();
      console.log(`  ✓ Permissions-Policy 450px 表示検証合格: ${target.label} (幅 450px, 横スクロールなし, attentionCount=${evalResult.attentionCount})`);
    }

    // -------------------------------------------------------------
    // 検証 12: 国内 CMS の確認ページ (v1.8.5 T02)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [12] 国内 CMS の確認ページ (v1.8.5 T02) を検証中...');
    const domesticCmsProductTargets = [
      { url: 'http://localhost:3000/cms-eccube', label: 'cms-eccube', name: 'EC-CUBE', checkCsrfLeak: true },
      { url: 'http://localhost:3000/cms-movabletype', label: 'cms-movabletype', name: 'Movable Type', expectedVersion: '8.0.2' },
      { url: 'http://localhost:3000/cms-basercms', label: 'cms-basercms', name: 'baserCMS' },
      { url: 'http://localhost:3000/cms-ablogcms', label: 'cms-ablogcms', name: 'a-blog cms' },
    ];
    const domesticCmsNames = domesticCmsProductTargets.map((t) => t.name);

    for (const target of domesticCmsProductTargets) {
      await page.goto(target.url, { waitUntil: 'networkidle' });
      const targetTabId = await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
        return tabs.length > 0 ? tabs[0].id : null;
      });

      const csrfToken = target.checkCsrfLeak
        ? await page.evaluate(() => document.querySelector('meta[name="eccube-csrf-token"]')?.getAttribute('content') || '')
        : '';
      if (target.checkCsrfLeak && csrfToken.length < 16) {
        throw new Error(`${target.label}: ページから十分な長さの CSRF トークンを取得できませんでした`);
      }

      const popupPage = await context.newPage();
      await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });

      await popupPage.evaluate((tId) => {
        const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
        chrome.runtime.sendMessage = function (message, ...args) {
          if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
            message.tabId = tId;
          }
          return origSendMessage(message, ...args);
        };
      }, targetTabId);

      await popupPage.click('#rescanBtn');
      await popupPage.waitForSelector('#techsList .item-row', { timeout: 10000 });

      const evalResult = await popupPage.evaluate((opts) => {
        const bodyWidth = document.body.getBoundingClientRect().width;
        if (Math.abs(bodyWidth - 450) > 1) {
          return { ok: false, error: `body幅が450pxではありません (実測: ${bodyWidth})` };
        }
        if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
          return { ok: false, error: `documentElement が 450px を超えて横にはみ出しています (scrollWidth: ${document.documentElement.scrollWidth})` };
        }

        const rows = Array.from(document.querySelectorAll('#techsList .item-row'));
        const matchedRow = rows.find((row) => {
          const nameEl = row.querySelector('.item-name');
          return nameEl && (nameEl.textContent || '').trim() === opts.name;
        });
        if (!matchedRow) {
          return { ok: false, error: `技術一覧に「${opts.name}」の行が見つかりません` };
        }

        if (opts.expectedVersion && !(matchedRow.textContent || '').includes(opts.expectedVersion)) {
          return { ok: false, error: `「${opts.name}」の行に版「${opts.expectedVersion}」が含まれていません` };
        }

        if (opts.csrfToken && document.body.innerText.includes(opts.csrfToken)) {
          return { ok: false, error: 'ポップアップの表示テキストに EC-CUBE の CSRF トークンが含まれています' };
        }

        return { ok: true };
      }, { name: target.name, expectedVersion: target.expectedVersion || '', csrfToken });

      if (!evalResult.ok) {
        const shotPath = path.join(ROOT_DIR, '.tmp', `popup-450-${target.label}.png`);
        try {
          await popupPage.screenshot({ path: shotPath });
        } catch {}
        await popupPage.close();
        throw new Error(`[国内 CMS 検証エラー] ${target.label}: ${evalResult.error}`);
      }

      await popupPage.close();
      console.log(`  ✓ 国内 CMS 確認ページ検証合格: ${target.label} (${target.name} 検出・幅 450px 正常)`);
    }

    // 陰性: /cms-hints-only（補助の手がかりだけ）では 4 製品のどれも一覧に無いこと
    await page.goto('http://localhost:3000/cms-hints-only', { waitUntil: 'networkidle' });
    const hintsTabId = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      return tabs.length > 0 ? tabs[0].id : null;
    });
    const hintsPopupPage = await context.newPage();
    await hintsPopupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });
    await hintsPopupPage.evaluate((tId) => {
      const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = function (message, ...args) {
        if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
          message.tabId = tId;
        }
        return origSendMessage(message, ...args);
      };
    }, hintsTabId);

    await hintsPopupPage.click('#rescanBtn');
    await hintsPopupPage.waitForSelector('#techsList .item-row, #techsList .empty-state', { timeout: 10000 });

    const hintsEvalResult = await hintsPopupPage.evaluate((names) => {
      const rowNames = Array.from(document.querySelectorAll('#techsList .item-row .item-name')).map((el) =>
        (el.textContent || '').trim()
      );
      const unexpected = names.filter((n) => rowNames.includes(n));
      if (unexpected.length > 0) {
        return { ok: false, error: `/cms-hints-only で補助だけの製品が検出されました: ${unexpected.join(', ')}` };
      }
      return { ok: true };
    }, domesticCmsNames);

    if (!hintsEvalResult.ok) {
      await hintsPopupPage.close();
      throw new Error(`[国内 CMS 陰性検証エラー] ${hintsEvalResult.error}`);
    }

    await hintsPopupPage.close();
    console.log('  ✓ 国内 CMS 陰性確認ページ (/cms-hints-only) 検証合格: 4 製品のいずれも未検出');

    // -------------------------------------------------------------
    // 検証 13: ホステッド EC の確認ページ (v1.8.5 T03)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [13] ホステッド EC の確認ページ (v1.8.5 T03) を検証中...');
    const hostedEcPositiveTargets = [
      { url: 'http://localhost:3000/ec-colorme', label: 'ec-colorme', name: 'カラーミーショップ' },
      { url: 'http://localhost:3000/ec-makeshop', label: 'ec-makeshop', name: 'MakeShop' },
      { url: 'http://localhost:3000/ec-futureshop', label: 'ec-futureshop', name: 'futureshop' },
      { url: 'http://localhost:3000/ec-base', label: 'ec-base', name: 'BASE' },
      { url: 'http://localhost:3000/ec-stores', label: 'ec-stores', name: 'STORES' },
    ];
    const hostedEcNames = hostedEcPositiveTargets.map((t) => t.name);

    for (const target of hostedEcPositiveTargets) {
      await page.goto(target.url, { waitUntil: 'networkidle' });
      const targetTabId = await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
        return tabs.length > 0 ? tabs[0].id : null;
      });

      const popupPage = await context.newPage();
      await popupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });

      await popupPage.evaluate((tId) => {
        const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
        chrome.runtime.sendMessage = function (message, ...args) {
          if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
            message.tabId = tId;
          }
          return origSendMessage(message, ...args);
        };
      }, targetTabId);

      await popupPage.click('#rescanBtn');
      await popupPage.waitForSelector('#techsList .item-row', { timeout: 10000 });

      const evalResult = await popupPage.evaluate((expectedName) => {
        const bodyWidth = document.body.getBoundingClientRect().width;
        if (Math.abs(bodyWidth - 450) > 1) {
          return { ok: false, error: `body幅が450pxではありません (実測: ${bodyWidth})` };
        }
        if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
          return { ok: false, error: `documentElement が 450px を超えて横にはみ出しています (scrollWidth: ${document.documentElement.scrollWidth})` };
        }

        const rows = Array.from(document.querySelectorAll('#techsList .item-row'));
        const matchedRow = rows.find((row) => {
          const nameEl = row.querySelector('.item-name');
          return nameEl && (nameEl.textContent || '').trim() === expectedName;
        });
        if (!matchedRow) {
          return { ok: false, error: `技術一覧に「${expectedName}」の行が見つかりません` };
        }

        return { ok: true };
      }, target.name);

      if (!evalResult.ok) {
        const shotPath = path.join(ROOT_DIR, '.tmp', `popup-450-${target.label}.png`);
        try {
          await popupPage.screenshot({ path: shotPath });
        } catch {}
        await popupPage.close();
        throw new Error(`[ホステッド EC 検証エラー] ${target.label}: ${evalResult.error}`);
      }

      await popupPage.close();
      console.log(`  ✓ ホステッド EC 確認ページ検証合格: ${target.label} (${target.name} 検出・幅 450px 正常)`);
    }

    const hostedEcNegativeTargets = [
      { url: 'http://localhost:3000/ec-links-only', label: 'ec-links-only' },
      { url: 'http://localhost:3000/ec-lookalike', label: 'ec-lookalike' },
    ];

    for (const negTarget of hostedEcNegativeTargets) {
      await page.goto(negTarget.url, { waitUntil: 'networkidle' });
      const negTabId = await serviceWorker.evaluate(async () => {
        const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
        return tabs.length > 0 ? tabs[0].id : null;
      });

      const negPopupPage = await context.newPage();
      await negPopupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });
      await negPopupPage.evaluate((tId) => {
        const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
        chrome.runtime.sendMessage = function (message, ...args) {
          if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
            message.tabId = tId;
          }
          return origSendMessage(message, ...args);
        };
      }, negTabId);

      await negPopupPage.click('#rescanBtn');
      await negPopupPage.waitForSelector('#techsList .item-row, #techsList .empty-state', { timeout: 10000 });

      const negEvalResult = await negPopupPage.evaluate((names) => {
        const rowNames = Array.from(document.querySelectorAll('#techsList .item-row .item-name')).map((el) =>
          (el.textContent || '').trim()
        );
        const unexpected = names.filter((n) => rowNames.includes(n));
        if (unexpected.length > 0) {
          return { ok: false, error: `${unexpected.join(', ')} が誤検出されました` };
        }
        return { ok: true };
      }, hostedEcNames);

      if (!negEvalResult.ok) {
        await negPopupPage.close();
        throw new Error(`[ホステッド EC 陰性検証エラー] ${negTarget.label}: ${negEvalResult.error}`);
      }

      await negPopupPage.close();
      console.log(`  ✓ ホステッド EC 陰性確認ページ (${negTarget.label}) 検証合格: 5 サービスのいずれも未検出`);
    }

    // -------------------------------------------------------------
    // 検証 14: WordPress プラグイン照合の 450px 表示検証 (v1.8.6 T04)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [14] WordPress プラグイン照合 (/wp-plugins) 450px 表示検証 (v1.8.6 T04) を検証中...');
    const wpReport = await inspectUrl('http://localhost:3000/wp-plugins');
    const wpPluginChecks = (wpReport.securityChecks || []).filter((c) => c.checkId === 'SEC-WP-PLUGIN-CVE');
    if (wpPluginChecks.length !== 1 || wpPluginChecks[0].severity !== 'low') {
      throw new Error(
        `/wp-plugins: SEC-WP-PLUGIN-CVE がちょうど 1 件 (low) ではありません (実際: ${JSON.stringify(wpPluginChecks)})`
      );
    }

    const wpTabId = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      return tabs.length > 0 ? tabs[0].id : null;
    });

    const wpPopupPage = await context.newPage();
    await wpPopupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });
    await wpPopupPage.evaluate((tId) => {
      const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = function (message, ...args) {
        if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
          message.tabId = tId;
        }
        return origSendMessage(message, ...args);
      };
    }, wpTabId);

    await wpPopupPage.click('#rescanBtn');
    await wpPopupPage.waitForSelector('#techsList .item-row', { timeout: 10000 });

    const wpModalEval = await wpPopupPage.evaluate(() => {
      const bodyWidth = document.body.getBoundingClientRect().width;
      if (Math.abs(bodyWidth - 450) > 1) {
        return { ok: false, error: `body幅が450pxではありません (実測: ${bodyWidth})` };
      }
      const rows = Array.from(document.querySelectorAll('#techsList .item-row'));
      const wpRow = rows.find((r) => (r.querySelector('.item-name')?.textContent || '').trim() === 'WordPress');
      if (!wpRow) {
        return { ok: false, error: '技術一覧に WordPress の行が見つかりません' };
      }
      wpRow.click();

      const modalBody = document.getElementById('modalBody');
      if (!modalBody) {
        return { ok: false, error: '#modalBody が見つかりません' };
      }
      const text = (modalBody.textContent || '').replace(/\s+/g, '');
      for (const phrase of ['要確認', '版不明のため照合できません', 'この名前のプラグインの脆弱性は収録していません']) {
        if (!text.includes(phrase)) {
          return { ok: false, error: `#modalBody に「${phrase}」が見つかりません` };
        }
      }
      const recordLinks = Array.from(modalBody.querySelectorAll('a[href]')).filter((a) =>
        (a.getAttribute('href') || '').startsWith('https://www.wordfence.com/threat-intel/vulnerabilities/id/')
      );
      if (recordLinks.length === 0) {
        return { ok: false, error: '#modalBody に Wordfence の記録へのリンクが見つかりません' };
      }
      if (!recordLinks.every((a) => a.getAttribute('target') === '_blank')) {
        return { ok: false, error: 'Wordfence の記録へのリンクに target="_blank" が付いていません' };
      }
      if (modalBody.scrollWidth > modalBody.clientWidth + 1) {
        return { ok: false, error: `#modalBody で横にはみ出しています (scrollWidth: ${modalBody.scrollWidth}, clientWidth: ${modalBody.clientWidth})` };
      }
      if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
        return { ok: false, error: `モーダル表示中に documentElement が横にはみ出しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
      }
      return { ok: true };
    });

    if (!wpModalEval.ok) {
      await wpPopupPage.close();
      throw new Error(`[WordPress プラグイン照合 450px 検証エラー] ${wpModalEval.error}`);
    }

    await wpPopupPage.click('#closeModalBtn');
    await wpPopupPage.click('[data-tab="securityTab"]');
    await wpPopupPage.waitForSelector('#securityList .item-row', { timeout: 10000 });

    const wpSecEval = await wpPopupPage.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('#securityList .item-row'));
      const matched = rows.filter((r) =>
        (r.querySelector('.item-name')?.textContent || '').includes('WordPress プラグインの既知の脆弱性（要確認）')
      );
      if (matched.length !== 1) {
        return { ok: false, error: `セキュリティ一覧の「WordPress プラグインの既知の脆弱性（要確認）」が 1 件ではありません (実測: ${matched.length})` };
      }
      if (!matched[0].querySelector('.badge.sev-low')) {
        return { ok: false, error: '指摘の重大度バッジが low (.sev-low) ではありません' };
      }
      return { ok: true };
    });

    if (!wpSecEval.ok) {
      await wpPopupPage.close();
      throw new Error(`[WordPress プラグイン照合セキュリティ一覧検証エラー] ${wpSecEval.error}`);
    }

    await wpPopupPage.close();
    console.log('  ✓ WordPress プラグイン照合 (/wp-plugins) 450px 表示検証合格 (詳細モーダル・記録リンク・横はみ出しなし・SEC-WP-PLUGIN-CVE 1件 low)');

    // -------------------------------------------------------------
    // 検証 15: /js-libraries のポップアップで、要確認と注記がはみ出さない (v1.8.7 T04)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [15] JS ライブラリ照合 (/js-libraries) ポップアップ表示検証 (v1.8.7 T04) を検証中...');
    await page.goto('http://localhost:3000/js-libraries', { waitUntil: 'networkidle' });
    const jsLibsTabId = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      return tabs.length > 0 ? tabs[0].id : null;
    });

    const jsLibsPopupPage = await context.newPage();
    await jsLibsPopupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });
    await jsLibsPopupPage.evaluate((tId) => {
      const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = function (message, ...args) {
        if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
          message.tabId = tId;
        }
        return origSendMessage(message, ...args);
      };
    }, jsLibsTabId);

    await jsLibsPopupPage.click('#rescanBtn');
    await jsLibsPopupPage.waitForSelector('#techsList .item-row', { timeout: 10000 });

    const jsLibsTechEval = await jsLibsPopupPage.evaluate(() => {
      const techsList = document.getElementById('techsList');
      if (!techsList) {
        return { ok: false, error: '#techsList が見つかりません' };
      }
      if (techsList.scrollWidth > techsList.clientWidth + 1) {
        return { ok: false, error: `#techsList が横にはみ出しています (scrollWidth: ${techsList.scrollWidth}, clientWidth: ${techsList.clientWidth})` };
      }
      if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
        return { ok: false, error: `documentElement が横にはみ出しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
      }

      const rows = Array.from(document.querySelectorAll('#techsList .item-row'));
      const findRow = (name) => rows.find((r) => (r.querySelector('.item-name')?.textContent || '').trim() === name);

      const axiosRow = findRow('Axios');
      if (!axiosRow) {
        return { ok: false, error: '技術一覧に Axios の行が見つかりません' };
      }
      const jquiRow = findRow('jQuery UI');
      if (!jquiRow) {
        return { ok: false, error: '技術一覧に jQuery UI の行が見つかりません' };
      }

      const checkModalCardsAndOverflow = (label) => {
        if (modalBody.scrollWidth > modalBody.clientWidth + 1) {
          return `${label} 詳細モーダルで #modalBody が横にはみ出しています (scrollWidth: ${modalBody.scrollWidth}, clientWidth: ${modalBody.clientWidth})`;
        }
        if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
          return `${label} 詳細モーダル表示中に documentElement が横にはみ出しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})`;
        }
        // 各 .advisory-card 内で、前後の空白を除いて同じ文を持つ div が 2 つ以上ないことを確かめる (v1.8.8 T05)
        for (const card of Array.from(modalBody.querySelectorAll('.advisory-card'))) {
          const seenTexts = new Set();
          for (const div of Array.from(card.querySelectorAll('div'))) {
            if (div.querySelector('div')) continue;
            const text = (div.textContent || '').trim();
            if (!text) continue;
            if (seenTexts.has(text)) {
              return `${label} 詳細モーダルの .advisory-card 内に同じ文の div が重複しています: ${text}`;
            }
            seenTexts.add(text);
          }
        }
        return null;
      };

      // Axios の詳細モーダルを確認
      axiosRow.click();
      const modalBody = document.getElementById('modalBody');
      if (!modalBody) {
        return { ok: false, error: '#modalBody が見つかりません' };
      }
      if (!(modalBody.textContent || '').includes('要確認')) {
        return { ok: false, error: 'Axios の詳細モーダルに「要確認」が見つかりません' };
      }
      const axiosModalErr = checkModalCardsAndOverflow('Axios');
      if (axiosModalErr) {
        return { ok: false, error: axiosModalErr };
      }
      document.getElementById('closeModalBtn')?.click();

      // jQuery UI の詳細モーダルを確認
      jquiRow.click();
      if (!/(CVE|GHSA)-/.test(modalBody.textContent || '')) {
        return { ok: false, error: 'jQuery UI の詳細モーダルに既知の脆弱性 ID (CVE / GHSA) が見つかりません' };
      }
      const jquiModalErr = checkModalCardsAndOverflow('jQuery UI');
      if (jquiModalErr) {
        return { ok: false, error: jquiModalErr };
      }
      document.getElementById('closeModalBtn')?.click();

      return { ok: true };
    });

    if (!jsLibsTechEval.ok) {
      await jsLibsPopupPage.close();
      throw new Error(`[JS ライブラリ照合技術一覧検証エラー] ${jsLibsTechEval.error}`);
    }

    await jsLibsPopupPage.click('[data-tab="securityTab"]');
    await jsLibsPopupPage.waitForSelector('#securityList .item-row', { timeout: 10000 });

    const jsLibsSecEval = await jsLibsPopupPage.evaluate(() => {
      const securityList = document.getElementById('securityList');
      if (!securityList) {
        return { ok: false, error: '#securityList が見つかりません' };
      }
      if (securityList.scrollWidth > securityList.clientWidth + 1) {
        return { ok: false, error: `#securityList が横にはみ出しています (scrollWidth: ${securityList.scrollWidth}, clientWidth: ${securityList.clientWidth})` };
      }
      if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
        return { ok: false, error: `セキュリティ一覧表示中に documentElement が横にはみ出しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
      }

      const rows = Array.from(document.querySelectorAll('#securityList .item-row'));
      // 既知脆弱性の指摘名でかっこの中の ID が 4 件以上並ばないことを確かめる (v1.8.8 T05)
      for (const r of rows) {
        const nameText = (r.querySelector('.item-name')?.textContent || '').trim();
        if (nameText.includes('既知脆弱性') && /(?:(?:CVE|GHSA)-[^,)]+, ){3}(?:CVE|GHSA)-/.test(nameText)) {
          return { ok: false, error: `既知脆弱性の指摘名に ID が 4 件以上並んでいます: ${nameText}` };
        }
      }
      const axiosCheckRow = rows.find((r) => {
        const nameText = r.querySelector('.item-name')?.textContent || '';
        return nameText.includes('Axios') && nameText.includes('既知脆弱性');
      });
      if (!axiosCheckRow) {
        return { ok: false, error: 'セキュリティ一覧に Axios の既知脆弱性の指摘が見つかりません' };
      }
      const lowBadge = axiosCheckRow.querySelector('.badge.sev-low');
      if (!lowBadge || (lowBadge.textContent || '').trim() !== '注意') {
        return { ok: false, error: 'Axios の指摘のバッジが low（「注意」）ではありません' };
      }

      axiosCheckRow.click();
      const modalBody = document.getElementById('modalBody');
      if (!modalBody) {
        return { ok: false, error: '指摘詳細の #modalBody が見つかりません' };
      }
      if (modalBody.scrollWidth > modalBody.clientWidth + 1) {
        return { ok: false, error: `Axios 指摘モーダルで #modalBody が横にはみ出しています (scrollWidth: ${modalBody.scrollWidth}, clientWidth: ${modalBody.clientWidth})` };
      }
      if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
        return { ok: false, error: `Axios 指摘モーダル表示中に documentElement が横にはみ出しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
      }
      return { ok: true };
    });

    if (!jsLibsSecEval.ok) {
      await jsLibsPopupPage.close();
      throw new Error(`[JS ライブラリ照合セキュリティ一覧検証エラー] ${jsLibsSecEval.error}`);
    }

    await jsLibsPopupPage.close();
    console.log('  ✓ JS ライブラリ照合 (/js-libraries) ポップアップ表示検証合格 (要確認・low バッジ・jQuery UI 内訳・横はみ出しなし)');

    // -------------------------------------------------------------
    // 検証 16: WordPress テーマの style.css キャッシュ読み取り (/wp-themes・/wp-themes-nostore)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [16] WordPress テーマの style.css 読み取り (/wp-themes, /wp-themes-nostore) を検証中...');
    const readStyleRequestCount = async () => {
      const res = await fetch('http://localhost:3000/__wp-themes/style-requests');
      if (!res.ok) {
        throw new Error(`/__wp-themes/style-requests の取得に失敗しました: ${res.status}`);
      }
      const data = await res.json();
      return data.count;
    };

    await page.goto('http://localhost:3000/wp-themes', { waitUntil: 'networkidle' });
    await page.waitForTimeout(300);
    const wpThemeCountBefore = await readStyleRequestCount();
    const wpThemesReport = await inspectCurrentTabAgain();
    const wpThemeCountAfter = await readStyleRequestCount();
    if (wpThemeCountAfter !== wpThemeCountBefore) {
      throw new Error(
        `/wp-themes: 調査の間に style.css への通信が増えました (調査前: ${wpThemeCountBefore}, 調査後: ${wpThemeCountAfter})`
      );
    }

    const wpTechThemes = wpThemesReport?.technologies?.find((t) => t.technology === 'WordPress');
    const astraTheme = wpTechThemes?.wpThemes?.find((th) => th.name.toLowerCase() === 'astra');
    const childTheme = wpTechThemes?.wpThemes?.find((th) => th.name.toLowerCase() === 'wpi-child-theme');
    if (!astraTheme || astraTheme.version !== '4.0.0' || astraTheme.versionSource !== 'style-css') {
      throw new Error(`/wp-themes: astra が 4.0.0 (style-css) ではありません (実際: ${JSON.stringify(astraTheme)})`);
    }
    if (!childTheme || childTheme.version !== '1.2.0' || childTheme.parentTheme !== 'astra') {
      throw new Error(
        `/wp-themes: wpi-child-theme が 1.2.0 / 親 astra ではありません (実際: ${JSON.stringify(childTheme)})`
      );
    }
    if (JSON.stringify(wpThemesReport).includes('WPI-THEME-STYLE-BODY-MARKER')) {
      throw new Error('/wp-themes: レポートの JSON に style.css 本文の目印が含まれています');
    }

    await page.goto('http://localhost:3000/wp-themes-nostore', { waitUntil: 'networkidle' });
    await page.waitForTimeout(300);
    const wpNoStoreCountBefore = await readStyleRequestCount();
    const wpNoStoreReport = await inspectCurrentTabAgain();
    const wpNoStoreCountAfter = await readStyleRequestCount();
    if (wpNoStoreCountAfter !== wpNoStoreCountBefore) {
      throw new Error(
        `/wp-themes-nostore: 調査の間に style.css への通信が増えました (調査前: ${wpNoStoreCountBefore}, 調査後: ${wpNoStoreCountAfter})`
      );
    }

    const wpTechNoStore = wpNoStoreReport?.technologies?.find((t) => t.technology === 'WordPress');
    const astraNoStore = wpTechNoStore?.wpThemes?.find((th) => th.name.toLowerCase() === 'astra');
    if (!astraNoStore || astraNoStore.versionStatus !== 'unknown' || astraNoStore.version) {
      throw new Error(`/wp-themes-nostore: astra が版不明ではありません (実際: ${JSON.stringify(astraNoStore)})`);
    }
    console.log('  ✓ WordPress テーマの style.css キャッシュ読み取り (/wp-themes, /wp-themes-nostore) 合格 (追加通信 0 回・親子解決・no-store 版不明)');

    // -------------------------------------------------------------
    // 検証 17: WordPress テーマ照合の 450px 表示検証 (v1.8.8 T04)
    // -------------------------------------------------------------
    console.log('[e2e-smoke] [17] WordPress テーマ照合 (/wp-themes) 450px 表示検証 (v1.8.8 T04) を検証中...');
    const wpThemeDisplayReport = await inspectUrl('http://localhost:3000/wp-themes');
    const wpThemeDisplayTech = wpThemeDisplayReport?.technologies?.find((t) => t.technology === 'WordPress');
    const astraDisplay = wpThemeDisplayTech?.wpThemes?.find((th) => th.name.toLowerCase() === 'astra');
    const childDisplay = wpThemeDisplayTech?.wpThemes?.find((th) => th.name.toLowerCase() === 'wpi-child-theme');
    if (!astraDisplay || astraDisplay.assessment?.status !== 'needs-review') {
      throw new Error(`/wp-themes: astra の assessment.status が needs-review ではありません (実際: ${JSON.stringify(astraDisplay)})`);
    }
    if (!childDisplay || childDisplay.parentTheme !== 'astra') {
      throw new Error(`/wp-themes: wpi-child-theme の parentTheme が astra ではありません (実際: ${JSON.stringify(childDisplay)})`);
    }
    const wpThemeChecks = (wpThemeDisplayReport.securityChecks || []).filter((c) => c.checkId === 'SEC-WP-THEME-CVE');
    const wpThemePluginChecks = (wpThemeDisplayReport.securityChecks || []).filter((c) => c.checkId === 'SEC-WP-PLUGIN-CVE');
    if (wpThemeChecks.length !== 1 || wpThemeChecks[0].severity !== 'low') {
      throw new Error(
        `/wp-themes: SEC-WP-THEME-CVE がちょうど 1 件 (low) ではありません (実際: ${JSON.stringify(wpThemeChecks)})`
      );
    }
    if (wpThemePluginChecks.length !== 0) {
      throw new Error(`/wp-themes: SEC-WP-PLUGIN-CVE が存在しています (実際: ${JSON.stringify(wpThemePluginChecks)})`);
    }

    const wpThemeTabId = await serviceWorker.evaluate(async () => {
      const tabs = await chrome.tabs.query({ url: '*://localhost/*' });
      return tabs.length > 0 ? tabs[0].id : null;
    });

    const wpThemePopupPage = await context.newPage();
    await wpThemePopupPage.goto(`chrome-extension://${extensionId}/popup.html`, { waitUntil: 'networkidle' });
    await wpThemePopupPage.evaluate((tId) => {
      const origSendMessage = chrome.runtime.sendMessage.bind(chrome.runtime);
      chrome.runtime.sendMessage = function (message, ...args) {
        if (message && message.type === 'INSPECT_CURRENT_TAB' && message.tabId === undefined) {
          message.tabId = tId;
        }
        return origSendMessage(message, ...args);
      };
    }, wpThemeTabId);

    await wpThemePopupPage.click('#rescanBtn');
    await wpThemePopupPage.waitForSelector('#techsList .item-row', { timeout: 10000 });

    const wpThemeModalEval = await wpThemePopupPage.evaluate(() => {
      const bodyWidth = document.body.getBoundingClientRect().width;
      if (Math.abs(bodyWidth - 450) > 1) {
        return { ok: false, error: `body幅が450pxではありません (実測: ${bodyWidth})` };
      }
      const rows = Array.from(document.querySelectorAll('#techsList .item-row'));
      const wpRow = rows.find((r) => (r.querySelector('.item-name')?.textContent || '').trim() === 'WordPress');
      if (!wpRow) {
        return { ok: false, error: '技術一覧に WordPress の行が見つかりません' };
      }
      wpRow.click();

      const modalBody = document.getElementById('modalBody');
      if (!modalBody) {
        return { ok: false, error: '#modalBody が見つかりません' };
      }
      const text = (modalBody.textContent || '').replace(/\s+/g, '');
      for (const phrase of ['要確認', 'style.cssの版', '親テーマ']) {
        if (!text.includes(phrase)) {
          return { ok: false, error: `#modalBody に「${phrase}」が見つかりません` };
        }
      }
      const recordLinks = Array.from(modalBody.querySelectorAll('a[href]')).filter((a) =>
        (a.getAttribute('href') || '').startsWith('https://www.wordfence.com/threat-intel/vulnerabilities/id/')
      );
      if (recordLinks.length === 0) {
        return { ok: false, error: '#modalBody に Wordfence の記録へのリンクが見つかりません' };
      }
      if (!recordLinks.every((a) => a.getAttribute('target') === '_blank')) {
        return { ok: false, error: 'Wordfence の記録へのリンクに target="_blank" が付いていません' };
      }
      if (modalBody.scrollWidth > modalBody.clientWidth + 1) {
        return { ok: false, error: `#modalBody で横にはみ出しています (scrollWidth: ${modalBody.scrollWidth}, clientWidth: ${modalBody.clientWidth})` };
      }
      if (document.documentElement.scrollWidth > document.documentElement.clientWidth + 1) {
        return { ok: false, error: `モーダル表示中に documentElement が横にはみ出しています (scrollWidth: ${document.documentElement.scrollWidth}, clientWidth: ${document.documentElement.clientWidth})` };
      }
      return { ok: true };
    });

    if (!wpThemeModalEval.ok) {
      await wpThemePopupPage.close();
      throw new Error(`[WordPress テーマ照合 450px 検証エラー] ${wpThemeModalEval.error}`);
    }

    await wpThemePopupPage.click('#closeModalBtn');
    await wpThemePopupPage.click('[data-tab="securityTab"]');
    await wpThemePopupPage.waitForSelector('#securityList .item-row', { timeout: 10000 });

    const wpThemeSecEval = await wpThemePopupPage.evaluate(() => {
      const rows = Array.from(document.querySelectorAll('#securityList .item-row'));
      const matched = rows.filter((r) =>
        (r.querySelector('.item-name')?.textContent || '').includes('WordPress テーマの既知の脆弱性（要確認）')
      );
      if (matched.length !== 1) {
        return { ok: false, error: `セキュリティ一覧の「WordPress テーマの既知の脆弱性（要確認）」が 1 件ではありません (実測: ${matched.length})` };
      }
      if (!matched[0].querySelector('.badge.sev-low')) {
        return { ok: false, error: '指摘の重大度バッジが low (.sev-low) ではありません' };
      }
      return { ok: true };
    });

    if (!wpThemeSecEval.ok) {
      await wpThemePopupPage.close();
      throw new Error(`[WordPress テーマ照合セキュリティ一覧検証エラー] ${wpThemeSecEval.error}`);
    }

    await wpThemePopupPage.close();
    console.log('  ✓ WordPress テーマ照合 (/wp-themes) 450px 表示検証合格 (詳細モーダル・記録リンク・横はみ出しなし・SEC-WP-THEME-CVE 1件 low)');

    console.log('[e2e-smoke] ✅ 包括的スモークE2Eテスト完全合格！全検証（肯定/否定/エッジケース/CVE文言assert/エクスポート保存/Canary保護）が実機で確認されました。');
  } finally {
    if (context) {
      try {
        await context.close();
      } catch {}
    }
    try {
      fs.rmSync(userDataDir, { recursive: true, force: true });
    } catch {}
    await stopTestServer(serverHandle);
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runSmokeTest().catch((err) => {
    console.error('[e2e-smoke] ❌ スモークテスト失敗:', err);
    process.exit(1);
  });
}
