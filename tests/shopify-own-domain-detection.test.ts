// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * Shopify の手がかりの追加（自サイトの /cdn/shop/ の script・link、Cookie _shopify_essential）の受け入れテスト
 * （指示書 H11・§6 T05）(tests/shopify-own-domain-detection.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.7/design/T05.md
 *
 * Shopify の店のアセットは、ページを返したドメインの /cdn/shop/ の下から配られる（cdn.shopify.com を使わない店がある）。
 * HTML を happy-dom に入れ、content-script の extractDomSignals で集めたシグナルを検出エンジンに渡す（実際の経路と同じ）。
 *
 * - 陽性: 自サイトの /cdn/shop/ の script だけ・link だけ・Cookie _shopify_essential だけで、それぞれ 50% 以上で出る
 * - 陰性: /cdn/shopping/ の script・link、/cdn/shop/ を指す <a href> だけ、パスの途中やクエリの中の /cdn/shop/、
 *   名前の似た Cookie では出ない
 * - 今の手がかり（cdn.shopify.com・server ヘッダー）は今までどおり
 * - 候補が複数（script と link と Cookie、/cdn/shop/ の script が複数）でも Shopify は 1 件
 * - 検出だけ（Cookie の値を根拠に残さない）
 */

import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { extractDomSignals } from '../src/content/content-script';
import { DetectionEngine } from '../src/detection/engine';
import { ALL_TECHNOLOGY_RULES } from '../src/detection/rules';
import type { DetectedTechnology, InspectedCookieInfo } from '../src/shared/types';

const PAGE_URL = 'https://shop.example.test/products/item-1';
const HOST = 'shop.example.test';
const SHOPIFY = 'Shopify';

function hostCookie(name: string): InspectedCookieInfo {
  return { name, value: 'v', domain: HOST, path: '/', hostOnly: true, secure: true, httpOnly: false } as InspectedCookieInfo;
}

interface DetectOptions {
  url?: string;
  cookies?: InspectedCookieInfo[];
  headers?: Record<string, string[]>;
}

function detectPage(head: string, body: string, opts: DetectOptions = {}): DetectedTechnology[] {
  const url = opts.url ?? PAGE_URL;
  document.head.innerHTML = head;
  document.body.innerHTML = body;
  const dom = extractDomSignals(url);
  return new DetectionEngine().detect({
    url,
    dom,
    network: { url, responseHeaders: opts.headers ?? {}, cookies: opts.cookies ?? [] },
  });
}

const find = (r: DetectedTechnology[], name: string): DetectedTechnology | undefined => r.find((t) => t.technology === name);
const names = (r: DetectedTechnology[]): string[] => r.map((t) => t.technology);

function expectListed(r: DetectedTechnology[], name: string): DetectedTechnology {
  const t = find(r, name);
  expect(t, `${name} が一覧にありません（検出結果: ${names(r).join(', ')}）`).toBeDefined();
  expect(t!.confidence).toBeGreaterThanOrEqual(50);
  return t!;
}

function expectNotDetected(r: DetectedTechnology[], name: string): void {
  expect(find(r, name), `${name} が出ています（検出結果: ${names(r).join(', ')}）`).toBeUndefined();
}

const script = (src: string): string => `<script type="text/plain" src="${src}"></script>`;
const stylesheet = (href: string): string => `<link rel="stylesheet" href="${href}">`;

let originalConsoleError: typeof console.error;
beforeAll(() => {
  originalConsoleError = console.error;
  console.error = (...args: unknown[]) => {
    const first = args[0];
    const msg =
      first && typeof first === 'object' && 'message' in (first as Record<string, unknown>)
        ? String((first as Record<string, unknown>).message)
        : String(first ?? '');
    if (/loading is disabled/i.test(msg)) return;
    originalConsoleError(...args);
  };
});
afterAll(() => {
  console.error = originalConsoleError;
});

// ---------------------------------------------------------------------------
// 1. 陽性
// ---------------------------------------------------------------------------

describe('T05 H11: 自サイトの /cdn/shop/ の script・link で Shopify を検出（陽性）', () => {
  const scriptCases = [
    '/cdn/shop/t/1/assets/theme.js',
    '/cdn/shop/t/12/assets/global.js?v=1234567890',
    'https://shop.example.test/cdn/shop/t/1/assets/theme.js',
    '//shop.example.test/cdn/shop/t/1/assets/theme.js',
    // Liquid の asset_url の形（/cdn/shop/t/<テーマ>/assets/…?v=…）。ページと同じホスト（ほかのホストはテストで決めない）
    'https://shop.example.test/cdn/shop/t/4/assets/cart.js?v=1',
  ];

  it.each(scriptCases)('script %s だけ → Shopify（50% 以上）', (src) => {
    const r = detectPage('', script(src));
    const t = expectListed(r, SHOPIFY);
    expect(t.evidence.some((e) => e.type === 'script-url')).toBe(true);
  });

  const linkCases = [
    '/cdn/shop/t/1/assets/base.css',
    '/cdn/shop/t/1/assets/base.css?v=1234567890',
    'https://shop.example.test/cdn/shop/files/theme.css',
  ];

  it.each(linkCases)('link %s だけ → Shopify（50% 以上）', (href) => {
    const r = detectPage(stylesheet(href), '<p>shop</p>');
    const t = expectListed(r, SHOPIFY);
    expect(t.evidence.some((e) => e.type === 'css-url' || e.type === 'link')).toBe(true);
  });

  it('/cdn/shop/ の script は大文字・小文字を問わずホストを解釈する（ページと同じホストの大文字表記）', () => {
    const r = detectPage('', script('https://SHOP.EXAMPLE.TEST/cdn/shop/t/1/assets/theme.js'));
    expectListed(r, SHOPIFY);
  });
});

describe('T05 H11: Cookie _shopify_essential で Shopify を検出（陽性）', () => {
  it('host-only の Cookie _shopify_essential だけ → Shopify（50% 以上）、根拠は Cookie の名前', () => {
    const r = detectPage('', '<p>shop</p>', { cookies: [hostCookie('_shopify_essential')] });
    const t = expectListed(r, SHOPIFY);
    expect(t.evidence.some((e) => e.type === 'cookie-name' && e.name === '_shopify_essential')).toBe(true);
  });

  it('Set-Cookie（Domain 属性なし）の _shopify_essential だけでも検出する', () => {
    const r = detectPage('', '<p>shop</p>', {
      headers: { 'set-cookie': ['_shopify_essential=abc; Path=/; Secure; HttpOnly; SameSite=Lax'] },
    });
    expectListed(r, SHOPIFY);
  });

  it('Cookie の値は根拠に残さない（名前だけ）', () => {
    const marker = 'T05-shopify-cookie-value-marker-0123456789';
    const r = detectPage('', '<p>shop</p>', { cookies: [{ ...hostCookie('_shopify_essential'), value: marker }] });
    const t = expectListed(r, SHOPIFY);
    expect(JSON.stringify(t)).not.toContain(marker);
  });
});

// ---------------------------------------------------------------------------
// 2. 陰性
// ---------------------------------------------------------------------------

describe('T05 H11: Shopify を検出しない（陰性）', () => {
  const lookalikePaths = [
    '/cdn/shopping/t/1/assets/theme.js',
    'https://shop.example.test/cdn/shopping/assets/app.js',
    '/cdn/shops/t/1/assets/theme.js',
    '/cdn/shop',
    '/assets/cdn/shop/t/1/theme.js',
    '/static/x/cdn/shop/files/a.js',
    '/js/app.js?u=/cdn/shop/t/1/assets/theme.js',
    '/js/app.js#/cdn/shop/t/1/assets/theme.js',
  ];

  it.each(lookalikePaths)('script %s では出ない', (src) => {
    expectNotDetected(detectPage('', script(src)), SHOPIFY);
  });

  it.each(lookalikePaths.map((p) => p.replace(/\.js/g, '.css')))('link %s では出ない', (href) => {
    expectNotDetected(detectPage(stylesheet(href), '<p>shop</p>'), SHOPIFY);
  });

  it('/cdn/shop/ を指す <a href> だけでは出ない', () => {
    const anchors = [
      '<a href="/cdn/shop/files/catalog.pdf">カタログ</a>',
      '<a href="https://shop.example.test/cdn/shop/t/1/assets/theme.js">theme.js</a>',
      '<a href="https://other-shop.example.test/cdn/shop/files/a.png">別の店</a>',
    ].join('');
    expectNotDetected(detectPage('', `<main>${anchors}</main>`), SHOPIFY);
  });

  it('/cdn/shop/ の画像（img・srcset）だけでは出ない', () => {
    const body =
      '<img src="/cdn/shop/files/item.png" alt="">' +
      '<picture><source srcset="/cdn/shop/files/item.webp 1x"><img alt=""></picture>';
    expectNotDetected(detectPage('', body), SHOPIFY);
  });

  it.each(['_shopify_essentials', 'x_shopify_essential', '_shopify_essential_x', 'shopify_essential', '_shop_app_essential'])(
    'Cookie %s では出ない',
    (name) => {
      expectNotDetected(detectPage('', '<p>shop</p>', { cookies: [hostCookie(name)] }), SHOPIFY);
    }
  );

  it('/cdn/shopping/ の script・link と <a href>、似た Cookie を 1 ページにまとめても出ない', () => {
    const r = detectPage(
      stylesheet('/cdn/shopping/assets/app.css'),
      script('/cdn/shopping/assets/app.js') + '<a href="/cdn/shop/files/a.pdf">a</a>',
      { cookies: [hostCookie('_shopify_essentials'), hostCookie('x_shopify_essential')] }
    );
    expectNotDetected(r, SHOPIFY);
  });
});

// ---------------------------------------------------------------------------
// 3. 今の手がかりは今までどおり
// ---------------------------------------------------------------------------

describe('T05 H11: 今の Shopify の手がかりは今までどおり', () => {
  it('ルールに cdn.shopify.com の script・link と server ヘッダーのシグナルが残っている', () => {
    const rule = ALL_TECHNOLOGY_RULES.find((r) => r.id === 'shopify');
    expect(rule).toBeDefined();
    expect(rule!.name).toBe(SHOPIFY);
    expect(rule!.category).toBe('cms');
    expect(rule!.signals).toEqual(
      expect.arrayContaining([
        expect.objectContaining({ type: 'header', target: 'server', pattern: 'cloudflare.*shopify|Shopify', weight: 90 }),
        expect.objectContaining({ type: 'script', target: 'src', pattern: 'cdn\\.shopify\\.com', weight: 90 }),
        expect.objectContaining({ type: 'link', target: 'href', pattern: 'cdn\\.shopify\\.com', weight: 85 }),
      ])
    );
  });

  it('cdn.shopify.com の script だけでも今までどおり出る', () => {
    expectListed(detectPage('', script('https://cdn.shopify.com/s/files/1/0000/0001/t/1/assets/theme.js')), SHOPIFY);
  });

  it('足した手がかりは script・link・cookie のどれか（dom・header などの新しい種類を足さない）', () => {
    const rule = ALL_TECHNOLOGY_RULES.find((r) => r.id === 'shopify')!;
    const extra = rule.signals.filter((s) => !/cdn\\\.shopify\\\.com|cloudflare\.\*shopify/.test(String(s.pattern ?? '')));
    expect(extra.length).toBeGreaterThan(0);
    for (const s of extra) expect(['script', 'link', 'cookie']).toContain(s.type);
  });
});

// ---------------------------------------------------------------------------
// 4. 候補が複数
// ---------------------------------------------------------------------------

describe('T05 H11: 候補が複数のとき', () => {
  it('/cdn/shop/ の script・link と Cookie が全部あっても Shopify は 1 件で、根拠に 3 種類がある', () => {
    const r = detectPage(stylesheet('/cdn/shop/t/1/assets/base.css'), script('/cdn/shop/t/1/assets/theme.js'), {
      cookies: [hostCookie('_shopify_essential')],
    });
    const list = r.filter((t) => t.technology === SHOPIFY);
    expect(list).toHaveLength(1);
    const ev = list[0].evidence;
    expect(ev.some((e) => e.type === 'script-url')).toBe(true);
    expect(ev.some((e) => e.type === 'css-url' || e.type === 'link')).toBe(true);
    expect(ev.some((e) => e.type === 'cookie-name' && e.name === '_shopify_essential')).toBe(true);
  });

  it('/cdn/shop/ の script が複数でも Shopify は 1 件', () => {
    const r = detectPage(
      '',
      script('/cdn/shop/t/1/assets/theme.js') + script('/cdn/shop/t/1/assets/cart.js') + script('/cdn/shop/t/1/assets/global.js')
    );
    expectListed(r, SHOPIFY);
    expect(r.filter((t) => t.technology === SHOPIFY)).toHaveLength(1);
  });

  it('cdn.shopify.com と自サイトの /cdn/shop/ の両方があっても Shopify は 1 件', () => {
    const r = detectPage(
      stylesheet('https://cdn.shopify.com/s/files/1/0000/0001/t/1/assets/theme.css'),
      script('/cdn/shop/t/1/assets/theme.js')
    );
    expectListed(r, SHOPIFY);
    expect(r.filter((t) => t.technology === SHOPIFY)).toHaveLength(1);
  });

  it('陽性の /cdn/shop/ と陰性の /cdn/shopping/ が同じページに: 出る（陰性が陽性を消さない）', () => {
    const r = detectPage('', script('/cdn/shopping/assets/app.js') + script('/cdn/shop/t/1/assets/theme.js'));
    expectListed(r, SHOPIFY);
  });
});
