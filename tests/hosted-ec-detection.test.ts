// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * ホステッド EC（カラーミーショップ・MakeShop・futureshop・BASE・STORES）の検出の受け入れテスト（H7・§4.2・§6 T03）
 * (tests/hosted-ec-detection.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.5/design/T03.md
 *
 * HTML を happy-dom に入れ、content-script の extractDomSignals で集めたシグナルを検出エンジンに渡す（実際の経路と同じ）。
 * - script / link のホストだけで検出（ホストの境界を確かめる。似たドメイン・パスやクエリの中のドメインでは出ない）
 * - Cookie だけで検出（MakeShop・futureshop・BASE・カラーミーショップ）。親ドメインだけの Cookie は既存の降格で low
 * - 補助の手がかり（MakeShop の tempid・slvd・makeshop_bxslider、futureshop の cma-shopkey、STORES の shop_sid）だけでは出ない
 * - <a href> だけ・画像だけでは出ない
 * - 検出だけ（照合しない）。説明文は「このページで〇〇の利用を検出」の趣旨
 * - Shopify・WordPress・Ruby on Rails と、保存済みのスナップショットの検出結果が、新しいルールの有無で変わらない
 * - 候補が複数（2 つのサービス・同じサービスの手がかりが複数）のときも正しく出る
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { extractDomSignals } from '../src/content/content-script';
import { DetectionEngine } from '../src/detection/engine';
import { ALL_TECHNOLOGY_RULES, TechnologyRule } from '../src/detection/rules';
import { resolveTechAdvisoryDisplayInfo } from '../src/shared/advisory-display';
import type { DetectedTechnology, InspectedCookieInfo } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

// ---------------------------------------------------------------------------
// 設計メモ「実装の方針」で決めた ID と表示名
// ---------------------------------------------------------------------------

const SERVICES = [
  { id: 'colorme-shop', name: 'カラーミーショップ' },
  { id: 'makeshop', name: 'MakeShop' },
  { id: 'futureshop', name: 'futureshop' },
  { id: 'base-ec', name: 'BASE' },
  { id: 'stores', name: 'STORES' },
] as const;
const NEW_IDS: readonly string[] = SERVICES.map((s) => s.id);
const NEW_NAMES: readonly string[] = SERVICES.map((s) => s.name);

const NOT_COVERED_LABEL = 'この技術の脆弱性は収録していません';

const PAGE_URL = 'https://shop.example.test/';
const HOST = 'shop.example.test';

// ---------------------------------------------------------------------------
// 共通の関数
// ---------------------------------------------------------------------------

/** host-only の Cookie（v1.8.2 T03 の降格を受けない） */
function hostCookie(name: string): InspectedCookieInfo {
  return { name, value: 'v', domain: HOST, path: '/', hostOnly: true, secure: true, httpOnly: true };
}

/** 親ドメインの Cookie（Domain 属性あり） */
function domainCookie(name: string): InspectedCookieInfo {
  return { name, value: 'v', domain: '.example.test', path: '/', hostOnly: false, secure: true, httpOnly: true };
}

interface DetectOptions {
  url?: string;
  cookies?: InspectedCookieInfo[];
  headers?: Record<string, string[]>;
  rules?: TechnologyRule[];
}

/** HTML（head と body の中身）を happy-dom に入れ、extractDomSignals → 検出エンジン */
function detectPage(head: string, body: string, opts: DetectOptions = {}): DetectedTechnology[] {
  const url = opts.url ?? PAGE_URL;
  document.head.innerHTML = head;
  document.body.innerHTML = body;
  const dom = extractDomSignals(url);
  const engine = new DetectionEngine(opts.rules);
  return engine.detect({
    url,
    dom,
    network: { url, responseHeaders: opts.headers ?? {}, cookies: opts.cookies ?? [] },
  });
}

/** スナップショットなどの HTML 文書全体を入れて検出 */
function detectDocument(
  html: string,
  url: string,
  headers: Record<string, string[]>,
  cookies: InspectedCookieInfo[],
  rules?: TechnologyRule[]
): DetectedTechnology[] {
  document.documentElement.innerHTML = html;
  const dom = extractDomSignals(url);
  return new DetectionEngine(rules).detect({ url, dom, network: { url, responseHeaders: headers, cookies } });
}

const find = (results: DetectedTechnology[], name: string): DetectedTechnology | undefined =>
  results.find((t) => t.technology === name);

const names = (results: DetectedTechnology[]): string[] => results.map((t) => t.technology);

/** 一覧に出ていて、確信度が 50% 以上 */
function expectListed(results: DetectedTechnology[], name: string): DetectedTechnology {
  const t = find(results, name);
  expect(t, `${name} が一覧にありません（検出結果: ${names(results).join(', ')}）`).toBeDefined();
  expect(t!.confidence).toBeGreaterThanOrEqual(50);
  return t!;
}

/** 一覧に出ない */
function expectNotListed(results: DetectedTechnology[], name: string): void {
  expect(names(results), `${name} が一覧に出ています`).not.toContain(name);
}

const script = (src: string): string => `<script src="${src}"></script>`;
const stylesheet = (href: string): string => `<link rel="stylesheet" href="${href}">`;

const ruleById = (id: string): TechnologyRule | undefined => ALL_TECHNOLOGY_RULES.find((r) => r.id === id);

// happy-dom が CSS・script の読み込みを無効にしているときのエラー出力を抑える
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
// 1. ルールの定義（cms.json）
// ---------------------------------------------------------------------------

describe('T03: ホステッド EC の 5 つのルールが cms のカテゴリにある（H7）', () => {
  it.each(SERVICES)('$id（$name）がルールにあり、カテゴリが cms', ({ id, name }) => {
    const rule = ruleById(id);
    expect(rule, `ルール ${id} がありません`).toBeDefined();
    expect(rule!.name).toBe(name);
    expect(rule!.category).toBe('cms');
    expect(rule!.signals.length).toBeGreaterThan(0);
  });

  it('cms.json に 5 つのルールがある（ファイルを直接読む）', () => {
    const raw = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'src', 'detection', 'rules', 'cms.json'), 'utf-8')
    ) as Array<{ id: string }>;
    const ids = raw.map((r) => r.id);
    for (const id of NEW_IDS) {
      expect(ids, `cms.json に ${id} がありません`).toContain(id);
    }
  });

  it.each(SERVICES)('$name の説明文は「このページで〇〇の利用を検出」の趣旨で、サイト全体を断定しない（H7）', ({ id }) => {
    const rule = ruleById(id);
    expect(rule).toBeDefined();
    const desc = rule!.description ?? '';
    expect(desc).toContain('このページ');
    expect(desc).toContain('検出');
    expect(desc).not.toMatch(/このサイトは|サイト全体|該当なし|安全/);
  });

  it('ホステッド EC はほかの技術を連動で出さない（implies なし）', () => {
    for (const id of NEW_IDS) {
      expect(ruleById(id)?.implies ?? [], id).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------
// 2. script / link のホストだけで検出（§4.2・§6 T03）
// ---------------------------------------------------------------------------

describe('T03: script / link のホストだけで検出（50% 以上）', () => {
  const cases: Array<{ label: string; name: string; head?: string; body?: string }> = [
    { label: 'カラーミーショップ: script（shop-pro.jp）', name: 'カラーミーショップ', body: script('https://shop-pro.jp/js/cart.js') },
    { label: 'カラーミーショップ: script（shop-pro.jp のサブドメイン）', name: 'カラーミーショップ', body: script('https://example-test.shop-pro.jp/js/cart.js') },
    { label: 'カラーミーショップ: link（shop-pro.jp）', name: 'カラーミーショップ', head: stylesheet('https://shop-pro.jp/css/shop.css') },
    { label: 'カラーミーショップ: link（shop-pro.jp のサブドメイン）', name: 'カラーミーショップ', head: stylesheet('https://example-test.shop-pro.jp/css/shop.css') },
    { label: 'MakeShop: script（makeshop.jp のサブドメイン）', name: 'MakeShop', body: script('https://example-test.makeshop.jp/js/common.js') },
    { label: 'MakeShop: link（makeshop.jp のサブドメイン）', name: 'MakeShop', head: stylesheet('https://example-test.makeshop.jp/css/common.css') },
    { label: 'futureshop: script（future-shop.jp のサブドメイン）', name: 'futureshop', body: script('https://example-test.future-shop.jp/js/fs.js') },
    { label: 'futureshop: script（future-shop.net のサブドメイン）', name: 'futureshop', body: script('https://example-test.future-shop.net/js/fs.js') },
    { label: 'BASE: script（thebase.in）', name: 'BASE', body: script('https://thebase.in/js/shop.js') },
    { label: 'BASE: script（thebase.in のサブドメイン）', name: 'BASE', body: script('https://example-test.thebase.in/js/shop.js') },
    { label: 'BASE: link（thebase.in）', name: 'BASE', head: stylesheet('https://thebase.in/css/shop.css') },
    { label: 'BASE: link（thebase.in のサブドメイン）', name: 'BASE', head: stylesheet('https://example-test.thebase.in/css/shop.css') },
    { label: 'STORES: script（st-cdn.net）', name: 'STORES', body: script('https://st-cdn.net/js/shop.js') },
    { label: 'STORES: link（st-cdn.net）', name: 'STORES', head: stylesheet('https://st-cdn.net/css/shop.css') },
  ];

  it.each(cases)('$label', ({ name, head, body }) => {
    const r = detectPage(head ?? '', body ?? '<p>shop</p>');
    const t = expectListed(r, name);
    // 根拠は script / link の URL
    expect(t.evidence.some((e) => e.type === 'script-url' || e.type === 'css-url' || e.type === 'link')).toBe(true);
    // ほかの 4 つのサービスは出ない
    for (const other of NEW_NAMES.filter((n) => n !== name)) expectNotListed(r, other);
  });

  it('プロトコル相対（//）と大文字のホストでも検出する', () => {
    const r = detectPage('', script('//EXAMPLE-TEST.THEBASE.IN/js/shop.js'));
    expectListed(r, 'BASE');
  });
});

// ---------------------------------------------------------------------------
// 3. ホストの境界（似たドメイン・パスやクエリの中のドメイン）では出ない
// ---------------------------------------------------------------------------

describe('T03: ホストの境界の陰性（似たドメインでは出ない。§4.2）', () => {
  const negatives: Array<{ name: string; urls: string[] }> = [
    {
      name: 'カラーミーショップ',
      urls: [
        'https://notshop-pro.jp/js/cart.js',
        'https://xshop-pro.jp/js/cart.js',
        'https://shop-pro.jp.example.test/js/cart.js',
        'https://shop-pro.jpx.example.test/js/cart.js',
        'https://cdn.example.test/shop-pro.jp/js/cart.js',
        'https://cdn.example.test/js/cart.js?ref=https://shop-pro.jp/',
      ],
    },
    {
      name: 'MakeShop',
      urls: [
        'https://xmakeshop.jp/js/common.js',
        'https://example-test.xmakeshop.jp/js/common.js',
        'https://makeshop.jp.example.test/js/common.js',
        'https://example-test.makeshop.jp.example.test/js/common.js',
        'https://cdn.example.test/example-test.makeshop.jp/js/common.js',
        'https://cdn.example.test/js/common.js?ref=https://example-test.makeshop.jp/',
      ],
    },
    {
      name: 'futureshop',
      urls: [
        'https://xfuture-shop.jp/js/fs.js',
        'https://example-test.xfuture-shop.net/js/fs.js',
        'https://example-test.future-shop.jp.example.test/js/fs.js',
        'https://example-test.future-shop.network/js/fs.js',
        'https://example-test.future-shop.jpn.example.test/js/fs.js',
        'https://cdn.example.test/example-test.future-shop.jp/js/fs.js',
      ],
    },
    {
      name: 'BASE',
      urls: [
        'https://notthebase.in/js/shop.js',
        'https://thebase.in.example.test/js/shop.js',
        'https://example-test.thebase.info/js/shop.js',
        'https://thebase.com.example.test/js/shop.js',
        'https://cdn.example.test/thebase.in/js/shop.js',
        'https://cdn.example.test/js/shop.js?ref=https://thebase.in/',
      ],
    },
    {
      name: 'STORES',
      urls: [
        'https://xst-cdn.net/js/shop.js',
        'https://st-cdn.net.example.test/js/shop.js',
        'https://st-cdn.network/js/shop.js',
        'https://cdn.example.test/st-cdn.net/js/shop.js',
        'https://cdn.example.test/js/shop.js?ref=https://st-cdn.net/',
      ],
    },
  ];

  for (const { name, urls } of negatives) {
    it.each(urls)(`${name}: script %s では出ない`, (u) => {
      const r = detectPage('', script(u));
      expect(find(r, name), `${u} で ${name}`).toBeUndefined();
    });
    it.each(urls)(`${name}: link %s では出ない`, (u) => {
      const r = detectPage(stylesheet(u), '<p>shop</p>');
      expect(find(r, name), `${u} で ${name}`).toBeUndefined();
    });
  }

  it('似たドメインをすべて 1 ページに置いても、5 つのサービスのどれも出ない', () => {
    const all = negatives.flatMap((n) => n.urls);
    const r = detectPage(all.map(stylesheet).join(''), all.map(script).join(''));
    for (const n of NEW_NAMES) expect(find(r, n), n).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 4. Cookie だけで検出（MakeShop・futureshop・BASE・カラーミーショップ）
// ---------------------------------------------------------------------------

describe('T03: Cookie だけで検出（host-only の Cookie。§4.2・§6 T03）', () => {
  const cases: Array<{ name: string; cookie: string }> = [
    { name: 'カラーミーショップ', cookie: 'colorme_session' },
    { name: 'MakeShop', cookie: 'exampletest_mssvti' },
    { name: 'futureshop', cookie: '__fs_u_t' },
    { name: 'futureshop', cookie: '__fs_c_s' },
    { name: 'BASE', cookie: 'THEBASE_V1' },
  ];

  it.each(cases)('$name: Cookie $cookie だけ', ({ name, cookie }) => {
    const r = detectPage('', '<p>shop</p>', { cookies: [hostCookie(cookie)] });
    const t = expectListed(r, name);
    expect(t.evidence.some((e) => e.type === 'cookie-name' && e.name === cookie)).toBe(true);
    for (const other of NEW_NAMES.filter((n) => n !== name)) expectNotListed(r, other);
  });

  it('Set-Cookie（Domain 属性なし）の Cookie だけでも検出する（BASE の THEBASE_V1）', () => {
    const r = detectPage('', '<p>shop</p>', {
      headers: { 'set-cookie': ['THEBASE_V1=abc; Path=/; HttpOnly; SameSite=Lax'] },
    });
    expectListed(r, 'BASE');
  });

  it('Cookie の値は根拠に残さない（名前だけ）', () => {
    const marker = 'T03-cookie-value-marker-0123456789';
    const r = detectPage('', '<p>shop</p>', {
      cookies: [{ ...hostCookie('colorme_session'), value: marker }],
    });
    const t = expectListed(r, 'カラーミーショップ');
    expect(JSON.stringify(t)).not.toContain(marker);
  });
});

describe('T03: Cookie の名前の境界の陰性', () => {
  const negatives: Array<{ name: string; cookies: string[] }> = [
    { name: 'カラーミーショップ', cookies: ['mycolorme_session', 'colorme', 'colormeshop'] },
    { name: 'MakeShop', cookies: ['mssvti', 'exampletest_mssvti_x', 'exampletest_mssvtix'] },
    { name: 'futureshop', cookies: ['__fs_u_t_x', 'x__fs_c_s', '__fs_x', 'fs_u_t'] },
    { name: 'BASE', cookies: ['THEBASE_V10', 'XTHEBASE_V1', 'THEBASE_V1_test', 'THEBASE'] },
  ];

  for (const { name, cookies } of negatives) {
    it.each(cookies)(`${name}: Cookie %s では出ない`, (c) => {
      const r = detectPage('', '<p>shop</p>', { cookies: [hostCookie(c)] });
      expect(find(r, name), `${c} で ${name}`).toBeUndefined();
    });
  }
});

describe('T03: Cookie が親ドメインだけ（Domain 属性あり）のときは、既存の降格（v1.8.2 T03）で low になる（§4.2）', () => {
  const cases: Array<{ name: string; cookie: string }> = [
    { name: 'カラーミーショップ', cookie: 'colorme_session' },
    { name: 'MakeShop', cookie: 'exampletest_mssvti' },
    { name: 'futureshop', cookie: '__fs_u_t' },
    { name: 'BASE', cookie: 'THEBASE_V1' },
  ];

  it.each(cases)('$name: 親ドメインの Cookie $cookie だけ → 50% 未満・low・cookieScopeDowngraded', ({ name, cookie }) => {
    const r = detectPage('', '<p>shop</p>', { cookies: [domainCookie(cookie)] });
    const t = find(r, name);
    // 降格した技術は一覧に残る（cookieScopeDowngraded）。確信度は 50% 未満
    expect(t, `${name}（降格）`).toBeDefined();
    expect(t!.confidence).toBeLessThan(50);
    expect(t!.confidenceLevel).toBe('low');
    expect(t!.cookieScopeDowngraded).toBe(true);
  });

  it('Set-Cookie の Domain=.example.test の Cookie だけでも low', () => {
    const r = detectPage('', '<p>shop</p>', {
      headers: { 'set-cookie': ['__fs_c_s=abc; Domain=.example.test; Path=/; Secure'] },
    });
    const t = find(r, 'futureshop');
    expect(t).toBeDefined();
    expect(t!.confidence).toBeLessThan(50);
    expect(t!.confidenceLevel).toBe('low');
  });

  it('親ドメインの Cookie と script のホストがあれば、降格しない（50% 以上）', () => {
    const r = detectPage('', script('https://example-test.shop-pro.jp/js/cart.js'), {
      cookies: [domainCookie('colorme_session')],
    });
    const t = expectListed(r, 'カラーミーショップ');
    expect(t.cookieScopeDowngraded ?? false).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// 5. 補助の手がかりだけでは出ない（§4.2 の補助の列）
// ---------------------------------------------------------------------------

describe('T03: 補助の手がかりだけでは 50% 未満（一覧に出ない）', () => {
  it('STORES: Cookie shop_sid だけでは出ない', () => {
    const r = detectPage('', '<p>shop</p>', { cookies: [hostCookie('shop_sid')] });
    expectNotListed(r, 'STORES');
  });

  it('MakeShop: Cookie tempid・slvd と自サイトの makeshop_bxslider の script・link をすべて置いても出ない', () => {
    const r = detectPage(
      stylesheet('/makeshop_bxslider/jquery.bxslider.css'),
      script('/makeshop_bxslider/jquery.bxslider.min.js'),
      { cookies: [hostCookie('tempid'), hostCookie('slvd')] }
    );
    expectNotListed(r, 'MakeShop');
  });

  it('futureshop: Cookie cma-shopkey だけでは出ない', () => {
    const r = detectPage('', '<p>shop</p>', { cookies: [hostCookie('cma-shopkey')] });
    expectNotListed(r, 'futureshop');
  });

  it('補助の手がかりは、ルールに補助（重み 50 未満）として定義されている', () => {
    const samples: Array<{ id: string; type: 'cookie' | 'script' | 'link'; value: string }> = [
      { id: 'makeshop', type: 'cookie', value: 'tempid' },
      { id: 'makeshop', type: 'cookie', value: 'slvd' },
      { id: 'makeshop', type: 'script', value: 'https://shop.example.test/makeshop_bxslider/jquery.bxslider.min.js' },
      { id: 'futureshop', type: 'cookie', value: 'cma-shopkey' },
      { id: 'stores', type: 'cookie', value: 'shop_sid' },
    ];
    for (const s of samples) {
      const rule = ruleById(s.id);
      expect(rule, s.id).toBeDefined();
      const hits = rule!.signals.filter((sig) => {
        if (sig.type !== s.type) return false;
        const p = typeof sig.pattern === 'string' && sig.pattern ? sig.pattern : sig.target;
        return new RegExp(p, 'i').test(s.value);
      });
      expect(hits.length, `${s.id} の ${s.type} の補助 ${s.value} に当たるシグナルがありません`).toBeGreaterThan(0);
      for (const h of hits) {
        expect(h.weight, `${s.id} の ${s.type} ${s.value} の重み`).toBeLessThan(50);
      }
    }
  });

  it('補助の Cookie は完全一致（tempid_x・myslvd・shop_sid2 は当たらない）', () => {
    const r = detectPage('', '<p>shop</p>', {
      cookies: [hostCookie('tempid_x'), hostCookie('myslvd'), hostCookie('shop_sid2'), hostCookie('cma-shopkey-x')],
    });
    for (const n of NEW_NAMES) expect(find(r, n), n).toBeUndefined();
    // 一覧に出ないだけでなく、Cookie のシグナルの正規表現そのものが当たらないこと
    const rules = ['makeshop', 'stores', 'futureshop'].map((id) => ruleById(id)!);
    for (const rule of rules) {
      for (const sig of rule.signals.filter((s) => s.type === 'cookie')) {
        const p = typeof sig.pattern === 'string' && sig.pattern ? sig.pattern : sig.target;
        for (const c of ['tempid_x', 'myslvd', 'shop_sid2', 'cma-shopkey-x']) {
          expect(new RegExp(p, 'i').test(c), `${rule.id} の Cookie のシグナル ${p} が ${c} に当たる`).toBe(false);
        }
      }
    }
  });
});

// ---------------------------------------------------------------------------
// 6. <a href> だけ・画像だけでは出ない（§4.2 の陰性）
// ---------------------------------------------------------------------------

const SERVICE_URLS = [
  'https://shop-pro.jp/',
  'https://example-test.shop-pro.jp/',
  'https://example-test.makeshop.jp/',
  'https://example-test.future-shop.jp/',
  'https://example-test.future-shop.net/',
  'https://thebase.in/',
  'https://example-test.thebase.in/',
  'https://st-cdn.net/',
];

describe('T03: <a href> だけ・画像だけのページでは出ない（§4.2 の陰性）', () => {
  it('ほかのサイトから 5 つのサービスの店へ張った <a href> だけでは出ない', () => {
    const anchors = SERVICE_URLS.map((u) => `<a href="${u}items/1">お店へ</a>`).join('');
    const r = detectPage('', `<main><h1>おすすめのお店</h1>${anchors}</main>`);
    for (const n of NEW_NAMES) expect(find(r, n), n).toBeUndefined();
  });

  it('WordPress のブログから店へ張った <a href> だけでは出ず、WordPress は出る', () => {
    const anchors = SERVICE_URLS.map((u) => `<a href="${u}">お店</a>`).join('');
    const r = detectPage(
      '<meta name="generator" content="WordPress 6.4.3"><link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.0">',
      `<article>${anchors}</article>`
    );
    expectListed(r, 'WordPress');
    for (const n of NEW_NAMES) expect(find(r, n), n).toBeUndefined();
  });

  it('サービスのドメインの画像（img・srcset）だけでは出ない（img のシグナルは無い）', () => {
    const imgs = SERVICE_URLS.map((u) => `<img src="${u}img/item.png" alt="">`).join('');
    const srcset = `<picture><source srcset="https://example-test.thebase.in/img/a.webp 1x"><img alt=""></picture>`;
    const r = detectPage('', imgs + srcset);
    for (const n of NEW_NAMES) expect(find(r, n), n).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 7. 候補が複数
// ---------------------------------------------------------------------------

describe('T03: 候補が複数のとき', () => {
  it('同じサービスの script が複数のホストから（MakeShop）: MakeShop は 1 件', () => {
    const r = detectPage(
      stylesheet('https://example-test.makeshop.jp/css/common.css'),
      script('https://example-test.makeshop.jp/js/a.js') + script('https://example-test2.makeshop.jp/js/b.js')
    );
    expectListed(r, 'MakeShop');
    expect(r.filter((t) => t.technology === 'MakeShop')).toHaveLength(1);
  });

  it('カラーミーショップの Cookie が 2 つと script: 1 件で、根拠に 2 つの Cookie と script がある', () => {
    const r = detectPage('', script('https://example-test.shop-pro.jp/js/cart.js'), {
      cookies: [hostCookie('colorme_a'), hostCookie('colorme_b')],
    });
    const list = r.filter((t) => t.technology === 'カラーミーショップ');
    expect(list).toHaveLength(1);
    const ev = list[0].evidence;
    expect(ev.some((e) => e.type === 'cookie-name' && e.name === 'colorme_a')).toBe(true);
    expect(ev.some((e) => e.type === 'cookie-name' && e.name === 'colorme_b')).toBe(true);
    expect(ev.some((e) => e.type === 'script-url')).toBe(true);
  });

  it('futureshop の 2 つの Cookie（__fs_u_t・__fs_c_s）: 1 件', () => {
    const r = detectPage('', '<p>shop</p>', { cookies: [hostCookie('__fs_u_t'), hostCookie('__fs_c_s')] });
    expectListed(r, 'futureshop');
    expect(r.filter((t) => t.technology === 'futureshop')).toHaveLength(1);
  });

  it('BASE の script と STORES の link が同じページに: 両方 1 件ずつ出て、ほかの 3 つは出ない', () => {
    const r = detectPage(stylesheet('https://st-cdn.net/css/shop.css'), script('https://example-test.thebase.in/js/shop.js'));
    for (const n of ['BASE', 'STORES']) {
      expectListed(r, n);
      expect(r.filter((t) => t.technology === n), n).toHaveLength(1);
    }
    for (const n of ['カラーミーショップ', 'MakeShop', 'futureshop']) expectNotListed(r, n);
  });

  it('5 つのサービスの手がかりを 1 ページにまとめると、5 つがそれぞれ 1 件ずつ出る', () => {
    const r = detectPage(
      stylesheet('https://st-cdn.net/css/shop.css'),
      [
        script('https://example-test.shop-pro.jp/js/cart.js'),
        script('https://example-test.makeshop.jp/js/common.js'),
        script('https://example-test.future-shop.jp/js/fs.js'),
        script('https://example-test.thebase.in/js/shop.js'),
      ].join(''),
      { cookies: [hostCookie('colorme_session'), hostCookie('exampletest_mssvti'), hostCookie('__fs_u_t'), hostCookie('THEBASE_V1')] }
    );
    for (const n of NEW_NAMES) {
      expectListed(r, n);
      expect(r.filter((t) => t.technology === n), n).toHaveLength(1);
    }
  });

  it('Shopify と BASE が同じページに: 両方出て、Shopify の結果は新しいルールが無いときと同じ', () => {
    const head = stylesheet('https://cdn.shopify.com/s/files/1/0000/0001/t/1/assets/theme.css');
    const body = script('https://cdn.shopify.com/s/files/1/0000/0001/t/1/assets/theme.js') + script('https://example-test.thebase.in/js/shop.js');
    const before = detectPage(head, body, { rules: BASE_RULES });
    const after = detectPage(head, body);
    expectListed(after, 'BASE');
    expect(find(after, 'Shopify')).toEqual(find(before, 'Shopify'));
    expectListed(after, 'Shopify');
  });
});

// ---------------------------------------------------------------------------
// 8. 照合しない（§1・H7）
// ---------------------------------------------------------------------------

describe('T03: 照合しない — 脆弱性の表示は「この技術の脆弱性は収録していません」', () => {
  const pages: Array<{ name: string; body?: string; cookie?: string }> = [
    { name: 'カラーミーショップ', body: script('https://example-test.shop-pro.jp/js/cart.js') },
    { name: 'MakeShop', cookie: 'exampletest_mssvti' },
    { name: 'futureshop', body: script('https://example-test.future-shop.jp/js/fs.js') },
    { name: 'BASE', cookie: 'THEBASE_V1' },
    { name: 'STORES', body: script('https://st-cdn.net/js/shop.js') },
  ];

  it.each(pages)('$name', ({ name, body, cookie }) => {
    const r = detectPage('', body ?? '<p>shop</p>', { cookies: cookie ? [hostCookie(cookie)] : [] });
    const t = expectListed(r, name);
    expect(t.advisories ?? []).toHaveLength(0);
    const info = resolveTechAdvisoryDisplayInfo(t);
    expect(info.statusLabel).toBe(NOT_COVERED_LABEL);
    expect(info.isLegacyFormat).toBe(false);
    expect(info.statusLabel).not.toMatch(/該当なし|安全/);
    // 説明文（検出結果の description）も「このページ」の趣旨
    expect(t.description ?? '').toContain('このページ');
  });

  it('catalog.json の対象製品に 5 つのサービスが無い（キーと別名）', () => {
    const catalog = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'data', 'advisories', 'catalog.json'), 'utf-8')
    ) as { products: Record<string, { aliases?: string[] }> };
    const keys = Object.keys(catalog.products).map((k) => k.toLowerCase());
    const aliases = Object.values(catalog.products)
      .flatMap((p) => p.aliases ?? [])
      .map((a) => a.toLowerCase());
    const forbidden = [...NEW_IDS, ...NEW_NAMES.map((n) => n.toLowerCase()), 'colorme', 'futureshop', 'thebase', 'stores.jp'];
    for (const f of forbidden) {
      expect(keys, `catalog.json のキーに ${f}`).not.toContain(f);
      expect(aliases, `catalog.json の別名に ${f}`).not.toContain(f);
    }
  });
});

// ---------------------------------------------------------------------------
// 9. 既存の結果が変わらない（Shopify・WordPress・Ruby on Rails・保存済みのスナップショット）
// ---------------------------------------------------------------------------

/** 新しい 5 つのルールを除いたルール（T03 の前と同じルールの集合） */
const BASE_RULES: TechnologyRule[] = ALL_TECHNOLOGY_RULES.filter((r) => !NEW_IDS.includes(r.id));

const withoutNew = (results: DetectedTechnology[]): DetectedTechnology[] =>
  results.filter((t) => !NEW_NAMES.includes(t.technology));

// v1.8.7 T05（H11）で Shopify の手がかり（自サイトの /cdn/shop/ の script・link、Cookie _shopify_essential）を足したため、
// シグナルの全体一致から「T03 の前からある 3 つのシグナルが変わらずに残っている」に変えた（設計メモ docs/dev/v1.8.7/design/T05.md）。
describe('T03: Shopify のルールの元の手がかりは変えない（§4.2）', () => {
  it('Shopify のルールの ID・名前・カテゴリと、T03 の前からある 3 つのシグナルが同じ', () => {
    const shopify = ruleById('shopify');
    expect(shopify).toBeDefined();
    expect({ id: shopify!.id, name: shopify!.name, category: shopify!.category }).toEqual({
      id: 'shopify',
      name: 'Shopify',
      category: 'cms',
    });
    expect(shopify!.signals).toEqual(
      expect.arrayContaining([
        { type: 'header', target: 'server', pattern: 'cloudflare.*shopify|Shopify', weight: 90 },
        { type: 'script', target: 'src', pattern: 'cdn\\.shopify\\.com', weight: 90 },
        { type: 'link', target: 'href', pattern: 'cdn\\.shopify\\.com', weight: 85 },
      ])
    );
  });
});

describe('T03: Shopify・WordPress・Ruby on Rails の検出結果が、新しいルールの有無で変わらない', () => {
  const pages: Array<{ label: string; expectName: string; head: string; body: string; headers?: Record<string, string[]> }> = [
    {
      label: 'Shopify（cdn.shopify.com の script・link と server ヘッダー）',
      expectName: 'Shopify',
      head: stylesheet('https://cdn.shopify.com/s/files/1/0000/0001/t/1/assets/theme.css'),
      body: script('https://cdn.shopify.com/s/files/1/0000/0001/t/1/assets/theme.js'),
      headers: { server: ['cloudflare'], 'x-shopid': ['1'] },
    },
    {
      label: 'WordPress（generator・wp-includes・wp-content/themes）',
      expectName: 'WordPress',
      head: '<meta name="generator" content="WordPress 6.4.3"><link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.3"><link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.0">',
      body: '<div class="wp-site-blocks"><h1>Blog</h1></div><script src="/wp-includes/js/wp-embed.min.js?ver=6.4.3"></script>',
    },
    {
      label: 'WooCommerce の店（WordPress）で、店のページに BASE・STORES へのリンクがあるだけ',
      expectName: 'WordPress',
      head: '<meta name="generator" content="WordPress 6.4.3"><link rel="stylesheet" href="/wp-content/plugins/woocommerce/assets/css/woocommerce.css?ver=8.0.0">',
      body: '<a href="https://example-test.thebase.in/">BASE の店</a><a href="https://st-cdn.net/">STORES</a>',
    },
    {
      label: 'Ruby on Rails（csrf-param の meta）と STORES の script（STORES の店で見られる組み合わせ）',
      expectName: 'Ruby on Rails',
      head: '<meta name="csrf-param" content="authenticity_token"><meta name="csrf-token" content="abcdefghijklmnop">',
      body: script('https://st-cdn.net/js/shop.js'),
    },
  ];

  it.each(pages)('$label', ({ expectName, head, body, headers }) => {
    const before = detectPage(head, body, { rules: BASE_RULES, headers });
    const after = detectPage(head, body, { headers });
    expectListed(after, expectName);
    expect(withoutNew(after)).toEqual(before);
  });

  it('Rails と STORES のページで STORES も出る', () => {
    const r = detectPage(
      '<meta name="csrf-param" content="authenticity_token">',
      script('https://st-cdn.net/js/shop.js')
    );
    expectListed(r, 'STORES');
    expectListed(r, 'Ruby on Rails');
  });
});

describe('T03: 保存済みのスナップショット（tests/fixtures/snapshots/）の検出結果が、新しいルールの有無で変わらない', () => {
  const snapshotsDir = path.join(REPO_ROOT, 'tests', 'fixtures', 'snapshots');
  const hosts = fs
    .readdirSync(snapshotsDir)
    .filter((f) => f.endsWith('.json'))
    .map((f) => f.slice(0, -'.json'.length))
    .sort();

  it('スナップショットがある', () => {
    expect(hosts.length).toBeGreaterThan(0);
  });

  it.each(hosts)('%s', (host) => {
    const snap = JSON.parse(fs.readFileSync(path.join(snapshotsDir, `${host}.json`), 'utf-8')) as {
      url: string;
      finalUrl?: string;
      responseHeaders?: Record<string, string[]>;
      cookies?: InspectedCookieInfo[];
      html?: string;
    };
    const url = snap.finalUrl || snap.url;
    const htmlPath = path.join(snapshotsDir, `${host}.html`);
    const html = snap.html || (fs.existsSync(htmlPath) ? fs.readFileSync(htmlPath, 'utf-8') : '');
    const headers = snap.responseHeaders || {};
    const cookies = snap.cookies || [];
    const before = detectDocument(html, url, headers, cookies, BASE_RULES);
    const after = detectDocument(html, url, headers, cookies);
    for (const n of NEW_NAMES) expect(find(after, n), `${host} で ${n}`).toBeUndefined();
    expect(withoutNew(after)).toEqual(before);
  });
});
