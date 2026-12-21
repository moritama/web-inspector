// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * 国内 CMS（EC-CUBE・Movable Type・baserCMS・a-blog cms）の検出の受け入れテスト（H5・H6・§4.1・§6 T02）
 * (tests/domestic-cms-detection.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.5/design/T02.md
 *
 * HTML を happy-dom に入れ、content-script の extractDomSignals で集めたシグナルを検出エンジンに渡す（実際の経路と同じ）。
 * - 強い手がかり 1 つだけで確信度 50% 以上（一覧に出る）。補助の手がかりだけでは 50% 未満（一覧に出ない）
 * - generator の版（Movable Type）。版が無ければ版なし
 * - PHP との連動（EC-CUBE・baserCMS・a-blog cms は Joomla と同じ。Movable Type は連動なし）
 * - §4.1 の陰性の例で検出しない
 * - 照合しない: 脆弱性の表示は「この技術の脆弱性は収録していません」。catalog.json に足さない
 * - WordPress・Drupal・Joomla と、保存済みのスナップショットの検出結果が、新しいルールの有無で変わらない
 * - 候補が複数（2 つの製品・同じ製品の強い手がかりが 2 つ）のときも正しく出る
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

const PRODUCTS = [
  { id: 'ec-cube', name: 'EC-CUBE', impliesPhp: true },
  { id: 'movable-type', name: 'Movable Type', impliesPhp: false },
  { id: 'basercms', name: 'baserCMS', impliesPhp: true },
  { id: 'a-blog-cms', name: 'a-blog cms', impliesPhp: true },
] as const;
const NEW_IDS: readonly string[] = PRODUCTS.map((p) => p.id);
const NEW_NAMES: readonly string[] = PRODUCTS.map((p) => p.name);

const NOT_COVERED_LABEL = 'この技術の脆弱性は収録していません';

/** 指示書 §6 T02 の generator の例「Movable Type Pro 8.0.2」の版（Movable Type の版。この拡張機能の版ではない） */
const MT_VERSION = '8.0.2'; // hygiene-allow: technology-version 指示書 §6 T02 の Movable Type の generator の例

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

/** 一覧に出ない（50% 未満。Cookie のスコープで降格して残る場合も含めて、一覧に無いこと） */
function expectNotListed(results: DetectedTechnology[], name: string): void {
  expect(names(results), `${name} が一覧に出ています`).not.toContain(name);
}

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

describe('T02: 国内 CMS の 4 つのルールが cms のカテゴリにある（H5）', () => {
  it.each(PRODUCTS)('$id（$name）がルールにあり、カテゴリが cms', ({ id, name }) => {
    const rule = ruleById(id);
    expect(rule, `ルール ${id} がありません`).toBeDefined();
    expect(rule!.name).toBe(name);
    expect(rule!.category).toBe('cms');
    expect(rule!.signals.length).toBeGreaterThan(0);
  });

  it('cms.json に 4 つのルールがある（ファイルを直接読む）', () => {
    const raw = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'src', 'detection', 'rules', 'cms.json'), 'utf-8')
    ) as Array<{ id: string }>;
    const ids = raw.map((r) => r.id);
    for (const id of NEW_IDS) {
      expect(ids, `cms.json に ${id} がありません`).toContain(id);
    }
  });

  it('EC-CUBE・baserCMS・a-blog cms の PHP との連動は Joomla と同じ（runtime-dependency・unknown・0.95）。Movable Type は連動なし', () => {
    const joomla = ruleById('joomla');
    expect(joomla?.implies).toBeDefined();
    for (const p of PRODUCTS) {
      const rule = ruleById(p.id);
      expect(rule).toBeDefined();
      if (p.impliesPhp) {
        expect(rule!.implies, `${p.id} の implies`).toEqual(joomla!.implies);
      } else {
        expect(rule!.implies ?? [], `${p.id} の implies`).toEqual([]);
      }
    }
  });

  it('EC-CUBE の CSRF のトークンの meta は meta のシグナルで取らない（content を根拠に入れないため。§4.1）', () => {
    for (const rule of ALL_TECHNOLOGY_RULES) {
      for (const s of rule.signals) {
        if (s.type === 'meta') {
          expect(s.target.toLowerCase(), `${rule.id} の meta のシグナル`).not.toContain('eccube');
          expect(s.target.toLowerCase(), `${rule.id} の meta のシグナル`).not.toContain('csrf');
        }
      }
    }
    const ec = ruleById('ec-cube');
    expect(ec).toBeDefined();
    expect(
      ec!.signals.some((s) => s.type === 'dom' && /eccube-csrf-token/.test(s.target)),
      'EC-CUBE の meta は dom のセレクタ（存在だけ）で取る'
    ).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 2. 強い手がかり 1 つだけで 50% 以上（H6）
// ---------------------------------------------------------------------------

describe('T02: 強い手がかり 1 つだけのページで 50% 以上（H6）', () => {
  it('EC-CUBE: dom meta[name="eccube-csrf-token"] だけ', () => {
    const r = detectPage('<meta name="eccube-csrf-token" content="abcdefghijklmnop">', '<p>shop</p>');
    expectListed(r, 'EC-CUBE');
  });

  it('EC-CUBE: Cookie eccube（host-only）だけ', () => {
    const r = detectPage('', '<p>shop</p>', { cookies: [hostCookie('eccube')] });
    const t = expectListed(r, 'EC-CUBE');
    expect(t.evidence.some((e) => e.type === 'cookie-name' && e.value === 'eccube')).toBe(true);
  });

  it('EC-CUBE: Set-Cookie（Domain 属性なし）の eccube だけ', () => {
    const r = detectPage('', '<p>shop</p>', {
      headers: { 'set-cookie': ['eccube=abc; Path=/; HttpOnly; SameSite=Lax'] },
    });
    expectListed(r, 'EC-CUBE');
  });

  it('Movable Type: 検索フォーム form[action*="mt-search.cgi"] だけ', () => {
    const r = detectPage(
      '',
      '<form method="get" action="https://www.example.test/cgi-bin/mt/mt-search.cgi"><input name="search"><input type="hidden" name="IncludeBlogs" value="1"></form>'
    );
    expectListed(r, 'Movable Type');
  });

  it('Movable Type: meta generator「Movable Type Pro 8.0.2」だけ', () => {
    const r = detectPage('<meta name="generator" content="Movable Type Pro 8.0.2">', '<p>blog</p>');
    expectListed(r, 'Movable Type');
  });

  it('baserCMS: meta generator「basercms」だけ', () => {
    const r = detectPage('<meta name="generator" content="basercms">', '<p>site</p>');
    expectListed(r, 'baserCMS');
  });

  it('baserCMS: meta generator は大文字小文字を問わない（「baserCMS」）', () => {
    const r = detectPage('<meta name="generator" content="baserCMS">', '<p>site</p>');
    expectListed(r, 'baserCMS');
  });

  it('baserCMS: Cookie BASERCMS（host-only）だけ', () => {
    const r = detectPage('', '<p>site</p>', { cookies: [hostCookie('BASERCMS')] });
    expectListed(r, 'baserCMS');
  });

  it('a-blog cms: meta generator「a-blog cms」だけ', () => {
    const r = detectPage('<meta name="generator" content="a-blog cms">', '<p>site</p>');
    expectListed(r, 'a-blog cms');
  });

  it('Cookie が親ドメインだけ（Domain 属性あり）のときは、既存の降格（v1.8.2 T03）が効いて確信度 low になる', () => {
    const r = detectPage('', '<p>shop</p>', { cookies: [domainCookie('eccube')] });
    const t = find(r, 'EC-CUBE');
    // 降格した技術は一覧に残る（cookieScopeDowngraded）。確信度は 50% 未満
    expect(t, 'EC-CUBE（降格）').toBeDefined();
    expect(t!.confidence).toBeLessThan(50);
    expect(t!.confidenceLevel).toBe('low');
    expect(t!.cookieScopeDowngraded).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 3. 補助の手がかりだけでは 50% 未満（H6）
// ---------------------------------------------------------------------------

const ECCUBE_HINTS_HEAD = [
  '<link rel="stylesheet" href="/html/template/default/assets/css/style.css">',
  '<link rel="stylesheet" href="/html/user_data/assets/css/customize.css">',
  '<link rel="icon" href="/html/user_data/assets/img/common/favicon.ico">',
].join('');
const ECCUBE_HINTS_BODY = [
  '<div class="ec-layoutRole__header"><div class="ec-headerNaviRole"><div class="ec-headerNav"><div class="ec-headerNav__item">ログイン</div></div></div></div>',
  '<script src="/html/template/default/assets/js/function.js"></script>',
  '<script src="/html/user_data/assets/js/customize.js"></script>',
].join('');

const MT_HINTS_HEAD = [
  '<link rel="stylesheet" href="/mt-static/support/theme_static/rainier/css/screen.css">',
  '<link rel="preload" as="script" href="/mt-static/mt.js">',
].join('');
const MT_HINTS_BODY = '<script src="/mt-static/mt.js"></script>';

const ABLOG_HINTS_HEAD = [
  '<link rel="stylesheet" href="/themes/system/css/acms.min.css">',
  '<link rel="preload" as="script" href="/themes/system/js/modules.js">',
].join('');
const ABLOG_HINTS_BODY = [
  '<script src="/acms.js?uaGroup=PC&amp;domains=www.example.test" charset="UTF-8" id="acms-js"></script>',
  '<script src="/themes/system/js/modules.js"></script>',
].join('');

describe('T02: 補助の手がかりだけのページで 50% 未満（一覧に出ない。H6）', () => {
  it('EC-CUBE: /html/template/・/html/user_data/ の script・link（stylesheet と icon）と .ec-headerNav をすべて置いても出ない', () => {
    const r = detectPage(ECCUBE_HINTS_HEAD, ECCUBE_HINTS_BODY);
    expectNotListed(r, 'EC-CUBE');
    // PHP も連動で出ない（EC-CUBE が 50% 未満なので）
    expect(find(r, 'PHP')?.inferredFrom).not.toBe('EC-CUBE');
  });

  it('Movable Type: /mt-static/ の script・link だけでは出ない', () => {
    const r = detectPage(MT_HINTS_HEAD, MT_HINTS_BODY);
    expectNotListed(r, 'Movable Type');
  });

  it('a-blog cms: /themes/system/ の link・script と acms.js だけでは出ない', () => {
    const r = detectPage(ABLOG_HINTS_HEAD, ABLOG_HINTS_BODY);
    expectNotListed(r, 'a-blog cms');
  });

  it('3 製品の補助の手がかりを 1 ページにまとめても、4 製品のどれも出ない', () => {
    const r = detectPage(
      ECCUBE_HINTS_HEAD + MT_HINTS_HEAD + ABLOG_HINTS_HEAD,
      ECCUBE_HINTS_BODY + MT_HINTS_BODY + ABLOG_HINTS_BODY
    );
    for (const n of NEW_NAMES) expectNotListed(r, n);
  });

  it('補助の手がかりは、ルールに補助（重み 50 未満）として定義されている', () => {
    // 指示書 §4.1 の補助の列。サンプルの URL・マーカーに当たるシグナルがあり、当たるシグナルの重みがすべて 50 未満
    const samples: Array<{ id: string; type: 'script' | 'link' | 'dom'; value: string }> = [
      { id: 'ec-cube', type: 'script', value: 'https://shop.example.test/html/template/default/assets/js/function.js' },
      { id: 'ec-cube', type: 'link', value: 'https://shop.example.test/html/user_data/assets/css/customize.css' },
      { id: 'ec-cube', type: 'dom', value: '.ec-headerNav' },
      { id: 'movable-type', type: 'script', value: 'https://www.example.test/mt-static/mt.js' },
      { id: 'movable-type', type: 'link', value: 'https://www.example.test/mt-static/support/theme_static/rainier/css/screen.css' },
      { id: 'a-blog-cms', type: 'link', value: 'https://www.example.test/themes/system/css/acms.min.css' },
      { id: 'a-blog-cms', type: 'script', value: 'https://www.example.test/themes/system/js/modules.js' },
      { id: 'a-blog-cms', type: 'script', value: 'https://www.example.test/acms.js?uaGroup=PC' },
    ];
    for (const s of samples) {
      const rule = ruleById(s.id);
      expect(rule, s.id).toBeDefined();
      const hits = rule!.signals.filter(
        (sig) => sig.type === s.type && typeof sig.pattern === 'string' && new RegExp(sig.pattern, 'i').test(s.value)
      );
      expect(hits.length, `${s.id} の ${s.type} の補助 ${s.value} に当たるシグナルがありません`).toBeGreaterThan(0);
      for (const h of hits) {
        expect(h.weight, `${s.id} の ${s.type} ${s.value} の重み`).toBeLessThan(50);
      }
    }
  });
});

// ---------------------------------------------------------------------------
// 4. generator の版（Movable Type）
// ---------------------------------------------------------------------------

describe('T02: Movable Type の generator の版（H5・§6 T02）', () => {
  it('「Movable Type Pro 8.0.2」→ 版 8.0.2', () => {
    const r = detectPage('<meta name="generator" content="Movable Type Pro 8.0.2">', '<p>blog</p>');
    const t = expectListed(r, 'Movable Type');
    expect(t.version).toBe(MT_VERSION);
  });

  it('「Movable Type」（版なし）→ 版なし', () => {
    const r = detectPage('<meta name="generator" content="Movable Type">', '<p>blog</p>');
    const t = expectListed(r, 'Movable Type');
    expect(t.version ?? null).toBeNull();
  });

  it('「Movable Type Pro」（版を隠している）→ 検出し、版なし', () => {
    const r = detectPage('<meta name="generator" content="Movable Type Pro">', '<p>blog</p>');
    const t = expectListed(r, 'Movable Type');
    expect(t.version ?? null).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 5. PHP との連動
// ---------------------------------------------------------------------------

describe('T02: PHP との連動（Joomla と同じ。§4.1）', () => {
  const cases: Array<{ name: string; head: string; cookies?: InspectedCookieInfo[] }> = [
    { name: 'EC-CUBE', head: '<meta name="eccube-csrf-token" content="abcdefghijklmnop">' },
    { name: 'baserCMS', head: '<meta name="generator" content="basercms">' },
    { name: 'a-blog cms', head: '<meta name="generator" content="a-blog cms">' },
  ];

  it.each(cases)('$name を検出すると PHP が連動（runtime-dependency・unknown）で出る', ({ name, head, cookies }) => {
    const r = detectPage(head, '<p>site</p>', { cookies });
    expectListed(r, name);
    const php = find(r, 'PHP');
    expect(php, 'PHP が連動で出ていません').toBeDefined();
    expect(php!.detectionMethod).toBe('inferred');
    expect(php!.inferredFrom).toBe(name);
    expect(php!.implicationType).toBe('runtime-dependency');
    expect(php!.runtimeStatus).toBe('unknown');
  });

  it('Movable Type だけのページでは PHP を連動で出さない（連動なし）', () => {
    const r = detectPage('<meta name="generator" content="Movable Type Pro 8.0.2">', '<p>blog</p>');
    expectListed(r, 'Movable Type');
    expect(find(r, 'PHP')).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 6. §4.1 の陰性の例
// ---------------------------------------------------------------------------

describe('T02: §4.1 の陰性の例で検出しない', () => {
  it('本文（見出し・段落・title）に「EC-CUBE」の文字があるだけでは EC-CUBE を出さない', () => {
    const r = detectPage(
      '<title>EC-CUBE の使い方</title>',
      '<h1>EC-CUBE で作るネットショップ</h1><h2>EC-CUBE 4 の紹介</h2><p>EC-CUBE と eccube の比較記事です。</p>'
    );
    expectNotListed(r, 'EC-CUBE');
  });

  it('見出し（h1・h2）に meta の名前「eccube-csrf-token」や「mt-search.cgi」「ec-headerNav」の文字があるだけでは、EC-CUBE も Movable Type も出さない', () => {
    // dom のシグナルは要素のテキスト（h1・h2）とも照合されるので、本文の文字だけで強い手がかりにならないこと（§4.1 の陰性の趣旨）
    const r = detectPage(
      '<title>eccube-csrf-token と mt-search.cgi の解説</title>',
      [
        '<h1>EC-CUBE の eccube-csrf-token と Movable Type の mt-search.cgi の解説</h1>',
        '<h2>eccube-csrf-token</h2>',
        '<h2>mt-search.cgi</h2>',
        '<h2>ec-headerNav</h2>',
        '<p>meta name="eccube-csrf-token" の content にはトークンが入ります。form の action は /cgi-bin/mt/mt-search.cgi です。</p>',
      ].join('')
    );
    expectNotListed(r, 'EC-CUBE');
    expectNotListed(r, 'Movable Type');
  });

  it('Cookie eccube_test（完全一致でない）では EC-CUBE を出さない', () => {
    const r = detectPage('', '<p>shop</p>', { cookies: [hostCookie('eccube_test')] });
    expect(find(r, 'EC-CUBE')).toBeUndefined();
  });

  it('generator「Movable Typewriter」では Movable Type を出さない', () => {
    const r = detectPage('<meta name="generator" content="Movable Typewriter">', '<p>blog</p>');
    expectNotListed(r, 'Movable Type');
  });

  it('MovableType.net のサイト内検索の script（site-search.movabletype.net）では Movable Type を出さない', () => {
    const r = detectPage(
      '',
      '<div id="mtnet-search"></div><script src="https://site-search.movabletype.net/js/mtsearch.js" async></script>'
    );
    expectNotListed(r, 'Movable Type');
  });

  it('/themes/ だけ（/themes/system/ でない）では a-blog cms を出さない', () => {
    const r = detectPage(
      '<link rel="stylesheet" href="/themes/site2026/css/style.css">',
      '<script src="/themes/site2026/js/main.js"></script>'
    );
    expectNotListed(r, 'a-blog cms');
  });

  it('WordPress の /wp-content/themes/ では a-blog cms を出さず、WordPress は出る', () => {
    const r = detectPage(
      '<meta name="generator" content="WordPress 6.4.3"><link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.0">',
      '<script src="/wp-content/themes/twentytwentyfour/assets/js/main.js"></script>'
    );
    expectNotListed(r, 'a-blog cms');
    expectListed(r, 'WordPress');
  });

  it('手がかりの無いページでは 4 製品のどれも出ない', () => {
    const r = detectPage('<meta name="generator" content="Hugo 0.120.0">', '<main><h1>Hello</h1></main>');
    for (const n of NEW_NAMES) expect(find(r, n), n).toBeUndefined();
  });
});

// ---------------------------------------------------------------------------
// 7. 候補が複数
// ---------------------------------------------------------------------------

describe('T02: 候補が複数のとき', () => {
  it('EC-CUBE の強い手がかりが 2 つ（meta と Cookie）: EC-CUBE は 1 件で、根拠に両方がある', () => {
    const r = detectPage('<meta name="eccube-csrf-token" content="abcdefghijklmnop">', '<p>shop</p>', {
      cookies: [hostCookie('eccube')],
    });
    const list = r.filter((t) => t.technology === 'EC-CUBE');
    expect(list).toHaveLength(1);
    const t = list[0];
    expect(t.confidence).toBeGreaterThanOrEqual(50);
    expect(t.evidence.some((e) => e.type === 'cookie-name')).toBe(true);
    expect(t.evidence.some((e) => e.type !== 'cookie-name')).toBe(true);
  });

  it('EC-CUBE と baserCMS の手がかりが同じページに: 両方出て、PHP は 1 件だけ', () => {
    const r = detectPage(
      '<meta name="eccube-csrf-token" content="abcdefghijklmnop"><meta name="generator" content="basercms">',
      '<p>site</p>'
    );
    expectListed(r, 'EC-CUBE');
    expectListed(r, 'baserCMS');
    expect(r.filter((t) => t.technology === 'PHP')).toHaveLength(1);
  });

  it('generator が 2 つ（Movable Type と a-blog cms）: 両方出て、Movable Type の版は取れる', () => {
    const r = detectPage(
      '<meta name="generator" content="Movable Type Pro 8.0.2"><meta name="generator" content="a-blog cms">',
      '<p>site</p>'
    );
    expect(expectListed(r, 'Movable Type').version).toBe(MT_VERSION);
    expectListed(r, 'a-blog cms');
  });

  it('4 製品の強い手がかりを 1 ページにまとめると、4 製品がそれぞれ 1 件ずつ出る', () => {
    const r = detectPage(
      '<meta name="eccube-csrf-token" content="abcdefghijklmnop"><meta name="generator" content="basercms"><meta name="generator" content="a-blog cms">',
      '<form action="/cgi-bin/mt/mt-search.cgi"><input name="search"></form>',
      { cookies: [hostCookie('eccube'), hostCookie('BASERCMS')] }
    );
    for (const n of NEW_NAMES) {
      expectListed(r, n);
      expect(r.filter((t) => t.technology === n), n).toHaveLength(1);
    }
  });
});

// ---------------------------------------------------------------------------
// 8. 照合しない（H5）
// ---------------------------------------------------------------------------

describe('T02: 照合しない — 脆弱性の表示は「この技術の脆弱性は収録していません」（H5）', () => {
  const pages: Array<{ label: string; name: string; head: string; body?: string }> = [
    { label: 'EC-CUBE（CSRF の meta）', name: 'EC-CUBE', head: '<meta name="eccube-csrf-token" content="abcdefghijklmnop">' },
    { label: 'Movable Type（generator に版あり）', name: 'Movable Type', head: '<meta name="generator" content="Movable Type Pro 8.0.2">' },
    { label: 'Movable Type（検索フォーム）', name: 'Movable Type', head: '', body: '<form action="/cgi-bin/mt/mt-search.cgi"></form>' },
    { label: 'baserCMS（generator）', name: 'baserCMS', head: '<meta name="generator" content="basercms">' },
    { label: 'a-blog cms（generator）', name: 'a-blog cms', head: '<meta name="generator" content="a-blog cms">' },
  ];

  it.each(pages)('$label', ({ name, head, body }) => {
    const r = detectPage(head, body ?? '<p>site</p>');
    const t = expectListed(r, name);
    expect(t.advisories ?? []).toHaveLength(0);
    const info = resolveTechAdvisoryDisplayInfo(t);
    expect(info.statusLabel).toBe(NOT_COVERED_LABEL);
    expect(info.isLegacyFormat).toBe(false);
    // 「該当なし」「安全」と読める文面にしない
    expect(info.statusLabel).not.toMatch(/該当なし|安全/);
  });

  it('catalog.json の対象製品に 4 製品が無い（キーと別名）', () => {
    const catalog = JSON.parse(
      fs.readFileSync(path.join(REPO_ROOT, 'data', 'advisories', 'catalog.json'), 'utf-8')
    ) as { products: Record<string, { aliases?: string[] }> };
    const keys = Object.keys(catalog.products).map((k) => k.toLowerCase());
    const aliases = Object.values(catalog.products)
      .flatMap((p) => p.aliases ?? [])
      .map((a) => a.toLowerCase());
    const forbidden = [
      ...NEW_IDS,
      ...NEW_NAMES.map((n) => n.toLowerCase()),
      'eccube',
      'movabletype',
      'ablogcms',
      'a-blog',
    ];
    for (const f of forbidden) {
      expect(keys, `catalog.json のキーに ${f}`).not.toContain(f);
      expect(aliases, `catalog.json の別名に ${f}`).not.toContain(f);
    }
  });
});

// ---------------------------------------------------------------------------
// 9. 既存の結果が変わらない（WordPress・Drupal・Joomla・保存済みのスナップショット）
// ---------------------------------------------------------------------------

/** 新しい 4 つのルールを除いたルール（v1.8.4 と同じルールの集合） */
const BASE_RULES: TechnologyRule[] = ALL_TECHNOLOGY_RULES.filter((r) => !NEW_IDS.includes(r.id));

const withoutNew = (results: DetectedTechnology[]): DetectedTechnology[] =>
  results.filter((t) => !NEW_NAMES.includes(t.technology));

describe('T02: WordPress・Drupal・Joomla の検出結果が、新しいルールの有無で変わらない', () => {
  const pages: Array<{ label: string; expectName: string; head: string; body: string }> = [
    {
      label: 'WordPress（generator・wp-includes・wp-content/themes）',
      expectName: 'WordPress',
      head: '<meta name="generator" content="WordPress 6.4.3"><link rel="https://api.w.org/" href="/wp-json/"><link rel="stylesheet" href="/wp-includes/css/dist/block-library/style.min.css?ver=6.4.3"><link rel="stylesheet" href="/wp-content/themes/twentytwentyfour/style.css?ver=1.0">',
      body: '<div class="wp-site-blocks"><h1>Blog</h1></div><script src="/wp-includes/js/wp-embed.min.js?ver=6.4.3"></script><script src="/wp-content/plugins/contact-form-7/includes/js/index.js?ver=5.8.7"></script>',
    },
    {
      label: 'Drupal（generator・data-drupal-*・/core/）',
      expectName: 'Drupal',
      head: '<meta name="generator" content="Drupal 10 (https://www.drupal.org)"><link rel="stylesheet" href="/core/themes/olivero/css/base/base.css">',
      body: '<div data-drupal-messages=""></div><script type="application/json" data-drupal-selector="drupal-settings-json">{}</script><script src="/core/misc/drupal.js"></script>',
    },
    {
      label: 'Joomla（generator・/media/system/js/）',
      expectName: 'Joomla',
      head: '<meta name="generator" content="Joomla! 4.4 - Open Source Content Management">',
      body: '<script src="/media/system/js/core.min.js"></script>',
    },
  ];

  it.each(pages)('$label', ({ expectName, head, body }) => {
    const before = detectPage(head, body, { rules: BASE_RULES });
    const after = detectPage(head, body);
    expectListed(after, expectName);
    for (const n of NEW_NAMES) expect(find(after, n), n).toBeUndefined();
    expect(withoutNew(after)).toEqual(before);
  });
});

describe('T02: 保存済みのスナップショット（tests/fixtures/snapshots/）の検出結果が、新しいルールの有無で変わらない', () => {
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
