/**
 * Web Technology & Security Inspector
 * WordPress のプラグイン・テーマの版の推定（タスク T01。指示書 H1〜H3・§3）
 * (tests/wp-plugin-version-estimate.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T01.md
 *
 * - extractWordPressExtensions(dom, coreVersion?) が、slug ごとに集めたすべての ?ver= から §3.1 の規則で版を推定する
 *   （残りが 1 種類 → estimated、2 種類以上 → unknown＋候補（見つかった順に最大 5）、0 → unknown・候補なし）
 * - §3.3 の表のすべての行（URL の順番を入れ替えても同じ）
 * - 版不明のとき version を持たない。URL エンコードされた値も今までどおり読む
 * - detect() が検出した WordPress の版を coreVersion として渡す。WordPress 以外のサイトには wpPlugins が付かない
 * - 表示（ポップアップ・ダッシュボード・Markdown）: 推定は「推定 x.y.z」、版不明は「版不明」（候補があれば候補も）。
 *   新しい項目を持たない保存済みの履歴は今までどおり（「推定」「版不明」と書かない）
 *
 * ホストはすべて *.example.test の合成データ。版の値は合成の値で、今回の拡張機能の版とは関係ない。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { DetectionEngine, extractWordPressExtensions } from '../src/detection/engine';
import { renderTechModalHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml } from '../src/dashboard/render';
import { generateMarkdownReport } from '../src/export/markdown';
import type { DetectedTechnology, DomSignals, InspectionReport, WpExtensionInfo } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

const H = 'https://wp.example.test';
const P = (slug: string, rest: string): string => `${H}/wp-content/plugins/${slug}/${rest}`;
const T = (slug: string, rest: string): string => `${H}/wp-content/themes/${slug}/${rest}`;
const INC = (rest: string): string => `${H}/wp-includes/${rest}`;

const emptyDom: DomSignals = {
  url: `${H}/`,
  title: 'WP',
  metaTags: [],
  scriptUrls: [],
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: [],
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
};

const domOf = (urls: string[]): DomSignals => ({ ...emptyDom, scriptUrls: urls });

type Ext = WpExtensionInfo;

function run(urls: string[], core?: string | null): { wpPlugins: Ext[]; wpThemes: Ext[] } {
  return core === undefined ? extractWordPressExtensions(domOf(urls)) : extractWordPressExtensions(domOf(urls), core);
}

/** slug（大文字・小文字を区別しない）でプラグインかテーマを探す */
function find(list: Ext[], slug: string): Ext {
  const hits = list.filter((e) => e.name.toLowerCase() === slug.toLowerCase());
  expect(hits.length, `${slug} がちょうど 1 件あること（実際: ${hits.length} 件）`).toBe(1);
  return hits[0];
}

const candidatesOf = (e: Ext): string[] => (Array.isArray(e.versionCandidates) ? [...e.versionCandidates] : []);

/** 推定できた（estimated）こと。候補は持たないか、推定した版だけ */
function expectEstimated(e: Ext, v: string): void {
  expect(e.versionStatus, `${e.name} の versionStatus`).toBe('estimated');
  expect(e.version, `${e.name} の version`).toBe(v);
  expect(candidatesOf(e).filter((c) => c !== v), `${e.name} の候補`).toEqual([]);
}

/** 版不明（unknown）で、version を持たないこと。候補は集合として比べる（順番は別のテストで見る） */
function expectUnknown(e: Ext, candidates: string[] = []): void {
  expect(e.versionStatus, `${e.name} の versionStatus`).toBe('unknown');
  expect(Object.prototype.hasOwnProperty.call(e, 'version'), `${e.name} が version を持たないこと`).toBe(false);
  expect(candidatesOf(e).sort(), `${e.name} の候補`).toEqual([...candidates].sort());
}

/** 配列を 1 つずらした並び（逆順とは別の並べ替え） */
const rotate = <X>(xs: X[]): X[] => (xs.length > 1 ? [...xs.slice(1), xs[0]] : [...xs]);

// ---------------------------------------------------------------------------
// §3.3 の表（すべての行。順番を入れ替えても同じ）
// ---------------------------------------------------------------------------

type Expect = { slug: string; kind: 'plugin' | 'theme'; version: string | null; candidates?: string[] };
interface Row {
  label: string;
  urls: string[];
  core: string | null;
  expect: Expect[];
}

const TABLE: Row[] = [
  {
    label: 'ハッシュと版 → 24.3.1',
    urls: [P('aa', 'build/a.js?ver=6cd6345c25ad7329ab4f'), P('aa', 'build/b.css?ver=24.3.1')],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: '24.3.1' }],
  },
  {
    label: 'lib の下の同梱ライブラリ → 2.3.1',
    urls: [P('aa', 'lib/swiper.min.js?ver=11.0.5'), P('aa', 'js/foo.js?ver=2.3.1')],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: '2.3.1' }],
  },
  {
    label: 'vendor の下の同梱ライブラリ → 1.133.1',
    urls: [P('aa', 'vendor/x/swiper.js?ver=14.0.6'), P('aa', 'build/s.js?ver=1.133.1')],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: '1.133.1' }],
  },
  {
    label: '時刻だけ → 版不明・候補なし',
    urls: [P('aa', 'app.js?ver=1797402700')],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: null }],
  },
  {
    label: '点の無い数字だけ → 版不明・候補なし',
    urls: [P('aa', 'lazysizes.min.js?ver=894')],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: null }],
  },
  {
    label: '本体 7.1.5 と同じ値を除き、残り 3 種類 → 版不明・候補 3 つ',
    urls: [
      P('aa', 'colorbox/colorbox.css?ver=7.1.5'),
      P('aa', 'a.css?ver=1.0.0'),
      P('aa', 'b.js?ver=1.3.9'),
      P('aa', 'c.js?ver=4.0.1'),
    ],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: null, candidates: ['1.0.0', '1.3.9', '4.0.1'] }],
  },
  {
    label: 'v の接頭辞 → v1.2（表示は元の綴り）',
    urls: [P('aa', 'popup.js?ver=v1.2')],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: 'v1.2' }],
  },
  {
    label: '本体の版が分からず、プラグインとテーマが同じ値 → どちらも版不明',
    urls: [P('aa', 'x.js?ver=6.8.1'), T('bb', 'y.css?ver=6.8.1')],
    core: null,
    expect: [
      { slug: 'aa', kind: 'plugin', version: null },
      { slug: 'bb', kind: 'theme', version: null },
    ],
  },
  {
    label: '?ver= が 1 つも無い → 版不明・候補なし',
    urls: [P('aa', 'x.js'), P('aa', 'y.css')],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: null }],
  },
  {
    label: '本体が 24.3.1 ではないとき、24.3.1 だけが 1 slug にある → 24.3.1（陰性。除きすぎない）',
    urls: [P('aa', 'x.js?ver=24.3.1')],
    core: '7.1.5',
    expect: [{ slug: 'aa', kind: 'plugin', version: '24.3.1' }],
  },
];

function checkRow(row: Row, urls: string[]): void {
  const r = run(urls, row.core);
  for (const ex of row.expect) {
    const e = find(ex.kind === 'plugin' ? r.wpPlugins : r.wpThemes, ex.slug);
    if (ex.version === null) expectUnknown(e, ex.candidates ?? []);
    else expectEstimated(e, ex.version);
  }
}

describe('T01 §3.3: 表のすべての行', () => {
  it.each(TABLE)('$label', (row) => {
    checkRow(row, row.urls);
  });

  it.each(TABLE)('$label（URL を逆順にしても同じ）', (row) => {
    checkRow(row, [...row.urls].reverse());
  });

  it.each(TABLE)('$label（URL を 1 つずらしても同じ）', (row) => {
    checkRow(row, rotate(row.urls));
  });

  it.each(TABLE)('$label（script と link に分けて渡しても同じ）', (row) => {
    // 1 つ目を link（stylesheet）に、残りを script に置く。集める元の一覧が違っても結果は同じ
    const [first, ...rest] = row.urls;
    const dom: DomSignals = { ...emptyDom, scriptUrls: rest, linkUrls: [{ rel: 'stylesheet', href: first }] };
    const r = row.core === null ? extractWordPressExtensions(dom, null) : extractWordPressExtensions(dom, row.core);
    for (const ex of row.expect) {
      const e = find(ex.kind === 'plugin' ? r.wpPlugins : r.wpThemes, ex.slug);
      if (ex.version === null) expectUnknown(e, ex.candidates ?? []);
      else expectEstimated(e, ex.version);
    }
  });
});

// ---------------------------------------------------------------------------
// §3.1 規則 1〜3（形で除く）
// ---------------------------------------------------------------------------

describe('T01 §3.1 規則 1〜3: 版の形でないものを除く', () => {
  const EXCLUDED: Array<[string, string]> = [
    ['規則 1: 16 進のハッシュ', '6cd6345c25ad7329ab4f'],
    ['規則 1: ハッシュと日付', '5381c0a3642be76565c7-20240308'],
    ['規則 1: 英字だけ', 'latest'],
    ['規則 1: v が 2 文字', 'vv1.2'],
    ['規則 2: 点の無い数字（ビルド番号）', '894'],
    ['規則 2: 点の無い数字（UNIX 時刻）', '1703232000'],
    ['規則 2: 点の無い数字（日付）', '20240308'],
    ['規則 3: 先頭の数字が 8 桁', '20240308.1'],
  ];

  it.each(EXCLUDED)('%s（%s）は版にも候補にもならない', (_label, value) => {
    const r = run([P('aa', `x.js?ver=${value}`)], '7.1.5');
    expectUnknown(find(r.wpPlugins, 'aa'));
  });

  it.each(EXCLUDED)('%s（%s）は、ほかの版と一緒でも候補に出ず、残りの 1 種類が推定になる', (_label, value) => {
    const r = run([P('aa', `x.js?ver=${value}`), P('aa', 'y.js?ver=3.2.1')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '3.2.1');
  });

  const KEPT: Array<[string, string]> = [
    ['点で区切った数字', '3.2.1'],
    ['点で区切った数字（4 つ）', '2.0.0.1'],
    ['v 1 文字の接頭辞', 'v2.4'],
    ['末尾の -beta1', '2.3.1-beta1'],
    ['末尾の b', '5.8.7b'],
    ['末尾の rc1', '1.0rc1'],
    ['先頭の数字が 7 桁（8 桁未満は除かない）', '1234567.1'],
  ];

  it.each(KEPT)('%s（%s）は推定した版になる（陰性。除きすぎない）', (_label, value) => {
    const r = run([P('aa', `x.js?ver=${value}`)], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), value);
  });
});

// ---------------------------------------------------------------------------
// §3.1 規則 4（本体の版）
// ---------------------------------------------------------------------------

describe('T01 §3.1 規則 4: WordPress 本体の版と同じ値を除く', () => {
  it('coreVersion と同じ値は除き、残りの 1 種類が推定になる', () => {
    const r = run([P('aa', 'x.css?ver=7.1.5'), P('aa', 'y.js?ver=2.0.1')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '2.0.1');
  });

  it('coreVersion と同じ値しか無ければ、版不明・候補なし', () => {
    const r = run([P('aa', 'x.css?ver=7.1.5')], '7.1.5');
    expectUnknown(find(r.wpPlugins, 'aa'));
  });

  it('/wp-includes/ の URL の ?ver= も本体の版として扱う（coreVersion が null）', () => {
    // 6.8.1 を持つ slug は aa の 1 つだけ。「2 つ以上の slug が同じ値」の規則では除かれないので、
    // /wp-includes/ の ?ver= を本体の版として読まないと aa は版不明（候補 2 つ）になる。
    // また本体の版が /wp-includes/ から分かったので、bb と cc が共通で持つ 3.0.0 は除かない（設計メモ 規則 6）。
    const r = run(
      [
        INC('css/dist/block-library/style.min.css?ver=6.8.1'),
        P('aa', 'x.css?ver=6.8.1'),
        P('aa', 'y.js?ver=2.0.0'),
        P('bb', 'z.js?ver=3.0.0'),
        P('cc', 'w.js?ver=3.0.0'),
      ],
      null
    );
    expectEstimated(find(r.wpPlugins, 'aa'), '2.0.0');
    expectEstimated(find(r.wpPlugins, 'bb'), '3.0.0');
    expectEstimated(find(r.wpPlugins, 'cc'), '3.0.0');
  });

  it('/wp-includes/ の URL の ?ver= も本体の版として扱う（coreVersion を省略）', () => {
    const r = run([INC('js/wp-embed.min.js?ver=6.8.1'), P('aa', 'x.css?ver=6.8.1')]);
    expectUnknown(find(r.wpPlugins, 'aa'));
  });

  it('/wp-includes/ の同梱ライブラリ（jQuery）の版は本体の版として扱わない（陰性）', () => {
    const r = run([INC('js/jquery/jquery.min.js?ver=3.7.1'), P('aa', 'x.js?ver=3.7.1')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '3.7.1');
  });

  it('本体がプレリリース（7.2-beta4-65314）のとき、7.2-beta4 と 7.2-beta4-65314 のどちらも除く', () => {
    const r = run(
      [P('aa', 'x.js?ver=7.2-beta4'), P('aa', 'y.js?ver=3.1.0'), P('bb', 'z.js?ver=7.2-beta4-65314'), P('cc', 'w.js?ver=7.2-beta4')],
      '7.2-beta4-65314'
    );
    expectEstimated(find(r.wpPlugins, 'aa'), '3.1.0');
    expectUnknown(find(r.wpPlugins, 'bb'));
    expectUnknown(find(r.wpPlugins, 'cc'));
  });

  it('本体の版が分かっているときは、2 つの slug が同じ値を持っても除かない（陰性）', () => {
    const r = run([P('aa', 'x.js?ver=3.0.0'), P('bb', 'y.js?ver=3.0.0'), T('tt', 'style.css?ver=3.0.0')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '3.0.0');
    expectEstimated(find(r.wpPlugins, 'bb'), '3.0.0');
    expectEstimated(find(r.wpThemes, 'tt'), '3.0.0');
  });

  it.each([
    ['null', null],
    ['省略', undefined],
  ] as Array<[string, string | null | undefined]>)(
    '本体の版が分からない（coreVersion が %s）とき、2 つ以上の slug が同じ値を持てば除く',
    (_label, core) => {
      const r = run([P('aa', 'x.js?ver=6.8.1'), P('aa', 'x2.js?ver=2.0.0'), P('bb', 'y.js?ver=6.8.1'), P('cc', 'z.js?ver=6.8.1')], core);
      expectEstimated(find(r.wpPlugins, 'aa'), '2.0.0');
      expectUnknown(find(r.wpPlugins, 'bb'));
      expectUnknown(find(r.wpPlugins, 'cc'));
    }
  );

  it('本体の版が分からなくても、同じ値が 1 つの slug の中で繰り返されるだけなら除かない（陰性）', () => {
    const r = run([P('aa', 'x.js?ver=6.8.1'), P('aa', 'y.css?ver=6.8.1')], null);
    expectEstimated(find(r.wpPlugins, 'aa'), '6.8.1');
  });

  it('同じ URL が相対（raw）と絶対の両方で集まっても、1 つの slug として数える（陰性）', () => {
    const dom: DomSignals = {
      ...emptyDom,
      rawScriptUrls: ['/wp-content/plugins/aa/x.js?ver=6.8.1'],
      scriptUrls: [P('aa', 'x.js?ver=6.8.1')],
    };
    const r = extractWordPressExtensions(dom, null);
    expectEstimated(find(r.wpPlugins, 'aa'), '6.8.1');
  });
});

// ---------------------------------------------------------------------------
// §3.1 規則 5（同梱ライブラリの置き場所）
// ---------------------------------------------------------------------------

describe('T01 §3.1 規則 5: 同梱ライブラリの置き場所にあるものを除く', () => {
  const FOLDERS = ['lib', 'libs', 'library', 'libraries', 'vendor', 'vendors', 'node_modules', 'third-party', 'bower_components'];

  it.each(FOLDERS)('/plugins/<slug>/%s/ の下の ?ver= は除く', (folder) => {
    const r = run([P('aa', `${folder}/pkg/pkg.min.js?ver=9.9.1`), P('aa', 'js/main.js?ver=2.0.0')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '2.0.0');
  });

  it.each(FOLDERS)('/plugins/<slug>/assets/%s/ のように深いところにあっても除く', (folder) => {
    const r = run([P('aa', `assets/${folder}/pkg.css?ver=9.9.1`)], '7.1.5');
    expectUnknown(find(r.wpPlugins, 'aa'));
  });

  it('テーマにも同じ規則を使う（/themes/<slug>/vendor/ の下は除く）', () => {
    const r = run([T('tt', 'vendor/a.js?ver=9.9.1'), T('tt', 'style.css?ver=3.2.0')], '7.1.5');
    expectEstimated(find(r.wpThemes, 'tt'), '3.2.0');
  });

  it('ファイル名が lib.js・vendor.js のときは除かない（フォルダではない。陰性）', () => {
    const r = run([P('aa', 'js/lib.js?ver=9.9.1'), P('aa', 'vendor.js?ver=2.0.0')], '7.1.5');
    expectUnknown(find(r.wpPlugins, 'aa'), ['9.9.1', '2.0.0']);
  });

  it('フォルダ名が lib を含むだけ（mylib・library-ext）のときは除かない（陰性）', () => {
    const r = run([P('aa', 'mylib/x.js?ver=9.9.1')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '9.9.1');
    const r2 = run([P('bb', 'library-ext/x.js?ver=9.9.2')], '7.1.5');
    expectEstimated(find(r2.wpPlugins, 'bb'), '9.9.2');
  });

  it('/plugins/<slug>/ より前のパスにある lib は見ない（陰性）', () => {
    const r = run([`${H}/lib/wp-content/plugins/aa/x.js?ver=9.9.1`], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '9.9.1');
  });
});

// ---------------------------------------------------------------------------
// 候補（2 種類以上）・複数のプラグイン・slug の大文字小文字・URL エンコード
// ---------------------------------------------------------------------------

describe('T01 §3.1・H2: 候補が 2 種類以上のとき', () => {
  it('2 種類 → 版不明で、候補が 2 つ（多数決で決めない）', () => {
    const r = run([P('aa', 'a.js?ver=2.0.0'), P('aa', 'b.js?ver=2.0.0'), P('aa', 'c.js?ver=2.0.0'), P('aa', 'd.js?ver=3.1.0')], '7.1.5');
    expectUnknown(find(r.wpPlugins, 'aa'), ['2.0.0', '3.1.0']);
  });

  it('候補は見つかった順に並ぶ', () => {
    const r = run([P('aa', 'c.js?ver=4.0.1'), P('aa', 'a.css?ver=1.0.0'), P('aa', 'b.js?ver=1.3.9')], '7.1.5');
    expect(find(r.wpPlugins, 'aa').versionCandidates).toEqual(['4.0.1', '1.0.0', '1.3.9']);
  });

  it('候補は最大 5 つ（7 種類のとき、見つかった順の最初の 5 つ）', () => {
    const vals = ['1.0.1', '1.0.2', '1.0.3', '1.0.4', '1.0.5', '1.0.6', '1.0.7'];
    const r = run(vals.map((v, i) => P('aa', `f${i}.js?ver=${v}`)), '7.1.5');
    const e = find(r.wpPlugins, 'aa');
    expect(e.versionStatus).toBe('unknown');
    expect(Object.prototype.hasOwnProperty.call(e, 'version')).toBe(false);
    expect(e.versionCandidates).toEqual(vals.slice(0, 5));
  });

  it('候補が 1 種類だけ残ったときは推定になり、2 種類以上の候補を持たない', () => {
    const r = run([P('aa', 'a.js?ver=6cd6345c25ad7329ab4f'), P('aa', 'b.js?ver=2.0.0')], '7.1.5');
    const e = find(r.wpPlugins, 'aa');
    expectEstimated(e, '2.0.0');
    expect(candidatesOf(e).length).toBeLessThanOrEqual(1);
  });
});

describe('T01 §3.1: 複数のプラグイン・テーマが同じページにあるとき', () => {
  it('slug ごとに独立して推定する（ほかの slug の値が混ざらない）', () => {
    const r = run(
      [
        P('aa', 'a.js?ver=2.0.0'),
        P('bb', 'b.js?ver=3.0.0'),
        P('bb', 'b2.js?ver=3.1.0'),
        P('cc', 'c.js?ver=1797402700'),
        T('tt', 'style.css?ver=1.4.0'),
        T('tu', 'style.css'),
      ],
      '7.1.5'
    );
    expect(r.wpPlugins.length).toBe(3);
    expect(r.wpThemes.length).toBe(2);
    expectEstimated(find(r.wpPlugins, 'aa'), '2.0.0');
    expectUnknown(find(r.wpPlugins, 'bb'), ['3.0.0', '3.1.0']);
    expectUnknown(find(r.wpPlugins, 'cc'));
    expectEstimated(find(r.wpThemes, 'tt'), '1.4.0');
    expectUnknown(find(r.wpThemes, 'tu'));
  });
});

describe('T01 §3.1: slug は小文字にそろえてまとめる（表示は最初に見つかった綴り）', () => {
  it('大文字と小文字の違う slug は 1 つにまとめ、名前は最初に見つかった綴り', () => {
    const r = run([P('Form-Kit', 'a.js?ver=1.2.3'), P('form-kit', 'b.css?ver=1.2.3')], '7.1.5');
    const hits = r.wpPlugins.filter((e) => e.name.toLowerCase() === 'form-kit');
    expect(hits.length).toBe(1);
    expect(hits[0].name).toBe('Form-Kit');
    expectEstimated(hits[0], '1.2.3');
  });

  it('大文字と小文字の違う slug の値は合わせて推定する（2 種類なら版不明）', () => {
    const r = run([P('Form-Kit', 'a.js?ver=1.2.3'), P('form-kit', 'b.css?ver=1.2.4')], '7.1.5');
    expect(r.wpPlugins.length).toBe(1);
    expectUnknown(r.wpPlugins[0], ['1.2.3', '1.2.4']);
  });

  it('本体の版が分からないとき、大文字と小文字の違いだけの slug は 1 つの slug として数える（陰性）', () => {
    const r = run([P('Form-Kit', 'a.js?ver=6.8.1'), P('form-kit', 'b.css?ver=6.8.1')], null);
    expectEstimated(find(r.wpPlugins, 'form-kit'), '6.8.1');
  });
});

describe('T01: ?ver= の読み方は今までどおり', () => {
  it('URL エンコードされた値（%2E）を読む', () => {
    const r = run([P('aa', 'x.js?ver=1%2E2%2E3')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '1.2.3');
  });

  it('ほかのパラメータの後ろの &ver= も読む', () => {
    const r = run([P('aa', 'x.js?foo=1&ver=2.0.1')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '2.0.1');
  });

  it('URL エンコードされたハッシュも、読んだうえで除く', () => {
    const r = run([P('aa', 'x.js?ver=6cd6345c%2D20240308'), P('aa', 'y.js?ver=2.0.1')], '7.1.5');
    expectEstimated(find(r.wpPlugins, 'aa'), '2.0.1');
  });

  it('壊れたエンコード（%E0%A4%A）でも例外を投げず、版にしない', () => {
    expect(() => run([P('aa', 'x.js?ver=%E0%A4%A')], '7.1.5')).not.toThrow();
    const r = run([P('aa', 'x.js?ver=%E0%A4%A')], '7.1.5');
    expectUnknown(find(r.wpPlugins, 'aa'));
  });

  it('dom が無いときは空の一覧を返す', () => {
    expect(extractWordPressExtensions(undefined, '7.1.5')).toEqual({ wpPlugins: [], wpThemes: [] });
  });
});

// ---------------------------------------------------------------------------
// detect() との結び付き
// ---------------------------------------------------------------------------

describe('T01: detect() が検出した WordPress の版を本体の版として使う', () => {
  const engine = new DetectionEngine();

  it('generator だけで分かった本体の版（7.1.5）と同じ ?ver= を、プラグインの版にしない', () => {
    const dom: DomSignals = {
      ...emptyDom,
      metaTags: [{ name: 'generator', content: 'WordPress 7.1.5' }],
      scriptUrls: [P('aa', 'x.css?ver=7.1.5'), P('aa', 'y.js?ver=2.0.1'), P('bb', 'z.js?ver=7.1.5')],
    };
    const results = engine.detect({ url: `${H}/`, dom });
    const wp = results.find((t) => t.technology === 'WordPress');
    expect(wp).toBeDefined();
    expect(wp?.version).toBe('7.1.5');
    expectEstimated(find(wp?.wpPlugins ?? [], 'aa'), '2.0.1');
    expectUnknown(find(wp?.wpPlugins ?? [], 'bb'));
  });

  it('WordPress 以外のページの結果には wpPlugins・wpThemes が付かない（陰性）', () => {
    const dom: DomSignals = {
      ...emptyDom,
      scriptUrls: [`${H}/assets/js/jquery-3.7.1.min.js?ver=3.7.1`, `${H}/assets/app.js?ver=2.0.1`],
    };
    const results = engine.detect({ url: `${H}/`, dom });
    expect(results.some((t) => t.technology === 'WordPress')).toBe(false);
    for (const t of results) {
      expect(t.wpPlugins, t.technology).toBeUndefined();
      expect(t.wpThemes, t.technology).toBeUndefined();
    }
  });
});

// ---------------------------------------------------------------------------
// 表示（ポップアップ・ダッシュボード・Markdown）
// ---------------------------------------------------------------------------

const BASE_REPORT = JSON.parse(
  fs.readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', 'wordpress-legacy-ga.json'), 'utf-8')
) as InspectionReport;
const BASE_WP = BASE_REPORT.technologies.find((t) => t.technology === 'WordPress') as DetectedTechnology;

function wpWith(plugins?: Ext[], themes?: Ext[]): DetectedTechnology {
  const t: DetectedTechnology = { ...BASE_WP };
  delete t.wpPlugins;
  delete t.wpThemes;
  if (plugins) t.wpPlugins = plugins;
  if (themes) t.wpThemes = themes;
  return t;
}

const popupHtml = (t: DetectedTechnology): string => renderTechModalHtml(t);
const dashboardHtml = (t: DetectedTechnology): string => renderFullTechnologiesHtml([t], BASE_REPORT.coverage, BASE_REPORT.cookies);
/** Markdown のうち、slug を含む行だけ（ほかの節にある「推定」と混ざらないように） */
const markdownLines = (t: DetectedTechnology, slug: string): string =>
  generateMarkdownReport({ ...BASE_REPORT, technologies: [t] })
    .split('\n')
    .filter((l) => l.includes(slug))
    .join('\n');

const SCREENS: Array<[string, (t: DetectedTechnology) => string]> = [
  ['ポップアップ（renderTechModalHtml）', popupHtml],
  ['ダッシュボード（renderFullTechnologiesHtml）', dashboardHtml],
];

describe('T01 表示: 前提（プラグイン・テーマが無ければ「推定」「版不明」は出ない）', () => {
  it.each(SCREENS)('%s', (_label, render) => {
    const html = render(wpWith());
    expect(html).not.toContain('推定');
    expect(html).not.toContain('版不明');
  });
});

describe('T01 表示: 推定できた版は「推定 x.y.z」', () => {
  it.each(SCREENS)('%s: プラグイン', (_label, render) => {
    const html = render(wpWith([{ name: 'wpi-alpha', version: '24.3.1', versionStatus: 'estimated' }]));
    expect(html).toContain('wpi-alpha');
    expect(html).toMatch(/推定\s*(?:<[^>]+>\s*)*24\.3\.1/);
    expect(html).not.toContain('版不明');
  });

  it.each(SCREENS)('%s: テーマ（H3）', (_label, render) => {
    const html = render(wpWith(undefined, [{ name: 'wpi-theme', version: '3.2.0', versionStatus: 'estimated' }]));
    expect(html).toContain('wpi-theme');
    expect(html).toMatch(/推定\s*(?:<[^>]+>\s*)*3\.2\.0/);
  });

  it('Markdown: プラグインとテーマ', () => {
    const t = wpWith(
      [{ name: 'wpi-alpha', version: '24.3.1', versionStatus: 'estimated' }],
      [{ name: 'wpi-theme', version: '3.2.0', versionStatus: 'estimated' }]
    );
    expect(markdownLines(t, 'wpi-alpha')).toMatch(/推定\s*`?\s*24\.3\.1/);
    expect(markdownLines(t, 'wpi-theme')).toMatch(/推定\s*`?\s*3\.2\.0/);
  });
});

describe('T01 表示: 版不明は「版不明」（候補があれば候補も、H2）', () => {
  it.each(SCREENS)('%s: 候補なし', (_label, render) => {
    const html = render(wpWith([{ name: 'wpi-beta', versionStatus: 'unknown' }]));
    expect(html).toContain('wpi-beta');
    expect(html).toContain('版不明');
    expect(html).not.toContain('推定');
  });

  it.each(SCREENS)('%s: 候補 3 つ', (_label, render) => {
    const html = render(
      wpWith([{ name: 'wpi-gamma', versionStatus: 'unknown', versionCandidates: ['1.0.0', '1.3.9', '4.0.1'] }])
    );
    expect(html).toContain('版不明');
    for (const c of ['1.0.0', '1.3.9', '4.0.1']) expect(html).toContain(c);
  });

  it('Markdown: 候補なしと候補あり', () => {
    const t = wpWith([
      { name: 'wpi-beta', versionStatus: 'unknown' },
      { name: 'wpi-gamma', versionStatus: 'unknown', versionCandidates: ['1.0.0', '1.3.9', '4.0.1'] },
    ]);
    const lines = markdownLines(t, 'wpi-gamma');
    expect(lines).toContain('版不明');
    for (const c of ['1.0.0', '1.3.9', '4.0.1']) expect(lines).toContain(c);
    expect(markdownLines(t, 'wpi-beta')).toContain('版不明');
  });

  // テーマの表示はプラグインと別の処理で書かれているため、テーマの版不明（候補なし・候補あり）も確かめる（H3）
  it.each(SCREENS)('%s: テーマの版不明（候補なし・候補 2 つ、H3）', (_label, render) => {
    const html = render(
      wpWith(undefined, [
        { name: 'wpi-theme-nocand', versionStatus: 'unknown' },
        { name: 'wpi-theme-cand', versionStatus: 'unknown', versionCandidates: ['2.4.0', '2.5.1'] },
      ])
    );
    expect(html).toContain('wpi-theme-nocand');
    expect(html).toContain('wpi-theme-cand');
    expect((html.match(/版不明/g) || []).length).toBeGreaterThanOrEqual(2);
    for (const c of ['2.4.0', '2.5.1']) expect(html).toContain(c);
    expect(html).not.toContain('推定');
  });

  it('Markdown: テーマの版不明（候補なし・候補あり、H3）', () => {
    const t = wpWith(undefined, [
      { name: 'wpi-theme-nocand', versionStatus: 'unknown' },
      { name: 'wpi-theme-cand', versionStatus: 'unknown', versionCandidates: ['2.4.0', '2.5.1'] },
    ]);
    expect(markdownLines(t, 'wpi-theme-nocand')).toContain('版不明');
    const lines = markdownLines(t, 'wpi-theme-cand');
    expect(lines).toContain('版不明');
    for (const c of ['2.4.0', '2.5.1']) expect(lines).toContain(c);
    expect(lines).not.toContain('推定');
  });

  it.each(SCREENS)('%s: 推定と版不明が混ざった一覧（候補が複数のプラグインが 2 つ）', (_label, render) => {
    const html = render(
      wpWith([
        { name: 'wpi-alpha', version: '24.3.1', versionStatus: 'estimated' },
        { name: 'wpi-gamma', versionStatus: 'unknown', versionCandidates: ['1.0.0', '1.3.9'] },
        { name: 'wpi-delta', versionStatus: 'unknown', versionCandidates: ['5.0.2', '5.1.0'] },
      ])
    );
    expect(html).toMatch(/推定\s*(?:<[^>]+>\s*)*24\.3\.1/);
    expect((html.match(/版不明/g) || []).length).toBeGreaterThanOrEqual(2);
    for (const c of ['1.0.0', '1.3.9', '5.0.2', '5.1.0']) expect(html).toContain(c);
  });
});

describe('T01 表示: 新しい項目を持たない保存済みの履歴は今までどおり（§5.5）', () => {
  const legacy = wpWith([{ name: 'wpi-old', version: '5.8.7' }, { name: 'wpi-nover' }], [{ name: 'wpi-oldtheme', version: '1.0' }]);

  it.each(SCREENS)('%s: 版はそのまま出て、「推定」「版不明」を書かない', (_label, render) => {
    const html = render(legacy);
    expect(html).toContain('wpi-old');
    expect(html).toContain('5.8.7');
    expect(html).toContain('wpi-nover');
    expect(html).not.toContain('推定');
    expect(html).not.toContain('版不明');
  });

  it('Markdown: 今までと同じ行', () => {
    const md = generateMarkdownReport({ ...BASE_REPORT, technologies: [legacy] });
    expect(md).toContain('- **検出されたプラグイン:** `wpi-old` (ver: `5.8.7`), `wpi-nover`');
    expect(md).toContain('- **検出されたテーマ:** `wpi-oldtheme` (ver: `1.0`)');
  });
});

describe('T01 表示: 値は escapeHtml を通す', () => {
  const MARK = '<img src=x onerror=alert(1)>';

  it.each(SCREENS)('%s: 推定した版・候補・名前', (_label, render) => {
    const html = render(
      wpWith([
        { name: 'wpi-esc', version: MARK, versionStatus: 'estimated' },
        { name: 'wpi-esc2', versionStatus: 'unknown', versionCandidates: [MARK, '1.0.0'] },
      ])
    );
    expect(html).not.toContain(MARK);
    expect(html).not.toMatch(/<img[^>]*onerror/i);
    expect(html).toContain('&lt;img');
  });
});
