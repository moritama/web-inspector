/**
 * Web Technology & Security Inspector
 * WordPress のテーマの版と親子の決め方（タスク T01。指示書 H3・H4・§3.3）
 * (tests/wordpress-theme-resolve.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T01.md
 *
 * resolveWordPressThemes(themes, { styleHeaders, bodyClasses })（名前と形は固定）を、合成の入力で直接呼ぶ。
 * - themes は extractWordPressExtensions の wpThemes と同じ形（WpExtensionInfo[]）
 * - styleHeaders は style.css の読み取りの戻り値（読めなかったものは入れない）
 * - bodyClasses は class 名の配列（htmlSnippets を空白で区切ったもの）
 * 版はどれも合成のテーマの版（拡張の版ではない）。slug も合成。
 */
import { describe, expect, it } from 'vitest';
import { resolveWordPressThemes } from '../src/detection/wordpress-theme';
import type { WpExtensionInfo } from '../src/shared/types';

type StyleHeader = { slug: string; version: string | null; template: string | null };

/** ?ver= の推定で版が取れたテーマ（extractWordPressExtensions の形） */
const est = (name: string, version: string): WpExtensionInfo => ({ name, version, versionStatus: 'estimated' });
/** 版不明のテーマ */
const unk = (name: string, versionCandidates?: string[]): WpExtensionInfo =>
  versionCandidates ? { name, versionStatus: 'unknown', versionCandidates } : { name, versionStatus: 'unknown' };
const sh = (slug: string, version: string | null, template: string | null = null): StyleHeader => ({ slug, version, template });
const CHILD_CLASSES = ['home', 'page', 'wp-theme-p', 'wp-child-theme-c'];

function run(themes: WpExtensionInfo[], styleHeaders: StyleHeader[] = [], bodyClasses: string[] = []): WpExtensionInfo[] {
  return resolveWordPressThemes(themes, { styleHeaders, bodyClasses });
}

function byName(list: WpExtensionInfo[], slug: string): WpExtensionInfo {
  const hits = list.filter((t) => t.name.toLowerCase() === slug.toLowerCase());
  expect(hits.length, `${slug} がちょうど 1 件あること`).toBe(1);
  return hits[0];
}

/** 版が取れている。出どころも確かめる */
function expectVersion(t: WpExtensionInfo, version: string, source: 'style-css' | 'asset-ver'): void {
  expect(t.versionStatus, t.name).toBe('estimated');
  expect(t.version, t.name).toBe(version);
  expect(t.versionSource, t.name).toBe(source);
}

/** 版不明（候補も出さない。版の出どころも無い） */
function expectUnknown(t: WpExtensionInfo): void {
  expect(t.versionStatus, t.name).toBe('unknown');
  expect(t.version ?? null, t.name).toBeNull();
  expect(t.versionCandidates ?? [], t.name).toEqual([]);
  expect(t.versionSource, t.name).toBeUndefined();
}

describe('§3.3 の表（すべての行）', () => {
  it('1: 親 p・子 c とも ?ver=1.0.0、style.css は両方読めた（p 4.2.1、c 1.0.0、Template p）→ p 4.2.1、c 1.0.0（親 p）', () => {
    const r = run([est('p', '1.0.0'), est('c', '1.0.0')], [sh('p', '4.2.1'), sh('c', '1.0.0', 'p')]);
    expect(r.length).toBe(2);
    expectVersion(byName(r, 'p'), '4.2.1', 'style-css');
    expectVersion(byName(r, 'c'), '1.0.0', 'style-css');
    expect(byName(r, 'c').parentTheme).toBe('p');
    expect(byName(r, 'p').parentTheme).toBeUndefined();
  });

  it('2: 同じで、style.css は読めない。class に wp-theme-p wp-child-theme-c → p 版不明、c 1.0.0（親 p）', () => {
    const r = run([est('p', '1.0.0'), est('c', '1.0.0')], [], CHILD_CLASSES);
    expect(r.length).toBe(2);
    expectUnknown(byName(r, 'p'));
    expectVersion(byName(r, 'c'), '1.0.0', 'asset-ver');
    expect(byName(r, 'c').parentTheme).toBe('p');
  });

  it('3: 同じで、style.css も class も無い → p・c とも版不明', () => {
    const r = run([est('p', '1.0.0'), est('c', '1.0.0')], [], ['home', 'page']);
    expect(r.length).toBe(2);
    expectUnknown(byName(r, 'p'));
    expectUnknown(byName(r, 'c'));
    expect(byName(r, 'c').parentTheme).toBeUndefined();
  });

  it('4: p だけ ?ver=1.0.0、class に wp-theme-p wp-child-theme-c（c は URL に出ない）→ p 版不明、c 版不明（親 p）', () => {
    const r = run([est('p', '1.0.0')], [], CHILD_CLASSES);
    expect(r.length).toBe(2);
    expectUnknown(byName(r, 'p'));
    expectUnknown(byName(r, 'c'));
    expect(byName(r, 'c').parentTheme).toBe('p');
  });

  it('4 の変形: c が版なしで一覧にある → p 版不明、c 版不明（親 p）', () => {
    const r = run([est('p', '1.0.0'), unk('c')], [], CHILD_CLASSES);
    expect(r.length).toBe(2);
    expectUnknown(byName(r, 'p'));
    expectUnknown(byName(r, 'c'));
    expect(byName(r, 'c').parentTheme).toBe('p');
  });

  it('5: p ?ver=3.4.5、c ?ver=1.2.0、class あり → p 3.4.5、c 1.2.0（親 p）', () => {
    const r = run([est('p', '3.4.5'), est('c', '1.2.0')], [], CHILD_CLASSES);
    expectVersion(byName(r, 'p'), '3.4.5', 'asset-ver');
    expectVersion(byName(r, 'c'), '1.2.0', 'asset-ver');
    expect(byName(r, 'c').parentTheme).toBe('p');
  });

  it('6: c の style.css だけ読めた（1.2.0、Template p）。p は URL に出ない → c 1.2.0（親 p）、p を版不明で追加', () => {
    const r = run([unk('c')], [sh('c', '1.2.0', 'p')]);
    expect(r.length).toBe(2);
    expectVersion(byName(r, 'c'), '1.2.0', 'style-css');
    expect(byName(r, 'c').parentTheme).toBe('p');
    expectUnknown(byName(r, 'p'));
    expect(byName(r, 'p').parentTheme).toBeUndefined();
  });

  it('7: テーマが 1 つ、?ver=2.1.0、class なし → 2.1.0（今と同じ。出どころは asset-ver）', () => {
    const r = run([est('solo', '2.1.0')]);
    expect(r.length).toBe(1);
    expectVersion(byName(r, 'solo'), '2.1.0', 'asset-ver');
    expect(byName(r, 'solo').parentTheme).toBeUndefined();
  });

  it('8: テーマが 1 つ、?ver= は時刻だけ（版不明）、style.css 2.3.0 → 2.3.0', () => {
    const r = run([unk('solo')], [sh('solo', '2.3.0')]);
    expect(r.length).toBe(1);
    expectVersion(byName(r, 'solo'), '2.3.0', 'style-css');
  });
});

describe('規則 1: style.css の版を優先する（H3）', () => {
  it('?ver= の推定と違っても style.css の版を使う', () => {
    const r = run([est('solo', '9.9.9')], [sh('solo', '2.3.0')]);
    expectVersion(byName(r, 'solo'), '2.3.0', 'style-css');
  });

  it('style.css の版を使ったテーマは versionCandidates を消す', () => {
    const r = run([unk('solo', ['1.0.0', '1.1.0'])], [sh('solo', '2.3.0')]);
    const t = byName(r, 'solo');
    expectVersion(t, '2.3.0', 'style-css');
    expect(Object.prototype.hasOwnProperty.call(t, 'versionCandidates')).toBe(false);
  });

  it('style.css が読めても Version が null なら、今の推定のまま（asset-ver。陰性）', () => {
    const r = run([est('solo', '2.1.0')], [sh('solo', null)]);
    expectVersion(byName(r, 'solo'), '2.1.0', 'asset-ver');
  });

  it('slug は大文字と小文字を区別せずに対応させる', () => {
    const r = run([est('Solo-Theme', '1.0.0')], [sh('solo-theme', '2.3.0')]);
    expect(r.length).toBe(1);
    expectVersion(r[0], '2.3.0', 'style-css');
  });

  it('同じ slug の読み取りが 2 つあり、版が同じなら使う（候補が複数）', () => {
    const r = run([unk('solo')], [sh('solo', '2.3.0'), sh('solo', '2.3.0')]);
    expectVersion(byName(r, 'solo'), '2.3.0', 'style-css');
  });

  it('同じ slug の読み取りが 2 つあり、版が食い違えば style.css の版を使わない（断定しない。候補が複数）', () => {
    const r = run([unk('solo')], [sh('solo', '2.3.0'), sh('solo', '3.0.0')]);
    const t = byName(r, 'solo');
    expect(t.versionSource).not.toBe('style-css');
    expect(t.version ?? null).toBeNull();
  });
});

describe('規則 2・3: 親子の決め方', () => {
  it('Template があれば class より優先する', () => {
    const r = run([unk('c'), est('p', '4.0.0'), est('q', '5.0.0')], [sh('c', '1.2.0', 'p')], ['wp-theme-q', 'wp-child-theme-c']);
    expect(byName(r, 'c').parentTheme).toBe('p');
  });

  it('class の名前は小文字にそろえて比べる（slug が大文字を含む）', () => {
    const r = run([est('Parent-X', '3.4.5'), est('Child-Y', '1.2.0')], [], ['wp-theme-Parent-X', 'wp-child-theme-Child-Y']);
    expect(byName(r, 'child-y').parentTheme?.toLowerCase()).toBe('parent-x');
    const r2 = run([est('Parent-X', '3.4.5'), est('Child-Y', '1.2.0')], [], ['wp-theme-parent-x', 'wp-child-theme-child-y']);
    expect(byName(r2, 'child-y').parentTheme?.toLowerCase()).toBe('parent-x');
  });

  it('子が自分自身を親としていれば無視する（Template が自分の slug）', () => {
    const r = run([unk('solo')], [sh('solo', '2.3.0', 'solo')]);
    expect(r.length).toBe(1);
    expectVersion(byName(r, 'solo'), '2.3.0', 'style-css');
    expect(byName(r, 'solo').parentTheme).toBeUndefined();
  });

  it('子が自分自身を親としていれば無視する（class の wp-theme-x wp-child-theme-x）', () => {
    const r = run([est('x', '2.1.0')], [], ['wp-theme-x', 'wp-child-theme-x']);
    expect(r.length).toBe(1);
    expectVersion(byName(r, 'x'), '2.1.0', 'asset-ver');
    expect(byName(r, 'x').parentTheme).toBeUndefined();
  });

  it('wp-theme-p だけ（子テーマではないサイト）では親子を決めず、テーマを足さない（陰性）', () => {
    const r = run([est('p', '2.1.0')], [], ['home', 'wp-theme-p']);
    expect(r.length).toBe(1);
    expectVersion(byName(r, 'p'), '2.1.0', 'asset-ver');
    expect(byName(r, 'p').parentTheme).toBeUndefined();
  });

  it('class の子テーマが一覧に無ければ版不明で足す（親は一覧にある）', () => {
    const r = run([est('p', '3.4.5')], [], CHILD_CLASSES);
    expect(r.length).toBe(2);
    expect(byName(r, 'c').parentTheme).toBe('p');
    expectUnknown(byName(r, 'c'));
  });

  it('class の親が一覧に無ければ、親を版不明で足す（子は一覧にある）', () => {
    const r = run([est('c', '1.2.0')], [], CHILD_CLASSES);
    expect(r.length).toBe(2);
    expectUnknown(byName(r, 'p'));
    expect(byName(r, 'c').parentTheme).toBe('p');
  });

  it('wp-theme- の class が 2 種類以上あれば、class からは親子を決めない（候補が複数。断定しない）', () => {
    const r = run([est('p', '3.4.5'), est('c', '1.2.0')], [], ['wp-theme-p', 'wp-child-theme-c', 'wp-theme-q']);
    expect(r.length).toBe(2);
    expect(byName(r, 'c').parentTheme).toBeUndefined();
    expect(r.some((t) => t.name.toLowerCase() === 'q')).toBe(false);
  });

  it('wp-child-theme- の class が 2 種類以上あれば、class からは親子を決めない（候補が複数。断定しない）', () => {
    const r = run([est('p', '3.4.5'), est('c', '1.2.0')], [], ['wp-theme-p', 'wp-child-theme-c', 'wp-child-theme-d']);
    expect(r.length).toBe(2);
    expect(byName(r, 'c').parentTheme).toBeUndefined();
    expect(r.some((t) => t.name.toLowerCase() === 'd')).toBe(false);
  });

  it('同じ class が繰り返されても（body と div など）、1 組として扱う', () => {
    const r = run([est('p', '3.4.5'), est('c', '1.2.0')], [], [...CHILD_CLASSES, ...CHILD_CLASSES]);
    expect(r.length).toBe(2);
    expect(byName(r, 'c').parentTheme).toBe('p');
  });

  it('子テーマが 2 つ（それぞれ Template p）でも、親 p は 1 件だけ足す（候補が複数）', () => {
    const r = run([unk('c1'), unk('c2')], [sh('c1', '1.0.0', 'p'), sh('c2', '2.0.0', 'p')]);
    expect(r.filter((t) => t.name.toLowerCase() === 'p').length).toBe(1);
    expect(byName(r, 'c1').parentTheme).toBe('p');
    expect(byName(r, 'c2').parentTheme).toBe('p');
    expect(r.length).toBe(3);
  });
});

describe('規則 4: ?ver= の推定しか無いとき、子の版かもしれなければ版不明（H4）', () => {
  it('4a: 親と分かっていて、推定した版が子の版（style.css の版）と同じ → 親は版不明', () => {
    const r = run([est('p', '1.2.0'), unk('c')], [sh('c', '1.2.0', 'p')]);
    expectUnknown(byName(r, 'p'));
    expectVersion(byName(r, 'c'), '1.2.0', 'style-css');
  });

  it('4a の陰性: 親の推定した版が子の版と違えば、そのまま（asset-ver）', () => {
    const r = run([est('p', '4.0.0'), unk('c')], [sh('c', '1.2.0', 'p')]);
    expectVersion(byName(r, 'p'), '4.0.0', 'asset-ver');
  });

  it('4a: 子が 2 つで、どちらかの版が親の推定と同じ → 親は版不明（候補が複数）', () => {
    const r = run([est('p', '1.0.0'), unk('c1'), unk('c2')], [sh('c1', '2.0.0', 'p'), sh('c2', '1.0.0', 'p')]);
    expectUnknown(byName(r, 'p'));
  });

  it('4b: 親と分かっていて、子の版が分からない → 親は版不明（候補も出さない）', () => {
    const r = run([est('p', '3.4.5'), unk('c', ['1.0.0', '1.1.0'])], [], CHILD_CLASSES);
    expectUnknown(byName(r, 'p'));
    expect(byName(r, 'c').parentTheme).toBe('p');
  });

  it('4c: 親子が分からず、2 つ以上のテーマが同じ版を持つ → 全部を版不明', () => {
    const r = run([est('a', '1.0.0'), est('b', '1.0.0'), est('d', '1.0.0')]);
    expect(r.length).toBe(3);
    for (const t of r) expectUnknown(t);
  });

  it('4c: 同じ版のものだけを版不明にし、違う版のテーマはそのまま', () => {
    const r = run([est('a', '1.0.0'), est('b', '1.0.0'), est('e', '5.6.7')]);
    expectUnknown(byName(r, 'a'));
    expectUnknown(byName(r, 'b'));
    expectVersion(byName(r, 'e'), '5.6.7', 'asset-ver');
  });

  it('4c: 推定だけのテーマの版が、ほかのテーマの style.css の版と同じなら、推定だけのほうを版不明（style.css の版は残す）', () => {
    const r = run([unk('a'), est('b', '1.0.0')], [sh('a', '1.0.0')]);
    expectVersion(byName(r, 'a'), '1.0.0', 'style-css');
    expectUnknown(byName(r, 'b'));
  });

  it('4c の陰性: テーマが 2 つで版が違えば、どちらもそのまま', () => {
    const r = run([est('a', '1.0.0'), est('b', '2.0.0')]);
    expectVersion(byName(r, 'a'), '1.0.0', 'asset-ver');
    expectVersion(byName(r, 'b'), '2.0.0', 'asset-ver');
  });

  it('規則 4 は style.css の版を持つテーマには効かない（親子とも style.css で同じ版でも残す）', () => {
    const r = run([unk('p'), unk('c')], [sh('p', '1.0.0'), sh('c', '1.0.0', 'p')]);
    expectVersion(byName(r, 'p'), '1.0.0', 'style-css');
    expectVersion(byName(r, 'c'), '1.0.0', 'style-css');
  });

  it('規則 4 で版不明にしたテーマは、候補（versionCandidates）も出さない', () => {
    const r = run([est('a', '1.0.0'), est('b', '1.0.0')]);
    for (const t of r) expect(Object.prototype.hasOwnProperty.call(t, 'versionCandidates'), t.name).toBe(false);
  });
});

describe('規則 5 と入力の扱い', () => {
  it('版不明で候補のあるテーマ（規則 4 に当たらない）は、候補をそのまま残す', () => {
    const r = run([unk('solo', ['1.0.0', '1.1.0'])]);
    const t = byName(r, 'solo');
    expect(t.versionStatus).toBe('unknown');
    expect([...(t.versionCandidates ?? [])].sort()).toEqual(['1.0.0', '1.1.0']);
    expect(t.versionSource).toBeUndefined();
  });

  it('版の無いテーマには versionSource を付けない', () => {
    const r = run([unk('solo')]);
    expectUnknown(byName(r, 'solo'));
  });

  it('入力（themes・styleHeaders・bodyClasses）を書き換えず、新しい配列を返す', () => {
    const themes = [est('p', '1.0.0'), est('c', '1.0.0'), unk('x', ['1.0.0', '2.0.0'])];
    const headers = [sh('p', '4.2.1'), sh('c', '1.0.0', 'p')];
    const classes = [...CHILD_CLASSES];
    const before = JSON.stringify({ themes, headers, classes });
    const r = resolveWordPressThemes(themes, { styleHeaders: headers, bodyClasses: classes });
    expect(JSON.stringify({ themes, headers, classes })).toBe(before);
    expect(r).not.toBe(themes);
  });

  it('テーマが 0 件なら、class があっても 0 件のまま（テーマの検出を広げない。§1）', () => {
    expect(run([], [], CHILD_CLASSES)).toEqual([]);
  });

  it('style.css の読み取りに一覧に無い slug があっても、テーマを足さない（陰性）', () => {
    const r = run([est('solo', '2.1.0')], [sh('other', '9.9.9')]);
    expect(r.length).toBe(1);
    expectVersion(byName(r, 'solo'), '2.1.0', 'asset-ver');
  });

  it('assessment など、ほかの項目は消さない', () => {
    const withExtra = { ...est('solo', '2.1.0'), extraField: 'keep' } as WpExtensionInfo;
    const r = run([withExtra]);
    expect((byName(r, 'solo') as unknown as Record<string, unknown>).extraField).toBe('keep');
  });
});
