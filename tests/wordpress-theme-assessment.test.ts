/**
 * Web Technology & Security Inspector
 * WordPress のテーマと同梱データ（themes.json の形）の照合（v1.8.8 タスク T03。指示書 H6・§5.1）
 * (tests/wordpress-theme-assessment.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T03.md
 *
 * - src/detection/wordpress-advisory.ts の assessWordPressThemes(themes, data)（名前と形は固定）
 *   - data は themes.json を読んだ値（plugins.json と同じ形で、pluginCount → themeCount、plugins → themes）か null。
 *     形が違う値（plugins.json の形を含む）は null と同じ扱い（すべて unavailable）
 *   - 照合の決まりはプラグイン（assessWordPressPlugins）と同じ: 5 つの状態、版不明は全版対象の記録だけ、informational は数えない、
 *     上位 10 件＋総数
 *   - themes を書き換えず、assessment を足した新しい配列を返す
 * - 同じ slug のプラグインとテーマで、データを取り違えない
 * - §3.3 の規則 4 で版不明になった親テーマが、古い版の脆弱性に当たらない（resolveWordPressThemes の後に照合する）
 *
 * データはテストの中で組み立てる合成のデータだけを使う（data/advisories/wordpress/ の中身に頼らない）。
 * ここに書いた版・CVE・slug はすべて合成の値。
 */
import { describe, expect, it } from 'vitest';
import * as advisory from '../src/detection/wordpress-advisory';
import { assessWordPressPlugins } from '../src/detection/wordpress-advisory';
import { resolveWordPressThemes } from '../src/detection/wordpress-theme';
import type { WpExtensionInfo, WpPluginAssessment } from '../src/shared/types';
import { id22, mkPluginData, mkThemeData, uuid, type Rec } from './helpers/wp-theme-data';

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

type AssessThemes = (themes: readonly WpExtensionInfo[], data: unknown) => WpExtensionInfo[];

/** assessWordPressThemes（実装の前は export が無いので、呼んだときに分かる形で失敗させる） */
const assessThemes: AssessThemes = (themes, data) => {
  const fn = (advisory as unknown as { assessWordPressThemes?: AssessThemes }).assessWordPressThemes;
  if (typeof fn !== 'function') throw new Error('assessWordPressThemes が src/detection/wordpress-advisory.ts から export されていません');
  return fn(themes, data);
};

type Range = [string, 0 | 1, string, 0 | 1];
const ALL: Range = ['*', 1, '*', 1];

/** 記録のタプル: 合成の UUID（番号 n）を 22 文字にしたもの、CVE（接頭辞なし）か 0、CVSS か 0、範囲、修正版、informational */
const R = (n: number, cve: string | 0, cvss: number, ranges: Range[], patched: string[] = [], info: 0 | 1 = 0): Rec => [id22(uuid(n)), cve, cvss, ranges, patched, info];

/** 合成のテーマのデータ */
const themeRows = (): Record<string, Rec[]> => ({
  // 古い版（2.0.0 以下）の脆弱性。規則 4 で版不明になった親が当たってはいけない
  'old-parent': [R(1, '2026-20001', 7.5, [['*', 1, '2.0.0', 1]], ['2.0.1'])],
  // 子テーマ自身の記録
  'kid-theme': [R(2, '2026-20002', 5.4, [['*', 1, '1.0.0', 1]], ['1.0.1'])],
  // 全版対象 1 件・範囲 1 件・informational（全版対象）1 件
  'all-ver-theme': [
    R(3, '2026-20003', 6.1, [ALL]),
    R(4, '2026-20004', 4.3, [['*', 1, '3.0.0', 1]], ['3.0.1']),
    R(5, 0, 0, [ALL], [], 1),
  ],
  // informational だけ
  'info-only-theme': [R(6, '2026-20006', 5, [ALL], [], 1)],
  // プラグインのデータにも同じ slug がある（記録は別）
  'shared-slug': [R(7, '2026-20007', 6.5, [['*', 1, '5.0.0', 1]], ['5.0.1'])],
});

/** 合成のプラグインのデータ（同じ slug の shared-slug と old-parent に、テーマと別の記録） */
const pluginRows = (): Record<string, Rec[]> => ({
  'shared-slug': [R(8, '2026-20008', 9.8, [['*', 1, '5.0.0', 1]], ['5.0.1'])],
  'old-parent': [R(9, '2026-20009', 8.1, [ALL])],
});

const themeData = () => mkThemeData(themeRows());
const pluginData = () => mkPluginData(pluginRows());

/** 版のあるテーマ（style.css の版も ?ver= の版も versionStatus は 'estimated'。§3.3） */
const est = (name: string, version: string, source: 'style-css' | 'asset-ver' = 'style-css', extra: Partial<WpExtensionInfo> = {}): WpExtensionInfo => ({
  name,
  version,
  versionStatus: 'estimated',
  versionSource: source,
  ...extra,
});
/** 版不明のテーマ */
const unk = (name: string, extra: Partial<WpExtensionInfo> = {}): WpExtensionInfo => ({ name, versionStatus: 'unknown', ...extra });

const one = (theme: WpExtensionInfo, data: unknown = themeData()): WpPluginAssessment => {
  const out = assessThemes([theme], data);
  expect(out.length).toBe(1);
  const a = out[0].assessment;
  expect(a, `${theme.name} に assessment が無い`).toBeDefined();
  return a as WpPluginAssessment;
};
const ids = (a: WpPluginAssessment): string[] => a.matched.map((m) => m.id);

// ---------------------------------------------------------------------------
// 公開 API
// ---------------------------------------------------------------------------

describe('§5.1: assessWordPressThemes（名前と形は固定）', () => {
  it('src/detection/wordpress-advisory.ts から関数として export されている', () => {
    expect(typeof (advisory as Record<string, unknown>).assessWordPressThemes).toBe('function');
  });
});

// ---------------------------------------------------------------------------
// 5 つの状態（H6: プラグインと同じ決まり）
// ---------------------------------------------------------------------------

describe('H6: 5 つの状態をテーマで確かめる', () => {
  it('needs-review: style.css の版が範囲に入る（old-parent 1.5.0 → 1 件。CVE・CVSS・修正版・全版対象でない）', () => {
    const a = one(est('old-parent', '1.5.0'));
    expect(a.status).toBe('needs-review');
    expect(a.recordedCount).toBe(1);
    expect(a.matchedCount).toBe(1);
    expect(a.matched).toEqual([{ id: uuid(1), cve: 'CVE-2026-20001', cvss: 7.5, patchedVersions: ['2.0.1'], allVersions: false }]);
  });

  it('needs-review: ?ver= の推定の版（versionSource が asset-ver）でも同じに照合する', () => {
    const a = one(est('old-parent', '1.5.0', 'asset-ver'));
    expect(a.status).toBe('needs-review');
    expect(ids(a)).toEqual([uuid(1)]);
  });

  it('no-match: 版が分かり、該当が無い（old-parent 2.0.1）。収録件数は残す', () => {
    const a = one(est('old-parent', '2.0.1'));
    expect(a).toEqual({ status: 'no-match', recordedCount: 1, matchedCount: 0, matched: [] });
  });

  it('version-unknown: 全版対象の記録だけが該当に入る（all-ver-theme。範囲の記録と informational は入らない）', () => {
    const a = one(unk('all-ver-theme'));
    expect(a.status).toBe('version-unknown');
    expect(a.recordedCount).toBe(2);
    expect(a.matchedCount).toBe(1);
    expect(ids(a)).toEqual([uuid(3)]);
    expect(a.matched[0].allVersions).toBe(true);
  });

  it('version-unknown: 全版対象の記録が無ければ、該当は 0（old-parent。* から上限ありは全版対象ではない）', () => {
    const a = one(unk('old-parent'));
    expect(a).toEqual({ status: 'version-unknown', recordedCount: 1, matchedCount: 0, matched: [] });
  });

  it('version-unknown: versionStatus が無く version も無い（形の古いデータ）ときも版不明として扱う', () => {
    const a = one({ name: 'all-ver-theme' });
    expect(a.status).toBe('version-unknown');
    expect(ids(a)).toEqual([uuid(3)]);
  });

  it('not-covered: 収録の無い slug（版があっても無くても）', () => {
    expect(one(est('unlisted-theme', '1.0.0'))).toEqual({ status: 'not-covered', recordedCount: 0, matchedCount: 0, matched: [] });
    expect(one(unk('unlisted-theme')).status).toBe('not-covered');
  });

  it('unavailable: data が null', () => {
    const out = assessThemes([est('old-parent', '1.5.0'), unk('all-ver-theme')], null);
    expect(out.map((t) => t.assessment)).toEqual([
      { status: 'unavailable', recordedCount: 0, matchedCount: 0, matched: [] },
      { status: 'unavailable', recordedCount: 0, matchedCount: 0, matched: [] },
    ]);
  });

  it('unavailable: 形が違う値（schemaVersion の違い・themes が無い・themes が配列・notice が無い・undefined・文字列・配列）', () => {
    const d = themeData();
    const wrong: unknown[] = [
      { ...d, schemaVersion: 2 },
      { ...d, themes: undefined },
      { ...d, themes: [] },
      { ...d, notice: undefined },
      undefined,
      'themes',
      [d],
    ];
    for (const w of wrong) {
      // one() の既定の引数（undefined のときにテーマのデータ）を避けて、直接呼ぶ
      const out = assessThemes([est('old-parent', '1.5.0')], w);
      expect(out[0].assessment?.status, String(JSON.stringify(w)).slice(0, 60)).toBe('unavailable');
    }
  });
});

// ---------------------------------------------------------------------------
// informational・上位 10 件＋総数
// ---------------------------------------------------------------------------

describe('H6: informational は数えない', () => {
  it('版が範囲に入っても informational は該当にも収録件数にも入らない（all-ver-theme 1.0.0 → 2 件。informational の全版対象は入らない）', () => {
    const a = one(est('all-ver-theme', '1.0.0'));
    expect(a.status).toBe('needs-review');
    expect(a.recordedCount).toBe(2);
    expect(a.matchedCount).toBe(2);
    expect(ids(a).sort()).toEqual([uuid(3), uuid(4)].sort());
    expect(ids(a)).not.toContain(uuid(5));
  });

  it('informational しか無い slug は、収録なし（not-covered）', () => {
    expect(one(est('info-only-theme', '1.0.0')).status).toBe('not-covered');
    expect(one(unk('info-only-theme')).status).toBe('not-covered');
  });
});

describe('H6: 該当が 11 件以上で、上位 10 件と総数', () => {
  // 全版対象 12 件。CVSS は 9.0, 8.5, …（0.5 ずつ下がる）。上位 10 件が残り、CVSS の低い 2 件（番号 111・112）が外れる
  const many = (): Record<string, Rec[]> => ({
    'many-theme': Array.from({ length: 12 }, (_, i) => R(101 + i, `2026-${21001 + i}`, 9 - i * 0.5, [ALL])),
  });
  const data = () => mkThemeData(many());

  it('版が分かるとき: matched は 10 件、matchedCount は 12、recordedCount は 12。CVSS の高い順で、低い 2 件が外れる', () => {
    const a = one(est('many-theme', '1.0.0'), data());
    expect(a.status).toBe('needs-review');
    expect(a.matched.length).toBe(10);
    expect(a.matchedCount).toBe(12);
    expect(a.recordedCount).toBe(12);
    const cvss = a.matched.map((m) => m.cvss as number);
    expect([...cvss].sort((x, y) => y - x)).toEqual(cvss);
    expect(ids(a)).not.toContain(uuid(111));
    expect(ids(a)).not.toContain(uuid(112));
    expect(a.matched[0].id).toBe(uuid(101));
  });

  it('版不明で全版対象が 11 件以上でも、10 件と総数', () => {
    const a = one(unk('many-theme'), data());
    expect(a.status).toBe('version-unknown');
    expect(a.matched.length).toBe(10);
    expect(a.matchedCount).toBe(12);
  });

  it('ちょうど 10 件なら 10 件すべてと総数 10（境界）', () => {
    const ten = mkThemeData({ 'ten-theme': Array.from({ length: 10 }, (_, i) => R(201 + i, `2026-${22001 + i}`, 5, [ALL])) });
    const a = one(est('ten-theme', '1.0.0'), ten);
    expect(a.matched.length).toBe(10);
    expect(a.matchedCount).toBe(10);
  });
});

// ---------------------------------------------------------------------------
// H6: プラグインと同じ決まり（同じ記録なら同じ結果）
// ---------------------------------------------------------------------------

describe('H6: 照合の決まりはプラグインと同じ（同じ記録をプラグインのデータに置いたときと結果が一致する）', () => {
  const cases: Array<[string, WpExtensionInfo]> = [
    ['needs-review', est('old-parent', '1.5.0')],
    ['no-match', est('old-parent', '2.0.1')],
    ['version-unknown', unk('all-ver-theme')],
    ['範囲＋informational', est('all-ver-theme', '1.0.0')],
    ['not-covered', est('unlisted-theme', '1.0.0')],
    ['informational だけ', unk('info-only-theme')],
    ['大文字の slug', est('Old-Parent', '1.5.0')],
  ];
  it.each(cases)('%s', (_label, theme) => {
    const asTheme = assessThemes([theme], mkThemeData(themeRows()))[0].assessment;
    const asPlugin = assessWordPressPlugins([theme], mkPluginData(themeRows()) as unknown as Parameters<typeof assessWordPressPlugins>[1])[0].assessment;
    expect(asTheme).toEqual(asPlugin);
  });

  it('assessment のキーと matched の各件のキーは、プラグインと同じ（status・recordedCount・matchedCount・matched / id・cve・cvss・patchedVersions・allVersions）', () => {
    const a = one(est('all-ver-theme', '1.0.0'));
    expect(Object.keys(a).sort()).toEqual(['matched', 'matchedCount', 'recordedCount', 'status']);
    for (const m of a.matched) expect(Object.keys(m).sort()).toEqual(['allVersions', 'cve', 'cvss', 'id', 'patchedVersions']);
  });
});

// ---------------------------------------------------------------------------
// 同じ slug のプラグインとテーマで、データを取り違えない（H5・受け入れ）
// ---------------------------------------------------------------------------

describe('同じ slug のプラグインとテーマで、データを取り違えない', () => {
  it('テーマの照合はテーマのデータの記録だけ、プラグインの照合はプラグインのデータの記録だけを使う（shared-slug 4.0.0）', () => {
    const asTheme = one(est('shared-slug', '4.0.0'));
    expect(ids(asTheme)).toEqual([uuid(7)]);
    expect(asTheme.matched[0].cve).toBe('CVE-2026-20007');

    const asPlugin = assessWordPressPlugins(
      [{ name: 'shared-slug', version: '4.0.0', versionStatus: 'estimated' }],
      pluginData() as unknown as Parameters<typeof assessWordPressPlugins>[1]
    )[0].assessment as WpPluginAssessment;
    expect(ids(asPlugin)).toEqual([uuid(8)]);
  });

  it('同じ slug でも、プラグインだけにある全版対象の記録はテーマに入らない（old-parent の版不明 → テーマの記録には全版対象が無いので 0 件）', () => {
    const a = one(unk('old-parent'));
    expect(ids(a)).not.toContain(uuid(9));
    expect(a.matchedCount).toBe(0);
  });

  it('テーマの照合に plugins.json の形を渡したら unavailable（同じ slug があっても照合しない）', () => {
    const out = assessThemes([est('shared-slug', '4.0.0'), unk('old-parent')], pluginData());
    for (const t of out) expect(t.assessment?.status, t.name).toBe('unavailable');
  });

  it('プラグインの照合に themes.json の形を渡したら unavailable（今の assessWordPressPlugins の決まりのまま）', () => {
    const out = assessWordPressPlugins(
      [{ name: 'shared-slug', version: '4.0.0', versionStatus: 'estimated' }],
      themeData() as unknown as Parameters<typeof assessWordPressPlugins>[1]
    );
    expect(out[0].assessment?.status).toBe('unavailable');
  });
});

// ---------------------------------------------------------------------------
// 親テーマ・子テーマのそれぞれで照合する（§5.1）
// ---------------------------------------------------------------------------

describe('§5.1: 親テーマ・子テーマのそれぞれで照合する（候補が複数）', () => {
  it('親と子が両方とも版を持てば、それぞれの記録で照合し、親子の情報（parentTheme・versionSource）は残る', () => {
    const out = assessThemes(
      [est('old-parent', '1.5.0'), est('kid-theme', '1.0.0', 'style-css', { parentTheme: 'old-parent' })],
      themeData()
    );
    expect(out.length).toBe(2);
    const parent = out.find((t) => t.name === 'old-parent') as WpExtensionInfo;
    const child = out.find((t) => t.name === 'kid-theme') as WpExtensionInfo;
    expect(ids(parent.assessment as WpPluginAssessment)).toEqual([uuid(1)]);
    expect(ids(child.assessment as WpPluginAssessment)).toEqual([uuid(2)]);
    expect(child.parentTheme).toBe('old-parent');
    expect(child.versionSource).toBe('style-css');
  });

  it('slug の大文字・小文字の違いを吸収し、表示の名前は変えない（Old-Parent → old-parent の記録）', () => {
    const out = assessThemes([est('Old-Parent', '1.5.0')], themeData());
    expect(out[0].name).toBe('Old-Parent');
    expect(ids(out[0].assessment as WpPluginAssessment)).toEqual([uuid(1)]);
  });

  it('テーマが 0 個なら空の配列', () => {
    expect(assessThemes([], themeData())).toEqual([]);
    expect(assessThemes([], null)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// §3.3 規則 4 で版不明になった親テーマは、古い版の脆弱性に当たらない（受け入れ）
// ---------------------------------------------------------------------------

describe('§3.3 規則 4 で版不明になった親テーマが、古い版の脆弱性に当たらない（resolveWordPressThemes → assessWordPressThemes）', () => {
  /** ?ver= の推定だけの入力（extractWordPressExtensions の wpThemes の形） */
  const asset = (name: string, version: string): WpExtensionInfo => ({ name, version, versionStatus: 'estimated' });

  it('前提（陽性の対照）: 親が ?ver=1.0.0 のまま照合されれば、古い版の記録に当たる', () => {
    const a = one(asset('old-parent', '1.0.0'));
    expect(a.status).toBe('needs-review');
    expect(ids(a)).toEqual([uuid(1)]);
  });

  it('4a: 親と子がどちらも ?ver=1.0.0、class で親子が分かる → 親は版不明で、古い版の記録に当たらない（子は自分の版で照合）', () => {
    const resolved = resolveWordPressThemes([asset('old-parent', '1.0.0'), asset('kid-theme', '1.0.0')], {
      styleHeaders: [],
      bodyClasses: ['wp-theme-old-parent', 'wp-child-theme-kid-theme'],
    });
    const out = assessThemes(resolved, themeData());
    const parent = out.find((t) => t.name === 'old-parent') as WpExtensionInfo;
    const child = out.find((t) => t.name === 'kid-theme') as WpExtensionInfo;
    expect(parent.versionStatus).toBe('unknown');
    expect(parent.assessment?.status).toBe('version-unknown');
    expect(parent.assessment?.matchedCount).toBe(0);
    expect(ids(parent.assessment as WpPluginAssessment)).not.toContain(uuid(1));
    expect(child.assessment?.status).toBe('needs-review');
    expect(ids(child.assessment as WpPluginAssessment)).toEqual([uuid(2)]);
  });

  it('4b: 親だけ ?ver=1.0.0 で、class の子は URL に出ない（子の版が分からない）→ 親は版不明で当たらない。足された子も版不明', () => {
    const resolved = resolveWordPressThemes([asset('old-parent', '1.0.0')], {
      styleHeaders: [],
      bodyClasses: ['wp-theme-old-parent', 'wp-child-theme-kid-theme'],
    });
    const out = assessThemes(resolved, themeData());
    const parent = out.find((t) => t.name === 'old-parent') as WpExtensionInfo;
    expect(parent.assessment?.status).toBe('version-unknown');
    expect(ids(parent.assessment as WpPluginAssessment)).not.toContain(uuid(1));
    const child = out.find((t) => t.name === 'kid-theme') as WpExtensionInfo;
    expect(child.assessment?.status).toBe('version-unknown');
    expect(child.assessment?.matchedCount).toBe(0);
  });

  it('4c: 親子が分からず、2 つのテーマが同じ版（?ver=1.0.0）→ どちらも版不明で、古い版の記録に当たらない', () => {
    const resolved = resolveWordPressThemes([asset('old-parent', '1.0.0'), asset('kid-theme', '1.0.0')], { styleHeaders: [], bodyClasses: [] });
    const out = assessThemes(resolved, themeData());
    for (const t of out) {
      expect(t.assessment?.status, t.name).toBe('version-unknown');
      expect(t.assessment?.matchedCount, t.name).toBe(0);
    }
  });

  it('style.css の版が読めた親は、その版で照合する（4.2.1 → 古い版の記録に当たらず no-match）', () => {
    const resolved = resolveWordPressThemes([asset('old-parent', '1.0.0'), asset('kid-theme', '1.0.0')], {
      styleHeaders: [
        { slug: 'old-parent', version: '4.2.1', template: null },
        { slug: 'kid-theme', version: '1.0.0', template: 'old-parent' },
      ],
      bodyClasses: [],
    });
    const out = assessThemes(resolved, themeData());
    const parent = out.find((t) => t.name === 'old-parent') as WpExtensionInfo;
    expect(parent.versionSource).toBe('style-css');
    expect(parent.assessment?.status).toBe('no-match');
    const child = out.find((t) => t.name === 'kid-theme') as WpExtensionInfo;
    expect(child.assessment?.status).toBe('needs-review');
  });

  it('規則 3 で足された親（URL に出ない）も照合し、全版対象の記録だけが該当に入る', () => {
    const resolved = resolveWordPressThemes([asset('kid-theme', '1.0.0')], {
      styleHeaders: [{ slug: 'kid-theme', version: '1.2.0', template: 'all-ver-theme' }],
      bodyClasses: [],
    });
    const out = assessThemes(resolved, themeData());
    const parent = out.find((t) => t.name === 'all-ver-theme') as WpExtensionInfo;
    expect(parent).toBeDefined();
    expect(parent.assessment?.status).toBe('version-unknown');
    expect(ids(parent.assessment as WpPluginAssessment)).toEqual([uuid(3)]);
  });
});

// ---------------------------------------------------------------------------
// 戻り値の形
// ---------------------------------------------------------------------------

describe('戻り値の形', () => {
  it('themes を書き換えず、新しい配列を返す。元の項目（name・version・versionStatus・versionSource・parentTheme・versionCandidates）は残る', () => {
    const input: WpExtensionInfo[] = [
      est('kid-theme', '1.0.0', 'asset-ver', { parentTheme: 'old-parent' }),
      { name: 'old-parent', versionStatus: 'unknown', versionCandidates: ['1.0.0', '1.1.0'] },
    ];
    const before = JSON.stringify(input);
    const out = assessThemes(input, themeData());
    expect(JSON.stringify(input)).toBe(before);
    expect(out).not.toBe(input);
    expect(out[0]).not.toBe(input[0]);
    const { assessment: a0, ...rest0 } = out[0];
    expect(rest0).toEqual(input[0]);
    expect(a0).toBeDefined();
    const { assessment: a1, ...rest1 } = out[1];
    expect(rest1).toEqual(input[1]);
    expect(a1?.status).toBe('version-unknown');
  });

  it('data を書き換えない', () => {
    const d = themeData();
    const before = JSON.stringify(d);
    assessThemes([est('old-parent', '1.5.0'), unk('all-ver-theme')], d);
    expect(JSON.stringify(d)).toBe(before);
  });

  it('照合の関数のファイルに、通信・chrome の API・動的 import が無いまま', async () => {
    const fs = await import('fs');
    const path = await import('path');
    const { REPO_ROOT } = await import('./helpers/release-version');
    const src = fs
      .readFileSync(path.join(REPO_ROOT, 'src', 'detection', 'wordpress-advisory.ts'), 'utf-8')
      .replace(/\/\*[\s\S]*?\*\//g, '')
      .replace(/(^|\s)\/\/.*$/gm, '$1');
    expect(src).not.toMatch(/\bfetch\s*\(/);
    expect(src).not.toMatch(/\bchrome\./);
    expect(src).not.toMatch(/\bimport\s*\(/);
  });
});
