/**
 * Web Technology & Security Inspector
 * WordPress のプラグインと同梱データの照合（タスク T03。指示書 H10・H11・§5.2）
 * (tests/wordpress-plugin-assessment.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T03.md
 *
 * - src/detection/wordpress-advisory.ts の assessWordPressPlugins(plugins, data)（名前と形は固定）
 *   - data は plugins.json を読んだ値（§4.1 の形）。読み込めなかったときは null
 *   - plugins を書き換えず、assessment を足した新しい配列を返す
 *   - assessment = { status, recordedCount, matchedCount, matched: [{ id, cve, cvss, patchedVersions, allVersions }] }
 * - 5 つの状態: needs-review / no-match / version-unknown / not-covered / unavailable
 * - 範囲の端（含む・含まない、* から *、範囲が 2 つ）、informational を数えない、該当が 11 件以上で 10 件と総数、slug の大文字・小文字
 *
 * データは固定データ tests/fixtures/wordpress/plugins.fixture.json と、テストの中で組み立てる合成のデータだけを使う
 * （data/advisories/wordpress/plugins.json の中身に頼らない）。ここに書いた版・CVE はすべて合成の値。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { assessWordPressPlugins } from '../src/detection/wordpress-advisory';
import type { WpExtensionInfo } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

type Range = [string, 0 | 1, string, 0 | 1];
type RecordRow = [string, string | 0, number, Range[], string[], 0 | 1];

interface PluginData {
  schemaVersion: number;
  fetchedAt: string;
  pluginCount: number;
  recordCount: number;
  digest: string;
  notice: unknown;
  plugins: Record<string, RecordRow[]>;
}

type AssessData = Parameters<typeof assessWordPressPlugins>[1];

const FIXTURE_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const loadFixture = (): PluginData => JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf-8')) as PluginData;

/** UUID → 22 文字（§4.1 の記録の 0 番目。テストの中で作る） */
const toId22 = (uuid: string): string => Buffer.from(uuid.replace(/-/g, ''), 'hex').toString('base64url');
/** 22 文字 → UUID（小文字。36 文字） */
const toUuid = (id22: string): string => {
  const h = Buffer.from(id22, 'base64url').toString('hex');
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
};

/** 番号から合成の UUID を作る（16 進の小文字。版 4・variant 8） */
const uuidOf = (n: number): string => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;

const NOTICE = {
  recordUrl: 'https://www.wordfence.com/threat-intel/vulnerabilities/id/{id}',
  defiant: { notice: 'Copyright Defiant (fixture)', license: 'FIXTURE LICENSE', licenseUrl: 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/' },
  mitre: { notice: 'Copyright MITRE (fixture)', license: 'FIXTURE MITRE LICENSE', licenseUrl: 'https://www.cve.org/Legal/TermsOfUse' },
};

interface RecSpec {
  n: number;
  cve?: string | 0;
  cvss?: number;
  ranges: Range[];
  patched?: string[];
  info?: 0 | 1;
}

const rec = (s: RecSpec): RecordRow => [toId22(uuidOf(s.n)), s.cve ?? 0, s.cvss ?? 0, s.ranges, s.patched ?? [], s.info ?? 0];

/** 合成のデータ（§4.1 の形）。件数と digest は照合に使わない値なので、形だけ合わせる */
function makeData(plugins: Record<string, RecordRow[]>): AssessData {
  const slugs = Object.keys(plugins).sort();
  const sorted: Record<string, RecordRow[]> = {};
  for (const s of slugs) sorted[s] = [...plugins[s]].sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const data: PluginData = {
    schemaVersion: 1,
    fetchedAt: '2000-01-02T03:04:05.000Z',
    pluginCount: slugs.length,
    recordCount: slugs.reduce((n, s) => n + sorted[s].length, 0),
    digest: '0'.repeat(64),
    notice: NOTICE,
    plugins: sorted,
  };
  return data as unknown as AssessData;
}

const estimated = (name: string, version: string): WpExtensionInfo => ({ name, version, versionStatus: 'estimated' });
const unknownVer = (name: string, candidates?: string[]): WpExtensionInfo =>
  candidates ? { name, versionStatus: 'unknown', versionCandidates: candidates } : { name, versionStatus: 'unknown' };

/** 1 つのプラグインを照合して assessment を返す */
function assessOne(plugin: WpExtensionInfo, data: AssessData) {
  const out = assessWordPressPlugins([plugin], data);
  expect(out).toHaveLength(1);
  const a = out[0].assessment;
  expect(a, `${plugin.name} に assessment があること`).toBeDefined();
  return a!;
}

/**
 * ソースからコメント（/* … *\/ と、行頭か空白の後の // …）を除く。静的な確認でコードの書き方だけを見るため。
 * 文字列の中の // は、前が空白でなければ残る（'https://…' など）
 */
const stripComments = (src: string): string => src.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|\s)\/\/.*$/gm, '$1');

const matchedIds = (a: { matched: Array<{ id: string }> }): string[] => a.matched.map((m) => m.id).sort();

/** 1 つの範囲だけを持つ記録 1 件のデータで、版 v が該当するか */
function inRange(range: Range, v: string): boolean {
  const data = makeData({ 'edge-plugin': [rec({ n: 1, cve: '2099-1', cvss: 5, ranges: [range] })] });
  const a = assessOne(estimated('edge-plugin', v), data);
  expect(['needs-review', 'no-match']).toContain(a.status);
  return a.status === 'needs-review';
}

// ---------------------------------------------------------------------------
// 5 つの状態（§5.2）
// ---------------------------------------------------------------------------

describe('§5.2 の 5 つの状態（固定データ）', () => {
  const data = loadFixture() as unknown as AssessData;
  const fx = loadFixture();
  const idOf = (slug: string, cve: string | 0): string => {
    const r = fx.plugins[slug].find((x) => x[1] === cve);
    if (!r) throw new Error(`${slug} に ${cve} の記録が固定データにありません`);
    return toUuid(r[0]);
  };

  it('needs-review: 推定した版が範囲に入る記録がある（alpha-forms 2.2.0 → CVE-2026-10001 だけ）', () => {
    const a = assessOne(estimated('alpha-forms', '2.2.0'), data);
    expect(a.status).toBe('needs-review');
    expect(a.recordedCount).toBe(2);
    expect(a.matchedCount).toBe(1);
    expect(a.matched).toHaveLength(1);
    expect(a.matched[0]).toEqual({
      id: idOf('alpha-forms', '2026-10001'),
      cve: 'CVE-2026-10001',
      cvss: 6.1,
      patchedVersions: ['2.3.1'],
      allVersions: false,
    });
  });

  it('needs-review: 該当が 2 件（alpha-forms 1.4.0 → 2 件とも。CVE なし・CVSS なしは null）', () => {
    const a = assessOne(estimated('alpha-forms', '1.4.0'), data);
    expect(a.status).toBe('needs-review');
    expect(a.matchedCount).toBe(2);
    expect(matchedIds(a)).toEqual([idOf('alpha-forms', '2026-10001'), idOf('alpha-forms', 0)].sort());
    const noCve = a.matched.find((m) => m.id === idOf('alpha-forms', 0));
    expect(noCve).toEqual({ id: idOf('alpha-forms', 0), cve: null, cvss: null, patchedVersions: [], allVersions: false });
    // 並び: CVSS のある記録（6.1）が先、CVSS なし（null）が後
    expect(a.matched.map((m) => m.id)).toEqual([idOf('alpha-forms', '2026-10001'), idOf('alpha-forms', 0)]);
  });

  it('no-match: 版が推定でき、該当が無い（alpha-forms 2.3.1）。収録件数は残す', () => {
    const a = assessOne(estimated('alpha-forms', '2.3.1'), data);
    expect(a.status).toBe('no-match');
    expect(a.recordedCount).toBe(2);
    expect(a.matchedCount).toBe(0);
    expect(a.matched).toEqual([]);
  });

  it('version-unknown: 全版対象の記録だけが該当に入る（gamma-seo。informational は収録にも該当にも入らない）', () => {
    const a = assessOne(unknownVer('gamma-seo'), data);
    expect(a.status).toBe('version-unknown');
    expect(a.recordedCount).toBe(1);
    expect(a.matchedCount).toBe(1);
    expect(a.matched).toEqual([
      { id: idOf('gamma-seo', '2024-30003'), cve: 'CVE-2024-30003', cvss: 5.3, patchedVersions: [], allVersions: true },
    ]);
  });

  it('version-unknown: 全版対象の記録が無ければ、該当は 0（alpha-forms。* から上限ありは全版対象ではない）', () => {
    const a = assessOne(unknownVer('alpha-forms'), data);
    expect(a.status).toBe('version-unknown');
    expect(a.recordedCount).toBe(2);
    expect(a.matchedCount).toBe(0);
    expect(a.matched).toEqual([]);
  });

  it('not-covered: 収録の無い slug', () => {
    const a = assessOne(estimated('omega-unlisted', '1.0.0'), data);
    expect(a.status).toBe('not-covered');
    expect(a.recordedCount).toBe(0);
    expect(a.matchedCount).toBe(0);
    expect(a.matched).toEqual([]);
  });

  it('not-covered: 版不明でも、収録が無ければ not-covered', () => {
    const a = assessOne(unknownVer('omega-unlisted', ['1.0.0', '2.0.0']), data);
    expect(a.status).toBe('not-covered');
  });

  it('unavailable: data が null', () => {
    const out = assessWordPressPlugins([estimated('alpha-forms', '2.2.0'), unknownVer('gamma-seo'), estimated('omega-unlisted', '1.0.0')], null);
    expect(out).toHaveLength(3);
    for (const p of out) {
      expect(p.assessment?.status, p.name).toBe('unavailable');
      expect(p.assessment?.recordedCount, p.name).toBe(0);
      expect(p.assessment?.matchedCount, p.name).toBe(0);
      expect(p.assessment?.matched, p.name).toEqual([]);
    }
  });

  it('unavailable: schemaVersion が違う・plugins が無い・形が違う値', () => {
    const fxData = loadFixture();
    const bads: unknown[] = [
      { ...fxData, schemaVersion: 2 },
      { ...fxData, schemaVersion: '1' },
      { ...fxData, plugins: undefined },
      { ...fxData, plugins: [] },
      {},
      'not json data',
      42,
      [],
    ];
    for (const bad of bads) {
      const out = assessWordPressPlugins([estimated('alpha-forms', '2.2.0')], bad as AssessData);
      expect(out[0].assessment?.status, JSON.stringify(bad)?.slice(0, 60)).toBe('unavailable');
      expect(out[0].assessment?.matched).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------
// 範囲の端（§6 T03「範囲の端」）
// ---------------------------------------------------------------------------

describe('範囲の端', () => {
  it('上限を含む: 上限ちょうどは該当、上限より上は該当しない', () => {
    expect(inRange(['1.0.0', 1, '2.0.0', 1], '2.0.0')).toBe(true);
    expect(inRange(['1.0.0', 1, '2.0.0', 1], '2.0.1')).toBe(false);
  });

  it('上限を含まない: 上限ちょうどは該当しない、その直前は該当', () => {
    expect(inRange(['1.0.0', 1, '2.0.0', 0], '2.0.0')).toBe(false);
    expect(inRange(['1.0.0', 1, '2.0.0', 0], '1.9.9')).toBe(true);
  });

  it('下限を含む: 下限ちょうどは該当、下限より下は該当しない', () => {
    expect(inRange(['1.0.0', 1, '2.0.0', 1], '1.0.0')).toBe(true);
    expect(inRange(['1.0.0', 1, '2.0.0', 1], '0.9.9')).toBe(false);
  });

  it('下限を含まない: 下限ちょうどは該当しない、その直後は該当', () => {
    expect(inRange(['1.0.0', 0, '2.0.0', 1], '1.0.0')).toBe(false);
    expect(inRange(['1.0.0', 0, '2.0.0', 1], '1.0.1')).toBe(true);
  });

  it('* から上限: 下限なし', () => {
    expect(inRange(['*', 1, '2.0.0', 0], '0.0.1')).toBe(true);
    expect(inRange(['*', 1, '2.0.0', 0], '2.0.0')).toBe(false);
  });

  it('下限から *: 上限なし', () => {
    expect(inRange(['3.0.0', 1, '*', 1], '99.0')).toBe(true);
    expect(inRange(['3.0.0', 1, '*', 1], '2.9.9')).toBe(false);
  });

  it('* から *: どの版でも該当し、allVersions が true', () => {
    for (const v of ['0.0.1', '1.0', '99.99.99', '1.0-dev']) {
      expect(inRange(['*', 1, '*', 1], v), v).toBe(true);
    }
    const data = makeData({ 'edge-plugin': [rec({ n: 1, cve: '2099-1', cvss: 5, ranges: [['*', 1, '*', 1]] })] });
    expect(assessOne(estimated('edge-plugin', '1.0'), data).matched[0].allVersions).toBe(true);
  });

  it('範囲が 2 つ: どちらかに入れば該当、間と外は該当しない', () => {
    const ranges: Range[] = [
      ['1.0.0', 1, '1.2.9', 1],
      ['2.0.0', 1, '2.0.5', 0],
    ];
    const data = makeData({ 'two-ranges': [rec({ n: 7, cve: '2099-7', cvss: 7, ranges, patched: ['1.3.0', '2.0.5'] })] });
    const hit = (v: string): string => assessOne(estimated('two-ranges', v), data).status;
    expect(hit('1.1.0')).toBe('needs-review');
    expect(hit('1.2.9')).toBe('needs-review');
    expect(hit('2.0.3')).toBe('needs-review');
    expect(hit('1.5.0')).toBe('no-match');
    expect(hit('2.0.5')).toBe('no-match');
    expect(hit('0.9.0')).toBe('no-match');
    const a = assessOne(estimated('two-ranges', '2.0.0'), data);
    expect(a.matched[0].allVersions).toBe(false);
    expect([...a.matched[0].patchedVersions].sort()).toEqual(['1.3.0', '2.0.5']);
  });

  it('比べ方は §5.1 のとおり（末尾の .0 は同じ版、プレリリースは正式版より前）', () => {
    expect(inRange(['1.0', 1, '1.2', 1], '1.2.0')).toBe(true);
    expect(inRange(['1.0', 1, '1.2.0', 0], '1.2')).toBe(false);
    expect(inRange(['*', 1, '2.0.0', 0], '2.0.0-beta1')).toBe(true);
    expect(inRange(['2.0.0', 1, '*', 1], '2.0.0-beta1')).toBe(false);
    expect(inRange(['1.0.0', 1, '1.9.9', 1], '1.10.0')).toBe(false);
  });

  it('推定した版の v の接頭辞は除いて比べる（T01 は表示のため元の綴りを残す）', () => {
    expect(inRange(['1.0.0', 1, '1.2.9', 1], 'v1.2')).toBe(true);
  });

  // §5.1「範囲の * は、それだけのときに「すべての版」。1.* のような書き方はワイルドカードとして扱わない」
  it('1.* はワイルドカードではない: 上限 1.* は 1.x の全部を含まない（陰性）', () => {
    // 1.* を「1 の系列すべて」と読むと 1.5.0 が該当してしまう
    expect(inRange(['*', 1, '1.*', 1], '1.5.0')).toBe(false);
    expect(inRange(['*', 1, '1.*', 1], '2.0.0')).toBe(false);
    // 陽性の対照: 上限より明らかに前の版は該当する
    expect(inRange(['*', 1, '1.*', 1], '0.9.0')).toBe(true);
  });

  it('1.* はワイルドカードではない: 下限 1.* の範囲は全版対象にならない（allVersions が false。陰性）', () => {
    // 1.* を「制限なし」と読むと 0.5.0 が該当してしまう
    expect(inRange(['1.*', 1, '*', 1], '0.5.0')).toBe(false);
    const data = makeData({ 'partial-star': [rec({ n: 1, cve: '2099-61', cvss: 5, ranges: [['1.*', 1, '*', 1]] })] });
    const a = assessOne(estimated('partial-star', '2.0.0'), data);
    expect(a.status).toBe('needs-review');
    expect(a.matched[0].allVersions).toBe(false);
  });

  it('1.* を含む範囲は、版不明のときの該当（全版対象）に入らない（陰性）', () => {
    const data = makeData({
      'partial-star': [
        rec({ n: 1, cve: '2099-62', cvss: 5, ranges: [['1.*', 1, '*', 1]] }),
        rec({ n: 2, cve: '2099-63', cvss: 5, ranges: [['*', 1, '1.*', 1]] }),
        rec({ n: 3, cve: '2099-64', cvss: 5, ranges: [['1.*', 1, '2.*', 1]] }),
      ],
    });
    const a = assessOne(unknownVer('partial-star'), data);
    expect(a.status).toBe('version-unknown');
    expect(a.recordedCount).toBe(3);
    expect(a.matchedCount).toBe(0);
    expect(a.matched).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 版不明と全版対象（H11）
// ---------------------------------------------------------------------------

describe('H11: 版不明のプラグイン', () => {
  const data = makeData({
    'mixed-plugin': [
      rec({ n: 1, cve: '2099-11', cvss: 9.8, ranges: [['*', 1, '*', 1]] }),
      rec({ n: 2, cve: '2099-12', cvss: 8.1, ranges: [['*', 1, '5.0.0', 0]], patched: ['5.0.0'] }),
      rec({ n: 3, cve: '2099-13', cvss: 7.0, ranges: [['1.0.0', 1, '1.0.0', 1]] }),
      rec({ n: 4, cve: '2099-14', cvss: 6.0, ranges: [['*', 1, '*', 1]], info: 1 }),
      rec({ n: 5, cve: 0, cvss: 0, ranges: [['*', 1, '*', 1]] }),
    ],
  });

  it('全版対象の記録（informational を除く）だけが該当に入り、ほかの記録は入らない', () => {
    const a = assessOne(unknownVer('mixed-plugin'), data);
    expect(a.status).toBe('version-unknown');
    expect(a.recordedCount).toBe(4);
    expect(a.matchedCount).toBe(2);
    expect(matchedIds(a)).toEqual([uuidOf(1), uuidOf(5)].sort());
    for (const m of a.matched) expect(m.allVersions).toBe(true);
  });

  it('候補が複数あっても、候補の版では照合しない（候補 1.0.0 に当たる記録も入らない）', () => {
    const a = assessOne(unknownVer('mixed-plugin', ['1.0.0', '4.0.0']), data);
    expect(a.status).toBe('version-unknown');
    expect(matchedIds(a)).toEqual([uuidOf(1), uuidOf(5)].sort());
  });

  it('versionStatus が無く version も無い（形の古いデータ）ときも、版不明として扱う', () => {
    const a = assessOne({ name: 'mixed-plugin' }, data);
    expect(a.status).toBe('version-unknown');
    expect(matchedIds(a)).toEqual([uuidOf(1), uuidOf(5)].sort());
  });

  it('版が推定できたときは、範囲の記録も該当に入る（陽性の対照）', () => {
    const a = assessOne(estimated('mixed-plugin', '1.0.0'), data);
    expect(a.status).toBe('needs-review');
    expect(matchedIds(a)).toEqual([uuidOf(1), uuidOf(2), uuidOf(3), uuidOf(5)].sort());
    expect(a.matchedCount).toBe(4);
  });
});

// ---------------------------------------------------------------------------
// informational（§5.2）
// ---------------------------------------------------------------------------

describe('informational の記録は、収録件数にも該当にも入らない', () => {
  it('範囲に入る informational は該当にならない', () => {
    const data = makeData({
      'info-plugin': [
        rec({ n: 1, cve: '2099-21', cvss: 5, ranges: [['*', 1, '3.0.0', 1]], info: 1 }),
        rec({ n: 2, cve: '2099-22', cvss: 5, ranges: [['*', 1, '1.0.0', 1]] }),
      ],
    });
    const a = assessOne(estimated('info-plugin', '2.0.0'), data);
    expect(a.status).toBe('no-match');
    expect(a.recordedCount).toBe(1);
    expect(a.matchedCount).toBe(0);
  });

  it('informational しか無い slug は、収録なし（not-covered）', () => {
    const data = makeData({ 'info-only': [rec({ n: 1, cve: '2099-23', cvss: 5, ranges: [['*', 1, '*', 1]], info: 1 })] });
    const a = assessOne(estimated('info-only', '1.0.0'), data);
    expect(a.status).toBe('not-covered');
    expect(a.recordedCount).toBe(0);
    expect(a.matched).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 該当が 11 件以上（§5.2「最大 10 件と、該当の総数」）
// ---------------------------------------------------------------------------

describe('該当が 11 件以上で、10 件と総数になる', () => {
  // 12 件すべてが該当。CVSS は 1.0〜9.9 の合成の値（2 件は同じ 9.8 で、CVE の新しさで並ぶ）
  const specs: RecSpec[] = [
    { n: 101, cve: '2099-5', cvss: 9.8, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 102, cve: '2100-1', cvss: 9.8, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 103, cve: '2099-9999', cvss: 7.5, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 104, cve: '2099-10000', cvss: 7.5, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 105, cve: '2099-30', cvss: 9.9, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 106, cve: '2099-31', cvss: 6.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 107, cve: '2099-32', cvss: 5.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 108, cve: '2099-33', cvss: 4.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 109, cve: '2099-34', cvss: 3.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 110, cve: '2099-35', cvss: 2.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 111, cve: '2099-36', cvss: 1.5, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 112, cve: '2099-37', cvss: 1.0, ranges: [['*', 1, '9.0.0', 0]] },
  ];
  const data = makeData({ 'many-plugin': specs.map(rec) });

  it('matched は 10 件、matchedCount は 12、recordedCount は 12', () => {
    const a = assessOne(estimated('many-plugin', '1.0.0'), data);
    expect(a.status).toBe('needs-review');
    expect(a.matched).toHaveLength(10);
    expect(a.matchedCount).toBe(12);
    expect(a.recordedCount).toBe(12);
  });

  it('CVSS の高い順。同じなら CVE の新しい順（年、次に番号を数として比べる）。残るのは上位 10 件', () => {
    const a = assessOne(estimated('many-plugin', '1.0.0'), data);
    expect(a.matched.map((m) => m.cve)).toEqual([
      'CVE-2099-30', // 9.9
      'CVE-2100-1', // 9.8（年が新しい）
      'CVE-2099-5', // 9.8
      'CVE-2099-10000', // 7.5（番号が大きい）
      'CVE-2099-9999', // 7.5
      'CVE-2099-31',
      'CVE-2099-32',
      'CVE-2099-33',
      'CVE-2099-34',
      'CVE-2099-35',
    ]);
  });

  it('ちょうど 10 件なら 10 件すべてと総数 10（境界）', () => {
    const ten = makeData({ 'ten-plugin': specs.slice(0, 10).map(rec) });
    const a = assessOne(estimated('ten-plugin', '1.0.0'), ten);
    expect(a.matched).toHaveLength(10);
    expect(a.matchedCount).toBe(10);
  });

  // CVSS なし（データの 0 → null）と CVE なしが混ざるとき（設計メモ「仕様の解釈」4）
  const mixedSpecs: RecSpec[] = [
    { n: 201, cve: '2099-41', cvss: 9.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 202, cve: '2099-42', cvss: 8.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 203, cve: '2099-43', cvss: 7.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 204, cve: '2099-44', cvss: 6.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 205, cve: 0, cvss: 5.0, ranges: [['*', 1, '9.0.0', 0]] }, // CVE なし
    { n: 206, cve: '2099-1', cvss: 5.0, ranges: [['*', 1, '9.0.0', 0]] }, // 同じ CVSS で CVE あり（番号は小さい）
    { n: 207, cve: '2099-46', cvss: 4.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 208, cve: '2099-47', cvss: 3.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 209, cve: '2099-48', cvss: 2.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 210, cve: '2099-49', cvss: 1.0, ranges: [['*', 1, '9.0.0', 0]] },
    { n: 211, cve: '2100-50', cvss: 0, ranges: [['*', 1, '9.0.0', 0]] }, // CVSS なし（CVE は最も新しい）
  ];

  it('CVSS なし（null）は CVSS のある記録の後ろ。11 件以上では先に外れる', () => {
    const a = assessOne(estimated('mixed-plugin', '1.0.0'), makeData({ 'mixed-plugin': mixedSpecs.map(rec) }));
    expect(a.matchedCount).toBe(11);
    expect(a.matched).toHaveLength(10);
    expect(a.matched.map((m) => m.id)).not.toContain(uuidOf(211));
    for (const m of a.matched) expect(m.cvss).not.toBeNull();
  });

  it('CVSS なし（null）は、10 件以内なら末尾に並ぶ', () => {
    const fewer = mixedSpecs.filter((s) => s.n !== 209 && s.n !== 210);
    const a = assessOne(estimated('mixed-plugin', '1.0.0'), makeData({ 'mixed-plugin': fewer.map(rec) }));
    expect(a.matchedCount).toBe(9);
    expect(a.matched.map((m) => m.id)).toEqual(
      [201, 202, 203, 204, 206, 205, 207, 208, 211].map(uuidOf)
    );
    expect(a.matched[a.matched.length - 1].cvss).toBeNull();
    expect(a.matched[a.matched.length - 1].cve).toBe('CVE-2100-50');
  });

  it('同じ CVSS なら、CVE なし（null）は CVE ありの後ろ', () => {
    const a = assessOne(estimated('mixed-plugin', '1.0.0'), makeData({ 'mixed-plugin': mixedSpecs.map(rec) }));
    const ids = a.matched.map((m) => m.id);
    expect(ids.indexOf(uuidOf(206))).toBeGreaterThanOrEqual(0);
    expect(ids.indexOf(uuidOf(205))).toBe(ids.indexOf(uuidOf(206)) + 1);
    expect(a.matched[ids.indexOf(uuidOf(205))].cve).toBeNull();
  });

  it('版不明で全版対象が 11 件以上でも、10 件と総数', () => {
    const all = makeData({
      'all-plugin': specs.map((s) => rec({ ...s, ranges: [['*', 1, '*', 1]] })),
    });
    const a = assessOne(unknownVer('all-plugin'), all);
    expect(a.status).toBe('version-unknown');
    expect(a.matched).toHaveLength(10);
    expect(a.matchedCount).toBe(12);
  });
});

// ---------------------------------------------------------------------------
// slug の大文字・小文字、候補が複数（K1）
// ---------------------------------------------------------------------------

describe('slug の大文字・小文字と、複数のプラグイン', () => {
  const data = loadFixture() as unknown as AssessData;

  it('slug の大文字・小文字の違いを吸収する（Alpha-Forms → alpha-forms の記録）。表示の名前は変えない', () => {
    const out = assessWordPressPlugins([estimated('Alpha-Forms', '2.2.0')], data);
    expect(out[0].name).toBe('Alpha-Forms');
    expect(out[0].assessment?.status).toBe('needs-review');
    expect(out[0].assessment?.recordedCount).toBe(2);
    expect(out[0].assessment?.matchedCount).toBe(1);
  });

  it('複数のプラグインを、それぞれ独立に照合する（同じ記録が 2 つの slug にあるときも、それぞれに入る）', () => {
    const plugins: WpExtensionInfo[] = [
      estimated('alpha-forms', '2.2.0'),
      estimated('beta-gallery', '2.0.5'),
      estimated('zeta-cache', '0.9.4'),
      unknownVer('gamma-seo', ['1.0.0', '2.0.0']),
      estimated('omega-unlisted', '1.0.0'),
      estimated('ZETA-CACHE-EXTRA', '0.9.4'),
    ];
    const out = assessWordPressPlugins(plugins, data);
    expect(out.map((p) => p.name)).toEqual(plugins.map((p) => p.name));
    const byName = (n: string) => out.find((p) => p.name === n)!.assessment!;
    expect(byName('alpha-forms').status).toBe('needs-review');
    // beta-gallery 2.0.5: 範囲 [2.0.0, 2.0.5) の上限を含まないので CVE-2025-20002 は外れ、[*, 2.1.0) の CVE-2026-10009 だけ
    expect(byName('beta-gallery').status).toBe('needs-review');
    expect(byName('beta-gallery').matched.map((m) => m.cve)).toEqual(['CVE-2026-10009']);
    // zeta-cache 0.9.4: (0.9.0, 0.9.4] の上限を含む
    expect(byName('zeta-cache').status).toBe('needs-review');
    expect(byName('zeta-cache').matched.map((m) => m.cve)).toEqual(['CVE-2026-10009']);
    expect(byName('beta-gallery').matched[0].id).toBe(byName('zeta-cache').matched[0].id);
    expect(byName('gamma-seo').status).toBe('version-unknown');
    expect(byName('omega-unlisted').status).toBe('not-covered');
    expect(byName('ZETA-CACHE-EXTRA').status).toBe('not-covered');
  });

  it('同じ slug の綴り違いが 2 つ並んでも（T01 はまとめるが、渡された配列はそのまま）、それぞれに結果が付く', () => {
    const out = assessWordPressPlugins([estimated('alpha-forms', '2.2.0'), estimated('ALPHA-FORMS', '2.3.1')], data);
    expect(out).toHaveLength(2);
    expect(out[0].assessment?.status).toBe('needs-review');
    expect(out[1].assessment?.status).toBe('no-match');
  });

  it('プラグインが 0 個なら空の配列', () => {
    expect(assessWordPressPlugins([], data)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 戻り値の形（§5.2「項目の名前は固定」・「plugins を書き換えない」）
// ---------------------------------------------------------------------------

describe('戻り値の形', () => {
  const data = loadFixture() as unknown as AssessData;

  it('plugins を書き換えず、新しい配列を返す。元の項目（name・version・versionStatus・versionCandidates）は残る', () => {
    const plugins: WpExtensionInfo[] = [estimated('alpha-forms', '2.2.0'), unknownVer('gamma-seo', ['1.0.0', '2.0.0'])];
    const before = JSON.parse(JSON.stringify(plugins));
    const out = assessWordPressPlugins(plugins, data);
    expect(plugins).toEqual(before);
    expect(out).not.toBe(plugins);
    expect(out[0]).not.toBe(plugins[0]);
    for (const p of plugins) expect(Object.prototype.hasOwnProperty.call(p, 'assessment')).toBe(false);
    expect(out[0]).toMatchObject(before[0]);
    expect(out[1]).toMatchObject(before[1]);
  });

  it('data を書き換えない', () => {
    const fresh = loadFixture();
    const before = JSON.stringify(fresh);
    assessWordPressPlugins([estimated('alpha-forms', '1.4.0'), unknownVer('gamma-seo')], fresh as unknown as AssessData);
    expect(JSON.stringify(fresh)).toBe(before);
  });

  it('assessment のキーは status・recordedCount・matchedCount・matched。matched の各件は id・cve・cvss・patchedVersions・allVersions', () => {
    const out = assessWordPressPlugins([estimated('alpha-forms', '1.4.0')], data);
    const a = out[0].assessment!;
    expect(Object.keys(a).sort()).toEqual(['matched', 'matchedCount', 'recordedCount', 'status']);
    for (const m of a.matched) {
      expect(Object.keys(m).sort()).toEqual(['allVersions', 'cve', 'cvss', 'id', 'patchedVersions']);
      expect(m.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
      expect(m.id).toHaveLength(36);
      expect(m.cve === null || /^CVE-\d{4}-\d+$/.test(m.cve)).toBe(true);
      expect(m.cvss === null || (typeof m.cvss === 'number' && m.cvss > 0 && m.cvss <= 10)).toBe(true);
      expect(Array.isArray(m.patchedVersions)).toBe(true);
      expect(typeof m.allVersions).toBe('boolean');
    }
  });

  it('id は 22 文字から UUID（36 文字）に戻した形で、固定データの id と一致する', () => {
    const fx = loadFixture();
    const out = assessWordPressPlugins([estimated('alpha-forms', '1.4.0')], fx as unknown as AssessData);
    const expected = fx.plugins['alpha-forms'].map((r) => toUuid(r[0])).sort();
    expect(matchedIds(out[0].assessment!)).toEqual(expected);
  });

  it('assessment のほかに項目を足さない', () => {
    const out = assessWordPressPlugins([estimated('alpha-forms', '2.2.0')], data);
    expect(Object.keys(out[0]).sort()).toEqual(['assessment', 'name', 'version', 'versionStatus']);
  });
});

// ---------------------------------------------------------------------------
// 通信も chrome の API も使わない（§5.2）
// ---------------------------------------------------------------------------

describe('照合の関数は通信も chrome の API も使わない', () => {
  it('src/detection/wordpress-advisory.ts と wordpress-version.ts に fetch・chrome.・動的 import・URL の文字列が無い', () => {
    for (const rel of ['src/detection/wordpress-advisory.ts', 'src/detection/wordpress-version.ts']) {
      const raw = fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
      // 説明のコメント（「動的 import() は使えない」など）で落ちないよう、コードの書き方の確認はコメントを除いてから行う
      const src = stripComments(raw);
      expect(src, rel).not.toMatch(/\bfetch\s*\(/);
      expect(src, rel).not.toMatch(/\bchrome\s*\./);
      expect(src, rel).not.toMatch(/\bimport\s*\(/);
      expect(src, rel).not.toMatch(/XMLHttpRequest|importScripts/);
      expect(raw, rel).not.toMatch(/wordpress-plugins\.json/);
    }
  });
});
