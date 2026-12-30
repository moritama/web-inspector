/**
 * v1.8.7 T01（H1・指示書 §3.2）: CVSS の値が無い記録を、値を作らずに照合・表示・書き出しする
 *
 * 確かめること
 *   - 照合（matchOfflineAdvisories）: 仮の点数（9.8 / 7.5 / 6.0 / 3.5 / 5.0）を作らず、null のまま渡す。
 *     maxCvss は点数のある記録だけの最大値、1 件も無ければ null
 *   - 並び順: KEV → 重大度 → 点数。同じ重大度では、点数の無いものを後にする
 *   - 指摘（SEC-CVE-*）: 点数の無い high の記録だけが該当したとき、指摘の重大度は high
 *   - 5 つの出力（ポップアップ・ダッシュボード・Markdown・CSV・JSON）に「CVSS null」「CVSS 0」「NaN」と仮の点数が出ない
 *     （点数の無い記録だけが該当・点数のある記録と混ざって該当の両方）
 *   - ポップアップの記録の表示は「CVSS なし（重大度 高）」。バッジは最大の点数があれば今のまま、無ければ「CVE n 件」
 *   - JSON は cvssScore: null
 *
 * 照合は合成の DB（ID は架空）で行い、同梱 DB は読まない。保存済みのレポートの出力が変わらないことは
 * tests/display-output-golden.test.ts と tests/report-lint.test.ts が確かめる（このファイルでは扱わない）。
 */
import { describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import {
  AdvisoryDatabase,
  matchOfflineAdvisories,
  setTestAdvisoryDatabase,
  sortAdvisoriesByPriority,
} from '../src/detection/advisory';
import { renderLibrarySecurityTableHtml } from '../src/dashboard/render';
import { buildDisplayOutputs, DISPLAY_OUTPUT_KINDS, DisplayOutputKind } from './helpers/display-outputs';
import type { DomSignals, FindingException, InspectionReport } from '../src/shared/types';

const NO_SCORE_SOURCE = 'GHSA severity (no CVSS v3)';
/** 今の照合が作っている仮の点数（§3.1）と、ダッシュボードの仮の値 */
const FAKE_SCORES = ['9.8', '7.5', '6.0', '3.5', '5.0', '6.1'];
/**
 * JavaScript で数の 5.0・6.0 を文字列にすると「5」「6」になる（`CVSS 5`・`"maxCvss": 5`）。
 * 小数点も数字も続かない「5」「6」も仮の点数として探す（「CVSS 5.3」は対象外）
 */
const FAKE_SCORES_AS_INTEGER = ['5', '6'];

const JQ_VERSION = '2.2.4';

interface SyntheticRecord {
  cve: string;
  severity: 'critical' | 'high' | 'medium' | 'low';
  /** null は点数なし。undefined は項目そのものが無い（古い形式） */
  cvssScore?: number | null;
  kev?: boolean;
  omitSeverity?: boolean;
}

function makeDb(records: SyntheticRecord[]): AdvisoryDatabase {
  return {
    generatedAt: new Date().toISOString(),
    libraries: {
      jquery: {
        aliases: ['jquery'],
        versions: records.map((r) => {
          const scored = typeof r.cvssScore === 'number';
          return {
            range: '< 3.0.0',
            cve: r.cve,
            ...(r.cvssScore !== undefined ? { cvssScore: r.cvssScore } : {}),
            ...(r.omitSeverity ? {} : { severity: r.severity }),
            title: `Fictional issue ${r.cve}`,
            fixedVersion: '3.0.0',
            fixStatus: 'fixed',
            kev: Boolean(r.kev),
            advisoryUrl: /^CVE-/.test(r.cve)
              ? `https://nvd.nist.gov/vuln/detail/${r.cve}`
              : `https://github.com/advisories/${r.cve}`,
            scoreSource: scored ? 'nvd@nist.gov (Primary)' : NO_SCORE_SOURCE,
            origin: 'auto',
            sources: ['osv'],
          };
        }),
        eol: [],
      },
    },
  } as unknown as AdvisoryDatabase;
}

const UNSCORED_HIGH: SyntheticRecord = { cve: 'GHSA-t01h-0001-hhhh', severity: 'high', cvssScore: null };
const UNSCORED_LOW: SyntheticRecord = { cve: 'GHSA-t01l-0001-llll', severity: 'low', cvssScore: null };
const UNSCORED_MEDIUM: SyntheticRecord = { cve: 'GHSA-t01m-0001-mmmm', severity: 'medium', cvssScore: null };
const SCORED_MEDIUM: SyntheticRecord = { cve: 'CVE-2099-71053', severity: 'medium', cvssScore: 5.3 };

describe('T01 §3.2 照合: 仮の点数を作らず null のまま渡す', () => {
  it('陽性: 点数の無い high の記録だけが該当したとき、cvssScore は null・重大度は high・maxCvss は null であること', () => {
    const r = matchOfflineAdvisories('jQuery', JQ_VERSION, makeDb([UNSCORED_HIGH]));
    expect(r.matchStatus).toBe('Potentially Affected');
    expect(r.offlineMatchStatus).toBe('Matched');
    expect(r.advisories).toHaveLength(1);
    expect(r.advisories[0].cvssScore).toBeNull();
    expect(r.advisories[0].severity).toBe('high');
    expect(r.maxCvss).toBeNull();
  });

  it('陽性: 点数の無い記録が複数（high と low）だけ該当したとき、どれも null で、maxCvss は null であること', () => {
    const r = matchOfflineAdvisories('jQuery', JQ_VERSION, makeDb([UNSCORED_HIGH, UNSCORED_LOW]));
    expect(r.advisories).toHaveLength(2);
    for (const a of r.advisories) expect(a.cvssScore, a.id).toBeNull();
    expect(r.maxCvss).toBeNull();
  });

  it('陽性: 点数のある記録と混ざって該当したとき、maxCvss は点数のある記録だけの最大値で、点数の無い記録は null のままであること', () => {
    const r = matchOfflineAdvisories('jQuery', JQ_VERSION, makeDb([UNSCORED_HIGH, SCORED_MEDIUM]));
    expect(r.maxCvss).toBe(5.3);
    expect(r.advisories.find((a) => a.id === UNSCORED_HIGH.cve)?.cvssScore).toBeNull();
    expect(r.advisories.find((a) => a.id === SCORED_MEDIUM.cve)?.cvssScore).toBe(5.3);
  });

  it('陰性（変わらない）: 点数のある記録だけが該当したとき、点数と maxCvss は今までどおりであること', () => {
    const r = matchOfflineAdvisories('jQuery', JQ_VERSION, makeDb([SCORED_MEDIUM]));
    expect(r.advisories[0].cvssScore).toBe(5.3);
    expect(r.maxCvss).toBe(5.3);
  });

  it('陰性: 点数の項目が無い（古い形式の）記録にも、仮の点数を作らないこと', () => {
    const r = matchOfflineAdvisories(
      'jQuery',
      JQ_VERSION,
      makeDb([
        { cve: 'GHSA-t01o-0001-aaaa', severity: 'critical', cvssScore: undefined },
        { cve: 'GHSA-t01o-0002-bbbb', severity: 'medium', cvssScore: undefined, omitSeverity: true },
      ])
    );
    expect(r.advisories).toHaveLength(2);
    for (const a of r.advisories) expect(typeof a.cvssScore, a.id).not.toBe('number');
    expect(r.maxCvss).toBeNull();
  });
});

describe('T01 §3.2 並び順: KEV → 重大度 → 点数。同じ重大度では点数の無いものを後にする', () => {
  it('照合の結果の並び順（候補が複数）', () => {
    const r = matchOfflineAdvisories(
      'jQuery',
      JQ_VERSION,
      makeDb([
        { cve: 'CVE-2099-71043', severity: 'medium', cvssScore: 4.3 },
        { cve: 'GHSA-t01s-0001-hhhh', severity: 'high', cvssScore: null },
        { cve: 'CVE-2099-71072', severity: 'high', cvssScore: 7.2 },
        { cve: 'GHSA-t01s-0002-cccc', severity: 'critical', cvssScore: null },
        { cve: 'GHSA-t01s-0003-kkkk', severity: 'low', cvssScore: null, kev: true },
      ])
    );
    expect(r.advisories.map((a) => a.id)).toEqual([
      'GHSA-t01s-0003-kkkk', // KEV が先頭（点数なし・low でも）
      'GHSA-t01s-0002-cccc', // critical（点数なし）
      'CVE-2099-71072', // high（点数あり）
      'GHSA-t01s-0001-hhhh', // high（点数なし）は点数のある high の後
      'CVE-2099-71043', // medium
    ]);
    expect(r.maxCvss).toBe(7.2);
  });

  it('sortAdvisoriesByPriority: 同じ重大度では、点数の無いものが点数のあるもの（低い点数でも）の後になること', () => {
    const sorted = sortAdvisoriesByPriority([
      { id: 'GHSA-t01s-0010-aaaa', severity: 'low', cvssScore: null },
      { id: 'CVE-2099-71020', severity: 'low', cvssScore: 2.0 },
      { id: 'GHSA-t01s-0011-bbbb', severity: 'high', cvssScore: null },
      { id: 'CVE-2099-71070', severity: 'high', cvssScore: 7.0 },
    ]);
    expect(sorted.map((a) => a.id)).toEqual(['CVE-2099-71070', 'GHSA-t01s-0011-bbbb', 'CVE-2099-71020', 'GHSA-t01s-0010-aaaa']);
  });

  // 境界: 有効な CVSS 0.0（cvssScore: 0）は「点数あり」。null・undefined を 0 扱いしない。
  // ID の降順の比較に落ちると点数の無いもの（GHSA-…）が先になるので、ID は点数の無いものが辞書順で大きくなるようにしている
  it('sortAdvisoriesByPriority（境界）: 同じ重大度で点数 0 と点数なし（null・undefined）を比べると、点数 0 が先になること', () => {
    const sorted = sortAdvisoriesByPriority([
      { id: 'GHSA-t01s-0020-nnnn', severity: 'low', cvssScore: null },
      { id: 'GHSA-t01s-0021-uuuu', severity: 'low' },
      { id: 'CVE-2099-71000', severity: 'low', cvssScore: 0 },
    ]);
    expect(sorted[0].id).toBe('CVE-2099-71000');
    expect(sorted.slice(1).map((a) => a.id).sort()).toEqual(['GHSA-t01s-0020-nnnn', 'GHSA-t01s-0021-uuuu']);
  });

  it('照合の結果の並び順（境界）: 同じ重大度で点数 0 の記録が、点数の無い記録より先になること', () => {
    const r = matchOfflineAdvisories(
      'jQuery',
      JQ_VERSION,
      makeDb([
        { cve: 'GHSA-t01s-0022-nnnn', severity: 'low', cvssScore: null },
        { cve: 'CVE-2099-71001', severity: 'low', cvssScore: 0 },
      ])
    );
    expect(r.advisories.map((a) => a.id)).toEqual(['CVE-2099-71001', 'GHSA-t01s-0022-nnnn']);
  });
});

// ---------------------------------------------------------------------------
// 調査の全体（service worker）→ 5 つの出力
// ---------------------------------------------------------------------------

const PAGE_URL = 'https://shop.example.test/';

function domSignals(): DomSignals {
  return {
    url: PAGE_URL,
    title: 'Example',
    metaTags: [],
    scriptUrls: [`https://cdn.example.test/jquery-${JQ_VERSION}.min.js`],
    linkUrls: [],
    domMarkers: [],
    htmlSnippets: [],
    mixedContent: [],
    cookiesFromDocument: [],
    cssAssets: [],
  } as DomSignals;
}

function deps(): InspectionDependencies {
  return {
    tab: { id: 701, url: PAGE_URL },
    fetchDomSignals: vi.fn().mockResolvedValue(domSignals()),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: { jquery: JQ_VERSION }, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url: PAGE_URL, headers: {}, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([] as FindingException[]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
  };
}

async function inspectWith(records: SyntheticRecord[]): Promise<InspectionReport> {
  setTestAdvisoryDatabase(makeDb(records));
  try {
    return await executeInspection(deps());
  } finally {
    setTestAdvisoryDatabase(null);
  }
}

function jqueryOf(report: InspectionReport) {
  const t = report.technologies.find((x) => x.technology === 'jQuery');
  expect(t, 'jQuery が検出されていること').toBeDefined();
  return t!;
}

function cveFinding(report: InspectionReport) {
  const c = report.securityChecks.find((x) => x.checkId === 'SEC-CVE-JQUERY');
  expect(c, 'SEC-CVE-JQUERY の指摘があること').toBeDefined();
  return c!;
}

describe('T01 §3.2 指摘（SEC-CVE-*）の重大度は記録の重大度に従う', () => {
  it('陽性: 点数の無い high の記録だけが該当したとき、指摘の重大度は high で、技術の maxCvss は null であること', async () => {
    const report = await inspectWith([UNSCORED_HIGH]);
    expect(cveFinding(report).severity).toBe('high');
    const jq = jqueryOf(report);
    expect(jq.maxCvss ?? null).toBeNull();
    expect(jq.advisories?.[0]?.cvssScore).toBeNull();
  });

  it('陽性: 点数の無い high と点数のある medium（5.3）が混ざって該当したとき、指摘の重大度は high、maxCvss は 5.3 であること', async () => {
    const report = await inspectWith([UNSCORED_HIGH, SCORED_MEDIUM]);
    expect(cveFinding(report).severity).toBe('high');
    expect(jqueryOf(report).maxCvss).toBe(5.3);
  });

  it('陰性: 点数の無い low の記録だけが該当したとき、指摘の重大度は low のまま（medium などに上げない）であること', async () => {
    const report = await inspectWith([UNSCORED_LOW]);
    expect(cveFinding(report).severity).toBe('low');
  });

  it('陰性: 指摘の文面に「CVSS」の仮の点数が出ないこと', async () => {
    const report = await inspectWith([UNSCORED_HIGH]);
    const c = cveFinding(report);
    const text = `${c.name} ${c.observed} ${c.description} ${c.recommendation}`;
    expect(text).not.toMatch(/CVSS\s*[:：]?\s*(?:null|undefined|NaN|0(?![.\d])|\d)/);
  });
});

/** 出力に出てはいけない文字列（§3.2・受け入れ条件） */
function forbiddenHits(text: string): string[] {
  const hits: string[] = [];
  if (/CVSS\s*[:：]?\s*null/i.test(text)) hits.push('CVSS null');
  if (/CVSS\s*[:：]?\s*undefined/i.test(text)) hits.push('CVSS undefined');
  if (/CVSS\s*[:：]?\s*0(?:\.0)?(?![.\d])/.test(text)) hits.push('CVSS 0');
  if (/NaN/.test(text)) hits.push('NaN');
  for (const s of [...FAKE_SCORES, ...FAKE_SCORES_AS_INTEGER]) {
    const esc = s.replace('.', '\\.');
    if (new RegExp(`CVSS[^0-9<>"\\n]{0,4}(?<![\\d.])${esc}(?![.\\d])`).test(text)) hits.push(`仮の点数 CVSS ${s}`);
    if (new RegExp(`"(?:cvssScore|maxCvss)"\\s*:\\s*${esc}(?![.\\d])`).test(text)) hits.push(`仮の点数 JSON ${s}`);
  }
  return hits;
}

describe('T01 出力の検査の関数（forbiddenHits）自体の確かめ', () => {
  it('陽性: 小数点の落ちた仮の点数（CVSS 5・"maxCvss": 5・"cvssScore": 6）を見つけること', () => {
    expect(forbiddenHits('<span>CVE CVSS 5</span>')).toContain('仮の点数 CVSS 5');
    expect(forbiddenHits('該当 1件 (CVSS 5)')).toContain('仮の点数 CVSS 5');
    expect(forbiddenHits('{"maxCvss": 5}')).toContain('仮の点数 JSON 5');
    expect(forbiddenHits('{"cvssScore": 6,')).toContain('仮の点数 JSON 6');
    expect(forbiddenHits('CVSS 6.0')).toContain('仮の点数 CVSS 6.0');
  });

  it('陰性: 本物の点数（CVSS 5.3・"maxCvss": 5.3・CVSS 6.5）と「CVSS なし」は見つけないこと', () => {
    expect(forbiddenHits('<span>CVSS 5.3</span> 該当 1件 (CVSS 5.3) {"maxCvss": 5.3, "cvssScore": 6.5} CVSS 6.5')).toEqual([]);
    expect(forbiddenHits('CVSS なし（重大度 中）')).toEqual([]);
  });
});

/** CSV（全セルを二重引用符で囲む形）を行とセルに分ける */
function parseCsv(csv: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let cell = '';
  let inQuote = false;
  for (let i = 0; i < csv.length; i++) {
    const ch = csv[i];
    if (inQuote) {
      if (ch === '"' && csv[i + 1] === '"') {
        cell += '"';
        i++;
      } else if (ch === '"') {
        inQuote = false;
      } else {
        cell += ch;
      }
    } else if (ch === '"') {
      inQuote = true;
    } else if (ch === ',') {
      row.push(cell);
      cell = '';
    } else if (ch === '\n') {
      row.push(cell);
      rows.push(row);
      row = [];
      cell = '';
    } else if (ch !== '\r') {
      cell += ch;
    }
  }
  if (cell !== '' || row.length > 0) {
    row.push(cell);
    rows.push(row);
  }
  return rows;
}

/** CSV の技術の表で、jQuery の行の「最大CVSS」のセル */
function csvMaxCvssOfJquery(csv: string): string {
  const rows = parseCsv(csv);
  const headerIdx = rows.findIndex((r) => r.includes('最大CVSS') && r.includes('技術名'));
  expect(headerIdx, 'CSV に技術の表の見出しがあること').toBeGreaterThanOrEqual(0);
  const header = rows[headerIdx];
  const col = header.indexOf('最大CVSS');
  const row = rows.slice(headerIdx + 1).find((r) => r[0] === 'jQuery' && r.length === header.length);
  expect(row, 'CSV に jQuery の行があること').toBeDefined();
  return row![col];
}

const SCENARIOS: Array<[string, SyntheticRecord[]]> = [
  ['点数の無い記録だけが該当', [UNSCORED_HIGH]],
  // medium の仮の点数（6.0 → 文字列で「6」）と、maxCvss の仮の値（5.0 → 「5」）の経路
  ['点数の無い medium の記録だけが該当', [UNSCORED_MEDIUM]],
  ['点数の無い記録が複数だけ該当', [UNSCORED_HIGH, UNSCORED_LOW]],
  ['点数のある記録と混ざって該当', [UNSCORED_HIGH, SCORED_MEDIUM]],
];

describe('T01 §3.2 5 つの出力に「CVSS null」「CVSS 0」「NaN」と仮の点数が出ない', () => {
  const cases = SCENARIOS.flatMap(([name, records]) => DISPLAY_OUTPUT_KINDS.map((kind) => [name, kind, records] as const));

  it.each(cases)('陰性: %s のとき、%s に出てはいけない文字列が無いこと', async (_name, kind, records) => {
    const report = await inspectWith(records);
    const outputs = buildDisplayOutputs(report);
    expect(forbiddenHits(outputs[kind as DisplayOutputKind])).toEqual([]);
  });
});

describe('T01 §3.2 表示: 点数の無い記録は「CVSS なし（重大度 高）」、バッジは最大の点数が無ければ「CVE n 件」', () => {
  it('ポップアップ（点数の無い high だけ）: 記録の表示が「CVSS なし（重大度 高）」で、一覧のバッジは「CVE 1 件」であること', async () => {
    const outputs = buildDisplayOutputs(await inspectWith([UNSCORED_HIGH]));
    const popup = outputs['popup.html'];
    expect(popup).toContain(UNSCORED_HIGH.cve);
    expect(popup).toContain('CVSS なし（重大度 高）');
    expect(popup).toMatch(/CVE\s*1\s*件/);
  });

  /** 「CVSS なし（重大度 …）」の出る回数（1 つの記録が何か所に出るかは実装に任せ、記録の数との比で見る） */
  const countNoScoreLabels = (html: string): number => (html.match(/CVSS なし（重大度 [^）<]+）/g) ?? []).length;

  it('ポップアップ（点数の無い記録が複数）: 記録ごとに「CVSS なし（重大度 …）」が出て、バッジは「CVE 2 件」であること', async () => {
    const one = countNoScoreLabels(buildDisplayOutputs(await inspectWith([UNSCORED_HIGH]))['popup.html']);
    const outputs = buildDisplayOutputs(await inspectWith([UNSCORED_HIGH, UNSCORED_LOW]));
    const popup = outputs['popup.html'];
    expect(popup).toContain('CVSS なし（重大度 高）');
    expect(one).toBeGreaterThanOrEqual(1);
    expect(countNoScoreLabels(popup)).toBe(one * 2);
    expect(popup).toMatch(/CVE\s*2\s*件/);
  });

  it('ポップアップ（混ざって該当）: 点数のある記録は今までどおり「CVSS 5.3」、点数の無い記録だけが「CVSS なし（重大度 高）」、バッジは最大の点数のままであること', async () => {
    const one = countNoScoreLabels(buildDisplayOutputs(await inspectWith([UNSCORED_HIGH]))['popup.html']);
    const outputs = buildDisplayOutputs(await inspectWith([UNSCORED_HIGH, SCORED_MEDIUM]));
    const popup = outputs['popup.html'];
    expect(popup).toContain('CVSS 5.3');
    expect(popup).toContain('CVSS なし（重大度 高）');
    expect(one).toBeGreaterThanOrEqual(1);
    // 点数のある記録には「CVSS なし」を付けない（点数の無い記録 1 件ぶんだけ）
    expect(countNoScoreLabels(popup)).toBe(one);
  });

  it('ダッシュボード: 最大の点数が無いときは件数を示し、あるときは今までどおり最大の点数を示すこと', async () => {
    const only = buildDisplayOutputs(await inspectWith([UNSCORED_HIGH]))['dashboard.html'];
    expect(only).toContain(UNSCORED_HIGH.cve);
    expect(only).toMatch(/(?:CVE|該当)\s*1\s*件/);
    const mixed = buildDisplayOutputs(await inspectWith([UNSCORED_HIGH, SCORED_MEDIUM]))['dashboard.html'];
    expect(mixed).toContain('CVSS 5.3');
  });

  /** ライブラリのセキュリティの表（renderLibrarySecurityTableHtml）の、jQuery の「該当 n件 …」のバッジの文字列 */
  const libraryTableBadge = (report: InspectionReport): string => {
    const html = renderLibrarySecurityTableHtml(report.technologies.filter((t) => t.technology === 'jQuery'));
    const m = html.match(/該当\s*\d+\s*件[^<]*/);
    expect(m, 'ライブラリのセキュリティの表に「該当 n件」のバッジがあること').not.toBeNull();
    return m![0].trim();
  };

  it('ダッシュボード（ライブラリのセキュリティの表）: 点数の無い記録だけなら「該当 n件」だけで、仮の点数（6.1 など）や CVSS を付けないこと', async () => {
    const one = libraryTableBadge(await inspectWith([UNSCORED_HIGH]));
    expect(one).toMatch(/^該当\s*1\s*件/);
    expect(one).not.toMatch(/CVSS/);
    const two = libraryTableBadge(await inspectWith([UNSCORED_HIGH, UNSCORED_LOW]));
    expect(two).toMatch(/^該当\s*2\s*件/);
    expect(two).not.toMatch(/CVSS/);
  });

  it('ダッシュボード（ライブラリのセキュリティの表）: 混ざって該当したときは、今までどおり「該当 n件 (CVSS 最大の点数)」であること', async () => {
    expect(libraryTableBadge(await inspectWith([UNSCORED_HIGH, SCORED_MEDIUM]))).toBe('該当 2件 (CVSS 5.3)');
  });

  it('JSON: 点数の無い記録は cvssScore: null（項目は残す）、最大の点数は点数のある記録だけから決まること', async () => {
    const only = JSON.parse(buildDisplayOutputs(await inspectWith([UNSCORED_HIGH])).json) as InspectionReport;
    const jq = only.technologies.find((t) => t.technology === 'jQuery')!;
    const adv = jq.advisories!.find((a) => a.id === UNSCORED_HIGH.cve)!;
    expect(Object.prototype.hasOwnProperty.call(adv, 'cvssScore')).toBe(true);
    expect(adv.cvssScore).toBeNull();
    expect(adv.severity).toBe('high');
    expect(jq.maxCvss ?? null).toBeNull();

    const mixed = JSON.parse(buildDisplayOutputs(await inspectWith([UNSCORED_HIGH, SCORED_MEDIUM])).json) as InspectionReport;
    const jq2 = mixed.technologies.find((t) => t.technology === 'jQuery')!;
    expect(jq2.maxCvss).toBe(5.3);
    expect(jq2.advisories!.find((a) => a.id === UNSCORED_HIGH.cve)!.cvssScore).toBeNull();
  });

  it('CSV: 「最大CVSS」の列は、点数の無い記録だけなら数にならず、混ざっていれば点数のある記録だけの最大値であること', async () => {
    const only = csvMaxCvssOfJquery(buildDisplayOutputs(await inspectWith([UNSCORED_HIGH])).csv);
    expect(only).not.toMatch(/^\s*\d/);
    expect(only).not.toMatch(/null|undefined|NaN/);
    const mixed = csvMaxCvssOfJquery(buildDisplayOutputs(await inspectWith([UNSCORED_HIGH, SCORED_MEDIUM])).csv);
    expect(mixed).toBe('5.3');
  });

  it('Markdown: 点数の無い記録も ID と重大度つきで一覧に出ること', async () => {
    const md = buildDisplayOutputs(await inspectWith([UNSCORED_HIGH])).md;
    expect(md).toContain(UNSCORED_HIGH.cve);
    expect(md).toMatch(new RegExp(`${UNSCORED_HIGH.cve}[^|\\n]*\\(high\\)`));
  });
});
