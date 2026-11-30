/**
 * v1.8.3 T02 / F2（H7・指示書 §4.1）: 表示用の関数を、脆弱性 DB を import しないモジュールへ分ける
 *
 * 設計メモ docs/dev/v1.8.3/design/T02.md の「実装の方針」で決めた公開 API:
 *   - src/shared/advisory-display.ts … resolveTechAdvisoryDisplayInfo / formatAdvisoryRecommendation /
 *     getEffectiveFixStatus / resolveRecommendedVersion / sortAdvisoriesByPriority（DB を import しない）
 *   - src/shared/evidence-display.ts … filterDisplayEvidences / isGenericClassEvidence（DB も検出ルールも import しない）
 *   - src/detection/advisory.ts・src/detection/engine.ts は同じ関数を再 export する（既存の import を壊さない）
 *   - ポップアップ・ダッシュボード・CSV・JSON・Markdown から import をたどっても、同梱 DB と検出ルールに届かない
 *   - resolveTechAdvisoryDisplayInfo はレポート（技術）が持つ値だけを使い、DB を引かない
 *   - Markdown の DB の版は、レポートが持つ版だけを使う（無ければ「不明」）
 *
 * 同梱 DB の中身は読まない（tests/test-hygiene.test.ts）。照合が要るところは固定 DB（setup が差し替え済み）を使う。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';
import { FIXTURE_ADVISORY_DB } from './setup/advisory-db';
import * as advisoryModule from '../src/detection/advisory';
import * as engineModule from '../src/detection/engine';
import { generateMarkdownReport } from '../src/export/markdown';
import { exportReportToCsv } from '../src/export/csv';
import { exportReportToJson } from '../src/export/json';
import { renderTechModalHtml, renderTechRowHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml, renderLibrarySecurityTableHtml } from '../src/dashboard/render';
import type { DetectedTechnology, Evidence, InspectionReport, SecurityAdvisory } from '../src/shared/types';

const ADVISORY_DISPLAY_PATH = path.join(REPO_ROOT, 'src', 'shared', 'advisory-display.ts');
const EVIDENCE_DISPLAY_PATH = path.join(REPO_ROOT, 'src', 'shared', 'evidence-display.ts');

const ADVISORY_DISPLAY_FUNCTIONS = [
  'resolveTechAdvisoryDisplayInfo',
  'formatAdvisoryRecommendation',
  'getEffectiveFixStatus',
  'resolveRecommendedVersion',
  'sortAdvisoriesByPriority',
] as const;
const EVIDENCE_DISPLAY_FUNCTIONS = ['filterDisplayEvidences', 'isGenericClassEvidence'] as const;

type AnyFn = (...args: never[]) => unknown;
interface AdvisoryDisplayModule {
  resolveTechAdvisoryDisplayInfo: typeof advisoryModule.resolveTechAdvisoryDisplayInfo;
  formatAdvisoryRecommendation: typeof advisoryModule.formatAdvisoryRecommendation;
  getEffectiveFixStatus: typeof advisoryModule.getEffectiveFixStatus;
  resolveRecommendedVersion: typeof advisoryModule.resolveRecommendedVersion;
  sortAdvisoriesByPriority: typeof advisoryModule.sortAdvisoriesByPriority;
}
interface EvidenceDisplayModule {
  filterDisplayEvidences: (evidences: Evidence[]) => Evidence[];
  isGenericClassEvidence: (ev: Evidence) => boolean;
}

async function loadAdvisoryDisplay(): Promise<AdvisoryDisplayModule> {
  expect(fs.existsSync(ADVISORY_DISPLAY_PATH), 'src/shared/advisory-display.ts がありません').toBe(true);
  // 実装の前はモジュールが無いので、パスを変数にして読む（型検査で落とさない）
  const mod = (await import(/* @vite-ignore */ ADVISORY_DISPLAY_PATH)) as Record<string, unknown>;
  for (const name of ADVISORY_DISPLAY_FUNCTIONS) {
    expect(typeof mod[name], `src/shared/advisory-display.ts が ${name} を export していません`).toBe('function');
  }
  return mod as unknown as AdvisoryDisplayModule;
}

async function loadEvidenceDisplay(): Promise<EvidenceDisplayModule> {
  expect(fs.existsSync(EVIDENCE_DISPLAY_PATH), 'src/shared/evidence-display.ts がありません').toBe(true);
  const mod = (await import(/* @vite-ignore */ EVIDENCE_DISPLAY_PATH)) as Record<string, unknown>;
  for (const name of EVIDENCE_DISPLAY_FUNCTIONS) {
    expect(typeof mod[name], `src/shared/evidence-display.ts が ${name} を export していません`).toBe('function');
  }
  return mod as unknown as EvidenceDisplayModule;
}

// ---------------------------------------------------------------------------
// import のたどり方（TypeScript のソースを静的に読む）
// ---------------------------------------------------------------------------

/** 同梱 DB のファイルかどうか（ファイル名は文字列で書かず、正規表現で見分ける） */
const BUNDLED_DB_RE = /[\\/]src[\\/]detection[\\/]advisory-db\.json$/;
/** 検出ルール（src/detection/rules/ 以下） */
const DETECTION_RULES_RE = /[\\/]src[\\/]detection[\\/]rules(?:[\\/]|\.ts$|$)/;

/**
 * import / export … from / 副作用 import / 動的 import の指定子を返す。
 * 型だけの import（`import type …`、`export type … from`）は、ビルドで消えるので除く。
 */
function importSpecifiers(source: string): string[] {
  const noComments = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/[^\n]*/g, '$1');
  const specs: string[] = [];
  const staticRe = /\b(import|export)\s+(type\s+)?(?:[\w*{}\s,$]+?\s+from\s+)?['"]([^'"]+)['"]/g;
  for (const m of noComments.matchAll(staticRe)) {
    if (m[2]) continue;
    specs.push(m[3]);
  }
  for (const m of noComments.matchAll(/\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    specs.push(m[1]);
  }
  return specs;
}

function resolveSpecifier(fromFile: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null; // パッケージ（vite など）は対象外
  const base = path.resolve(path.dirname(fromFile), spec);
  for (const cand of [base, `${base}.ts`, `${base}.tsx`, path.join(base, 'index.ts')]) {
    if (fs.existsSync(cand) && fs.statSync(cand).isFile()) return cand;
  }
  return null;
}

/** 起点のファイルから import をたどって届くファイルと、各ファイルに最初に届いた経路（親）を返す */
function importGraph(entries: string[]): { files: Set<string>; parent: Map<string, string> } {
  const files = new Set<string>();
  const parent = new Map<string, string>();
  const stack = [...entries.map((e) => path.resolve(e))];
  while (stack.length > 0) {
    const file = stack.pop() as string;
    if (files.has(file)) continue;
    files.add(file);
    if (!/\.tsx?$/.test(file)) continue;
    for (const spec of importSpecifiers(fs.readFileSync(file, 'utf-8'))) {
      const resolved = resolveSpecifier(file, spec);
      if (!resolved) continue;
      if (!parent.has(resolved) && !entries.includes(resolved)) parent.set(resolved, file);
      stack.push(resolved);
    }
  }
  return { files, parent };
}

function chainOf(file: string, parent: Map<string, string>): string {
  const chain: string[] = [];
  let cur: string | undefined = file;
  while (cur) {
    chain.push(path.relative(REPO_ROOT, cur).split(path.sep).join('/'));
    cur = parent.get(cur);
  }
  return chain.reverse().join(' → ');
}

function forbiddenReached(entries: string[], re: RegExp): string[] {
  const { files, parent } = importGraph(entries);
  return [...files].filter((f) => re.test(f)).map((f) => chainOf(f, parent));
}

const UI_ENTRIES: Array<[string, string]> = [
  ['ポップアップ（popup.html の入口）', 'src/popup/popup.ts'],
  ['ダッシュボード（dashboard.html の入口）', 'src/dashboard/dashboard.ts'],
  ['ポップアップの描画', 'src/popup/render.ts'],
  ['ダッシュボードの描画', 'src/dashboard/render.ts'],
  ['CSV の出力', 'src/export/csv.ts'],
  ['JSON の出力', 'src/export/json.ts'],
  ['Markdown の出力', 'src/export/markdown.ts'],
];

describe('T02 H7: import のたどり方（テストの道具の確認）', () => {
  it('service worker から import をたどると同梱 DB に届くこと（陽性の対照: たどり方が壊れていないこと）', () => {
    const reached = forbiddenReached([path.join(REPO_ROOT, 'src', 'background', 'service-worker.ts')], BUNDLED_DB_RE);
    expect(reached.length, 'service worker から同梱 DB に届きません（import のたどり方が壊れています）').toBeGreaterThan(0);
  });

  it('popup.html と dashboard.html の入口のスクリプトが、上の起点と同じファイルであること', () => {
    const popupHtml = fs.readFileSync(path.join(REPO_ROOT, 'popup.html'), 'utf-8');
    const dashboardHtml = fs.readFileSync(path.join(REPO_ROOT, 'dashboard.html'), 'utf-8');
    expect(popupHtml).toMatch(/<script[^>]+src=["']\/src\/popup\/popup\.ts["']/);
    expect(dashboardHtml).toMatch(/<script[^>]+src=["']\/src\/dashboard\/dashboard\.ts["']/);
  });

  it('型だけの import はたどらず、値の import・再 export・動的 import はたどること', () => {
    const src = [
      "import type { A } from './a';",
      "export type { B } from './b';",
      "import { c } from './c';",
      "export { d } from './d';",
      "export * from './e';",
      "import './f';",
      "const g = await import('./g');",
      "// import { h } from './h';",
    ].join('\n');
    expect(importSpecifiers(src).sort()).toEqual(['./c', './d', './e', './f', './g']);
  });
});

describe('T02 H7: 画面と出力は同梱 DB と検出ルールを推移的に import しない（陰性）', () => {
  it.each(UI_ENTRIES)('%s（%s）から同梱 DB に届かないこと', (_label, rel) => {
    const reached = forbiddenReached([path.join(REPO_ROOT, rel)], BUNDLED_DB_RE);
    expect(reached, `同梱 DB に届く経路があります:\n${reached.join('\n')}`).toEqual([]);
  });

  it.each(UI_ENTRIES)('%s（%s）から検出ルール（src/detection/rules）に届かないこと', (_label, rel) => {
    const reached = forbiddenReached([path.join(REPO_ROOT, rel)], DETECTION_RULES_RE);
    expect(reached, `検出ルールに届く経路があります:\n${reached.join('\n')}`).toEqual([]);
  });

  it('移す先のモジュール（advisory-display・evidence-display）が、同梱 DB にも検出ルールにも届かないこと', () => {
    expect(fs.existsSync(ADVISORY_DISPLAY_PATH), 'src/shared/advisory-display.ts がありません').toBe(true);
    expect(fs.existsSync(EVIDENCE_DISPLAY_PATH), 'src/shared/evidence-display.ts がありません').toBe(true);
    const entries = [ADVISORY_DISPLAY_PATH, EVIDENCE_DISPLAY_PATH];
    expect(forbiddenReached(entries, BUNDLED_DB_RE)).toEqual([]);
    expect(forbiddenReached(entries, DETECTION_RULES_RE)).toEqual([]);
  });
});

describe('T02 H7: 移した関数と再 export（既存の import を壊さない）', () => {
  it.each(ADVISORY_DISPLAY_FUNCTIONS)('src/detection/advisory.ts の %s は src/shared/advisory-display.ts と同じ関数であること', async (name) => {
    const display = (await loadAdvisoryDisplay()) as unknown as Record<string, AnyFn>;
    const legacy = advisoryModule as unknown as Record<string, AnyFn>;
    expect(typeof legacy[name], `src/detection/advisory.ts が ${name} を export していません`).toBe('function');
    expect(legacy[name]).toBe(display[name]);
  });

  it.each(EVIDENCE_DISPLAY_FUNCTIONS)('src/detection/engine.ts の %s は src/shared/evidence-display.ts と同じ関数であること', async (name) => {
    const display = (await loadEvidenceDisplay()) as unknown as Record<string, AnyFn>;
    const legacy = engineModule as unknown as Record<string, AnyFn>;
    expect(typeof legacy[name], `src/detection/engine.ts が ${name} を export していません`).toBe('function');
    expect(legacy[name]).toBe(display[name]);
  });

  it('service worker が使う照合の関数は、引き続き src/detection/advisory.ts にあること', () => {
    expect(typeof advisoryModule.matchOfflineAdvisories).toBe('function');
    expect(typeof advisoryModule.getAdvisoryDbMetadata).toBe('function');
    expect(typeof advisoryModule.setTestAdvisoryDatabase).toBe('function');
  });
});

// ---------------------------------------------------------------------------
// resolveTechAdvisoryDisplayInfo はレポートの値だけを使う
// ---------------------------------------------------------------------------

function baseTech(overrides: Partial<DetectedTechnology>): DetectedTechnology {
  return {
    technology: 'Apache',
    category: 'web-server',
    detected: true,
    confidence: 100,
    confidenceLevel: 'high',
    version: null,
    evidence: [],
    advisories: [],
    ...overrides,
  } as DetectedTechnology;
}

/** 固定 DB で照合したときの Apache の収録件数（DB を引いていれば、この値が出てしまう） */
function fixtureApacheCount(): number {
  const libs = FIXTURE_ADVISORY_DB.libraries as Record<string, { versions?: unknown[] }>;
  return Array.isArray(libs.apache?.versions) ? libs.apache.versions.length : 0;
}

describe('T02 H7: resolveTechAdvisoryDisplayInfo はレポート（技術）が持つ値だけを使う', () => {
  it('前提: 固定 DB には Apache の収録があること（DB を引いたかどうかを見分けるため）', () => {
    expect(fixtureApacheCount()).toBeGreaterThan(0);
    expect(typeof FIXTURE_ADVISORY_DB.dataVersion).toBe('string');
  });

  it('技術が収録件数・取得元・dataVersion を持つときは、その値をそのまま使うこと（陽性）', async () => {
    const { resolveTechAdvisoryDisplayInfo } = await loadAdvisoryDisplay();
    const info = resolveTechAdvisoryDisplayInfo(
      baseTech({
        version: '2.4.62',
        advisoryMatchStatus: 'Not Affected',
        productAdvisoryCount: 7,
        productSources: ['curated', 'OSV'],
        advisoryDataVersion: 'report-data-version',
      })
    );
    expect(info.count).toBe(7);
    expect(info.sources).toEqual(['curated', 'OSV']);
    expect(info.sourcesText).toBe('curated / OSV');
    expect(info.dataVersion).toBe('report-data-version');
    expect(info.isDistro).toBe(false);
    expect(info.statusLabel).toContain('収録 7 件');
    expect(info.statusLabel).toContain('report-data-version');
  });

  it('技術が値を持たないとき、固定 DB の収録件数・dataVersion を引かないこと（陰性: DB を読まない）', async () => {
    const { resolveTechAdvisoryDisplayInfo } = await loadAdvisoryDisplay();
    const fixtureDataVersion = String(FIXTURE_ADVISORY_DB.dataVersion);
    const info = resolveTechAdvisoryDisplayInfo(
      baseTech({ version: '2.4.62', advisoryMatchStatus: 'Not Affected' })
    );
    expect(info.count).toBe(0);
    expect(info.count).not.toBe(fixtureApacheCount());
    expect(info.sources).toEqual([]);
    expect(info.dataVersion).toBe('不明');
    expect(info.statusLabel).not.toContain(fixtureDataVersion);
  });

  it('ディストリ版で上流版の件数を持たないとき、DB から数え直さないこと（陰性）', async () => {
    const { resolveTechAdvisoryDisplayInfo } = await loadAdvisoryDisplay();
    const info = resolveTechAdvisoryDisplayInfo(
      baseTech({
        version: '2.4.41 (Ubuntu)',
        distroHint: 'Ubuntu',
        advisoryMatchStatus: 'Needs Review',
        productAdvisoryCount: 3,
        productSources: ['curated'],
        advisoryDataVersion: 'report-data-version',
      })
    );
    expect(info.isDistro).toBe(true);
    expect(info.upstreamAdvisoriesCount).toBeUndefined();
    expect(info.statusLabel).toContain('Needs Review');
    expect(info.statusLabel).not.toContain('上流版');
  });

  it('ディストリ版で上流版の件数を持つときは、その値を使うこと（陽性）', async () => {
    const { resolveTechAdvisoryDisplayInfo } = await loadAdvisoryDisplay();
    const info = resolveTechAdvisoryDisplayInfo(
      baseTech({
        version: '2.4.41 (Ubuntu)',
        distroHint: 'Ubuntu',
        advisoryMatchStatus: 'Needs Review',
        productAdvisoryCount: 3,
        productSources: ['curated'],
        advisoryDataVersion: 'report-data-version',
        upstreamAdvisoriesCount: 2,
      })
    );
    expect(info.isDistro).toBe(true);
    expect(info.upstreamAdvisoriesCount).toBe(2);
    expect(info.statusLabel).toContain('上流版では 2 件');
  });

  it('既知脆弱性が複数あるときは件数を数えたラベルになること（候補が複数）', async () => {
    const { resolveTechAdvisoryDisplayInfo } = await loadAdvisoryDisplay();
    const advisories = [
      { id: 'CVE-2000-0001', severity: 'high', title: 'a' },
      { id: 'CVE-2000-0002', severity: 'low', title: 'b' },
      { id: 'CVE-2000-0003', severity: 'medium', title: 'c' },
    ] as unknown as SecurityAdvisory[];
    const info = resolveTechAdvisoryDisplayInfo(
      baseTech({
        version: '2.4.49',
        advisoryMatchStatus: 'Potentially Affected',
        productAdvisoryCount: 9,
        productSources: ['curated', 'NVD'],
        advisoryDataVersion: 'report-data-version',
        advisories,
      })
    );
    expect(info.statusLabel).toBe('既知脆弱性あり (3件)');
  });
});

// ---------------------------------------------------------------------------
// sortAdvisoriesByPriority（DB を使わない純粋関数。H7 / reviewFocus）
// ---------------------------------------------------------------------------

describe('T02 H7: sortAdvisoriesByPriority は DB を使わずに並べる', () => {
  it('KEV → 重大度 → CVSS の降順に並べ、入力の配列を変えないこと（候補が複数）', async () => {
    const { sortAdvisoriesByPriority } = await loadAdvisoryDisplay();
    const input = [
      { id: 'CVE-2000-0001', severity: 'medium', cvssScore: 6.1 },
      { id: 'CVE-2000-0002', severity: 'critical', cvssScore: 9.0 },
      { id: 'CVE-2000-0003', severity: 'high', cvssScore: 7.5, kev: true },
      { id: 'CVE-2000-0004', severity: 'critical', cvssScore: 9.8 },
      { id: 'CVE-2000-0005', severity: 'low', cvssScore: 3.1, kev: true },
      { id: 'CVE-2000-0006', severity: 'high', cvssScore: null },
    ];
    const before = JSON.stringify(input);
    const sorted = sortAdvisoriesByPriority(input);
    expect(sorted.map((a) => a.id)).toEqual([
      'CVE-2000-0003',
      'CVE-2000-0005',
      'CVE-2000-0004',
      'CVE-2000-0002',
      'CVE-2000-0006',
      'CVE-2000-0001',
    ]);
    expect(JSON.stringify(input)).toBe(before);
    expect(sorted).not.toBe(input);
  });

  it('1 件だけ・空の配列でも壊れないこと（単一のケース）', async () => {
    const { sortAdvisoriesByPriority } = await loadAdvisoryDisplay();
    expect(sortAdvisoriesByPriority([])).toEqual([]);
    expect(sortAdvisoriesByPriority([{ id: 'CVE-2000-0001', severity: 'high' }])).toEqual([
      { id: 'CVE-2000-0001', severity: 'high' },
    ]);
  });

  it('固定 DB を空の DB に差し替えても、並べ方が変わらないこと（DB を引かない）', async () => {
    const { sortAdvisoriesByPriority } = await loadAdvisoryDisplay();
    const input = [
      { id: 'CVE-2000-0001', severity: 'low', cvssScore: 2 },
      { id: 'CVE-2000-0002', severity: 'high', cvssScore: 8 },
    ];
    const withFixture = sortAdvisoriesByPriority(input).map((a) => a.id);
    advisoryModule.setTestAdvisoryDatabase({ libraries: {}, generatedAt: '' });
    const withEmpty = sortAdvisoriesByPriority(input).map((a) => a.id);
    expect(withEmpty).toEqual(withFixture);
  });
});

// ---------------------------------------------------------------------------
// filterDisplayEvidences / isGenericClassEvidence（engine から移す）
// ---------------------------------------------------------------------------

function evidence(type: Evidence['type'], value: string, extra: Partial<Evidence> = {}): Evidence {
  return { type, name: 'HTMLコンテンツ', value, source: 'https://shop.example.test/', ...extra } as Evidence;
}

describe('T02 H7: filterDisplayEvidences（移した後も同じ動き）', () => {
  it('ほかに根拠があるときは汎用クラスの根拠を省き、同じ type と value の重複を 1 件にまとめること（候補が複数）', async () => {
    const { filterDisplayEvidences } = await loadEvidenceDisplay();
    const generic = evidence('html', '.container', { detail: '汎用クラス' });
    const script = evidence('script-url', 'https://cdn.example.test/lib.js', { name: 'スクリプトURL' });
    const dup = evidence('script-url', ' https://cdn.example.test/lib.js ', { name: 'スクリプトURL' });
    const header = evidence('response-header', 'Apache', { name: 'Server' });
    const out = filterDisplayEvidences([generic, script, dup, header]);
    expect(out).toEqual([script, header]);
  });

  it('汎用クラスの根拠しか無いときは残すこと（単一のケース）', async () => {
    const { filterDisplayEvidences } = await loadEvidenceDisplay();
    const generic = evidence('html', '.container', { detail: '汎用クラス' });
    expect(filterDisplayEvidences([generic])).toEqual([generic]);
  });

  it('空の配列・配列でない値は空の配列を返すこと', async () => {
    const { filterDisplayEvidences } = await loadEvidenceDisplay();
    expect(filterDisplayEvidences([])).toEqual([]);
    expect(filterDisplayEvidences(undefined as unknown as Evidence[])).toEqual([]);
  });

  it('isGenericClassEvidence: 汎用クラスは true、特定の技術の印は false', async () => {
    const { isGenericClassEvidence } = await loadEvidenceDisplay();
    expect(isGenericClassEvidence(evidence('html', '.container'))).toBe(true);
    expect(isGenericClassEvidence(evidence('dom-marker', 'lg:container'))).toBe(true);
    expect(isGenericClassEvidence(evidence('html', 'container ng-scope'))).toBe(false);
    expect(isGenericClassEvidence(evidence('script-url', 'https://cdn.example.test/container.js'))).toBe(false);
  });
});

// ---------------------------------------------------------------------------
// Markdown の DB の版（markdown.ts の後退をやめる。指示書 §4.1）
// ---------------------------------------------------------------------------

/** 保存済みの合成レポート（tests/fixtures/reports/）を土台にする */
function minimalReport(overrides: Partial<InspectionReport> = {}): InspectionReport {
  const base = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', 'relative-urls-only.json'), 'utf-8')
  ) as InspectionReport;
  return { ...base, ...overrides };
}

function sectionLines(md: string): { versionRow: string; snapshotNote: string } {
  const lines = md.split('\n');
  return {
    versionRow: lines.find((l) => l.startsWith('| オフライン脆弱性DBバージョン |')) || '',
    snapshotNote: lines.find((l) => l.includes('オフライン脆弱性DBスナップショット (')) || '',
  };
}

describe('T02 §4.1: Markdown の DB の版はレポートが持つ版だけを使う', () => {
  it('レポートが 8 桁の版を持つときは YYYY-MM-DD にして、概要と注記の両方に出すこと（陽性）', () => {
    const raw = String(FIXTURE_ADVISORY_DB.dataVersion);
    expect(raw).toMatch(/^\d{8}$/);
    const expected = `${raw.slice(0, 4)}-${raw.slice(4, 6)}-${raw.slice(6, 8)}`;
    const md = generateMarkdownReport(minimalReport({ advisoryDatabaseVersion: raw }));
    const { versionRow, snapshotNote } = sectionLines(md);
    expect(versionRow).toBe(`| オフライン脆弱性DBバージョン | ${expected} |`);
    expect(snapshotNote).toContain(`オフライン脆弱性DBスナップショット (${expected})`);
  });

  it('レポートが YYYY-MM-DD などの版を持つときは、そのまま出すこと（陽性）', () => {
    const md = generateMarkdownReport(minimalReport({ advisoryDatabaseVersion: 'report-db-version' }));
    const { versionRow, snapshotNote } = sectionLines(md);
    expect(versionRow).toBe('| オフライン脆弱性DBバージョン | report-db-version |');
    expect(snapshotNote).toContain('オフライン脆弱性DBスナップショット (report-db-version)');
  });

  it('DB の版を持たない古いレポートでも壊れず、版は「不明」と出ること（陰性: 同梱 DB の版や固定の日付で埋めない）', () => {
    const report = minimalReport();
    delete (report as Partial<InspectionReport>).advisoryDatabaseVersion;
    let md = '';
    expect(() => {
      md = generateMarkdownReport(report);
    }).not.toThrow();
    const { versionRow, snapshotNote } = sectionLines(md);
    expect(versionRow).toBe('| オフライン脆弱性DBバージョン | 不明 |');
    expect(snapshotNote).toContain('オフライン脆弱性DBスナップショット (不明)');
  });

  it('DB の版が空の文字列のときも「不明」と出ること（陰性）', () => {
    const md = generateMarkdownReport(minimalReport({ advisoryDatabaseVersion: '' }));
    expect(sectionLines(md).versionRow).toBe('| オフライン脆弱性DBバージョン | 不明 |');
  });

  it('DB の版も収録件数も持たない古い形の技術を含むレポートで、Markdown・CSV・JSON・画面の描画が例外を出さないこと', () => {
    const oldTechs: DetectedTechnology[] = [
      baseTech({ technology: 'jQuery', category: 'js-css-library', version: '1.12.4' }),
      baseTech({ technology: 'Apache', version: '2.4.41 (Ubuntu)', distroHint: 'Ubuntu' }),
      baseTech({ technology: 'PHP', category: 'programming-language', version: null }),
    ];
    const report = minimalReport({ technologies: oldTechs });
    delete (report as Partial<InspectionReport>).advisoryDatabaseVersion;
    expect(() => generateMarkdownReport(report)).not.toThrow();
    expect(() => exportReportToCsv(report)).not.toThrow();
    expect(() => exportReportToJson(report)).not.toThrow();
    for (const t of oldTechs) {
      expect(() => renderTechRowHtml(t)).not.toThrow();
      expect(() => renderTechModalHtml(t)).not.toThrow();
    }
    expect(() => renderLibrarySecurityTableHtml(oldTechs)).not.toThrow();
    expect(() => renderFullTechnologiesHtml(oldTechs)).not.toThrow();
  });
});
