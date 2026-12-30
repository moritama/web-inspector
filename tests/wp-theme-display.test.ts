/**
 * Web Technology & Security Inspector
 * WordPress のテーマの照合の表示と書き出し（v1.8.8 タスク T04。指示書 H7・§5.2・§6 T04）
 * (tests/wp-theme-display.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T04.md
 *
 * - 5 つの出力（ポップアップの詳細・ダッシュボード・Markdown・CSV・JSON）で、テーマの状態ごとの文・版の出どころ
 *   （style.css の版 / 推定した版）・親テーマ（「（親テーマ: p）」）・Wordfence の記録へのリンク・著作権表示（1 回だけ）
 * - 状態ごとの文はプラグインと同じ形で、「プラグイン」を「テーマ」に変えたもの。style.css の版は「style.css の版 x と照合」
 * - テーマ用の注意文（WP_THEME_VERSION_CAUTION）を 1 回だけ。プラグインの注意文は今までどおり
 * - 著作権表示は、プラグインとテーマの両方に該当があっても 1 回だけ
 * - 「安全」「該当なし」「確定」「正確」と書かない
 * - 照合の結果を持たない保存済みの履歴は今までどおり（全体比較は tests/display-output-golden.test.ts と tests/report-lint.test.ts）
 *
 * レポートは保存済みのレポート tests/fixtures/reports/wordpress-legacy-ga.json（ホストは *.example.test）を土台にした合成のもの。
 * 著作権表示の文は合成の notice（tests/helpers/wp-theme-data.ts）を使う（同梱のデータは読まない）。版・CVE・slug はすべて合成の値。
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { Window } from 'happy-dom';
import * as fs from 'fs';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';
import { NOTICE } from './helpers/wp-theme-data';
import { renderTechModalHtml, renderTechRowHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml } from '../src/dashboard/render';
import { exportReportToCsv } from '../src/export/csv';
import { exportReportToJson } from '../src/export/json';
import { generateMarkdownReport } from '../src/export/markdown';
import type {
  DetectedTechnology,
  InspectionReport,
  WpAdvisoryDataInfo,
  WpAdvisoryNotice,
  WpExtensionInfo,
  WpPluginAdvisoryMatch,
} from '../src/shared/types';

// ---------------------------------------------------------------------------
// 共有の表示のモジュール（設計メモ「実装の方針」で決めた公開 API）
// 実装の前は export が無いので、パスを変数にして読む（型検査とファイル全体の読み込みで落とさない）
// ---------------------------------------------------------------------------

const SHARED_DISPLAY_PATH = path.join(REPO_ROOT, 'src', 'shared', 'wp-plugin-display.ts');

interface WpThemeDisplayModule {
  WP_PLUGIN_VERSION_CAUTION: string;
  WP_THEME_VERSION_CAUTION: string;
  formatWpThemeAssessmentSummary: (theme: WpExtensionInfo) => string | null;
}

let sharedModule: Partial<WpThemeDisplayModule> | null = null;

beforeAll(async () => {
  if (fs.existsSync(SHARED_DISPLAY_PATH)) {
    sharedModule = (await import(/* @vite-ignore */ SHARED_DISPLAY_PATH)) as Partial<WpThemeDisplayModule>;
  }
});

function shared(): WpThemeDisplayModule {
  expect(sharedModule, 'src/shared/wp-plugin-display.ts がありません').not.toBeNull();
  const m = sharedModule as Partial<WpThemeDisplayModule>;
  expect(typeof m.WP_THEME_VERSION_CAUTION, 'WP_THEME_VERSION_CAUTION を export していません').toBe('string');
  expect(typeof m.formatWpThemeAssessmentSummary, 'formatWpThemeAssessmentSummary を export していません').toBe('function');
  expect(typeof m.WP_PLUGIN_VERSION_CAUTION, 'WP_PLUGIN_VERSION_CAUTION（今まであるもの）が無くなっています').toBe('string');
  return m as WpThemeDisplayModule;
}
const themeCaution = (): string => shared().WP_THEME_VERSION_CAUTION;
const pluginCaution = (): string => shared().WP_PLUGIN_VERSION_CAUTION;
const themeSummary = (t: WpExtensionInfo): string | null => shared().formatWpThemeAssessmentSummary(t);

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

const LEGACY_REPORT_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', 'wordpress-legacy-ga.json');
const loadLegacyReport = (): InspectionReport => JSON.parse(fs.readFileSync(LEGACY_REPORT_PATH, 'utf-8')) as InspectionReport;

const FETCHED_AT = new Date(Date.UTC(2000, 0, 9, 3, 4, 5)).toISOString();
const advisoryData = (notice: WpAdvisoryNotice = NOTICE as unknown as WpAdvisoryNotice): WpAdvisoryDataInfo => ({
  fetchedAt: FETCHED_AT,
  notice: JSON.parse(JSON.stringify(notice)) as WpAdvisoryNotice,
});

/** 合成の UUID（36 文字、小文字の 16 進） */
const uuid = (n: number): string => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const RECORD_URL_PREFIX = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/';
const recordUrl = (n: number): string => `${RECORD_URL_PREFIX}${uuid(n)}`;

const m = (n: number, over: Partial<WpPluginAdvisoryMatch> = {}): WpPluginAdvisoryMatch => ({
  id: uuid(n),
  cve: `CVE-2099-${1000 + n}`,
  cvss: 5.0,
  patchedVersions: [],
  allVersions: false,
  ...over,
});

/** テーマ（すべての状態と、版の出どころ 2 通り、子テーマ） */
const THEMES = {
  /** ?ver= の推定の版で要確認（親テーマ） */
  needsAsset: (): WpExtensionInfo => ({
    name: 'old-parent',
    version: '1.5.0',
    versionStatus: 'estimated',
    versionSource: 'asset-ver',
    assessment: {
      status: 'needs-review',
      recordedCount: 1,
      matchedCount: 1,
      matched: [m(11, { cve: 'CVE-2099-2011', cvss: 7.5, patchedVersions: ['2.0.1'] })],
    },
  }),
  /** style.css の版で要確認（子テーマ。親は old-parent） */
  needsStyleChild: (): WpExtensionInfo => ({
    name: 'kid-theme',
    version: '1.0.0',
    versionStatus: 'estimated',
    versionSource: 'style-css',
    parentTheme: 'old-parent',
    assessment: {
      status: 'needs-review',
      recordedCount: 3,
      matchedCount: 2,
      matched: [m(12, { cve: null, cvss: null, patchedVersions: [] }), m(13, { cve: 'CVE-2099-2013', cvss: 5.4, patchedVersions: ['1.0.1'] })],
    },
  }),
  noMatchStyle: (): WpExtensionInfo => ({
    name: 'gamma-theme',
    version: '4.2.1',
    versionStatus: 'estimated',
    versionSource: 'style-css',
    assessment: { status: 'no-match', recordedCount: 1, matchedCount: 0, matched: [] },
  }),
  noMatchAsset: (): WpExtensionInfo => ({
    name: 'beta-theme',
    version: '3.0.0',
    versionStatus: 'estimated',
    versionSource: 'asset-ver',
    assessment: { status: 'no-match', recordedCount: 2, matchedCount: 0, matched: [] },
  }),
  unknownAll: (): WpExtensionInfo => ({
    name: 'all-ver-theme',
    versionStatus: 'unknown',
    assessment: {
      status: 'version-unknown',
      recordedCount: 1,
      matchedCount: 1,
      matched: [m(14, { cve: 'CVE-2099-2014', cvss: 6.1, allVersions: true })],
    },
  }),
  unknownNone: (): WpExtensionInfo => ({
    name: 'delta-theme',
    versionStatus: 'unknown',
    versionCandidates: ['1.0.0', '1.3.9'],
    assessment: { status: 'version-unknown', recordedCount: 2, matchedCount: 0, matched: [] },
  }),
  notCovered: (): WpExtensionInfo => ({
    name: 'omega-theme',
    version: '1.0.0',
    versionStatus: 'estimated',
    versionSource: 'asset-ver',
    assessment: { status: 'not-covered', recordedCount: 0, matchedCount: 0, matched: [] },
  }),
  unavailable: (): WpExtensionInfo => ({
    name: 'old-parent',
    version: '1.5.0',
    versionStatus: 'estimated',
    versionSource: 'asset-ver',
    assessment: { status: 'unavailable', recordedCount: 0, matchedCount: 0, matched: [] },
  }),
};

/** 状態ごとの文面（§5.2。空白を除いて比べる） */
const PHRASES = {
  needsAsset: '要確認1件（推定した版1.5.0と照合）',
  needsStyle: '要確認2件（style.cssの版1.0.0と照合）',
  noMatchStyle: 'style.cssの版4.2.1に当てはまる収録済みの脆弱性は見つかりませんでした（収録1件）',
  noMatchAsset: '推定した版3.0.0に当てはまる収録済みの脆弱性は見つかりませんでした（収録2件）',
  unknownAll: '版不明。すべての版が対象の脆弱性1件',
  unknownNone: '版不明のため照合できません（収録2件）',
  unknownNoneCandidates: '候補1.0.0・1.3.9',
  notCovered: 'この名前のテーマの脆弱性は収録していません',
  unavailable: 'データを読み込めなかったため照合できませんでした',
} as const;

const PARENT_NOTE = '（親テーマ:old-parent）';

const BANNED_WORDS = ['安全', '該当なし', '脆弱性があります'] as const;
const OVERCLAIM_WORDS = ['確定', '正確'] as const;

/** プラグイン（両方のサイト用。CVE なしの 1 件だけ該当） */
const pluginNoCve = (): WpExtensionInfo => ({
  name: 'alpha-forms',
  version: '1.2.0',
  versionStatus: 'estimated',
  assessment: { status: 'needs-review', recordedCount: 1, matchedCount: 1, matched: [m(1, { cve: null })] },
});
const pluginWithCve = (): WpExtensionInfo => ({
  name: 'alpha-forms',
  version: '1.2.0',
  versionStatus: 'estimated',
  assessment: { status: 'needs-review', recordedCount: 1, matchedCount: 1, matched: [m(2)] },
});
const pluginNoMatch = (): WpExtensionInfo => ({
  name: 'beta-gallery',
  version: '9.0.0',
  versionStatus: 'estimated',
  assessment: { status: 'no-match', recordedCount: 1, matchedCount: 0, matched: [] },
});

/** WordPress の技術を差し替えたレポートを作る（土台は保存済みのレポート） */
function reportWith(
  opts: { themes?: WpExtensionInfo[]; plugins?: WpExtensionInfo[] },
  data: WpAdvisoryDataInfo | null = advisoryData()
): InspectionReport {
  const report = loadLegacyReport();
  const wp = report.technologies.find((t) => t.technology === 'WordPress');
  if (!wp) throw new Error('土台のレポートに WordPress がありません');
  if (opts.plugins) wp.wpPlugins = opts.plugins;
  else delete wp.wpPlugins;
  if (opts.themes) wp.wpThemes = opts.themes;
  else delete wp.wpThemes;
  if (data) wp.wpAdvisoryData = data;
  else delete wp.wpAdvisoryData;
  return report;
}

function wordpressOf(report: InspectionReport): DetectedTechnology {
  const t = report.technologies.find((x) => x.technology === 'WordPress');
  if (!t) throw new Error('WordPress がありません');
  return t;
}

type OutputName = 'popup' | 'dashboard' | 'markdown' | 'csv' | 'json';

/** 5 つの出力（ポップアップは技術の詳細、ダッシュボードは技術の一覧の詳細） */
function outputs(report: InspectionReport): Record<OutputName, string> {
  const wp = wordpressOf(report);
  return {
    popup: renderTechModalHtml(wp),
    dashboard: renderFullTechnologiesHtml([wp], report.coverage, report.cookies),
    markdown: generateMarkdownReport(report),
    csv: exportReportToCsv(report),
    json: exportReportToJson(report),
  };
}

const OUTPUT_NAMES: OutputName[] = ['popup', 'dashboard', 'markdown', 'csv', 'json'];
const DETAIL_OUTPUTS: Array<'popup' | 'dashboard' | 'markdown'> = ['popup', 'dashboard', 'markdown'];
const TEXT_OUTPUTS: Array<'popup' | 'dashboard' | 'markdown' | 'csv'> = ['popup', 'dashboard', 'markdown', 'csv'];

/** タグ・実体参照・Markdown の記号（` と \）を除き、空白をすべて除いた文字列（文面の比較用） */
function plain(s: string): string {
  return s
    .replace(/<[^>]*>/g, '')
    .replace(/&lt;/g, '<')
    .replace(/&gt;/g, '>')
    .replace(/&quot;/g, '"')
    .replace(/&#0?39;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/[`\\]/g, '')
    .replace(/\s+/g, '');
}
const nospace = (s: string): string => s.replace(/\s+/g, '');
const countOf = (haystack: string, needle: string): number => (needle ? haystack.split(needle).length - 1 : 0);

/** JSON の書き出しから WordPress のテーマを取り出す */
function jsonThemes(json: string): Array<Record<string, unknown>> {
  const parsed = JSON.parse(json) as { technologies: Array<Record<string, unknown>> };
  const wp = parsed.technologies.find((t) => t.technology === 'WordPress');
  return (wp?.wpThemes as Array<Record<string, unknown>>) ?? [];
}
function jsonThemeByName(json: string, name: string): Record<string, unknown> {
  const hits = jsonThemes(json).filter((p) => p.name === name);
  expect(hits.length, `${name} がちょうど 1 件`).toBe(1);
  return hits[0];
}

/** CSV で、そのテーマの名前で始まる行（照合の行）。ちょうど 1 行 */
function csvThemeRow(csv: string, slug: string): string {
  const hits = csv.split(/\r\n/).filter((l) => l.startsWith(`"${slug}",`));
  expect(hits.length, `CSV に ${slug} で始まる行がちょうど 1 行`).toBe(1);
  return hits[0];
}

/** HTML を DOM として解釈し、要素と属性を見る */
function parseHtmlFragment(html: string): { imgCount: number; eventAttrs: string[]; anchorHrefs: string[] } {
  const win = new Window();
  const root = win.document.createElement('div');
  root.innerHTML = html;
  const eventAttrs: string[] = [];
  for (const el of Array.from(root.querySelectorAll('*'))) {
    for (const attr of Array.from(el.attributes)) {
      if (/^on/i.test(attr.name)) eventAttrs.push(`${el.tagName.toLowerCase()}[${attr.name}]`);
    }
  }
  const anchorHrefs = Array.from(root.querySelectorAll('a[href]')).map((a) => a.getAttribute('href') ?? '');
  const imgCount = root.querySelectorAll('img').length;
  win.close();
  return { imgCount, eventAttrs, anchorHrefs };
}

const ALL_STATUS_THEMES = (): WpExtensionInfo[] => [
  THEMES.needsAsset(),
  THEMES.needsStyleChild(),
  THEMES.noMatchStyle(),
  THEMES.noMatchAsset(),
  THEMES.unknownAll(),
  THEMES.unknownNone(),
  THEMES.notCovered(),
];

// ---------------------------------------------------------------------------
// 共有の表示の関数
// ---------------------------------------------------------------------------

describe('共有の表示の関数: formatWpThemeAssessmentSummary（§5.2。プラグインと同じ形で「テーマ」）', () => {
  const cases: Array<[string, () => WpExtensionInfo, string]> = [
    ['needs-review（推定した版）', THEMES.needsAsset, PHRASES.needsAsset],
    ['needs-review（style.css の版）', THEMES.needsStyleChild, PHRASES.needsStyle],
    ['no-match（style.css の版）', THEMES.noMatchStyle, PHRASES.noMatchStyle],
    ['no-match（推定した版）', THEMES.noMatchAsset, PHRASES.noMatchAsset],
    ['version-unknown（全版対象の該当あり）', THEMES.unknownAll, PHRASES.unknownAll],
    ['version-unknown（全版対象の該当なし）', THEMES.unknownNone, PHRASES.unknownNone],
    ['not-covered', THEMES.notCovered, PHRASES.notCovered],
    ['unavailable', THEMES.unavailable, PHRASES.unavailable],
  ];

  it.each(cases)('%s の文面', (_label, make, phrase) => {
    const text = themeSummary(make());
    expect(typeof text).toBe('string');
    expect(nospace(text as string)).toContain(phrase);
  });

  it('version-unknown（全版対象の該当なし）で候補があれば「候補 a・b」を添える', () => {
    expect(nospace(themeSummary(THEMES.unknownNone()) as string)).toContain(PHRASES.unknownNoneCandidates);
  });

  it('8 つの文面がすべて違う（状態と版の出どころを取り違えない）', () => {
    const texts = cases.map(([, make]) => themeSummary(make()));
    expect(new Set(texts).size).toBe(cases.length);
  });

  it('versionSource の無い（推定の）テーマは「推定した版」（style.css の版と書かない）', () => {
    const t = THEMES.needsAsset();
    delete t.versionSource;
    const text = nospace(themeSummary(t) as string);
    expect(text).toContain('推定した版1.5.0');
    expect(text).not.toContain('style.css');
  });

  it('style.css の版の文面に「推定」を書かない。推定の版の文面に「style.css」を書かない（陰性）', () => {
    for (const t of [THEMES.needsStyleChild(), THEMES.noMatchStyle()]) expect(themeSummary(t), t.name).not.toContain('推定');
    for (const t of [THEMES.needsAsset(), THEMES.noMatchAsset()]) expect(themeSummary(t), t.name).not.toContain('style.css');
  });

  it('テーマの文面に「プラグイン」が無い', () => {
    for (const [label, make] of cases) expect(themeSummary(make()), label).not.toContain('プラグイン');
  });

  it('照合の結果の無いテーマ（保存済みの履歴）には文面を作らない（陰性）', () => {
    expect(themeSummary({ name: 'twentytwentyfour', version: '1.0' })).toBeNull();
    expect(themeSummary({ name: 'kid-theme', version: '1.0.0', versionStatus: 'estimated', versionSource: 'style-css', parentTheme: 'p' })).toBeNull();
  });

  it('該当が 10 件を超えて内訳が減っていても、要確認の件数は総数（matchedCount）', () => {
    const t = THEMES.needsAsset();
    t.assessment = { ...t.assessment!, matchedCount: 12, matched: [] };
    expect(nospace(themeSummary(t) as string)).toContain('要確認12件');
  });

  it('文面に「安全」「該当なし」「脆弱性があります」「確定」「正確」が無い', () => {
    for (const [label, make] of cases) {
      const text = themeSummary(make()) as string;
      for (const w of [...BANNED_WORDS, ...OVERCLAIM_WORDS]) expect(text, `${label}: ${w}`).not.toContain(w);
    }
  });
});

describe('テーマ用の注意文（WP_THEME_VERSION_CAUTION）', () => {
  it('style.css かアセットの URL から取った版で実際と違うことがあること、たまたま同じ名前のことがあることを伝える', () => {
    const c = themeCaution();
    expect(c).toContain('style.css');
    expect(c).toContain('テーマ');
    expect(c).toContain('同じ名前');
    expect(c).not.toContain('プラグイン');
  });

  it('HTML と Markdown の記号を含まず、プラグインの注意文と別の文', () => {
    expect(themeCaution()).not.toMatch(/[<>`*_[\]|]/);
    expect(themeCaution()).not.toBe(pluginCaution());
    for (const w of [...BANNED_WORDS, ...OVERCLAIM_WORDS]) expect(themeCaution(), w).not.toContain(w);
  });
});

// ---------------------------------------------------------------------------
// 5 つの出力: 状態ごとの文・版の出どころ・親テーマ
// ---------------------------------------------------------------------------

describe('§5.2: テーマの状態ごとの文が、ポップアップ・ダッシュボード・Markdown・CSV・JSON で出る', () => {
  const outs = outputs(reportWith({ themes: ALL_STATUS_THEMES() }));
  const unavailableOuts = outputs(reportWith({ themes: [THEMES.unavailable()] }, null));

  const statusCases: Array<[string, string, Record<OutputName, string>]> = [
    ['needs-review（推定した版）', PHRASES.needsAsset, outs],
    ['needs-review（style.css の版）', PHRASES.needsStyle, outs],
    ['no-match（style.css の版）', PHRASES.noMatchStyle, outs],
    ['no-match（推定した版）', PHRASES.noMatchAsset, outs],
    ['version-unknown（全版対象の該当あり）', PHRASES.unknownAll, outs],
    ['version-unknown（全版対象の該当なし）', PHRASES.unknownNone, outs],
    ['version-unknown の候補', PHRASES.unknownNoneCandidates, outs],
    ['not-covered', PHRASES.notCovered, outs],
    ['unavailable', PHRASES.unavailable, unavailableOuts],
  ];

  for (const name of OUTPUT_NAMES) {
    it.each(statusCases)(`${name}: %s`, (_label, phrase, o) => {
      expect(plain(o[name])).toContain(phrase);
    });
  }

  it('JSON: 各テーマの assessment に、共有の関数と同じ文面（statusLabel）を入れ、versionSource と parentTheme を残す', () => {
    for (const t of ALL_STATUS_THEMES()) {
      const jt = jsonThemeByName(outs.json, t.name);
      const a = jt.assessment as Record<string, unknown>;
      expect(a.status, t.name).toBe(t.assessment!.status);
      expect(a.statusLabel, t.name).toBe(themeSummary(t));
      expect(a.recordedCount, t.name).toBe(t.assessment!.recordedCount);
      expect(a.matchedCount, t.name).toBe(t.assessment!.matchedCount);
      expect(jt.versionSource, t.name).toBe(t.versionSource);
      expect(jt.parentTheme, t.name).toBe(t.parentTheme);
    }
  });

  it('CSV: テーマごとの行に、その状態の文面がある', () => {
    expect(plain(csvThemeRow(outs.csv, 'old-parent'))).toContain(PHRASES.needsAsset);
    expect(plain(csvThemeRow(outs.csv, 'kid-theme'))).toContain(PHRASES.needsStyle);
    expect(plain(csvThemeRow(outs.csv, 'gamma-theme'))).toContain(PHRASES.noMatchStyle);
    expect(plain(csvThemeRow(outs.csv, 'beta-theme'))).toContain(PHRASES.noMatchAsset);
    expect(plain(csvThemeRow(outs.csv, 'all-ver-theme'))).toContain(PHRASES.unknownAll);
    expect(plain(csvThemeRow(outs.csv, 'delta-theme'))).toContain(PHRASES.unknownNone);
    expect(plain(csvThemeRow(outs.csv, 'omega-theme'))).toContain(PHRASES.notCovered);
  });

  it('CSV: テーマの照合の欄の見出しに、親テーマと版の出どころの列がある', () => {
    const header = outs.csv.split(/\r\n/).find((l) => l.startsWith('"テーマ",'));
    expect(header, 'CSV に「テーマ」で始まる見出しの行がある').toBeDefined();
    expect(header).toContain('"親テーマ"');
    expect(header).toContain('"版の出どころ"');
  });

  it('ポップアップの一覧の行（renderTechRowHtml）は例外なく作れる', () => {
    expect(() => renderTechRowHtml(wordpressOf(reportWith({ themes: ALL_STATUS_THEMES() })))).not.toThrow();
  });
});

describe('§5.2: 子テーマには「（親テーマ: p）」を添える', () => {
  const outs = outputs(reportWith({ themes: [THEMES.needsAsset(), THEMES.needsStyleChild()] }));

  it.each(DETAIL_OUTPUTS)('%s: 子テーマ kid-theme に「（親テーマ: old-parent）」が出る', (name) => {
    expect(plain(outs[name])).toContain(PARENT_NOTE);
  });

  it('CSV: 子テーマの行に親テーマの slug の列がある。親テーマの行の親テーマの列は空', () => {
    expect(csvThemeRow(outs.csv, 'kid-theme')).toContain('"old-parent"');
    expect(countOf(csvThemeRow(outs.csv, 'old-parent'), '"old-parent"')).toBe(1);
  });

  it('JSON: 子テーマの parentTheme が残る', () => {
    expect(jsonThemeByName(outs.json, 'kid-theme').parentTheme).toBe('old-parent');
  });

  it('照合の結果が無くても（データを読まない呼び出し元）、子テーマに「（親テーマ: p）」が出る', () => {
    const t = THEMES.needsStyleChild();
    delete t.assessment;
    const o = outputs(reportWith({ themes: [t] }, null));
    for (const name of DETAIL_OUTPUTS) expect(plain(o[name]), name).toContain(PARENT_NOTE);
  });

  it.each(OUTPUT_NAMES)('%s: 親の無いテーマだけのレポートには「親テーマ」を出さない（陰性。CSV の見出しの列は除く）', (name) => {
    const o = outputs(reportWith({ themes: [THEMES.needsAsset(), THEMES.noMatchStyle()] }));
    const text = name === 'csv' ? o.csv.split(/\r\n/).filter((l) => !l.startsWith('"テーマ",')).join('\n') : o[name];
    expect(plain(text)).not.toContain('（親テーマ:');
    if (name === 'json') {
      for (const jt of jsonThemes(o.json)) expect(Object.prototype.hasOwnProperty.call(jt, 'parentTheme'), String(jt.name)).toBe(false);
    }
  });
});

describe('§5.2: 版の出どころ（style.css の版 / 推定した版）', () => {
  it.each(DETAIL_OUTPUTS)('%s: 照合の結果が無くても、style.css から取った版は「style.css の版 x」と出る', (name) => {
    const t: WpExtensionInfo = { name: 'gamma-theme', version: '4.2.1', versionStatus: 'estimated', versionSource: 'style-css' };
    expect(plain(outputs(reportWith({ themes: [t] }, null))[name])).toContain('style.cssの版4.2.1');
  });

  it.each(DETAIL_OUTPUTS)('%s: ?ver= の推定の版は今までどおり（「style.css の版」と書かない。陰性）', (name) => {
    const t: WpExtensionInfo = { name: 'beta-theme', version: '3.0.0', versionStatus: 'estimated', versionSource: 'asset-ver' };
    const o = plain(outputs(reportWith({ themes: [t] }, null))[name]);
    expect(o).toContain('3.0.0');
    expect(o).not.toContain('style.cssの版');
  });

  it('CSV: style.css の版のテーマの行と、推定の版のテーマの行で、版の出どころが違う', () => {
    const csv = outputs(reportWith({ themes: [THEMES.needsAsset(), THEMES.needsStyleChild()] })).csv;
    expect(csvThemeRow(csv, 'kid-theme')).toContain('style.css');
    expect(csvThemeRow(csv, 'old-parent')).not.toContain('style.css');
    expect(csvThemeRow(csv, 'old-parent')).toContain('推定');
  });
});

// ---------------------------------------------------------------------------
// 内訳とリンク
// ---------------------------------------------------------------------------

describe('§5.2: テーマの内訳の各件に CVE・CVSS・修正版と、Wordfence の記録へのリンクがある', () => {
  const outs = outputs(reportWith({ themes: [THEMES.needsAsset(), THEMES.needsStyleChild(), THEMES.unknownAll()] }));
  const ids = [11, 12, 13, 14];

  it.each(['popup', 'dashboard'] as const)('%s: 内訳のすべての件に、記録への a 要素（https）がある', (name) => {
    const hrefs = parseHtmlFragment(outs[name]).anchorHrefs;
    for (const n of ids) expect(hrefs, String(n)).toContain(recordUrl(n));
  });

  it('Markdown: 内訳のすべての件に、記録へのリンク（[…](URL)）がある', () => {
    for (const n of ids) expect(outs.markdown).toContain(`](${recordUrl(n)})`);
  });

  it('CSV: 内訳のすべての件の記録へのリンクがある', () => {
    for (const n of ids) expect(outs.csv).toContain(recordUrl(n));
  });

  it('JSON: 内訳の各件に url（記録へのリンク）を足し、元の項目は残す', () => {
    const jt = jsonThemeByName(outs.json, 'kid-theme');
    const matched = (jt.assessment as { matched: Array<Record<string, unknown>> }).matched;
    expect(matched.map((x) => x.url)).toEqual([recordUrl(12), recordUrl(13)]);
    expect(matched.map((x) => x.id)).toEqual([uuid(12), uuid(13)]);
    expect(matched[1].cve).toBe('CVE-2099-2013');
  });

  it.each(DETAIL_OUTPUTS)('%s: CVE（無ければ「CVE なし」）・CVSS（無ければ「CVSS なし」）・修正版（無ければ「修正版の情報なし」）', (name) => {
    const p = plain(outs[name]);
    expect(p).toContain('CVE-2099-2011');
    expect(p).toContain('CVSS7.5');
    expect(p).toContain('修正版2.0.1');
    expect(p).toContain('CVEなし');
    expect(p).toContain('CVSSなし');
    expect(p).toContain('修正版の情報なし');
  });

  it('該当の無い状態（no-match・not-covered・unavailable・全版対象の該当なし）には内訳のリンクを出さない（陰性）', () => {
    // JSON は wpAdvisoryData をそのまま残し、その notice.recordUrl が記録の URL のひな型（…/id/{id}）を含むので、除いて見る
    const withoutNotice = (name: string, text: string): string =>
      name === 'json' ? JSON.stringify(JSON.parse(text, (k, v) => (k === 'wpAdvisoryData' ? undefined : v))) : text;
    const o = outputs(reportWith({ themes: [THEMES.noMatchStyle(), THEMES.unknownNone(), THEMES.notCovered()] }));
    for (const name of OUTPUT_NAMES) expect(withoutNotice(name, o[name]), name).not.toContain(RECORD_URL_PREFIX);
    const u = outputs(reportWith({ themes: [THEMES.unavailable()] }, null));
    for (const name of OUTPUT_NAMES) expect(withoutNotice(name, u[name]), name).not.toContain(RECORD_URL_PREFIX);
  });
});

describe('§5.2: テーマの該当が 11 件以上なら「ほか n 件」', () => {
  const big = (): WpExtensionInfo => ({
    ...THEMES.needsAsset(),
    assessment: {
      status: 'needs-review',
      recordedCount: 12,
      matchedCount: 12,
      matched: Array.from({ length: 10 }, (_, i) => m(100 + i)),
    },
  });
  const outs = outputs(reportWith({ themes: [big()] }));

  it.each(TEXT_OUTPUTS)('%s: 内訳の 10 件のリンクと「ほか 2 件」（12 − 10 = 2）', (name) => {
    for (let i = 0; i < 10; i += 1) expect(outs[name], String(i)).toContain(recordUrl(100 + i));
    expect(plain(outs[name])).toContain('ほか2件');
  });

  it('ちょうど 10 件なら「ほか」を出さない（境界。陰性）', () => {
    const t = big();
    t.assessment = { ...t.assessment!, matchedCount: 10 };
    const o = outputs(reportWith({ themes: [t] }));
    for (const name of TEXT_OUTPUTS) expect(plain(o[name]), name).not.toMatch(/ほか\d+件/);
  });
});

// ---------------------------------------------------------------------------
// 著作権表示（1 回だけ）と注意文（1 回だけ）
// ---------------------------------------------------------------------------

describe('§5.2: 著作権表示は、プラグインとテーマの両方に該当があっても 1 回だけ', () => {
  const defiant = NOTICE.defiant.notice;
  const mitre = NOTICE.mitre.notice;
  const reports: Array<[string, () => InspectionReport, { defiant: number; mitre: number }]> = [
    ['テーマだけ（CVE あり）', () => reportWith({ themes: [THEMES.needsAsset()] }), { defiant: 1, mitre: 1 }],
    ['テーマだけ（CVE なし）', () => reportWith({ themes: [{ ...THEMES.needsAsset(), assessment: { ...THEMES.needsAsset().assessment!, matched: [m(11, { cve: null })] } }] }), { defiant: 1, mitre: 0 }],
    ['プラグインだけ（CVE あり）', () => reportWith({ plugins: [pluginWithCve()] }), { defiant: 1, mitre: 1 }],
    ['両方（どちらも CVE あり）', () => reportWith({ plugins: [pluginWithCve()], themes: [THEMES.needsAsset(), THEMES.needsStyleChild()] }), { defiant: 1, mitre: 1 }],
    ['両方（プラグインは CVE なし、テーマは CVE あり）', () => reportWith({ plugins: [pluginNoCve()], themes: [THEMES.needsAsset()] }), { defiant: 1, mitre: 1 }],
    ['両方（プラグインは該当なし、テーマに該当）', () => reportWith({ plugins: [pluginNoMatch()], themes: [THEMES.needsAsset()] }), { defiant: 1, mitre: 1 }],
    ['両方（テーマは該当なし、プラグインに該当）', () => reportWith({ plugins: [pluginWithCve()], themes: [THEMES.noMatchStyle()] }), { defiant: 1, mitre: 1 }],
    ['テーマだけで内訳を出す件が無い（陰性）', () => reportWith({ themes: [THEMES.noMatchStyle(), THEMES.unknownNone(), THEMES.notCovered()] }), { defiant: 0, mitre: 0 }],
  ];

  for (const name of DETAIL_OUTPUTS) {
    it.each(reports)(`${name}: %s`, (_label, make, expected) => {
      const o = outputs(make())[name];
      expect(countOf(o, defiant), 'Defiant').toBe(expected.defiant);
      expect(countOf(o, mitre), 'MITRE').toBe(expected.mitre);
    });
  }

  it.each(reports)('JSON: 著作権表示（wpAdvisoryData の notice）は 1 回だけ: %s', (_label, make) => {
    expect(countOf(outputs(make()).json, defiant)).toBe(1);
  });

  it.each(reports)('CSV: 著作権表示を重ねて出さない（1 回以下）: %s', (_label, make) => {
    expect(countOf(outputs(make()).csv, defiant)).toBeLessThanOrEqual(1);
  });
});

describe('§5.2: テーマの注意文は 1 回だけ。プラグインの注意文は今までどおり', () => {
  it.each(DETAIL_OUTPUTS)('%s: テーマが 7 つ（照合の結果あり）でも、テーマの注意文は 1 回。プラグインが無ければプラグインの注意文は出ない', (name) => {
    const o = outputs(reportWith({ themes: ALL_STATUS_THEMES() }))[name];
    expect(countOf(o, themeCaution())).toBe(1);
    expect(countOf(o, pluginCaution())).toBe(0);
  });

  it.each(DETAIL_OUTPUTS)('%s: 両方あれば、テーマの注意文とプラグインの注意文がそれぞれ 1 回', (name) => {
    const o = outputs(reportWith({ plugins: [pluginWithCve()], themes: [THEMES.needsAsset(), THEMES.needsStyleChild()] }))[name];
    expect(countOf(o, themeCaution())).toBe(1);
    expect(countOf(o, pluginCaution())).toBe(1);
  });

  it.each(DETAIL_OUTPUTS)('%s: 照合の結果の無いテーマだけなら、テーマの注意文を出さない（陰性）', (name) => {
    const t: WpExtensionInfo = { name: 'gamma-theme', version: '4.2.1', versionStatus: 'estimated', versionSource: 'style-css' };
    expect(countOf(outputs(reportWith({ themes: [t] }, null))[name], themeCaution())).toBe(0);
    expect(countOf(outputs(loadLegacyReport())[name], themeCaution())).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// エスケープ
// ---------------------------------------------------------------------------

describe('エスケープ: テーマの slug・版・親テーマ・内訳の値は escapeHtml、リンクは safeHref を通す', () => {
  const mark = (n: number): string => `<img src=x onerror=alert(${n})>`;
  const evilNotice: WpAdvisoryNotice = {
    recordUrl: 'javascript:alert(9)/{id}',
    defiant: { notice: mark(7), license: mark(8), licenseUrl: 'javascript:alert(8)' },
    mitre: { notice: mark(10), license: mark(11), licenseUrl: 'javascript:alert(11)' },
  };
  const evilThemes = (): WpExtensionInfo[] => [
    {
      name: mark(1),
      version: mark(2),
      versionStatus: 'estimated',
      versionSource: 'style-css',
      parentTheme: mark(3),
      assessment: {
        status: 'needs-review',
        recordedCount: 1,
        matchedCount: 2,
        matched: [
          { id: `"><img src=x onerror=alert(4)>`, cve: mark(5), cvss: 5, patchedVersions: [mark(6)], allVersions: false },
          { id: uuid(20), cve: 'CVE-2099-1', cvss: 5, patchedVersions: [], allVersions: false },
        ],
      },
    },
  ];
  const report = reportWith({ themes: evilThemes() }, advisoryData(evilNotice));
  const wp = wordpressOf(report);
  const htmls: Array<[string, string]> = [
    ['ポップアップの詳細', renderTechModalHtml(wp)],
    ['ポップアップの一覧の行', renderTechRowHtml(wp)],
    ['ダッシュボード', renderFullTechnologiesHtml([wp], report.coverage, report.cookies)],
  ];

  it.each(htmls)('%s: 目印の <img onerror> がタグとして出ない', (_label, html) => {
    const dom = parseHtmlFragment(html);
    expect(dom.imgCount).toBe(0);
    expect(dom.eventAttrs).toEqual([]);
  });

  it.each(htmls)('%s: a 要素の href はすべて https://', (_label, html) => {
    for (const h of parseHtmlFragment(html).anchorHrefs) expect(h, h).toMatch(/^https:\/\//);
  });

  it('ポップアップの詳細とダッシュボードに、名前・版・親テーマの目印がエスケープされて出る（陽性の対照）', () => {
    for (const [label, html] of [htmls[0], htmls[2]]) {
      expect(html, label).toContain('&lt;img src=x onerror=alert(1)&gt;');
      expect(html, label).toContain('&lt;img src=x onerror=alert(2)&gt;');
      expect(html, label).toContain('&lt;img src=x onerror=alert(3)&gt;');
      expect(parseHtmlFragment(html).anchorHrefs, label).toContain(recordUrl(20));
    }
  });

  it('Markdown: javascript: のリンクを作らない', () => {
    const md = generateMarkdownReport(report);
    expect(md).not.toMatch(/\]\(\s*javascript:/i);
    expect(md).toContain(`](${recordUrl(20)})`);
  });
});

// ---------------------------------------------------------------------------
// 断定しない
// ---------------------------------------------------------------------------

/** 照合の項目（assessment・wpAdvisoryData）を除いたレポート */
function stripAssessment(report: InspectionReport): InspectionReport {
  const r = JSON.parse(JSON.stringify(report)) as InspectionReport;
  for (const t of r.technologies) {
    delete (t as unknown as Record<string, unknown>).wpAdvisoryData;
    for (const x of [...(t.wpPlugins ?? []), ...(t.wpThemes ?? [])]) delete (x as unknown as Record<string, unknown>).assessment;
  }
  return r;
}

describe('§5.2: 「安全」「該当なし」と書かない', () => {
  // 照合の項目を除いたレポートの出力と比べて、断定する語の数が増えないこと（土台のレポートのほかの技術の既存の文面
  // 「収録 DB 上は該当なし」に左右されない。tests/wp-plugin-display.test.ts と同じ見方）
  const cases: Array<[string, InspectionReport]> = [
    ['すべての状態のテーマ', reportWith({ themes: ALL_STATUS_THEMES() })],
    ['両方', reportWith({ plugins: [pluginWithCve()], themes: ALL_STATUS_THEMES() })],
    ['読み込めなかった', reportWith({ themes: [THEMES.unavailable()] }, null)],
  ];
  for (const [label, report] of cases) {
    const withA = outputs(report);
    const without = outputs(stripAssessment(report));
    it.each(OUTPUT_NAMES)(`${label}: %s`, (name) => {
      for (const w of BANNED_WORDS) {
        expect(countOf(withA[name], w), `${name}: ${w}`).toBeLessThanOrEqual(countOf(without[name], w));
      }
    });
  }
});

// ---------------------------------------------------------------------------
// 保存済みの履歴（新しい項目を持たないテーマ）
// ---------------------------------------------------------------------------

describe('保存済みの履歴: 新しい項目を持たないテーマは今までどおり', () => {
  const NEW_WORDS = ['この名前のテーマの脆弱性は収録していません', 'style.cssの版', '（親テーマ:'];

  it('保存済みのレポート（テーマは name と version だけ）: テーマの照合の文面・注意文・親テーマを書かない', () => {
    const outs = outputs(loadLegacyReport());
    for (const name of OUTPUT_NAMES) {
      for (const w of NEW_WORDS) expect(plain(outs[name]), `${name}: ${w}`).not.toContain(w);
      expect(outs[name], name).not.toContain(RECORD_URL_PREFIX);
    }
  });

  it('CSV: 照合の結果が 1 件も無いテーマだけのレポートには、テーマの照合の欄を足さない（行数が変わらない）', () => {
    const csvLegacy = exportReportToCsv(loadLegacyReport());
    const r = loadLegacyReport();
    const wp = wordpressOf(r);
    wp.wpThemes = [{ name: 'twentytwentyfour', version: '1.0', versionStatus: 'estimated', versionSource: 'asset-ver' }];
    expect(exportReportToCsv(r).split('\r\n').length).toBe(csvLegacy.split('\r\n').length);
  });

  it('JSON: 照合の結果の無いテーマに、照合の項目（assessment）を足さない', () => {
    for (const jt of jsonThemes(exportReportToJson(loadLegacyReport()))) {
      expect(Object.prototype.hasOwnProperty.call(jt, 'assessment'), String(jt.name)).toBe(false);
    }
  });
});

// ---------------------------------------------------------------------------
// 幅 450px（Vitest で確かめられる範囲。描画のはみ出しは E2E）
// ---------------------------------------------------------------------------

describe('幅 450px: テーマの照合の文は折り返せる要素の中にある（はみ出しの実測は E2E）', () => {
  const longSlug = `kid-${'x'.repeat(80)}`;
  const t: WpExtensionInfo = { ...THEMES.needsStyleChild(), name: longSlug, parentTheme: `parent-${'y'.repeat(80)}` };

  it.each(['popup', 'dashboard'] as const)('%s: 照合の文を含む要素の祖先に overflow-wrap:anywhere（または word-break）がある', (name) => {
    const html = outputs(reportWith({ themes: [t] }))[name];
    const win = new Window();
    const root = win.document.createElement('div');
    root.innerHTML = html;
    const all = Array.from(root.querySelectorAll('*'));
    // 照合の文（要確認 2 件）を直接含む、いちばん深い要素
    const holders = all.filter((el) => nospace(el.textContent ?? '').includes('要確認2件') && !Array.from(el.children).some((c) => nospace(c.textContent ?? '').includes('要確認2件')));
    expect(holders.length).toBeGreaterThan(0);
    for (const h of holders) {
      // 自分か祖先（root の中）に、折り返しの指定（overflow-wrap:anywhere・word-break:break-all / break-word）がある
      const wrapper = h.closest(
        '[style*="overflow-wrap:anywhere"], [style*="overflow-wrap: anywhere"], [style*="word-break:break-"], [style*="word-break: break-"]'
      );
      expect(wrapper).not.toBeNull();
      if (wrapper) expect(root.contains(wrapper)).toBe(true);
    }
    win.close();
  });
});
