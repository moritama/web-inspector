/**
 * Web Technology & Security Inspector
 * WordPress のプラグインの照合の表示と書き出し（タスク T04。指示書 H10・H11・§5.3・§5.5・§6 T04）
 * (tests/wp-plugin-display.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T04.md
 *
 * - §5.3 の 6 つの状態が、ポップアップ・ダッシュボード・Markdown・CSV・JSON で同じ意味（同じ文面の趣旨）になる
 * - 内訳の各件に Wordfence の記録へのリンク（safeHref を通す）。11 件以上は「ほか n 件」
 * - 内訳を出すところに著作権表示を 1 か所（Defiant。CVE が 1 件でもあれば MITRE も）。版の注意は 1 回だけ
 * - slug・版・候補などは escapeHtml（目印に <img onerror> を入れて確かめる）
 * - 「安全」「該当なし」「脆弱性があります」と断定する語を足さない
 * - 新しい項目の無い保存済みの履歴は、今までどおり（全体比較は tests/display-output-golden.test.ts）
 * - 画面と書き出しは、WordPress 用のデータと advisory-db.json を（推移的にも）import しない
 *
 * レポートは保存済みのレポート tests/fixtures/reports/wordpress-legacy-ga.json（ホストは *.example.test）を土台にした合成のもの。
 * 著作権表示の文は固定データ tests/fixtures/wordpress/plugins.fixture.json の notice を使う（同梱のデータは読まない）。
 * プラグインの版はすべて合成の値。
 */
import { beforeAll, describe, expect, it } from 'vitest';
import { Window } from 'happy-dom';
import * as fs from 'fs';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';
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
  WpPluginAssessment,
} from '../src/shared/types';

// ---------------------------------------------------------------------------
// 共有の表示のモジュール（設計メモ「実装の方針」で決めた公開 API）
// 実装の前はモジュールが無いので、パスを変数にして読む（型検査とファイル全体の読み込みで落とさない）
// ---------------------------------------------------------------------------

const SHARED_DISPLAY_PATH = path.join(REPO_ROOT, 'src', 'shared', 'wp-plugin-display.ts');

interface WpPluginDisplayModule {
  WP_PLUGIN_VERSION_CAUTION: string;
  buildWordfenceRecordUrl: (id: unknown) => string | null;
  formatWpPluginAssessmentSummary: (plugin: WpExtensionInfo) => string | null;
}

let sharedModule: WpPluginDisplayModule | null = null;

beforeAll(async () => {
  if (fs.existsSync(SHARED_DISPLAY_PATH)) {
    sharedModule = (await import(/* @vite-ignore */ SHARED_DISPLAY_PATH)) as WpPluginDisplayModule;
  }
});

function shared(): WpPluginDisplayModule {
  expect(sharedModule, 'src/shared/wp-plugin-display.ts がありません').not.toBeNull();
  const m = sharedModule as WpPluginDisplayModule;
  expect(typeof m.WP_PLUGIN_VERSION_CAUTION, 'WP_PLUGIN_VERSION_CAUTION を export していません').toBe('string');
  expect(typeof m.buildWordfenceRecordUrl, 'buildWordfenceRecordUrl を export していません').toBe('function');
  expect(typeof m.formatWpPluginAssessmentSummary, 'formatWpPluginAssessmentSummary を export していません').toBe('function');
  return m;
}
const caution = (): string => shared().WP_PLUGIN_VERSION_CAUTION;
const formatWpPluginAssessmentSummary = (p: WpExtensionInfo): string | null => shared().formatWpPluginAssessmentSummary(p);
const buildWordfenceRecordUrl = (id: unknown): string | null => shared().buildWordfenceRecordUrl(id);

// ---------------------------------------------------------------------------
// 共通の部品
// ---------------------------------------------------------------------------

const LEGACY_REPORT_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', 'wordpress-legacy-ga.json');
const FIXTURE_DATA_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');

const loadLegacyReport = (): InspectionReport =>
  JSON.parse(fs.readFileSync(LEGACY_REPORT_PATH, 'utf-8')) as InspectionReport;

const FIXTURE_NOTICE = (JSON.parse(fs.readFileSync(FIXTURE_DATA_PATH, 'utf-8')) as { notice: WpAdvisoryNotice }).notice;
const FIXTURE_FETCHED_AT = (JSON.parse(fs.readFileSync(FIXTURE_DATA_PATH, 'utf-8')) as { fetchedAt: string }).fetchedAt;

const advisoryData = (notice: WpAdvisoryNotice = FIXTURE_NOTICE): WpAdvisoryDataInfo => ({
  fetchedAt: FIXTURE_FETCHED_AT,
  notice: JSON.parse(JSON.stringify(notice)) as WpAdvisoryNotice,
});

/** 合成の UUID（36 文字、小文字の 16 進） */
const uuid = (n: number): string => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const RECORD_URL_PREFIX = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/';
const recordUrl = (n: number): string => `${RECORD_URL_PREFIX}${uuid(n)}`;

const match = (n: number, over: Partial<WpPluginAdvisoryMatch> = {}): WpPluginAdvisoryMatch => ({
  id: uuid(n),
  cve: `CVE-2099-${1000 + n}`,
  cvss: 5.0,
  patchedVersions: [],
  allVersions: false,
  ...over,
});

const assessment = (a: WpPluginAssessment): WpPluginAssessment => a;

/** 5 つの状態（unavailable は別のレポート）を持つプラグイン */
const PLUGINS = {
  needsReview: (): WpExtensionInfo => ({
    name: 'alpha-forms',
    version: '1.2.0',
    versionStatus: 'estimated',
    assessment: assessment({
      status: 'needs-review',
      recordedCount: 2,
      matchedCount: 2,
      matched: [
        { id: uuid(1), cve: 'CVE-2026-10001', cvss: 6.1, patchedVersions: ['2.3.1'], allVersions: true },
        { id: uuid(2), cve: null, cvss: null, patchedVersions: [], allVersions: false },
      ],
    }),
  }),
  noMatch: (): WpExtensionInfo => ({
    name: 'beta-gallery',
    version: '3.0.0',
    versionStatus: 'estimated',
    assessment: assessment({ status: 'no-match', recordedCount: 2, matchedCount: 0, matched: [] }),
  }),
  unknownWithAllVersions: (): WpExtensionInfo => ({
    name: 'gamma-seo',
    versionStatus: 'unknown',
    assessment: assessment({
      status: 'version-unknown',
      recordedCount: 1,
      matchedCount: 1,
      matched: [{ id: uuid(3), cve: 'CVE-2024-30003', cvss: 5.3, patchedVersions: [], allVersions: true }],
    }),
  }),
  unknownNoMatch: (): WpExtensionInfo => ({
    name: 'delta-cache',
    versionStatus: 'unknown',
    versionCandidates: ['1.0.0', '1.3.9'],
    assessment: assessment({ status: 'version-unknown', recordedCount: 2, matchedCount: 0, matched: [] }),
  }),
  notCovered: (): WpExtensionInfo => ({
    name: 'omega-unlisted',
    version: '1.0.0',
    versionStatus: 'estimated',
    assessment: assessment({ status: 'not-covered', recordedCount: 0, matchedCount: 0, matched: [] }),
  }),
  unavailable: (): WpExtensionInfo => ({
    name: 'alpha-forms',
    version: '1.2.0',
    versionStatus: 'estimated',
    assessment: assessment({ status: 'unavailable', recordedCount: 0, matchedCount: 0, matched: [] }),
  }),
};

/** 状態ごとの文面（§5.3。空白を除いて比べる） */
const PHRASES = {
  needsReview: '要確認2件（推定した版1.2.0と照合）',
  noMatch: '推定した版3.0.0に当てはまる収録済みの脆弱性は見つかりませんでした（収録2件）',
  unknownWithAllVersions: '版不明。すべての版が対象の脆弱性1件',
  unknownNoMatch: '版不明のため照合できません（収録2件）',
  unknownNoMatchCandidates: '候補1.0.0・1.3.9',
  notCovered: 'この名前のプラグインの脆弱性は収録していません',
  unavailable: 'データを読み込めなかったため照合できませんでした',
} as const;

const BANNED_WORDS = ['安全', '該当なし', '脆弱性があります'] as const;

/** WordPress の技術を差し替えたレポートを作る（土台は保存済みのレポート） */
function reportWith(plugins: WpExtensionInfo[], data: WpAdvisoryDataInfo | null = advisoryData()): InspectionReport {
  const report = loadLegacyReport();
  const wp = report.technologies.find((t) => t.technology === 'WordPress');
  if (!wp) throw new Error('土台のレポートに WordPress がありません');
  wp.wpPlugins = plugins;
  if (data) wp.wpAdvisoryData = data;
  else delete wp.wpAdvisoryData;
  return report;
}

function wordpressOf(report: InspectionReport): DetectedTechnology {
  const t = report.technologies.find((x) => x.technology === 'WordPress');
  if (!t) throw new Error('WordPress がありません');
  return t;
}

/** 照合の項目（assessment・wpAdvisoryData）を除いたレポート */
function stripAssessment(report: InspectionReport): InspectionReport {
  const r = JSON.parse(JSON.stringify(report)) as InspectionReport;
  for (const t of r.technologies) {
    delete (t as unknown as Record<string, unknown>).wpAdvisoryData;
    for (const p of t.wpPlugins ?? []) delete (p as unknown as Record<string, unknown>).assessment;
  }
  return r;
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

/** JSON の書き出しから WordPress のプラグインを取り出す */
function jsonPlugins(json: string): Array<Record<string, unknown>> {
  const parsed = JSON.parse(json) as { technologies: Array<Record<string, unknown>> };
  const wp = parsed.technologies.find((t) => t.technology === 'WordPress');
  return ((wp?.wpPlugins as Array<Record<string, unknown>>) ?? []);
}
function jsonPluginByName(json: string, name: string): Record<string, unknown> {
  const hits = jsonPlugins(json).filter((p) => p.name === name);
  expect(hits.length, `${name} がちょうど 1 件`).toBe(1);
  return hits[0];
}

/** HTML の a 要素の href をすべて取り出す（属性の値の実体参照は戻す） */
function hrefsOf(html: string): string[] {
  return [...html.matchAll(/<a\b[^>]*\bhref\s*=\s*"([^"]*)"/gi)].map((m) => m[1].replace(/&amp;/g, '&'));
}

/**
 * HTML を DOM として解釈し、要素と属性を見る（テストレビューへの対応）。
 * 正規表現でタグの中を見ると、escapeHtml で安全にエスケープした属性の値（title="&lt;img … onerror=…&gt;" など）まで
 * 誤って拾うため、実際にタグ・属性として解釈されたものだけを見る。
 */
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

const ALL_STATUS_PLUGINS = (): WpExtensionInfo[] => [
  PLUGINS.needsReview(),
  PLUGINS.noMatch(),
  PLUGINS.unknownWithAllVersions(),
  PLUGINS.unknownNoMatch(),
  PLUGINS.notCovered(),
];

// ---------------------------------------------------------------------------
// 共有の表示の関数（src/shared/wp-plugin-display.ts）
// ---------------------------------------------------------------------------

describe('共有の表示の関数: formatWpPluginAssessmentSummary（§5.3 の文面）', () => {
  const cases: Array<[string, () => WpExtensionInfo, string]> = [
    ['needs-review', PLUGINS.needsReview, PHRASES.needsReview],
    ['no-match', PLUGINS.noMatch, PHRASES.noMatch],
    ['version-unknown（全版対象の該当あり）', PLUGINS.unknownWithAllVersions, PHRASES.unknownWithAllVersions],
    ['version-unknown（全版対象の該当なし）', PLUGINS.unknownNoMatch, PHRASES.unknownNoMatch],
    ['not-covered', PLUGINS.notCovered, PHRASES.notCovered],
    ['unavailable', PLUGINS.unavailable, PHRASES.unavailable],
  ];

  it.each(cases)('%s の文面', (_label, make, phrase) => {
    const text = formatWpPluginAssessmentSummary(make());
    expect(typeof text).toBe('string');
    expect(nospace(text as string)).toContain(phrase);
  });

  it('version-unknown（全版対象の該当なし）で候補があれば「候補 a・b」を添える', () => {
    expect(nospace(formatWpPluginAssessmentSummary(PLUGINS.unknownNoMatch()) as string)).toContain(
      PHRASES.unknownNoMatchCandidates
    );
  });

  it('6 つの文面がすべて違う（状態を取り違えない）', () => {
    const texts = cases.map(([, make]) => formatWpPluginAssessmentSummary(make()));
    expect(new Set(texts).size).toBe(cases.length);
  });

  it('照合の結果の無いプラグイン（保存済みの履歴・テーマ）には文面を作らない（陰性）', () => {
    expect(formatWpPluginAssessmentSummary({ name: 'contact-form-7', version: '5.0.0' })).toBeNull();
    expect(formatWpPluginAssessmentSummary({ name: 'alpha-forms', version: '1.2.0', versionStatus: 'estimated' })).toBeNull();
    expect(formatWpPluginAssessmentSummary({ name: 'delta-cache', versionStatus: 'unknown' })).toBeNull();
  });

  it('該当が 10 件を超えて内訳が減っていても、要確認の件数は総数（matchedCount）', () => {
    const p = PLUGINS.needsReview();
    p.assessment = { ...p.assessment!, matchedCount: 12, matched: [] };
    expect(nospace(formatWpPluginAssessmentSummary(p) as string)).toContain('要確認12件');
  });

  it('文面に「安全」「該当なし」「脆弱性があります」が無い（6 つの状態）', () => {
    for (const [label, make] of cases) {
      const text = formatWpPluginAssessmentSummary(make()) as string;
      for (const w of BANNED_WORDS) expect(text, `${label}: ${w}`).not.toContain(w);
    }
  });
});

describe('共有の表示の関数: buildWordfenceRecordUrl と版の注意', () => {
  it('UUID から Wordfence の記録の URL を作る（§4.3 の形）', () => {
    expect(buildWordfenceRecordUrl(uuid(1))).toBe(recordUrl(1));
    // 大文字の UUID も受け付け、URL は小文字にそろえる
    expect(buildWordfenceRecordUrl(uuid(10).toUpperCase())).toBe(recordUrl(10));
  });

  it('UUID でない値には URL を作らない（陰性。javascript: や HTML を混ぜた値、空、数、22 文字の値）', () => {
    for (const bad of [
      '"><img src=x onerror=alert(4)>',
      'javascript:alert(1)',
      '../../evil',
      '',
      'CzweKk1fSmuMfZ4PGis8TQ',
      `${uuid(1)}/../x`,
      12345,
      null,
      undefined,
    ]) {
      expect(buildWordfenceRecordUrl(bad as unknown as string), String(bad)).toBeNull();
    }
  });

  it('版の注意（WP_PLUGIN_VERSION_CAUTION）は「推定」の版であることを伝え、HTML と Markdown の記号を含まない', () => {
    const c = caution();
    expect(typeof c).toBe('string');
    expect(c.trim().length).toBeGreaterThan(0);
    expect(c).toContain('推定');
    expect(c).not.toMatch(/[&<>"'`*_[\]|\\]/);
    for (const w of BANNED_WORDS) expect(c).not.toContain(w);
  });
});

// ---------------------------------------------------------------------------
// §5.3 の 6 つの状態が、5 つの出力で同じ意味になる
// ---------------------------------------------------------------------------

describe('§5.3: 6 つの状態が、ポップアップ・ダッシュボード・Markdown・CSV・JSON で同じ文面の趣旨で出る', () => {
  const report = reportWith(ALL_STATUS_PLUGINS());
  const outs = outputs(report);
  const unavailableOuts = outputs(reportWith([PLUGINS.unavailable()], null));

  const statusCases: Array<[string, string, Record<OutputName, string>]> = [
    ['needs-review', PHRASES.needsReview, outs],
    ['no-match', PHRASES.noMatch, outs],
    ['version-unknown（全版対象の該当あり）', PHRASES.unknownWithAllVersions, outs],
    ['version-unknown（全版対象の該当なし）', PHRASES.unknownNoMatch, outs],
    ['version-unknown の候補', PHRASES.unknownNoMatchCandidates, outs],
    ['not-covered', PHRASES.notCovered, outs],
    ['unavailable', PHRASES.unavailable, unavailableOuts],
  ];

  for (const name of OUTPUT_NAMES) {
    it.each(statusCases)(`${name}: %s`, (_label, phrase, o) => {
      expect(plain(o[name])).toContain(phrase);
    });
  }

  it('JSON: 各プラグインの assessment に、共有の関数と同じ文面（statusLabel）を入れる', () => {
    for (const p of ALL_STATUS_PLUGINS()) {
      const jp = jsonPluginByName(outs.json, p.name);
      const a = jp.assessment as Record<string, unknown>;
      expect(a.status, p.name).toBe(p.assessment!.status);
      expect(a.statusLabel, p.name).toBe(formatWpPluginAssessmentSummary(p));
      expect(a.recordedCount, p.name).toBe(p.assessment!.recordedCount);
      expect(a.matchedCount, p.name).toBe(p.assessment!.matchedCount);
    }
  });

  it('CSV: プラグインごとの行に、その状態の文面がある', () => {
    const lines = outs.csv.split(/\r\n/);
    const rowOf = (slug: string): string => {
      const hits = lines.filter((l) => l.includes(`"${slug}"`) && /要確認|見つかりませんでした|版不明|収録していません/.test(l));
      expect(hits.length, `${slug} の照合の行がちょうど 1 行`).toBe(1);
      return plain(hits[0]);
    };
    expect(rowOf('alpha-forms')).toContain(PHRASES.needsReview);
    expect(rowOf('beta-gallery')).toContain(PHRASES.noMatch);
    expect(rowOf('gamma-seo')).toContain(PHRASES.unknownWithAllVersions);
    expect(rowOf('delta-cache')).toContain(PHRASES.unknownNoMatch);
    expect(rowOf('omega-unlisted')).toContain(PHRASES.notCovered);
  });

  it('ポップアップの一覧の行（renderTechRowHtml）は例外なく作れる', () => {
    expect(() => renderTechRowHtml(wordpressOf(report))).not.toThrow();
  });
});

// ---------------------------------------------------------------------------
// 内訳とリンク
// ---------------------------------------------------------------------------

describe('§5.3: 内訳の各件に CVE・CVSS・修正版と、Wordfence の記録へのリンクがある', () => {
  const report = reportWith(ALL_STATUS_PLUGINS());
  const outs = outputs(report);
  const ALL_MATCH_IDS = [1, 2, 3];

  it.each(['popup', 'dashboard'] as const)('%s: 内訳のすべての件に、記録への a 要素（https）がある', (name) => {
    const hrefs = hrefsOf(outs[name]);
    for (const n of ALL_MATCH_IDS) expect(hrefs, uuid(n)).toContain(recordUrl(n));
  });

  it.each(['popup', 'dashboard'] as const)(
    '%s: 記録へのリンクは別のタブで開き（target=_blank・rel=noopener）、リンクの文字列に URL そのものを出さない（450px ではみ出さないため）',
    (name) => {
      const anchors = [...outs[name].matchAll(/<a\b([^>]*)>([\s\S]*?)<\/a>/gi)].filter((m) =>
        m[1].includes(RECORD_URL_PREFIX)
      );
      expect(anchors.length).toBeGreaterThanOrEqual(ALL_MATCH_IDS.length);
      for (const m of anchors) {
        expect(m[1]).toMatch(/target\s*=\s*"_blank"/);
        expect(m[1]).toMatch(/rel\s*=\s*"[^"]*noopener/);
        expect(m[2]).not.toContain(RECORD_URL_PREFIX);
        expect(m[2]).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
      }
    }
  );

  it('Markdown: 内訳のすべての件に、記録へのリンク（[…](URL)）がある', () => {
    for (const n of ALL_MATCH_IDS) expect(outs.markdown, uuid(n)).toContain(`](${recordUrl(n)})`);
  });

  it('CSV: 内訳のすべての件の記録へのリンクがある（リンクの列）', () => {
    for (const n of ALL_MATCH_IDS) expect(outs.csv, uuid(n)).toContain(recordUrl(n));
  });

  it('JSON: 内訳の各件に url（記録へのリンク）を足し、元の項目は残す', () => {
    const alpha = jsonPluginByName(outs.json, 'alpha-forms');
    const matched = (alpha.assessment as { matched: Array<Record<string, unknown>> }).matched;
    expect(matched.map((m) => m.url)).toEqual([recordUrl(1), recordUrl(2)]);
    expect(matched[0]).toMatchObject({ id: uuid(1), cve: 'CVE-2026-10001', cvss: 6.1, patchedVersions: ['2.3.1'], allVersions: true });
    expect(matched[1]).toMatchObject({ id: uuid(2), cve: null, cvss: null, patchedVersions: [], allVersions: false });
    const gamma = jsonPluginByName(outs.json, 'gamma-seo');
    expect((gamma.assessment as { matched: Array<Record<string, unknown>> }).matched[0].url).toBe(recordUrl(3));
  });

  it.each(DETAIL_OUTPUTS)('%s: CVE（無ければ「CVE なし」）・CVSS（無ければ「CVSS なし」）・修正版（無ければ「修正版の情報なし」）', (name) => {
    const t = plain(outs[name]);
    expect(t).toContain('CVE-2026-10001');
    expect(t).toContain('CVE-2024-30003');
    expect(t).toContain('CVEなし');
    expect(t).toMatch(/CVSS[:：]?6\.1/);
    expect(t).toMatch(/CVSS[:：]?5\.3/);
    expect(t).toContain('CVSSなし');
    expect(t).toMatch(/修正版[:：]?2\.3\.1/);
    expect(t).toContain('修正版の情報なし');
  });

  it('CSV: 内訳に CVE・CVSS・修正版がある（CVE なし・CVSS なし・修正版の情報なしを含む）', () => {
    const t = plain(outs.csv);
    expect(t).toContain('CVE-2026-10001');
    expect(t).toContain('CVEなし');
    expect(t).toContain('CVSSなし');
    expect(t).toContain('修正版の情報なし');
  });

  it('CVSS が 0 の記録も「CVSS なし」と出す（データの 0。陽性）', () => {
    const p = PLUGINS.needsReview();
    p.assessment = { ...p.assessment!, matchedCount: 1, matched: [match(5, { cvss: 0 })] };
    const html = renderTechModalHtml(wordpressOf(reportWith([p])));
    expect(plain(html)).toContain('CVSSなし');
    expect(plain(html)).not.toMatch(/CVSS[:：]?0(?![.\d])/);
  });

  it('該当の無い状態（no-match・not-covered・unavailable・全版対象の該当なし）には内訳のリンクを出さない（陰性）', () => {
    const r = reportWith([PLUGINS.noMatch(), PLUGINS.notCovered(), PLUGINS.unknownNoMatch()]);
    const o = outputs(r);
    for (const name of ['popup', 'dashboard'] as const) {
      expect(hrefsOf(o[name]).some((h) => h.startsWith(RECORD_URL_PREFIX)), name).toBe(false);
    }
    expect(o.markdown).not.toContain(RECORD_URL_PREFIX);
    expect(o.csv).not.toContain(RECORD_URL_PREFIX);
    const u = outputs(reportWith([PLUGINS.unavailable()], null));
    expect(hrefsOf(u.popup).some((h) => h.startsWith(RECORD_URL_PREFIX))).toBe(false);
  });
});

describe('§5.3: 該当が 11 件以上なら「ほか n 件」', () => {
  // 該当 12 件のうち、レポートの内訳は上位 10 件（T03）。ほか = 12 − 10 = 2 件
  const p = PLUGINS.needsReview();
  p.assessment = {
    status: 'needs-review',
    recordedCount: 15,
    matchedCount: 12,
    matched: Array.from({ length: 10 }, (_, i) => match(100 + i, { cvss: 9 - i * 0.5 })),
  };
  const outs = outputs(reportWith([p]));

  it.each(['popup', 'dashboard', 'markdown', 'csv'] as const)('%s: 内訳の 10 件のリンクと「ほか 2 件」', (name) => {
    for (let i = 0; i < 10; i++) expect(outs[name], uuid(100 + i)).toContain(recordUrl(100 + i));
    expect(plain(outs[name])).toContain('ほか2件');
    expect(plain(outs[name])).toContain('要確認12件');
  });

  it('JSON: 総数（matchedCount 12）と、内訳 10 件の url が残る', () => {
    const jp = jsonPluginByName(outs.json, 'alpha-forms');
    const a = jp.assessment as { matchedCount: number; matched: Array<{ url: string }> };
    expect(a.matchedCount).toBe(12);
    expect(a.matched.length).toBe(10);
    expect(a.matched.every((m) => m.url.startsWith(RECORD_URL_PREFIX))).toBe(true);
  });

  it('ちょうど 10 件なら「ほか」を出さない（境界。陰性）', () => {
    const q = PLUGINS.needsReview();
    q.assessment = { ...p.assessment!, matchedCount: 10 };
    const o = outputs(reportWith([q]));
    for (const name of ['popup', 'dashboard', 'markdown'] as const) {
      expect(plain(o[name]), name).not.toMatch(/ほか\d+件/);
    }
  });
});

// ---------------------------------------------------------------------------
// 著作権表示と版の注意
// ---------------------------------------------------------------------------

describe('§5.3・§4.3: 内訳を出すところに、著作権表示を 1 か所（Defiant。CVE があれば MITRE も）', () => {
  // 内訳のあるプラグインが 2 つ（alpha-forms・gamma-seo）でも、表示は 1 か所
  const outs = outputs(reportWith(ALL_STATUS_PLUGINS()));

  it.each(DETAIL_OUTPUTS)('%s: Defiant の著作権表示と許諾文がちょうど 1 回', (name) => {
    expect(countOf(outs[name], FIXTURE_NOTICE.defiant.notice)).toBe(1);
    expect(countOf(outs[name], FIXTURE_NOTICE.defiant.license)).toBe(1);
  });

  it.each(DETAIL_OUTPUTS)('%s: CVE が 1 件でもあれば、MITRE の著作権表示と許諾文がちょうど 1 回', (name) => {
    expect(countOf(outs[name], FIXTURE_NOTICE.mitre.notice)).toBe(1);
    expect(countOf(outs[name], FIXTURE_NOTICE.mitre.license)).toBe(1);
  });

  it('JSON: wpAdvisoryData（取得日と notice）がそのまま入る', () => {
    const parsed = JSON.parse(outs.json) as { technologies: Array<Record<string, unknown>> };
    const wp = parsed.technologies.find((t) => t.technology === 'WordPress') as Record<string, unknown>;
    expect(wp.wpAdvisoryData).toEqual({ fetchedAt: FIXTURE_FETCHED_AT, notice: FIXTURE_NOTICE });
  });

  it('内訳がすべて CVE なしなら、MITRE の表示は出さない（陰性）。Defiant は出す', () => {
    const p = PLUGINS.needsReview();
    p.assessment = { ...p.assessment!, matchedCount: 1, matched: [match(7, { cve: null })] };
    const o = outputs(reportWith([p, PLUGINS.noMatch()]));
    for (const name of DETAIL_OUTPUTS) {
      expect(countOf(o[name], FIXTURE_NOTICE.defiant.notice), name).toBe(1);
      expect(o[name], name).not.toContain(FIXTURE_NOTICE.mitre.notice);
    }
  });
});

describe('§5.3: 版の注意（サーバー側の修正や書き換えで実際と違うことがある）を 1 回だけ出す', () => {
  it.each(DETAIL_OUTPUTS)('%s: プラグインが 5 つ（照合の結果あり）でも 1 回', (name) => {
    const outs = outputs(reportWith(ALL_STATUS_PLUGINS()));
    expect(countOf(outs[name], caution())).toBe(1);
  });

  it.each(DETAIL_OUTPUTS)('%s: 照合の結果の無い保存済みの履歴には出さない（陰性）', (name) => {
    const outs = outputs(loadLegacyReport());
    expect(countOf(outs[name], caution())).toBe(0);
  });
});

// ---------------------------------------------------------------------------
// エスケープと safeHref
// ---------------------------------------------------------------------------

describe('エスケープ: slug・版・候補・内訳の値は escapeHtml、リンクは safeHref を通す', () => {
  const mark = (n: number): string => `<img src=x onerror=alert(${n})>`;
  const evilNotice: WpAdvisoryNotice = {
    recordUrl: 'javascript:alert(9)/{id}',
    defiant: { notice: mark(7), license: mark(8), licenseUrl: 'javascript:alert(8)' },
    mitre: { notice: mark(10), license: mark(11), licenseUrl: 'javascript:alert(11)' },
  };
  const evilPlugins = (): WpExtensionInfo[] => [
    {
      name: mark(1),
      version: mark(2),
      versionStatus: 'estimated',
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
    {
      name: `x${mark(12)}`,
      versionStatus: 'unknown',
      versionCandidates: [mark(3)],
      assessment: { status: 'version-unknown', recordedCount: 1, matchedCount: 0, matched: [] },
    },
  ];
  const report = reportWith(evilPlugins(), advisoryData(evilNotice));
  const wp = wordpressOf(report);
  const htmls: Array<[string, string]> = [
    ['ポップアップの詳細', renderTechModalHtml(wp)],
    ['ポップアップの一覧の行', renderTechRowHtml(wp)],
    ['ダッシュボード', renderFullTechnologiesHtml([wp], report.coverage, report.cookies)],
  ];

  it.each(htmls)('%s: 目印の <img onerror> がタグとして出ない', (_label, html) => {
    // DOM として解釈して、img 要素も on* 属性も無いことを確かめる（エスケープした属性の値は対象にしない）
    const dom = parseHtmlFragment(html);
    expect(dom.imgCount).toBe(0);
    expect(dom.eventAttrs).toEqual([]);
  });

  it.each(htmls)('%s: a 要素の href はすべて https://（safeHref を通す）', (_label, html) => {
    for (const h of parseHtmlFragment(html).anchorHrefs) expect(h, h).toMatch(/^https:\/\//);
  });

  it.each(htmls)('%s: javascript: の href が無い', (_label, html) => {
    expect(html).not.toMatch(/href\s*=\s*["']?\s*javascript:/i);
    for (const h of hrefsOf(html)) expect(h, h).not.toMatch(/^\s*javascript:/i);
  });

  it('ポップアップの詳細とダッシュボードに、目印がエスケープされて出る（消さずに表示する。陽性の対照）', () => {
    for (const [label, html] of [htmls[0], htmls[2]]) {
      expect(html, label).toContain('&lt;img src=x onerror=alert(1)&gt;');
      expect(html, label).toContain('&lt;img src=x onerror=alert(2)&gt;');
      expect(html, label).toContain('&lt;img src=x onerror=alert(3)&gt;');
    }
  });

  it('UUID でない id の件にはリンクを作らず、UUID の件にはリンクを作る', () => {
    for (const [label, html] of [htmls[0], htmls[2]]) {
      const hrefs = hrefsOf(html);
      expect(hrefs, label).toContain(recordUrl(20));
      expect(hrefs.some((h) => h.includes('onerror')), label).toBe(false);
      // 記録へのリンクは固定の https の URL だけ（データの recordUrl の javascript: を使わない）
      for (const h of hrefs.filter((x) => x.includes('/vulnerabilities/'))) expect(h, label).toMatch(/^https:\/\//);
    }
  });

  describe('利用条件のリンク（licenseUrl）も safeHref を通す（https だけ許可）', () => {
    const htmlOutputs = (r: InspectionReport): Array<[string, string]> => {
      const w = wordpressOf(r);
      return [
        ['ポップアップの詳細', renderTechModalHtml(w)],
        ['ダッシュボード', renderFullTechnologiesHtml([w], r.coverage, r.cookies)],
      ];
    };

    it('licenseUrl が http: や data: なら、リンクにしない（陰性）。著作権表示の文と記録へのリンクは出す', () => {
      const insecureNotice: WpAdvisoryNotice = {
        recordUrl: FIXTURE_NOTICE.recordUrl,
        defiant: { ...FIXTURE_NOTICE.defiant, licenseUrl: 'http://license.example.test/defiant' },
        mitre: { ...FIXTURE_NOTICE.mitre, licenseUrl: 'data:text/html,<b>x</b>' },
      };
      const r = reportWith([PLUGINS.needsReview()], advisoryData(insecureNotice));
      for (const [label, html] of htmlOutputs(r)) {
        const hrefs = parseHtmlFragment(html).anchorHrefs;
        expect(hrefs.some((h) => /^\s*(?:http|data):/i.test(h)), label).toBe(false);
        for (const h of hrefs) expect(h, `${label}: ${h}`).toMatch(/^https:\/\//);
        expect(hrefs, label).toContain(recordUrl(1));
        expect(countOf(html, FIXTURE_NOTICE.defiant.notice), label).toBe(1);
        expect(countOf(html, FIXTURE_NOTICE.mitre.notice), label).toBe(1);
      }
      const md = generateMarkdownReport(r);
      expect(md).not.toMatch(/\]\(\s*(?:http|data):/i);
    });

    it('licenseUrl が https なら、利用条件へのリンクが出る（陽性の対照）', () => {
      const r = reportWith([PLUGINS.needsReview()]);
      for (const [label, html] of htmlOutputs(r)) {
        const hrefs = parseHtmlFragment(html).anchorHrefs;
        expect(hrefs, label).toContain(FIXTURE_NOTICE.defiant.licenseUrl);
        expect(hrefs, label).toContain(FIXTURE_NOTICE.mitre.licenseUrl);
      }
    });
  });

  it('Markdown: javascript: のリンクも、目印を含むリンク先も作らない', () => {
    const md = generateMarkdownReport(report);
    expect(md).not.toMatch(/\]\(\s*javascript:/i);
    for (const m of md.matchAll(/\]\(([^)\s]*)\)/g)) {
      expect(m[1], m[1]).not.toMatch(/onerror|<img/i);
    }
    expect(md).toContain(`](${recordUrl(20)})`);
  });

  it('JSON: UUID でない id の件の url は null、UUID の件は記録の URL', () => {
    const jp = jsonPlugins(exportReportToJson(report))[0];
    const matched = (jp.assessment as { matched: Array<{ url: unknown }> }).matched;
    expect(matched[0].url).toBeNull();
    expect(matched[1].url).toBe(recordUrl(20));
  });
});

// ---------------------------------------------------------------------------
// 断定する語を足さない
// ---------------------------------------------------------------------------

describe('文面に「安全」「該当なし」「脆弱性があります」を足さない', () => {
  // 照合の項目を除いたレポートの出力と比べて、断定する語の数が増えないこと（ほかの技術の既存の文面に左右されない）
  const reports: Array<[string, InspectionReport]> = [
    ['5 つの状態', reportWith(ALL_STATUS_PLUGINS())],
    ['unavailable', reportWith([PLUGINS.unavailable()], null)],
  ];
  for (const [label, report] of reports) {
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
// §5.5 保存済みの履歴（新しい項目を持たないレポート）
// ---------------------------------------------------------------------------

describe('§5.5: 新しい項目を持たない保存済みの履歴は、今までどおり名前と版だけ', () => {
  // 照合の文面に固有の語（ほかの欄の既存の文面や、T05 のデータの出典の欄に出る語は使わない）
  // 「収録していません」だけはほかの技術の既存の文面（この技術の脆弱性は収録していません）にもあるので、プラグインの文面全体で見る
  const NEW_WORDS = ['照合できません', 'この名前のプラグインの脆弱性は収録していません', 'データを読み込めなかったため', '推定した版'];

  it('版の推定より前の履歴（name と version だけ）: 「版不明」「照合できません」などを書かない', () => {
    const outs = outputs(loadLegacyReport());
    for (const name of OUTPUT_NAMES) {
      expect(outs[name], name).not.toContain('版不明');
      for (const w of NEW_WORDS) expect(outs[name], `${name}: ${w}`).not.toContain(w);
      expect(outs[name], name).not.toContain(RECORD_URL_PREFIX);
    }
  });

  it('版の推定だけの履歴（versionStatus あり、assessment なし）: 照合の文面・リンク・著作権表示を出さない', () => {
    const r = reportWith(
      [
        { name: 'alpha-forms', version: '1.2.0', versionStatus: 'estimated' },
        { name: 'delta-cache', versionStatus: 'unknown', versionCandidates: ['1.0.0', '1.3.9'] },
      ],
      null
    );
    const outs = outputs(r);
    for (const name of OUTPUT_NAMES) {
      for (const w of NEW_WORDS) expect(outs[name], `${name}: ${w}`).not.toContain(w);
      expect(countOf(outs[name], caution()), name).toBe(0);
    }
    // JSON は保存済みの項目をそのまま出し、照合の項目（statusLabel・url）を足さない
    for (const jp of jsonPlugins(outs.json)) {
      expect(Object.prototype.hasOwnProperty.call(jp, 'assessment'), String(jp.name)).toBe(false);
    }
  });

  it('CSV: 照合の結果が 1 件も無いレポートには、プラグインの照合の欄を足さない（行数が変わらない）', () => {
    const legacy = loadLegacyReport();
    const csvLegacy = exportReportToCsv(legacy);
    const r = reportWith(
      [{ name: 'alpha-forms', version: '1.2.0', versionStatus: 'estimated' }],
      null
    );
    expect(exportReportToCsv(r).split('\r\n').length).toBe(csvLegacy.split('\r\n').length);
  });
});

// ---------------------------------------------------------------------------
// import しない（H8・§6 T04）
// ---------------------------------------------------------------------------

/**
 * import / export … from / 副作用 import / 動的 import の指定子を返す（tests/advisory-display-split.test.ts と同じたどり方）。
 * 型だけの import はビルドで消えるので除く。
 */
function importSpecifiers(source: string): string[] {
  const noComments = source.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:'"`])\/\/[^\n]*/g, '$1');
  const specs: string[] = [];
  const staticRe = /\b(import|export)\s+(type\s+)?(?:[\w*{}\s,$]+?\s+from\s+)?['"]([^'"]+)['"]/g;
  for (const m of noComments.matchAll(staticRe)) {
    if (m[2]) continue;
    specs.push(m[3]);
  }
  for (const m of noComments.matchAll(/\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g)) specs.push(m[1]);
  return specs;
}

function resolveSpecifier(fromFile: string, spec: string): string | null {
  if (!spec.startsWith('.')) return null;
  const base = path.resolve(path.dirname(fromFile), spec);
  for (const cand of [base, `${base}.ts`, `${base}.tsx`, path.join(base, 'index.ts')]) {
    if (fs.existsSync(cand) && fs.statSync(cand).isFile()) return cand;
  }
  return null;
}

/** 起点から import をたどって届くファイル（JSON を含む）。届かないが指定された相対の指定子も返す */
function reachable(entries: string[]): { files: string[]; specs: string[] } {
  const files = new Set<string>();
  const specs: string[] = [];
  const stack = entries.map((e) => path.resolve(e));
  while (stack.length > 0) {
    const file = stack.pop() as string;
    if (files.has(file)) continue;
    files.add(file);
    if (!/\.tsx?$/.test(file)) continue;
    for (const spec of importSpecifiers(fs.readFileSync(file, 'utf-8'))) {
      specs.push(spec);
      const resolved = resolveSpecifier(file, spec);
      if (resolved) stack.push(resolved);
    }
  }
  return { files: [...files], specs };
}

/** WordPress 用のデータ・同梱 DB・データの読み込みの関数（ファイル名は正規表現で見分ける） */
const FORBIDDEN_FILE_RE = [
  /[\\/]src[\\/]detection[\\/]advisory-db\.json$/,
  /wordpress-plugins\.json$/,
  /[\\/]data[\\/]advisories[\\/]/,
  /[\\/]src[\\/]detection[\\/]wordpress-data-loader\.ts$/,
];
const FORBIDDEN_SPEC_RE = [/advisory-db\.json$/, /wordpress-plugins\.json$/, /data\/advisories\//, /wordpress-data-loader$/];

const UI_ENTRIES = [
  'src/popup/popup.ts',
  'src/popup/render.ts',
  'src/dashboard/dashboard.ts',
  'src/dashboard/render.ts',
  'src/export/csv.ts',
  'src/export/json.ts',
  'src/export/markdown.ts',
  'src/shared/wp-plugin-display.ts',
];

describe('§6 T04: ポップアップ・ダッシュボード・書き出しは、WordPress 用のデータと advisory-db.json を import しない', () => {
  it('たどり方の確認（陽性の対照）: service worker からは同梱 DB に届く', () => {
    const { files } = reachable([path.join(REPO_ROOT, 'src', 'background', 'service-worker.ts')]);
    expect(files.some((f) => FORBIDDEN_FILE_RE[0].test(f))).toBe(true);
  });

  it.each(UI_ENTRIES)('%s から推移的にたどっても届かない', (rel) => {
    const abs = path.join(REPO_ROOT, rel);
    expect(fs.existsSync(abs), `${rel} がありません`).toBe(true);
    const { files, specs } = reachable([abs]);
    for (const re of FORBIDDEN_FILE_RE) {
      const hit = files.filter((f) => re.test(f)).map((f) => path.relative(REPO_ROOT, f));
      expect(hit, `${rel} → ${hit.join(', ')}`).toEqual([]);
    }
    for (const re of FORBIDDEN_SPEC_RE) {
      const hit = specs.filter((s) => re.test(s));
      expect(hit, `${rel} の import: ${hit.join(', ')}`).toEqual([]);
    }
  });
});
