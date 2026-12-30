/**
 * Web Technology & Security Inspector
 * WordPress のテーマの照合の結果と、履歴の保存の上限（v1.8.8 タスク T04。指示書 §5.3・§6 T04）
 * (tests/wp-theme-history.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T04.md
 *
 * - 1 レポート 512 KiB の上限（enforceReportStorageLimits）を超えるときは、プラグインと同じく、テーマの内訳を 3 件、
 *   さらに超えたら 0 件にする。総数（matchedCount）・状態・収録件数・版の出どころ・親テーマ・著作権表示（wpAdvisoryData）は残す
 * - 上限に収まるレポートの内訳は減らさない
 * - 照合の結果を持たないテーマ（保存済みの履歴）に、照合の項目を足さない
 * - 合成の大きいレポート（テーマの内訳が大きい）で、保存する形が 512 KiB 以内
 *
 * レポートは保存済みのレポート tests/fixtures/reports/wordpress-legacy-ga.json（ホストは *.example.test）を土台にした合成のもの。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';
import { NOTICE } from './helpers/wp-theme-data';
import { enforceReportStorageLimits, estimateJsonByteSize, MAX_SINGLE_REPORT_BYTES } from '../src/storage/history';
import type {
  DetectedTechnology,
  Evidence,
  InspectionReport,
  WpAdvisoryNotice,
  WpExtensionInfo,
  WpPluginAdvisoryMatch,
} from '../src/shared/types';

const LEGACY_REPORT_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', 'wordpress-legacy-ga.json');
const loadLegacyReport = (): InspectionReport => JSON.parse(fs.readFileSync(LEGACY_REPORT_PATH, 'utf-8')) as InspectionReport;
const FETCHED_AT = new Date(Date.UTC(2000, 0, 9, 3, 4, 5)).toISOString();

const uuid = (n: number): string => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const match = (n: number, patchedCount = 1): WpPluginAdvisoryMatch => ({
  id: uuid(n),
  cve: `CVE-2099-${1000 + (n % 9000)}`,
  cvss: 5,
  patchedVersions: Array.from({ length: patchedCount }, (_, i) => `9.${i}.${n % 100}`),
  allVersions: false,
});

/** 該当 12 件（内訳は上位 10 件）の親テーマ・子テーマ（style.css の版）・照合の結果の無いテーマ（保存済みの履歴の形） */
const themes = (): WpExtensionInfo[] => [
  {
    name: 'old-parent',
    version: '1.5.0',
    versionStatus: 'estimated',
    versionSource: 'asset-ver',
    assessment: { status: 'needs-review', recordedCount: 14, matchedCount: 12, matched: Array.from({ length: 10 }, (_, i) => match(i + 1)) },
  },
  {
    name: 'kid-theme',
    version: '1.0.0',
    versionStatus: 'estimated',
    versionSource: 'style-css',
    parentTheme: 'old-parent',
    assessment: { status: 'needs-review', recordedCount: 5, matchedCount: 5, matched: Array.from({ length: 5 }, (_, i) => match(50 + i)) },
  },
  { name: 'legacy-theme', version: '2.0.0' },
];

function reportWithThemes(list: WpExtensionInfo[] = themes()): InspectionReport {
  const report = loadLegacyReport();
  const wp = report.technologies.find((t) => t.technology === 'WordPress');
  if (!wp) throw new Error('土台のレポートに WordPress がありません');
  wp.wpThemes = list;
  delete wp.wpPlugins;
  wp.wpAdvisoryData = { fetchedAt: FETCHED_AT, notice: NOTICE as unknown as WpAdvisoryNotice };
  return report;
}

const wpOf = (r: InspectionReport): DetectedTechnology => {
  const t = r.technologies.find((x) => x.technology === 'WordPress');
  if (!t) throw new Error('WordPress がありません');
  return t;
};
const themeOf = (r: InspectionReport, name: string): WpExtensionInfo => {
  const t = (wpOf(r).wpThemes ?? []).find((x) => x.name === name);
  if (!t) throw new Error(`${name} がありません`);
  return t;
};

const bigEvidence = (n: number, size: number): Evidence[] =>
  Array.from({ length: n }, (_, i): Evidence => ({
    type: 'script-url',
    name: `big-${i}`,
    value: `${i}:${'v'.repeat(size)}`,
    source: `https://wp-theme-history.example.test/big-${i}.js`,
  }));

/**
 * 段階 1（evidence を 5 件・160 文字に縮める段階）で上限に収まるレポート。
 * WordPress の evidence 20 件 × 40,000 文字 = 800,000 バイト > 512 KiB（512 × 1024 = 524,288 バイト）。
 */
function reportOverLimitStage1(): InspectionReport {
  const r = reportWithThemes();
  wpOf(r).evidence = bigEvidence(20, 40_000);
  return r;
}

/** どの段階でも縮まない部分（指摘の説明 600 × 1024 = 614,400 バイト > 524,288 バイト）で上限を超えるレポート（最後の段階まで進む） */
function reportOverLimitFinal(): InspectionReport {
  const r = reportWithThemes();
  r.securityChecks = [
    ...r.securityChecks,
    {
      checkId: 'SEC-TEST-HUGE',
      category: 'headers',
      name: 'huge',
      status: 'info',
      severity: 'info',
      observed: '',
      description: 'd'.repeat(600 * 1024),
      recommendation: '',
      referenceUrls: [],
    } as unknown as InspectionReport['securityChecks'][number],
  ];
  return r;
}

/** テストの側で、テーマの内訳を max 件に縮めた形（前提の大きさを測るため。実装の関数ではない） */
function withThemeMatchesCut(r: InspectionReport, max: number): InspectionReport {
  const c = JSON.parse(JSON.stringify(r)) as InspectionReport;
  for (const t of c.technologies) {
    for (const th of t.wpThemes ?? []) if (th.assessment) th.assessment.matched = th.assessment.matched.slice(0, max);
  }
  return c;
}

/**
 * 合成の大きいレポート: テーマが n 個、それぞれ内訳 10 件（修正版 30 個ずつ）。
 * テーマの内訳だけで上限を超えるようにする（evidence などほかの部分は土台のまま）。
 */
function bigThemeReport(n: number): InspectionReport {
  const list: WpExtensionInfo[] = Array.from({ length: n }, (_, i) => ({
    name: `wpi-big-theme-${i}`,
    version: '1.0.0',
    versionStatus: 'estimated',
    versionSource: i % 2 === 0 ? 'style-css' : 'asset-ver',
    ...(i % 2 === 1 ? { parentTheme: `wpi-big-theme-${i - 1}` } : {}),
    assessment: {
      status: 'needs-review',
      recordedCount: 20,
      matchedCount: 20,
      matched: Array.from({ length: 10 }, (_, k) => match(i * 10 + k + 1, 30)),
    },
  }));
  return reportWithThemes(list);
}

describe('§5.3: 512 KiB の上限とテーマの内訳の段階的な縮小（10 → 3 → 0 件。総数は残す）', () => {
  it('前提: 上限は 512 KiB（512 × 1024 = 524,288 バイト）', () => {
    expect(MAX_SINGLE_REPORT_BYTES).toBe(512 * 1024);
  });

  it('上限に収まるレポート: テーマの内訳・状態・版の出どころ・親テーマを減らさない（そのまま）', () => {
    const r = reportWithThemes();
    expect(estimateJsonByteSize(r)).toBeLessThan(MAX_SINGLE_REPORT_BYTES);
    const out = enforceReportStorageLimits(r);
    expect(wpOf(out).wpThemes).toEqual(themes());
  });

  it('段階 1 で収まるレポート: テーマの内訳を 3 件にし、総数・状態・収録件数・版の出どころ・親テーマ・wpAdvisoryData は残す', () => {
    const r = reportOverLimitStage1();
    expect(estimateJsonByteSize(r)).toBeGreaterThan(MAX_SINGLE_REPORT_BYTES);
    const out = enforceReportStorageLimits(r);
    expect(estimateJsonByteSize(out)).toBeLessThanOrEqual(MAX_SINGLE_REPORT_BYTES);

    const parent = themeOf(out, 'old-parent');
    expect(parent.assessment?.matched.map((x) => x.id)).toEqual([uuid(1), uuid(2), uuid(3)]);
    expect(parent.assessment?.matchedCount).toBe(12);
    expect(parent.assessment?.recordedCount).toBe(14);
    expect(parent.assessment?.status).toBe('needs-review');
    expect(parent.versionSource).toBe('asset-ver');

    const child = themeOf(out, 'kid-theme');
    expect(child.assessment?.matched.length).toBe(3);
    expect(child.assessment?.matchedCount).toBe(5);
    expect(child.versionSource).toBe('style-css');
    expect(child.parentTheme).toBe('old-parent');

    expect(wpOf(out).wpAdvisoryData).toEqual({ fetchedAt: FETCHED_AT, notice: NOTICE });
  });

  it('最後の段階まで進むレポート: テーマの内訳を 0 件にし、総数・状態・収録件数・親テーマ・wpAdvisoryData は残す', () => {
    const out = enforceReportStorageLimits(reportOverLimitFinal());
    const parent = themeOf(out, 'old-parent');
    expect(parent.assessment?.matched).toEqual([]);
    expect(parent.assessment?.matchedCount).toBe(12);
    expect(parent.assessment?.recordedCount).toBe(14);
    expect(parent.assessment?.status).toBe('needs-review');
    const child = themeOf(out, 'kid-theme');
    expect(child.assessment?.matched).toEqual([]);
    expect(child.assessment?.matchedCount).toBe(5);
    expect(child.parentTheme).toBe('old-parent');
    expect(wpOf(out).wpAdvisoryData).toEqual({ fetchedAt: FETCHED_AT, notice: NOTICE });
  });

  it('照合の結果の無いテーマ（保存済みの履歴の形）に、照合の項目を足さない（どの段階でも）', () => {
    for (const r of [reportWithThemes(), reportOverLimitStage1(), reportOverLimitFinal()]) {
      const legacy = themeOf(enforceReportStorageLimits(r), 'legacy-theme');
      expect(legacy).toEqual({ name: 'legacy-theme', version: '2.0.0' });
    }
  });

  it('プラグインとテーマの両方があるとき、どちらの内訳も同じように縮める（段階 1 で 3 件）', () => {
    const r = reportOverLimitStage1();
    wpOf(r).wpPlugins = [
      {
        name: 'alpha-forms',
        version: '1.2.0',
        versionStatus: 'estimated',
        assessment: { status: 'needs-review', recordedCount: 12, matchedCount: 12, matched: Array.from({ length: 10 }, (_, i) => match(200 + i)) },
      },
    ];
    const out = enforceReportStorageLimits(r);
    expect(wpOf(out).wpPlugins?.[0].assessment?.matched.length).toBe(3);
    expect(themeOf(out, 'old-parent').assessment?.matched.length).toBe(3);
  });
});

describe('§6 T04: 合成の大きいレポート（テーマの内訳が大きい）で、保存する形が 512 KiB 以内', () => {
  it('テーマの内訳を 3 件にすれば収まるレポート: 結果は 512 KiB 以内で、内訳は 3 件以下・総数は残る', () => {
    // テーマ 300 個（テストレビューの指摘で 400 個から変更。400 個では内訳を 3 件に縮めても上限を超えるため）
    const r = bigThemeReport(300);
    // 前提: テーマの内訳を縮めないと上限を超え、3 件に縮めれば収まる
    expect(estimateJsonByteSize(r)).toBeGreaterThan(MAX_SINGLE_REPORT_BYTES);
    expect(estimateJsonByteSize(withThemeMatchesCut(r, 3))).toBeLessThanOrEqual(MAX_SINGLE_REPORT_BYTES);

    const out = enforceReportStorageLimits(r);
    expect(estimateJsonByteSize(out)).toBeLessThanOrEqual(MAX_SINGLE_REPORT_BYTES);
    const list = wpOf(out).wpThemes ?? [];
    expect(list.length).toBe(300);
    for (const th of list) {
      expect(th.assessment?.matched.length, th.name).toBeLessThanOrEqual(3);
      expect(th.assessment?.matchedCount, th.name).toBe(20);
    }
  });

  it('3 件でも収まらず 0 件なら収まるレポート: 結果は 512 KiB 以内で、内訳は 0 件・総数と状態は残る', () => {
    const r = bigThemeReport(1300);
    // 前提: 3 件では上限を超え、0 件なら収まる
    expect(estimateJsonByteSize(withThemeMatchesCut(r, 3))).toBeGreaterThan(MAX_SINGLE_REPORT_BYTES);
    expect(estimateJsonByteSize(withThemeMatchesCut(r, 0))).toBeLessThanOrEqual(MAX_SINGLE_REPORT_BYTES);

    const out = enforceReportStorageLimits(r);
    expect(estimateJsonByteSize(out)).toBeLessThanOrEqual(MAX_SINGLE_REPORT_BYTES);
    for (const th of wpOf(out).wpThemes ?? []) {
      expect(th.assessment?.matched, th.name).toEqual([]);
      expect(th.assessment?.matchedCount, th.name).toBe(20);
      expect(th.assessment?.status, th.name).toBe('needs-review');
    }
  });
});
