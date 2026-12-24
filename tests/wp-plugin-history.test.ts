/**
 * Web Technology & Security Inspector
 * WordPress のプラグインの照合の結果と、履歴の保存の上限・差分（タスク T04。指示書 §5.5・§6 T04）
 * (tests/wp-plugin-history.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T04.md
 *
 * - 1 レポート 512 KiB の上限（enforceReportStorageLimits）を超えるときは、evidence と同じく内訳を段階的に減らす
 *   （10 → 3 → 0 件）。総数（matchedCount）・状態・収録件数・著作権表示（wpAdvisoryData）は残す
 * - 上限に収まるレポートの内訳は減らさない
 * - 照合の結果を持たないプラグイン（保存済みの履歴）に、照合の項目を足さない
 * - 履歴の差分（compareReportsEnhanced）で、データの更新だけによる変化を技術の変化として出さない
 *
 * レポートは保存済みのレポート tests/fixtures/reports/wordpress-legacy-ga.json（ホストは *.example.test）を土台にした合成のもの。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';
import {
  enforceReportStorageLimits,
  estimateJsonByteSize,
  MAX_SINGLE_REPORT_BYTES,
  sanitizeReportUrls,
} from '../src/storage/history';
import { compareReportsEnhanced } from '../src/storage/diff';
import type {
  DetectedTechnology,
  Evidence,
  InspectionReport,
  WpAdvisoryNotice,
  WpExtensionInfo,
  WpPluginAdvisoryMatch,
} from '../src/shared/types';

const LEGACY_REPORT_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', 'wordpress-legacy-ga.json');
const FIXTURE_DATA_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const FIXTURE = JSON.parse(fs.readFileSync(FIXTURE_DATA_PATH, 'utf-8')) as { fetchedAt: string; notice: WpAdvisoryNotice };

const loadLegacyReport = (): InspectionReport =>
  JSON.parse(fs.readFileSync(LEGACY_REPORT_PATH, 'utf-8')) as InspectionReport;

const uuid = (n: number): string => `00000000-0000-4000-8000-${n.toString(16).padStart(12, '0')}`;
const match = (n: number): WpPluginAdvisoryMatch => ({
  id: uuid(n),
  cve: `CVE-2099-${1000 + n}`,
  cvss: 9 - n * 0.1,
  patchedVersions: ['9.9.9'],
  allVersions: false,
});

/** 該当 12 件（内訳は上位 10 件）のプラグイン・照合の結果の無いプラグイン（保存済みの履歴の形） */
const plugins = (): WpExtensionInfo[] => [
  {
    name: 'alpha-forms',
    version: '1.2.0',
    versionStatus: 'estimated',
    assessment: {
      status: 'needs-review',
      recordedCount: 14,
      matchedCount: 12,
      matched: Array.from({ length: 10 }, (_, i) => match(i + 1)),
    },
  },
  {
    name: 'gamma-seo',
    versionStatus: 'unknown',
    assessment: { status: 'version-unknown', recordedCount: 1, matchedCount: 1, matched: [match(50)] },
  },
  { name: 'legacy-plugin', version: '2.0.0' },
];

function reportWithPlugins(): InspectionReport {
  const report = loadLegacyReport();
  const wp = report.technologies.find((t) => t.technology === 'WordPress');
  if (!wp) throw new Error('土台のレポートに WordPress がありません');
  wp.wpPlugins = plugins();
  wp.wpAdvisoryData = { fetchedAt: FIXTURE.fetchedAt, notice: FIXTURE.notice };
  return report;
}

const wpOf = (r: InspectionReport): DetectedTechnology => {
  const t = r.technologies.find((x) => x.technology === 'WordPress');
  if (!t) throw new Error('WordPress がありません');
  return t;
};
const pluginOf = (r: InspectionReport, name: string): WpExtensionInfo => {
  const p = (wpOf(r).wpPlugins ?? []).find((x) => x.name === name);
  if (!p) throw new Error(`${name} がありません`);
  return p;
};

const bigEvidence = (n: number, size: number): Evidence[] =>
  Array.from({ length: n }, (_, i): Evidence => ({
    type: 'script-url',
    name: `big-${i}`,
    // 要素ごとに値を変える（type と value の組が同じ evidence は sanitizeReportUrls の重複排除で 1 件にまとまり、上限を超えなくなるため）
    value: `${i}:${'v'.repeat(size)}`,
    source: `https://wp-blog.example.test/big-${i}.js`,
  }));

/**
 * 段階 1（evidence を 5 件・160 文字に縮める段階）で上限に収まるレポート。
 * WordPress の evidence 20 件 × 40,000 文字 = 800,000 バイト > 512 KiB（512 × 1024 = 524,288 バイト）。
 * 段階 1 の後は 5 件 × 160 文字で、上限に十分収まる。
 */
function reportOverLimitStage1(): InspectionReport {
  const r = reportWithPlugins();
  wpOf(r).evidence = bigEvidence(20, 40_000);
  return r;
}

/**
 * どの段階でも縮まない部分（指摘の説明）で上限を超えるレポート（最後の段階まで進む）。
 * 説明 600 × 1024 = 614,400 バイト > 524,288 バイト。
 */
function reportOverLimitFinal(): InspectionReport {
  const r = reportWithPlugins();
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

describe('§5.5: 512 KiB の上限と内訳の段階的な縮小（10 → 3 → 0 件。総数は残す）', () => {
  it('前提: 上限は 512 KiB（512 × 1024 = 524,288 バイト）', () => {
    expect(MAX_SINGLE_REPORT_BYTES).toBe(512 * 1024);
  });

  it('前提: 段階 1 用のレポートは、重複排除（sanitizeReportUrls）と evidence の件数の上限の後も 512 KiB を超える', () => {
    // 上限を超える経路を確かに通すための前提（テストレビューへの対応）
    for (const r of [reportOverLimitStage1(), (() => {
      const legacy = loadLegacyReport();
      wpOf(legacy).evidence = bigEvidence(20, 40_000);
      return legacy;
    })()]) {
      const masked = sanitizeReportUrls(r);
      expect(wpOf(masked).evidence.length).toBe(20);
      expect(estimateJsonByteSize(masked)).toBeGreaterThan(MAX_SINGLE_REPORT_BYTES);
    }
  });

  it('上限に収まるレポートは、内訳を減らさない（10 件のまま。陰性）', () => {
    const r = reportWithPlugins();
    expect(estimateJsonByteSize(r)).toBeLessThanOrEqual(MAX_SINGLE_REPORT_BYTES);
    const out = enforceReportStorageLimits(r);
    expect(pluginOf(out, 'alpha-forms').assessment?.matched.length).toBe(10);
    expect(pluginOf(out, 'alpha-forms').assessment?.matchedCount).toBe(12);
    expect(pluginOf(out, 'gamma-seo').assessment?.matched.length).toBe(1);
  });

  it('段階 1 で収まるレポート: 内訳は上位 3 件に減り、総数・状態・収録件数・著作権表示は残る', () => {
    const r = reportOverLimitStage1();
    expect(estimateJsonByteSize(r)).toBeGreaterThan(MAX_SINGLE_REPORT_BYTES);
    const out = enforceReportStorageLimits(r);
    expect(estimateJsonByteSize(out)).toBeLessThanOrEqual(MAX_SINGLE_REPORT_BYTES);

    const a = pluginOf(out, 'alpha-forms').assessment;
    expect(a?.matched.map((m) => m.id)).toEqual([uuid(1), uuid(2), uuid(3)]);
    expect(a?.matchedCount).toBe(12);
    expect(a?.status).toBe('needs-review');
    expect(a?.recordedCount).toBe(14);
    // 3 件以下の内訳はそのまま
    expect(pluginOf(out, 'gamma-seo').assessment?.matched.map((m) => m.id)).toEqual([uuid(50)]);
    expect(pluginOf(out, 'gamma-seo').assessment?.matchedCount).toBe(1);
    expect(wpOf(out).wpAdvisoryData).toEqual({ fetchedAt: FIXTURE.fetchedAt, notice: FIXTURE.notice });
  });

  it('最後の段階まで進むレポート: 内訳は 0 件になり、総数・状態・収録件数・著作権表示は残る', () => {
    const r = reportOverLimitFinal();
    expect(estimateJsonByteSize(r)).toBeGreaterThan(MAX_SINGLE_REPORT_BYTES);
    const out = enforceReportStorageLimits(r);

    const a = pluginOf(out, 'alpha-forms').assessment;
    expect(a?.matched).toEqual([]);
    expect(a?.matchedCount).toBe(12);
    expect(a?.status).toBe('needs-review');
    expect(a?.recordedCount).toBe(14);
    const g = pluginOf(out, 'gamma-seo').assessment;
    expect(g?.matched).toEqual([]);
    expect(g?.matchedCount).toBe(1);
    expect(g?.status).toBe('version-unknown');
    expect(wpOf(out).wpAdvisoryData).toEqual({ fetchedAt: FIXTURE.fetchedAt, notice: FIXTURE.notice });
  });

  it('どの段階でも、プラグインの名前・版・候補は残り、照合の結果の無いプラグインに assessment を足さない', () => {
    for (const r of [reportWithPlugins(), reportOverLimitStage1(), reportOverLimitFinal()]) {
      const out = enforceReportStorageLimits(r);
      expect((wpOf(out).wpPlugins ?? []).map((p) => p.name)).toEqual(['alpha-forms', 'gamma-seo', 'legacy-plugin']);
      expect(pluginOf(out, 'alpha-forms').version).toBe('1.2.0');
      const legacy = pluginOf(out, 'legacy-plugin');
      expect(legacy).toEqual({ name: 'legacy-plugin', version: '2.0.0' });
    }
  });

  it('入力のレポートを書き換えない', () => {
    const r = reportOverLimitFinal();
    const before = JSON.stringify(wpOf(r).wpPlugins);
    enforceReportStorageLimits(r);
    expect(JSON.stringify(wpOf(r).wpPlugins)).toBe(before);
  });

  it('保存済みの履歴（照合の結果を持たないレポート）は、上限を超えても WordPress のプラグインが変わらない', () => {
    const r = loadLegacyReport();
    const wp = wpOf(r);
    const pluginsBefore = JSON.parse(JSON.stringify(wp.wpPlugins)) as unknown;
    wp.evidence = bigEvidence(20, 40_000);
    const out = enforceReportStorageLimits(r);
    expect(wpOf(out).wpPlugins).toEqual(pluginsBefore);
    expect(Object.prototype.hasOwnProperty.call(wpOf(out), 'wpAdvisoryData')).toBe(false);
  });
});

describe('§5.5: 履歴の差分で、データの更新だけによる変化を技術の変化として出さない', () => {
  /** 同じサイト・同じ版で、データだけが更新されたレポート（取得日・照合の結果・内訳が違う） */
  function dataUpdated(): [InspectionReport, InspectionReport] {
    const a = reportWithPlugins();
    const b = reportWithPlugins();
    b.id = `${a.id}-b`;
    const wpB = wpOf(b);
    wpB.wpAdvisoryData = { fetchedAt: `${FIXTURE.fetchedAt.slice(0, 4)}-12-31T00:00:00.000Z`, notice: FIXTURE.notice };
    const alpha = (wpB.wpPlugins ?? [])[0];
    alpha.assessment = { status: 'needs-review', recordedCount: 20, matchedCount: 15, matched: Array.from({ length: 10 }, (_, i) => match(i + 20)) };
    const gamma = (wpB.wpPlugins ?? [])[1];
    gamma.assessment = { status: 'version-unknown', recordedCount: 2, matchedCount: 0, matched: [] };
    return [a, b];
  }

  it('技術の追加・削除・版の変化（category technology）が出ない', () => {
    const [a, b] = dataUpdated();
    const cmp = compareReportsEnhanced(a, b);
    expect(cmp.diffItems.filter((d) => d.category === 'technology')).toEqual([]);
    expect(cmp.versionChanges).toEqual([]);
    expect(cmp.addedTechnologies).toEqual([]);
    expect(cmp.removedTechnologies).toEqual([]);
  });

  it('照合の結果が無い古い履歴と、照合の結果がある新しい履歴の比較でも、技術の変化として出ない', () => {
    const a = loadLegacyReport();
    const b = loadLegacyReport();
    b.id = `${a.id}-b`;
    const wpB = wpOf(b);
    wpB.wpPlugins = (wpB.wpPlugins ?? []).map((p) => ({
      ...p,
      assessment: { status: 'not-covered', recordedCount: 0, matchedCount: 0, matched: [] },
    }));
    wpB.wpAdvisoryData = { fetchedAt: FIXTURE.fetchedAt, notice: FIXTURE.notice };
    const cmp = compareReportsEnhanced(a, b);
    expect(cmp.diffItems.filter((d) => d.category === 'technology')).toEqual([]);
    expect(cmp.versionChanges).toEqual([]);
  });

  it('陽性の対照: WordPress 本体の版が変われば、技術の変化として出る', () => {
    const [a, b] = dataUpdated();
    wpOf(b).version = `${wpOf(a).version ?? '0'}.1`;
    const cmp = compareReportsEnhanced(a, b);
    expect(cmp.diffItems.some((d) => d.category === 'technology' && d.target === 'WordPress')).toBe(true);
  });
});
