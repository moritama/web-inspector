/**
 * Web Technology & Security Inspector
 * Markdown の「OS リリースの推定」の根拠の欄の重複（指示書 §2 H6・§3.4、§6 T02 の受け入れ 4）
 *
 * - Markdown の表の「推定根拠 (ヘッダー: 値)」の欄で、同じ「ヘッダー: 値」は 1 回だけ（最初に出た順を保つ）
 * - ヘッダー名は大文字・小文字を区別せずにまとめてよい。値は完全一致でまとめる（違う値は残る）
 * - evidence のデータ（distroInference.evidence）・ポップアップ・ダッシュボード・JSON は変えない
 *
 * 照合は固定 DB（setupFiles）。ホスト名は *.example.test。
 */
import { describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { generateMarkdownReport } from '../src/export/markdown';
import { exportReportToJson } from '../src/export/json';
import { renderTechModalHtml } from '../src/popup/render';
import { renderFullTechnologiesHtml } from '../src/dashboard/render';
import type { DetectedTechnology, DistroInferenceEvidence, InspectionReport } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const SERVER = 'Apache/2.4.41 (Ubuntu)';
const SERVER_OTHER = 'Apache/2.4.41 (ubuntu)';
const PHP = 'PHP/7.4.3-4ubuntu2.19';

function ev(header: string, value: string, token: string, detail: string): DistroInferenceEvidence {
  return { header, value, token, detail };
}

function techWithEvidence(name: string, evidence: DistroInferenceEvidence[]): DetectedTechnology {
  return {
    technology: name,
    category: 'web-server',
    detected: true,
    version: '2.4.41 (Ubuntu)',
    confidence: 100,
    confidenceLevel: 'high',
    evidence: [],
    detectionMethod: 'direct',
    distroHint: 'Ubuntu',
    advisoryMatchStatus: 'Needs Review',
    offlineMatchStatus: 'Unknown Version',
    productAdvisoryCount: 0,
    advisories: [],
    distroInference: {
      family: 'ubuntu',
      release: 'ubuntu:20.04',
      candidates: ['ubuntu:20.04'],
      confidence: 'medium',
      evidence,
    },
  } as DetectedTechnology;
}

function reportOf(technologies: DetectedTechnology[]): InspectionReport {
  const r = JSON.parse(
    fs.readFileSync(path.join(REPO_ROOT, 'tests', 'fixtures', 'reports', 'relative-urls-only.json'), 'utf-8')
  ) as InspectionReport;
  return { ...r, technologies };
}

/** Markdown の「OS リリースの推定」の表の、技術の行 */
function distroRow(md: string, techName: string): string {
  const start = md.indexOf('### OS リリースの推定');
  expect(start, 'OS リリースの推定の節がありません').toBeGreaterThan(-1);
  const end = md.indexOf('\n\n', md.indexOf('|---', start));
  const table = md.slice(start, end < 0 ? undefined : end);
  const row = table.split('\n').find((l) => l.startsWith(`| **${techName}** |`));
  expect(row, `${techName} の行がありません`).toBeDefined();
  return row!;
}

/** 行の中に「値のコードスパン」が何回出るか */
function countValue(row: string, value: string): number {
  return row.split(`\`${value}\``).length - 1;
}

describe('H6: 同じ「ヘッダー: 値」は 1 回だけ', () => {
  it('同じヘッダー・同じ値の根拠が 2 件（判断トークンが違う）→ 根拠の欄に 1 回', () => {
    const t = techWithEvidence('Apache', [
      ev('server', SERVER, '(Ubuntu)', '括弧内の OS 名から系統を判断しました'),
      ev('server', SERVER, 'Apache/2.4.41', '対応表からリリース候補を検索しました'),
    ]);
    expect(countValue(distroRow(generateMarkdownReport(reportOf([t])), 'Apache'), SERVER)).toBe(1);
  });

  it('同じ「ヘッダー: 値」が 3 件 → 1 回', () => {
    const t = techWithEvidence('Apache', [
      ev('server', SERVER, '(Ubuntu)', 'a'),
      ev('server', SERVER, 'Apache/2.4.41', 'b'),
      ev('server', SERVER, 'Apache/2.4.41', 'c'),
    ]);
    expect(countValue(distroRow(generateMarkdownReport(reportOf([t])), 'Apache'), SERVER)).toBe(1);
  });

  it('ヘッダー名の大文字・小文字だけが違う（server と Server）→ 1 回', () => {
    const t = techWithEvidence('Apache', [
      ev('server', SERVER, '(Ubuntu)', 'a'),
      ev('Server', SERVER, 'Apache/2.4.41', 'b'),
    ]);
    expect(countValue(distroRow(generateMarkdownReport(reportOf([t])), 'Apache'), SERVER)).toBe(1);
  });

  it('同じ値でも離れて出る（A, B, A）→ A は 1 回で、最初に出た順（A, B）を保つ', () => {
    const t = techWithEvidence('Apache', [
      ev('server', SERVER, '(Ubuntu)', 'a'),
      ev('x-powered-by', PHP, 'PHP/7.4.3', 'b'),
      ev('server', SERVER, 'Apache/2.4.41', 'c'),
    ]);
    const row = distroRow(generateMarkdownReport(reportOf([t])), 'Apache');
    expect(countValue(row, SERVER)).toBe(1);
    expect(countValue(row, PHP)).toBe(1);
    expect(row.indexOf(`\`${SERVER}\``)).toBeLessThan(row.indexOf(`\`${PHP}\``));
  });
});

describe('陰性: 違うものは残る', () => {
  it('ヘッダーが違えば、同じ値でも両方残る', () => {
    const t = techWithEvidence('Apache', [
      ev('server', SERVER, '(Ubuntu)', 'a'),
      ev('x-powered-by', SERVER, '(Ubuntu)', 'b'),
    ]);
    expect(countValue(distroRow(generateMarkdownReport(reportOf([t])), 'Apache'), SERVER)).toBe(2);
  });

  it('値が違えば（大文字・小文字だけの違いでも）両方残る', () => {
    const t = techWithEvidence('Apache', [
      ev('server', SERVER, '(Ubuntu)', 'a'),
      ev('server', SERVER_OTHER, '(ubuntu)', 'b'),
    ]);
    const row = distroRow(generateMarkdownReport(reportOf([t])), 'Apache');
    expect(countValue(row, SERVER)).toBe(1);
    expect(countValue(row, SERVER_OTHER)).toBe(1);
  });

  it('根拠が 1 件だけなら今までどおり 1 回', () => {
    const t = techWithEvidence('Apache', [ev('server', SERVER, '(Ubuntu)', 'a')]);
    expect(countValue(distroRow(generateMarkdownReport(reportOf([t])), 'Apache'), SERVER)).toBe(1);
  });

  it('まとめるのは技術の行ごと: 別の技術の行に同じ「ヘッダー: 値」があっても、それぞれの行に 1 回ずつ出る', () => {
    const apache = techWithEvidence('Apache', [
      ev('server', SERVER, '(Ubuntu)', 'a'),
      ev('x-powered-by', PHP, 'PHP/7.4.3', 'b'),
      ev('x-powered-by', PHP, 'PHP/7.4.3', 'c'),
    ]);
    const php = techWithEvidence('PHP', [
      ev('x-powered-by', PHP, 'ubuntu2', 'a'),
      ev('x-powered-by', PHP, 'PHP/7.4.3', 'b'),
      ev('server', SERVER, 'Apache/2.4.41', 'c'),
    ]);
    const md = generateMarkdownReport(reportOf([apache, php]));
    const a = distroRow(md, 'Apache');
    const p = distroRow(md, 'PHP');
    expect([countValue(a, SERVER), countValue(a, PHP)]).toEqual([1, 1]);
    expect([countValue(p, SERVER), countValue(p, PHP)]).toEqual([1, 1]);
  });
});

describe('陰性: evidence のデータ・ポップアップ・ダッシュボード・JSON は変えない', () => {
  const evidence = [
    ev('server', SERVER, '(Ubuntu)', '括弧内の OS 名から系統を判断しました'),
    ev('server', SERVER, 'Apache/2.4.41', '対応表からリリース候補を検索しました'),
  ];

  it('Markdown を作っても、レポートの distroInference.evidence は変わらない（件数・中身）', () => {
    const t = techWithEvidence('Apache', evidence.map((e) => ({ ...e })));
    const report = reportOf([t]);
    const before = structuredClone(report.technologies[0].distroInference!.evidence);
    generateMarkdownReport(report);
    expect(report.technologies[0].distroInference!.evidence).toEqual(before);
    expect(report.technologies[0].distroInference!.evidence).toHaveLength(2);
  });

  it('JSON エクスポートの evidence は 2 件のまま', () => {
    const parsed = JSON.parse(exportReportToJson(reportOf([techWithEvidence('Apache', evidence)]))) as InspectionReport;
    expect(parsed.technologies[0].distroInference!.evidence).toHaveLength(2);
  });

  it('ポップアップとダッシュボードは、根拠を判断トークンつきで 2 件とも出す（今までどおり）', () => {
    const t = techWithEvidence('Apache', evidence);
    for (const html of [renderTechModalHtml(t), renderFullTechnologiesHtml([t])]) {
      expect(html.split('判断トークン').length - 1).toBe(2);
    }
  });
});

describe('H6: 調査（executeInspection）の結果でも、根拠の欄に同じ「ヘッダー: 値」が並ばない', () => {
  function deps(headers: Record<string, string[]>): InspectionDependencies {
    const url = 'https://distro-dedup.example.test/';
    return {
      tab: { id: 51, url },
      fetchDomSignals: vi.fn().mockResolvedValue({
        url,
        title: 'distro',
        metaTags: [],
        scriptUrls: [],
        linkUrls: [],
        domMarkers: [],
        htmlSnippets: [],
        mixedContent: [],
        cookiesFromDocument: [],
        cssAssets: [],
      }),
      fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
      getCachedHeaders: vi.fn().mockResolvedValue({ url, headers, observed: true }),
      getInspectedCookies: vi.fn().mockResolvedValue([]),
      getAllFindingExceptions: vi.fn().mockResolvedValue([]),
      saveReport: vi.fn().mockResolvedValue(undefined),
      updateBadge: vi.fn(),
      hasWebRequestPermission: true,
    };
  }

  it('Server: Apache/… (Ubuntu) と X-Powered-By: PHP/…ubuntu… の応答（test-server の distro-ubuntu-apache-php と同じ形）', async () => {
    const report = await executeInspection(deps({ server: [SERVER], 'x-powered-by': [PHP] }));
    const md = generateMarkdownReport(report);
    const inferred = report.technologies.filter((t) => t.distroInference);
    // 前提: 推定が付き、少なくとも 1 つの技術で同じ「ヘッダー: 値」の根拠が 2 件以上ある（重複が起きる入力であること）
    expect(inferred.length).toBeGreaterThan(0);
    const hasDup = inferred.some((t) => {
      const keys = t.distroInference!.evidence.map((e) => `${e.header.toLowerCase()}\u0000${e.value}`);
      return new Set(keys).size < keys.length;
    });
    expect(hasDup).toBe(true);

    for (const t of inferred) {
      const row = distroRow(md, t.technology);
      const values = Array.from(new Set(t.distroInference!.evidence.map((e) => e.value)));
      for (const v of values) {
        expect(countValue(row, v), `${t.technology} の ${v}`).toBe(1);
      }
    }
  });
});
