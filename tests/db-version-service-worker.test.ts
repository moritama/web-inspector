/**
 * Web Technology & Security Inspector
 * service worker がレポートに入れる DB の版（指示書 §2 H4）
 *
 * - DB の版が取れないとき（dataVersion が空・'unknown'、かつ generatedAt も空）は、
 *   advisoryDatabaseVersion を空（未定義）にし、仮の版（年.月）で埋めない。表示の側で「不明」にする
 * - 8 桁の dataVersion は今までどおり YYYY-MM-DD にして入れる
 * - 同梱 DB のままの調査では、今までどおり日付の形（YYYY-MM-DD）が入る
 *
 * getAdvisoryDbMetadata（同梱 DB のメタデータ）だけを偽物に差し替える。照合は固定 DB（setupFiles）のまま。
 * 日付は直接書かない（固定 DB の dataVersion から組み立てる）。ホスト名は *.example.test。
 */
import { afterEach, describe, expect, it, vi } from 'vitest';
import type { InspectionReport } from '../src/shared/types';

const metaOverride = vi.hoisted(() => ({ value: null as null | { dataVersion?: string; generatedAt?: string } }));

vi.mock('../src/detection/advisory', async (importOriginal) => {
  const orig = await importOriginal<typeof import('../src/detection/advisory')>();
  return {
    ...orig,
    getAdvisoryDbMetadata: () => {
      const real = orig.getAdvisoryDbMetadata();
      return metaOverride.value ? { ...real, ...metaOverride.value } : real;
    },
  };
});

import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { exportReportToCsv } from '../src/export/csv';
import { generateMarkdownReport } from '../src/export/markdown';
import { FIXTURE_ADVISORY_DB } from './setup/advisory-db';

const PAGE_URL = 'https://db-version.example.test/';
const PLACEHOLDER_YM = '2026.10';
const RAW8 = String(FIXTURE_ADVISORY_DB.dataVersion);
const DASHED = `${RAW8.slice(0, 4)}-${RAW8.slice(4, 6)}-${RAW8.slice(6, 8)}`;

function deps(): InspectionDependencies {
  return {
    tab: { id: 31, url: PAGE_URL },
    fetchDomSignals: vi.fn().mockResolvedValue({
      url: PAGE_URL,
      title: 'DB version',
      metaTags: [{ name: 'generator', content: 'WordPress' }],
      scriptUrls: [],
      linkUrls: [],
      domMarkers: [],
      htmlSnippets: [],
      mixedContent: [],
      cookiesFromDocument: [],
      cssAssets: [],
    }),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi.fn().mockResolvedValue({ url: PAGE_URL, headers: { server: ['nginx'] }, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue([]),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: vi.fn(),
    hasWebRequestPermission: true,
  };
}

async function inspectWith(meta: { dataVersion?: string; generatedAt?: string } | null): Promise<InspectionReport> {
  metaOverride.value = meta;
  return executeInspection(deps());
}

afterEach(() => {
  metaOverride.value = null;
});

describe('H4: DB の版が取れないとき、レポートの advisoryDatabaseVersion は空（未定義）', () => {
  it.each([
    ['dataVersion も generatedAt も空', { dataVersion: '', generatedAt: '' }],
    ['dataVersion が getAdvisoryDbMetadata の既定値 unknown で、generatedAt が空', { dataVersion: 'unknown', generatedAt: '' }],
  ])('%s → advisoryDatabaseVersion が未定義（または空）で、仮の版が入らない', async (_label, meta) => {
    const report = await inspectWith(meta);
    expect(report.advisoryDatabaseVersion ? report.advisoryDatabaseVersion : undefined).toBeUndefined();
    expect(JSON.stringify(report)).not.toContain(`"advisoryDatabaseVersion":"${PLACEHOLDER_YM}"`);
  });

  it('そのレポートの CSV と Markdown では DB の版が「不明」', async () => {
    const report = await inspectWith({ dataVersion: '', generatedAt: '' });
    const csvRow = exportReportToCsv(report).split('\r\n').find((l) => l.startsWith('"脆弱性DBバージョン"'));
    expect(csvRow).toBe('"脆弱性DBバージョン","不明"');
    const mdRow = generateMarkdownReport(report).split('\n').find((l) => l.startsWith('| オフライン脆弱性DBバージョン |'));
    expect(mdRow).toBe('| オフライン脆弱性DBバージョン | 不明 |');
  });

  it('調査そのものは今までどおり行われる（技術の検出・保存）', async () => {
    const d = deps();
    metaOverride.value = { dataVersion: '', generatedAt: '' };
    const report = await executeInspection(d);
    expect(report.technologies.length).toBeGreaterThan(0);
    expect(d.saveReport).toHaveBeenCalledTimes(1);
  });
});

describe('陰性: DB の版が取れるときは今までどおり', () => {
  it('8 桁の dataVersion は YYYY-MM-DD にして入れる', async () => {
    const report = await inspectWith({ dataVersion: RAW8, generatedAt: '' });
    expect(report.advisoryDatabaseVersion).toBe(DASHED);
  });

  it('dataVersion が無くても generatedAt があれば、その日付（先頭 10 文字）を入れる', async () => {
    const report = await inspectWith({ dataVersion: '', generatedAt: `${DASHED}T00:00:00.000Z` });
    expect(report.advisoryDatabaseVersion).toBe(DASHED);
  });

  it('その他の dataVersion（generatedAt が空）はそのまま入れる', async () => {
    const report = await inspectWith({ dataVersion: 'custom-db-version', generatedAt: '' });
    expect(report.advisoryDatabaseVersion).toBe('custom-db-version');
  });

  it('同梱 DB のメタデータのままなら、日付の形（YYYY-MM-DD）が入る', async () => {
    const report = await inspectWith(null);
    expect(report.advisoryDatabaseVersion).toMatch(/^\d{4}-\d{2}-\d{2}$/);
  });
});
