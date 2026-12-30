// @vitest-environment happy-dom
/**
 * T02（今回の版）: 保存済みのスナップショット（tests/fixtures/snapshots/。人が取得した公開サイト）の検出結果が、
 * 版の取得を足しても変わらないこと（指示書 T02 の受け入れ）。
 *
 * 期待値（tests/fixtures/js-library-versions/snapshot-detections.json）は、T02 の実装の前のコードで、
 * このファイルと同じ手順（extractDomSignals → executeInspection。実行時の変数なし）で作ったもの。
 * 技術名・代表の版・すべての版（instances）を比べる。T03 で検出が増えるときは、T03 の設計で期待値と理由を直す。
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { executeInspection, InspectionDependencies } from '../src/background/service-worker';
import { extractDomSignals } from '../src/content/content-script';
import type { InspectedCookieInfo } from '../src/shared/types';

const SNAPSHOTS_DIR = path.resolve(__dirname, 'fixtures', 'snapshots');
const EXPECTED_FILE = path.resolve(__dirname, 'fixtures', 'js-library-versions', 'snapshot-detections.json');

interface Snapshot {
  url: string;
  finalUrl?: string;
  responseHeaders?: Record<string, string[]>;
  resourceTiming?: Array<{ name: string; initiatorType?: string }>;
  cookies?: InspectedCookieInfo[];
  html?: string;
}

interface DetectionSummary {
  technology: string;
  version: string | null;
  versions: string[];
}

const snapshotHosts = (): string[] =>
  fs
    .readdirSync(SNAPSHOTS_DIR)
    .filter((f) => f.endsWith('.json'))
    .map((f) => f.slice(0, -'.json'.length))
    .sort();

async function summarize(host: string): Promise<DetectionSummary[]> {
  const snap = JSON.parse(fs.readFileSync(path.join(SNAPSHOTS_DIR, `${host}.json`), 'utf-8')) as Snapshot;
  const htmlPath = path.join(SNAPSHOTS_DIR, `${host}.html`);
  const html = snap.html || (fs.existsSync(htmlPath) ? fs.readFileSync(htmlPath, 'utf-8') : '');
  const pageUrl = snap.finalUrl || snap.url;
  document.documentElement.innerHTML = html;
  const spy = vi
    .spyOn(performance, 'getEntriesByType')
    .mockImplementation((type: string) =>
      type === 'resource' ? ((snap.resourceTiming || []) as unknown as PerformanceEntry[]) : []
    );
  try {
    const signals = extractDomSignals(pageUrl);
    const deps: InspectionDependencies = {
      tab: { id: 1, url: pageUrl },
      fetchDomSignals: async () => signals,
      fetchRuntimeVersions: async () => ({ versions: {}, frameworkMarkers: [] }),
      getCachedHeaders: async () => ({ url: pageUrl, headers: snap.responseHeaders || {}, observed: true }),
      getInspectedCookies: async () => snap.cookies || [],
      getAllFindingExceptions: async () => [],
      saveReport: async () => {},
      hasWebRequestPermission: true,
    };
    const report = await executeInspection(deps);
    return report.technologies
      .map((t) => ({
        technology: t.technology,
        version: t.version ?? null,
        versions: Array.from(
          new Set((t.instances ?? []).map((i) => i.version).filter((v): v is string => typeof v === 'string'))
        ).sort(),
      }))
      .sort((a, b) => a.technology.localeCompare(b.technology));
  } finally {
    spy.mockRestore();
  }
}

describe('T02: 保存済みのスナップショットの検出結果が変わらないこと', () => {
  it('期待値のファイルが、今あるスナップショットのすべてを含むこと', () => {
    const expected = JSON.parse(fs.readFileSync(EXPECTED_FILE, 'utf-8')) as Record<string, DetectionSummary[]>;
    expect(Object.keys(expected).sort()).toEqual(snapshotHosts());
  });

  it.each(snapshotHosts())('%s: 技術名・版・すべての版が、T02 の前と同じ', async (host) => {
    const origConsoleError = console.error;
    console.error = (...args: unknown[]) => {
      if (String(args[0] ?? '').includes('CSS file loading is disabled')) return;
      origConsoleError(...args);
    };
    try {
      const expected = JSON.parse(fs.readFileSync(EXPECTED_FILE, 'utf-8')) as Record<string, DetectionSummary[]>;
      expect(await summarize(host)).toEqual(expected[host]);
    } finally {
      console.error = origConsoleError;
    }
  });
});
