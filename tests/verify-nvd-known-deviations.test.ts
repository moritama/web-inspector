/**
 * v1.8.6 T02（H14、§7.2 C42）: verify-nvd の弱点 — NVD のデータが無いとき、KNOWN_DEVIATIONS にある CVE を無条件で合格にしない
 *
 * scripts/verify-advisories-nvd.mjs の公開 API（設計メモ docs/dev/v1.8.6/design/T02.md「実装の方針」）:
 *   - KNOWN_DEVIATIONS（今のまま。項目を足さない）
 *   - verifyCuratedAdvisories(db, { getNvdEntry, deviations? }) → Promise<{ results, diffCount, skippedAuto }>
 *     getNvdEntry(cveId) は NVD のデータ（スナップショットの形）を返す。無ければ null を返すか例外を投げる
 *   - import しただけでは検証を実行しない（コマンドとして実行したときだけ main を動かす）
 * DB はテストの中で組み立てる。コマンドの実行（今の curated の全件が合格のまま）だけは、スクリプトが既定の DB を読む。
 */
import { describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as path from 'path';
import { pathToFileURL } from 'url';
import { REPO_ROOT } from './helpers/release-version';

const SCRIPT = path.join(REPO_ROOT, 'scripts', 'verify-advisories-nvd.mjs');

interface Result {
  cve: string;
  software: string;
  status: string;
}
interface Verified {
  results: Result[];
  diffCount: number;
  skippedAuto: number;
}
interface VerifyModule {
  KNOWN_DEVIATIONS: Record<string, { software: string; expectedDbRange: string; expectedNvdRange: string }>;
  verifyCuratedAdvisories: (
    db: unknown,
    options: { getNvdEntry: (cveId: string) => unknown; deviations?: Record<string, unknown> }
  ) => Promise<Verified>;
}

async function loadModule(): Promise<VerifyModule> {
  const mod = (await import(/* @vite-ignore */ SCRIPT)) as Partial<VerifyModule>;
  expect(typeof mod.verifyCuratedAdvisories, 'verifyCuratedAdvisories が export されていません').toBe('function');
  expect(mod.KNOWN_DEVIATIONS).toBeDefined();
  return mod as VerifyModule;
}

/** curated の項目 1 つだけの DB */
function oneEntryDb(software: string, entry: { cve: string; range: string; cvssScore: number; origin?: string }) {
  return { libraries: { [software]: { versions: [{ origin: 'curated', severity: 'high', ...entry }] } } };
}

const NODE_CVE = 'CVE-2023-39332';

describe('T02 H14: NVD のデータが無いときの KNOWN_DEVIATIONS', () => {
  it('KNOWN_DEVIATIONS に項目を足さないこと（今の 5 件のまま）', async () => {
    const { KNOWN_DEVIATIONS } = await loadModule();
    expect(Object.keys(KNOWN_DEVIATIONS).sort()).toEqual(['CVE-2019-8331', 'CVE-2021-3129', 'CVE-2022-25869', 'CVE-2023-39332', 'CVE-2024-4577']);
  });

  it('NVD のデータが無く、DB の範囲が expectedDbRange と違えば DIFF_DEVIATION_MISMATCH で、要確認差異に数えること（陰性: 無条件で合格にしない）', async () => {
    const { verifyCuratedAdvisories, KNOWN_DEVIATIONS } = await loadModule();
    const expected = KNOWN_DEVIATIONS[NODE_CVE];
    const db = oneEntryDb(expected.software, { cve: NODE_CVE, range: '>= 20.0.0, < 20.9.0', cvssScore: 7.5 });
    for (const getNvdEntry of [() => null, () => { throw new Error('NVDデータが見つかりません'); }]) {
      const r = await verifyCuratedAdvisories(db, { getNvdEntry });
      expect(r.results).toHaveLength(1);
      expect(r.results[0]).toMatchObject({ cve: NODE_CVE, status: 'DIFF_DEVIATION_MISMATCH' });
      expect(r.diffCount).toBe(1);
    }
  });

  it('NVD のデータが無くても、DB の範囲が expectedDbRange と同じなら KNOWN_DEVIATION で、差異に数えないこと（陽性）', async () => {
    const { verifyCuratedAdvisories, KNOWN_DEVIATIONS } = await loadModule();
    const expected = KNOWN_DEVIATIONS[NODE_CVE];
    const db = oneEntryDb(expected.software, { cve: NODE_CVE, range: expected.expectedDbRange, cvssScore: 7.5 });
    const r = await verifyCuratedAdvisories(db, { getNvdEntry: () => null });
    expect(r.results[0]).toMatchObject({ cve: NODE_CVE, status: 'KNOWN_DEVIATION' });
    expect(r.diffCount).toBe(0);
  });

  it('5 件のどの逸脱でも、NVD のデータが無く範囲が違えば失敗すること', async () => {
    const { verifyCuratedAdvisories, KNOWN_DEVIATIONS } = await loadModule();
    for (const [cve, dev] of Object.entries(KNOWN_DEVIATIONS)) {
      const db = oneEntryDb(dev.software, { cve, range: `${dev.expectedDbRange} || >= 99.0.0, < 99.0.1`, cvssScore: 5 });
      const r = await verifyCuratedAdvisories(db, { getNvdEntry: () => null });
      expect(r.results[0]?.status, cve).toBe('DIFF_DEVIATION_MISMATCH');
      expect(r.diffCount, cve).toBe(1);
    }
  });

  it('KNOWN_DEVIATIONS に無い CVE で NVD のデータが無ければ、今までどおり FETCH_ERROR で差異に数えること', async () => {
    const { verifyCuratedAdvisories } = await loadModule();
    const db = oneEntryDb('jquery', { cve: 'CVE-2000-0001', range: '< 1.0.0', cvssScore: 5 });
    const r = await verifyCuratedAdvisories(db, { getNvdEntry: () => null });
    expect(r.results[0]?.status).toBe('FETCH_ERROR');
    expect(r.diffCount).toBe(1);
  });

  it('NVD のデータがあり、範囲が期待どおり違うときは、今までどおり KNOWN_DEVIATION（陰性: ほかの判定を変えない）', async () => {
    const { verifyCuratedAdvisories, KNOWN_DEVIATIONS } = await loadModule();
    const expected = KNOWN_DEVIATIONS[NODE_CVE];
    const db = oneEntryDb(expected.software, { cve: NODE_CVE, range: expected.expectedDbRange, cvssScore: 7.5 });
    const nvd = {
      cveId: NODE_CVE,
      primaryScore: 7.5,
      cpes: [{ vulnerable: true, criteria: 'cpe:2.3:a:nodejs:node.js:*:*:*:*:-:*:*:*', versionStartIncluding: '20.0.0', versionEndExcluding: '20.8.0' }],
    };
    const r = await verifyCuratedAdvisories(db, { getNvdEntry: () => nvd });
    expect(r.results[0]).toMatchObject({ status: 'KNOWN_DEVIATION' });
    expect(r.diffCount).toBe(0);
  });

  it('NVD のデータと一致すれば MATCH、範囲が違い逸脱に無ければ DIFF_RANGE（今までどおり）', async () => {
    const { verifyCuratedAdvisories } = await loadModule();
    const nvd = { cveId: 'CVE-2000-0002', primaryScore: 6.1, cpes: [{ vulnerable: true, criteria: 'cpe:2.3:a:jquery:jquery:*:*:*:*:*:*:*:*', versionEndExcluding: '3.5.0' }] };
    const match = await verifyCuratedAdvisories(oneEntryDb('jquery', { cve: 'CVE-2000-0002', range: '< 3.5.0', cvssScore: 6.1 }), { getNvdEntry: () => nvd });
    expect(match.results[0]?.status).toBe('MATCH');
    expect(match.diffCount).toBe(0);
    const diff = await verifyCuratedAdvisories(oneEntryDb('jquery', { cve: 'CVE-2000-0002', range: '< 3.4.0', cvssScore: 6.1 }), { getNvdEntry: () => nvd });
    expect(diff.results[0]?.status).toBe('DIFF_RANGE');
    expect(diff.diffCount).toBe(1);
  });

  it('自動取得（origin: auto）の項目は照合しないこと（今までどおり）', async () => {
    const { verifyCuratedAdvisories } = await loadModule();
    const db = oneEntryDb('jquery', { cve: 'CVE-2000-0003', range: '< 1.0.0', cvssScore: 5, origin: 'auto' });
    const r = await verifyCuratedAdvisories(db, { getNvdEntry: () => null });
    expect(r.results).toEqual([]);
    expect(r.skippedAuto).toBe(1);
    expect(r.diffCount).toBe(0);
  });
});

describe('T02 H14・C42: npm run advisories:verify-nvd（今の curated の全件）', () => {
  it('終了コード 0 で、要確認差異は 0 件のまま', () => {
    const r = spawnSync(process.execPath, [fs.realpathSync(SCRIPT)], { cwd: REPO_ROOT, encoding: 'utf-8', env: { PATH: process.env.PATH ?? '' } });
    const out = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
    expect(r.status, out).toBe(0);
    expect(out).toMatch(/要確認差異:\s*0\s*件/);
    expect(out).not.toMatch(/DIFF_DEVIATION_MISMATCH|FETCH_ERROR/);
  });

  it('import しただけでは検証を実行しないこと（コマンドとして実行したときだけ動く）', () => {
    const code = `import(${JSON.stringify(pathToFileURL(fs.realpathSync(SCRIPT)).href)}).then((m) => { console.log('EXPORTS=' + Object.keys(m).sort().join(',')); });`;
    const r = spawnSync(process.execPath, ['--input-type=module', '-e', code], { cwd: REPO_ROOT, encoding: 'utf-8', env: { PATH: process.env.PATH ?? '' } });
    const out = `${r.stdout ?? ''}\n${r.stderr ?? ''}`;
    expect(r.status, out).toBe(0);
    expect(out).toMatch(/EXPORTS=.*verifyCuratedAdvisories/);
    expect(out).not.toMatch(/NVD 一次情報照合検証を開始/);
    expect(out).not.toMatch(/合計件数/);
  });
});
