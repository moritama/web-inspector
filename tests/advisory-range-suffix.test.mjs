/**
 * 範囲の版の末尾の正式版の印（catalog.json の rangeVersionSuffix）を除く処理のテスト
 * (tests/advisory-range-suffix.test.mjs)
 */
import { describe, expect, it } from 'vitest';
import { buildDatabase, stripRangeSuffix } from '../scripts/advisories/build-db.mjs';

const vuln = {
  id: 'GHSA-aaaa-bbbb-cccc',
  aliases: [],
  summary: 'sample',
  published: '2024-01-01T00:00:00Z',
  modified: '2024-01-02T00:00:00Z',
  withdrawn: null,
  severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N' }],
  databaseSeverity: 'MODERATE',
  references: [],
  affected: [{ ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '4.24.0-lts' }] }] }],
};

function build(suffix) {
  const product = { aliases: ['sample'], osv: [{ ecosystem: 'npm', name: 'sample' }], ...(suffix ? { rangeVersionSuffix: suffix } : {}) };
  const { db } = buildDatabase({
    catalog: { products: { sample: product } },
    curated: { products: {} },
    upstream: { osv: { 'npm:sample': { vulns: [vuln] } } },
    previousDb: null,
    asOf: '2024-01-03',
    generatedAt: '2024-01-03T00:00:00Z',
    distroMap: null,
  });
  return db.libraries.sample.versions[0];
}

describe('範囲の版の末尾の印（rangeVersionSuffix）', () => {
  it('句ごとに末尾の印だけを除く', () => {
    expect(stripRangeSuffix('>= 4.0.0, < 4.24.0-lts || = 4.25.1-lts', '-lts')).toBe('>= 4.0.0, < 4.24.0 || = 4.25.1');
  });

  it('指定が無ければ変えない。ほかのプレリリースの表記も変えない', () => {
    expect(stripRangeSuffix('< 4.24.0-lts')).toBe('< 4.24.0-lts');
    expect(stripRangeSuffix('< 5.0.0-rc.1, >= 4.0.0-lts.2', '-lts')).toBe('< 5.0.0-rc.1, >= 4.0.0-lts.2');
  });

  it('DB の生成では、指定した製品の範囲だけを変え、修正版の表示は元のまま残す', () => {
    const stripped = build('-lts');
    expect(stripped.range).toBe('< 4.24.0');
    expect(stripped.fixedVersion).toBe('4.24.0-lts');
    expect(build(undefined).range).toBe('< 4.24.0-lts');
  });
});
