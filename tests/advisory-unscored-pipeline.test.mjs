/**
 * v1.8.7 T01（H1・指示書 §3.2）: CVSS の値が無い記録を、点数を作らずに収録する（生成・検証・差分）
 *
 * 確かめること
 *   - 生成（build-db）: 点数が決まらず、OSV の database_specific.severity（スナップショットの databaseSeverity）が
 *     CRITICAL / HIGH / MODERATE / LOW のどれかなら、cvssScore: null・severity は critical / high / medium / low・
 *     scoreSource: "GHSA severity (no CVSS v3)" で収録する。重大度も無ければ今までどおり unscored で数えて収録しない
 *   - 点数の優先順は変えない（NVD → CVSS v3 のベクター → 重大度だけ）。CVSS v4 のベクターから点数を計算しない
 *   - MAL- で始まる記録（悪意のあるパッケージ）は収録せず、理由 malware で数える
 *   - OSV から取る全製品に効く（製品が 2 つ）
 *   - 並べ替え・curated との差・diff-db の比較が null で壊れない（NaN にならない）。同じ重大度では点数の無いものを後にする
 *   - 検証（validateDb）: cvssScore が null のときは重大度だけを見て、scoreSource が上の文であることを確かめる。数値のときの検査は変えない
 *   - 手元のスナップショット（data/advisories/）から作ると、点数のある記録は、点数の無い記録を足す前と 1 件も変わらない
 *
 * 外部への通信はしない（すべて合成のデータと、リポジトリにある取得済みのスナップショット）。
 * ID は架空（GHSA-t01* / CVE-2099-* / MAL-2099-*）。
 */

import fs from 'node:fs';
import { describe, expect, it } from 'vitest';
import { buildDatabase, loadUpstream } from '../scripts/advisories/build-db.mjs';
import { diffDatabases, renderMarkdown } from '../scripts/advisories/diff-db.mjs';
import { PATHS, readJson, toIsoDate } from '../scripts/advisories/lib/util.mjs';
import { validateDb } from '../scripts/validate-advisories.mjs';

/** §3.2 で決まった scoreSource の文（指示書が指定している文字列） */
const NO_SCORE_SOURCE = 'GHSA severity (no CVSS v3)';

// 日付は書かず、実行時の日付から作る（指示書 K3）
const GENERATED_AT = new Date().toISOString();
const AS_OF = GENERATED_AT.slice(0, 10);

// CVSS v3.1 のベクター（AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H は仕様書の式で 7.5）
const V3_VECTOR_75 = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H';
// CVSS v3.1 のベクター（C:N/I:N/A:N は ISS = 0 で Impact ≤ 0 のため、仕様書の式で 0.0）
const V3_VECTOR_ZERO = 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N';
const V4_VECTOR = 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N';

/** スナップショット（compactOsvVuln の形）の 1 件を作る */
function vuln(id, { aliases = [], severity = [], databaseSeverity = null, fixed = '2.0.0', summary } = {}) {
  return {
    id,
    aliases,
    summary: summary ?? `Fictional issue ${id}`,
    published: null,
    modified: null,
    withdrawn: null,
    severity,
    databaseSeverity,
    references: [],
    affected: [{ ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed }] }] }],
  };
}

const ALPHA_VULNS = [
  // 重大度 4 種類（点数なし）
  vuln('GHSA-t01c-0001-cccc', { databaseSeverity: 'CRITICAL' }),
  vuln('GHSA-t01c-0002-hhhh', { databaseSeverity: 'HIGH' }),
  vuln('GHSA-t01c-0003-mmmm', { databaseSeverity: 'MODERATE' }),
  vuln('GHSA-t01c-0004-llll', { databaseSeverity: 'LOW' }),
  // 重大度なし（点数もなし）
  vuln('GHSA-t01c-0005-nnnn', { databaseSeverity: null }),
  // MAL-（重大度と CVSS v3 があっても収録しない）
  vuln('MAL-2099-0001', {
    aliases: ['GHSA-t01c-0006-xxxx'],
    severity: [{ type: 'CVSS_V3', score: V3_VECTOR_75 }],
    databaseSeverity: 'CRITICAL',
    summary: 'Malicious code in alpha-lib (npm)',
  }),
  // 点数あり（CVSS v3 のベクター。重大度は点数から決まり、databaseSeverity には従わない）
  vuln('GHSA-t01c-0007-ssss', { severity: [{ type: 'CVSS_V3', score: V3_VECTOR_75 }], databaseSeverity: 'LOW' }),
  // CVSS v4 のベクターだけ（v4 から点数を計算しない）
  vuln('GHSA-t01c-0008-vvvv', { severity: [{ type: 'CVSS_V4', score: V4_VECTOR }], databaseSeverity: 'HIGH' }),
  // 4 種類以外の重大度（重大度が無いのと同じ扱い）
  vuln('GHSA-t01c-0009-uuuu', { databaseSeverity: 'UNKNOWN' }),
  // NVD の点数がある（NVD が最優先）
  vuln('GHSA-t01c-0010-dddd', { aliases: ['CVE-2099-71010'], databaseSeverity: 'LOW' }),
];

const BETA_VULNS = [
  vuln('GHSA-t01d-0001-hhhh', { databaseSeverity: 'HIGH' }),
  // 実物の MAL- の記録と同じ形（重大度も点数も無い）でも、unscored ではなく malware で数える
  vuln('MAL-2099-0002', { aliases: ['GHSA-t01d-0002-xxxx'], databaseSeverity: null, summary: 'Malicious code in beta-lib (npm)' }),
];

const NVD_SCORE_9_1 = { score: 9.1, vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N', source: 'nvd@nist.gov (Primary)' };

function makeInputs() {
  return {
    catalog: {
      schemaVersion: 1,
      defaults: { nvd: { publishedSince: '2018-01-01', minCvss: 7.0, includeKevAlways: true } },
      products: {
        alpha: { aliases: ['alpha-lib'], osv: [{ ecosystem: 'npm', name: 'alpha-lib' }] },
        beta: { aliases: ['beta-lib'], osv: [{ ecosystem: 'npm', name: 'beta-lib' }] },
      },
    },
    curated: { schemaVersion: 1, products: {}, excludes: [] },
    upstream: {
      manifest: { schemaVersion: 1, fetchedAt: GENERATED_AT, sources: {} },
      osv: {
        'npm:alpha-lib': { package: { ecosystem: 'npm', name: 'alpha-lib' }, fetchedAt: GENERATED_AT, vulns: structuredClone(ALPHA_VULNS) },
        'npm:beta-lib': { package: { ecosystem: 'npm', name: 'beta-lib' }, fetchedAt: GENERATED_AT, vulns: structuredClone(BETA_VULNS) },
      },
      nvd: {},
      eol: {},
      kev: null,
      nvdScores: { 'CVE-2099-71010': { fetchedAt: GENERATED_AT, cvss: NVD_SCORE_9_1 } },
    },
  };
}

function build(mutate) {
  const inputs = makeInputs();
  if (mutate) mutate(inputs);
  return buildDatabase({ ...inputs, previousDb: null, asOf: AS_OF, generatedAt: GENERATED_AT });
}

const find = (db, product, id) => db.libraries[product].versions.find((v) => v.cve === id);
const allVersions = (db) => Object.values(db.libraries).flatMap((l) => l.versions);

describe('T01 §3.2 生成: 7 通り（重大度 4 種類・重大度なし・MAL-・点数あり）', () => {
  it.each([
    ['CRITICAL', 'GHSA-t01c-0001-cccc', 'critical'],
    ['HIGH', 'GHSA-t01c-0002-hhhh', 'high'],
    ['MODERATE', 'GHSA-t01c-0003-mmmm', 'medium'],
    ['LOW', 'GHSA-t01c-0004-llll', 'low'],
  ])('陽性: 点数が無く重大度 %s の記録は、cvssScore: null・severity と scoreSource が §3.2 のとおりで収録されること', (_sev, id, expected) => {
    const { db } = build();
    const v = find(db, 'alpha', id);
    expect(v, `${id} が収録されていること`).toBeDefined();
    expect(v.cvssScore).toBeNull();
    expect(v.severity).toBe(expected);
    expect(v.scoreSource).toBe(NO_SCORE_SOURCE);
    // 点数を作らない: ベクターも付けない
    expect(v.cvssVector ?? null).toBeNull();
    // 点数以外の項目は、点数のある記録と同じように揃っている
    expect(v).toMatchObject({ origin: 'auto', range: '< 2.0.0', fixedVersion: '2.0.0', fixStatus: 'fixed', sources: ['osv'] });
    expect(v.advisoryUrl).toBe(`https://github.com/advisories/${id}`);
  });

  it('陰性: 点数も重大度も無い記録は収録せず、unscored で数えること', () => {
    const { db, report } = build();
    expect(find(db, 'alpha', 'GHSA-t01c-0005-nnnn')).toBeUndefined();
    expect(report.products.alpha.skipped.unscored).toBe(2); // 0005（重大度なし）と 0009（4 種類以外）
  });

  it('陰性: 重大度が 4 種類のどれでもない（UNKNOWN）記録は、重大度が無いのと同じく収録しないこと', () => {
    const { db } = build();
    expect(find(db, 'alpha', 'GHSA-t01c-0009-uuuu')).toBeUndefined();
  });

  it('陰性: MAL- で始まる記録は、重大度や CVSS v3 があっても、別名（GHSA）の ID でも収録せず、malware で数えること', () => {
    const { db, report } = build();
    for (const id of ['MAL-2099-0001', 'GHSA-t01c-0006-xxxx', 'MAL-2099-0002', 'GHSA-t01d-0002-xxxx']) {
      for (const product of ['alpha', 'beta']) {
        expect(find(db, product, id), `${product} に ${id} が無いこと`).toBeUndefined();
      }
    }
    expect(allVersions(db).some((v) => /Malicious code/.test(v.title))).toBe(false);
    expect(report.products.alpha.skipped.malware).toBe(1);
    expect(report.products.beta.skipped.malware).toBe(1);
    // 実物と同じ形（重大度も点数も無い MAL-）は unscored に数えない
    expect(report.products.beta.skipped.unscored ?? 0).toBe(0);
    expect(report.skippedSummary.malware).toBe(2);
  });

  it('陽性（変わらない）: CVSS v3 のベクターがある記録は、今までどおり点数で収録し、重大度は点数から決まること（databaseSeverity に従わない）', () => {
    const { db } = build();
    const v = find(db, 'alpha', 'GHSA-t01c-0007-ssss');
    expect(v).toMatchObject({ cvssScore: 7.5, severity: 'high', scoreSource: 'GHSA (CVSS v3.1 vector)', cvssVector: V3_VECTOR_75 });
  });
});

describe('T01 §3.2 生成: 点数の優先順は変えない', () => {
  it('NVD の点数があれば、重大度（LOW）より NVD の点数を使うこと', () => {
    const { db } = build();
    const v = find(db, 'alpha', 'CVE-2099-71010');
    expect(v).toMatchObject({ cvssScore: 9.1, severity: 'critical', scoreSource: 'nvd@nist.gov (Primary)' });
  });

  it('CVSS v4 のベクターだけの記録は、v4 から点数を計算せず、重大度だけで収録すること', () => {
    const { db } = build();
    const v = find(db, 'alpha', 'GHSA-t01c-0008-vvvv');
    expect(v).toMatchObject({ cvssScore: null, severity: 'high', scoreSource: NO_SCORE_SOURCE });
  });

  it('OSV から取る全製品に効くこと（2 つ目の製品でも、点数の無い記録が収録される）', () => {
    const { db } = build();
    expect(find(db, 'beta', 'GHSA-t01d-0001-hhhh')).toMatchObject({ cvssScore: null, severity: 'high', scoreSource: NO_SCORE_SOURCE });
    // coverage の件数は収録した記録の数と一致する（点数の無い記録も数える）
    for (const [key, lib] of Object.entries(db.libraries)) {
      expect(db.coverage.byProduct[key].count, key).toBe(lib.versions.length);
    }
    expect(db.coverage.totalAdvisories).toBe(allVersions(db).length);
  });
});

describe('T01 §3.2 生成: 並べ替え・決定性・NaN にならない', () => {
  const RANK = { critical: 0, high: 1, medium: 2, low: 3 };

  it('重大度の順に並び、同じ重大度では点数のある記録が先、点数の無い記録が後になること（候補が複数）', () => {
    const { db } = build();
    const vers = db.libraries.alpha.versions;
    for (let i = 1; i < vers.length; i++) {
      const a = vers[i - 1];
      const b = vers[i];
      expect(RANK[a.severity] <= RANK[b.severity], `${a.cve} (${a.severity}) → ${b.cve} (${b.severity})`).toBe(true);
      if (a.severity === b.severity && a.cvssScore === null) {
        expect(b.cvssScore, `${a.cve}（点数なし）の後に点数のある ${b.cve} が来ないこと`).toBeNull();
      }
    }
    // critical: NVD 9.1 → 点数なし、high: 7.5 → 点数なし 2 件
    const ids = vers.map((v) => v.cve);
    expect(ids.indexOf('CVE-2099-71010')).toBeLessThan(ids.indexOf('GHSA-t01c-0001-cccc'));
    expect(ids.indexOf('GHSA-t01c-0007-ssss')).toBeLessThan(ids.indexOf('GHSA-t01c-0002-hhhh'));
    expect(ids.indexOf('GHSA-t01c-0007-ssss')).toBeLessThan(ids.indexOf('GHSA-t01c-0008-vvvv'));
  });

  // 境界: 有効な CVSS 0.0（C:N/I:N/A:N は仕様書の式で Impact ≤ 0 のため 0、重大度は low）は「点数あり」。
  // null を 0 として引き算すると ID の降順の比較に落ち、点数の無い GHSA-t01c-0004-llll が先になってしまう。
  // 0 点の記録の ID は辞書順で小さくしている
  it('境界: 同じ重大度（low）で、点数 0 の記録が点数の無い記録より先になること', () => {
    const { db } = build((inputs) => {
      inputs.upstream.osv['npm:alpha-lib'].vulns.push(
        vuln('GHSA-t01c-0000-zzzz', { severity: [{ type: 'CVSS_V3', score: V3_VECTOR_ZERO }], databaseSeverity: 'LOW' })
      );
    });
    const zero = find(db, 'alpha', 'GHSA-t01c-0000-zzzz');
    expect(zero, '点数 0 の記録が収録されていること').toMatchObject({ cvssScore: 0, severity: 'low' });
    const ids = db.libraries.alpha.versions.map((v) => v.cve);
    expect(ids.indexOf('GHSA-t01c-0000-zzzz')).toBeLessThan(ids.indexOf('GHSA-t01c-0004-llll'));
  });

  it('同じ入力から同じ出力になり、cvssScore は null か有限の数だけ（NaN・undefined にならない）であること', () => {
    const first = build();
    const second = build();
    expect(JSON.stringify(first.db)).toBe(JSON.stringify(second.db));
    for (const v of allVersions(first.db)) {
      expect(v.cvssScore === null || Number.isFinite(v.cvssScore), `${v.cve}: ${v.cvssScore}`).toBe(true);
      expect(Object.prototype.hasOwnProperty.call(v, 'cvssScore'), `${v.cve}: cvssScore の項目がある`).toBe(true);
    }
    expect(JSON.stringify(first.report)).not.toMatch(/NaN/);
  });

  it('curated に同じ ID があるときは curated を使い、上流の点数が null でも差（drift）を記録して壊れないこと', () => {
    const { db, report } = build((inputs) => {
      inputs.curated.products.alpha = {
        advisories: [
          {
            cve: 'GHSA-t01c-0002-hhhh',
            range: '< 2.0.0',
            cvssScore: 8.1,
            title: 'Curated fictional issue',
            fixedVersion: '2.0.0',
            advisoryUrl: 'https://github.com/advisories/GHSA-t01c-0002-hhhh',
            verifiedAt: AS_OF,
            scoreSource: 'nvd@nist.gov (Primary)',
          },
        ],
      };
    });
    const v = find(db, 'alpha', 'GHSA-t01c-0002-hhhh');
    expect(v).toMatchObject({ origin: 'curated', cvssScore: 8.1, severity: 'high' });
    const drift = report.drift.find((d) => d.id === 'GHSA-t01c-0002-hhhh');
    expect(drift).toBeDefined();
    expect(drift.upstream.cvssScore).toBeNull();
  });
});

describe('T01 §3.2 検証（validate-advisories の validateDb）', () => {
  /** validateDb の最低件数（5 製品・10 件）を満たすよう、点数のある記録だけの製品を足す */
  function validatableDb() {
    const { db } = build();
    const libraries = { ...db.libraries };
    for (let p = 0; p < 4; p++) {
      libraries[`pad${p}`] = {
        aliases: [`pad-lib-${p}`],
        versions: [0, 1, 2].map((i) => ({
          range: '< 2.0.0',
          cve: `CVE-2099-7${p}${i}00`,
          cvssScore: 7.5,
          severity: 'high',
          title: 'Fictional padding issue',
          fixedVersion: '2.0.0',
          fixStatus: 'fixed',
          advisoryUrl: `https://nvd.nist.gov/vuln/detail/CVE-2099-7${p}${i}00`,
          verifiedAt: AS_OF,
          scoreSource: 'nvd@nist.gov (Primary)',
          origin: 'auto',
          sources: ['osv'],
        })),
        eol: [],
      };
    }
    return { ...db, integrity: undefined, libraries };
  }
  const nullRecord = (db) => {
    const r = db.libraries.alpha.versions.find((v) => v.cve === 'GHSA-t01c-0002-hhhh');
    expect(r, '点数の無い記録（GHSA-t01c-0002-hhhh）が生成されていること').toBeDefined();
    return r;
  };

  it('陽性: 点数の無い記録（cvssScore: null・重大度あり・決まった scoreSource）を含む DB を通すこと', () => {
    const db = validatableDb();
    expect(nullRecord(db)).toBeDefined();
    expect(() => validateDb(db)).not.toThrow();
  });

  it('陰性: cvssScore が null で、scoreSource が決まった文でない記録は拒否すること', () => {
    const db = structuredClone(validatableDb());
    nullRecord(db).scoreSource = 'GHSA (CVSS v3.1 vector)';
    expect(() => validateDb(db)).toThrow();
  });

  it('陰性: cvssScore が null で、重大度が 4 種類のどれでもない記録は拒否すること', () => {
    const db = structuredClone(validatableDb());
    nullRecord(db).severity = 'moderate';
    expect(() => validateDb(db)).toThrow();
  });

  it.each([
    ['項目が無い（undefined）', undefined],
    ['null', null],
    ['空文字', ''],
  ])('陰性: cvssScore が null で、重大度が %s の記録は拒否すること', (_name, value) => {
    const db = structuredClone(validatableDb());
    const r = nullRecord(db);
    if (value === undefined) delete r.severity;
    else r.severity = value;
    expect(() => validateDb(db)).toThrow();
  });

  it('陰性: cvssScore の項目が無い（undefined の）記録は、今までどおり拒否すること', () => {
    const db = structuredClone(validatableDb());
    delete nullRecord(db).cvssScore;
    expect(() => validateDb(db)).toThrow();
  });

  it('陰性（変わらない）: 点数のある記録で、重大度が点数と合わなければ拒否すること', () => {
    const db = structuredClone(validatableDb());
    const scored = db.libraries.alpha.versions.find((v) => v.cve === 'GHSA-t01c-0007-ssss');
    scored.severity = 'low';
    expect(() => validateDb(db)).toThrow(/重大度がスコアと不一致/);
  });
});

describe('T01 §3.2 差分（diff-db）', () => {
  it('点数の無い記録の追加は minor で、差分の Markdown に NaN が出ないこと', () => {
    const { db } = build();
    const base = structuredClone(db);
    for (const lib of Object.values(base.libraries)) lib.versions = lib.versions.filter((v) => v.cvssScore !== null);
    const d = diffDatabases(base, db);
    expect(d.classification).toBe('minor');
    expect(d.added.map((a) => a.cve)).toEqual(expect.arrayContaining(['GHSA-t01c-0001-cccc', 'GHSA-t01d-0001-hhhh']));
    expect(renderMarkdown(d)).not.toMatch(/NaN/);
  });

  it('点数の無い記録が前後で同じなら、変更なし（none）であること', () => {
    const { db } = build();
    const d = diffDatabases(db, structuredClone(db));
    expect(d.classification).toBe('none');
    expect(d.changed).toHaveLength(0);
  });
});

describe('T01 受け入れ: 手元のスナップショットから作ると、点数のある記録は変わらない（増えた記録以外の差が 0）', () => {
  // リポジトリにある取得済みのデータ（data/advisories/）だけを読む。ネットワークには出ない。件数は比べない
  function buildFromSnapshots(stripSeverity) {
    const upstream = loadUpstream(PATHS.upstreamDir);
    if (stripSeverity) {
      for (const snap of Object.values(upstream.osv)) {
        for (const v of snap.vulns) v.databaseSeverity = null;
      }
    }
    const fetchedAt = upstream.manifest?.fetchedAt;
    const asOf = toIsoDate(fetchedAt);
    return buildDatabase({
      catalog: readJson(PATHS.catalog),
      curated: readJson(PATHS.curated),
      upstream,
      previousDb: null,
      asOf,
      generatedAt: fetchedAt,
      distroMap: fs.existsSync(PATHS.distroMap) ? readJson(PATHS.distroMap) : null,
    }).db;
  }

  it('重大度を消して作った DB（＝点数の無い記録を足す前）と比べ、点数のある記録が順番も中身も同じで、増えたのは §3.2 の形の記録だけであること', () => {
    const withUnscored = buildFromSnapshots(false);
    const before = buildFromSnapshots(true);
    expect(Object.keys(withUnscored.libraries)).toEqual(Object.keys(before.libraries));
    for (const [key, lib] of Object.entries(withUnscored.libraries)) {
      const prev = before.libraries[key];
      expect(prev.versions.every((v) => typeof v.cvssScore === 'number'), `${key}: 重大度を消すと点数の無い記録は入らない`).toBe(true);
      expect(lib.versions.filter((v) => v.cvssScore !== null), `${key}: 点数のある記録が変わらない`).toEqual(prev.versions);
      expect(lib.eol, `${key}: EOL が変わらない`).toEqual(prev.eol);
      for (const v of lib.versions.filter((x) => x.cvssScore === null)) {
        expect(v.scoreSource, `${key} ${v.cve}`).toBe(NO_SCORE_SOURCE);
        expect(['critical', 'high', 'medium', 'low'], `${key} ${v.cve}`).toContain(v.severity);
        expect(v.cve.startsWith('MAL-'), `${key} ${v.cve}`).toBe(false);
      }
    }
  });
});
