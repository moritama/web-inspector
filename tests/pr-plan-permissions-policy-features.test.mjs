/**
 * T04（H9・§5.1）: DB 更新の PR の本文に「機能名の一覧の照合」の節を出す
 *
 * - scripts/advisories/pr-plan.mjs が build-report.json の permissionsPolicyFeaturesDrift
 *   （scripts/advisories/check-permissions-policy-features.mjs が書く）を読み、
 *   「対応表のずれ」の節（renderDistroMapDriftSection）と同じ形で節を作る。
 * - 4 通り: ずれなし（none）・ずれあり（drift。追加・削除・区分の移動の件数と名前）・未確認（unchecked。取得の失敗）・記録なし（キーが無い）。
 * - 記録なしの扱い（設計で決めた。docs/dev/v1.8.4/design/T04.md）:
 *   planPullRequest に permissionsPolicyFeaturesDrift を渡さない（undefined）→ 節を作らない（今までの呼び出しと同じ本文）。
 *   null（build-report.json は渡されたがキーが無い・読めない）→ 節を作り「記録なし」と出す。
 * - どの状態でも PR は作る（PR の作成・ラベル・自動マージ・ジョブの成否を変えない）。
 * - ネットワークに出ない（照合の結果は合成の build-report.json から読むだけ）。
 * - 合成の機能名は「zz-」で始める（実在しない名前）。日付は 2090 年代の合成。
 */

import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { planPullRequest, renderPrBody } from '../scripts/advisories/pr-plan.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const HEADING = '機能名の一覧の照合';
const SOURCE_URL = 'https://raw.githubusercontent.com/w3c/webappsec-permissions-policy/main/features.md';

const tempDirs = [];
/** 一時ディレクトリ（リポジトリの外。macOS の /tmp は /private/tmp へのリンクなので実パスに解決する） */
const mkTemp = (prefix) => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
};

// テスト中に fetch が呼ばれたら失敗させる（ネットワークに出ないこと）
const fetchSpy = vi.fn(() => {
  throw new Error('テストからネットワークに出ようとしました');
});
beforeEach(() => {
  fetchSpy.mockClear();
  vi.stubGlobal('fetch', fetchSpy);
});
afterEach(() => {
  vi.unstubAllGlobals();
  expect(fetchSpy).not.toHaveBeenCalled();
  while (tempDirs.length > 0) fs.rmSync(tempDirs.pop(), { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// 合成の照合結果（形は check-permissions-policy-features.mjs の checkPermissionsPolicyFeatures の戻り値）
// ---------------------------------------------------------------------------

const base = {
  checkedAt: '2090-03-04T05:06:07.000Z',
  sourceUrl: SOURCE_URL,
  localCheckedAt: '2090-01-02',
};

const NONE = {
  ...base,
  status: 'none',
  counts: { added: 0, removed: 0, moved: 0 },
  added: [],
  removed: [],
  moved: [],
};

const DRIFT_SINGLE = {
  ...base,
  status: 'drift',
  counts: { added: 1, removed: 1, moved: 1 },
  added: [{ name: 'zz-added-one', category: 'proposed' }],
  removed: [{ name: 'zz-removed-one', category: 'experimental' }],
  moved: [{ name: 'zz-moved-one', from: 'proposed', to: 'retired' }],
};

const DRIFT_MULTI = {
  ...base,
  status: 'drift',
  counts: { added: 2, removed: 3, moved: 0 },
  added: [
    { name: 'zz-added-alpha', category: 'standardized' },
    { name: 'zz-added-beta', category: 'experimental' },
  ],
  removed: [
    { name: 'zz-removed-alpha', category: 'proposed' },
    { name: 'zz-removed-beta', category: 'proposed' },
    { name: 'zz-removed-gamma', category: 'retired' },
  ],
  moved: [],
};

const DRIFT_ADDED_ONLY = {
  ...base,
  status: 'drift',
  counts: { added: 1, removed: 0, moved: 0 },
  added: [{ name: 'zz-added-solo', category: 'proposed' }],
  removed: [],
  moved: [],
};

const UNCHECKED = {
  ...base,
  status: 'unchecked',
  counts: { added: 0, removed: 0, moved: 0 },
  added: [],
  removed: [],
  moved: [],
  error: 'features.md の取得に失敗しました: HTTP 503: Service Unavailable',
};

const DISTRO_NONE = {
  checkedAt: base.checkedAt,
  status: 'none',
  counts: { drift: 0, none: 1, unchecked: 0 },
  items: [
    { family: 'debian', release: 'debian:12', codename: 'bookworm', product: 'apache', sourcePackage: 'apache2', status: 'none', mapUpstreamVersions: ['2.4.57'], publishedVersions: ['2.4.57-3~deb12u1'], unlistedUpstreamVersions: [], sourceUrl: 'https://sources.debian.org/api/src/apache2/' },
  ],
};

const basePlan = {
  classification: 'minor',
  version: '0.0.0.1',
  testsPassed: true,
  autoMerge: true,
  hasAppToken: true,
  diffMarkdown: '## 脆弱性DB 自動更新\n',
};

/**
 * 本文から「機能名の一覧の照合」の節を取り出す（見出しの行から、次の見出しの行の手前まで）。
 * 節が無ければ null。
 */
function sectionOf(body) {
  const lines = String(body).split('\n');
  const start = lines.findIndex((l) => /^#{1,6}\s/.test(l) && l.includes(HEADING));
  if (start < 0) return null;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    if (/^#{1,6}\s/.test(lines[i])) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join('\n');
}

/** 節の本文（見出しの行を除く） */
function sectionBodyOf(body) {
  const s = sectionOf(body);
  return s === null ? null : s.split('\n').slice(1).join('\n');
}

// ---------------------------------------------------------------------------
// 4 通りの節
// ---------------------------------------------------------------------------

describe('T04: pr-plan — 「機能名の一覧の照合」の節（ずれなし）', () => {
  it('ずれが無ければ、見出し付きの節を作り「なし」と書くこと（陽性）', () => {
    const plan = planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: NONE });
    expect(plan.body).toContain('## 脆弱性DB 自動更新');
    const section = sectionBodyOf(plan.body);
    expect(section, '本文に「機能名の一覧の照合」の見出しがありません').not.toBeNull();
    expect(section).toContain('なし');
  });

  it('ずれが無ければ、「ずれ」「未確認」「記録なし」と書かず、機能名の一覧も載せないこと（陰性）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: NONE }).body);
    expect(section).not.toBeNull();
    expect(section).not.toContain('ずれ');
    expect(section).not.toContain('未確認');
    expect(section).not.toContain('記録なし');
    expect(section).not.toMatch(/zz-/);
  });
});

describe('T04: pr-plan — 「機能名の一覧の照合」の節（ずれあり）', () => {
  it('追加・削除・区分の移動が 1 件ずつなら、「ずれ」と件数と名前を載せること（陽性）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: DRIFT_SINGLE }).body);
    expect(section).not.toBeNull();
    expect(section).toContain('ずれ');
    expect(section).toContain('追加 1 件');
    expect(section).toContain('削除 1 件');
    expect(section).toContain('区分の移動 1 件');
    expect(section).toContain('zz-added-one');
    expect(section).toContain('zz-removed-one');
    expect(section).toContain('zz-moved-one');
  });

  it('区分の移動は、移動の前と後の区分を同じ行に載せること', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: DRIFT_SINGLE }).body);
    const line = section.split('\n').find((l) => l.includes('zz-moved-one'));
    expect(line).toBeDefined();
    expect(line).toContain('proposed');
    expect(line).toContain('retired');
  });

  it('追加と削除の名前は、その名前の区分と同じ行に載せること', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: DRIFT_SINGLE }).body);
    const addedLine = section.split('\n').find((l) => l.includes('zz-added-one'));
    const removedLine = section.split('\n').find((l) => l.includes('zz-removed-one'));
    expect(addedLine).toContain('proposed');
    expect(removedLine).toContain('experimental');
  });

  it('複数の機能が追加・削除されたとき、件数が実際の数で、すべての名前を載せること（候補が複数）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: DRIFT_MULTI }).body);
    expect(section).not.toBeNull();
    expect(section).toContain('ずれ');
    expect(section).toContain('追加 2 件');
    expect(section).toContain('削除 3 件');
    for (const name of ['zz-added-alpha', 'zz-added-beta', 'zz-removed-alpha', 'zz-removed-beta', 'zz-removed-gamma']) {
      expect(section).toContain(name);
    }
    // 同じ名前を二重に載せない
    expect(section.split('zz-removed-beta').length - 1).toBe(1);
  });

  it('0 件の種類（区分の移動が 0 件など）は、件数の行に「1 件以上」のように見せないこと（陰性）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: DRIFT_ADDED_ONLY }).body);
    expect(section).toContain('追加 1 件');
    expect(section).not.toMatch(/削除 [1-9]\d* 件/);
    expect(section).not.toMatch(/区分の移動 [1-9]\d* 件/);
    expect(section).toContain('zz-added-solo');
  });

  it('ずれがあっても「なし」「未確認」と書かないこと（陰性）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: DRIFT_MULTI }).body);
    expect(section).not.toContain('なし');
    expect(section).not.toContain('未確認');
  });
});

describe('T04: pr-plan — 「機能名の一覧の照合」の節（未確認）', () => {
  it('取得に失敗していれば、節を作り「未確認」と書き、理由を載せること（陽性）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: UNCHECKED }).body);
    expect(section).not.toBeNull();
    expect(section).toContain('未確認');
    expect(section).toContain('HTTP 503');
  });

  it('未確認のとき「なし」「ずれ」と断定しないこと（陰性）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: UNCHECKED }).body);
    expect(section).not.toContain('なし');
    expect(section).not.toContain('ずれ');
  });

  it('status が none・drift・unchecked のどれでもないときは「未確認」として扱い、「なし」と書かないこと', () => {
    for (const drift of [{ ...NONE, status: 'zz-unknown' }, { ...NONE, status: undefined }, { counts: {} }]) {
      const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: drift }).body);
      expect(section, JSON.stringify(drift)).not.toBeNull();
      expect(section).toContain('未確認');
      expect(section).not.toMatch(/(?<!記録)なし/);
    }
  });

  it('理由（error）にある Markdown・HTML の記号と改行を、そのまま本文に入れないこと', () => {
    const tricky = { ...UNCHECKED, error: 'HTTP 503 <script>alert(1)</script>\n### 偽の見出し `code`' };
    const plan = planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: tricky });
    expect(plan.body).not.toContain('<script>');
    expect(plan.body).not.toContain('\n### 偽の見出し');
    expect(sectionBodyOf(plan.body)).toContain('未確認');
  });
});

describe('T04: pr-plan — 「機能名の一覧の照合」の節（記録なし）', () => {
  it('null を渡したとき（build-report.json にキーが無い）は、節を作り「記録なし」と書くこと（陽性）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: null }).body);
    expect(section).not.toBeNull();
    expect(section).toContain('記録なし');
  });

  it('記録なしのとき、「ずれ」「未確認」と書かず、照合の結果が「なし」だったようにも見せないこと（陰性）', () => {
    const section = sectionBodyOf(planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: null }).body);
    expect(section).not.toContain('ずれ');
    expect(section).not.toContain('未確認');
    expect(section).not.toMatch(/(?<!記録)なし/);
  });

  it('permissionsPolicyFeaturesDrift を渡さなければ、本文は今までどおり（節を作らない）こと（陰性・互換）', () => {
    const plan = planPullRequest({ ...basePlan });
    expect(sectionOf(plan.body)).toBeNull();
    expect(plan.body).toBe(renderPrBody(basePlan.diffMarkdown, { testsPassed: true, failedTests: [] }));
  });
});

// ---------------------------------------------------------------------------
// PR の計画・ほかの節との関係
// ---------------------------------------------------------------------------

describe('T04: pr-plan — 機能名の照合は PR を止めない', () => {
  it('どの状態でも、PR の作成・ラベル・自動マージ・ジョブの成否は、節が無いときと同じであること', () => {
    const without = planPullRequest({ ...basePlan });
    for (const drift of [NONE, DRIFT_SINGLE, DRIFT_MULTI, UNCHECKED, null]) {
      const plan = planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: drift });
      expect(plan.shouldCreatePr).toBe(true);
      expect(plan.labels).toEqual(without.labels);
      expect(plan.removeLabels).toEqual(without.removeLabels);
      expect(plan.shouldAutoMerge).toBe(without.shouldAutoMerge);
      expect(plan.shouldFailJob).toBe(false);
    }
  });

  it('「対応表のずれ」の節と一緒に渡したとき、両方の節を載せ、互いの中身を混ぜないこと（陽性）', () => {
    const plan = planPullRequest({ ...basePlan, distroMapDrift: DISTRO_NONE, permissionsPolicyFeaturesDrift: DRIFT_SINGLE });
    expect(plan.body).toContain('対応表のずれ');
    const section = sectionBodyOf(plan.body);
    expect(section).toContain('zz-added-one');
    expect(section).not.toContain('debian:12');
    expect(section).not.toContain('apache2');
  });

  it('テストが失敗したときも、失敗したテストの節と「機能名の一覧の照合」の節の両方を載せること', () => {
    const plan = planPullRequest({
      ...basePlan,
      testsPassed: false,
      failedTests: ['suite > failing test'],
      permissionsPolicyFeaturesDrift: DRIFT_SINGLE,
    });
    expect(plan.body).toContain('suite > failing test');
    expect(sectionBodyOf(plan.body)).toContain('zz-moved-one');
    expect(plan.shouldFailJob).toBe(true);
  });

  it('照合の結果のオブジェクトを書き換えないこと', () => {
    const copy = JSON.parse(JSON.stringify(DRIFT_MULTI));
    planPullRequest({ ...basePlan, permissionsPolicyFeaturesDrift: copy });
    expect(copy).toEqual(DRIFT_MULTI);
  });
});

// ---------------------------------------------------------------------------
// CLI（--build-report）
// ---------------------------------------------------------------------------

describe('T04: pr-plan の CLI — build-report.json の permissionsPolicyFeaturesDrift を読む', () => {
  const PR_PLAN = fs.realpathSync(path.join(REPO_ROOT, 'scripts/advisories/pr-plan.mjs'));

  /**
   * CLI を実行して本文を返す。--import で globalThis.fetch を「呼ばれたら記録して失敗する」偽物に差し替え、
   * ネットワークに出ていないことを確かめられるようにする。
   */
  const run = (dir, extraArgs) => {
    const diffMd = path.join(dir, 'db-diff.md');
    const outBody = path.join(dir, 'pr-body.md');
    const fetchLog = path.join(dir, 'fetch.log');
    const preload = path.join(dir, 'no-fetch.mjs');
    fs.writeFileSync(diffMd, '## 脆弱性DB 自動更新\n', 'utf-8');
    fs.writeFileSync(
      preload,
      `import fs from 'node:fs';\nglobalThis.fetch = async (url) => { fs.appendFileSync(${JSON.stringify(fetchLog)}, String(url) + '\\n'); throw new Error('network disabled'); };\n`,
      'utf-8'
    );
    execFileSync(
      process.execPath,
      ['--import', preload, PR_PLAN, '--classification', 'minor', '--version', '0.0.0.1', '--tests-passed', 'true', '--diff-md', diffMd, '--out-body', outBody, ...extraArgs],
      { cwd: dir, encoding: 'utf-8', stdio: 'pipe', env: { ...process.env, GITHUB_OUTPUT: '' } }
    );
    expect(fs.existsSync(fetchLog), 'pr-plan.mjs が fetch を呼びました').toBe(false);
    return fs.readFileSync(outBody, 'utf-8');
  };

  const writeReport = (dir, report) => {
    const p = path.join(dir, 'build-report.json');
    fs.writeFileSync(p, JSON.stringify(report), 'utf-8');
    return p;
  };

  it('ずれありの記録から、件数と名前の付いた節を作ること（陽性）', () => {
    const dir = mkTemp('wi-t04-ppf-');
    const reportPath = writeReport(dir, { asOf: '2090-03-01', products: {}, permissionsPolicyFeaturesDrift: DRIFT_MULTI });
    const section = sectionBodyOf(run(dir, ['--build-report', reportPath]));
    expect(section).not.toBeNull();
    expect(section).toContain('ずれ');
    expect(section).toContain('追加 2 件');
    expect(section).toContain('zz-removed-gamma');
  });

  it('ずれなし・未確認の記録から、それぞれ「なし」「未確認」の節を作ること', () => {
    const dir = mkTemp('wi-t04-ppf-');
    const noneSection = sectionBodyOf(run(dir, ['--build-report', writeReport(dir, { permissionsPolicyFeaturesDrift: NONE })]));
    expect(noneSection).toContain('なし');
    expect(noneSection).not.toContain('未確認');
    const uncheckedSection = sectionBodyOf(run(dir, ['--build-report', writeReport(dir, { permissionsPolicyFeaturesDrift: UNCHECKED })]));
    expect(uncheckedSection).toContain('未確認');
    expect(uncheckedSection).not.toContain('なし');
  });

  it('distroMapDrift と permissionsPolicyFeaturesDrift の両方があれば、両方の節を作ること', () => {
    const dir = mkTemp('wi-t04-ppf-');
    const reportPath = writeReport(dir, { distroMapDrift: DISTRO_NONE, permissionsPolicyFeaturesDrift: DRIFT_SINGLE });
    const body = run(dir, ['--build-report', reportPath]);
    expect(body).toContain('対応表のずれ');
    expect(sectionBodyOf(body)).toContain('zz-moved-one');
  });

  it('build-report.json に permissionsPolicyFeaturesDrift が無いときは、「記録なし」の節を作って成功すること', () => {
    const dir = mkTemp('wi-t04-ppf-');
    const reportPath = writeReport(dir, { asOf: '2090-03-01', products: {}, distroMapDrift: DISTRO_NONE });
    const body = run(dir, ['--build-report', reportPath]);
    expect(body).toContain('対応表のずれ');
    expect(sectionBodyOf(body)).toContain('記録なし');
  });

  it('--build-report のファイルが無い・JSON として読めないときも、失敗せず「記録なし」の節を作ること', () => {
    const dir = mkTemp('wi-t04-ppf-');
    expect(sectionBodyOf(run(dir, ['--build-report', path.join(dir, 'missing.json')]))).toContain('記録なし');
    const broken = path.join(dir, 'broken.json');
    fs.writeFileSync(broken, '{ not json', 'utf-8');
    expect(sectionBodyOf(run(dir, ['--build-report', broken]))).toContain('記録なし');
  });

  it('--build-report を渡さなければ、節を作らないこと（陰性・互換）', () => {
    const dir = mkTemp('wi-t04-ppf-');
    expect(sectionOf(run(dir, []))).toBeNull();
  });
});
