/**
 * v1.8.7 T06（H12）: 週次の DB 更新ジョブ（.github/workflows/advisory-db-update.yml）の「Test & build」で verify-nvd も動かす
 *
 * 受け入れ条件（指示書 §6 T06）
 *   - 「Test & build」で verify-nvd も動かす
 *   - 失敗しても PR は作り、db:tests-failing を付けてジョブを失敗にする（今のテスト失敗と同じ）
 *   - 出力を PR の本文に使うログ（$RUNNER_TEMP/test-output.log）に足す
 *   - permissions とほかの手順は変えない（tests/wordpress-plugins-ci.test.ts の「ほかの手順は残り…」「権限…」でも確かめる）。
 *     actionlint は tests/advisory-db-update-workflow.test.ts（actionlint がある環境だけ）
 *
 * 「Test & build」の run: の中身をそのまま取り出し、os.tmpdir() の一時ディレクトリで bash で実行する。
 * npm と node は、PATH の先頭に置いた偽のコマンドに置き換える（本物のテスト・ビルド・verify-nvd は動かさない）。
 * 偽のコマンドは、verify-nvd（npm run advisories:verify-nvd / node scripts/verify-advisories-nvd.mjs のどちらの書き方でも）・
 * npm test・npm run build を見分け、環境変数で終了コードを変える。
 */
import { afterAll, describe, expect, it } from 'vitest';
import { spawnSync } from 'child_process';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { pathToFileURL } from 'url';
import { REPO_ROOT } from './helpers/release-version';

interface PrPlanModule {
  planPullRequest: (params: Record<string, unknown>) => Record<string, unknown>;
  FAILING_TESTS_LABEL: string;
}
const PR_PLAN_URL = pathToFileURL(path.join(REPO_ROOT, 'scripts', 'advisories', 'pr-plan.mjs')).href;
const loadPrPlan = async () => (await import(/* @vite-ignore */ PR_PLAN_URL)) as PrPlanModule;

const UPDATE_YML_PATH = path.join(REPO_ROOT, '.github', 'workflows', 'advisory-db-update.yml');
const RAW = fs.readFileSync(UPDATE_YML_PATH, 'utf-8');

const VERIFY_RE = /\b(?:npm\s+run\s+advisories:verify-nvd|node\s+scripts\/verify-advisories-nvd\.mjs)\b/;

/** name: が stepName のステップの行（生の行。コメントも含む） */
function rawStep(raw: string, stepName: string): string[] {
  const lines = raw.split(/\r?\n/);
  const esc = stepName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const start = lines.findIndex((l) => new RegExp(`^\\s*-\\s+name:\\s*['"]?${esc}['"]?\\s*$`).test(l));
  if (start < 0) return [];
  const indent = lines[start].search(/-/);
  const out = [lines[start]];
  for (const l of lines.slice(start + 1)) {
    if (l.trim() !== '' && l.search(/\S/) <= indent) break;
    out.push(l);
  }
  return out;
}

/** ステップの `run: |` の中身（字下げを除いたもの）。無ければ null */
function runScript(step: string[]): string | null {
  const idx = step.findIndex((l) => /^\s+run:\s*\|[-+]?\s*$/.test(l));
  if (idx < 0) return null;
  const runIndent = step[idx].search(/\S/);
  const body: string[] = [];
  for (const l of step.slice(idx + 1)) {
    if (l.trim() !== '' && l.search(/\S/) <= runIndent) break;
    body.push(l);
  }
  const indents = body.filter((l) => l.trim() !== '').map((l) => l.search(/\S/));
  const min = indents.length ? Math.min(...indents) : 0;
  return body.map((l) => l.slice(min)).join('\n');
}

const STEP = rawStep(RAW, 'Test & build');
const SCRIPT = runScript(STEP);

describe('T06 自己確認: 検査の補助関数', () => {
  it('rawStep / runScript: ステップの run: | の中身を、字下げを除いて取り出すこと', () => {
    const sample = [
      'jobs:',
      '  update:',
      '    steps:',
      '      - name: A',
      '        run: echo a',
      '      - name: Test & build',
      '        id: test',
      '        run: |',
      '          set +e',
      '',
      '          echo "x"',
      '      - name: C',
      '        run: echo c',
    ].join('\n');
    const step = rawStep(sample, 'Test & build');
    expect(step[0]).toMatch(/Test & build/);
    expect(runScript(step)).toBe(['set +e', '', 'echo "x"'].join('\n'));
  });
});

describe('T06: advisory-db-update.yml の「Test & build」（定義）', () => {
  it('「Test & build」のステップ（id: test）が残っていること', () => {
    expect(STEP.length, '「Test & build」のステップがありません').toBeGreaterThan(0);
    expect(STEP.join('\n')).toMatch(/^\s+id:\s*test\s*$/m);
  });

  it('「Test & build」の run: で verify-nvd を実行すること', () => {
    expect(SCRIPT, 'run: | がありません').not.toBeNull();
    expect(SCRIPT ?? '').toMatch(VERIFY_RE);
  });

  it('陰性: verify-nvd に --online を付けない（同梱の data/nvd-snapshot.json と照合し、ネットワークに出ない）', () => {
    const calls = (SCRIPT ?? '').split('\n').filter((l) => !/^\s*#/.test(l) && VERIFY_RE.test(l));
    expect(calls.length).toBeGreaterThan(0);
    for (const l of calls) expect(l).not.toMatch(/--online\b/);
    // 環境変数などで渡す書き方も無いこと
    expect(SCRIPT ?? '').not.toMatch(/--online\b/);
  });

  it('verify-nvd は「Test & build」の中だけで実行し、別のステップにしない（失敗で PR の作成が止まらないように）', () => {
    const stepsWithVerify = RAW.split(/\r?\n/).filter((l) => !/^\s*#/.test(l) && VERIFY_RE.test(l));
    const inStep = (SCRIPT ?? '').split('\n').filter((l) => !/^\s*#/.test(l) && VERIFY_RE.test(l));
    expect(stepsWithVerify.length).toBeGreaterThan(0);
    expect(stepsWithVerify.length).toBe(inStep.length);
  });

  it('「Test & build」のステップに continue-on-error を使わないこと（結果は tests_passed で伝える）', () => {
    expect(STEP.filter((l) => /\bcontinue-on-error\s*:/.test(l))).toEqual([]);
  });

  it('「Test & build」のステップに shell: を足さないこと（下の実行のテストは既定のシェル `bash -e` で動かす）', () => {
    expect(STEP.filter((l) => /^\s+shell\s*:/.test(l))).toEqual([]);
  });

  it('run: の中で ${{ }} の式を使わないこと（値は env: で渡す。下の実行のテストの前提）', () => {
    expect(SCRIPT ?? '').not.toMatch(/\$\{\{/);
  });

  it('Plan pull request は、tests_passed と test-output.log を pr-plan に渡したままであること', () => {
    const plan = rawStep(RAW, 'Plan pull request').join('\n');
    expect(plan).toMatch(/TESTS_PASSED:\s*\$\{\{\s*steps\.test\.outputs\.tests_passed\s*\}\}/);
    expect(plan).toMatch(/--tests-passed\s+"\$TESTS_PASSED"/);
    expect(plan).toMatch(/--test-log\s+"\$RUNNER_TEMP\/test-output\.log"/);
  });

  it('Create or update pull request は、テストが失敗したとき PR を作ってからジョブを失敗にすること（今のまま）', () => {
    const create = rawStep(RAW, 'Create or update pull request').join('\n');
    expect(create).toMatch(/gh pr create/);
    expect(create).toMatch(/db:tests-failing/);
    const failIdx = create.search(/if \[ "\$SHOULD_FAIL_JOB" = "true" \]; then[\s\S]*?exit 1/);
    expect(failIdx).toBeGreaterThan(create.indexOf('gh pr create'));
  });
});

// ---------------------------------------------------------------------------
// 「Test & build」の run: を、偽の npm・node で実行する
// ---------------------------------------------------------------------------
const bashAvailable = process.platform !== 'win32' && spawnSync('bash', ['--version'], { encoding: 'utf-8' }).status === 0;

const FAKE_DISPATCH = `
case "$*" in
  *advisories:verify-nvd*|*verify-advisories-nvd*)
    case "$*" in *--online*) echo "FAKE_VERIFY_NVD_ONLINE_NOT_ALLOWED" >&2; exit 97 ;; esac
    echo "FAKE_VERIFY_NVD_STDOUT"
    echo "FAKE_VERIFY_NVD_STDERR" >&2
    exit "\${FAKE_VERIFY_CODE:-0}" ;;
esac
`;
const FAKE_NPM = `#!/usr/bin/env bash
${FAKE_DISPATCH}
case "$*" in
  test|"test "*|"run test"|"run test "*)
    echo "FAKE_NPM_TEST"
    echo "FAKE_NPM_TEST_STDERR" >&2
    exit "\${FAKE_TEST_CODE:-0}" ;;
  "run build"|"run build "*)
    echo "FAKE_NPM_BUILD"
    exit "\${FAKE_BUILD_CODE:-0}" ;;
esac
echo "FAKE_NPM_OTHER $*"
exit 0
`;
const FAKE_NODE = `#!/usr/bin/env bash
${FAKE_DISPATCH}
echo "FAKE_NODE_OTHER $*"
exit 0
`;

interface RunResult {
  status: number | null;
  output: string;
  log: string;
  testsPassed: string[];
}

describe.skipIf(!bashAvailable)('T06: 「Test & build」の実行（偽の npm・node）', () => {
  const tmpDirs: string[] = [];
  afterAll(() => {
    for (const d of tmpDirs) fs.rmSync(d, { recursive: true, force: true });
  });

  function run(codes: { verify?: number; test?: number; build?: number }): RunResult {
    expect(SCRIPT, '「Test & build」の run: | がありません').not.toBeNull();
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'wi-test-build-')));
    tmpDirs.push(dir);
    const bin = path.join(dir, 'bin');
    const runnerTemp = path.join(dir, 'runner');
    const work = path.join(dir, 'work');
    for (const d of [bin, runnerTemp, work]) fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(bin, 'npm'), FAKE_NPM, { mode: 0o755 });
    fs.writeFileSync(path.join(bin, 'node'), FAKE_NODE, { mode: 0o755 });
    const scriptPath = path.join(dir, 'step.sh');
    fs.writeFileSync(scriptPath, SCRIPT ?? '', 'utf-8');
    const outputPath = path.join(dir, 'github-output.txt');
    fs.writeFileSync(outputPath, '', 'utf-8');
    // shell: を書かないステップの、GitHub Actions の既定のシェル（Linux: `bash -e {0}`。pipefail は付かない）。
    // 「Test & build」は shell: を書いていないので、これに合わせる（パイプの終了コードの扱いも本番と同じになる）
    const r = spawnSync('bash', ['--noprofile', '--norc', '-e', scriptPath], {
      cwd: work,
      encoding: 'utf-8',
      env: {
        PATH: `${bin}${path.delimiter}${process.env.PATH ?? ''}`,
        HOME: dir,
        RUNNER_TEMP: runnerTemp,
        GITHUB_OUTPUT: outputPath,
        FAKE_VERIFY_CODE: String(codes.verify ?? 0),
        FAKE_TEST_CODE: String(codes.test ?? 0),
        FAKE_BUILD_CODE: String(codes.build ?? 0),
      },
      timeout: 30_000,
    });
    const logPath = path.join(runnerTemp, 'test-output.log');
    const log = fs.existsSync(logPath) ? fs.readFileSync(logPath, 'utf-8') : '';
    const testsPassed = fs
      .readFileSync(outputPath, 'utf-8')
      .split(/\r?\n/)
      .filter((l) => l.startsWith('tests_passed='))
      .map((l) => l.slice('tests_passed='.length).trim());
    return { status: r.status, output: `${r.stdout ?? ''}\n${r.stderr ?? ''}`, log, testsPassed };
  }

  it('陰性: verify-nvd・テスト・ビルドがすべて通れば tests_passed=true で、ステップは成功する', () => {
    const r = run({});
    expect(r.status, r.output).toBe(0);
    expect(r.testsPassed).toEqual(['true']);
  });

  it('すべて通ったときも、verify-nvd の出力（標準出力と標準エラー）が test-output.log に入る', () => {
    const r = run({});
    expect(r.log).toContain('FAKE_VERIFY_NVD_STDOUT');
    expect(r.log).toContain('FAKE_VERIFY_NVD_STDERR');
    // 今までの出力（テストとビルド）も残っている
    expect(r.log).toContain('FAKE_NPM_TEST');
    expect(r.log).toContain('FAKE_NPM_BUILD');
  });

  it('陽性: verify-nvd だけが失敗したら tests_passed=false。ステップ自体は成功し（PR の作成に進む）、出力がログに入る', () => {
    const r = run({ verify: 1 });
    expect(r.status, r.output).toBe(0);
    expect(r.testsPassed).toEqual(['false']);
    expect(r.log).toContain('FAKE_VERIFY_NVD_STDOUT');
    expect(r.log).toContain('FAKE_VERIFY_NVD_STDERR');
  });

  it('今のまま: npm test が失敗したら tests_passed=false。verify-nvd も実行され、その出力がログに入る', () => {
    const r = run({ test: 1 });
    expect(r.status, r.output).toBe(0);
    expect(r.testsPassed).toEqual(['false']);
    expect(r.log).toContain('FAKE_NPM_TEST');
    expect(r.log).toContain('FAKE_VERIFY_NVD_STDOUT');
  });

  it('今のまま: npm run build が失敗したら tests_passed=false', () => {
    const r = run({ build: 1 });
    expect(r.status, r.output).toBe(0);
    expect(r.testsPassed).toEqual(['false']);
  });

  it('複数: npm test と verify-nvd の両方が失敗しても tests_passed=false が 1 つだけ出て、両方の出力がログに入る', () => {
    const r = run({ test: 1, verify: 1 });
    expect(r.status, r.output).toBe(0);
    expect(r.testsPassed).toEqual(['false']);
    expect(r.log).toContain('FAKE_NPM_TEST');
    expect(r.log).toContain('FAKE_VERIFY_NVD_STDERR');
  });

  it('verify-nvd が 1 以外の 0 でない終了コード（例: 2）でも失敗として扱う', () => {
    const r = run({ verify: 2 });
    expect(r.status, r.output).toBe(0);
    expect(r.testsPassed).toEqual(['false']);
  });
});

// ---------------------------------------------------------------------------
// pr-plan（変更しない）: tests_passed=false なら、verify-nvd だけの失敗でも db:tests-failing を付けてジョブを失敗にする
// ---------------------------------------------------------------------------
describe('T06: verify-nvd だけが失敗したときの PR の計画（pr-plan は今のまま）', () => {
  const verifyOnlyLog = ['FAKE_VERIFY_NVD_STDOUT', '[FAIL] 1 件の未解決差異が検出されました。'].join('\n');

  it('陽性: tests_passed=false なら、Vitest の失敗が無くても db:tests-failing を付け、ジョブを失敗にし、PR は作る', async () => {
    const { planPullRequest, FAILING_TESTS_LABEL } = await loadPrPlan();
    const plan = planPullRequest({
      classification: 'minor',
      version: '0.0.0.1',
      testsPassed: 'false',
      testOutput: verifyOnlyLog,
      autoMerge: 'true',
      hasAppToken: 'true',
    }) as { labels: string[]; shouldFailJob: boolean; shouldCreatePr: boolean; shouldAutoMerge: boolean };
    expect(plan.labels).toContain(FAILING_TESTS_LABEL);
    expect(FAILING_TESTS_LABEL).toBe('db:tests-failing');
    expect(plan.shouldFailJob).toBe(true);
    expect(plan.shouldCreatePr).toBe(true);
    expect(plan.shouldAutoMerge).toBe(false);
  });

  it('陰性: tests_passed=true なら db:tests-failing を付けず、ジョブを失敗にしない', async () => {
    const { planPullRequest, FAILING_TESTS_LABEL } = await loadPrPlan();
    const plan = planPullRequest({
      classification: 'minor',
      version: '0.0.0.1',
      testsPassed: 'true',
      testOutput: 'FAKE_VERIFY_NVD_STDOUT\n[PASS]',
      autoMerge: 'false',
      hasAppToken: 'true',
    }) as { labels: string[]; shouldFailJob: boolean };
    expect(plan.labels).not.toContain(FAILING_TESTS_LABEL);
    expect(plan.shouldFailJob).toBe(false);
  });
});
