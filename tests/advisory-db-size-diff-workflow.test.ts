/**
 * v1.8.3 T05 F2: 週次の DB 更新ワークフロー（.github/workflows/advisory-db-update.yml）で、
 * PR の本文に空白なしの大きさと前回（origin/main）からの差を出す（§4.3・H9）
 *
 * - 前回の DB は `git show origin/main:src/detection/advisory-db.json` で一時ファイルに取り出し、check-size.mjs の --base-db に渡す
 * - check-size.mjs は --md に差の表を書く。npm run build（Test & build）の後に実行する（dist が要るため）
 * - 本文は今の手順どおり pr-plan.mjs が作る（pr-plan.mjs は変えない）。pr-plan の後、PR を作る前に、差の表を本文のファイルに追記する
 * - 上限を超えても PR の作成を止めない（判定は PR の CI の ci.yml が行う）。`|| true` や continue-on-error ではなく、終了コードを受けて注釈を出す
 * YAML の解析器は使わず（依存パッケージを足さない）、文字列として確かめる（tests/advisory-db-update-workflow.test.ts と同じ書き方）。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';

const WORKFLOWS_DIR = path.join(REPO_ROOT, '.github', 'workflows');
const UPDATE_YML_PATH = path.join(WORKFLOWS_DIR, 'advisory-db-update.yml');

const SIZE_RE = /\bnode\s+scripts\/ci\/check-size\.mjs\b/;
const BUILD_RE = /\bnpm\s+run\s+build\b/;
const PR_PLAN_RE = /\bnode\s+scripts\/advisories\/pr-plan\.mjs\b/;
const PR_CREATE_RE = /\bgh\s+pr\s+create\b/;
const BASE_SHOW_RE = /\bgit\s+show\s+['"]?origin\/main:src\/detection\/advisory-db\.json\b/;

/** コメント行と行末のコメントを除いた行 */
function stripComments(yml: string): string[] {
  return yml.split(/\r?\n/).map((line) => {
    if (/^\s*#/.test(line)) return '';
    const idx = line.search(/\s#\s/);
    return idx >= 0 ? line.slice(0, idx) : line;
  });
}

/** steps: の各ステップ（`- ` で始まる行から次のステップの前まで） */
function stepBlocks(lines: string[]): string[][] {
  const stepsIdx = lines.findIndex((l) => /^\s+steps:\s*$/.test(l));
  if (stepsIdx < 0) return [];
  const rest = lines.slice(stepsIdx + 1);
  const first = rest.find((l) => /^\s+-\s/.test(l));
  if (!first) return [];
  const indent = first.search(/-/);
  const blocks: string[][] = [];
  for (const line of rest) {
    if (line.trim() === '') {
      if (blocks.length) blocks[blocks.length - 1].push(line);
      continue;
    }
    const lead = line.search(/\S/);
    if (lead < indent) break;
    if (lead === indent && line.slice(lead).startsWith('- ')) blocks.push([line]);
    else if (blocks.length) blocks[blocks.length - 1].push(line);
  }
  return blocks;
}

const stepIndex = (steps: string[][], re: RegExp) => steps.findIndex((s) => s.some((l) => re.test(l)));

/** check-size.mjs の行の --md の値のファイル名（引用符と $RUNNER_TEMP などの前置きを除いた最後の部分） */
function mdFileName(line: string): string | null {
  const m = line.match(/--md\s+(['"]?)([^'"\s]+)\1/);
  if (!m) return null;
  return m[2].split('/').pop() ?? null;
}

describe('T05: advisory-db-update.yml の PR の本文に大きさの差を出す', () => {
  const raw = fs.readFileSync(UPDATE_YML_PATH, 'utf-8');
  const lines = stripComments(raw);
  const steps = stepBlocks(lines);
  const sizeIdx = stepIndex(steps, SIZE_RE);
  const sizeStep = steps[sizeIdx] ?? [];
  const sizeLine = sizeStep.find((l) => SIZE_RE.test(l)) ?? '';

  it('scripts/ci/check-size.mjs を実行するステップがちょうど 1 つあり、--base-db と --md を渡していること', () => {
    expect(steps.filter((s) => s.some((l) => SIZE_RE.test(l)))).toHaveLength(1);
    expect(sizeLine).toMatch(/--base-db\s+\S+/);
    expect(sizeLine).toMatch(/--md\s+\S+/);
  });

  it('前回の DB を origin/main から取り出していること（check-size のステップか、その前のステップで）', () => {
    expect(sizeIdx).toBeGreaterThanOrEqual(0);
    const upTo = steps.slice(0, sizeIdx + 1).flat();
    expect(upTo.some((l) => BASE_SHOW_RE.test(l)), 'git show origin/main:src/detection/advisory-db.json がありません').toBe(true);
  });

  it('check-size は npm run build の後、PR の作成（gh pr create）の前に実行すること', () => {
    const buildIdx = stepIndex(steps, BUILD_RE);
    const createIdx = stepIndex(steps, PR_CREATE_RE);
    expect(buildIdx).toBeGreaterThanOrEqual(0);
    expect(createIdx).toBeGreaterThanOrEqual(0);
    expect(sizeIdx, 'check-size が npm run build より前にあります').toBeGreaterThan(buildIdx);
    expect(sizeIdx, 'check-size が PR の作成より後にあります').toBeLessThan(createIdx);
  });

  it('check-size のステップは、DB に変更があるとき（build を実行したとき）だけ動くこと', () => {
    const cond = sizeStep.find((l) => /^\s*(?:-\s+)?if\s*:/.test(l)) ?? '';
    expect(cond).toMatch(/steps\.diff\.outputs\.classification\s*!=\s*'none'/);
  });

  it('pr-plan の後、PR の作成の前に、--md の差の表を本文のファイル（pr-body.md）に追記すること', () => {
    const planIdx = stepIndex(steps, PR_PLAN_RE);
    const createIdx = stepIndex(steps, PR_CREATE_RE);
    const name = mdFileName(sizeLine);
    expect(name, 'check-size の --md の値が読めません').not.toBeNull();
    const between = steps.slice(planIdx + 1, createIdx).flat();
    const appendLine = between.find((l) => l.includes(name as string) && />>\s*['"]?[^'"\s]*pr-body\.md/.test(l));
    expect(appendLine, 'pr-plan と PR の作成の間に、差の表を pr-body.md へ追記する行がありません').toBeDefined();
  });

  it('pr-plan のステップより前で本文に追記しないこと（pr-plan が本文を作り直すと消えるため。陰性）', () => {
    const planIdx = stepIndex(steps, PR_PLAN_RE);
    const before = steps.slice(0, planIdx + 1).flat();
    expect(before.filter((l) => />>\s*['"]?[^'"\s]*pr-body\.md/.test(l))).toEqual([]);
  });

  it('上限を超えても PR の作成を止めない: 終了コードを受け取り（set +e）、注釈（::warning）を出すこと。`|| true` は使わない', () => {
    const text = sizeStep.join('\n');
    expect(text).toMatch(/set\s+\+e/);
    expect(text).toMatch(/::warning/);
    expect(sizeLine).not.toMatch(/\|\|\s*(?:true|:|exit\s+0)\b/);
    expect(sizeStep.filter((l) => /\bcontinue-on-error\s*:/.test(l))).toEqual([]);
  });

  it('pr-plan の呼び出し（--out-body と --build-report）は今のまま残っていること', () => {
    const plan = steps[stepIndex(steps, PR_PLAN_RE)] ?? [];
    const text = plan.join('\n');
    expect(text).toMatch(/--out-body\s+['"]?\$RUNNER_TEMP\/pr-body\.md/);
    expect(text).toMatch(/--build-report\s+['"]?data\/advisories\/build-report\.json['"]?/);
  });

  it('ci.yml の check-size の呼び出しは、引数を足さずに今のまま（PR の CI での判定は変えない）', () => {
    const ci = stripComments(fs.readFileSync(path.join(WORKFLOWS_DIR, 'ci.yml'), 'utf-8'));
    const calls = ci.filter((l) => SIZE_RE.test(l));
    expect(calls.length).toBeGreaterThan(0);
    for (const l of calls) expect(l).not.toMatch(/--base-db|--md/);
  });
});
