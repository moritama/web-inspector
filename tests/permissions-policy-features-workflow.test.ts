/**
 * v1.8.3 T04 F1: 週次の DB 更新ワークフロー（.github/workflows/advisory-db-update.yml）に、機能名の一覧の照合の手順を足す（§3.4・H6）
 *
 * - 照合は check-distro-map.mjs の後、PR の本文を作る pr-plan の前に実行する（build-report.json に結果を入れるため）
 * - 失敗してもジョブを止めない方法は、continue-on-error や `|| true` ではなく、スクリプトが「未確認」を記録して 0 で終わること
 * - 新しいワークフローは作らない
 * YAML の解析器は使わず（依存パッケージを足さない）、文字列として確かめる（tests/advisory-db-update-workflow.test.ts と同じ書き方）。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { REPO_ROOT } from './helpers/release-version';

const WORKFLOWS_DIR = path.join(REPO_ROOT, '.github', 'workflows');
const UPDATE_YML_PATH = path.join(WORKFLOWS_DIR, 'advisory-db-update.yml');

const FEATURES_RE = /\bnode\s+scripts\/advisories\/check-permissions-policy-features\.mjs\b/;
const DISTRO_RE = /\bnode\s+scripts\/advisories\/check-distro-map\.mjs\b/;
const BUILD_DB_RE = /\bnode\s+scripts\/advisories\/build-db\.mjs\b/;
const PR_PLAN_RE = /\bnode\s+scripts\/advisories\/pr-plan\.mjs\b/;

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

describe('T04: advisory-db-update.yml に機能名の一覧の照合の手順がある', () => {
  const raw = fs.readFileSync(UPDATE_YML_PATH, 'utf-8');
  const lines = stripComments(raw);
  const steps = stepBlocks(lines);

  it('scripts/advisories/check-permissions-policy-features.mjs を実行するステップがちょうど 1 つあること', () => {
    expect(steps.filter((s) => s.some((l) => FEATURES_RE.test(l)))).toHaveLength(1);
  });

  it('照合は build-db と check-distro-map の後、pr-plan の前に実行すること', () => {
    const buildIdx = stepIndex(steps, BUILD_DB_RE);
    const distroIdx = stepIndex(steps, DISTRO_RE);
    const featIdx = stepIndex(steps, FEATURES_RE);
    const planIdx = stepIndex(steps, PR_PLAN_RE);
    expect(featIdx, '照合のステップがありません').toBeGreaterThanOrEqual(0);
    expect(featIdx).toBeGreaterThan(buildIdx);
    expect(featIdx, 'check-distro-map.mjs より前にあります').toBeGreaterThan(distroIdx);
    expect(featIdx, 'pr-plan より後にあります').toBeLessThan(planIdx);
  });

  it('照合のステップは条件（if:）で飛ばさず、continue-on-error も使わないこと（毎週必ず実行し、失敗の扱いはスクリプトが 0 で終わることで行う）', () => {
    const step = steps[stepIndex(steps, FEATURES_RE)] ?? [];
    expect(step.filter((l) => /^\s*(?:-\s+)?if\s*:/.test(l))).toEqual([]);
    expect(step.filter((l) => /\bcontinue-on-error\s*:/.test(l))).toEqual([]);
  });

  it('照合のコマンドの終了コードを `|| true` などで握りつぶさないこと', () => {
    const step = steps[stepIndex(steps, FEATURES_RE)] ?? [];
    const line = step.find((l) => FEATURES_RE.test(l)) ?? '';
    expect(line).not.toBe('');
    expect(line).not.toMatch(/\|\|\s*(?:true|:|exit\s+0)\b/);
    expect(step.join('\n')).not.toMatch(/set\s+\+e/);
  });

  it('照合を実行するワークフローは advisory-db-update.yml だけであること（新しいワークフローを作らない）', () => {
    const files = fs.readdirSync(WORKFLOWS_DIR).filter((f) => /\.ya?ml$/.test(f));
    const using = files.filter((f) => FEATURES_RE.test(fs.readFileSync(path.join(WORKFLOWS_DIR, f), 'utf-8')));
    expect(using).toEqual(['advisory-db-update.yml']);
  });

  it('既存の手順（check-distro-map・pr-plan の --build-report）はそのまま残っていること', () => {
    expect(stepIndex(steps, DISTRO_RE)).toBeGreaterThanOrEqual(0);
    const plan = steps[stepIndex(steps, PR_PLAN_RE)] ?? [];
    expect(plan.join('\n')).toMatch(/--build-report\s+['"]?data\/advisories\/build-report\.json['"]?/);
  });
});
