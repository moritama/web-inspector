#!/usr/bin/env node
/**
 * Web Technology & Security Inspector
 * 脆弱性DB自動更新ワークフローのPR作成・自動マージ計画 (scripts/advisories/pr-plan.mjs)
 *
 * diff-db の分類結果 (none / minor / major)、テストの成否、失敗したテスト名、
 * リポジトリ変数 ADVISORY_AUTO_MERGE、GitHub App トークンの有無から、
 * PR の作成有無・付与ラベル・本文・自動マージ可否・ジョブ最終成否を決定的に算出する。
 *
 * 使い方:
 *   node scripts/advisories/pr-plan.mjs \
 *     --classification minor \
 *     --version 1.7.0.1 \
 *     --tests-passed false \
 *     --auto-merge true \
 *     --has-app-token true \
 *     --diff-md db-diff.md \
 *     --test-log test-output.log \
 *     --out-body pr-body.md \
 *     --out-json pr-plan.json
 */

import fs from 'node:fs';
import { pathToFileURL } from 'node:url';

/** テスト失敗時に付与するラベル名 */
export const FAILING_TESTS_LABEL = 'db:tests-failing';

/**
 * 文字列から ANSI エスケープシーケンスを除去する
 *
 * @param {string} text - 入力文字列
 * @returns {string} ANSI エスケープ除去後の文字列
 */
export function stripAnsi(text) {
  return String(text || '').replace(/\x1B\[[0-9;]*[A-Za-z]/g, '');
}

/**
 * Vitest JSON レポート、テスト標準出力ログ、または配列から失敗したテスト名を抽出する
 *
 * @param {object | string | string[] | null | undefined} input - テスト結果入力
 * @returns {string[]} 重複排除済みの失敗テスト名一覧
 */
export function extractFailedTests(input) {
  if (!input) return [];

  // 配列が渡された場合は文字列として正規化して返す
  if (Array.isArray(input)) {
    return Array.from(new Set(input.map((x) => String(x).trim()).filter(Boolean)));
  }

  // Vitest JSON レポートオブジェクトの場合
  if (typeof input === 'object') {
    const failed = [];
    for (const suite of input.testResults || []) {
      const assertions = suite.assertionResults || [];
      let suiteAdded = false;
      for (const a of assertions) {
        if (a.status === 'failed') {
          failed.push((a.fullName || a.title || '').trim());
          suiteAdded = true;
        }
      }
      if (!suiteAdded && suite.status === 'failed' && suite.name) {
        failed.push(String(suite.name).trim());
      }
    }
    return Array.from(new Set(failed.filter(Boolean)));
  }

  const raw = String(input);
  const trimmed = raw.trim();
  if (trimmed.startsWith('{') && trimmed.endsWith('}')) {
    try {
      const parsed = JSON.parse(trimmed);
      if (parsed && Array.isArray(parsed.testResults)) {
        return extractFailedTests(parsed);
      }
    } catch {
      // JSON パース失敗時は標準出力テキストとして解析を続行
    }
  }

  const clean = stripAnsi(raw);
  const lines = clean.split(/\r?\n/);
  const failHeaderMatches = [];
  const crossMatches = [];
  const otherErrors = [];

  for (const line of lines) {
    // Vitest サマリーヘッダー: " FAIL  tests/xxx.test.ts > Suite > test name"
    const failMatch = line.match(/^\s*FAIL\s+(.+?)\s*$/);
    if (failMatch) {
      failHeaderMatches.push(failMatch[1].trim());
      continue;
    }
    // Vitest ツリー出力: "   × test name" または "   ✕ test name"
    const crossMatch = line.match(/^\s*[×✕]\s+(.+?)(?:\s+\d+\s*ms)?\s*$/);
    if (crossMatch) {
      crossMatches.push(crossMatch[1].trim());
      continue;
    }
    // TypeScript 型検査エラー
    const tsMatch = line.match(/^(.+\(\d+,\d+\):\s+error\s+TS\d+:.+)$/);
    if (tsMatch) {
      otherErrors.push(tsMatch[1].trim());
    }
  }

  if (failHeaderMatches.length > 0) {
    return Array.from(new Set(failHeaderMatches));
  }
  if (crossMatches.length > 0) {
    return Array.from(new Set(crossMatches));
  }
  if (otherErrors.length > 0) {
    return Array.from(new Set(otherErrors));
  }
  return [];
}

/**
 * 差分 Markdown にテスト失敗セクションを付加して PR 本文を生成する
 *
 * @param {string} diffMarkdown - diff-db が生成した Markdown
 * @param {object} [options] - オプション
 * @param {boolean} [options.testsPassed=true] - テストが成功したか
 * @param {string[]} [options.failedTests=[]] - 失敗したテスト名一覧
 * @returns {string} PR 本文 Markdown
 */
export function renderPrBody(diffMarkdown, { testsPassed = true, failedTests = [] } = {}) {
  const base = String(diffMarkdown || '').trimEnd();
  if (testsPassed && (!failedTests || failedTests.length === 0)) {
    return base ? `${base}\n` : '';
  }

  const lines = [];
  if (base) {
    lines.push(base, '');
  }
  lines.push(`### ❌ 失敗したテスト (\`${FAILING_TESTS_LABEL}\`)`);
  lines.push('');
  lines.push('`npm test` または `npm run build` が失敗したため、自動マージは抑止されています。内容を確認してください。');
  lines.push('');
  if (failedTests && failedTests.length > 0) {
    for (const name of failedTests.slice(0, 100)) {
      lines.push(`- \`${String(name).replace(/`/g, "'")}\``);
    }
    if (failedTests.length > 100) {
      lines.push(`- … ほか ${failedTests.length - 100} 件`);
    }
  } else {
    lines.push('- (個別の失敗テスト名を特定できませんでした。Actions の実行ログを確認してください)');
  }
  return `${lines.join('\n')}\n`;
}

/**
 * 対応表のずれセクションを生成する (T04)
 *
 * @param {object} drift - DistroMapDrift オブジェクト
 * @returns {string} Markdown 文字列
 */
export function renderDistroMapDriftSection(drift) {
  if (!drift || typeof drift !== 'object' || !drift.status) {
    return '';
  }

  const sanitize = (s) => String(s || '').replace(/[^0-9A-Za-z.+~:_\-]/g, '');

  const statusLabel =
    drift.status === 'drift' ? 'ずれ' : drift.status === 'none' ? 'なし' : '未確認';

  const counts = drift.counts || {};
  const countParts = [];
  if (counts.drift > 0) countParts.push(`ずれ ${counts.drift} 件`);
  if (counts.none > 0) countParts.push(`一致 ${counts.none} 件`);
  if (counts.unchecked > 0) countParts.push(`未確認 ${counts.unchecked} 件`);
  if (counts.outOfScope > 0) countParts.push(`対象外 ${counts.outOfScope} 件`);
  const countSummary = countParts.length > 0 ? `（${countParts.join('・')}）` : '';

  const lines = [];
  lines.push('### 対応表のずれ (distro-map.json)');
  lines.push('');
  lines.push(`結果: **${statusLabel}**${countSummary}`);
  lines.push('');

  const items = Array.isArray(drift.items) ? drift.items : [];
  const reportedItems = items.filter((i) => i.status === 'drift' || i.status === 'unchecked');

  if (reportedItems.length > 0) {
    for (const item of reportedItems) {
      const rel = sanitize(item.release);
      const prod = sanitize(item.product);
      const pkg = sanitize(item.sourcePackage);
      if (item.status === 'drift') {
        const unlisted = (item.unlistedUpstreamVersions || [])
          .map((v) => `\`${sanitize(v)}\``)
          .join(', ');
        lines.push(`- ずれ: \`${rel}\` ${prod}（${pkg}）: 対応表に無い上流版 ${unlisted}`);
      } else if (item.status === 'unchecked') {
        lines.push(`- 未確認: \`${rel}\` ${prod}（${pkg}）`);
      }
    }
    lines.push('');
  }

  if (counts.outOfScope > 0) {
    const by = drift.outOfScopeByFamily && typeof drift.outOfScopeByFamily === 'object' ? drift.outOfScopeByFamily : {};
    const detail = Object.entries(by)
      .map(([family, n]) => `${sanitize(family) || 'その他'} ${Number(n) || 0} 件`)
      .join('・');
    lines.push(
      `自動照合の対象外: ${counts.outOfScope} 件${detail ? `（${detail}）` : ''}。Launchpad と sources.debian.org では引けないため、\`verifiedAt\` と \`evidenceUrl\` をもとに人が確かめてください。`
    );
    lines.push('');
  }

  lines.push('対応表は自動では書き換えません。一次資料で確かめてから人が更新してください。');
  lines.push('');

  return lines.join('\n');
}

/**
 * 機能名の一覧の照合セクションを生成する (v1.8.4 T04)
 *
 * @param {object | null | undefined} drift - PermissionsPolicyFeaturesDrift オブジェクトまたは null
 * @returns {string} Markdown 文字列
 */
export function renderPermissionsPolicyFeaturesDriftSection(drift) {
  if (drift === undefined) {
    return '';
  }

  const lines = ['### 機能名の一覧の照合 (permissions-policy-features.json)', ''];

  // null またはオブジェクトでない場合は「記録なし」として出力する
  if (drift === null || typeof drift !== 'object' || Array.isArray(drift)) {
    lines.push('結果: **記録なし**');
    lines.push('');
    lines.push(
      'build-report.json に照合の結果がありません。照合の手順（check-permissions-policy-features.mjs）が動いたかを Actions の実行ログで確かめてください。'
    );
    lines.push('');
    return lines.join('\n');
  }

  const sanitize = (s) => String(s || '').replace(/[^0-9A-Za-z.+~:_\-]/g, '');
  const sanitizeError = (s) =>
    String(s || '')
      .replace(/[\r\n<>`|\u0000-\u001f\u007f]/g, ' ')
      .replace(/#{1,6}\s*/g, ' ')
      .replace(/\s+/g, ' ')
      .trim()
      .slice(0, 200);

  const dedupeByName = (list) => {
    if (!Array.isArray(list)) return [];
    const seen = new Set();
    const result = [];
    for (const item of list) {
      if (!item || typeof item !== 'object') continue;
      const name = sanitize(item.name);
      if (!name || seen.has(name)) continue;
      seen.add(name);
      result.push({ item, name });
    }
    return result;
  };

  if (drift.status === 'none') {
    lines.push('結果: **なし**');
    lines.push('');
    lines.push('一覧は自動では書き換えません。一次資料（features.md）で確かめてから人が更新してください。');
    lines.push('');
    return lines.join('\n');
  }

  if (drift.status === 'drift') {
    const added = dedupeByName(drift.added);
    const removed = dedupeByName(drift.removed);
    const moved = dedupeByName(drift.moved);

    const countParts = [];
    if (added.length > 0) countParts.push(`追加 ${added.length} 件`);
    if (removed.length > 0) countParts.push(`削除 ${removed.length} 件`);
    if (moved.length > 0) countParts.push(`区分の移動 ${moved.length} 件`);
    const countSummary = countParts.length > 0 ? `（${countParts.join('・')}）` : '';

    lines.push(`結果: **ずれ**${countSummary}`);
    lines.push('');

    if (added.length > 0 || removed.length > 0 || moved.length > 0) {
      for (const { item, name } of added) {
        const cat = sanitize(item.category);
        lines.push(cat ? `- 追加: \`${name}\`（${cat}）` : `- 追加: \`${name}\``);
      }
      for (const { item, name } of removed) {
        const cat = sanitize(item.category);
        lines.push(cat ? `- 削除: \`${name}\`（${cat}）` : `- 削除: \`${name}\``);
      }
      for (const { item, name } of moved) {
        const from = sanitize(item.from);
        const to = sanitize(item.to);
        lines.push(`- 区分の移動: \`${name}\`（${from} → ${to}）`);
      }
      lines.push('');
    }

    lines.push('一覧は自動では書き換えません。一次資料（features.md）で確かめてから人が更新してください。');
    lines.push('');
    return lines.join('\n');
  }

  // status が 'unchecked'、不明な値、または未指定の場合は安全側で「未確認」とする
  lines.push('結果: **未確認**');
  lines.push('');
  if (typeof drift.error === 'string' && drift.error.trim()) {
    const reason = sanitizeError(drift.error);
    if (reason) {
      lines.push(`理由: ${reason}`);
      lines.push('');
    }
  }
  lines.push('一覧は自動では書き換えません。一次資料（features.md）で確かめてから人が更新してください。');
  lines.push('');
  return lines.join('\n');
}

/**
 * 真偽値または文字列フラグを正規化する
 *
 * @param {unknown} value - 入力値
 * @param {boolean} defaultValue - 未定義時の既定値
 * @returns {boolean} 正規化された真偽値
 */
function parseBooleanFlag(value, defaultValue) {
  if (value === undefined) return defaultValue;
  if (typeof value === 'boolean') return value;
  if (value === null) return false;
  const s = String(value).trim().toLowerCase();
  if (s === '' || s === 'false' || s === '0' || s === 'no') return false;
  if (s === 'true' || s === '1' || s === 'yes') return true;
  return Boolean(value);
}

/**
 * 脆弱性DB更新 PR の作成・ラベル・自動マージ計画を算出する
 *
 * @param {object} [params] - 入力パラメータ
 * @param {'none' | 'minor' | 'major'} [params.classification='none'] - DB差分の分類
 * @param {string} [params.version=''] - 新しい manifest.version
 * @param {boolean | string} [params.testsPassed] - テストが成功したか
 * @param {boolean | string} [params.testPassed] - testsPassed の別名
 * @param {boolean | string} [params.testSuccess] - testsPassed の別名
 * @param {string[]} [params.failedTests=[]] - 失敗したテスト名一覧
 * @param {string} [params.testOutput=''] - テスト標準出力ログ
 * @param {object | null} [params.vitestReport=null] - Vitest JSON レポート
 * @param {boolean | string} [params.autoMerge=false] - ADVISORY_AUTO_MERGE 設定値
 * @param {boolean | string} [params.autoMergeEnabled] - autoMerge の別名
 * @param {boolean | string} [params.hasAppToken=true] - GitHub App トークン有無
 * @param {string} [params.appToken] - GitHub App トークン文字列 (指定時は非空で true)
 * @param {string} [params.diffMarkdown=''] - diff-db が生成した Markdown
 * @param {object | null} [params.distroMapDrift=null] - distro-map 突き合わせ結果オブジェクト
 * @param {object | null | undefined} [params.permissionsPolicyFeaturesDrift] - Permissions-Policy 機能名照合結果オブジェクト
 * @returns {object} PR 計画オブジェクト
 */
export function planPullRequest(params = {}) {
  const {
    classification = 'none',
    version = '',
    testsPassed,
    testPassed,
    testSuccess,
    failedTests = [],
    testOutput = '',
    vitestReport = null,
    autoMerge = false,
    autoMergeEnabled,
    hasAppToken,
    appToken,
    diffMarkdown = '',
    distroMapDrift = null,
    permissionsPolicyFeaturesDrift,
  } = params;

  // 失敗したテスト名の解決
  let resolvedFailedTests = extractFailedTests(failedTests);
  if (resolvedFailedTests.length === 0 && vitestReport) {
    resolvedFailedTests = extractFailedTests(vitestReport);
  }
  if (resolvedFailedTests.length === 0 && testOutput) {
    resolvedFailedTests = extractFailedTests(testOutput);
  }

  // テスト成否の解決
  const rawPassed = testsPassed !== undefined ? testsPassed : testPassed !== undefined ? testPassed : testSuccess;
  const explicitPassed = parseBooleanFlag(rawPassed, resolvedFailedTests.length === 0);
  const isTestFailing = !explicitPassed || resolvedFailedTests.length > 0;
  const effectiveTestsPassed = !isTestFailing;

  const isAutoMergeRequested = parseBooleanFlag(
    autoMergeEnabled !== undefined ? autoMergeEnabled : autoMerge,
    false
  );
  const isAppTokenAvailable =
    appToken !== undefined
      ? Boolean(String(appToken).trim())
      : parseBooleanFlag(hasAppToken, true);

  if (classification === 'none') {
    return {
      classification: 'none',
      version,
      shouldCreatePr: false,
      createPr: false,
      title: '',
      labels: [],
      removeLabels: [],
      shouldAutoMerge: false,
      autoMerge: false,
      shouldFailJob: false,
      failJob: false,
      testsPassed: effectiveTestsPassed,
      failedTests: resolvedFailedTests,
      hasAppToken: isAppTokenAvailable,
      warnings: [],
      body: String(diffMarkdown || ''),
    };
  }

  const title = `chore(advisory-db): 脆弱性DB自動更新 v${version} [${classification}]`;
  const labels = ['advisory-db', `db:${classification}`];
  const removeLabels = [classification === 'major' ? 'db:minor' : 'db:major'];

  if (isTestFailing) {
    labels.push(FAILING_TESTS_LABEL);
  } else {
    removeLabels.push(FAILING_TESTS_LABEL);
  }

  const warnings = [];
  if (!isAppTokenAvailable) {
    warnings.push(
      'GitHub App トークンが未設定のため自動マージを行いません (GITHUB_TOKEN では PR の CI やマージ後の release.yml が起動しないため)'
    );
  }

  // 自動マージ条件: minor かつ テスト合格 (db:tests-failing なし) かつ ADVISORY_AUTO_MERGE=true かつ App トークンあり
  const shouldAutoMerge =
    classification === 'minor' &&
    effectiveTestsPassed &&
    !labels.includes(FAILING_TESTS_LABEL) &&
    isAutoMergeRequested &&
    isAppTokenAvailable;

  const shouldFailJob = isTestFailing;
  let body = renderPrBody(diffMarkdown, {
    testsPassed: effectiveTestsPassed,
    failedTests: resolvedFailedTests,
  });

  if (distroMapDrift && typeof distroMapDrift === 'object') {
    const driftSection = renderDistroMapDriftSection(distroMapDrift);
    if (driftSection) {
      body = `${body.trimEnd()}\n\n${driftSection}`;
    }
  }

  if (permissionsPolicyFeaturesDrift !== undefined) {
    const featuresDriftSection = renderPermissionsPolicyFeaturesDriftSection(permissionsPolicyFeaturesDrift);
    if (featuresDriftSection) {
      body = `${body.trimEnd()}\n\n${featuresDriftSection}`;
    }
  }

  return {
    classification,
    version,
    shouldCreatePr: true,
    createPr: true,
    title,
    labels,
    removeLabels,
    shouldAutoMerge,
    autoMerge: shouldAutoMerge,
    shouldFailJob,
    failJob: shouldFailJob,
    testsPassed: effectiveTestsPassed,
    failedTests: resolvedFailedTests,
    hasAppToken: isAppTokenAvailable,
    warnings,
    body,
  };
}

export { planPullRequest as buildPrPlan, planPullRequest as createPrPlan };

/**
 * CLI 引数を解析する
 *
 * @param {string[]} argv - process.argv
 * @returns {Record<string, string | boolean>} 解析されたオプション
 */
function parseArgs(argv) {
  const a = {};
  for (let i = 2; i < argv.length; i++) {
    if (argv[i].startsWith('--')) {
      a[argv[i].slice(2)] = argv[i + 1]?.startsWith('--') ? true : argv[++i];
    }
  }
  return a;
}

function main() {
  const args = parseArgs(process.argv);
  const classification = args.classification || process.env.CLASSIFICATION || 'none';
  const version = args.version || process.env.VERSION || '';
  const testsPassed = args['tests-passed'] ?? process.env.TESTS_PASSED ?? 'true';
  const autoMerge = args['auto-merge'] ?? process.env.AUTO_MERGE ?? 'false';
  const hasAppToken = args['has-app-token'] ?? process.env.HAS_APP_TOKEN ?? 'true';

  const diffMdPath = args['diff-md'];
  const testLogPath = args['test-log'];
  const vitestJsonPath = args['vitest-json'];
  const buildReportPath = args['build-report'];

  const diffMarkdown = diffMdPath && fs.existsSync(diffMdPath) ? fs.readFileSync(diffMdPath, 'utf-8') : '';
  const testOutput = testLogPath && fs.existsSync(testLogPath) ? fs.readFileSync(testLogPath, 'utf-8') : '';
  const vitestReport =
    vitestJsonPath && fs.existsSync(vitestJsonPath)
      ? JSON.parse(fs.readFileSync(vitestJsonPath, 'utf-8'))
      : null;

  let distroMapDrift = null;
  let permissionsPolicyFeaturesDrift;
  if (buildReportPath) {
    // --build-report 指定時はキー欠落・読込失敗でも「記録なし」を出せるよう null を既定にする
    permissionsPolicyFeaturesDrift = null;
    if (typeof buildReportPath === 'string' && fs.existsSync(buildReportPath)) {
      try {
        const rep = JSON.parse(fs.readFileSync(buildReportPath, 'utf-8'));
        if (rep && typeof rep === 'object' && !Array.isArray(rep)) {
          if (rep.distroMapDrift && typeof rep.distroMapDrift === 'object') {
            distroMapDrift = rep.distroMapDrift;
          }
          if (
            rep.permissionsPolicyFeaturesDrift &&
            typeof rep.permissionsPolicyFeaturesDrift === 'object' &&
            !Array.isArray(rep.permissionsPolicyFeaturesDrift)
          ) {
            permissionsPolicyFeaturesDrift = rep.permissionsPolicyFeaturesDrift;
          }
        }
      } catch {
        // 読み込みまたはパース失敗時は null のまま
      }
    }
  }

  const plan = planPullRequest({
    classification,
    version,
    testsPassed,
    autoMerge,
    hasAppToken,
    diffMarkdown,
    testOutput,
    vitestReport,
    distroMapDrift,
    permissionsPolicyFeaturesDrift,
  });

  for (const w of plan.warnings) {
    console.log(`::warning::${w}`);
  }

  if (args['out-body']) {
    fs.writeFileSync(args['out-body'], plan.body, 'utf-8');
  }
  if (args['out-json']) {
    fs.writeFileSync(args['out-json'], `${JSON.stringify(plan, null, 2)}\n`, 'utf-8');
  }

  if (process.env.GITHUB_OUTPUT) {
    const outLines = [
      `should_create_pr=${plan.shouldCreatePr}`,
      `should_auto_merge=${plan.shouldAutoMerge}`,
      `should_fail_job=${plan.shouldFailJob}`,
      `tests_passed=${plan.testsPassed}`,
      `has_app_token=${plan.hasAppToken}`,
      `title=${plan.title}`,
      `labels=${plan.labels.join(',')}`,
      `remove_labels=${plan.removeLabels.join(',')}`,
    ];
    fs.appendFileSync(process.env.GITHUB_OUTPUT, `${outLines.join('\n')}\n`);
  }

  console.error(
    `[pr-plan] classification=${plan.classification} shouldCreatePr=${plan.shouldCreatePr} labels=${plan.labels.join(',')} shouldAutoMerge=${plan.shouldAutoMerge} shouldFailJob=${plan.shouldFailJob}`
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main();
}
