/**
 * v1.8.3 T06: 版上げと文書の受け入れテスト（DETECTION_SPECIFICATION・MAINTENANCE_GUIDE・README・PRIVACY_POLICY）
 *
 * 設計メモ: docs/dev/v1.8.3/design/T06.md
 *
 * - DETECTION_SPECIFICATION の SEC-PERM-02〜05 の定義の行が、実装（checkHttpHeaders）の status / severity と一致すること。
 *   SEC-PERM-02 の行に強い権限 9 つ（H5）、SEC-PERM-05 の行に機能名の一覧の出典と「認識しない可能性」（H4）があること
 * - MAINTENANCE_GUIDE に、機能名の一覧の更新手順（週次の照合・人が一次資料で確かめて更新・自動では書き換えない）、
 *   サイズの監視（空白なしの大きさ・前回との差）、衛生チェックの行ごとの印（書式・理由が必須・許可リストは空）が書かれていること
 * - README の目次の「機能一覧」のリンク先が、見出しの版に合っていること
 * - PRIVACY_POLICY は、読むヘッダーも通信も増えないので変えない（設計メモ「仕様の解釈」）。読むヘッダーが増えていないことを確かめる
 *
 * 版の一致（package.json・lock・manifest・RULES_VERSION・予備の文字列・バッジ・README の見出し・仕様書の対象バージョン）は、
 * 既存の spec-integrity.test.ts・release-docs.test.ts・release-version.test.ts・advisory-db-invariants.test.ts が package.json の版で確かめる。
 * このファイルには版の文字列を書かない（test-hygiene が検査する）。文面の一字一句は確かめず、要点（語・ID・ファイル名）だけを確かめる。
 */
import { describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import { ALLOWED_RESPONSE_HEADERS } from '../src/background/service-worker';
import { checkHttpHeaders } from '../src/security/headers';
import { PERMISSIONS_POLICY_FEATURES_SOURCE_URL } from '../src/shared/permissions-policy-features';
import type { SecurityCheckResult } from '../src/shared/types';
import { readPackageVersion, REPO_ROOT } from './helpers/release-version';
import { TECHNOLOGY_VERSION_ALLOW_MARK } from './helpers/test-hygiene';

const version = readPackageVersion();
const read = (rel: string): string => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8');
const linesOf = (text: string): string[] => text.split('\n');

/** 見出し（`#`〜`###`）で区切った節のうち、needle を含む節（`####` 以下は同じ節）を連結して返す。無ければ空文字 */
function sectionsContaining(text: string, needle: string): string {
  return text
    .split(/\n(?=#{1,3}\s)/)
    .filter((p) => p.includes(needle))
    .join('\n');
}

/** 強い権限（H5）。SEC-PERM-02 の対象 */
const POWERFUL_FEATURES = ['camera', 'microphone', 'geolocation', 'payment', 'usb', 'hid', 'serial', 'bluetooth', 'display-capture'];

const URL_HTTPS = 'https://pp.example.test/';
const runPP = (value: string): SecurityCheckResult[] => checkHttpHeaders({ 'permissions-policy': [value] }, URL_HTTPS, true);

/** 各 ID を出す Permissions-Policy の値（T03 の確認ページと同じ書き方） */
const TRIGGERS: Record<string, string> = {
  'SEC-PERM-02': 'camera=*',
  'SEC-PERM-03': "camera=('self')",
  'SEC-PERM-04': 'camera=https://a.example.test',
  'SEC-PERM-05': 'document-domain=()',
};

/** 仕様書の、ID の定義の行（「- `ID` (`status` / `severity`): …」の形） */
const definitionLines = (spec: string, id: string): string[] =>
  linesOf(spec).filter((l) => new RegExp(`^\\s*-\\s*\`${id}\`\\s*\\(`).test(l));

/** 定義の行の「(`status` / `severity`)」を読む */
const parseStatusSeverity = (line: string): { status: string; severity: string } | null => {
  const m = line.match(/\(`([a-z-]+)`\s*\/\s*`([a-z-]+)`\)/);
  return m ? { status: m[1], severity: m[2] } : null;
};

describe('T06: 検査の補助関数の確認', () => {
  it('definitionLines は「- `ID` (」で始まる行だけを返し、本文中の言及は返さないこと', () => {
    const t = ['- `SEC-X-01` (`info` / `info`): a', '本文で `SEC-X-01` に触れる', '  - `SEC-X-01` (`warning` / `low`): b'].join('\n');
    expect(definitionLines(t, 'SEC-X-01')).toHaveLength(2);
  });

  it('parseStatusSeverity は「(`status` / `severity`)」を読み、無ければ null を返すこと', () => {
    expect(parseStatusSeverity('- `A` (`warning` / `low`): x')).toEqual({ status: 'warning', severity: 'low' });
    expect(parseStatusSeverity('- `A`: x')).toBeNull();
  });

  it('各 ID を出す値は、実装で実際にその ID を出すこと（前提の確認）', () => {
    for (const [id, value] of Object.entries(TRIGGERS)) {
      expect(runPP(value).some((c) => c.checkId === id), `${value} で ${id} が出ません`).toBe(true);
    }
  });
});

describe('T06: DETECTION_SPECIFICATION（Permissions-Policy の ID と重さが実装と一致）', () => {
  const spec = read('docs/DETECTION_SPECIFICATION.md');

  it.each(Object.keys(TRIGGERS))('%s の定義の行がちょうど 1 つあり、status / severity が実装と一致すること', (id) => {
    const lines = definitionLines(spec, id);
    expect(lines.length, `${id} の定義の行が ${lines.length} 行です`).toBe(1);
    const doc = parseStatusSeverity(lines[0]);
    expect(doc, `${id} の行に (\`status\` / \`severity\`) がありません`).not.toBeNull();
    const actual = runPP(TRIGGERS[id]).filter((c) => c.checkId === id);
    expect(actual).toHaveLength(1);
    expect(doc).toEqual({ status: actual[0].status, severity: actual[0].severity });
  });

  it('SEC-PERM-02 の行に、強い権限 9 つがすべて書かれていること（H5）', () => {
    const line = definitionLines(spec, 'SEC-PERM-02')[0] ?? '';
    for (const f of POWERFUL_FEATURES) {
      expect(line, `SEC-PERM-02 の行に ${f} がありません`).toContain(`\`${f}\``);
    }
  });

  it('SEC-PERM-04 の行に、指定全体が無視される場合と、その項目だけが無視される場合の両方が書かれていること（H3）', () => {
    const line = definitionLines(spec, 'SEC-PERM-04')[0] ?? '';
    expect(line).toContain('指定全体');
    expect(line).toContain('項目だけ');
  });

  it('SEC-PERM-05 の行に、廃止（Retired）と一覧に無い名前が対象で、Proposed・Experimental は指摘しないことが書かれていること（H4）', () => {
    const line = definitionLines(spec, 'SEC-PERM-05')[0] ?? '';
    expect(line).toContain('Retired');
    expect(line).toContain('Proposed');
    expect(line).toContain('Experimental');
  });

  it('陰性（H4）: SEC-PERM-05 の行は、一覧に無い名前を「無効」と断定せず「認識しない可能性」と書くこと', () => {
    const line = definitionLines(spec, 'SEC-PERM-05')[0] ?? '';
    expect(line).toContain('認識しない可能性');
    expect(line).not.toMatch(/無効です|無効な機能名です/);
  });

  it('機能名の一覧のファイルと出典 URL（features.md）が、SEC-PERM-05 と同じ節に書かれていること（H6）', () => {
    const section = sectionsContaining(spec, '`SEC-PERM-05`');
    expect(section, 'SEC-PERM-05 を書いた節がありません').not.toBe('');
    expect(section).toContain('src/shared/permissions-policy-features.json');
    expect(section).toContain(PERMISSIONS_POLICY_FEATURES_SOURCE_URL);
  });
});

describe('T06: MAINTENANCE_GUIDE（機能名の一覧の更新手順）', () => {
  const section = sectionsContaining(read('docs/MAINTENANCE_GUIDE.md'), 'scripts/advisories/check-permissions-policy-features.mjs');

  it('週次の照合のスクリプトと、一覧のファイルが同じ節に書かれていること', () => {
    expect(section, 'check-permissions-policy-features.mjs を書いた節がありません').not.toBe('');
    expect(section).toContain('src/shared/permissions-policy-features.json');
    expect(section).toContain('features.md');
  });

  it('照合の結果の置き場（build-report.json の permissionsPolicyFeaturesDrift）が書かれていること', () => {
    expect(section).toContain('permissionsPolicyFeaturesDrift');
  });

  it('人が一次資料で確かめて一覧を直し、確認日（checkedAt）を更新することが書かれていること', () => {
    expect(section).toContain('一次資料');
    expect(section).toMatch(/人が/);
    expect(section).toContain('checkedAt');
  });

  it('照合は一覧を自動では書き換えないことが書かれていること（H6）', () => {
    expect(section).toMatch(/(?:自動では|自動で)書き換え(?:ません|ない)|書き換えません/);
  });
});

describe('T06: MAINTENANCE_GUIDE（サイズの監視）', () => {
  const section = sectionsContaining(read('docs/MAINTENANCE_GUIDE.md'), 'scripts/ci/check-size.mjs');

  it('DB の大きさを空白なし（JSON.stringify の出力）で判定することが書かれていること（H9）', () => {
    expect(section).toContain('JSON.stringify');
    expect(section).toContain('空白');
  });

  it('前回の DB との差（--base-db・--md）が DB 更新の PR の本文に出ることが書かれていること（H9）', () => {
    expect(section).toContain('--base-db');
    expect(section).toContain('--md');
  });

  it('陰性: 上限の値（DB 2 MiB・dist 3 MiB）の記載が残っていること', () => {
    expect(section).toMatch(/2\s*(MB|MiB)/);
    expect(section).toMatch(/3\s*(MB|MiB)/);
  });
});

describe('T06: MAINTENANCE_GUIDE（衛生チェックの行ごとの印）', () => {
  const section = sectionsContaining(read('docs/MAINTENANCE_GUIDE.md'), 'tests/test-hygiene.test.ts');

  it('印の書式（行末の二重スラッシュのコメント）が、そのままの文字列で書かれていること（H10・§5）', () => {
    expect(section).toContain(`// ${TECHNOLOGY_VERSION_ALLOW_MARK}`);
  });

  it('印には理由（何の版か）が必須で、ファイル単位の許可リスト VERSION_LITERAL_ALLOWLIST には入れないことが書かれていること', () => {
    expect(section).toContain('理由');
    expect(section).toContain('VERSION_LITERAL_ALLOWLIST');
  });
});

describe('T06: README（目次の版）', () => {
  it('目次の「機能一覧」のリンクの文字と行き先が、package.json の版の見出しに合っていること', () => {
    const toc = linesOf(read('README.md')).filter((l) => /^\s*-\s*\[機能一覧/.test(l));
    expect(toc.length, 'README の目次に「機能一覧」がありません').toBeGreaterThan(0);
    const anchor = `#機能一覧-v${version.split('.').join('')}`;
    for (const l of toc) {
      expect(l).toContain(`[機能一覧 (v${version})]`);
      expect(l).toContain(`(${anchor})`);
    }
  });
});

describe('T06: PRIVACY_POLICY を変えない根拠（読むヘッダーが増えていない）', () => {
  it('陰性: 旧ヘッダー Feature-Policy と Permissions-Policy-Report-Only を読み取りに加えていないこと（指示書 §1「やらないこと」）', () => {
    expect(ALLOWED_RESPONSE_HEADERS.has('permissions-policy')).toBe(true);
    expect(ALLOWED_RESPONSE_HEADERS.has('feature-policy')).toBe(false);
    expect(ALLOWED_RESPONSE_HEADERS.has('permissions-policy-report-only')).toBe(false);
  });
});
