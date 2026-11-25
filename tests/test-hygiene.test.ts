/**
 * テストの衛生検査（v1.8.0 T01）
 *
 * DB だけの自動リリース（manifest の版に 4 つ目の番号が付く・同梱 DB の中身が変わる）でテストが落ちないよう、
 * (1) 許可リスト外のテストが同梱 DB（src/detection/advisory-db.json）を読まないこと
 * (2) 許可リスト外のテストに、現在の package.json の版の文字列が直接書かれていないこと
 * を検査する。検査が機能すること（違反を置くと落ちること）も、一時ディレクトリに違反を置いて確かめる。
 */
import { afterAll, afterEach, beforeAll, beforeEach, describe, expect, it } from 'vitest';
import * as fs from 'fs';
import * as os from 'os';
import * as path from 'path';
import { readPackageVersion, REPO_ROOT } from './helpers/release-version';
import {
  BUNDLED_DB_READ_ALLOWLIST,
  findBundledAdvisoryDbReads,
  findVersionAllowMarks,
  findVersionLiterals,
  formatViolations,
  listTestSourceFiles,
  scanTestHygiene,
  TECHNOLOGY_VERSION_ALLOW_MARK,
  VERSION_LITERAL_ALLOWLIST,
} from './helpers/test-hygiene';

// この検査ファイル自身が検査に引っかからないよう、同梱 DB のファイル名は組み立てて使う
const BUNDLED_DB_FILE = ['advisory-db', 'json'].join('.');
const FIXTURE_DB_FILE = ['advisory-db', 'fixture', 'json'].join('.');

const version = readPackageVersion();

describe('test-hygiene: リポジトリのテストの検査', () => {
  it('検査の対象に tests/ の .ts と .mjs が含まれ、人が取得したスナップショットは含まれないこと', () => {
    const files = listTestSourceFiles(REPO_ROOT);
    expect(files).toContain('tests/test-hygiene.test.ts');
    expect(files).toContain('tests/advisory-pipeline.test.mjs');
    expect(files.some((f) => f.startsWith('tests/fixtures/snapshots/'))).toBe(false);
  });

  it('許可リストのファイルは実在し、同梱 DB を読んでよいのは advisory-db-invariants.test.ts を含む許可リストだけであること', () => {
    expect(BUNDLED_DB_READ_ALLOWLIST).toContain('tests/advisory-db-invariants.test.ts');
    for (const rel of [...BUNDLED_DB_READ_ALLOWLIST, ...VERSION_LITERAL_ALLOWLIST]) {
      expect(fs.existsSync(path.join(REPO_ROOT, rel)), `${rel} が存在しません`).toBe(true);
    }
  });

  it('(1) 許可リスト外のテストが、同梱 DB（src/detection/advisory-db.json）を読んでいないこと', () => {
    const violations = scanTestHygiene({ rootDir: REPO_ROOT, version }).filter((v) => v.rule === 'bundled-advisory-db');
    expect(violations, formatViolations(violations)).toEqual([]);
  });

  it('(2) 許可リスト外のテストに、現在の package.json の版の文字列が直接書かれていないこと', () => {
    const violations = scanTestHygiene({ rootDir: REPO_ROOT, version }).filter((v) => v.rule === 'current-version-literal');
    expect(violations, formatViolations(violations)).toEqual([]);
  });
});

describe('test-hygiene: 検査が機能すること（違反を置いた一時ディレクトリ）', () => {
  let tmpRoot = '';

  const writeTestFile = (rel: string, content: string): void => {
    const abs = path.join(tmpRoot, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf-8');
  };

  beforeAll(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'test-hygiene-'));
  });

  afterAll(() => {
    if (tmpRoot) fs.rmSync(tmpRoot, { recursive: true, force: true });
  });

  it('違反の無い一時ディレクトリでは、違反が 0 件であること（陰性）', () => {
    writeTestFile(
      'tests/clean.test.ts',
      [
        `import fixtureDb from './fixtures/${FIXTURE_DB_FILE}';`,
        `import { readPackageVersion } from './helpers/release-version';`,
        `describe('v${version} T01: 題名の中の版の言及は対象にしない', () => {`,
        `  // コメントの中の版の言及（例: ${version}.1）も対象にしない`,
        `  it('x', () => { expect(readPackageVersion()).toBe(pkg.version); });`,
        `});`,
        `const changedFiles = ['src/detection/${BUNDLED_DB_FILE}', 'public/manifest.json'];`,
        '',
      ].join('\n')
    );
    const violations = scanTestHygiene({ rootDir: tmpRoot, version });
    expect(violations, formatViolations(violations)).toEqual([]);
  });

  it('(1) 許可リスト外に同梱 DB を import するテストを置くと、違反として検出されること（陽性）', () => {
    writeTestFile('tests/bad-db-import.test.ts', `import db from '../src/detection/${BUNDLED_DB_FILE}';\n`);
    const violations = scanTestHygiene({ rootDir: tmpRoot, version });
    expect(violations.some((v) => v.file === 'tests/bad-db-import.test.ts' && v.rule === 'bundled-advisory-db')).toBe(true);
  });

  it('(1) fs.readFileSync と path.join で同梱 DB を読むテスト（引数が複数行）も、違反として検出されること（陽性）', () => {
    writeTestFile(
      'tests/nested/bad-db-read.test.mjs',
      [
        `const db = JSON.parse(`,
        `  fs.readFileSync(path.join(rootDir, 'src', 'detection', '${BUNDLED_DB_FILE}'), 'utf-8')`,
        `);`,
        `const db2 = JSON.parse(fs.readFileSync(`,
        `  'src/detection/${BUNDLED_DB_FILE}',`,
        `  'utf-8'));`,
        `const db3 = await import('../../src/detection/${BUNDLED_DB_FILE}');`,
        '',
      ].join('\n')
    );
    const violations = scanTestHygiene({ rootDir: tmpRoot, version }).filter(
      (v) => v.file === 'tests/nested/bad-db-read.test.mjs' && v.rule === 'bundled-advisory-db'
    );
    // 3 か所（path.join の部品・readFileSync の引数・動的 import）すべてが検出されること
    expect(violations.map((v) => v.line)).toEqual(expect.arrayContaining([2, 5, 7]));
  });

  it('(1) 同じ内容でも、許可リストのファイルなら違反にならないこと（陰性）', () => {
    const allowed = BUNDLED_DB_READ_ALLOWLIST[0];
    writeTestFile(allowed, `import db from '../src/detection/${BUNDLED_DB_FILE}';\n`);
    const violations = scanTestHygiene({ rootDir: tmpRoot, version });
    expect(violations.some((v) => v.file === allowed)).toBe(false);
  });

  it('(2) 許可リスト外に現在の版を直接書いたテストを置くと、違反として検出されること（陽性）', () => {
    const [major, minor, patch] = version.split('.');
    writeTestFile(
      'tests/bad-version.test.ts',
      [
        `expect(pkg.version).toBe('${version}');`,
        `expect(manifest.version).toBe("${version}.1");`,
        `expect(tag).toBe(\`v${version}\`);`,
        `expect(manifest.version).toMatch(/^${major}\\.${minor}\\.${patch}(\\.\\d+)?$/);`,
        '',
      ].join('\n')
    );
    const violations = scanTestHygiene({ rootDir: tmpRoot, version }).filter(
      (v) => v.file === 'tests/bad-version.test.ts' && v.rule === 'current-version-literal'
    );
    expect(violations.map((v) => v.line).sort()).toEqual([1, 2, 3, 4]);
  });

  it('(2) 許可リストに入れたファイルは、版の文字列があっても違反にならないこと（陰性）', () => {
    writeTestFile('tests/allowed-version.test.ts', `expect(x).toBe('${version}');\n`);
    const violations = scanTestHygiene({
      rootDir: tmpRoot,
      version,
      versionAllowlist: ['tests/allowed-version.test.ts'],
    });
    expect(violations.some((v) => v.file === 'tests/allowed-version.test.ts')).toBe(false);
  });

  it('スナップショットのディレクトリ（tests/fixtures/snapshots/）に置いたものは、検査の対象外であること（陰性）', () => {
    writeTestFile('tests/fixtures/snapshots/site.example.test/data.mjs', `export const v = '${version}';\nimport db from '../src/detection/${BUNDLED_DB_FILE}';\n`);
    const violations = scanTestHygiene({ rootDir: tmpRoot, version });
    expect(violations.some((v) => v.file.startsWith('tests/fixtures/snapshots/'))).toBe(false);
  });
});

describe('test-hygiene: 判定の境界', () => {
  it('版の文字列の検出は、別の版（先頭・末尾に数字が続くもの）を誤検出しないこと', () => {
    const [major, minor, patch] = version.split('.').map(Number);
    const longer = `${major}.${minor}.${patch}0`;
    const prefixed = `1${major}.${minor}.${patch}`;
    const other = `${major}.${minor}.${patch + 1}`;
    expect(findVersionLiterals(`x('${longer}'); y('${prefixed}'); z('${other}');`, version)).toEqual([]);
    expect(findVersionLiterals(`x('${version}');`, version)).toHaveLength(1);
  });

  it('同梱 DB の検出は、固定 DB（advisory-db.fixture.json）の読み込みを誤検出しないこと', () => {
    expect(findBundledAdvisoryDbReads(`import f from './fixtures/${FIXTURE_DB_FILE}';`)).toEqual([]);
    expect(findBundledAdvisoryDbReads(`fs.readFileSync(path.join(__dirname, 'fixtures', '${FIXTURE_DB_FILE}'))`)).toEqual([]);
    expect(findBundledAdvisoryDbReads(`import f from '../src/detection/${BUNDLED_DB_FILE}';`)).toHaveLength(1);
  });
});

// ---------------------------------------------------------------------------
// v1.8.3 T06: 行ごとの印（H10・指示書 §5）
// 印の文字列は定数から組み立てる（この検査ファイル自身の行が印として拾われないようにする）
// ---------------------------------------------------------------------------
const MARK = `// ${TECHNOLOGY_VERSION_ALLOW_MARK}`;

/** package.json の版の次のパッチ版（版上げの前に、上げた後の版でも検査が通ることを確かめるため。版の文字列を直接書かない） */
const nextPatchOf = (v: string): string => {
  const [major, minor, patch] = v.split('.').map(Number);
  return `${major}.${minor}.${patch + 1}`;
};

/** tests/advisory.test.ts の、AngularJS の最終版を照合する行の目印 */
const ANGULAR_CALL = "matchOfflineAdvisories('AngularJS'";

describe('T06: 行ごとの印（リポジトリのテスト）', () => {
  it('H10・C30: ファイル単位の許可リスト VERSION_LITERAL_ALLOWLIST は空のままであること', () => {
    expect(VERSION_LITERAL_ALLOWLIST).toEqual([]);
  });

  it('印の書式は「hygiene-allow: technology-version」で固定であること（夜間スクリプトの版上げの検査と同じ文字列）', () => {
    expect(TECHNOLOGY_VERSION_ALLOW_MARK).toBe(['hygiene-allow:', 'technology-version'].join(' '));
  });

  it('(3) リポジトリのテストの印は、すべて理由があり、印の行に版の文字列があること（version-allow-mark の違反が 0 件）', () => {
    const violations = scanTestHygiene({ rootDir: REPO_ROOT, version }).filter((v) => v.rule === 'version-allow-mark');
    expect(violations, formatViolations(violations)).toEqual([]);
  });

  it('tests/advisory.test.ts の AngularJS の最終版を照合する行に、理由つきの印があること（§5）', () => {
    const source = fs.readFileSync(path.join(REPO_ROOT, 'tests', 'advisory.test.ts'), 'utf-8');
    const lines = source.split('\n');
    const angularMarks = findVersionAllowMarks(source).filter((m) => lines[m.line - 1].includes(ANGULAR_CALL));
    expect(angularMarks.length, 'AngularJS を照合する行に印がありません').toBeGreaterThan(0);
    for (const m of angularMarks) {
      expect(m.reason).toContain('AngularJS');
      expect(m.hasVersionLiteral).toBe(true);
    }
  });

  it('陽性: 現在の版でも、次のパッチ版（版上げの後の版）でも、current-version-literal の違反が 0 件であること', () => {
    for (const v of [version, nextPatchOf(version)]) {
      const violations = scanTestHygiene({ rootDir: REPO_ROOT, version: v }).filter((x) => x.rule === 'current-version-literal');
      expect(violations, `版 ${v}: ${formatViolations(violations)}`).toEqual([]);
    }
  });

  it('陰性: 印のある行の版で、印を見ない検出関数を使うと、その行が拾われること（印が実際に効いていることの確認）', () => {
    const source = fs.readFileSync(path.join(REPO_ROOT, 'tests', 'advisory.test.ts'), 'utf-8');
    const lines = source.split('\n');
    const mark = findVersionAllowMarks(source).find((m) => lines[m.line - 1].includes(ANGULAR_CALL));
    expect(mark).toBeDefined();
    const literal = lines[mark!.line - 1].match(/'(\d+\.\d+\.\d+)'/);
    expect(literal).not.toBeNull();
    expect(findVersionLiterals(source, literal![1]).map((h) => h.line)).toContain(mark!.line);
  });
});

describe('T06: 行ごとの印（一時ディレクトリ）', () => {
  let tmpRoot = '';

  const writeTestFile = (rel: string, content: string): void => {
    const abs = path.join(tmpRoot, ...rel.split('/'));
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content, 'utf-8');
  };

  const scan = () => scanTestHygiene({ rootDir: tmpRoot, version });
  /** そのファイル・その規則の違反の行番号（昇順） */
  const linesOf = (file: string, rule: string): number[] =>
    scan()
      .filter((v) => v.file === file && v.rule === rule)
      .map((v) => v.line)
      .sort((a, b) => a - b);

  beforeEach(() => {
    tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), 'test-hygiene-mark-'));
  });

  afterEach(() => {
    if (tmpRoot) fs.rmSync(tmpRoot, { recursive: true, force: true });
    tmpRoot = '';
  });

  it('陽性: 理由のある印の行は current-version-literal から外れ、印の違反にもならないこと', () => {
    writeTestFile('tests/marked.test.ts', `const r = match('Lib', '${version}', db); ${MARK} Lib の最終版\n`);
    const violations = scan();
    expect(violations, formatViolations(violations)).toEqual([]);
  });

  it('陽性: 正規表現でエスケープした形の版の行も、理由のある印で外れること', () => {
    const escaped = version.split('.').join('\\.');
    writeTestFile('tests/marked-re.test.ts', `expect(x).toMatch(/^${escaped}$/); ${MARK} Lib の最終版\n`);
    const violations = scan();
    expect(violations, formatViolations(violations)).toEqual([]);
  });

  it('陰性: 同じファイルの印の無い行は、引き続き検出されること', () => {
    writeTestFile(
      'tests/mixed.test.ts',
      [`const r = match('Lib', '${version}', db); ${MARK} Lib の最終版`, `expect(pkg.version).toBe('${version}');`, ''].join('\n')
    );
    expect(linesOf('tests/mixed.test.ts', 'current-version-literal')).toEqual([2]);
    expect(linesOf('tests/mixed.test.ts', 'version-allow-mark')).toEqual([]);
  });

  it('陰性: 印はその行だけに効き、次の行は外さないこと', () => {
    writeTestFile('tests/next-line.test.ts', [`${MARK} Lib の最終版`, `expect(pkg.version).toBe('${version}');`, ''].join('\n'));
    // 1 行目は版の文字列が無いので印の違反、2 行目は版の直書きとして検出
    expect(linesOf('tests/next-line.test.ts', 'current-version-literal')).toEqual([2]);
    expect(linesOf('tests/next-line.test.ts', 'version-allow-mark')).toEqual([1]);
  });

  it('陰性: 理由の無い印（印だけ・後ろに空白だけ）は version-allow-mark の違反になり、その行の版も検出されること', () => {
    writeTestFile(
      'tests/no-reason.test.ts',
      [`const a = match('Lib', '${version}', db); ${MARK}`, `const b = match('Lib', '${version}', db); ${MARK}   `, ''].join('\n')
    );
    expect(linesOf('tests/no-reason.test.ts', 'version-allow-mark')).toEqual([1, 2]);
    expect(linesOf('tests/no-reason.test.ts', 'current-version-literal')).toEqual([1, 2]);
  });

  it('陰性: 版の文字列の無い行の印は version-allow-mark の違反になること', () => {
    writeTestFile('tests/no-literal.test.ts', `const name = 'Lib'; ${MARK} Lib の最終版\n`);
    expect(linesOf('tests/no-literal.test.ts', 'version-allow-mark')).toEqual([1]);
  });

  it('陰性: 版の文字列が印の理由の中にしかない行は、版の文字列の無い行として違反になること', () => {
    writeTestFile('tests/literal-in-reason.test.ts', `const name = 'Lib'; ${MARK} '${version}' は Lib の最終版\n`);
    expect(linesOf('tests/literal-in-reason.test.ts', 'version-allow-mark')).toEqual([1]);
  });

  it('陰性: 書式の違う印（ブロックコメント・続けて別の語）は印として扱わず、その行の版は検出されること', () => {
    const mark = TECHNOLOGY_VERSION_ALLOW_MARK;
    const source = [
      `const a = match('Lib', '${version}', db); /* ${mark} Lib の最終版 */`,
      `const b = match('Lib', '${version}', db); // ${mark}s Lib の最終版`,
      '',
    ].join('\n');
    writeTestFile('tests/other-format.test.ts', source);
    expect(linesOf('tests/other-format.test.ts', 'current-version-literal')).toEqual([1, 2]);
    expect(findVersionAllowMarks(source)).toEqual([]);
  });

  it('陰性: 同梱 DB の検査には印を使わないこと（印のある行でも bundled-advisory-db の違反になる）', () => {
    writeTestFile(
      'tests/db-marked.test.ts',
      `import db from '../src/detection/${BUNDLED_DB_FILE}'; const v = '${version}'; ${MARK} Lib の最終版\n`
    );
    expect(linesOf('tests/db-marked.test.ts', 'bundled-advisory-db')).toEqual([1]);
    expect(linesOf('tests/db-marked.test.ts', 'current-version-literal')).toEqual([]);
  });

  it('複数: 1 つのファイルの複数の印がそれぞれの行に効き、別のファイルの印はほかのファイルに効かないこと', () => {
    writeTestFile(
      'tests/multi-a.test.ts',
      [
        `const a = match('LibA', '${version}', db); ${MARK} LibA の最終版`,
        `expect(pkg.version).toBe('${version}');`,
        `const b = match('LibB', "${version}", db); ${MARK} LibB の最終版`,
        `const c = match('LibC', '${version}', db); ${MARK}`,
        '',
      ].join('\n')
    );
    writeTestFile('tests/multi-b.test.ts', `const a = match('LibA', '${version}', db);\n`);
    expect(linesOf('tests/multi-a.test.ts', 'current-version-literal')).toEqual([2, 4]);
    expect(linesOf('tests/multi-a.test.ts', 'version-allow-mark')).toEqual([4]);
    expect(linesOf('tests/multi-b.test.ts', 'current-version-literal')).toEqual([1]);
  });

  it('findVersionAllowMarks は、印の行番号・理由（前後の空白を除く）・版の文字列の有無を返すこと', () => {
    const source = [`const x = 1;`, `const a = match('Lib', '${version}', db); ${MARK}   Lib の最終版  `, `const b = 'Lib'; ${MARK}`, ''].join('\n');
    expect(findVersionAllowMarks(source)).toEqual([
      { line: 2, reason: 'Lib の最終版', hasVersionLiteral: true },
      { line: 3, reason: '', hasVersionLiteral: false },
    ]);
  });
});
