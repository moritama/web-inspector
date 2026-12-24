/**
 * T05（版上げ・文書）の受け入れテスト（指示書 §5.3・§6 T05・H3）
 *
 * - PRIVACY_POLICY の第 2 章・第 3 章に、シークレットウィンドウの扱い（H3）が日本語と英語で書かれていること
 *   （履歴に保存しない・ヘッダーはメモリだけでタブを閉じるか拡張が止まると消える・既定では動かず利用者が許可したときだけ動く）
 * - THIRD_PARTY_NOTICES の「加工の有無」から末尾の括弧書き「（加工）」が無くなり、ほかの行と同じ「…しています」の文であること。
 *   Ubuntu（CC BY-SA 4.0）は加工していることが分かる書き方のまま。Debian の節は変わらないこと
 * - README と MAINTENANCE_GUIDE に、提出（submit）の失敗時の手順と、版上げ中に開いた DB 更新の PR の扱いがあること。
 *   MAINTENANCE_GUIDE に、PR の本文の「機能名の一覧の照合」の節の読み方（結果の 4 通り）があること
 * - DETECTION_SPECIFICATION の SEC-PERM-04 の行に H8、Reporting-Endpoints の節に H7 の扱いがあること
 * - リンク検査（scripts/check-links.mjs）が通り、check-links が見ない PRIVACY_POLICY・THIRD_PARTY_NOTICES の相対リンクも実在すること
 * - 衛生チェック: 印の無い「次のパッチ版」の直書きが検出されること（版上げの前でも後でも、版の直書きを拾えることの確認）
 *
 * 版の一致（package.json・lock・manifest・RULES_VERSION・予備の文字列・バッジ・README の見出し・仕様書の対象バージョン）は、
 * 既存の spec-integrity.test.ts・release-docs.test.ts・release-version.test.ts・release-docs-permissions-policy.test.ts が
 * package.json の版で確かめる。このファイルには版の文字列を書かない。文面は一字一句ではなく、要点の語だけを確かめる。
 */
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import * as dataSources from '../src/shared/data-sources';
import { BUNDLED_DATA_SOURCES } from '../src/shared/data-sources';
// @ts-expect-error scripts/advisories/pr-plan.mjs は型定義を持たない .mjs モジュール
import { renderPermissionsPolicyFeaturesDriftSection } from '../scripts/advisories/pr-plan.mjs';
import { readPackageVersion, REPO_ROOT } from './helpers/release-version';
import { formatViolations, scanTestHygiene } from './helpers/test-hygiene';

const read = (rel: string): string => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8').replace(/\r\n/g, '\n');

/** 「## 」で始まる章のうち、見出しが prefix で始まるものを返す（無ければ空文字） */
function chapter(markdown: string, prefix: string): string {
  return (
    markdown
      .split(/\n(?=## )/)
      .find((c) => c.startsWith(`## ${prefix}`)) ?? ''
  );
}

/** 見出し（`#`〜`###`）で区切った節のうち、needle を含む節（`####` 以下は同じ節）を連結して返す。無ければ空文字 */
function sectionsContaining(text: string, needle: string): string {
  return text
    .split(/\n(?=#{1,3}\s)/)
    .filter((p) => p.includes(needle))
    .join('\n');
}

/** 日本語（ひらがな・カタカナ・漢字）を含む行かどうか */
const hasJapanese = (line: string): boolean => /[\u3040-\u30ff\u4e00-\u9fff]/.test(line);

/** 条件をすべて満たす行が 1 つでもあるか */
const someLine = (lines: string[], patterns: RegExp[]): boolean => lines.some((l) => patterns.every((p) => p.test(l)));

// ---------------------------------------------------------------------------
// PRIVACY_POLICY（H3）
// ---------------------------------------------------------------------------
describe('T05: PRIVACY_POLICY にシークレットウィンドウの扱い（H3）が日本語と英語で書かれていること', () => {
  const pp = read('PRIVACY_POLICY.md');
  // H3・§5.3: 第 2 章・第 3 章（保存とデータ保持）に書く
  const body = `${chapter(pp, '2.')}\n${chapter(pp, '3.')}`;
  const lines = body.split('\n');
  const ja = lines.filter(hasJapanese);
  // 英語の文: 日本語を含まない行
  const en = lines.filter((l) => !hasJapanese(l));

  it('前提: 第 2 章と第 3 章がある', () => {
    expect(chapter(pp, '2.'), '「## 2.」の章がありません').not.toBe('');
    expect(chapter(pp, '3.'), '「## 3.」の章がありません').not.toBe('');
  });

  it('日本語: シークレットウィンドウで調べた結果は履歴に保存しない', () => {
    expect(someLine(ja, [/シークレット/, /履歴/, /保存しません/])).toBe(true);
  });

  it('英語: 調べた結果を、シークレットウィンドウでは履歴に保存しない', () => {
    expect(
      someLine(en, [/incognito/i, /history/i, /(not|never)\s+(be\s+)?(saved|stored)|does\s+not\s+(save|store)|doesn['’]t\s+(save|store)/i])
    ).toBe(true);
  });

  it('日本語: シークレットのタブのヘッダーはメモリだけに持ち、タブを閉じるか拡張機能が止まると消える', () => {
    expect(someLine(ja, [/シークレット/, /ヘッダー/, /メモリ/, /タブを閉じ/, /拡張機能[^。]*(停止|止ま)/])).toBe(true);
  });

  it('英語: シークレットのタブのヘッダーはメモリだけに持ち、タブを閉じるか拡張機能が止まると消える', () => {
    expect(
      someLine(en, [
        /incognito/i,
        /header/i,
        /memory/i,
        /tab\s+is\s+closed|clos(e|ing)\s+the\s+tab/i,
        /extension[^.]*(stop|terminat)/i,
      ])
    ).toBe(true);
  });

  it('日本語: 既定ではシークレットウィンドウで動かず、「シークレット モードでの実行を許可する」を有効にしたときだけ動く', () => {
    expect(someLine(ja, [/シークレット モードでの実行を許可する/, /既定|デフォルト|初期設定/])).toBe(true);
  });

  it('英語: 既定ではシークレットウィンドウで動かず、「Allow in incognito」を有効にしたときだけ動く', () => {
    expect(someLine(en, [/Allow in incognito/i, /default/i])).toBe(true);
  });

  it('陰性: 通常のウィンドウの調査履歴の記載（端末内に保存・いつでも削除できる）は残っていること', () => {
    expect(pp).toMatch(/調査履歴[^\n]*保存/);
    expect(pp).toMatch(/inspection history/i);
    expect(chapter(pp, '3.')).toContain('chrome.storage.local');
  });

  it('陰性: manifest に incognito の指定を足していないこと（既定の spanning のまま。H2）', () => {
    const manifest = JSON.parse(read('public/manifest.json'));
    expect(Object.prototype.hasOwnProperty.call(manifest, 'incognito')).toBe(false);
  });

  it('作業者の環境を示す文字列（ローカルパス）を含まないこと', () => {
    expect(pp).not.toMatch(/\/Users\/|\/home\/[a-z]|C:\\Users\\/);
  });
});

// ---------------------------------------------------------------------------
// THIRD_PARTY_NOTICES（§5.3）
// ---------------------------------------------------------------------------

/** 見出し（## 〜 ####）に name を含む節を返す（third-party-notices.test.ts と同じ切り方）。無ければ null */
function sectionFor(markdown: string, name: string): string | null {
  const lines = markdown.split('\n');
  const start = lines.findIndex((l) => /^#{2,4}\s/.test(l) && l.includes(name));
  if (start === -1) return null;
  const level = (lines[start].match(/^#+/) as RegExpMatchArray)[0].length;
  let end = lines.length;
  for (let i = start + 1; i < lines.length; i++) {
    const m = lines[i].match(/^(#+)\s/);
    if (m && m[1].length <= level) {
      end = i;
      break;
    }
  }
  return lines.slice(start, end).join('\n');
}

const nameOf = (id: string): string => {
  const s = BUNDLED_DATA_SOURCES.find((x) => x.id === id);
  if (!s) throw new Error(`BUNDLED_DATA_SOURCES に ${id} がありません`);
  return s.name;
};

/**
 * Debian の節（変えない。§5.3「Debian の行は変えない」）。起点（f4444bd）の THIRD_PARTY_NOTICES.md と同じ内容。
 * Debian への問い合わせの返事で人が直すときは、このテストも合わせて直す。
 */
const DEBIAN_SECTION = [
  '### OSV.dev (Debian Security Tracker)',
  '',
  '- 出典URL: https://osv.dev/list?ecosystem=Debian',
  '- ライセンス: ライセンスの明記なし（出典のみ表示）',
  '- 同梱内容: CVE ごとの状態・修正版',
  '- 加工の有無: OSV.dev 経由で取得し、状態・修正版を抜き出して加工しています。',
].join('\n');

describe('T05: THIRD_PARTY_NOTICES の「加工の有無」の言い回し（§5.3）', () => {
  const notices = read('THIRD_PARTY_NOTICES.md');
  const kakouLines = notices.split('\n').filter((l) => /^\s*-\s*加工の有無\s*[:：]/.test(l));

  it('前提: 同梱データ（DB の 7 種類と、v1.8.6 T05 の WordPress のデータの 2 種類）の数だけ「加工の有無」の行がある', () => {
    // v1.8.6 T05: Wordfence Intelligence と MITRE の節が THIRD_PARTY_NOTICES.md に増える（設計メモ T05「期待値を変えた既存テスト」）
    const wp = (dataSources as unknown as { WORDPRESS_DATA_SOURCES?: readonly unknown[] }).WORDPRESS_DATA_SOURCES;
    expect(Array.isArray(wp), 'WORDPRESS_DATA_SOURCES が export されていません').toBe(true);
    expect(kakouLines).toHaveLength(BUNDLED_DATA_SOURCES.length + wp!.length);
  });

  it('陰性: 末尾の括弧書き「（加工）」「…、加工）」が、ファイルのどこにも無いこと', () => {
    expect(notices).not.toMatch(/加工\s*[）)]/);
  });

  it('各「加工の有無」の行が「…ています」の文であること（ほかの行と同じ言い回し）', () => {
    for (const l of kakouLines) {
      expect(l, l).toMatch(/ています/);
    }
  });

  it('KEV（CVE に印を付ける）と PSL（TypeScript に変換する）の行も、括弧書きなしの文で加工していることが分かること', () => {
    const kev = sectionFor(notices, nameOf('kev')) ?? '';
    const psl = sectionFor(notices, nameOf('psl')) ?? '';
    for (const [id, sec] of [
      ['kev', kev],
      ['psl', psl],
    ] as const) {
      const line = sec.split('\n').find((l) => /加工の有無/.test(l)) ?? '';
      expect(line, `${id} の加工の有無の行がありません`).not.toBe('');
      expect(line, id).not.toMatch(/[（(][^）)]*加工[^）)]*[）)]/);
      expect(line, id).toMatch(/ています/);
    }
    // PSL は MPL 2.0 の表示を生成ファイルに残していることを引き続き書く
    expect(psl).toContain('MPL 2.0');
  });

  it('Ubuntu（CC BY-SA 4.0）の行は、変更を加えていること（加工）とその部分も CC BY-SA 4.0 であることが分かるままであること', () => {
    const sec = sectionFor(notices, nameOf('ubuntu')) ?? '';
    const line = sec.split('\n').find((l) => /加工の有無/.test(l)) ?? '';
    expect(line).toMatch(/加工して|変更を加え/);
    expect(line).toContain('CC BY-SA 4.0');
  });

  it('陰性: Debian の節が変わっていないこと（ライセンスの明記なし・出典を表示）', () => {
    const sec = sectionFor(notices, nameOf('debian'));
    expect(sec).not.toBeNull();
    expect(sec!.trim()).toBe(DEBIAN_SECTION);
  });
});

// ---------------------------------------------------------------------------
// README・MAINTENANCE_GUIDE（§5.3）
// ---------------------------------------------------------------------------

/** 提出（submit）の失敗時の手順（§5.3 README の 1 つ目） */
function expectSubmitFailureProcedure(section: string): void {
  expect(section).toContain('release.yml');
  expect(section).toMatch(/提出|submit/i);
  expect(section).toMatch(/失敗/);
  expect(section).toMatch(/ダッシュボード/);
  expect(section).toMatch(/手動/);
  expect(section).toMatch(/gh run rerun\s+\S+\s+--failed/);
}

/** 版上げ中に開いた週次の DB 更新の PR の扱い（§5.3 README の 2 つ目） */
function expectWeeklyDbPrDuringRelease(section: string): void {
  expect(section).toContain('advisory-db-update.yml');
  expect(section).toMatch(/マージしない|マージしません/);
  expect(section).toMatch(/手動(で)?実行|Run workflow/);
  expect(section).toMatch(/作り直/);
}

describe('T05: README（提出の失敗時と、版上げ中の DB 更新の PR）', () => {
  const readme = read('README.md');

  it('release.yml の提出が失敗したときの手順（ダッシュボードで確かめて手動で提出、または gh run rerun <ID> --failed）があること', () => {
    const section = sectionsContaining(readme, 'gh run rerun');
    expect(section, 'README に gh run rerun を書いた節がありません').not.toBe('');
    expectSubmitFailureProcedure(section);
  });

  it('版上げの作業中に開いた週次の DB 更新の PR はマージせず、版の提出の後に advisory-db-update.yml を手動実行して作り直すことが書かれていること', () => {
    const section = sectionsContaining(readme, '作り直');
    expect(section, 'README に DB 更新の PR を作り直す手順の節がありません').not.toBe('');
    expectWeeklyDbPrDuringRelease(section);
  });
});

describe('T05: MAINTENANCE_GUIDE（提出の失敗時・DB 更新の PR・機能名の一覧の照合の節の読み方）', () => {
  const guide = read('docs/MAINTENANCE_GUIDE.md');

  it('release.yml の提出が失敗したときの手順があること', () => {
    const section = sectionsContaining(guide, 'gh run rerun');
    expect(section, '保守ガイドに gh run rerun を書いた節がありません').not.toBe('');
    expectSubmitFailureProcedure(section);
  });

  it('版上げの作業中に開いた週次の DB 更新の PR の扱いが書かれていること', () => {
    const section = sectionsContaining(guide, '作り直');
    expect(section, '保守ガイドに DB 更新の PR を作り直す手順の節がありません').not.toBe('');
    expectWeeklyDbPrDuringRelease(section);
  });

  it('PR の本文の「機能名の一覧の照合」の節の読み方に、pr-plan.mjs が出す結果の 4 通りがすべて書かれていること', () => {
    // 結果の文字列は実装（renderPermissionsPolicyFeaturesDriftSection）から取る（文書と実装のずれを防ぐ）
    const states: unknown[] = [
      { status: 'none' },
      { status: 'drift', added: [{ name: 'zz-synthetic-added', category: 'Proposed' }], removed: [], moved: [] },
      { status: 'unchecked', error: 'synthetic failure' },
      null,
    ];
    const labels = states.map((d) => {
      const md: string = renderPermissionsPolicyFeaturesDriftSection(d);
      const m = md.match(/結果:\s*\*\*([^*]+)\*\*/);
      expect(m, `結果の行がありません: ${md}`).not.toBeNull();
      return m![1];
    });
    expect(new Set(labels).size).toBe(4);

    const section = sectionsContaining(guide, '機能名の一覧の照合');
    expect(section, '保守ガイドに「機能名の一覧の照合」を書いた節がありません').not.toBe('');
    for (const label of labels) {
      expect(section, `「${label}」の読み方がありません`).toContain(label);
    }
    expect(section).toContain('permissionsPolicyFeaturesDrift');
    // ずれありのときに出る内訳
    expect(section).toContain('追加');
    expect(section).toContain('削除');
    expect(section).toContain('区分の移動');
  });
});

// ---------------------------------------------------------------------------
// DETECTION_SPECIFICATION（H7・H8）
// ---------------------------------------------------------------------------
describe('T05: DETECTION_SPECIFICATION（SEC-PERM-04 の条件と Reporting-Endpoints の扱い）', () => {
  const spec = read('docs/DETECTION_SPECIFICATION.md');
  const perm04 = spec.split('\n').filter((l) => /^\s*-\s*`SEC-PERM-04`\s*\(/.test(l));

  it('SEC-PERM-04 の定義の行（1 行）に、string は URL として解釈でき origin が opaque でないときだけ有効であること（H8）', () => {
    expect(perm04).toHaveLength(1);
    const line = perm04[0];
    expect(line).toMatch(/URL/);
    expect(line).toMatch(/origin|オリジン/i);
    expect(line).toMatch(/opaque|不透明/i);
  });

  it('SEC-PERM-04 の行に、`"self"` のように self を二重引用符で囲む書き方が対象になることが書かれていること（H8）', () => {
    expect(perm04[0] ?? '').toContain('"self"');
  });

  it('陰性: SEC-PERM-04 の行は断定しない（「可能性」）こと（§4.2・K3）', () => {
    expect(perm04[0] ?? '').toContain('可能性');
  });

  it('Reporting-Endpoints の扱い（値が string で絶対 URL として解釈できるものだけ・パラメーターは無視）が、report-to のチェックの節に書かれていること（H7）', () => {
    const section = sectionsContaining(spec, 'SEC-CSPX-REPORT-01');
    expect(section).not.toBe('');
    expect(section).toContain('Reporting-Endpoints');
    expect(section).toMatch(/絶対\s?URL/);
    expect(section).toMatch(/string|文字列/);
    expect(section).toMatch(/パラメーター/);
  });
});

// ---------------------------------------------------------------------------
// リンク検査（test:links）
// ---------------------------------------------------------------------------
describe('T05: リンク検査', () => {
  it('scripts/check-links.mjs（npm run test:links）が成功すること', () => {
    const res = spawnSync(process.execPath, [path.join(REPO_ROOT, 'scripts', 'check-links.mjs')], {
      cwd: REPO_ROOT,
      encoding: 'utf-8',
    });
    expect(res.status, `${res.stdout}\n${res.stderr}`).toBe(0);
  });

  it.each(['PRIVACY_POLICY.md', 'THIRD_PARTY_NOTICES.md'])(
    '%s の相対リンク（check-links の対象外）も、リポジトリの中の実在するファイルを指すこと',
    (rel) => {
      const text = read(rel);
      const re = /\]\((?!https?:|mailto:|#)([^)]+)\)/g;
      for (const m of text.matchAll(re)) {
        const target = m[1].split('#')[0].trim();
        if (!target) continue;
        expect(fs.existsSync(path.resolve(REPO_ROOT, target)), `${rel} -> ${target}`).toBe(true);
      }
    }
  );
});

// ---------------------------------------------------------------------------
// 衛生チェック（版上げの後の版でも、印の無い版の直書きが検出されること）
// ---------------------------------------------------------------------------
describe('T05: 衛生チェックが、版上げの前後の版の直書きを検出すること（陰性）', () => {
  const version = readPackageVersion();
  const nextPatch = (() => {
    const [a, b, c] = version.split('.').map(Number);
    return `${a}.${b}.${c + 1}`;
  })();
  const created: string[] = [];

  afterEach(() => {
    for (const d of created.splice(0)) fs.rmSync(d, { recursive: true, force: true });
  });

  it.each([
    ['package.json の版', version],
    ['次のパッチ版', nextPatch],
  ])('%s: 印の無い直書きは current-version-literal として検出されること', (_label, v) => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 't05-hygiene-')));
    created.push(dir);
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    fs.writeFileSync(path.join(dir, 'tests', 'bump.test.ts'), `expect(pkg.version).toBe('${v}');\n`, 'utf-8');
    const violations = scanTestHygiene({ rootDir: dir, version: v }).filter((x) => x.rule === 'current-version-literal');
    expect(violations.map((x) => x.file), formatViolations(violations)).toEqual(['tests/bump.test.ts']);
  });

  it('陽性: リポジトリのテストは、package.json の版でも次のパッチ版でも current-version-literal が 0 件であること', () => {
    for (const v of [version, nextPatch]) {
      const violations = scanTestHygiene({ rootDir: REPO_ROOT, version: v }).filter((x) => x.rule === 'current-version-literal');
      expect(violations, `版 ${v}: ${formatViolations(violations)}`).toEqual([]);
    }
  });
});
