/**
 * T05（版上げ・文書）の受け入れテスト（指示書 §5.2・§6 T05・H1〜H7）
 *
 * - README に他製品名（Wappalyzer）と「完全オフライン」が無く、冒頭で「調べた内容を外部へ送信しない」趣旨を書いていること
 * - README の「リリースの提出（submit）が失敗したとき」の節に、提出の承認待ちを取り消した・全体を再実行してしまったときの手順
 *   （ドラフトのリリースの zip を gh release download で取り、sha256 を shasum -a 256 で照らし合わせてダッシュボードから手動で提出する。
 *   またはタグとドラフトのリリースを消してから再実行する）があること
 * - README に、DB 更新の PR で CI が起動しないときの手順（gh pr close <番号> && gh pr reopen <番号>）があること
 * - MAINTENANCE_GUIDE に、上の 2 つの手順があること
 * - README の対応技術の一覧（spec:generate の生成部分）に、国内 CMS / EC の 9 つが出ること
 * - DETECTION_SPECIFICATION の SEC-PERM-02・04 の定義の行が H1〜H4 の条件と文面に合っていること。
 *   国内 CMS / EC について、検出だけで照合しないこと・EC-CUBE の meta はトークンを残さないことが（生成部分の外に）書かれていること
 * - CHROME_WEB_STORE_GUIDE の CMS の例に国内の製品があること
 * - PRIVACY_POLICY を変えなくてよいこと（新しいルールが集める情報の種類を増やしていないこと）
 * - 衛生チェック: 行ごとの印の無い「次のパッチ版」の直書きは検出され、印のある行は検出されないこと
 *
 * 版の一致（package.json・lock・manifest・RULES_VERSION・予備の文字列・バッジ・README の見出しと目次・仕様書の対象バージョン）は、
 * 既存の spec-integrity.test.ts・release-docs.test.ts・release-version.test.ts が package.json の版で確かめる。
 * リンク検査と「package.json の版・次のパッチ版の印の無い直書きの検出」は release-docs-privacy-notices.test.ts が確かめる。
 * このファイルには版の文字列を書かない。文面は一字一句ではなく、要点の語とコマンドの形だけを確かめる。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { ALL_TECHNOLOGY_RULES } from '../src/detection/rules';
import { readPackageVersion, REPO_ROOT } from './helpers/release-version';
import { formatViolations, scanTestHygiene, TECHNOLOGY_VERSION_ALLOW_MARK } from './helpers/test-hygiene';

const read = (rel: string): string => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8').replace(/\r\n/g, '\n');

/** 見出し（`#`〜`###`）で区切った節のうち、needle を含む節（`####` 以下は同じ節）を連結して返す。無ければ空文字 */
function sectionsContaining(text: string, needle: string): string {
  return text
    .split(/\n(?=#{1,3}\s)/)
    .filter((p) => p.includes(needle))
    .join('\n');
}

/** 指示書 §4.1・§4.2 の国内 CMS / ホステッド EC の 9 つ（T02・T03 で cms.json に入った ID） */
const DOMESTIC_CMS_IDS = ['ec-cube', 'movable-type', 'basercms', 'a-blog-cms'] as const;
const HOSTED_EC_IDS = ['colorme-shop', 'makeshop', 'futureshop', 'base-ec', 'stores'] as const;
const DOMESTIC_IDS: readonly string[] = [...DOMESTIC_CMS_IDS, ...HOSTED_EC_IDS];

const ruleOf = (id: string) => {
  const r = ALL_TECHNOLOGY_RULES.find((x) => x.id === id);
  if (!r) throw new Error(`ルール ${id} がありません`);
  return r;
};
const nameOf = (id: string): string => ruleOf(id).name;

describe('T05: 前提（国内 CMS / EC の 9 つのルールがある）', () => {
  it.each(DOMESTIC_IDS)('%s のルールがあること', (id) => {
    expect(ALL_TECHNOLOGY_RULES.some((r) => r.id === id)).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// README（§5.2）
// ---------------------------------------------------------------------------
describe('T05: README の表現（§5.2・C41）', () => {
  const readme = read('README.md');
  // 冒頭（目次の前まで）の説明
  const intro = readme.split(/\n## /)[0];

  it('陰性: README のどこにも他製品名「Wappalyzer」が無いこと', () => {
    expect(readme).not.toMatch(/wappalyzer/i);
  });

  it('陰性: README のどこにも「完全オフライン」が無いこと', () => {
    expect(readme).not.toContain('完全オフライン');
  });

  it('冒頭の説明に、調べた内容を外部へ送信しない趣旨が書かれていること', () => {
    expect(intro).toMatch(/外部/);
    expect(intro).toMatch(/送信(しません|しない|せず)/);
  });

  it('対応技術の一覧（spec:generate の生成部分）に、国内 CMS / EC の 9 つが ID と名前で出ること', () => {
    const coverage = sectionsContaining(readme, '対応技術スタック & 診断カバレッジ');
    expect(coverage, 'README に対応技術の一覧の節がありません').not.toBe('');
    for (const id of DOMESTIC_IDS) {
      expect(coverage, `一覧に ${id} がありません`).toContain(`\`${id}\``);
      expect(coverage, `一覧に ${nameOf(id)} がありません`).toContain(nameOf(id));
    }
  });
});

/**
 * 提出の承認待ちを取り消した・全体を再実行してしまったときの手順（§5.2 README の 1 つ目）。
 * release.yml の prepare がタグ v<版> を見つけてリリースしない状況で、ドラフトのリリースの zip を取り、sha256 を照らし合わせて
 * ダッシュボードから手動で提出する。またはタグとドラフトのリリースを消してから再実行する
 */
function expectResubmitProcedure(section: string): void {
  // 状況: 承認待ちを取り消した・全体を再実行した → prepare が「タグは既にある」と判断して何もしない
  expect(section).toMatch(/承認/);
  expect(section).toMatch(/取り消|キャンセル|却下|拒否/);
  expect(section).toContain('prepare');
  expect(section).toMatch(/タグ/);
  expect(section).toMatch(/既に|すでに/);
  // 手順 1: ドラフトのリリースの zip を取り、添付の sha256 と照らし合わせ、ダッシュボードから手動で提出する
  expect(section).toMatch(/gh release download\s+v\S+[^\n]*(--pattern|-p)[\s=]+['"]?\*\.zip['"]?/);
  expect(section).toMatch(/ドラフト/);
  expect(section).toMatch(/sha256/i);
  expect(section).toMatch(/shasum\s+-a\s+256/);
  expect(section).toMatch(/ダッシュボード/);
  expect(section).toMatch(/手動/);
  // 手順 2: タグとドラフトのリリースを消してから再実行する
  expect(section).toMatch(/削除|消し|消す|消して/);
  expect(section).toMatch(/再実行/);
}

/** DB 更新の PR で CI が起動しないときの手順（§5.2 README の 2 つ目） */
function expectCiRetriggerProcedure(section: string): void {
  expect(section).toMatch(/CI/);
  expect(section).toMatch(/起動しない|起動しません|動かない|動きません|始まらない|始まりません|実行されない|実行されません/);
  expect(section).toMatch(/DB/);
  expect(section).toMatch(/gh pr close\s+\S+\s*&&\s*gh pr reopen\s+\S+/);
}

describe('T05: README の手順（§5.2・C41）', () => {
  const readme = read('README.md');

  it('提出の承認待ちを取り消した・全体を再実行してしまったときの手順があること', () => {
    const section = sectionsContaining(readme, 'gh release download');
    expect(section, 'README に gh release download を書いた節がありません').not.toBe('');
    expectResubmitProcedure(section);
  });

  it('その手順は「リリースの提出（submit）が失敗したとき」の節（gh run rerun と同じ節）に足されていること', () => {
    const section = sectionsContaining(readme, 'gh release download');
    expect(section).toContain('gh run rerun');
    expect(section).toMatch(/提出[^\n]*失敗/);
  });

  it('DB 更新の PR で CI が起動しないときの手順（gh pr close <番号> && gh pr reopen <番号>）があること', () => {
    const section = sectionsContaining(readme, 'gh pr reopen');
    expect(section, 'README に gh pr reopen を書いた節がありません').not.toBe('');
    expectCiRetriggerProcedure(section);
  });

  it('陰性: 手順のコマンドに実在の番号や ID を書かず、置き換える部分を示していること', () => {
    const download = readme.match(/gh release download\s+(v\S+)/);
    expect(download).not.toBeNull();
    // 版は「v<版>」のように置き換える部分として書く（具体的な版の数字を書かない）
    expect(download![1]).not.toMatch(/^v\d+\.\d+/);
    const close = readme.match(/gh pr close\s+(\S+)/);
    expect(close).not.toBeNull();
    expect(close![1]).not.toMatch(/^\d+$/);
  });
});

describe('T05: MAINTENANCE_GUIDE の手順（§5.2）', () => {
  const guide = read('docs/MAINTENANCE_GUIDE.md');

  it('提出の承認待ちを取り消した・全体を再実行してしまったときの手順があること', () => {
    const section = sectionsContaining(guide, 'gh release download');
    expect(section, '保守ガイドに gh release download を書いた節がありません').not.toBe('');
    expectResubmitProcedure(section);
  });

  it('DB 更新の PR で CI が起動しないときの手順があること', () => {
    const section = sectionsContaining(guide, 'gh pr reopen');
    expect(section, '保守ガイドに gh pr reopen を書いた節がありません').not.toBe('');
    expectCiRetriggerProcedure(section);
  });
});

// ---------------------------------------------------------------------------
// DETECTION_SPECIFICATION（H1〜H4・§4）
// ---------------------------------------------------------------------------

/** 仕様書の、ID の定義の行（「- `ID` (`status` / `severity`): …」の形） */
const definitionLines = (spec: string, id: string): string[] =>
  spec.split('\n').filter((l) => new RegExp(`^\\s*-\\s*\`${id}\`\\s*\\(`).test(l));

/**
 * 仕様書から、spec:generate が作る §3（判定基準カタログ）を除き、コードブロック（mermaid など）と表の行を除いた本文を、
 * 見出し（`#`〜`###`）ごとの節に分けて返す
 */
function proseSections(spec: string): string[] {
  const start = spec.indexOf('## 3. 全調査対象技術 判定基準カタログ');
  const end = spec.indexOf('## 4. Implication Engine');
  const withoutCatalog = start !== -1 && end > start ? spec.slice(0, start) + spec.slice(end) : spec;
  const withoutCode = withoutCatalog.replace(/```[\s\S]*?```/g, '');
  return withoutCode
    .split(/\n(?=#{1,3}\s)/)
    .map((sec) =>
      sec
        .split('\n')
        .filter((l) => !/^\s*\|/.test(l))
        .join('\n')
    );
}

describe('T05: DETECTION_SPECIFICATION（SEC-PERM-02・04 の条件と文面。H1〜H4）', () => {
  const spec = read('docs/DETECTION_SPECIFICATION.md');
  const perm02 = definitionLines(spec, 'SEC-PERM-02');
  const perm04 = definitionLines(spec, 'SEC-PERM-04');

  it('前提: SEC-PERM-02・04 の定義の行がそれぞれ 1 行あること', () => {
    expect(perm02).toHaveLength(1);
    expect(perm04).toHaveLength(1);
  });

  it('SEC-PERM-02 の行に、二重引用符の "*" も * と同じく対象になることが書かれていること（H1）', () => {
    expect(perm02[0] ?? '').toContain('"*"');
  });

  it('SEC-PERM-02 の行に、"https:" などの https のすべてのオリジンへの許可も対象で、* と文面を分けることが書かれていること（H2）', () => {
    const line = perm02[0] ?? '';
    expect(line).toContain('"https:"');
    expect(line).toMatch(/https\s*のすべてのオリジン/);
    // severity は * と同じ low（定義の行の (`warning` / `low`) は release-docs-permissions-policy.test.ts が実装と比べる）
    expect(line).toMatch(/\(`warning`\s*\/\s*`low`\)/);
  });

  it('陰性: SEC-PERM-04 の行に、無視される例として "*" を挙げていないこと（H1 で SEC-PERM-02 に移った）', () => {
    expect(perm04[0] ?? '').not.toContain('"*"');
  });

  it('SEC-PERM-04 の行に、ポートのワイルドカード・サブドメインのワイルドカード・パス付きを有効とみなすことが書かれていること（H3）', () => {
    const line = perm04[0] ?? '';
    expect(line).toMatch(/ポート/);
    expect(line).toMatch(/サブドメイン/);
    expect(line).toMatch(/パス/);
  });

  it('SEC-PERM-04 の行に、値全体の形が違うとき W3C の仕様と Chrome で結果が違う（Chrome では自サイトを含めて無効）ことが書かれていること（H4）', () => {
    const line = perm04[0] ?? '';
    expect(line).toMatch(/W3C/);
    expect(line).toMatch(/Chrome/);
    expect(line).toMatch(/無効/);
    // 確かめていないブラウザについて書かない（H4）
    expect(line).not.toMatch(/Firefox|Safari/);
  });

  it('SEC-PERM-04 の行に、括弧のリストの項目がすべて無効なときは許可が残らず無効になることが書かれていること（H4）', () => {
    expect(perm04[0] ?? '').toMatch(/(項目が|項目の)(すべて|どれも|いずれも)|すべての項目/);
  });

  it('陰性: SEC-PERM-04 の行は断定しない（「可能性」）こと（K3）', () => {
    expect(perm04[0] ?? '').toContain('可能性');
  });
});

describe('T05: DETECTION_SPECIFICATION（国内 CMS / EC の説明。§4・H5〜H7）', () => {
  const spec = read('docs/DETECTION_SPECIFICATION.md');
  // 生成部分（§3 の表）と連動推論の図・表の外の本文で、9 つのどれかを書いた節
  const sections = proseSections(spec).filter((s) => DOMESTIC_IDS.some((id) => s.includes(nameOf(id))));
  const prose = sections.join('\n');

  it('生成部分の外の本文に、国内 CMS / EC の 9 つの名前がすべて書かれていること', () => {
    expect(sections.length, '仕様書の本文（生成部分の外）に国内 CMS / EC の説明がありません').toBeGreaterThan(0);
    for (const id of DOMESTIC_IDS) {
      expect(prose, `本文に ${nameOf(id)} がありません`).toContain(nameOf(id));
    }
  });

  it('その説明に、検出だけで脆弱性・EOL を照合しないことが書かれていること（H5・H7）', () => {
    expect(prose).toMatch(/検出/);
    expect(prose).toMatch(/照合(は|を)?(しません|しない|行いません|行わない)|照合の対象(外|にしません|としません)/);
  });

  it('その説明に、EC-CUBE の meta（eccube-csrf-token）は存在だけを見て、トークン（content）を残さないことが書かれていること（§4.1）', () => {
    const lines = prose.split('\n').filter((l) => l.includes('eccube-csrf-token'));
    expect(lines.length, '本文に eccube-csrf-token の説明がありません').toBeGreaterThan(0);
    expect(
      lines.some((l) => /トークン/.test(l) && /残しません|残さない|記録しません|記録しない|保存しません|保存しない|含めません|含めない/.test(l))
    ).toBe(true);
  });

  it('陰性: 照合しない技術を「安全」「該当なし」と読める文面にしていないこと（H5・K3）', () => {
    for (const l of prose.split('\n').filter((x) => DOMESTIC_IDS.some((id) => x.includes(nameOf(id))))) {
      expect(l, l).not.toMatch(/安全です|該当なし|脆弱性はありません/);
    }
  });
});

// ---------------------------------------------------------------------------
// CHROME_WEB_STORE_GUIDE（§5.2）
// ---------------------------------------------------------------------------
describe('T05: CHROME_WEB_STORE_GUIDE（CMS の例に国内の製品）', () => {
  const guide = read('docs/CHROME_WEB_STORE_GUIDE.md');
  const cmsLines = guide.split('\n').filter((l) => /CMS/.test(l) && l.includes('WordPress'));

  it('CMS の例の行に、国内の CMS（EC-CUBE・Movable Type・baserCMS・a-blog cms のどれか）があること', () => {
    expect(cmsLines.length, 'CMS の例の行（WordPress を含む行）がありません').toBeGreaterThan(0);
    const names = DOMESTIC_CMS_IDS.map(nameOf);
    expect(cmsLines.some((l) => names.some((n) => l.includes(n)))).toBe(true);
  });

  it('陰性: 今までの CMS の例（WordPress・Shopify など）は残っていること', () => {
    const line = cmsLines.find((l) => DOMESTIC_CMS_IDS.map(nameOf).some((n) => l.includes(n))) ?? '';
    expect(line).toContain('WordPress');
    expect(line).toContain('Shopify');
  });
});

// ---------------------------------------------------------------------------
// PRIVACY_POLICY（§5.2: 集める情報の種類が増えなければ変えない）
// ---------------------------------------------------------------------------
describe('T05: PRIVACY_POLICY を変えなくてよいこと（新しいルールが集める情報の種類を増やさない）', () => {
  const others = ALL_TECHNOLOGY_RULES.filter((r) => !DOMESTIC_IDS.includes(r.id));
  const existingTypes = new Set(others.flatMap((r) => r.signals.map((s) => s.type)));

  it.each(DOMESTIC_IDS)('%s のシグナルの種類は、既存のルールが使う種類だけであること', (id) => {
    for (const s of ruleOf(id).signals) {
      expect(existingTypes.has(s.type), `${id}: ${s.type}`).toBe(true);
    }
  });

  it.each(DOMESTIC_IDS)('%s は meta のシグナルで generator 以外を読まないこと（content がトークンの meta を根拠に入れない）', (id) => {
    for (const s of ruleOf(id).signals.filter((x) => x.type === 'meta')) {
      expect(String(s.target).toLowerCase(), id).toBe('generator');
    }
  });

  it.each(DOMESTIC_IDS)('%s の Cookie のシグナルは名前の型（pattern）で照らすこと（値は見ない）', (id) => {
    for (const s of ruleOf(id).signals.filter((x) => x.type === 'cookie')) {
      expect(typeof s.pattern, id).toBe('string');
    }
  });

  it('PRIVACY_POLICY に、Cookie は名前と属性だけを扱い値は保存しないこと、meta タグなどの技術的な特徴を評価することが書かれたままであること', () => {
    const pp = read('PRIVACY_POLICY.md');
    expect(pp).toMatch(/cookie names/i);
    expect(pp).toMatch(/Cookieの値/);
    expect(pp).toMatch(/meta tags/i);
    expect(pp).toMatch(/metaタグ/);
  });
});

// ---------------------------------------------------------------------------
// 衛生チェック（版上げの後の版でも、印の有無で検出が分かれること）
// ---------------------------------------------------------------------------
describe('T05: 衛生チェック（次のパッチ版の直書き。印の無い行は検出、印のある行は検出しない）', () => {
  const version = readPackageVersion();
  const nextPatch = (() => {
    const [a, b, c] = version.split('.').map(Number);
    return `${a}.${b}.${c + 1}`;
  })();
  const created: string[] = [];

  afterEach(() => {
    for (const d of created.splice(0)) fs.rmSync(d, { recursive: true, force: true });
  });

  it('前提: 次のパッチ版は package.json の版と違うこと', () => {
    expect(nextPatch).not.toBe(version);
  });

  it.each([
    ['package.json の版', version],
    ['次のパッチ版', nextPatch],
  ])('%s: 同じファイルの中で、印の無い行だけが current-version-literal として検出されること', (_label, v) => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 't05-hygiene-mark-')));
    created.push(dir);
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    const source = [
      `expect(pkg.version).toBe('${v}');`,
      `expect(lastAngularJs).toBe('${v}'); // ${TECHNOLOGY_VERSION_ALLOW_MARK} 技術の版の例`,
      '',
    ].join('\n');
    fs.writeFileSync(path.join(dir, 'tests', 'bump.test.ts'), source, 'utf-8');
    const violations = scanTestHygiene({ rootDir: dir, version: v });
    const literal = violations.filter((x) => x.rule === 'current-version-literal');
    expect(literal.map((x) => `${x.file}:${x.line}`), formatViolations(violations)).toEqual(['tests/bump.test.ts:1']);
    // 印は正しい書式（理由あり・版の文字列あり）なので、印の違反は出ない
    expect(violations.filter((x) => x.rule === 'version-allow-mark')).toEqual([]);
  });

  it('陰性: 理由の無い印は、その行を検査から外さず、印の違反になること', () => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 't05-hygiene-mark-')));
    created.push(dir);
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    fs.writeFileSync(
      path.join(dir, 'tests', 'bump.test.ts'),
      `expect(pkg.version).toBe('${nextPatch}'); // ${TECHNOLOGY_VERSION_ALLOW_MARK}\n`,
      'utf-8'
    );
    const violations = scanTestHygiene({ rootDir: dir, version: nextPatch });
    expect(violations.some((x) => x.rule === 'current-version-literal')).toBe(true);
    expect(violations.some((x) => x.rule === 'version-allow-mark')).toBe(true);
  });

  it('陽性: リポジトリのテストは、次のパッチ版で検査しても違反（直書き・印の誤り・同梱 DB）が 0 件であること', () => {
    const violations = scanTestHygiene({ rootDir: REPO_ROOT, version: nextPatch });
    expect(violations, formatViolations(violations)).toEqual([]);
  });
});
