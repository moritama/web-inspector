/**
 * T07（版上げ・文書）の受け入れテスト（指示書 §6 T07・§2 H1〜H12・§3〜§5）
 *
 * - README: JS ライブラリの版の取得と照合の節（照合する 13 製品・版不明は照合しない・axios は要確認で low・
 *   CVSS の値が無い記録は「CVSS なし（重大度 …）」で点数を作らない・CKEditor 5 は照合しない）。
 *   生成部分（カバレッジ表）で、照合する 13 製品の CVE 列と、実行時の変数で版を取る技術の「バージョン特定」列
 * - DETECTION_SPECIFICATION（§3 の生成部分の外）: 版の取り方（§4.1 の変数・§4.2 の URL・H4・H5）、-lts（§5.2）、CKEditor の区別（§5.1）
 * - MAINTENANCE_GUIDE: 製品の足し方、CVSS の無い記録の決まり（2.2 の採用の順。§3.2）、verify-nvd の失敗（H12）、Mermaid の検査（H12）
 * - PRIVACY_POLICY: 読み取る変数は版の文字列だけで、外部に送らないこと（日本語と英語）。権限の表が manifest と同じ
 * - CHROME_WEB_STORE_GUIDE: 説明文に足せる 1 文の案（言い切らない）
 * - 衛生チェック: package.json の版でも次のパッチ版でも、印の無い直書きは検出され、印のある行は検出されないこと
 *
 * 版の一致（package.json・lock・manifest・RULES_VERSION・予備の文字列・バッジ・README の見出しと目次・仕様書の対象バージョン）は
 * 既存の spec-integrity.test.ts・release-docs.test.ts・release-version.test.ts が package.json の版で確かめる。
 * リンク検査は release-docs-privacy-notices.test.ts、Mermaid の図の検査は ci-mermaid-check.test.ts が確かめる。
 * このファイルには版の文字列・件数・日付を書かない。文面は一字一句ではなく、要点の語だけを確かめる。同梱の DB は読まない。
 */
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { readPackageVersion, REPO_ROOT } from './helpers/release-version';
import { formatViolations, scanTestHygiene, TECHNOLOGY_VERSION_ALLOW_MARK } from './helpers/test-hygiene';

const read = (rel: string): string => fs.readFileSync(path.join(REPO_ROOT, rel), 'utf-8').replace(/\r\n/g, '\n');

/** 見出し（`#`〜`###`）で区切った節のうち、needle をすべて含む節（`####` 以下は同じ節）を連結して返す。無ければ空文字 */
function sectionsContaining(text: string, ...needles: string[]): string {
  return text
    .split(/\n(?=#{1,3}\s)/)
    .filter((p) => needles.every((n) => p.includes(n)))
    .join('\n');
}

/** start から end の前までを除いた文字列（どちらかが無ければそのまま） */
function cutRegion(text: string, start: string, end: string): string {
  const s = text.indexOf(start);
  const e = text.indexOf(end);
  if (s < 0 || e < 0 || e <= s) return text;
  return text.slice(0, s) + text.slice(e);
}

/** start から end の前までだけを返す（どちらかが無ければ空文字） */
function region(text: string, start: string, end: string): string {
  const s = text.indexOf(start);
  const e = text.indexOf(end);
  if (s < 0 || e < 0 || e <= s) return '';
  return text.slice(s, e);
}

/** コードブロック（``` で囲んだ部分）を除く */
const withoutCodeBlocks = (text: string): string => text.replace(/```[\s\S]*?```/g, '');

/** 「…」の中（言及・引用）を除く。「「安全」とは書きません」のような説明を断定と見なさないため */
const withoutJaQuoted = (line: string): string => line.replace(/「[^」]*」/g, '');
/** 「…」と `…` の中を除く */
const withoutQuoted = (line: string): string => withoutJaQuoted(line).replace(/`[^`]*`/g, '');

/** 断定する語（K3・H5。v1.8.6 の文書のテストと同じ） */
const ASSERTIVE = /安全です|安全と(判定|判断|表示)|該当なし|脆弱性があります|脆弱性はありません/;
/** 値の無い CVSS を数値のように見せる書き方（§3.2「CVSS null」「CVSS 0」を出さない） */
const FAKE_CVSS = /CVSS\s*(null|NaN|0(?![.\d]))/i;
/** 否定の言い回し */
const NEG = /(しません|しない|せず|ません|ない|対象外)/;
/** 照合しないことの言い回し */
const NO_MATCH = /照合(しません|しない|せず|の対象外|は行いません|を行いません)|照合対象外|検出だけ|検出のみ/;

const linesOf = (text: string): string[] => text.split('\n');

/** 照合する 13 製品（§5.1 の表で catalog のキーがあるもの）: [表示名の一部, ID] */
const MATCHED_PRODUCTS: ReadonlyArray<readonly [string, string]> = [
  ['Next.js', 'nextjs'],
  ['Axios', 'axios'],
  ['TinyMCE', 'tinymce'],
  ['CKEditor 4', 'ckeditor4'],
  ['DataTables', 'datatables'],
  ['Chart.js', 'chartjs'],
  ['jQuery UI', 'jquery-ui'],
  ['jQuery Validation', 'jquery-validation'],
  ['Handlebars', 'handlebars'],
  ['DOMPurify', 'dompurify'],
  ['Underscore', 'underscore'],
  ['Select2', 'select2'],
  ['Swiper', 'swiper'],
];

/** 検出だけで照合しない技術（§5.1・H6・H9） */
const DETECT_ONLY_IDS = ['ckeditor5', 'jquery-migrate', 'ckeditor'];

/** §4.1 の表で実行時の変数から版を取る技術の ID（runtimeVersions のキー。§5.1 の ID と同じ） */
const RUNTIME_VARIABLE_IDS = [
  'nextjs',
  'axios',
  'tinymce',
  'ckeditor4',
  'datatables',
  'chartjs',
  'jquery-ui',
  'jquery-migrate',
  'handlebars',
  'dompurify',
  'underscore',
];

// ---------------------------------------------------------------------------
// README
// ---------------------------------------------------------------------------
const README_GEN_START = '## 対応技術スタック & 診断カバレッジ (Coverage)';
const README_GEN_END = '## システムアーキテクチャ';

describe('T07: README（JS ライブラリの版の取得と照合）', () => {
  // spec:generate が作るカバレッジの部分とコードブロックは除く
  const readme = withoutCodeBlocks(cutRegion(read('README.md'), README_GEN_START, README_GEN_END));
  // 「CVSS なし」と axios の両方を書いた節（`###` まで。`####` は同じ節）
  const sec = readme
    .split(/\n(?=#{1,3}\s)/)
    .filter((p) => p.includes('CVSS なし') && /axios/i.test(p))
    .join('\n');
  const lines = linesOf(sec);

  it('前提: 「CVSS なし」と axios を書いた節があること（生成部分の外）', () => {
    expect(sec.length).toBeGreaterThan(0);
  });

  it.each(MATCHED_PRODUCTS.map(([name]) => [name]))('照合する製品として %s が挙がっていること（§5.1）', (name) => {
    expect(sec).toContain(name);
  });

  it('版は実行時の変数と配布元の URL から取ることが書かれていること（H2・H3）', () => {
    expect(sec).toMatch(/変数/);
    expect(sec).toMatch(/URL/);
  });

  it('版が取れないときは「版不明」とし、照合しないことが同じ行に書かれていること（H5）', () => {
    expect(lines.some((l) => /版不明/.test(l) && NO_MATCH.test(l)), sec).toBe(true);
  });

  it('axios は要確認（Needs Review）として出すことが書かれていること（H8）', () => {
    expect(lines.some((l) => /axios/i.test(l) && /要確認|Needs Review/.test(l)), sec).toBe(true);
  });

  it('axios の指摘の重大度は low であることが書かれていること（H8）', () => {
    expect(lines.some((l) => /axios/i.test(l) && /\blow\b|\bLOW\b|\bLow\b|低/.test(l)), sec).toBe(true);
  });

  it('axios には Node.js で動くときだけ影響する記録が含まれることが書かれていること（§5.3）', () => {
    expect(sec).toMatch(/Node\.js/);
  });

  it('CVSS の値が無い記録は「CVSS なし（重大度 …）」と示すことが書かれていること（§3.2）', () => {
    expect(sec).toMatch(/CVSS なし（重大度/);
  });

  it('CVSS の値が無い記録の点数を作らない（推測で埋めない）ことが書かれていること（H1）', () => {
    expect(
      lines.some((l) => /CVSS|点数|スコア/.test(l) && /(作りません|作らない|作らず|埋めません|埋めない|埋めず|補いません)/.test(l)),
      sec
    ).toBe(true);
  });

  it('CKEditor 5 は照合しないことが書かれていること（H6）', () => {
    expect(lines.some((l) => /CKEditor 5|ckeditor5/.test(l) && NO_MATCH.test(l)), sec).toBe(true);
  });

  it('陰性: 節の地の文に断定する語・「CVSS null」「CVSS 0」の書き方が無いこと（K3・§3.2）', () => {
    expect(lines.length).toBeGreaterThan(1);
    for (const l of lines) {
      expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
      expect(withoutJaQuoted(l), l).not.toMatch(FAKE_CVSS);
    }
  });
});

describe('T07: README のカバレッジ表（spec:generate の生成部分）', () => {
  const gen = region(read('README.md'), README_GEN_START, README_GEN_END);
  /** ID → [バージョン特定, EOL, CVE, 主な検出手法] */
  const rows = new Map<string, { ver: string; cve: string; methods: string }>();
  for (const raw of gen.split('\n')) {
    const t = raw.trim();
    if (!t.startsWith('|')) continue;
    const cols = t.split(/(?<!\\)\|/).map((c) => c.trim());
    if (cols.length < 7) continue;
    const m = cols[2].match(/\(`([^`]+)`\)$/);
    if (!m) continue;
    rows.set(m[1], { ver: cols[3], cve: cols[5], methods: cols[6] });
  }

  it('前提: 生成部分に表の行があること', () => {
    expect(rows.size).toBeGreaterThan(0);
  });

  it.each(MATCHED_PRODUCTS.map(([, id]) => [id]))('照合する製品 %s の「既知脆弱性 (CVE)」列が ✅ であること', (id) => {
    expect(rows.get(id)?.cve, id).toBe('✅');
  });

  it.each(DETECT_ONLY_IDS.map((id) => [id]))('陰性: 検出だけの %s の「既知脆弱性 (CVE)」列は ✅ でないこと（H6・H9・§5.1）', (id) => {
    expect(rows.has(id), id).toBe(true);
    expect(rows.get(id)?.cve, id).not.toBe('✅');
  });

  it.each(RUNTIME_VARIABLE_IDS.map((id) => [id]))(
    '実行時の変数で版を取る %s は、「バージョン特定」列が ✅ で、検出手法に実行時バージョン取得があること（§4.1）',
    (id) => {
      const row = rows.get(id);
      expect(row, id).toBeDefined();
      expect(row?.ver, id).toBe('✅');
      expect(row?.methods, id).toContain('実行時バージョン取得');
    }
  );

  it('陰性: 実行時の変数を持たない ckeditor（4 と 5 のどちらか分からないもの）・ckeditor5 には実行時バージョン取得が無いこと', () => {
    for (const id of ['ckeditor', 'ckeditor5']) {
      expect(rows.get(id)?.methods ?? '', id).not.toContain('実行時バージョン取得');
    }
  });
});

// ---------------------------------------------------------------------------
// DETECTION_SPECIFICATION（§3 の生成部分の外）
// ---------------------------------------------------------------------------
describe('T07: DETECTION_SPECIFICATION（版の取り方・-lts・CKEditor の区別）', () => {
  const spec = withoutCodeBlocks(
    cutRegion(read('docs/DETECTION_SPECIFICATION.md'), '## 3. 全調査対象技術 判定基準カタログ', '## 4. Implication Engine')
  );

  describe('実行時の変数（§4.1・H2）', () => {
    const sec = sectionsContaining(spec, 'jQuery.ui.version');
    const lines = linesOf(sec);

    it('前提: jQuery.ui.version を書いた節があること', () => {
      expect(sec.length).toBeGreaterThan(0);
    });

    it.each([
      ['next.version'],
      ['axios.VERSION'],
      ['tinymce.majorVersion'],
      ['tinymce.minorVersion'],
      ['CKEDITOR.version'],
      ['DataTable.version'],
      ['dataTable.version'],
      ['Chart.version'],
      ['jQuery.ui.version'],
      ['migrateVersion'],
      ['Handlebars.VERSION'],
      ['DOMPurify.version'],
      ['_.VERSION'],
      ['cloneDeep'],
    ])('変数 %s が書かれていること', (needle) => {
      expect(sec).toContain(needle);
    });

    it('CKEditor 4 の版は最初の空白より前だけを使うことが書かれていること（§4.1）', () => {
      expect(lines.some((l) => /CKEDITOR|CKEditor/.test(l) && /空白/.test(l)), sec).toBe(true);
    });

    it('Underscore と Lodash の区別（cloneDeep）が書かれていること（§4.1・§4.3）', () => {
      expect(lines.some((l) => /cloneDeep/.test(l) && /Lodash/.test(l)), sec).toBe(true);
    });

    it('取った値の検証（文字列・32 文字以下・版の形）が書かれていること（H2）', () => {
      expect(sec).toMatch(/32\s*文字/);
      expect(sec).toMatch(/文字列/);
    });

    it('ページの関数を呼び出さず、値を書き換えないことが書かれていること（§4.1）', () => {
      expect(lines.some((l) => /関数/.test(l) && /呼(び出)?(しません|さない|さず|びません|ばない|ばず)/.test(l)), sec).toBe(true);
      expect(lines.some((l) => /書き換え(ません|ない|ず)/.test(l)), sec).toBe(true);
    });

    it('1 つの読み取りが例外を投げても、ほかの版は取れることが書かれていること（§4.1）', () => {
      expect(sec).toMatch(/例外/);
    });
  });

  describe('配布元の URL（§4.2・H3〜H5）', () => {
    const sec = sectionsContaining(spec, '/ajax/libs/');
    const lines = linesOf(sec);

    it('前提: /ajax/libs/ を書いた節があること', () => {
      expect(sec.length).toBeGreaterThan(0);
    });

    it.each([['code.jquery.com'], ['cdn.datatables.net'], ['cdn.ckeditor.com']])('公式の配布元 %s が書かれていること', (host) => {
      expect(sec).toContain(host);
    });

    it('jsDelivr・unpkg の `<名前>@<版>` の形が書かれていること', () => {
      expect(sec).toMatch(/jsDelivr|unpkg/);
      expect(sec).toMatch(/@/);
    });

    it('メジャーだけ・メジャーとマイナーだけの指定は版にしないことが同じ行に書かれていること', () => {
      expect(lines.some((l) => /メジャー/.test(l) && NEG.test(withoutQuoted(l))), sec).toBe(true);
    });

    it.each([['jquery.validate.unobtrusive'], ['underscore.string'], ['chartjs-plugin']])(
      '名前の境界の例 %s が書かれていること',
      (needle) => {
        expect(sec).toContain(needle);
      }
    );

    it('?ver= は使わないこと（否定）が書かれていること（H3）', () => {
      expect(lines.some((l) => l.includes('?ver=') && NEG.test(withoutQuoted(l))), sec).toBe(true);
    });

    it('/wp-includes/js/ の下の例外と、WordPress 本体の版と同じなら使わないことが書かれていること（§4.2）', () => {
      expect(sec).toContain('/wp-includes/js/');
      expect(lines.some((l) => /本体/.test(l) && /同じ/.test(l)), sec).toBe(true);
    });

    it('変数と URL で版が違うときは、どちらかを捨てずに複数の版として扱うことが書かれていること（H4）', () => {
      expect(sec).toMatch(/複数の版|2\s*つの版|二つの版/);
    });

    it('版が取れないときは「版不明」とし、照合しないことが同じ行に書かれていること（H5）', () => {
      expect(lines.some((l) => /版不明/.test(l) && NO_MATCH.test(l)), sec).toBe(true);
    });

    it('陰性: 節の地の文に断定する語が無いこと（K3）', () => {
      for (const l of lines) expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
    });
  });

  describe('CKEditor 4 の -lts（§5.2・H7）', () => {
    const sec = sectionsContaining(spec, '-lts');
    const lines = linesOf(sec);

    it('前提: -lts を書いた節があること（§3 の外）', () => {
      expect(sec.length).toBeGreaterThan(0);
    });

    it('CKEditor 4 だけ、範囲と版の末尾の -lts を除いて比べることが書かれていること', () => {
      expect(sec).toContain('CKEditor 4');
      expect(lines.some((l) => l.includes('-lts') && /除/.test(l)), sec).toBe(true);
      expect(sec).toMatch(/範囲/);
    });

    it('ほかの製品の比較は変えないことが書かれていること（H7）', () => {
      expect(lines.some((l) => /(ほか|他)の製品/.test(l) && /変え(ません|ない|ず)|そのまま|同じ/.test(l)), sec).toBe(true);
    });

    it('画面に出す版は元の表記（-lts 付き）のままであることが書かれていること（§5.2）', () => {
      expect(lines.some((l) => /表示|画面/.test(l) && /まま/.test(l)), sec).toBe(true);
    });
  });

  describe('CKEditor 4・5 の区別（§5.1・H6）', () => {
    const sec = sectionsContaining(spec, 'ckeditor5');
    const lines = linesOf(sec);

    it('前提: ckeditor5 を書いた節があること（§3 の外）', () => {
      expect(sec.length).toBeGreaterThan(0);
    });

    it.each([['ckeditor4'], ['CKEDITOR'], ['.ck-editor'], ['/ckeditor5/'], ['ckeditor.js']])('手がかり %s が書かれていること', (needle) => {
      expect(sec).toContain(needle);
    });

    it('どちらか分からないときは ID `ckeditor` で版不明・照合しないことが同じ行に書かれていること', () => {
      expect(lines.some((l) => l.includes('`ckeditor`') && /版不明/.test(l) && NO_MATCH.test(l)), sec).toBe(true);
    });

    it('CKEditor 5 は照合しない（4 のデータで照合しない）ことが書かれていること', () => {
      expect(lines.some((l) => /CKEditor 5|ckeditor5/.test(l) && NO_MATCH.test(l)), sec).toBe(true);
    });

    it('陰性: CKEditor 5 の照合に触れる行は、すべて否定の形であること', () => {
      for (const l of lines.filter((x) => /CKEditor 5|ckeditor5/.test(x) && /照合/.test(x))) {
        expect(withoutQuoted(l), l).toMatch(NEG);
      }
    });

    it('陰性: 節の地の文に断定する語が無いこと（K3）', () => {
      for (const l of lines) expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
    });
  });
});

// ---------------------------------------------------------------------------
// MAINTENANCE_GUIDE
// ---------------------------------------------------------------------------
describe('T07: MAINTENANCE_GUIDE', () => {
  const raw = read('docs/MAINTENANCE_GUIDE.md');
  const guide = withoutCodeBlocks(raw);

  describe('製品の足し方', () => {
    const sec = sectionsContaining(guide, 'catalog.json', 'aliases');

    it('前提: catalog.json と aliases を書いた節があること', () => {
      expect(sec.length).toBeGreaterThan(0);
    });

    it.each([
      ['catalog.json の osv の指定', /osv/],
      ['検出ルール（src/detection/rules）', /src\/detection\/rules/],
      ['ルールの ID・catalog のキー・実行時の版のキーをそろえること', /同じ|そろえ|一致/],
      ['実行時の変数（fetchRuntimeVersions・service-worker.ts）', /fetchRuntimeVersions|service-worker\.ts/],
      ['配布元の URL（versionRegex）', /versionRegex|URL/],
      ['カバレッジ表の生成（spec:generate と、実行時の版を取る技術の一覧）', /spec:generate/],
      ['生成の一覧（RUNTIME_VERSION_TECH_IDS・generate-spec-catalog）', /RUNTIME_VERSION_TECH_IDS|generate-spec-catalog/],
      ['DB の作り直し（build-db・advisories:sync）', /build-db|advisories:sync/],
      ['製品ごとの照合の扱い（advisory-product-policy）', /advisory-product-policy/],
      ['範囲の末尾の印（rangeVersionSuffix）', /rangeVersionSuffix/],
    ])('%s が書かれていること', (_label, re) => {
      expect(sec).toMatch(re);
    });
  });

  describe('CVSS の値が無い記録の決まり（2.2 の採用の順。§3.2・H1）', () => {
    const sec = sectionsContaining(guide, '採用ポリシー');
    const lines = linesOf(sec);

    it('前提: 2.2 の採用ポリシーの節があること', () => {
      expect(sec.length).toBeGreaterThan(0);
    });

    it.each([
      ['scoreSource の文', 'GHSA severity (no CVSS v3)'],
      ['cvssScore', 'cvssScore'],
      ['null', 'null'],
      ['MAL-', 'MAL-'],
      ['malware', 'malware'],
      ['unscored', 'unscored'],
    ])('%s が書かれていること', (_label, needle) => {
      expect(sec).toContain(needle);
    });

    it('OSV の重大度（database_specific.severity）を使うことが書かれていること', () => {
      expect(sec).toMatch(/database_specific|databaseSeverity/);
    });

    it.each([
      ['CRITICAL', /critical/],
      ['HIGH', /high/],
      ['MODERATE', /medium/],
      ['LOW', /low/],
    ])('OSV の重大度 %s と、対応する重大度が同じ行に書かれていること', (osv, mapped) => {
      expect(lines.some((l) => l.includes(osv) && mapped.test(l)), sec).toBe(true);
    });

    it('順は NVD → CVSS v3 → 重大度だけで、重大度だけは最後であることが書かれていること', () => {
      expect(sec).toMatch(/重大度だけ|重大度のみ/);
    });

    it('CVSS v4 のベクターから点数を計算しないことが同じ行に書かれていること', () => {
      expect(lines.some((l) => /v4/.test(l) && /計算(しません|しない|せず)/.test(l)), sec).toBe(true);
    });

    it('点数を作らない（推測で埋めない）ことが書かれていること', () => {
      expect(
        lines.some((l) => /点数|スコア|CVSS/.test(l) && /(作りません|作らない|作らず|埋めません|埋めない|埋めず)/.test(l)),
        sec
      ).toBe(true);
    });

    it('陰性: 今の採用の順（第一〜第三優先）と重大度の閾値は残っていること', () => {
      for (const n of ['第一優先', '第二優先', '第三優先', '9.0 〜 10.0', '0.1 〜 3.9']) expect(sec, n).toContain(n);
    });
  });

  describe('週次ジョブの verify-nvd の失敗（H12）', () => {
    const sec = sectionsContaining(guide, 'verify-nvd', 'db:tests-failing');

    it('前提: verify-nvd と db:tests-failing を書いた節があること（コードブロックの外）', () => {
      expect(sec.length).toBeGreaterThan(0);
    });

    it('週次の DB 更新のジョブで動くことが書かれていること', () => {
      expect(sec).toMatch(/週次|advisory-db-update\.yml/);
    });

    it('失敗しても PR は作られ、ジョブは失敗になることが書かれていること', () => {
      expect(sec).toMatch(/PR/);
      expect(sec).toMatch(/失敗/);
    });

    it('出力が PR の本文（に使うログ）に入ることが書かれていること', () => {
      expect(sec).toMatch(/本文|ログ/);
    });
  });

  describe('Mermaid の図の検査（H12）', () => {
    const sec = sectionsContaining(guide, 'check-mermaid.mjs');
    const lines = linesOf(sec);

    it('前提: check-mermaid.mjs を書いた節があること', () => {
      expect(sec.length).toBeGreaterThan(0);
    });

    it('CI（ci.yml）で動くことと、手元で動かすコマンドが書かれていること', () => {
      expect(sec).toContain('ci.yml');
      expect(sec).toContain('test:mermaid');
    });

    it('誤りがあればファイルと行を出して失敗することが書かれていること', () => {
      expect(lines.some((l) => /ファイル/.test(l) && /行/.test(l)), sec).toBe(true);
    });

    it('直し方の例（ラベルを引用符で囲む）が書かれていること', () => {
      expect(sec).toMatch(/引用符/);
    });
  });
});

// ---------------------------------------------------------------------------
// PRIVACY_POLICY
// ---------------------------------------------------------------------------
describe('T07: PRIVACY_POLICY（ページの変数は版の文字列だけを読み、外部に送らない）', () => {
  const policy = read('PRIVACY_POLICY.md');
  const lines = linesOf(policy);

  it('日本語: ページの変数から読むのは版の文字列だけで、外部へ送信しないことが同じ行に書かれていること', () => {
    expect(
      lines.some(
        (l) =>
          /(版|バージョン)の?文字列/.test(l) &&
          /変数/.test(l) &&
          /送信(しません|しない|せず|することはありません|は行いません|はしません)|送りません/.test(l)
      )
    ).toBe(true);
  });

  it('英語: 同じ内容（version strings・variables・送らない）が同じ行に書かれていること', () => {
    expect(
      lines.some(
        (l) =>
          /version strings?/i.test(l) &&
          /variables?/i.test(l) &&
          /\b(not|never)\b[^.]*\b(send|sent|transmit|transmitted|share|shared)\b/i.test(l)
      )
    ).toBe(true);
  });

  it('陰性: 第 4 章の権限の表は manifest の権限と同じであること（権限を増やさない。K3）', () => {
    const manifest = JSON.parse(read('public/manifest.json')) as { permissions?: string[]; host_permissions?: string[] };
    const expected = [...(manifest.permissions ?? []), ...(manifest.host_permissions ?? [])].sort();
    const sec4 = region(policy, '## 4.', '## 5.');
    expect(sec4.length).toBeGreaterThan(0);
    const listed = linesOf(sec4)
      .filter((l) => l.startsWith('| `'))
      .flatMap((l) => (l.split('|')[1] ?? '').match(/`[^`]+`/g) ?? [])
      .map((s) => s.slice(1, -1))
      .sort();
    expect(listed).toEqual(expected);
  });
});

// ---------------------------------------------------------------------------
// CHROME_WEB_STORE_GUIDE
// ---------------------------------------------------------------------------
describe('T07: CHROME_WEB_STORE_GUIDE（説明文に足せる 1 文の案）', () => {
  const guide = read('docs/CHROME_WEB_STORE_GUIDE.md');
  const candidates = linesOf(guide).filter((l) => /ライブラリ/.test(l) && /脆弱性/.test(l) && /(版|バージョン)/.test(l));

  it('JS ライブラリの版と脆弱性の照合について、言い切らない（要確認・場合がある など）1 文の案があること', () => {
    expect(candidates.some((l) => /要確認|確認|場合があります|可能性/.test(l)), candidates.join('\n')).toBe(true);
  });

  it('陰性: その文は言い切らないこと（安全・該当なし・脆弱性があります・確実・必ず を書かない。K3）', () => {
    expect(candidates.length).toBeGreaterThan(0);
    for (const l of candidates) {
      expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
      expect(withoutQuoted(l), l).not.toMatch(/確実|必ず/);
    }
  });

  it('陰性: v1.8.6 の WordPress のプラグインの 1 文の案と、今の CMS の例の行は残っていること', () => {
    const all = linesOf(guide);
    expect(all.some((l) => /WordPress/.test(l) && /プラグイン/.test(l) && /推定/.test(l))).toBe(true);
    expect(all.some((l) => /CMS/.test(l) && l.includes('WordPress') && l.includes('Shopify'))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 衛生チェック（版上げの後の版で通ること。印の無い直書きは検出されること）
// ---------------------------------------------------------------------------
describe('T07: 衛生チェック（版上げの前後の版）', () => {
  const version = readPackageVersion();
  // 版上げの前は「次のパッチ版」が今回の版、版上げの後は package.json の版が今回の版
  const nextPatch = (() => {
    const [a, b, c] = version.split('.').map(Number);
    return `${a}.${b}.${c + 1}`;
  })();
  const created: string[] = [];

  afterEach(() => {
    for (const d of created.splice(0)) fs.rmSync(d, { recursive: true, force: true });
  });

  const makeDir = (): string => {
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 't07-hygiene-')));
    created.push(dir);
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    return dir;
  };

  it('前提: 一時ディレクトリはリポジトリの外にあり、次のパッチ版は package.json の版と違うこと', () => {
    const dir = makeDir();
    const repo = fs.realpathSync(REPO_ROOT);
    expect(dir.startsWith(repo + path.sep)).toBe(false);
    expect(nextPatch).not.toBe(version);
  });

  it.each([
    ['package.json の版', version],
    ['次のパッチ版', nextPatch],
  ])('陽性: リポジトリのテストは、%s で検査しても違反（直書き・印の誤り・同梱 DB）が 0 件であること', (_label, v) => {
    const violations = scanTestHygiene({ rootDir: REPO_ROOT, version: v });
    expect(violations, formatViolations(violations)).toEqual([]);
  });

  it.each([
    ['package.json の版', version],
    ['次のパッチ版', nextPatch],
  ])('陰性: %s の印の無い直書きは current-version-literal として検出され、印のある行は検出されないこと', (_label, v) => {
    const dir = makeDir();
    const source = [
      `const shown = 'v${v}';`,
      `expect(lastKnown).toBe('${v}'); // ${TECHNOLOGY_VERSION_ALLOW_MARK} 技術の版の例`,
      `expect(badge).toContain("${v}");`,
      '',
    ].join('\n');
    fs.writeFileSync(path.join(dir, 'tests', 'js-docs.test.ts'), source, 'utf-8');
    const violations = scanTestHygiene({ rootDir: dir, version: v });
    const literal = violations.filter((x) => x.rule === 'current-version-literal');
    expect(literal.map((x) => x.line).sort((a, b) => a - b), formatViolations(violations)).toEqual([1, 3]);
    expect(violations.filter((x) => x.rule === 'version-allow-mark')).toEqual([]);
  });
});
