/**
 * T06（版上げ・文書）の受け入れテスト（指示書 §6 T06・§3.1・§4・§5・H1〜H12）
 *
 * - README に、WordPress のプラグインの照合（要確認として出すこと・版は推定であること・テーマも照合すること（v1.8.8 T06 で変更）・データの出典）があり、
 *   CSV に入れない著作権表示（Defiant・MITRE）の扱いが書かれていること（T04 からの申し送り）
 * - DETECTION_SPECIFICATION の生成部分（§3）の外に、版の推定の規則（§3.1）・照合（§5）・SEC-WP-PLUGIN-CVE（warning / low）があること
 * - MAINTENANCE_GUIDE に、データの更新・WORDFENCE_API_KEY・取得に失敗したとき・notice の文が変わったとき・大きさの上限・
 *   DB 更新の PR の作成者が github-actions[bot] のとき（GitHub App が未設定。今ある節への案内）があること
 * - CHROME_WEB_STORE_GUIDE に、説明文に足せる 1 文の案（言い切らない）があること
 * - 衛生チェック: package.json の版でも次のパッチ版でも、印の無い直書きは検出され、印のある行は検出されないこと
 *
 * 版の一致（package.json・lock・manifest・RULES_VERSION・予備の文字列・バッジ・README の見出しと目次・仕様書の対象バージョン）は、
 * 既存の spec-integrity.test.ts・release-docs.test.ts・release-version.test.ts が package.json の版で確かめる。
 * リンク検査は release-docs-privacy-notices.test.ts が確かめる。
 * このファイルには版の文字列を書かない。文面は一字一句ではなく、要点の語だけを確かめる。
 * 同梱の WordPress 用のデータ（data/advisories/wordpress/plugins.json）は読まない。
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

/** コードブロック（``` で囲んだ部分）を除く */
const withoutCodeBlocks = (text: string): string => text.replace(/```[\s\S]*?```/g, '');

/** 「…」と `…` の中（言及・引用）を除く。「「安全」とは書きません」のような説明を断定と見なさないため */
const withoutQuoted = (line: string): string => line.replace(/「[^」]*」/g, '').replace(/`[^`]*`/g, '');

/**
 * 断定する語（K3・H10。T04 の画面の文面のテストと同じ趣旨）。
 * 文書には「安全設計」「安全側」「安全なコンテキスト」など断定ではない語があるので、「安全」は文として言い切る形だけを見る
 */
const ASSERTIVE = /安全です|安全と(判定|判断|表示)|該当なし|脆弱性があります|脆弱性はありません/;
/** WordPress のプラグインの照合について書いた行か（断定の検査の対象） */
const isWpPluginLine = (l: string): boolean => /プラグイン|SEC-WP-PLUGIN-CVE|Wordfence|wordpress-plugins/.test(l);
/** Wordfence・Defiant が承認・推奨していると読める語（T05 の受け入れ） */
const ENDORSEMENT = /公認|提携|公式パートナー|(承認|推奨)(を受けて|されて)(います|いる)/;

const linesOf = (text: string): string[] => text.split('\n');

// ---------------------------------------------------------------------------
// README
// ---------------------------------------------------------------------------
describe('T06: README（WordPress のプラグインの照合）', () => {
  // spec:generate が作るカバレッジの部分は除く（上書きされるため）
  const readme = withoutCodeBlocks(
    cutRegion(read('README.md'), '## 対応技術スタック & 診断カバレッジ (Coverage)', '## システムアーキテクチャ')
  );
  const wp = sectionsContaining(readme, 'Wordfence', 'プラグイン');

  it('前提: Wordfence とプラグインを書いた節があること（生成部分の外）', () => {
    expect(wp.length).toBeGreaterThan(0);
  });

  it('照合の結果を要確認（Needs Review）として出すことが書かれていること（H10）', () => {
    expect(wp).toMatch(/要確認|Needs Review/);
  });

  it('プラグインの版はアセットの URL（?ver=）から推定した版であることが書かれていること（H1・H2）', () => {
    expect(wp).toMatch(/推定/);
    expect(wp).toMatch(/\?ver=|URL/);
  });

  // v1.8.8 T06 で期待値を変えた: v1.8.8 からテーマも照合するので、「テーマは照合しない」から「テーマも照合する（否定しない）」へ
  it('テーマも照合することが書かれていること（v1.8.6 の H3 を v1.8.8 の H6 で変更）', () => {
    // 機能一覧（`##`）の F03 の行ではなく、`###` の照合の節の中で見る
    const sub = wp
      .split(/\n(?=#{1,3}\s)/)
      .filter((p) => /^###\s/.test(p))
      .join('\n');
    expect(
      linesOf(sub).some((l) => /テーマ/.test(l) && /照合/.test(l) && !/照合(しません|しない|せず|の対象外|を行いません|は行いません)/.test(l))
    ).toBe(true);
  });

  it('データの出典（Wordfence Intelligence・Defiant・MITRE の CVE）と THIRD_PARTY_NOTICES.md への案内があること（§4.3）', () => {
    expect(wp).toMatch(/Wordfence Intelligence/);
    expect(wp).toMatch(/Defiant/);
    expect(wp).toMatch(/MITRE/);
    expect(wp).toMatch(/THIRD_PARTY_NOTICES/);
  });

  it('CSV には著作権表示を入れないこと（記録へのリンクだけ）と、著作権表示の置き場所が書かれていること（§5.3・T04 の申し送り）', () => {
    const csvLines = linesOf(wp).filter((l) => /CSV/.test(l));
    expect(csvLines.length).toBeGreaterThan(0);
    expect(csvLines.join('\n')).toMatch(/著作権/);
    expect(csvLines.join('\n')).toMatch(/リンク/);
  });

  it('同梱したデータと照らし合わせ、調べた内容を外部へ送らないことが書かれていること（K3・H8）', () => {
    expect(wp).toMatch(/同梱/);
    expect(wp).toMatch(/送信(しません|しない|せず)|通信(しません|しない|せず)/);
  });

  it('陰性: 断定する語（安全・該当なし・脆弱性があります）を書いていないこと（引用「…」での言及は除く。H10・K3）', () => {
    for (const l of linesOf(wp).filter(isWpPluginLine)) expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
  });

  it('陰性: Wordfence・Defiant が承認・推奨していると読める文が無いこと（§4.3・T05）', () => {
    for (const l of linesOf(readme).filter((x) => /Wordfence|Defiant/.test(x))) expect(l, l).not.toMatch(ENDORSEMENT);
  });
});

// ---------------------------------------------------------------------------
// DETECTION_SPECIFICATION
// ---------------------------------------------------------------------------
describe('T06: DETECTION_SPECIFICATION（版の推定の規則・照合・SEC-WP-PLUGIN-CVE）', () => {
  // spec:generate が作る §3 は上書きされるので、その外の本文を見る
  const prose = withoutCodeBlocks(
    cutRegion(read('docs/DETECTION_SPECIFICATION.md'), '## 3. 全調査対象技術 判定基準カタログ', '## 4. Implication Engine')
  );
  const estimation = sectionsContaining(prose, 'bower_components');
  const matching = sectionsContaining(prose, 'not-covered');
  const wpSections = [estimation, matching, sectionsContaining(prose, 'SEC-WP-PLUGIN-CVE')].join('\n');

  describe('版の推定の規則（§3.1）', () => {
    it('前提: 同梱ライブラリの置き場所（bower_components など）を書いた節があること', () => {
      expect(estimation.length).toBeGreaterThan(0);
    });

    it('集めたすべての ?ver= から推定し、slug を小文字にそろえてまとめることが書かれていること（H1）', () => {
      expect(estimation).toMatch(/\?ver=/);
      expect(estimation).toMatch(/すべて|全部/);
      expect(estimation).toMatch(/小文字/);
    });

    it('規則 1〜3（点で区切った数字の形でないもの・点を含まない数字だけのもの・先頭の数字が 8 桁以上のもの）が書かれていること', () => {
      expect(estimation).toMatch(/点で区切/);
      expect(estimation).toMatch(/点を含まない/);
      expect(estimation).toMatch(/8\s*桁/);
    });

    it('規則 4（WordPress 本体の版と同じもの）と、本体の版を generator と /wp-includes/ の両方から見ることが書かれていること', () => {
      expect(estimation).toMatch(/本体の版/);
      expect(estimation).toMatch(/generator/);
      expect(estimation).toMatch(/wp-includes/);
    });

    it.each(['lib', 'libs', 'library', 'libraries', 'vendor', 'vendors', 'node_modules', 'third-party', 'bower_components'])(
      '規則 5: 同梱ライブラリの置き場所 %s が書かれていること',
      (dir) => {
        expect(estimation).toMatch(new RegExp(`(^|[^A-Za-z0-9_-])${dir.replace('-', '\\-')}([^A-Za-z0-9_-]|$)`));
      }
    );

    it('本体の版が分からないときは、2 つ以上の slug が同じ値を持てばその値を除くことが書かれていること（§3.1）', () => {
      expect(estimation).toMatch(/(2|二)\s*つ以上/);
    });

    it('残りが 1 種類なら推定、2 種類以上か 0 なら版不明で、候補は最大 5 つであることが書かれていること（H2）', () => {
      expect(estimation).toMatch(/1\s*種類/);
      expect(estimation).toMatch(/2\s*種類以上/);
      expect(estimation).toMatch(/版不明/);
      expect(estimation).toMatch(/候補/);
      expect(estimation).toMatch(/最大\s*5/);
    });

    it('陰性: 多数決や最大値で版を決めないこと（H2）が、決める方法として書かれていないこと', () => {
      for (const l of linesOf(estimation).filter((x) => /多数決|最大値/.test(x))) {
        expect(l, l).toMatch(/(しません|しない|せず|ではなく|使いません|決めません)/);
      }
    });

    // v1.8.8 T06 で期待値を変えた: v1.8.8 からテーマも照合するので、「テーマは照合しない」から「テーマも照合する（否定しない）」へ
    it('テーマの版にも ?ver= の推定を使い、テーマも照合することが書かれていること（v1.8.6 の H3 を v1.8.8 の H6 で変更）', () => {
      expect(linesOf(wpSections).some((l) => /テーマ/.test(l) && /推定/.test(l))).toBe(true);
      expect(
        linesOf(wpSections).some(
          (l) => /テーマ/.test(l) && /照合/.test(l) && !/照合(しません|しない|せず|の対象外|を行いません|は行いません)/.test(l)
        )
      ).toBe(true);
    });

    it('陰性: WordPress の行の古い記述「脆弱性DB照合は対象外」（プラグインも照合しないと読める）が残っていないこと', () => {
      expect(prose).not.toMatch(/脆弱性\s*DB\s*照合は対象外/);
    });
  });

  describe('照合（§5）', () => {
    it('前提: 照合の状態（not-covered など）を書いた節があること', () => {
      expect(matching.length).toBeGreaterThan(0);
    });

    it('版の比較は PHP の version_compare に合わせ、順序（dev < alpha < beta < RC < pl）が書かれていること（§5.1・H9）', () => {
      expect(wpSections).toMatch(/version_compare/);
      for (const w of ['dev', 'alpha', 'beta', 'RC', 'pl']) expect(wpSections).toContain(w);
    });

    it('末尾の .0 を同じ版とみなす点が PHP と違うことが書かれていること（§5.1）', () => {
      expect(linesOf(wpSections).some((l) => /\.0/.test(l) && /同じ/.test(l))).toBe(true);
    });

    it.each(['needs-review', 'no-match', 'version-unknown', 'not-covered', 'unavailable'])('状態 %s が書かれていること（§5.2）', (s) => {
      expect(matching).toContain(s);
    });

    it('informational の記録を収録件数にも該当にも入れないこと、該当は最大 10 件と総数であることが書かれていること（§5.2）', () => {
      expect(matching).toMatch(/informational/);
      expect(matching).toMatch(/10\s*件/);
    });

    it('データは service worker が同梱のファイル（chrome.runtime.getURL）から必要なときだけ読むことが書かれていること（H8）', () => {
      expect(wpSections).toMatch(/service worker/i);
      expect(wpSections).toMatch(/chrome\.runtime\.getURL/);
    });

    it('全版が対象の記録は、版不明でも要確認に出すことが書かれていること（H11）', () => {
      expect(linesOf(wpSections).some((l) => /(全版|すべての版)/.test(l) && /版不明/.test(l))).toBe(true);
    });

    it('WordPress 本体の照合の結果（advisories・maxCvss・件数）に足さないことが書かれていること（H10）', () => {
      expect(
        linesOf(wpSections).some(
          (l) => /maxCvss|advisories/.test(l) && /(足しません|足さない|加えません|加えない|含めません|含めない|入れません|入れない)/.test(l)
        )
      ).toBe(true);
    });
  });

  describe('SEC-WP-PLUGIN-CVE（§5.4。仕様書のチェック ID の一覧）', () => {
    const defLines = linesOf(prose).filter((l) => l.includes('SEC-WP-PLUGIN-CVE'));

    it('SEC-WP-PLUGIN-CVE が生成部分の外に書かれ、status warning・severity low が同じ行にあること（§5.4・K3）', () => {
      expect(defLines.some((l) => /\bwarning\b/.test(l) && /\blow\b/.test(l)), defLines.join('\n')).toBe(true);
    });

    it('陰性: SEC-WP-PLUGIN-CVE の行に low より高い重大度（medium・high・critical）を書いていないこと（K3）', () => {
      for (const l of defLines) expect(l, l).not.toMatch(/\b(medium|high|critical)\b/i);
    });

    it('サイトで 1 件にまとめ、要確認として出すこと、category が library-security であることが書かれていること（H12）', () => {
      const sec = sectionsContaining(prose, 'SEC-WP-PLUGIN-CVE');
      expect(sec).toMatch(/1\s*件/);
      expect(sec).toMatch(/要確認/);
      expect(sec).toMatch(/library-security/);
    });

    it('並び順に左右されず、slug と版の組が変わると新しい指摘になる（findingId）ことが書かれていること（§5.4）', () => {
      const sec = sectionsContaining(prose, 'SEC-WP-PLUGIN-CVE');
      expect(sec).toMatch(/findingId|例外/);
      expect(sec).toMatch(/並び順|順番/);
    });
  });

  it('陰性: WordPress のプラグインの節に断定する語（安全・該当なし・脆弱性があります）を書いていないこと（引用「…」と `…` は除く。K3）', () => {
    for (const l of linesOf(wpSections).filter(isWpPluginLine)) expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
  });
});

// ---------------------------------------------------------------------------
// MAINTENANCE_GUIDE
// ---------------------------------------------------------------------------
describe('T06: MAINTENANCE_GUIDE（WordPress 用のデータの運用）', () => {
  const guide = read('docs/MAINTENANCE_GUIDE.md');
  const wp = sectionsContaining(guide, 'WORDFENCE_API_KEY');

  it('前提: WORDFENCE_API_KEY を書いた節があること', () => {
    expect(wp.length).toBeGreaterThan(0);
  });

  it('データの更新: wordpress-plugins.mjs の --fetch（週次）・--input・--check と置き場所が書かれていること（§4.2・§4.4）', () => {
    expect(wp).toContain('wordpress-plugins.mjs');
    expect(wp).toContain('--fetch');
    expect(wp).toContain('--input');
    expect(wp).toContain('--check');
    expect(wp).toContain('data/advisories/wordpress/plugins.json');
    expect(wp).toMatch(/advisory-db-update\.yml|週次/);
  });

  it('WORDFENCE_API_KEY を GitHub の Secret に登録することが書かれていること（H7）', () => {
    expect(wp).toMatch(/Secret|secrets/);
  });

  it('陰性: キーの値らしい文字列を書いていないこと（環境変数の名前だけ。H7・K3）', () => {
    expect(wp).not.toMatch(/WORDFENCE_API_KEY\s*[=:]\s*['"]?[A-Za-z0-9_-]{12,}/);
  });

  it('取得に失敗したとき: 前回のデータを使い、終了コード 2 で、PR は major になり本文に書かれることが書かれていること（H7・§4.2・§4.4）', () => {
    expect(wp).toMatch(/前回/);
    expect(wp).toMatch(/終了コード\s*`?2`?/);
    expect(wp).toMatch(/major/);
  });

  it('notice の文が変わったときは規約の変更の知らせなので、人が規約を読み直すことが書かれていること（§4.4）', () => {
    expect(linesOf(wp).some((l) => /notice/.test(l) && /規約/.test(l) && /読み直/.test(l))).toBe(true);
  });

  it('大きさの上限: WordPress 用のファイルは 8 MiB（80% で警告）で、dist の 3 MB の判定から除くことが書かれていること（H6）', () => {
    const size = sectionsContaining(guide, '8 MiB');
    expect(size.length).toBeGreaterThan(0);
    expect(size).toMatch(/80\s*%/);
    expect(size).toMatch(/wordpress|WordPress/);
    expect(size).toMatch(/除/);
  });

  it('陰性: 既存のサイズの上限（advisory-db.json 2 MB・dist 3 MB）の記述は残っていること', () => {
    const size = sectionsContaining(guide, 'check-size.mjs');
    expect(size).toMatch(/2 MB/);
    expect(size).toMatch(/3 MB/);
  });

  describe('DB 更新の PR の作成者が github-actions[bot] のとき', () => {
    const bot = sectionsContaining(guide, 'github-actions[bot]');

    it('前提: github-actions[bot] を書いた節があること', () => {
      expect(bot.length).toBeGreaterThan(0);
    });

    it('GitHub App が未設定であることが同じ行に書かれていること', () => {
      const lines = linesOf(bot).filter((l) => l.includes('github-actions[bot]'));
      expect(lines.some((l) => /GitHub App/.test(l) && /(未設定|設定されていない|設定されていません)/.test(l)), lines.join('\n')).toBe(
        true
      );
    });

    it('今ある手順の節（3.5 の初期設定、または 3.8 の CI が起動しないとき）への案内があること', () => {
      const lines = linesOf(bot).filter((l) => l.includes('github-actions[bot]'));
      expect(lines.join('\n')).toMatch(/3\.5|3\.8|自動化を有効にするための初期設定|CI が起動しないとき/);
    });

    it('陰性: 案内先の節（3.5 の初期設定・3.8 の CI が起動しないとき）が残っていること', () => {
      expect(guide).toMatch(/^###\s+3\.5\s+自動化を有効にするための初期設定/m);
      expect(guide).toMatch(/^###\s+3\.8\s+DB 更新の PR で CI が起動しないとき/m);
    });
  });
});

// ---------------------------------------------------------------------------
// CHROME_WEB_STORE_GUIDE
// ---------------------------------------------------------------------------
describe('T06: CHROME_WEB_STORE_GUIDE（説明文に足せる 1 文の案）', () => {
  const guide = read('docs/CHROME_WEB_STORE_GUIDE.md');
  const candidates = linesOf(guide).filter((l) => /WordPress/.test(l) && /プラグイン/.test(l) && /脆弱性/.test(l));

  it('WordPress のプラグインの脆弱性の照合を、推定した版による要確認として述べる文があること', () => {
    expect(candidates.some((l) => /推定/.test(l) && /(要確認|確認)/.test(l)), candidates.join('\n')).toBe(true);
  });

  it('陰性: その文は言い切らないこと（安全・該当なし・脆弱性があります・確実・必ず を書かない。K3）', () => {
    expect(candidates.length).toBeGreaterThan(0);
    for (const l of candidates) {
      expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
      expect(withoutQuoted(l), l).not.toMatch(/確実|必ず/);
    }
  });

  it('陰性: Wordfence・Defiant が承認・推奨していると読める文が無いこと（§4.3・T05）', () => {
    for (const l of linesOf(guide).filter((x) => /Wordfence|Defiant/.test(x))) expect(l, l).not.toMatch(ENDORSEMENT);
  });

  it('陰性: 今の説明文の CMS の例（WordPress・Shopify）は残っていること', () => {
    expect(linesOf(guide).some((l) => /CMS/.test(l) && l.includes('WordPress') && l.includes('Shopify'))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// 衛生チェック（版上げの後の版で通ること。印の無い直書きは検出されること）
// ---------------------------------------------------------------------------
describe('T06: 衛生チェック（版上げの前後の版）', () => {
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
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 't06-hygiene-')));
    created.push(dir);
    fs.mkdirSync(path.join(dir, 'tests'), { recursive: true });
    return dir;
  };

  it('前提: 一時ディレクトリはリポジトリの外にあること', () => {
    const dir = makeDir();
    const repo = fs.realpathSync(REPO_ROOT);
    expect(dir.startsWith(repo + path.sep)).toBe(false);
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
    fs.writeFileSync(path.join(dir, 'tests', 'wp-docs.test.ts'), source, 'utf-8');
    const violations = scanTestHygiene({ rootDir: dir, version: v });
    const literal = violations.filter((x) => x.rule === 'current-version-literal');
    expect(literal.map((x) => x.line).sort((a, b) => a - b), formatViolations(violations)).toEqual([1, 3]);
    expect(violations.filter((x) => x.rule === 'version-allow-mark')).toEqual([]);
  });
});
