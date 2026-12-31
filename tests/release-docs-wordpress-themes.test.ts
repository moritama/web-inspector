/**
 * T06（版上げ・文書）の受け入れテスト（指示書 §6 T06・§2 H1〜H9・§3〜§5）
 *
 * - README: F03 の行と、WordPress の照合の節（テーマも style.css などから取った版で照合する。旧「テーマは…照合しません」を残さない）
 * - DETECTION_SPECIFICATION（§3 の生成部分の外）: 6.7 にテーマの版の決め方（§3.1〜§3.3）・照合（§5.1）・指摘（§5.3）。
 *   DOC-06 の説明（外部 CSS の中身は読まない。例外はテーマの style.css をキャッシュからだけ読むこと）
 * - MAINTENANCE_GUIDE: themes.json・並べ替え（H8）・大きさの上限（1 MiB・80%）
 * - CHROME_WEB_STORE_GUIDE: 説明文に足せる 1 文の案（言い切らない）
 * - src/shared/types.ts: 古いコメント「脆弱性DBとは照合しない」を残さない
 * - PRIVACY_POLICY: テーマの style.css の先頭をキャッシュからだけ読む項（日本語と英語）
 * - 権限は変わらない（manifest の permissions・host_permissions・optional の権限）
 * - 衛生チェック: package.json の版でも次のパッチ版でも、印の無い直書きは検出され、印のある行は検出されないこと
 *
 * 版の一致（package.json・lock・manifest・RULES_VERSION・予備の文字列・バッジ・README の見出しと目次・仕様書の対象バージョン）は
 * 既存の spec-integrity.test.ts・release-docs.test.ts・release-version.test.ts が package.json の版で確かめる。
 * リンク検査は release-docs-privacy-notices.test.ts、Mermaid の図の検査は ci-mermaid-check.test.ts が確かめる。
 * このファイルには版の文字列・件数・日付を書かない。文面は一字一句ではなく、要点の語だけを確かめる。
 * 同梱のデータ（advisory DB・data/advisories/wordpress/ の JSON）は読まない。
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

/** 断定する語（K3。v1.8.6・v1.8.7 の文書のテストと同じ） */
const ASSERTIVE = /安全です|安全と(判定|判断|表示)|該当なし|脆弱性があります|脆弱性はありません/;
/**
 * テーマを照合しない、と言い切る旧い書き方（v1.8.6〜v1.8.7 の「テーマは照合しません」「テーマは…表示するだけで、照合しません」）。
 * 「版不明のテーマは照合できません」のような H6 の正しい説明を拾わないよう、旧い 2 つの形だけを見る
 */
const THEME_NOT_MATCHED =
  /テーマは(照合(しません|しない|せず|の対象外|を行いません|は行いません)|[^。|]*表示するだけ[^。|]*照合(しません|しない|せず))/;
/** 否定の言い回し */
const NEG = /(しません|しない|せず|ません|ない|対象外)/;
/** 照合しないことの言い回し */
const NO_MATCH = /照合(しません|しない|せず|の対象外|は行いません|を行いません)/;
/** 通信をしないことの言い回し */
const NO_NETWORK = /(通信|リクエスト)(は|を)?(行いません|行わず|行わない|しません|しない|せず|送りません|送らず|送らない|発生しません)/;
/** テーマについて書いた行か（断定の検査の対象） */
const isThemeLine = (l: string): boolean => /テーマ|style\.css|SEC-WP-THEME-CVE|themes\.json/.test(l);

const linesOf = (text: string): string[] => text.split('\n');

// ---------------------------------------------------------------------------
// README
// ---------------------------------------------------------------------------
describe('T06: README（F03 の行と WordPress の照合の節）', () => {
  // spec:generate が作るカバレッジの部分とコードブロックは除く（上書きされるため）
  const readme = withoutCodeBlocks(
    cutRegion(read('README.md'), '## 対応技術スタック & 診断カバレッジ (Coverage)', '## システムアーキテクチャ')
  );
  const f03 = linesOf(readme).filter((l) => l.includes('**F03**'));
  // v1.8.6 の WordPress の照合の節（Wordfence とプラグインを書いた `###` の節。見出しの名前は問わない）。
  // `##` の「機能一覧」（F03 の行）は別に見るので、ここには入れない
  const wp = readme
    .split(/\n(?=#{1,3}\s)/)
    .filter((p) => /^###\s/.test(p) && p.includes('Wordfence') && p.includes('プラグイン'))
    .join('\n');
  const wpLines = linesOf(wp);

  it('前提: 機能一覧に F03 の行が 1 行あり、Wordfence とプラグインを書いた節があること', () => {
    expect(f03.length).toBe(1);
    expect(wp.length).toBeGreaterThan(0);
  });

  it('F03 の行に、テーマの版を style.css から取り、照合することが書かれていること（§6 T06 README）', () => {
    const l = f03[0] ?? '';
    expect(l).toMatch(/テーマ/);
    expect(l).toContain('style.css');
    expect(l).toMatch(/照合/);
  });

  it('陰性: F03 の行に、テーマを照合しないと読める書き方と断定する語が無いこと', () => {
    for (const l of f03) {
      expect(l, l).not.toMatch(THEME_NOT_MATCHED);
      expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
    }
  });

  it('テーマの版を、読み込み済みの style.css からブラウザのキャッシュだけで読むことが書かれていること（H1）', () => {
    expect(wpLines.some((l) => /テーマ/.test(l) && l.includes('style.css')), wp).toBe(true);
    expect(wpLines.some((l) => l.includes('style.css') && /キャッシュ/.test(l)), wp).toBe(true);
  });

  it('style.css を読むための通信をしないことが書かれていること（H1・K3）', () => {
    expect(wpLines.some((l) => NO_NETWORK.test(l)), wp).toBe(true);
  });

  it('テーマもプラグインと同じく照合することが書かれていること（照合を否定しない行。H6）', () => {
    expect(wpLines.some((l) => /テーマ/.test(l) && /照合/.test(l) && !NO_MATCH.test(l)), wp).toBe(true);
    expect(wp).toMatch(/要確認|Needs Review/);
  });

  it('テーマの版が取れないときは「版不明」とすることが書かれていること（H3・H4）', () => {
    expect(wpLines.some((l) => /テーマ/.test(l) && /版不明/.test(l)), wp).toBe(true);
  });

  it('陰性: 旧い「テーマは…照合しません」の行が、生成部分の外のどこにも残っていないこと', () => {
    for (const l of linesOf(readme)) expect(l, l).not.toMatch(THEME_NOT_MATCHED);
  });

  it('陰性: テーマについて書いた行に断定する語（安全・該当なし・脆弱性があります）が無いこと（引用「…」と `…` は除く。K3）', () => {
    for (const l of wpLines.filter(isThemeLine)) expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
  });
});

// ---------------------------------------------------------------------------
// DETECTION_SPECIFICATION
// ---------------------------------------------------------------------------
describe('T06: DETECTION_SPECIFICATION（6.7 のテーマの版の決め方・照合・指摘と DOC-06）', () => {
  // spec:generate が作る §3 は上書きされるので、その外の本文を見る
  const prose = withoutCodeBlocks(
    cutRegion(read('docs/DETECTION_SPECIFICATION.md'), '## 3. 全調査対象技術 判定基準カタログ', '## 4. Implication Engine')
  );
  // テーマの版の決め方を書いた節（`###` まで。`####` は同じ節）
  const theme = sectionsContaining(prose, 'resolveWordPressThemes');
  const lines = linesOf(theme);

  it('前提: resolveWordPressThemes を書いた節があり、その見出しが 6.7 であること（§6 T06）', () => {
    expect(theme.length).toBeGreaterThan(0);
    expect(theme).toMatch(/^###\s+6\.7\s/m);
  });

  describe('読み取り（§3.1・H1・H2）', () => {
    it('対象は同じオリジンの /wp-content/themes/<slug>/style.css で、最大 5 つであること', () => {
      expect(theme).toMatch(/wp-content\/themes\//);
      expect(theme).toContain('style.css');
      expect(theme).toMatch(/同じオリジン|同一オリジン|same-origin/);
      expect(theme).toMatch(/最大\s*5/);
    });

    it.each(['only-if-cached', 'same-origin', 'text/css'])('読み取りの指定 %s が書かれていること（3 つの指定）', (needle) => {
      expect(theme).toContain(needle);
    });

    it('ブラウザのキャッシュだけから読み、通信しないことが書かれていること（H1）', () => {
      expect(theme).toMatch(/キャッシュ/);
      expect(lines.some((l) => NO_NETWORK.test(l)), theme).toBe(true);
    });

    it('ほかの方法で取り直さない（再試行しない）ことが同じ行に否定で書かれていること（§3.1）', () => {
      expect(lines.some((l) => /取り直|再試行/.test(l) && NEG.test(l)), theme).toBe(true);
    });

    it('先頭の 8 KB（8,192 バイト）だけを読み、1 つ 1 秒・全体で 2 秒で打ち切ることが書かれていること（§3.1・H2）', () => {
      expect(theme).toMatch(/8,?192|8\s*KB|8\s*KiB/);
      expect(theme).toMatch(/1\s*秒/);
      expect(theme).toMatch(/2\s*秒/);
    });

    it('使う項目は Version と Template の 2 つだけで、本文はレポートに残さないことが書かれていること（H2）', () => {
      expect(theme).toContain('Version');
      expect(theme).toContain('Template');
      expect(lines.some((l) => /(本文|内容|中身)/.test(l) && /(残しません|残さない|残さず|保存しません|保存しない|保存せず)/.test(l)), theme).toBe(
        true
      );
    });

    it('ヘッダーの読み方の関数 parseThemeStyleHeader と、差し替えの fetchThemeStyleHeaders が書かれていること（§3.1・§3.2）', () => {
      expect(theme).toContain('parseThemeStyleHeader');
      expect(theme).toContain('fetchThemeStyleHeaders');
    });
  });

  describe('版の決め方（§3.3・H3・H4）', () => {
    it('版の優先順（style.css → ?ver= の推定 → 版不明）が同じ行に書かれていること（H3）', () => {
      expect(lines.some((l) => l.includes('style.css') && l.includes('?ver=') && /版不明/.test(l)), theme).toBe(true);
    });

    it('版の出どころ versionSource（style-css・asset-ver）と親テーマ parentTheme が書かれていること（§3.3）', () => {
      expect(theme).toContain('versionSource');
      expect(theme).toContain('style-css');
      expect(theme).toContain('asset-ver');
      expect(theme).toContain('parentTheme');
    });

    it('親子は Template か body の class（wp-theme-・wp-child-theme-。WordPress 6.8 以降）で決めることが書かれていること（§3.3）', () => {
      expect(theme).toContain('wp-theme-');
      expect(theme).toContain('wp-child-theme-');
      expect(theme).toMatch(/6\.8/);
    });

    it('?ver= しか無く、親テーマの版が子テーマのものかもしれなければ版不明にすることが書かれていること（H4・規則 4）', () => {
      expect(lines.some((l) => /親/.test(l) && /子/.test(l) && /版不明/.test(l)), theme).toBe(true);
    });

    it('class の無い古い WordPress では見分けられないことが書かれていること（§3.3 の注意）', () => {
      expect(lines.some((l) => /class/.test(l) && /(見分けられ|区別でき|判別でき)/.test(l)), theme).toBe(true);
    });
  });

  describe('照合（§5.1・H6）', () => {
    it('assessWordPressThemes と同梱のテーマのデータ（data/wordpress-themes.json）が書かれていること', () => {
      expect(theme).toContain('assessWordPressThemes');
      expect(theme).toContain('wordpress-themes.json');
    });

    it('照合の決まりはプラグインと同じであることが同じ行に書かれていること（H6）', () => {
      expect(lines.some((l) => /テーマ/.test(l) && /プラグイン/.test(l) && /同じ/.test(l)), theme).toBe(true);
    });

    it('親テーマと子テーマのそれぞれで照合することが同じ行に書かれていること（§5.1）', () => {
      expect(lines.some((l) => /親/.test(l) && /子/.test(l) && /照合/.test(l) && !NO_MATCH.test(l)), theme).toBe(true);
    });

    it('テーマの照合の結果を WordPress 本体の件数・最大 CVSS に足さないことが書かれていること（H6）', () => {
      expect(
        lines.some(
          (l) =>
            /テーマ/.test(l) &&
            /(本体|maxCvss|advisories)/.test(l) &&
            /(足しません|足さない|足さず|加えません|加えない|含めません|含めない|入れません|入れない)/.test(l)
        ),
        theme
      ).toBe(true);
    });
  });

  describe('指摘（§5.3・H7）', () => {
    const defLines = linesOf(prose).filter((l) => l.includes('SEC-WP-THEME-CVE'));

    it('SEC-WP-THEME-CVE が生成部分の外に書かれ、status warning・severity low が同じ行にあること', () => {
      expect(defLines.some((l) => /\bwarning\b/.test(l) && /\blow\b/.test(l)), defLines.join('\n')).toBe(true);
    });

    it('陰性: SEC-WP-THEME-CVE の行に low より高い重大度（medium・high・critical）を書いていないこと（K3）', () => {
      expect(defLines.length).toBeGreaterThan(0);
      for (const l of defLines) expect(l, l).not.toMatch(/\b(medium|high|critical)\b/i);
    });

    it('SEC-WP-THEME-CVE の節に、サイトで 1 件・library-security・要確認が書かれていること（§5.3）', () => {
      const sec = sectionsContaining(prose, 'SEC-WP-THEME-CVE');
      expect(sec).toMatch(/1\s*件/);
      expect(sec).toContain('library-security');
      expect(sec).toMatch(/要確認/);
    });

    it('SEC-WP-PLUGIN-CVE の文面・findingId を変えないことが同じ行に書かれていること（H7）', () => {
      const sec = sectionsContaining(prose, 'SEC-WP-THEME-CVE');
      expect(
        linesOf(sec).some((l) => l.includes('SEC-WP-PLUGIN-CVE') && /(変えません|変えない|変えず|変わりません|変わらない|そのまま)/.test(l)),
        sec
      ).toBe(true);
    });
  });

  describe('DOC-06 の説明（外部 CSS の中身とテーマの style.css の例外）', () => {
    const doc06 = sectionsContaining(prose, 'DOC-06');
    const docLines = linesOf(doc06);

    it('前提: DOC-06 を書いた節が生成部分の外にあること', () => {
      expect(doc06.length).toBeGreaterThan(0);
    });

    it('外部の CSS の中身（コメントなど）は読まず、版は URL から取ることが書かれていること', () => {
      expect(docLines.some((l) => /CSS/.test(l) && /(読みません|読まない|読まず|読み取りません|読み取らない)/.test(l)), doc06).toBe(true);
      expect(doc06).toMatch(/URL/);
    });

    it('例外として、テーマの style.css の先頭をキャッシュからだけ読むことが同じ行に書かれていること', () => {
      expect(docLines.some((l) => l.includes('style.css') && /キャッシュ/.test(l)), doc06).toBe(true);
    });
  });

  it('陰性: 生成部分の外に、テーマを照合しないと言い切る旧い書き方（6.1 の表・6.7 の推定の規則）が残っていないこと', () => {
    for (const l of linesOf(prose)) expect(l, l).not.toMatch(THEME_NOT_MATCHED);
  });

  it('陰性: テーマについて書いた行に断定する語が無いこと（引用「…」と `…` は除く。K3）', () => {
    for (const l of lines.filter(isThemeLine)) expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
  });
});

// ---------------------------------------------------------------------------
// MAINTENANCE_GUIDE
// ---------------------------------------------------------------------------
describe('T06: MAINTENANCE_GUIDE（themes.json・並べ替え・大きさの上限）', () => {
  const guide = withoutCodeBlocks(read('docs/MAINTENANCE_GUIDE.md'));
  const themes = sectionsContaining(guide, 'data/advisories/wordpress/themes.json');

  it('前提: data/advisories/wordpress/themes.json を書いた節があること', () => {
    expect(themes.length).toBeGreaterThan(0);
  });

  it('themes.json は wordpress-plugins.mjs がプラグインと同じフィードから作ることが書かれていること（§4・H5）', () => {
    expect(themes).toContain('wordpress-plugins.mjs');
    expect(themes).toMatch(/plugins\.json/);
  });

  it('範囲と修正版を版の順に並べ替えること（プラグインにも効くこと）が書かれていること（H8）', () => {
    expect(themes).toMatch(/並べ/);
    expect(themes).toMatch(/範囲/);
    expect(themes).toMatch(/修正版/);
    const sortLines = linesOf(themes).filter((l) => /並べ/.test(l));
    expect(sortLines.join('\n')).toMatch(/プラグイン|両方|どちらも|共通/);
  });

  it('大きさの上限: テーマのデータは 1 MiB（80% で警告）で、dist の判定から除くことが書かれていること（§4）', () => {
    const size = sectionsContaining(guide, '1 MiB');
    expect(size.length).toBeGreaterThan(0);
    const lines = linesOf(size).filter((l) => /1 MiB/.test(l) || /themes\.json|テーマ/.test(l));
    expect(lines.some((l) => /1 MiB/.test(l) && /themes\.json|テーマ/.test(l)), size).toBe(true);
    expect(size).toMatch(/80\s*%/);
    expect(linesOf(size).some((l) => /wordpress-themes\.json|テーマ/.test(l) && /除/.test(l)), size).toBe(true);
  });

  it('陰性: 既存の上限（プラグインのデータ 8 MiB・advisory-db.json 2 MB・dist 3 MB）の記述は残っていること', () => {
    expect(sectionsContaining(guide, '8 MiB').length).toBeGreaterThan(0);
    const size = sectionsContaining(guide, 'check-size.mjs');
    expect(size).toMatch(/2 MB/);
    expect(size).toMatch(/3 MB/);
  });
});

// ---------------------------------------------------------------------------
// CHROME_WEB_STORE_GUIDE
// ---------------------------------------------------------------------------
describe('T06: CHROME_WEB_STORE_GUIDE（説明文に足せる 1 文の案）', () => {
  const guide = read('docs/CHROME_WEB_STORE_GUIDE.md');
  const candidates = linesOf(guide).filter((l) => /WordPress/.test(l) && /テーマ/.test(l) && /脆弱性/.test(l));

  it('WordPress のテーマの脆弱性の照合を、要確認として述べる文（言い切らない言い回し）があること', () => {
    expect(
      candidates.some((l) => /(要確認|確認)/.test(l) && /(場合があります|可能性|推定|違う|異なる)/.test(l)),
      candidates.join('\n')
    ).toBe(true);
  });

  it('陰性: その文は言い切らないこと（安全・該当なし・脆弱性があります・確実・必ず を書かない。K3）', () => {
    expect(candidates.length).toBeGreaterThan(0);
    for (const l of candidates) {
      expect(withoutQuoted(l), l).not.toMatch(ASSERTIVE);
      expect(withoutQuoted(l), l).not.toMatch(/確実|必ず/);
    }
  });

  it('陰性: v1.8.6 のプラグインの案・v1.8.7 の JS ライブラリの案・今の CMS の例の行は残っていること', () => {
    const all = linesOf(guide);
    expect(all.some((l) => /WordPress/.test(l) && /プラグイン/.test(l) && /推定/.test(l))).toBe(true);
    expect(all.some((l) => /ライブラリ/.test(l) && /脆弱性/.test(l) && /版/.test(l))).toBe(true);
    expect(all.some((l) => /CMS/.test(l) && l.includes('WordPress') && l.includes('Shopify'))).toBe(true);
  });
});

// ---------------------------------------------------------------------------
// src/shared/types.ts の古いコメント
// ---------------------------------------------------------------------------
describe('T06: src/shared/types.ts の古いコメント（脆弱性DBとは照合しない）', () => {
  const src = read('src/shared/types.ts');
  const srcLines = linesOf(src);

  /** `wpThemes?:` / `wpPlugins?:` の直前の JSDoc（1 行のコメント）を返す */
  const docOf = (field: string): string => {
    const i = srcLines.findIndex((l) => new RegExp(`^\\s*${field}\\?:`).test(l));
    if (i <= 0) return '';
    const prev = srcLines[i - 1];
    return /^\s*\/\*\*.*\*\/\s*$/.test(prev) ? prev : '';
  };

  it('前提: wpThemes と wpPlugins の直前に 1 行の説明のコメントがあること', () => {
    expect(docOf('wpThemes')).not.toBe('');
    expect(docOf('wpPlugins')).not.toBe('');
  });

  it('wpThemes のコメントがテーマの一覧と照合（または脆弱性・assessment）を述べること', () => {
    const doc = docOf('wpThemes');
    expect(doc).toMatch(/テーマ/);
    expect(doc).toMatch(/照合|脆弱性|assessment|Wordfence/);
    // 照合を否定する今の書き方（「脆弱性DBとは照合しない」）では通らない
    expect(doc).not.toMatch(NO_MATCH);
  });

  it.each(['wpThemes', 'wpPlugins'])('陰性: %s のコメントに「照合しない」の書き方が無いこと', (field) => {
    const doc = docOf(field);
    expect(doc, doc).not.toMatch(NO_MATCH);
  });

  it('陰性: ファイルのどこにも「脆弱性DBとは照合しない」が残っていないこと', () => {
    expect(src).not.toMatch(/脆弱性\s*DB\s*とは照合しない/);
  });
});

// ---------------------------------------------------------------------------
// PRIVACY_POLICY
// ---------------------------------------------------------------------------
describe('T06: PRIVACY_POLICY（テーマの style.css の先頭をキャッシュからだけ読む。日本語と英語）', () => {
  const policy = read('PRIVACY_POLICY.md');
  const all = linesOf(policy);
  // 1 項は 1 行の箇条書き（今の PRIVACY_POLICY の書き方）
  const ja = all.filter((l) => l.includes('style.css') && /テーマ/.test(l));
  const en = all.filter((l) => l.includes('style.css') && /\btheme/i.test(l) && !/[ぁ-んァ-ヶ]/.test(l));

  it('前提: style.css とテーマを書いた日本語の項と英語の項があること', () => {
    expect(ja.length).toBeGreaterThan(0);
    expect(en.length).toBeGreaterThan(0);
  });

  it('日本語: キャッシュからだけ・先頭 8 KB まで・版と親テーマの名前だけ・通信しない・保存も送信もしない、が同じ項にあること', () => {
    expect(
      ja.some(
        (l) =>
          /キャッシュ/.test(l) &&
          /8\s*(KB|KiB|キロバイト)/.test(l) &&
          /(版|バージョン)/.test(l) &&
          /親テーマ/.test(l) &&
          NO_NETWORK.test(l) &&
          /保存/.test(l) &&
          /送信(しません|しない|せず)|保存・送信しません|保存や送信をしません/.test(l)
      ),
      ja.join('\n')
    ).toBe(true);
  });

  it('英語: cache・first 8 KB・version と parent theme・no network request・not stored or sent、が同じ項にあること', () => {
    expect(
      en.some(
        (l) =>
          /cache/i.test(l) &&
          /8\s*(KB|KiB)/i.test(l) &&
          /version/i.test(l) &&
          /parent theme/i.test(l) &&
          /\b(no|not|never|without)\b[^.]*\b(network|request|requests)\b/i.test(l) &&
          /\b(not|never)\b[^.]*\b(store|stored|save|saved)\b/i.test(l) &&
          /\b(not|never)\b[^.]*\b(send|sent|transmit|transmitted|share|shared)\b/i.test(l)
      ),
      en.join('\n')
    ).toBe(true);
  });

  it('陰性: 外部送信ゼロの原則（第 1 章）が残っていること', () => {
    expect(policy).toMatch(/^##\s*1\.\s*No Data Transmission/m);
    expect(policy).toContain('外部の解析サーバー等への通信も一切行いません');
  });
});

// ---------------------------------------------------------------------------
// 権限は変わらない（K3）
// ---------------------------------------------------------------------------
describe('T06: 権限は変わらない', () => {
  const manifest = JSON.parse(read('public/manifest.json')) as {
    permissions?: string[];
    host_permissions?: string[];
    optional_permissions?: string[];
    optional_host_permissions?: string[];
  };

  it('permissions と host_permissions が今までと同じ集合であること', () => {
    expect(new Set(manifest.permissions ?? [])).toEqual(new Set(['activeTab', 'storage', 'scripting', 'webRequest', 'cookies']));
    expect(manifest.host_permissions).toEqual(['<all_urls>']);
  });

  it('陰性: 任意の権限（optional_permissions・optional_host_permissions）を足していないこと', () => {
    expect(manifest.optional_permissions ?? []).toEqual([]);
    expect(manifest.optional_host_permissions ?? []).toEqual([]);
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
    const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 't06-theme-hygiene-')));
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
    fs.writeFileSync(path.join(dir, 'tests', 'theme-docs.test.ts'), source, 'utf-8');
    const violations = scanTestHygiene({ rootDir: dir, version: v });
    const literal = violations.filter((x) => x.rule === 'current-version-literal');
    expect(literal.map((x) => x.line).sort((a, b) => a - b), formatViolations(violations)).toEqual([1, 3]);
    expect(violations.filter((x) => x.rule === 'version-allow-mark')).toEqual([]);
  });
});
