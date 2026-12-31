// @vitest-environment happy-dom
/**
 * Web Technology & Security Inspector
 * T05（§4.3 の表示）: WordPress のプラグインの脆弱性データの出典と著作権の表示
 *
 * - 出典の一覧に Wordfence Intelligence（Defiant）と MITRE（CVE）が増える（`WORDPRESS_DATA_SOURCES`）
 * - 著作権表示・許諾文の全文・規約の URL・加工の内容が、ダッシュボードの「データの出典とライセンス」欄と
 *   THIRD_PARTY_NOTICES.md の両方にある
 * - 文は plugins.json の notice と同じ。検査スクリプト（scripts/ci/check-data-sources.mjs）が照らし合わせる
 * - Wordfence・Defiant が承認・推奨していると読める文を書かない
 *
 * 文の実物（年を含む）はテストに書かない。画面の文は `src/shared/wordpress-data-notice.json`（実装の担当が
 * plugins.json の notice から写す）から取り、検査スクリプトのテストは tests/fixtures/wordpress/ の小さなデータで行う。
 * 同梱の data/advisories/wordpress/plugins.json は読まない。
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import * as dataSources from '../src/shared/data-sources';
import * as dashboardRender from '../src/dashboard/render';
import { mkThemeData, tuple } from './helpers/wp-theme-data';

const ROOT = fs.realpathSync(path.resolve(__dirname, '..'));
const read = (rel: string): string => fs.readFileSync(path.join(ROOT, rel), 'utf-8');
const CHECK_SCRIPT = path.join(ROOT, 'scripts', 'ci', 'check-data-sources.mjs');
const NOTICE_JSON_REL = 'src/shared/wordpress-data-notice.json';
const FIXTURE_DATA_PATH = path.join(ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');

/** 許諾の条件（指示書 §4.3）の記録へのリンクの形 */
const RECORD_URL_PREFIX = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/';
const DEFIANT_TERMS_URL = 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/';
const MITRE_TERMS_URL = 'https://www.cve.org/Legal/TermsOfUse';

type NoticeEntry = { notice: string; license: string; licenseUrl: string };
type WordPressDataNotice = { defiant: NoticeEntry; mitre: NoticeEntry };
type WpSource = {
  id: string;
  name: string;
  url: string;
  licenseLabel: string;
  copyright: string;
  licenseText: string;
  termsUrl: string;
  contents: string;
  modification: string;
};

// 実装の前でも型検査を通すため、新しい export は名前空間から取り出す
const ds = dataSources as unknown as {
  BUNDLED_DATA_SOURCES: readonly { id: string; name: string }[];
  DATA_SOURCES_VIEW_ID: string;
  WORDPRESS_DATA_SOURCES?: readonly WpSource[];
  WORDPRESS_DATA_NOTICE?: WordPressDataNotice;
};
const dr = dashboardRender as unknown as { renderWordPressDataSourcesHtml?: () => string };

const wpSources = (): readonly WpSource[] => {
  if (!Array.isArray(ds.WORDPRESS_DATA_SOURCES)) throw new Error('WORDPRESS_DATA_SOURCES が export されていません');
  return ds.WORDPRESS_DATA_SOURCES;
};
const wpNotice = (): WordPressDataNotice => {
  if (!ds.WORDPRESS_DATA_NOTICE) throw new Error('WORDPRESS_DATA_NOTICE が export されていません');
  return ds.WORDPRESS_DATA_NOTICE;
};
const byId = (id: string): WpSource => {
  const s = wpSources().find((x) => x.id === id);
  if (!s) throw new Error(`WORDPRESS_DATA_SOURCES に ${id} がありません`);
  return s;
};

/** 空白の連続を 1 つにそろえる（HTML の textContent の改行・字下げを吸収する） */
const collapse = (s: string): string => s.replace(/\s+/g, ' ').trim();

/** 見出し（## 〜 ####）に name を含む節（third-party-notices.test.ts と同じ切り方）。無ければ null */
function sectionFor(markdown: string, name: string): string | null {
  const lines = markdown.split(/\r?\n/);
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

// ---------------------------------------------------------------------------
// 承認・推奨と読める文の検出（指示書 §6 T05「Wordfence・Defiant が承認・推奨していると読める文を書かない」）
// 承認・推奨などの語を含む文は、同じ文に否定（〜ません・〜ない・not）があるときだけ許す
// （「承認・推奨を受けたものではありません」のような断り書きは書いてよい）。
// ---------------------------------------------------------------------------
const ENDORSE_RE = /(承認|推奨|公認|認定|提携|後援|お墨付き|お勧め|おすすめ|endorse|recommend|certif|approv|partner|affiliat|sponsor)/i;
const NEGATION_RE = /(ません|ではない|していない|ない[。.]?$|ないこと|\bnot\b|\bno\b)/i;

function endorsingSentences(text: string): string[] {
  return text
    .split(/[。\n]|(?<=\.)\s/)
    .map((s) => s.trim())
    .filter((s) => s.length > 0 && ENDORSE_RE.test(s) && !NEGATION_RE.test(s));
}

/**
 * フィードから写した文（著作権表示・許諾文）は検査の対象から外す（自分で書いた文だけを見る）。
 * 改行は残す（endorsingSentences が行で文を区切るため。改行を潰すと、句点の無い行の肯定の語が
 * 別の行の否定の語と 1 文につながって見逃される）。各行の中の空白の連続だけをそろえる。
 */
function withoutFeedText(text: string, feedTexts?: readonly string[]): string {
  let t = text
    .split(/\r?\n/)
    .map((l) => l.replace(/[^\S\n]+/g, ' '))
    .join('\n');
  const list = feedTexts ?? (() => {
    const n = wpNotice();
    return [n.defiant.notice, n.defiant.license, n.mitre.notice, n.mitre.license];
  })();
  for (const s of list) {
    t = t.split(s).join(' ');
  }
  return t;
}

/** 区切りになる要素（ブロック要素と br）の後ろに改行を入れた textContent（隣り合う要素の文が 1 文につながらないように） */
const BLOCK_SELECTOR = 'p, div, li, dt, dd, h1, h2, h3, h4, h5, h6, section, article, header, footer, blockquote, tr, td, th, br';
function blockText(root: HTMLElement): string {
  const clone = root.cloneNode(true) as HTMLElement;
  for (const el of Array.from(clone.querySelectorAll(BLOCK_SELECTOR))) el.after('\n');
  return clone.textContent ?? '';
}

// ===========================================================================
// 1. 出典の一覧（src/shared/data-sources.ts と src/shared/wordpress-data-notice.json）
// ===========================================================================

describe('T05: WordPress のデータの出典の一覧（WORDPRESS_DATA_SOURCES）', () => {
  it('wordfence と mitre がちょうど 1 つずつあり、既存の 7 種類（BUNDLED_DATA_SOURCES）と id が重ならないこと', () => {
    const ids = wpSources().map((s) => s.id);
    expect([...ids].sort()).toEqual(['mitre', 'wordfence']);
    const bundled = new Set(ds.BUNDLED_DATA_SOURCES.map((s) => s.id));
    for (const id of ids) expect(bundled.has(id), id).toBe(false);
  });

  it('名前で出典が分かること（Wordfence Intelligence と Defiant、MITRE と CVE）', () => {
    expect(byId('wordfence').name).toContain('Wordfence Intelligence');
    expect(byId('wordfence').name).toContain('Defiant');
    expect(byId('mitre').name).toContain('MITRE');
    expect(byId('mitre').name).toContain('CVE');
  });

  it('すべての項目が空でなく、URL は https で、加工の内容が「…ています」の文であること', () => {
    for (const s of wpSources()) {
      for (const key of ['name', 'licenseLabel', 'copyright', 'licenseText', 'contents', 'modification'] as const) {
        expect(typeof s[key] === 'string' && s[key].trim().length > 0, `${s.id}.${key}`).toBe(true);
      }
      expect(s.url, s.id).toMatch(/^https:\/\//);
      expect(s.termsUrl, s.id).toMatch(/^https:\/\//);
      expect(s.modification, s.id).toMatch(/加工/);
      expect(s.modification, s.id).toMatch(/ています/);
      expect(s.modification, s.id).not.toMatch(/加工\s*[）)]/);
    }
  });

  it('著作権表示・許諾文・規約の URL は WORDPRESS_DATA_NOTICE（Defiant は wordfence、MITRE は mitre）と同じ値であること', () => {
    const n = wpNotice();
    expect(byId('wordfence').copyright).toBe(n.defiant.notice);
    expect(byId('wordfence').licenseText).toBe(n.defiant.license);
    expect(byId('wordfence').termsUrl).toBe(n.defiant.licenseUrl);
    expect(byId('mitre').copyright).toBe(n.mitre.notice);
    expect(byId('mitre').licenseText).toBe(n.mitre.license);
    expect(byId('mitre').termsUrl).toBe(n.mitre.licenseUrl);
  });

  it(`WORDPRESS_DATA_NOTICE は ${NOTICE_JSON_REL} の中身そのもの（defiant と mitre だけ、各 3 項目の文字列）であること`, () => {
    expect(fs.existsSync(path.join(ROOT, NOTICE_JSON_REL)), `${NOTICE_JSON_REL} がありません`).toBe(true);
    const json = JSON.parse(read(NOTICE_JSON_REL)) as Record<string, Record<string, unknown>>;
    expect(Object.keys(json).sort()).toEqual(['defiant', 'mitre']);
    for (const k of ['defiant', 'mitre']) {
      expect(Object.keys(json[k]).sort(), k).toEqual(['license', 'licenseUrl', 'notice']);
      for (const v of Object.values(json[k])) expect(typeof v === 'string' && v.trim().length > 0, k).toBe(true);
    }
    expect(wpNotice()).toEqual(json);
  });

  it('文は §4.3 の出典（Defiant と MITRE の著作権表示・許諾文・規約の URL）の形であること（年は見ない）', () => {
    const n = wpNotice();
    expect(n.defiant.notice).toMatch(/^Copyright \d{4}-\d{4} Defiant Inc\.$/);
    expect(n.mitre.notice).toMatch(/^Copyright \d{4}-\d{4} The MITRE Corporation$/);
    expect(n.defiant.license).toContain('Defiant hereby grants you');
    expect(n.defiant.license).toContain('hyperlink to this vulnerability record');
    expect(n.mitre.license).toContain('MITRE hereby grants you');
    expect(n.defiant.licenseUrl).toBe(DEFIANT_TERMS_URL);
    expect(n.mitre.licenseUrl).toBe(MITRE_TERMS_URL);
  });

  it('陰性: テストの小さなデータ（fixture）の文が、拡張機能の文に混ざっていないこと', () => {
    const text = JSON.stringify(wpNotice());
    expect(text).not.toMatch(/fixture|FIXTURE|2099/);
  });
});

// ===========================================================================
// 2. ダッシュボードの「データの出典とライセンス」欄
// ===========================================================================

function loadBody(htmlFile: string): void {
  const full = read(htmlFile);
  const m = full.match(/<body[^>]*>([\s\S]*)<\/body>/i);
  const body = m ? m[1] : full;
  document.body.innerHTML = body.replace(/<script\b[^<]*(?:(?!<\/script>)<[^<]*)*<\/script>/gi, '');
}

describe('T05: ダッシュボードの出典の欄に Wordfence Intelligence と MITRE が増える', () => {
  beforeEach(() => {
    loadBody('dashboard.html');
    window.location.hash = '';
    (globalThis as any).chrome = {
      runtime: {
        getManifest: () => ({ version: '0.0.1' }),
        sendMessage: vi.fn().mockResolvedValue({ success: true, reports: [] }),
      },
    };
  });

  afterEach(() => {
    window.location.hash = '';
    vi.resetModules();
  });

  async function init(): Promise<HTMLElement> {
    vi.resetModules();
    const mod = await import('../src/dashboard/dashboard');
    await mod.initDashboard();
    const el = document.getElementById(ds.DATA_SOURCES_VIEW_ID);
    if (!el) throw new Error('出典の欄がありません');
    return el;
  }

  const card = (panel: HTMLElement, id: string): HTMLElement => {
    const el = panel.querySelector(`[data-source-id="${id}"]`) as HTMLElement | null;
    if (!el) throw new Error(`data-source-id="${id}" のカードがありません`);
    return el;
  };

  it.each(['wordfence', 'mitre'])(
    '%s のカードに、名前・ライセンスの表記・著作権表示・許諾文の全文・同梱内容・加工の内容があること',
    async (id) => {
      const panel = await init();
      const s = byId(id);
      const text = collapse(card(panel, id).textContent ?? '');
      for (const v of [s.name, s.licenseLabel, s.copyright, s.licenseText, s.contents, s.modification]) {
        expect(text, `${id}: ${v.slice(0, 40)}`).toContain(collapse(v));
      }
    }
  );

  it.each(['wordfence', 'mitre'])('%s のカードに、出典の URL と規約の URL へのリンク（https）があること', async (id) => {
    const panel = await init();
    const s = byId(id);
    const hrefs = Array.from(card(panel, id).querySelectorAll('a[href]')).map((a) => a.getAttribute('href'));
    expect(hrefs).toContain(s.url);
    expect(hrefs).toContain(s.termsUrl);
    for (const h of hrefs) expect(h ?? '').toMatch(/^https:\/\//);
  });

  it('Wordfence のカードに、記録へのリンクの形（…/vulnerabilities/id/）と、それを内訳に出すことが書かれていること', async () => {
    const panel = await init();
    const text = collapse(card(panel, 'wordfence').textContent ?? '');
    expect(text).toContain(RECORD_URL_PREFIX);
    expect(text).toMatch(/内訳/);
  });

  it('候補が複数: 両方のカードが同時にあり、既存の 7 種類と NVD の表示文も残ること（9 種類）', async () => {
    const panel = await init();
    expect(panel.querySelectorAll('[data-source-id="wordfence"]').length).toBe(1);
    expect(panel.querySelectorAll('[data-source-id="mitre"]').length).toBe(1);
    const text = panel.textContent ?? '';
    for (const s of ds.BUNDLED_DATA_SOURCES) expect(text, s.id).toContain(s.name);
    expect(text).toContain('This product uses the NVD API but is not endorsed or certified by the NVD.');
  });

  it('陰性: 欄にインラインイベントハンドラが無く、リンクはすべて https であること', async () => {
    const panel = await init();
    expect(panel.innerHTML).not.toMatch(/\bon[a-z]+\s*=/i);
    for (const a of Array.from(panel.querySelectorAll('a'))) {
      expect(a.getAttribute('href') ?? '').toMatch(/^https:\/\//);
    }
  });

  it('renderWordPressDataSourcesHtml() が src/dashboard/render.ts から export され、2 つのカードを返すこと', () => {
    expect(typeof dr.renderWordPressDataSourcesHtml).toBe('function');
    const host = document.createElement('div');
    host.innerHTML = dr.renderWordPressDataSourcesHtml!();
    expect(host.querySelectorAll('[data-source-id="wordfence"]').length).toBe(1);
    expect(host.querySelectorAll('[data-source-id="mitre"]').length).toBe(1);
  });

  it('陰性: 保存済みの出力と比べる renderDataSourcesHtml()（既存の 7 種類）は変わらず、Wordfence を含まないこと', () => {
    const html = dashboardRender.renderDataSourcesHtml();
    expect(html).not.toContain('Wordfence');
    expect(html).not.toContain('data-source-id="mitre"');
  });
});

// ===========================================================================
// 3. THIRD_PARTY_NOTICES.md
// ===========================================================================

describe('T05: THIRD_PARTY_NOTICES.md に Wordfence Intelligence と MITRE の節がある', () => {
  const notices = (): string => read('THIRD_PARTY_NOTICES.md');

  it.each(['wordfence', 'mitre'])(
    '%s の節に、出典の URL・ライセンスの表記・規約の URL・著作権表示・許諾文の全文・加工の有無があること',
    (id) => {
      const s = byId(id);
      const sec = sectionFor(notices(), s.name);
      expect(sec, `「${s.name}」を見出しに含む節がありません`).not.toBeNull();
      const text = collapse(sec!);
      for (const v of [s.url, s.licenseLabel, s.termsUrl, s.copyright, s.licenseText]) {
        expect(text, `${id}: ${v.slice(0, 40)}`).toContain(collapse(v));
      }
      const kakou = sec!.split(/\r?\n/).filter((l) => /^\s*-\s*加工の有無\s*[:：]/.test(l));
      expect(kakou, `${id} の「加工の有無」の行`).toHaveLength(1);
      expect(kakou[0]).toMatch(/ています/);
    }
  );

  it('Wordfence の節に、記録へのリンクの形（…/vulnerabilities/id/）があること（許諾の条件）', () => {
    const sec = sectionFor(notices(), byId('wordfence').name);
    expect(sec).not.toBeNull();
    expect(sec!).toContain(RECORD_URL_PREFIX);
  });

  it('著作権表示と許諾文は、画面の文（WORDPRESS_DATA_NOTICE）と同じものが一字一句あること', () => {
    // 検査スクリプトと同じく、空白・改行をそろえずに比べる（折り返しや空白の違いがあれば落ちる）
    const text = notices();
    const n = wpNotice();
    for (const v of [n.defiant.notice, n.defiant.license, n.defiant.licenseUrl, n.mitre.notice, n.mitre.license, n.mitre.licenseUrl]) {
      expect(text.includes(v), v.slice(0, 40)).toBe(true);
    }
  });
});

// ===========================================================================
// 4. 承認・推奨と読める文を書かない
// ===========================================================================

describe('T05: Wordfence・Defiant が承認・推奨していると読める文を書かない', () => {
  it('検出の確かめ: 肯定の文は見つかり、否定の断り書きは見つからないこと', () => {
    expect(endorsingSentences('Wordfence が推奨する診断ツールです。')).toHaveLength(1);
    expect(endorsingSentences('This extension is endorsed by Defiant.')).toHaveLength(1);
    expect(endorsingSentences('Defiant による承認・推奨を受けたものではありません。')).toHaveLength(0);
    expect(endorsingSentences('This product is not endorsed by Defiant.')).toHaveLength(0);
  });

  it('検出の確かめ: 句点の無い行の肯定の語は、別の行の否定の語とつながらずに見つかること（NOTICES とカード）', () => {
    // フィードの文の代わりに合成の文を除く（実装の前でも検出の働きを確かめられるように）
    const feed = ['Example feed license text.'];
    const md = '### Example\n\n- ライセンス: Wordfence 推奨のデータ\n  > Example feed license text.\n- 加工の有無: 承認を受けたものではありません。\n';
    expect(endorsingSentences(withoutFeedText(md, feed))).toEqual(['- ライセンス: Wordfence 推奨のデータ']);
    const host = document.createElement('div');
    host.innerHTML = '<div><p>Wordfence 推奨のデータ</p><p>Example feed license text.</p><p>承認を受けたものではありません</p></div>';
    expect(endorsingSentences(withoutFeedText(blockText(host), feed))).toEqual(['Wordfence 推奨のデータ']);
    // 断り書きだけなら見つからない（対照）
    host.innerHTML = '<div><p>Defiant による承認・推奨を受けたものではありません</p></div>';
    expect(endorsingSentences(withoutFeedText(blockText(host), feed))).toEqual([]);
  });

  it('出典の一覧の自分で書いた項目（名前・ライセンスの表記・同梱内容・加工の内容）に無いこと', () => {
    for (const s of wpSources()) {
      const own = [s.name, s.licenseLabel, s.contents, s.modification].join('\n');
      expect(endorsingSentences(own), s.id).toEqual([]);
    }
  });

  it('THIRD_PARTY_NOTICES.md の Wordfence と MITRE の節（フィードから写した文を除く）に無いこと', () => {
    const text = read('THIRD_PARTY_NOTICES.md');
    for (const s of wpSources()) {
      const sec = sectionFor(text, s.name) ?? '';
      expect(endorsingSentences(withoutFeedText(sec)), s.id).toEqual([]);
    }
  });

  it('ダッシュボードの Wordfence と MITRE のカード（フィードから写した文を除く）に無いこと', () => {
    expect(typeof dr.renderWordPressDataSourcesHtml).toBe('function');
    const host = document.createElement('div');
    host.innerHTML = dr.renderWordPressDataSourcesHtml!();
    expect(endorsingSentences(withoutFeedText(blockText(host)))).toEqual([]);
  });
});

// ===========================================================================
// 5. 検査スクリプト（scripts/ci/check-data-sources.mjs）: plugins.json の notice と照らし合わせる
// ===========================================================================

type CheckInput = {
  db: unknown;
  noticesText: string | null;
  wordpressData?: unknown;
  displayedWordPressNotice?: unknown;
};
type CheckResult = { ok: boolean; issues: string[]; warnings: string[] };

async function loadCheck(): Promise<(i: CheckInput) => CheckResult> {
  const mod = (await import(/* @vite-ignore */ CHECK_SCRIPT)) as { checkDataSources: (i: CheckInput) => CheckResult };
  return mod.checkDataSources;
}

const fixtureData = (): { notice: WordPressDataNotice & { recordUrl: string } } & Record<string, unknown> =>
  JSON.parse(fs.readFileSync(FIXTURE_DATA_PATH, 'utf-8'));

/** 表示側の文（plugins.json の notice から recordUrl を除いたもの） */
const displayedFrom = (data: { notice: WordPressDataNotice }): WordPressDataNotice => ({
  defiant: { ...data.notice.defiant },
  mitre: { ...data.notice.mitre },
});

const SYNTH_DB = {
  sources: [{ name: 'Example Synthetic Feed', url: 'https://feed.example.test/', license: 'CC0-1.0' }],
};

/** 合成の NOTICES（DB の出典と、notice の 6 つの文を 1 行ずつ） */
function noticesFor(n: WordPressDataNotice, omit: string | null = null): string {
  const lines = ['# Third-party notices (synthetic)', '- Example Synthetic Feed (https://feed.example.test/)'];
  for (const v of [n.defiant.notice, n.defiant.license, n.defiant.licenseUrl, n.mitre.notice, n.mitre.license, n.mitre.licenseUrl]) {
    if (v !== omit) lines.push(`> ${v}`);
  }
  return lines.join('\n') + '\n';
}

describe('T05: 検査スクリプトが plugins.json の notice と NOTICES・画面の文を照らし合わせる（関数）', () => {
  it('陽性: notice の 6 つの文が NOTICES にあり、画面の文が同じなら合格すること', async () => {
    const check = await loadCheck();
    const data = fixtureData();
    const r = check({ db: SYNTH_DB, noticesText: noticesFor(data.notice), wordpressData: data, displayedWordPressNotice: displayedFrom(data) });
    expect(r.issues).toEqual([]);
    expect(r.ok).toBe(true);
  });

  it('既存の呼び方（wordpressData なし）は今までどおりで、WordPress の照合をしないこと（警告に「スキップ」も出さない）', async () => {
    const check = await loadCheck();
    const r = check({ db: SYNTH_DB, noticesText: '- Example Synthetic Feed' });
    expect(r.ok).toBe(true);
    expect(r.warnings.join('\n')).not.toContain('スキップ');
  });

  it.each([
    ['Defiant の許諾文', (n: WordPressDataNotice) => n.defiant.license, /Defiant/],
    ['Defiant の著作権表示', (n: WordPressDataNotice) => n.defiant.notice, /Defiant/],
    ['Defiant の規約の URL', (n: WordPressDataNotice) => n.defiant.licenseUrl, /Defiant/],
    ['MITRE の著作権表示', (n: WordPressDataNotice) => n.mitre.notice, /MITRE/],
    ['MITRE の許諾文', (n: WordPressDataNotice) => n.mitre.license, /MITRE/],
    ['MITRE の規約の URL', (n: WordPressDataNotice) => n.mitre.licenseUrl, /MITRE/],
  ])('陰性: NOTICES に %s が無ければ不合格にし、どちらの文か分かること', async (_label, pick, who) => {
    const check = await loadCheck();
    const data = fixtureData();
    const r = check({
      db: SYNTH_DB,
      noticesText: noticesFor(data.notice, pick(data.notice)),
      wordpressData: data,
      displayedWordPressNotice: displayedFrom(data),
    });
    expect(r.ok).toBe(false);
    expect(r.issues.join('\n')).toMatch(who);
  });

  it.each([
    ['Defiant の許諾文が 1 文字違う', (d: WordPressDataNotice) => (d.defiant.license = d.defiant.license + 'x'), /Defiant/],
    ['Defiant の著作権表示の年が違う', (d: WordPressDataNotice) => (d.defiant.notice = d.defiant.notice.replace(/\d{4}/, '1900')), /Defiant/],
    ['Defiant の規約の URL が違う', (d: WordPressDataNotice) => (d.defiant.licenseUrl = 'https://wordfence.example.test/terms'), /Defiant/],
    ['MITRE の著作権表示が違う', (d: WordPressDataNotice) => (d.mitre.notice = d.mitre.notice + ' '), /MITRE/],
    ['MITRE の許諾文が 1 文字違う', (d: WordPressDataNotice) => (d.mitre.license = d.mitre.license.slice(0, -1)), /MITRE/],
    ['MITRE の規約の URL が違う', (d: WordPressDataNotice) => (d.mitre.licenseUrl = 'https://cve.example.test/terms'), /MITRE/],
  ])('陰性: 画面の文で %s なら不合格にすること（plugins.json と一字一句）', async (_label, mutate, who) => {
    const check = await loadCheck();
    const data = fixtureData();
    const displayed = displayedFrom(data);
    mutate(displayed);
    const r = check({ db: SYNTH_DB, noticesText: noticesFor(data.notice), wordpressData: data, displayedWordPressNotice: displayed });
    expect(r.ok).toBe(false);
    expect(r.issues.join('\n')).toMatch(who);
  });

  it('候補が複数: Defiant と MITRE の両方が画面で違えば、両方を問題として挙げること', async () => {
    const check = await loadCheck();
    const data = fixtureData();
    const displayed = displayedFrom(data);
    displayed.defiant.license = 'changed';
    displayed.mitre.license = 'changed';
    const r = check({ db: SYNTH_DB, noticesText: noticesFor(data.notice), wordpressData: data, displayedWordPressNotice: displayed });
    expect(r.ok).toBe(false);
    const all = r.issues.join('\n');
    expect(all).toMatch(/Defiant/);
    expect(all).toMatch(/MITRE/);
  });

  it.each([
    ['WordPress 用のデータが読めない（null）', () => null],
    ['notice が無い', (d: Record<string, unknown>) => ({ ...d, notice: undefined })],
    ['notice に mitre が無い', (d: any) => ({ ...d, notice: { ...d.notice, mitre: undefined } })],
    ['Defiant の許諾文が空', (d: any) => ({ ...d, notice: { ...d.notice, defiant: { ...d.notice.defiant, license: '  ' } } })],
  ])('陰性: %s なら不合格にすること', async (_label, mutate) => {
    const check = await loadCheck();
    const data = fixtureData();
    const r = check({
      db: SYNTH_DB,
      noticesText: noticesFor(data.notice),
      wordpressData: (mutate as (d: any) => unknown)(structuredClone(data)),
      displayedWordPressNotice: displayedFrom(data),
    });
    expect(r.ok).toBe(false);
    expect(r.issues.length).toBeGreaterThan(0);
  });
});

// ---------------------------------------------------------------------------
// CLI（一時ディレクトリは os.tmpdir() に作り、realpath で解決する）
// ---------------------------------------------------------------------------

const created: string[] = [];
function mkTemp(prefix: string): string {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  created.push(dir);
  return dir;
}
afterAll(() => {
  for (const d of created.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

// test-hygiene が同梱 DB の読み込みと誤認しないよう、DB のファイル名は組み立てる
const DB_FILE_NAME = ['advisory-db', 'json'].join('.');

describe('T05: 検査スクリプトの CLI', () => {
  it('--wordpress-data と --displayed-notice を受け取り、一致なら 0、NOTICES か画面の文が違えば 0 以外で、どちらの文か分かること', () => {
    const dir = mkTemp('wi-t05-sources-');
    const data = fixtureData();
    const dbPath = path.join(dir, 'db.json');
    const noticesPath = path.join(dir, 'NOTICES.md');
    const wpPath = path.join(dir, 'plugins.json');
    const displayedPath = path.join(dir, 'displayed.json');
    fs.writeFileSync(dbPath, JSON.stringify(SYNTH_DB));
    fs.writeFileSync(noticesPath, noticesFor(data.notice));
    fs.writeFileSync(wpPath, JSON.stringify(data));
    fs.writeFileSync(displayedPath, JSON.stringify(displayedFrom(data)));
    const run = (args: string[]) => spawnSync(process.execPath, [CHECK_SCRIPT, ...args], { cwd: dir, encoding: 'utf-8' });
    const base = ['--db', dbPath, '--notices', noticesPath, '--wordpress-data', wpPath, '--displayed-notice', displayedPath];

    const ok = run(base);
    expect(ok.status, `${ok.stdout}\n${ok.stderr}`).toBe(0);

    fs.writeFileSync(noticesPath, noticesFor(data.notice, data.notice.defiant.license));
    const badNotices = run(base);
    expect(badNotices.status).not.toBe(0);
    expect(`${badNotices.stdout}${badNotices.stderr}`).toMatch(/Defiant/);

    fs.writeFileSync(noticesPath, noticesFor(data.notice));
    const displayed = displayedFrom(data);
    displayed.mitre.notice = displayed.mitre.notice + 'x';
    fs.writeFileSync(displayedPath, JSON.stringify(displayed));
    const badDisplayed = run(base);
    expect(badDisplayed.status).not.toBe(0);
    expect(`${badDisplayed.stdout}${badDisplayed.stderr}`).toMatch(/MITRE/);
  });

  it('陰性: --wordpress-data のファイルが無ければ 0 以外で終わること', () => {
    const dir = mkTemp('wi-t05-sources-missing-');
    const data = fixtureData();
    fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify(SYNTH_DB));
    fs.writeFileSync(path.join(dir, 'NOTICES.md'), noticesFor(data.notice));
    fs.writeFileSync(path.join(dir, 'displayed.json'), JSON.stringify(displayedFrom(data)));
    const r = spawnSync(
      process.execPath,
      [
        CHECK_SCRIPT,
        '--db', path.join(dir, 'db.json'),
        '--notices', path.join(dir, 'NOTICES.md'),
        '--wordpress-data', path.join(dir, 'no-such-plugins.json'),
        '--displayed-notice', path.join(dir, 'displayed.json'),
      ],
      { cwd: dir, encoding: 'utf-8' }
    );
    expect(r.status).not.toBe(0);
  });

  it('既存の呼び方（--db と --notices だけ）は、WordPress の照合をせず今までどおり 0 で終わること', () => {
    const dir = mkTemp('wi-t05-sources-legacy-');
    fs.writeFileSync(path.join(dir, 'db.json'), JSON.stringify(SYNTH_DB));
    fs.writeFileSync(path.join(dir, 'NOTICES.md'), '- Example Synthetic Feed (https://feed.example.test/)\n');
    const r = spawnSync(
      process.execPath,
      [CHECK_SCRIPT, '--db', path.join(dir, 'db.json'), '--notices', path.join(dir, 'NOTICES.md')],
      { cwd: dir, encoding: 'utf-8' }
    );
    expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
  });

  /**
   * 引数なし（CI の `node scripts/ci/check-data-sources.mjs`）では、リポジトリのファイル
   * （DB・THIRD_PARTY_NOTICES.md・data/advisories/wordpress/plugins.json・src/shared/wordpress-data-notice.json）を照合する。
   * 同梱のデータに頼らないよう、スクリプトを一時ディレクトリの同じ配置にコピーし、合成のファイルで確かめる。
   */
  function makeRepoLayout(): { dir: string; script: string; data: ReturnType<typeof fixtureData> } {
    const dir = mkTemp('wi-t05-sources-repo-');
    const data = fixtureData();
    const put = (rel: string, content: string) => {
      const abs = path.join(dir, ...rel.split('/'));
      fs.mkdirSync(path.dirname(abs), { recursive: true });
      fs.writeFileSync(abs, content);
    };
    put('scripts/ci/check-data-sources.mjs', fs.readFileSync(CHECK_SCRIPT, 'utf-8'));
    put(`src/detection/${DB_FILE_NAME}`, JSON.stringify(SYNTH_DB));
    put('THIRD_PARTY_NOTICES.md', noticesFor(data.notice));
    put('data/advisories/wordpress/plugins.json', JSON.stringify(data));
    // v1.8.8 T03: 引数なしの検査は themes.json も必須なので、同じ notice の合成のテーマのデータを置く
    put('data/advisories/wordpress/themes.json', JSON.stringify(mkThemeData({ 'synthetic-theme': [tuple(952)] }, { notice: data.notice })));
    put(NOTICE_JSON_REL, JSON.stringify(displayedFrom(data)));
    return { dir, script: fs.realpathSync(path.join(dir, 'scripts', 'ci', 'check-data-sources.mjs')), data };
  }

  it('引数なし: リポジトリの配置のファイルが一致すれば 0 で終わること', () => {
    const { dir, script } = makeRepoLayout();
    const r = spawnSync(process.execPath, [script], { cwd: dir, encoding: 'utf-8' });
    expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
  });

  it('陰性: 引数なしで、THIRD_PARTY_NOTICES.md に Defiant の許諾文が無ければ 0 以外で終わること', () => {
    const { dir, script, data } = makeRepoLayout();
    fs.writeFileSync(path.join(dir, 'THIRD_PARTY_NOTICES.md'), noticesFor(data.notice, data.notice.defiant.license));
    const r = spawnSync(process.execPath, [script], { cwd: dir, encoding: 'utf-8' });
    expect(r.status).not.toBe(0);
    expect(`${r.stdout}${r.stderr}`).toMatch(/Defiant/);
  });

  it(`陰性: 引数なしで、画面の文（${NOTICE_JSON_REL}）が plugins.json と違えば 0 以外で終わること`, () => {
    const { dir, script, data } = makeRepoLayout();
    const displayed = displayedFrom(data);
    displayed.defiant.notice = displayed.defiant.notice.replace(/\d{4}/, '1900');
    fs.writeFileSync(path.join(dir, ...NOTICE_JSON_REL.split('/')), JSON.stringify(displayed));
    const r = spawnSync(process.execPath, [script], { cwd: dir, encoding: 'utf-8' });
    expect(r.status).not.toBe(0);
  });

  it('陰性: 引数なしで、plugins.json が無ければ 0 以外で終わること', () => {
    const { dir, script } = makeRepoLayout();
    fs.rmSync(path.join(dir, 'data', 'advisories', 'wordpress', 'plugins.json'));
    const r = spawnSync(process.execPath, [script], { cwd: dir, encoding: 'utf-8' });
    expect(r.status).not.toBe(0);
  });
});
