/**
 * Web Technology & Security Inspector
 * WordPress のプラグインの指摘 SEC-WP-PLUGIN-CVE（タスク T04。指示書 H10・H12・§5.4・§6 T04）
 * (tests/wp-plugin-finding.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T04.md
 *
 * - 該当が 1 件以上のプラグインが 1 つ以上あるとき、サイトで 1 件（category library-security・warning・low）
 * - 該当なし・版不明（全版対象の該当なし）・収録なし・読み込めなかっただけのサイトでは出ない（陰性）
 * - findingId はプラグインの slug と版の組で決まり、並び順に左右されない
 * - 要確認の件数とバッジは 1 件だけ増える。WordPress 本体の照合の件数（librarySecurity）は変えない（H10）
 * - 文面に「安全」「該当なし」「脆弱性があります」が無い
 *
 * データは固定データ tests/fixtures/wordpress/plugins.fixture.json（と、それを土台にした合成のデータ）を、
 * 読み込みの関数（loadWordPressPluginData）で渡す。ネットワークには出ない。ホストは *.example.test、版はすべて合成の値。
 */
import { describe, expect, it, vi } from 'vitest';
import * as fs from 'fs';
import * as path from 'path';
import {
  executeInspection,
  HEADER_DEPENDENT_CHECK_PREFIXES,
  InspectionDependencies,
} from '../src/background/service-worker';
import type { DomSignals, FindingException, InspectionReport, SecurityCheckResult } from '../src/shared/types';
import { REPO_ROOT } from './helpers/release-version';

const CHECK_ID = 'SEC-WP-PLUGIN-CVE';
const CHECK_NAME = 'WordPress プラグインの既知の脆弱性（要確認）';

const H = 'https://wp-finding.example.test';
const PAGE_URL = `${H}/`;
const P = (slug: string, rest: string): string => `${H}/wp-content/plugins/${slug}/${rest}`;

const FIXTURE_PATH = path.join(REPO_ROOT, 'tests', 'fixtures', 'wordpress', 'plugins.fixture.json');
const fixtureData = (): Record<string, unknown> =>
  JSON.parse(fs.readFileSync(FIXTURE_PATH, 'utf-8')) as Record<string, unknown>;

/** 固定 DB で WordPress 本体に既知の脆弱性が当たる版（tests/wordpress-plugin-inspection.test.ts と同じ） */
const CORE_VERSION = '5.8.2';

const wpDom = (scriptUrls: string[]): DomSignals => ({
  url: PAGE_URL,
  title: 'WP finding',
  metaTags: [{ name: 'generator', content: `WordPress ${CORE_VERSION}` }],
  scriptUrls,
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: [],
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
});

/**
 * 固定データとの照合の結果（T03 の規則）:
 * - Alpha-Forms 1.2.0 → needs-review 2 件（[* 〜 2.3.0] と [1.0.0 〜 1.4.2]）
 * - gamma-seo（?ver= なし）→ version-unknown、全版対象 1 件
 * - beta-gallery 2.0.5 → needs-review 1 件（[* 〜 2.1.0)。[2.0.0 〜 2.0.5) には入らない）
 * - omega-unlisted 1.0.0 → not-covered
 * 該当のあるプラグイン 3 個・該当の総数 2 + 1 + 1 = 4 件
 */
const URLS_A = [
  P('Alpha-Forms', 'js/form.js?ver=1.2.0'),
  P('gamma-seo', 'js/seo.js'),
  P('omega-unlisted', 'js/x.js?ver=1.0.0'),
  P('beta-gallery', 'js/g.js?ver=2.0.5'),
];
const domA = (): DomSignals => wpDom(URLS_A);
const domAReversed = (): DomSignals => wpDom([...URLS_A].reverse());
/** Alpha-Forms の版だけを変える（1.3.0 でも同じ 2 件に当たる。slug と版の組だけが変わる） */
const domAOtherVersion = (): DomSignals =>
  wpDom(URLS_A.map((u) => (u.includes('Alpha-Forms') ? P('Alpha-Forms', 'js/form.js?ver=1.3.0') : u)));
/** 該当するプラグインを 1 つ足す（zeta-cache 0.9.2 → (0.9.0 〜 0.9.4] に当たる） */
const domAPlus = (): DomSignals => wpDom([...URLS_A, P('zeta-cache', 'js/c.js?ver=0.9.2')]);

/**
 * 該当の無いサイト:
 * - alpha-forms 3.0.0 → no-match
 * - beta-gallery（?ver= なし）→ version-unknown（全版対象の記録が無いので該当 0）
 * - omega-unlisted 1.0.0 → not-covered
 */
const domNoMatch = (): DomSignals =>
  wpDom([
    P('alpha-forms', 'js/form.js?ver=3.0.0'),
    P('beta-gallery', 'js/g.js'),
    P('omega-unlisted', 'js/x.js?ver=1.0.0'),
  ]);

/** 全版対象の記録を持つ合成のプラグイン 7 つ（版不明でも該当する） */
const SEVEN = ['wpi-p1', 'wpi-p2', 'wpi-p3', 'wpi-p4', 'wpi-p5', 'wpi-p6', 'wpi-p7'];
const sevenData = (): Record<string, unknown> => {
  const base = fixtureData();
  const plugins: Record<string, unknown[]> = {};
  SEVEN.forEach((slug, i) => {
    // 22 文字の base64url（末尾の文字は下位 4 ビットが 0 の 'A'）
    const id22 = `${'A'.repeat(20)}${'BCDEFGH'[i]}A`;
    plugins[slug] = [[id22, `2099-${i + 1}`, 5, [['*', 1, '*', 1]], [], 0]];
  });
  return { ...base, plugins, pluginCount: SEVEN.length, recordCount: SEVEN.length };
};
const domSeven = (): DomSignals => wpDom(SEVEN.map((s) => P(s, 'js/a.js')));

interface RunOptions {
  load?: () => Promise<unknown>;
  exceptions?: FindingException[];
  headersObserved?: boolean;
}

async function run(dom: DomSignals, opts: RunOptions = {}): Promise<{ report: InspectionReport; badge: ReturnType<typeof vi.fn> }> {
  const badge = vi.fn();
  const deps: InspectionDependencies = {
    tab: { id: 64, url: PAGE_URL },
    fetchDomSignals: vi.fn().mockResolvedValue(dom),
    fetchRuntimeVersions: vi.fn().mockResolvedValue({ versions: {}, frameworkMarkers: [] }),
    getCachedHeaders: vi
      .fn()
      .mockResolvedValue(opts.headersObserved === false ? null : { url: PAGE_URL, headers: { server: ['nginx'] }, observed: true }),
    getInspectedCookies: vi.fn().mockResolvedValue([]),
    getAllFindingExceptions: vi.fn().mockResolvedValue(opts.exceptions ?? []),
    saveReport: vi.fn().mockResolvedValue(undefined),
    updateBadge: badge,
    hasWebRequestPermission: true,
    ...(opts.load ? { loadWordPressPluginData: opts.load } : {}),
  };
  const report = await executeInspection(deps);
  return { report, badge };
}

const loadFixture = async (): Promise<unknown> => fixtureData();

const wpFindings = (r: InspectionReport): SecurityCheckResult[] => r.securityChecks.filter((c) => c.checkId === CHECK_ID);

function onlyFinding(r: InspectionReport): SecurityCheckResult {
  const f = wpFindings(r);
  expect(f.length, `${CHECK_ID} がちょうど 1 件`).toBe(1);
  return f[0];
}

const lastBadgeCount = (badge: ReturnType<typeof vi.fn>): number => {
  expect(badge).toHaveBeenCalled();
  return badge.mock.calls[badge.mock.calls.length - 1][0] as number;
};

const nospace = (s: string): string => s.replace(/\s+/g, '');
const BANNED_WORDS = ['安全', '該当なし', '脆弱性があります'] as const;

// ---------------------------------------------------------------------------
// 陽性: サイトで 1 件
// ---------------------------------------------------------------------------

describe('§5.4 陽性: 該当のあるプラグインがあれば、サイトで 1 件', () => {
  it('ちょうど 1 件で、checkId・name・category・status・severity が §5.4 のとおり', async () => {
    const { report } = await run(domA(), { load: loadFixture });
    const f = onlyFinding(report);
    expect(f.name).toBe(CHECK_NAME);
    expect(f.category).toBe('library-security');
    expect(f.status).toBe('warning');
    expect(f.severity).toBe('low');
    expect(typeof f.findingId).toBe('string');
    expect((f.findingId ?? '').length).toBeGreaterThan(0);
  });

  it('observed: 該当のあるプラグインの数（3 個）・該当の総数（4 件）・プラグインごとの版と件数', async () => {
    const { report } = await run(domA(), { load: loadFixture });
    const o = onlyFinding(report).observed;
    const flat = nospace(o);
    expect(flat).toMatch(/3個/);
    expect(flat).toMatch(/4件/);
    expect(o.toLowerCase()).toContain('alpha-forms');
    expect(o).toContain('1.2.0');
    expect(o).toContain('gamma-seo');
    expect(o).toContain('版不明');
    expect(o).toContain('beta-gallery');
    expect(o).toContain('2.0.5');
    // 該当の無いプラグイン（収録なし）は並べない
    expect(o).not.toContain('omega-unlisted');
  });

  it('observed: プラグインが 6 つ以上なら最大 5 つを並べ、ほかは「ほか n 個」（7 − 5 = 2）', async () => {
    const { report } = await run(domSeven(), { load: async () => sevenData() });
    const o = onlyFinding(report).observed;
    const listed = SEVEN.filter((s) => o.includes(s));
    expect(listed.length).toBe(5);
    expect(nospace(o)).toContain('ほか2個');
    expect(nospace(o)).toMatch(/7個/);
    expect(nospace(o)).toMatch(/7件/);
  });

  it('プラグインが 5 つ以下なら「ほか」を出さない（陰性）', async () => {
    const { report } = await run(domA(), { load: loadFixture });
    expect(nospace(onlyFinding(report).observed)).not.toMatch(/ほか\d+個/);
  });

  it('description は推定した版による判定で断定できないこと、recommendation は管理画面で版を確かめ修正版以上に更新すること', async () => {
    const { report } = await run(domA(), { load: loadFixture });
    const f = onlyFinding(report);
    expect(f.description).toContain('推定');
    expect(f.description).toContain('断定');
    expect(f.recommendation).toContain('管理画面');
    expect(f.recommendation).toContain('修正版');
  });

  it('description・recommendation・observed に、版の注意（WP_PLUGIN_VERSION_CAUTION）の文をそのまま入れない（レポートで 1 回だけにするため）', async () => {
    const sharedPath = path.join(REPO_ROOT, 'src', 'shared', 'wp-plugin-display.ts');
    expect(fs.existsSync(sharedPath), 'src/shared/wp-plugin-display.ts がありません').toBe(true);
    const m = (await import(/* @vite-ignore */ sharedPath)) as { WP_PLUGIN_VERSION_CAUTION?: unknown };
    expect(typeof m.WP_PLUGIN_VERSION_CAUTION).toBe('string');
    const caution = m.WP_PLUGIN_VERSION_CAUTION as string;
    const { report } = await run(domA(), { load: loadFixture });
    const f = onlyFinding(report);
    for (const field of [f.description, f.recommendation, f.observed]) expect(field).not.toContain(caution);
  });

  it('name・observed・description・recommendation に「安全」「該当なし」「脆弱性があります」が無い', async () => {
    for (const [dom, load] of [
      [domA(), loadFixture],
      [domSeven(), async () => sevenData()],
    ] as const) {
      const { report } = await run(dom, { load });
      const f = onlyFinding(report);
      for (const field of [f.name, f.observed, f.description, f.recommendation]) {
        for (const w of BANNED_WORDS) expect(field, w).not.toContain(w);
      }
    }
  });

  it('版不明でも全版対象の記録に当たれば出る（gamma-seo だけのサイト）', async () => {
    const { report } = await run(wpDom([P('gamma-seo', 'js/seo.js')]), { load: loadFixture });
    expect(onlyFinding(report).severity).toBe('low');
  });
});

// ---------------------------------------------------------------------------
// 陰性: 出ないサイト
// ---------------------------------------------------------------------------

describe('§5.4 陰性: 該当なし・版不明だけ・収録なし・読み込めなかったサイトでは出ず、何も増えない', () => {
  it('該当なし・版不明（全版対象の該当なし）・収録なしだけのサイト: 出ない。要確認の件数・バッジ・指摘の一覧が照合しないときと同じ', async () => {
    const base = await run(domNoMatch());
    const { report, badge } = await run(domNoMatch(), { load: loadFixture });
    // 前提: 照合は行われている
    const wp = report.technologies.find((t) => t.technology === 'WordPress');
    const statuses = (wp?.wpPlugins ?? []).map((p) => p.assessment?.status).sort();
    expect(statuses).toEqual(['no-match', 'not-covered', 'version-unknown']);

    expect(wpFindings(report)).toEqual([]);
    expect(report.summary.requiresAttentionCount).toBe(base.report.summary.requiresAttentionCount);
    expect(report.summary.securityFindings).toEqual(base.report.summary.securityFindings);
    expect(report.securityChecks.map((c) => c.checkId)).toEqual(base.report.securityChecks.map((c) => c.checkId));
    expect(lastBadgeCount(badge)).toBe(lastBadgeCount(base.badge));
  });

  it('データを読み込めなかった（すべて unavailable）サイト: 出ない', async () => {
    const base = await run(domA());
    const { report } = await run(domA(), {
      load: async () => {
        throw new Error('load failed');
      },
    });
    expect(wpFindings(report)).toEqual([]);
    expect(report.summary.requiresAttentionCount).toBe(base.report.summary.requiresAttentionCount);
  });

  it('読み込みの関数を渡さない呼び出し元（照合しない）: 出ない', async () => {
    const { report } = await run(domA());
    expect(wpFindings(report)).toEqual([]);
  });

  it('WordPress でないページ: 出ない', async () => {
    const dom = wpDom([`${H}/assets/plugins/alpha-forms/js/form.js?ver=1.2.0`]);
    dom.metaTags = [];
    const { report } = await run(dom, { load: loadFixture });
    expect(wpFindings(report)).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 件数・バッジ・H10
// ---------------------------------------------------------------------------

describe('§5.4: 要確認の件数とバッジは 1 件だけ増える。本体の照合の件数は変えない（H10）', () => {
  it('requiresAttentionCount・low の件数・バッジが、照合しないときより 1 だけ多い', async () => {
    const base = await run(domA());
    const { report, badge } = await run(domA(), { load: loadFixture });
    expect(report.summary.requiresAttentionCount).toBe(base.report.summary.requiresAttentionCount + 1);
    expect(report.summary.securityFindings.low).toBe(base.report.summary.securityFindings.low + 1);
    expect(lastBadgeCount(badge)).toBe(lastBadgeCount(base.badge) + 1);
  });

  it('プラグインが 7 つ該当しても、増えるのは 1 件だけ', async () => {
    const base = await run(domSeven());
    const { report } = await run(domSeven(), { load: async () => sevenData() });
    expect(report.summary.requiresAttentionCount).toBe(base.report.summary.requiresAttentionCount + 1);
  });

  it('librarySecurity（EOL・脆弱なライブラリ・不一致の数）と SEC-CVE-* は変わらない', async () => {
    const base = await run(domA());
    const { report } = await run(domA(), { load: loadFixture });
    expect(report.summary.librarySecurity).toEqual(base.report.summary.librarySecurity);
    const cve = (r: InspectionReport) => r.securityChecks.filter((c) => c.checkId.startsWith('SEC-CVE-'));
    expect(cve(report)).toEqual(cve(base.report));
    // ほかの指摘は同じで、増えたのは SEC-WP-PLUGIN-CVE だけ
    const others = (r: InspectionReport) => r.securityChecks.filter((c) => c.checkId !== CHECK_ID).map((c) => c.checkId);
    expect(others(report)).toEqual(others(base.report));
  });
});

// ---------------------------------------------------------------------------
// findingId（例外の設定）
// ---------------------------------------------------------------------------

describe('§5.4: findingId は slug と版の組で決まり、並び順に左右されない', () => {
  const idOf = async (dom: DomSignals): Promise<string> => onlyFinding((await run(dom, { load: loadFixture })).report).findingId ?? '';

  it('プラグインの並び順を入れ替えても同じ', async () => {
    expect(await idOf(domAReversed())).toBe(await idOf(domA()));
  });

  it('同じページを 2 回調べても同じ（決定的）', async () => {
    expect(await idOf(domA())).toBe(await idOf(domA()));
  });

  it('該当するプラグインの版が変わると変わる', async () => {
    expect(await idOf(domAOtherVersion())).not.toBe(await idOf(domA()));
  });

  it('該当するプラグインが増えると変わる', async () => {
    expect(await idOf(domAPlus())).not.toBe(await idOf(domA()));
  });

  it('許容した後に別のプラグインが該当したら、もう一度出る（例外が当たらない）', async () => {
    const id = await idOf(domA());
    const exception = (): FindingException => ({
      id: 'ex-wp-plugin-1',
      findingId: id,
      status: 'accepted',
      reason: 'テストの許容',
      createdAt: new Date().toISOString(),
    });
    const base = await run(domA());

    const same = await run(domA(), { load: loadFixture, exceptions: [exception()] });
    expect(onlyFinding(same.report).exceptionStatus).toBe('accepted');
    expect(same.report.summary.requiresAttentionCount).toBe(base.report.summary.requiresAttentionCount);

    const plus = await run(domAPlus(), { load: loadFixture, exceptions: [exception()] });
    expect(onlyFinding(plus.report).exceptionStatus).not.toBe('accepted');
    const basePlus = await run(domAPlus());
    expect(plus.report.summary.requiresAttentionCount).toBe(basePlus.report.summary.requiresAttentionCount + 1);
  });
});

// ---------------------------------------------------------------------------
// ヘッダーに依存しない
// ---------------------------------------------------------------------------

describe('SEC-WP-PLUGIN-CVE はヘッダーに依存しない（アセットの URL からの推定）', () => {
  it('HEADER_DEPENDENT_CHECK_PREFIXES のどれにも当たらない', () => {
    expect(HEADER_DEPENDENT_CHECK_PREFIXES.some((p) => CHECK_ID.startsWith(p))).toBe(false);
  });

  it('ヘッダーを観測できなかったときも warning のまま（unknown にしない）', async () => {
    const { report } = await run(domA(), { load: loadFixture, headersObserved: false });
    const f = onlyFinding(report);
    expect(f.status).toBe('warning');
    expect(f.severity).toBe('low');
  });
});
