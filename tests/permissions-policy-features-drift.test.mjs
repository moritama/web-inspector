/**
 * v1.8.3 T04 F1: 機能名の一覧の週次照合（§3.4・H6）
 *
 * - scripts/advisories/check-permissions-policy-features.mjs が、W3C の features.md を取得し、
 *   見出し（Standardized / Proposed / Experimental / Retired）ごとの機能名を抜き出して、
 *   src/shared/permissions-policy-features.json の一覧と比べる。
 * - 報告する差: 追加された名前・消えた名前・区分の移動。一致すれば「ずれなし」（none）。
 *   取得の失敗・見出しが無い・名前が 0 件は「未確認」（unchecked）で、例外を出さず CLI は 0 で終わる。
 * - 結果は check-distro-map.mjs と同じく build-report.json に記録する（キーは permissionsPolicyFeaturesDrift）。
 *   src の一覧は書き換えない。
 * - ネットワークには出ない。取得関数に偽の fetch を渡す。CLI のテストは --import で globalThis.fetch を偽物に差し替える。
 * - features.md の形（見出し・表の 1 列目のバッククォート・注の <sup>）は設計メモ docs/dev/v1.8.3/design/T04.md の「外部の事実」のとおり。
 * - 日付は 2090 年代の合成。合成の機能名は「zz-」で始める（実在しない名前）。
 */

import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import {
  FEATURES_MD_URL,
  checkPermissionsPolicyFeatures,
  compareFeatureLists,
  createFetchText,
  parseFeaturesMarkdown,
  runPermissionsPolicyFeaturesCheck,
} from '../scripts/advisories/check-permissions-policy-features.mjs';

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const SCRIPT_REL = 'scripts/advisories/check-permissions-policy-features.mjs';
const FEATURES_JSON_REL = 'src/shared/permissions-policy-features.json';
const NOW = new Date('2090-03-04T05:06:07.000Z');
const CATS = ['standardized', 'proposed', 'experimental', 'retired'];
const HEADINGS = {
  standardized: 'Standardized Features',
  proposed: 'Proposed Features',
  experimental: 'Experimental Features',
  retired: 'Retired Features',
};

const tempDirs = [];
/** 一時ディレクトリ（macOS の /tmp は /private/tmp へのリンクなので、実パスに解決してから使う） */
const mkTemp = (prefix) => {
  const dir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), prefix)));
  tempDirs.push(dir);
  return dir;
};

/** 本物の fetch が呼ばれたら失敗させる（テストからネットワークに出ないことの確認） */
let realFetchCalls = [];
beforeEach(() => {
  realFetchCalls = [];
  vi.stubGlobal('fetch', async (input) => {
    realFetchCalls.push(String(input));
    throw new Error('テストからネットワークに出ようとしました');
  });
});
afterEach(() => {
  vi.unstubAllGlobals();
  expect(realFetchCalls, 'globalThis.fetch が呼ばれました').toEqual([]);
  while (tempDirs.length > 0) fs.rmSync(tempDirs.pop(), { recursive: true, force: true });
});

// ---------------------------------------------------------------------------
// 合成の一覧と features.md
// ---------------------------------------------------------------------------

/** 小さな合成の一覧（src の JSON と同じ形） */
const LOCAL = {
  sourceUrl: 'https://github.com/w3c/webappsec-permissions-policy/blob/main/features.md',
  checkedAt: '2090-01-02',
  categories: {
    standardized: ['camera', 'geolocation', 'microphone'],
    proposed: ['clipboard-read', 'clipboard-write'],
    experimental: ['browsing-topics', 'zz-exp-a'],
    retired: ['document-domain'],
  },
};

const clone = (o) => JSON.parse(JSON.stringify(o));

/**
 * features.md の形（原文に合わせる）で Markdown を作る。
 * - 各節は「## <区分> Features」の見出しと、3 列の表（1 列目が `機能名`）
 * - 1 つ目の行には注の印（<sup>…</sup>）を付ける。2 つ目の行は末尾の | を省く
 * - omit に入れた区分は見出しごと出さない。末尾に「## Notes」節を付ける
 */
function makeFeaturesMd(categories, { omit = [], notes = true } = {}) {
  const out = ['# Policy Controlled Features', '', 'This document lists policy-controlled features.', ''];
  for (const cat of CATS) {
    if (omit.includes(cat)) continue;
    out.push(`## ${HEADINGS[cat]}`, '');
    out.push('These features are listed here. See also `not-a-row-name` in the text.', '');
    out.push('| Feature name | Spec link(s) | Browser Support |');
    out.push('| ------------ | ------------ | --------------- |');
    (categories[cat] ?? []).forEach((name, i) => {
      if (i === 0) out.push(`| \`${name}\`<sup>[1](#fn1)</sup> | [Spec][spec] | Behind a flag in Chrome<sup>[2](#fn2)</sup> |`);
      else if (i === 1) out.push(`| \`${name}\` | [Explainer](https://spec.example.test/) | Chrome 99`);
      else out.push(`| \`${name}\` | [Spec][spec] | Formerly in Chrome, changed to \`zz-third-column\` |`);
    });
    out.push('');
  }
  if (notes) {
    out.push('## Notes', '', '<a name="fn1">1</a>: A note mentioning `zz-in-notes`.', '');
    out.push('| Feature name | Note |', '| --- | --- |', '| `zz-notes-table` | not a feature section |', '');
    out.push('[spec]: https://spec.example.test/');
  }
  return `${out.join('\n')}\n`;
}

/** 偽の取得関数（呼ばれた URL を残す） */
function fakeFetchText(bodyOrError) {
  const calls = [];
  const fetchText = async (url) => {
    calls.push(String(url));
    if (bodyOrError instanceof Error) throw bodyOrError;
    return bodyOrError;
  };
  return { calls, fetchText };
}

const sortNames = (arr) => [...arr].map((x) => x.name).sort();

// ---------------------------------------------------------------------------
// features.md の抜き出し
// ---------------------------------------------------------------------------

describe('T04: parseFeaturesMarkdown — features.md から区分ごとの機能名を抜き出す', () => {
  it('4 つの見出しの表の 1 列目のバッククォートの名前を区分ごとに抜き出すこと（注の印・末尾の | の無い行も読む）', () => {
    const parsed = parseFeaturesMarkdown(makeFeaturesMd(LOCAL.categories));
    expect(parsed.missingHeadings).toEqual([]);
    for (const cat of CATS) {
      expect([...parsed.categories[cat]].sort(), cat).toEqual([...LOCAL.categories[cat]].sort());
    }
  });

  it('表の見出し行・区切り行、本文や 2・3 列目のバッククォート、Notes 節の表の名前を機能名に数えないこと（陰性）', () => {
    const parsed = parseFeaturesMarkdown(makeFeaturesMd(LOCAL.categories));
    const all = CATS.flatMap((c) => parsed.categories[c]);
    for (const bogus of ['Feature name', 'not-a-row-name', 'zz-third-column', 'zz-in-notes', 'zz-notes-table']) {
      expect(all, bogus).not.toContain(bogus);
    }
    expect(all.some((n) => /^-+$/.test(n))).toBe(false);
  });

  it('バッククォートの中の前後の空白は除くこと（原文に `conversion-measurement ` の形がある）', () => {
    const md = makeFeaturesMd({ ...LOCAL.categories, experimental: ['browsing-topics', 'zz-exp-a '] });
    const parsed = parseFeaturesMarkdown(md);
    expect(parsed.categories.experimental).toContain('zz-exp-a');
    expect(parsed.categories.experimental).not.toContain('zz-exp-a ');
  });

  it('機能名の形でない 1 列目（小文字・数字・ハイフン以外を含む）は機能名に数えないこと（陰性）', () => {
    const md = makeFeaturesMd(LOCAL.categories).replace(
      '| ------------ | ------------ | --------------- |\n',
      '| ------------ | ------------ | --------------- |\n| `<img src=x>` | x | x |\n| `Zz Upper` | x | x |\n'
    );
    const parsed = parseFeaturesMarkdown(md);
    const all = CATS.flatMap((c) => parsed.categories[c]);
    expect(all).not.toContain('<img src=x>');
    expect(all).not.toContain('Zz Upper');
  });

  it('見つからない見出しを missingHeadings に区分の名前で返すこと', () => {
    const parsed = parseFeaturesMarkdown(makeFeaturesMd(LOCAL.categories, { omit: ['retired'] }));
    expect(parsed.missingHeadings).toEqual(['retired']);
    expect(parsed.categories.retired).toEqual([]);
    expect([...parsed.categories.standardized].sort()).toEqual([...LOCAL.categories.standardized].sort());
  });

  it('文字列でない入力・空文字でも例外を出さず、4 つの見出しすべてを missingHeadings に返すこと', () => {
    for (const input of [undefined, null, 42, '']) {
      const parsed = parseFeaturesMarkdown(input);
      expect([...parsed.missingHeadings].sort()).toEqual([...CATS].sort());
      for (const cat of CATS) expect(parsed.categories[cat]).toEqual([]);
    }
  });
});

// ---------------------------------------------------------------------------
// 一覧との比較
// ---------------------------------------------------------------------------

describe('T04: compareFeatureLists — 追加・削除・区分の移動', () => {
  it('同じ一覧なら差は無いこと（並び順が違っても差にしない。陰性）', () => {
    const upstream = clone(LOCAL.categories);
    for (const cat of CATS) upstream[cat].reverse();
    const diff = compareFeatureLists(LOCAL.categories, upstream);
    expect(diff).toEqual({ added: [], removed: [], moved: [] });
  });

  it('上流にだけある名前を added に、一覧にだけある名前を removed に、区分が違う名前を moved に入れること', () => {
    const upstream = clone(LOCAL.categories);
    upstream.proposed.push('zz-new-proposed');
    upstream.standardized = upstream.standardized.filter((n) => n !== 'geolocation');
    upstream.experimental = upstream.experimental.filter((n) => n !== 'zz-exp-a');
    upstream.standardized.push('zz-exp-a');
    const diff = compareFeatureLists(LOCAL.categories, upstream);
    expect(diff.added).toEqual([{ name: 'zz-new-proposed', category: 'proposed' }]);
    expect(diff.removed).toEqual([{ name: 'geolocation', category: 'standardized' }]);
    expect(diff.moved).toEqual([{ name: 'zz-exp-a', from: 'experimental', to: 'standardized' }]);
  });
});

describe('T04: checkPermissionsPolicyFeatures — 「ずれ」「ずれなし」「未確認」', () => {
  it('features.md が一覧と同じなら「ずれなし」（none）で、差は 0 件であること（陰性）', async () => {
    const { fetchText } = fakeFetchText(makeFeaturesMd(LOCAL.categories));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('none');
    expect(result.added).toEqual([]);
    expect(result.removed).toEqual([]);
    expect(result.moved).toEqual([]);
    expect(result.counts).toEqual({ added: 0, removed: 0, moved: 0 });
    expect(result.checkedAt).toBe(NOW.toISOString());
    expect(result.localCheckedAt).toBe(LOCAL.checkedAt);
    expect(result.sourceUrl).toBe(FEATURES_MD_URL);
  });

  it('取得は FEATURES_MD_URL に 1 回だけ行うこと', async () => {
    const { calls, fetchText } = fakeFetchText(makeFeaturesMd(LOCAL.categories));
    await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(calls).toEqual([FEATURES_MD_URL]);
  });

  it('名前が追加されていれば「ずれ」（drift）で、その名前と区分を added に報告すること（陽性）', async () => {
    const up = clone(LOCAL.categories);
    up.standardized.push('zz-added-std');
    const { fetchText } = fakeFetchText(makeFeaturesMd(up));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('drift');
    expect(result.added).toEqual([{ name: 'zz-added-std', category: 'standardized' }]);
    expect(result.removed).toEqual([]);
    expect(result.moved).toEqual([]);
    expect(result.counts).toEqual({ added: 1, removed: 0, moved: 0 });
  });

  it('名前が消えていれば「ずれ」（drift）で、その名前と一覧の区分を removed に報告すること（陽性）', async () => {
    const up = clone(LOCAL.categories);
    up.proposed = up.proposed.filter((n) => n !== 'clipboard-write');
    const { fetchText } = fakeFetchText(makeFeaturesMd(up));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('drift');
    expect(result.removed).toEqual([{ name: 'clipboard-write', category: 'proposed' }]);
    expect(result.added).toEqual([]);
    expect(result.moved).toEqual([]);
    expect(result.counts).toEqual({ added: 0, removed: 1, moved: 0 });
  });

  it('区分が移動していれば（Experimental → Standardized）「ずれ」で moved に報告し、added・removed には入れないこと（陽性）', async () => {
    const up = clone(LOCAL.categories);
    up.experimental = up.experimental.filter((n) => n !== 'browsing-topics');
    up.standardized.push('browsing-topics');
    const { fetchText } = fakeFetchText(makeFeaturesMd(up));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('drift');
    expect(result.moved).toEqual([{ name: 'browsing-topics', from: 'experimental', to: 'standardized' }]);
    expect(result.added).toEqual([]);
    expect(result.removed).toEqual([]);
    expect(result.counts).toEqual({ added: 0, removed: 0, moved: 1 });
  });

  it('追加・削除・移動が複数ずつ同時にあれば、すべてを報告し、件数も合うこと（複数のケース）', async () => {
    const up = clone(LOCAL.categories);
    up.proposed.push('zz-add-1');
    up.retired.push('zz-add-2');
    up.standardized = up.standardized.filter((n) => n !== 'microphone' && n !== 'geolocation');
    up.experimental = up.experimental.filter((n) => n !== 'browsing-topics');
    up.standardized.push('browsing-topics');
    up.proposed = up.proposed.filter((n) => n !== 'clipboard-read');
    up.retired.push('clipboard-read');
    const { fetchText } = fakeFetchText(makeFeaturesMd(up));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('drift');
    expect(sortNames(result.added)).toEqual(['zz-add-1', 'zz-add-2']);
    expect(result.added).toContainEqual({ name: 'zz-add-1', category: 'proposed' });
    expect(result.added).toContainEqual({ name: 'zz-add-2', category: 'retired' });
    expect(sortNames(result.removed)).toEqual(['geolocation', 'microphone']);
    expect(result.removed.every((r) => r.category === 'standardized')).toBe(true);
    expect(sortNames(result.moved)).toEqual(['browsing-topics', 'clipboard-read']);
    expect(result.moved).toContainEqual({ name: 'browsing-topics', from: 'experimental', to: 'standardized' });
    expect(result.moved).toContainEqual({ name: 'clipboard-read', from: 'proposed', to: 'retired' });
    expect(result.counts).toEqual({ added: 2, removed: 2, moved: 2 });
  });

  it('取得に失敗したら（取得関数が例外）、例外を出さず「未確認」（unchecked）にし、差を報告しないこと（陰性）', async () => {
    const { fetchText } = fakeFetchText(new Error('HTTP 503'));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('unchecked');
    expect(typeof result.error).toBe('string');
    expect(result.error.length).toBeGreaterThan(0);
    expect(result.error.length).toBeLessThanOrEqual(200);
    expect(result.added).toEqual([]);
    expect(result.removed).toEqual([]);
    expect(result.moved).toEqual([]);
    expect(result.counts).toEqual({ added: 0, removed: 0, moved: 0 });
  });

  it('見出しが 1 つでも見つからなければ「未確認」にし、その区分の名前を「消えた」と報告しないこと（陰性）', async () => {
    const { fetchText } = fakeFetchText(makeFeaturesMd(LOCAL.categories, { omit: ['retired'] }));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('unchecked');
    expect(result.removed).toEqual([]);
    expect(result.added).toEqual([]);
    expect(result.moved).toEqual([]);
    expect(result.error).toMatch(/Retired|retired|見出し/);
  });

  it('見出しはあるが名前が 0 件なら「未確認」にし、全件を「消えた」と報告しないこと（陰性）', async () => {
    const empty = { standardized: [], proposed: [], experimental: [], retired: [] };
    const { fetchText } = fakeFetchText(makeFeaturesMd(empty));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('unchecked');
    expect(result.removed).toEqual([]);
    expect(result.counts).toEqual({ added: 0, removed: 0, moved: 0 });
  });

  it('ある区分の名前だけが 0 件のときも、ページの形が変わったとみなして「未確認」にすること（陰性）', async () => {
    const up = clone(LOCAL.categories);
    up.standardized = [];
    const { fetchText } = fakeFetchText(makeFeaturesMd(up));
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('unchecked');
    expect(result.removed).toEqual([]);
  });

  it('Markdown でない応答（HTML のエラーページなど）は「未確認」にすること（陰性）', async () => {
    const { fetchText } = fakeFetchText('<!DOCTYPE html><html><body><h1>Rate limited</h1></body></html>');
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
    expect(result.status).toBe('unchecked');
    expect(result.removed).toEqual([]);
  });

  it('渡した一覧（localList）を書き換えないこと', async () => {
    const local = clone(LOCAL);
    const before = JSON.stringify(local);
    const up = clone(LOCAL.categories);
    up.standardized.push('zz-added-std');
    up.retired = [];
    up.retired.push('zz-r');
    const { fetchText } = fakeFetchText(makeFeaturesMd(up));
    await checkPermissionsPolicyFeatures({ localList: local, fetchText, now: NOW });
    expect(JSON.stringify(local)).toBe(before);
  });
});

// ---------------------------------------------------------------------------
// 取得関数（偽の fetch を渡す）
// ---------------------------------------------------------------------------

describe('T04: createFetchText — 偽の fetch を渡した取得', () => {
  it('FEATURES_MD_URL は https で、W3C の webappsec-permissions-policy の features.md（原文）を指すこと', () => {
    const u = new URL(FEATURES_MD_URL);
    expect(u.protocol).toBe('https:');
    expect(u.hostname).toBe('raw.githubusercontent.com');
    expect(u.pathname).toMatch(/^\/w3c\/webappsec-permissions-policy\/[^/]+\/features\.md$/);
  });

  it('HTTP 200 なら本文の文字列を返し、渡した fetch だけを使うこと', async () => {
    const md = makeFeaturesMd(LOCAL.categories);
    const calls = [];
    const fetchImpl = async (input) => {
      calls.push(String(input));
      return new Response(md, { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });
    };
    const fetchText = createFetchText({ fetchImpl });
    await expect(fetchText(FEATURES_MD_URL)).resolves.toBe(md);
    expect(calls).toEqual([FEATURES_MD_URL]);
  });

  it('HTTP 404・500 なら例外を投げ、照合は「未確認」になること（陰性）', async () => {
    for (const status of [404, 500]) {
      const fetchImpl = async () => new Response('not found', { status });
      const fetchText = createFetchText({ fetchImpl });
      await expect(fetchText(FEATURES_MD_URL)).rejects.toThrow();
      const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText, now: NOW });
      expect(result.status, `HTTP ${status}`).toBe('unchecked');
    }
  });

  it('fetch 自体が失敗（ネットワークエラー）しても照合は例外を出さず「未確認」になること（陰性）', async () => {
    const fetchImpl = async () => {
      throw new TypeError('fetch failed');
    };
    const result = await checkPermissionsPolicyFeatures({ localList: LOCAL, fetchText: createFetchText({ fetchImpl }), now: NOW });
    expect(result.status).toBe('unchecked');
  });
});

// ---------------------------------------------------------------------------
// build-report.json への記録（check-distro-map.mjs と同じ形）
// ---------------------------------------------------------------------------

describe('T04: runPermissionsPolicyFeaturesCheck — build-report.json に記録し、一覧を書き換えない', () => {
  const setup = () => {
    const dir = mkTemp('wi-t04pp-run-');
    const featuresPath = path.join(dir, 'permissions-policy-features.json');
    fs.writeFileSync(featuresPath, `${JSON.stringify(LOCAL, null, 2)}\n`, 'utf-8');
    const reportPath = path.join(dir, 'build-report.json');
    return { dir, featuresPath, reportPath };
  };

  it('ずれがあっても一覧のファイルを書き換えず、build-report.json の permissionsPolicyFeaturesDrift に結果を入れ、ほかのキーは残すこと', async () => {
    const { featuresPath, reportPath } = setup();
    const report = { asOf: '2090-03-01', products: {}, distroMapDrift: { status: 'none', items: [] } };
    fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`, 'utf-8');
    const before = fs.readFileSync(featuresPath);
    const up = clone(LOCAL.categories);
    up.standardized.push('zz-added-std');
    const { fetchText } = fakeFetchText(makeFeaturesMd(up));

    const result = await runPermissionsPolicyFeaturesCheck({ featuresPath, reportPath, fetchText, now: NOW });
    expect(result.status).toBe('drift');
    expect(Buffer.compare(fs.readFileSync(featuresPath), before)).toBe(0);

    const written = JSON.parse(fs.readFileSync(reportPath, 'utf-8'));
    expect(written.permissionsPolicyFeaturesDrift).toEqual(result);
    for (const [k, v] of Object.entries(report)) expect(written[k]).toEqual(v);
  });

  it('一致すれば build-report.json に「ずれなし」（none）を記録すること（陰性）', async () => {
    const { featuresPath, reportPath } = setup();
    const { fetchText } = fakeFetchText(makeFeaturesMd(LOCAL.categories));
    const result = await runPermissionsPolicyFeaturesCheck({ featuresPath, reportPath, fetchText, now: NOW });
    expect(result.status).toBe('none');
    expect(JSON.parse(fs.readFileSync(reportPath, 'utf-8')).permissionsPolicyFeaturesDrift.status).toBe('none');
  });

  it('取得に失敗しても例外を出さず、「未確認」を記録すること', async () => {
    const { featuresPath, reportPath } = setup();
    const { fetchText } = fakeFetchText(new Error('HTTP 503'));
    const result = await runPermissionsPolicyFeaturesCheck({ featuresPath, reportPath, fetchText, now: NOW });
    expect(result.status).toBe('unchecked');
    expect(JSON.parse(fs.readFileSync(reportPath, 'utf-8')).permissionsPolicyFeaturesDrift.status).toBe('unchecked');
  });

  it('一覧のファイルが無い・壊れていても例外を出さず「未確認」を記録すること', async () => {
    const { dir, reportPath } = setup();
    const broken = path.join(dir, 'broken.json');
    fs.writeFileSync(broken, '{ not json', 'utf-8');
    for (const featuresPath of [path.join(dir, 'missing.json'), broken]) {
      const { fetchText } = fakeFetchText(makeFeaturesMd(LOCAL.categories));
      const result = await runPermissionsPolicyFeaturesCheck({ featuresPath, reportPath, fetchText, now: NOW });
      expect(result.status, featuresPath).toBe('unchecked');
      expect(typeof result.error).toBe('string');
      expect(JSON.parse(fs.readFileSync(reportPath, 'utf-8')).permissionsPolicyFeaturesDrift.status).toBe('unchecked');
    }
  });
});

// ---------------------------------------------------------------------------
// CLI（一時ディレクトリにコピーし、globalThis.fetch を偽物に差し替えて実行）
// ---------------------------------------------------------------------------

describe('T04: check-permissions-policy-features.mjs の CLI', () => {
  /** 一時ディレクトリにスクリプト・lib・src の一覧をコピーする（パスはスクリプトの場所から決まる） */
  const copyTree = () => {
    const root = mkTemp('wi-t04pp-cli-');
    const copy = (rel) => {
      fs.mkdirSync(path.dirname(path.join(root, rel)), { recursive: true });
      fs.copyFileSync(path.join(REPO_ROOT, rel), path.join(root, rel));
    };
    for (const f of fs.readdirSync(path.join(REPO_ROOT, 'scripts/advisories/lib'))) copy(`scripts/advisories/lib/${f}`);
    for (const rel of [SCRIPT_REL, FEATURES_JSON_REL]) copy(rel);
    fs.mkdirSync(path.join(root, 'data/advisories'), { recursive: true });
    return root;
  };

  /** globalThis.fetch を差し替える preload。mode: 'body'（status 200 で body を返す）・'404'・'throw'。呼ばれた URL を記録する */
  const writePreload = (dir, mode, body = '') => {
    const log = path.join(dir, 'fetch-calls.log');
    const preload = path.join(dir, 'fake-fetch.mjs');
    fs.writeFileSync(
      preload,
      [
        "import fs from 'node:fs';",
        `const LOG = ${JSON.stringify(log)};`,
        `const MODE = ${JSON.stringify(mode)};`,
        `const BODY = ${JSON.stringify(body)};`,
        'globalThis.fetch = async (input) => {',
        "  fs.appendFileSync(LOG, String(input) + '\\n');",
        "  if (MODE === 'throw') throw new TypeError('fetch failed (offline test)');",
        "  if (MODE === '404') return new Response('404: Not Found', { status: 404 });",
        "  return new Response(BODY, { status: 200, headers: { 'Content-Type': 'text/plain; charset=utf-8' } });",
        '};',
        '',
      ].join('\n'),
      'utf-8'
    );
    return { preload, log };
  };

  const run = (root, preload) => {
    const script = fs.realpathSync(path.join(root, SCRIPT_REL));
    return spawnSync(process.execPath, ['--import', pathToFileURL(preload).href, script], {
      cwd: root,
      encoding: 'utf-8',
      timeout: 60_000,
      env: { ...process.env, GITHUB_OUTPUT: '', GITHUB_STEP_SUMMARY: '' },
    });
  };

  const realList = () => JSON.parse(fs.readFileSync(path.join(REPO_ROOT, FEATURES_JSON_REL), 'utf-8'));

  it('features.md が src の一覧と同じなら、0 で終わり「ずれなし」を出し、警告を出さず、build-report.json に none を記録すること（陰性）', () => {
    const root = copyTree();
    const reportPath = path.join(root, 'data/advisories/build-report.json');
    const report = { asOf: '2090-03-01', products: {}, distroMapDrift: { status: 'none' } };
    fs.writeFileSync(reportPath, `${JSON.stringify(report, null, 2)}\n`, 'utf-8');
    const featuresPath = path.join(root, FEATURES_JSON_REL);
    const featuresBytes = fs.readFileSync(featuresPath);
    const { preload, log } = writePreload(root, 'body', makeFeaturesMd(realList().categories));

    const r = run(root, preload);
    expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
    expect(r.stdout).toContain('ずれなし');
    expect(r.stdout).not.toContain('::warning::');

    expect(Buffer.compare(fs.readFileSync(featuresPath), featuresBytes)).toBe(0);
    const written = JSON.parse(fs.readFileSync(reportPath, 'utf-8'));
    expect(written.permissionsPolicyFeaturesDrift?.status).toBe('none');
    for (const [k, v] of Object.entries(report)) expect(written[k]).toEqual(v);

    const urls = fs.readFileSync(log, 'utf-8').trim().split('\n').filter(Boolean);
    expect(urls).toEqual([FEATURES_MD_URL]);
  }, 90_000);

  it('ずれがあれば 0 で終わり、::warning:: と追加された名前を出し、build-report.json に drift を記録し、src の一覧を変えないこと（陽性）', () => {
    const root = copyTree();
    const featuresPath = path.join(root, FEATURES_JSON_REL);
    const featuresBytes = fs.readFileSync(featuresPath);
    const cats = clone(realList().categories);
    cats.proposed.push('zz-cli-added');
    const { preload } = writePreload(root, 'body', makeFeaturesMd(cats));

    const r = run(root, preload);
    expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
    expect(r.stdout).toContain('::warning::');
    expect(r.stdout).toContain('zz-cli-added');
    expect(Buffer.compare(fs.readFileSync(featuresPath), featuresBytes)).toBe(0);
    const written = JSON.parse(fs.readFileSync(path.join(root, 'data/advisories/build-report.json'), 'utf-8'));
    expect(written.permissionsPolicyFeaturesDrift?.status).toBe('drift');
    expect(written.permissionsPolicyFeaturesDrift.added).toContainEqual({ name: 'zz-cli-added', category: 'proposed' });
  }, 90_000);

  it('取得が HTTP 404・ネットワークエラーでも 0 で終わり、::warning:: を出し、「未確認」を記録すること（陰性）', () => {
    for (const mode of ['404', 'throw']) {
      const root = copyTree();
      const featuresPath = path.join(root, FEATURES_JSON_REL);
      const featuresBytes = fs.readFileSync(featuresPath);
      const { preload } = writePreload(root, mode);
      const r = run(root, preload);
      expect(r.status, `${mode}: ${r.stdout}\n${r.stderr}`).toBe(0);
      expect(r.stdout, mode).toContain('::warning::');
      expect(r.stdout, mode).not.toContain('ずれなし');
      expect(Buffer.compare(fs.readFileSync(featuresPath), featuresBytes)).toBe(0);
      const written = JSON.parse(fs.readFileSync(path.join(root, 'data/advisories/build-report.json'), 'utf-8'));
      expect(written.permissionsPolicyFeaturesDrift?.status, mode).toBe('unchecked');
    }
  }, 120_000);

  it('見出しが無いページ（形が変わった）でも 0 で終わり、::warning:: を出し、「未確認」を記録すること（陰性）', () => {
    const root = copyTree();
    const { preload } = writePreload(root, 'body', '# Policy Controlled Features\n\nThis page has moved.\n');
    const r = run(root, preload);
    expect(r.status, `${r.stdout}\n${r.stderr}`).toBe(0);
    expect(r.stdout).toContain('::warning::');
    const written = JSON.parse(fs.readFileSync(path.join(root, 'data/advisories/build-report.json'), 'utf-8'));
    expect(written.permissionsPolicyFeaturesDrift?.status).toBe('unchecked');
  }, 90_000);
});
