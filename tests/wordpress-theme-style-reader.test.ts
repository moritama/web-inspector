/**
 * Web Technology & Security Inspector
 * テーマの style.css を、ブラウザのキャッシュだけから読む（タスク T01。指示書 H1・H2・§3.1・§7.2 C58）
 * (tests/wordpress-theme-style-reader.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T01.md
 *
 * 本物の fetchThemeStyleHeaders（src/background/service-worker.ts から export。InspectionDependencies.fetchThemeStyleHeaders と同じ形）を、
 * 偽のページ（tests/helpers/theme-style-page.ts）で動かす。ネットワークには出ない。
 * - chrome.scripting.executeScript（ISOLATED world）で、ページのオリジンから読む
 * - 読み取りの指定 3 つ（cache: 'only-if-cached'・mode: 'same-origin'・accept）と credentials: 'same-origin'。URL は href のまま
 * - 再試行しない（cache を変えた fetch も、service worker からの fetch もしない）
 * - 失敗（キャッシュに無い＝ネットワークエラー、504 など、時間切れ、例外）は「読めなかった」だけ。例外を投げない
 * - 本文は先頭 8,192 バイトだけ読み、残りは読まない。1 つ 1 秒、全体で 2 秒で打ち切る
 * ホストは *.example.test。版はどれも合成のテーマの版。
 */
import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { REPO_ROOT } from './helpers/release-version';
import {
  acceptOf,
  cssResponse,
  getThemeStyleReader,
  hangingResponse,
  runThemeStyleReader,
  type PageRespond,
} from './helpers/theme-style-page';

const ORIGIN = 'https://wp-reader.example.test';
const TAB_ID = 8801;
const PARENT_URL = `${ORIGIN}/wp-content/themes/parent-x/style.css?ver=1.0.0`;
const CHILD_URL = `${ORIGIN}/wp-content/themes/child-y/style.css?ver=1.0.0`;
const PARENT_CSS = '/*\nTheme Name: Parent X\nDescription: WPI-READER-BODY-MARKER\nVersion: 4.2.1\n*/\nbody{color:#000}';
const CHILD_CSS = '/*\nTheme Name: Child Y\nTemplate: parent-x\nVersion: 1.0.0\n*/\n';

const byUrl =
  (map: Record<string, () => Response | Promise<Response>>): PageRespond =>
  (url) => {
    const f = map[url];
    if (!f) return Promise.reject(new TypeError('Failed to fetch'));
    return f();
  };

const networkError = (): Promise<Response> => Promise.reject(new TypeError('Failed to fetch'));

const lower = (s: string | null | undefined): string | null => (typeof s === 'string' ? s.toLowerCase() : null);

describe('§3.1: 読み取りの結果', () => {
  it('親と子の style.css から slug・版・Template を返す', async () => {
    const run = await runThemeStyleReader(
      TAB_ID,
      [PARENT_URL, CHILD_URL],
      byUrl({ [PARENT_URL]: () => cssResponse(PARENT_CSS), [CHILD_URL]: () => cssResponse(CHILD_CSS) }),
      ORIGIN
    );
    expect(run.error).toBeNull();
    const parent = run.result.find((h) => lower(h.slug) === 'parent-x');
    const child = run.result.find((h) => lower(h.slug) === 'child-y');
    expect(parent?.version).toBe('4.2.1');
    expect(parent?.template ?? null).toBeNull();
    expect(child?.version).toBe('1.0.0');
    expect(lower(child?.template)).toBe('parent-x');
  });

  it('戻り値の要素は slug・version・template の 3 つだけで、本文（目印の文字列）を含まない', async () => {
    const run = await runThemeStyleReader(TAB_ID, [PARENT_URL], byUrl({ [PARENT_URL]: () => cssResponse(PARENT_CSS) }), ORIGIN);
    expect(run.result.length).toBe(1);
    for (const h of run.result) expect(Object.keys(h).sort()).toEqual(['slug', 'template', 'version']);
    expect(JSON.stringify(run.result)).not.toContain('WPI-READER-BODY-MARKER');
    expect(JSON.stringify(run.result)).not.toContain('Parent X');
  });

  it('サブディレクトリに置いた WordPress の URL からも slug を取る', async () => {
    const url = `${ORIGIN}/blog/wp-content/themes/sub-theme/style.css?ver=2`;
    const run = await runThemeStyleReader(TAB_ID, [url], byUrl({ [url]: () => cssResponse('/*\nVersion: 2.3.0\n*/') }), ORIGIN);
    expect(run.result.map((h) => [lower(h.slug), h.version])).toEqual([['sub-theme', '2.3.0']]);
  });
});

describe('§3.1: 読み取りの指定（C58）', () => {
  it('chrome.scripting.executeScript をタブに 1 回、ISOLATED world で、関数と引数で呼ぶ（ファイルの注入・MAIN world・全フレームではない）', async () => {
    const run = await runThemeStyleReader(
      TAB_ID,
      [PARENT_URL, CHILD_URL],
      byUrl({ [PARENT_URL]: () => cssResponse(PARENT_CSS), [CHILD_URL]: () => cssResponse(CHILD_CSS) }),
      ORIGIN
    );
    expect(run.injectionCount).toBe(1);
    expect(run.injection?.target?.tabId).toBe(TAB_ID);
    expect(run.injection?.target?.allFrames ?? false).toBe(false);
    expect([undefined, 'ISOLATED']).toContain(run.injection?.world);
    expect(typeof run.injection?.func).toBe('function');
    expect(run.injection?.files).toBeUndefined();
  });

  it('どの fetch にも cache: only-if-cached・mode: same-origin・credentials: same-origin・accept: text/css,*/*;q=0.1 があり、URL は href のまま', async () => {
    const urls = [PARENT_URL, CHILD_URL];
    const run = await runThemeStyleReader(
      TAB_ID,
      urls,
      byUrl({ [PARENT_URL]: () => cssResponse(PARENT_CSS), [CHILD_URL]: () => cssResponse(CHILD_CSS) }),
      ORIGIN
    );
    expect(run.pageFetchCalls.length).toBe(2);
    expect(run.pageFetchCalls.map((c) => c.url).sort()).toEqual([...urls].sort());
    for (const c of run.pageFetchCalls) {
      expect(c.init?.cache, c.url).toBe('only-if-cached');
      expect(c.init?.mode, c.url).toBe('same-origin');
      expect(c.init?.credentials, c.url).toBe('same-origin');
      expect(acceptOf(c.init), c.url).toBe('text/css,*/*;q=0.1');
    }
  });

  it('キャッシュに無い（ネットワークエラー）ときは再試行せず、ほかの cache の指定でも取り直さない', async () => {
    const urls = [PARENT_URL, CHILD_URL];
    const run = await runThemeStyleReader(TAB_ID, urls, networkError, ORIGIN);
    expect(run.error).toBeNull();
    expect(run.result).toEqual([]);
    expect(run.pageFetchCalls.length).toBe(urls.length);
    for (const c of run.pageFetchCalls) expect(c.init?.cache).toBe('only-if-cached');
    expect(run.injectionCount).toBe(1);
  });

  it('service worker の側では fetch しない（読めたときも、読めなかったときも）', async () => {
    const ok = await runThemeStyleReader(TAB_ID, [PARENT_URL], byUrl({ [PARENT_URL]: () => cssResponse(PARENT_CSS) }), ORIGIN);
    expect(ok.serviceWorkerFetchCount).toBe(0);
    const ng = await runThemeStyleReader(TAB_ID, [PARENT_URL], networkError, ORIGIN);
    expect(ng.serviceWorkerFetchCount).toBe(0);
  });
});

describe('§3.1: 失敗は「読めなかった」だけ（陰性）', () => {
  it('504（キャッシュに無いときの応答）・404 は読めなかったものとして扱い、戻り値に入れない', async () => {
    for (const status of [504, 404]) {
      const run = await runThemeStyleReader(
        TAB_ID,
        [PARENT_URL, CHILD_URL],
        byUrl({ [PARENT_URL]: () => cssResponse(PARENT_CSS, status), [CHILD_URL]: () => cssResponse(CHILD_CSS) }),
        ORIGIN
      );
      expect(run.error, String(status)).toBeNull();
      expect(run.result.some((h) => lower(h.slug) === 'parent-x'), String(status)).toBe(false);
      expect(run.result.some((h) => lower(h.slug) === 'child-y'), String(status)).toBe(true);
      expect(run.pageFetchCalls.filter((c) => c.url === PARENT_URL).length, String(status)).toBe(1);
    }
  });

  it('片方が読めなくても、もう片方は返す', async () => {
    const run = await runThemeStyleReader(
      TAB_ID,
      [PARENT_URL, CHILD_URL],
      byUrl({ [PARENT_URL]: networkError, [CHILD_URL]: () => cssResponse(CHILD_CSS) }),
      ORIGIN
    );
    expect(run.result.map((h) => lower(h.slug))).toEqual(['child-y']);
  });

  it('executeScript が例外を投げても（制限されたページなど）、例外を投げずに空の配列を返す', async () => {
    vi.stubGlobal('chrome', { scripting: { executeScript: vi.fn().mockRejectedValue(new Error('Cannot access contents of the page')) } });
    try {
      await expect(getThemeStyleReader()(TAB_ID, [PARENT_URL])).resolves.toEqual([]);
    } finally {
      vi.unstubAllGlobals();
    }
  });

  it('executeScript の結果が配列でない・壊れていても、例外を投げずに空の配列を返す', async () => {
    for (const bad of [[], [{ result: null }], [{ result: 'garbage' }], [{ result: { a: 1 } }], [{ result: [42, null, { x: 1 }] }], null]) {
      vi.stubGlobal('chrome', { scripting: { executeScript: vi.fn().mockResolvedValue(bad) } });
      try {
        await expect(getThemeStyleReader()(TAB_ID, [PARENT_URL]), JSON.stringify(bad)).resolves.toEqual([]);
      } finally {
        vi.unstubAllGlobals();
      }
    }
  });

  it('URL が空の配列なら、executeScript を呼ばずに空の配列を返す', async () => {
    const run = await runThemeStyleReader(TAB_ID, [], networkError, ORIGIN);
    expect(run.result).toEqual([]);
    expect(run.injectionCount).toBe(0);
  });
});

describe('§3.1: 先頭 8,192 バイトだけ読む（H2）', () => {
  it('大きな本文（1 MiB）でも、ストリームから読むのは先頭の近くだけ（64 KiB 以下）で、版は取れる', async () => {
    const CHUNK = 1024;
    const TOTAL_CHUNKS = 1024; // 1 KiB × 1024 = 1 MiB
    let pulledChunks = 0;
    const encoder = new TextEncoder();
    const head = encoder.encode('/*\nTheme Name: Big\nVersion: 2.3.0\n*/\n');
    const respond: PageRespond = () => {
      const stream = new ReadableStream<Uint8Array>({
        pull(controller) {
          if (pulledChunks >= TOTAL_CHUNKS) {
            controller.close();
            return;
          }
          const chunk = new Uint8Array(CHUNK).fill(0x20);
          if (pulledChunks === 0) chunk.set(head);
          pulledChunks += 1;
          controller.enqueue(chunk);
        },
      });
      return cssResponse(stream);
    };
    const url = `${ORIGIN}/wp-content/themes/big/style.css`;
    const run = await runThemeStyleReader(TAB_ID, [url], respond, ORIGIN);
    expect(run.result.map((h) => [lower(h.slug), h.version])).toEqual([['big', '2.3.0']]);
    // 8 KiB を読むのに要るのは 8 チャンク。先読みの余裕を見ても 64 チャンク（64 KiB）を超えない
    expect(pulledChunks).toBeLessThanOrEqual(64);
  });

  it('Version: が 8,192 バイトより後ろにあれば、その版を使わない（陰性）', async () => {
    const url = `${ORIGIN}/wp-content/themes/late/style.css`;
    const css = '/*\nTheme Name: Late\n' + ' '.repeat(9000) + '\nVersion: 9.9.9\n*/';
    const run = await runThemeStyleReader(TAB_ID, [url], byUrl({ [url]: () => cssResponse(css) }), ORIGIN);
    expect(run.error).toBeNull();
    expect(run.result.some((h) => h.version === '9.9.9')).toBe(false);
  });
});

describe('§3.1: 時間切れ（1 つ 1 秒、全体で 2 秒）', () => {
  it('応答が返らない URL が 3 つあっても、全体で 2 秒ほどで打ち切って空の配列を返す（3 秒未満）', async () => {
    const urls = ['a', 'b', 'c'].map((s) => `${ORIGIN}/wp-content/themes/${s}/style.css`);
    const run = await runThemeStyleReader(TAB_ID, urls, (_url, init) => hangingResponse(init), ORIGIN);
    expect(run.error).toBeNull();
    expect(run.result).toEqual([]);
    expect(run.elapsedMs).toBeLessThan(3000);
    // 再試行しない
    expect(run.pageFetchCalls.length).toBeLessThanOrEqual(urls.length);
  }, 10_000);

  it('応答が返らない URL が 1 つあっても、ほかの URL は読める（1 つ 1 秒で打ち切る）', async () => {
    const hang = `${ORIGIN}/wp-content/themes/hang/style.css`;
    const run = await runThemeStyleReader(
      TAB_ID,
      [hang, CHILD_URL],
      (url, init) => (url === hang ? hangingResponse(init) : cssResponse(CHILD_CSS)),
      ORIGIN
    );
    expect(run.error).toBeNull();
    expect(run.result.map((h) => lower(h.slug))).toEqual(['child-y']);
    expect(run.elapsedMs).toBeLessThan(3000);
  }, 10_000);
});

// ---------------------------------------------------------------------------
// ソースの静的な検査（C58）
// ---------------------------------------------------------------------------

function listSourceFiles(dir: string): string[] {
  const out: string[] = [];
  for (const ent of fs.readdirSync(dir, { withFileTypes: true })) {
    const p = path.join(dir, ent.name);
    if (ent.isDirectory()) out.push(...listSourceFiles(p));
    else if (/\.(?:ts|tsx|js|mjs|cjs)$/.test(ent.name)) out.push(p);
  }
  return out;
}

describe('C58: src/ の fetch の指定', () => {
  const files = listSourceFiles(path.join(REPO_ROOT, 'src')).map((p) => ({ p, text: fs.readFileSync(p, 'utf-8') }));

  it('cache: only-if-cached を指定したファイルがあり、そのうち 1 つ以上が同じファイルに mode・credentials の same-origin と accept の値を持つ', () => {
    // コメントに only-if-cached と書いただけのファイル（DOC-06 のコメントなど）は対象にしない。
    // 読み取りを別のファイルに分ける構成も許す（タスク T01 の「変更してよい場所」）。
    // fetch ごとの指定は、偽のページでの実行（上の §3.1 のテスト）で確かめている。
    const hits = files.filter((f) => /\bcache\s*:\s*['"]only-if-cached['"]/.test(f.text));
    expect(hits.length).toBeGreaterThan(0);
    const complete = hits.filter(
      (f) =>
        /mode\s*:\s*['"]same-origin['"]/.test(f.text) &&
        /credentials\s*:\s*['"]same-origin['"]/.test(f.text) &&
        f.text.includes('text/css,*/*;q=0.1')
    );
    expect(complete.map((f) => f.p), hits.map((f) => f.p).join(', ')).not.toEqual([]);
  });

  it('src/ に only-if-cached 以外の cache の指定（no-store・reload・no-cache・force-cache・default）が無い', () => {
    for (const f of files) {
      const others = f.text.match(/\bcache\s*:\s*['"](?!only-if-cached['"])[a-z-]+['"]/g) ?? [];
      expect(others, f.p).toEqual([]);
    }
  });

  it('runInspection（本物の調査）が fetchThemeStyleHeaders を渡している', () => {
    const sw = fs.readFileSync(path.join(REPO_ROOT, 'src', 'background', 'service-worker.ts'), 'utf-8');
    const start = sw.indexOf('async function runInspection(');
    expect(start).toBeGreaterThanOrEqual(0);
    const end = sw.indexOf('\n}\n', start);
    const body = sw.slice(start, end > start ? end : undefined);
    expect(body).toMatch(/fetchThemeStyleHeaders/);
  });
});
