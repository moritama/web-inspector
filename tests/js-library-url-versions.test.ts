/**
 * T02（今回の版）: 今ある技術（Axios・Chart.js・DataTables・TinyMCE・Next.js）の、配布元の URL からの版（指示書 H3・H4・§4.2）
 *
 * - 版にするのは配布元の決まった形だけ（`/ajax/libs/<名前>/<版>/`、`<名前>@<版>`、公式の配布元）。`?ver=` は使わない
 * - メジャーだけ・メジャーとマイナーだけ（`@4`、`@4.4`）は版にしない（実際に配られる版が分からない）
 * - 名前の境界: `chartjs-plugin-*` は Chart.js の版にしない
 * - 変数と URL で版が違うときは、今の「複数の版」（instances が 2 つ）にする（H4）
 * T03 で足す技術（jQuery UI・Select2 など）の URL は T03 のテストで確かめる。CKEditor の URL の版も、4 と 5 を分ける T03 で扱う。
 * ホストは公開 CDN（jsDelivr・unpkg・cdnjs・各技術の公式の配布元）と example.test。
 */
import { describe, expect, it } from 'vitest';
import { DetectionEngine } from '../src/detection/engine';
import type { DetectedTechnology, DomSignals } from '../src/shared/types';

const PAGE_URL = 'https://shop.example.test/';
const engine = new DetectionEngine();

const domWith = (scriptUrls: string[]): DomSignals => ({
  url: PAGE_URL,
  title: 'x',
  metaTags: [],
  scriptUrls,
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: [],
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
});

const detect = (scriptUrls: string[], runtimeVersions?: Record<string, string | null>): DetectedTechnology[] =>
  engine.detect({ url: PAGE_URL, dom: domWith(scriptUrls), runtimeVersions });

const find = (techs: DetectedTechnology[], name: string) => techs.find((t) => t.technology === name);

/** 検出したすべての版（instances の版。重複なし・昇順） */
const versionsOf = (tech: DetectedTechnology | undefined): string[] =>
  Array.from(
    new Set((tech?.instances ?? []).map((i) => i.version).filter((v): v is string => typeof v === 'string'))
  ).sort();

describe('T02 H3・§4.2: 配布元の決まった形の URL から版を取る（陽性）', () => {
  it.each([
    ['Axios', 'https://cdn.jsdelivr.net/npm/axios@1.6.0/dist/axios.min.js', '1.6.0'],
    ['Axios', 'https://unpkg.com/axios@1.6.0/dist/axios.min.js', '1.6.0'],
    ['Axios', 'https://cdnjs.cloudflare.com/ajax/libs/axios/1.6.0/axios.min.js', '1.6.0'],
    ['Chart.js', 'https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js', '4.4.1'],
    ['Chart.js', 'https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js', '4.4.1'],
    ['DataTables', 'https://cdn.datatables.net/1.13.6/js/jquery.dataTables.min.js', '1.13.6'],
    ['DataTables', 'https://cdn.jsdelivr.net/npm/datatables.net@1.13.6/js/jquery.dataTables.min.js', '1.13.6'],
    ['DataTables', 'https://cdnjs.cloudflare.com/ajax/libs/datatables/1.10.21/js/jquery.dataTables.min.js', '1.10.21'],
    ['TinyMCE', 'https://cdn.jsdelivr.net/npm/tinymce@6.8.2/tinymce.min.js', '6.8.2'],
    ['TinyMCE', 'https://cdnjs.cloudflare.com/ajax/libs/tinymce/6.8.2/tinymce.min.js', '6.8.2'],
  ])('%s: %s → %s', (name, url, version) => {
    const tech = find(detect([url]), name);
    expect(tech, `${name} が検出されません`).toBeDefined();
    expect(tech?.version).toBe(version);
    expect(versionsOf(tech)).toEqual([version]);
    // 根拠の値に版が付き、版の出どころは script の URL
    expect(tech?.evidence.some((e) => e.type === 'script-url' && e.value.includes(`(v${version})`))).toBe(true);
  });
});

describe('T02 H3・§4.2: 版にしない URL（陰性）', () => {
  it.each([
    ['Axios', 'https://cdn.jsdelivr.net/npm/axios@1/dist/axios.min.js', 'メジャーだけ'],
    ['Axios', 'https://cdn.jsdelivr.net/npm/axios@1.6/dist/axios.min.js', 'メジャーとマイナーだけ'],
    ['Axios', 'https://shop.example.test/js/axios.min.js?ver=6.8.1', '?ver= は使わない'],
    ['Chart.js', 'https://cdn.jsdelivr.net/npm/chart.js@4/dist/chart.umd.min.js', 'メジャーだけ'],
    ['Chart.js', 'https://cdn.jsdelivr.net/npm/chart.js@4.4/dist/chart.umd.min.js', 'メジャーとマイナーだけ（§4.2 の例）'],
    ['DataTables', 'https://shop.example.test/js/jquery.dataTables.min.js?ver=6.8.1', '?ver= は使わない'],
    ['TinyMCE', 'https://cdn.tiny.cloud/1/no-api-key/tinymce/6/tinymce.min.js', 'Tiny Cloud のメジャーだけの形'],
    ['TinyMCE', 'https://shop.example.test/wp-includes/js/tinymce/tinymce.min.js?ver=4970-20231221', '?ver= は使わない'],
    ['Next.js', 'https://shop.example.test/_next/static/chunks/main-0123abcd4567ef89.js', 'ビルドのハッシュは版ではない'],
    // 配布元の決まった形ではない、自サイトの任意のパス（版の形の文字列を含んでも版にしない。H3）
    ['DataTables', 'https://shop.example.test/1.13.6/js/jquery.dataTables.min.js', '自サイトの任意のパス（公式の配布元の形に似せたもの）'],
    ['Axios', 'https://shop.example.test/assets/1.6.0/axios.min.js', '自サイトの任意のパス'],
    ['Chart.js', 'https://shop.example.test/vendor/4.4.1/chart.umd.min.js', '自サイトの任意のパス'],
  ])('%s: %s は検出しても版不明（%s）', (name, url) => {
    const tech = find(detect([url]), name);
    expect(tech, `${name} が検出されません`).toBeDefined();
    expect(tech?.version ?? null).toBeNull();
    expect(versionsOf(tech)).toEqual([]);
  });

  it('Chart.js: chartjs-plugin-* の版を Chart.js の版にしない（名前の境界。§4.2）', () => {
    const plugin = 'https://cdn.jsdelivr.net/npm/chartjs-plugin-datalabels@2.2.0/dist/chartjs-plugin-datalabels.min.js';
    const alone = find(detect([plugin]), 'Chart.js');
    if (alone) {
      expect(versionsOf(alone)).not.toContain('2.2.0');
      expect(alone.version).not.toBe('2.2.0');
    }
  });

  it('Chart.js: 本体（4.4.1）とプラグイン（2.2.0）が両方あるとき、Chart.js の版は本体の 1 つだけ（候補が複数）', () => {
    const techs = detect([
      'https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js',
      'https://cdn.jsdelivr.net/npm/chartjs-plugin-datalabels@2.2.0/dist/chartjs-plugin-datalabels.min.js',
      'https://cdn.jsdelivr.net/npm/chartjs-plugin-zoom@2.0.1/dist/chartjs-plugin-zoom.min.js',
    ]);
    expect(versionsOf(find(techs, 'Chart.js'))).toEqual(['4.4.1']);
  });

  it('Axios: 別のパッケージ（名前が axios で終わる・始まるもの）の版を Axios の版にしない（名前の境界）', () => {
    const techs = detect([
      'https://cdn.jsdelivr.net/npm/axios-retry@4.0.0/dist/axios-retry.min.js',
      'https://cdn.jsdelivr.net/npm/redaxios@0.5.1/dist/redaxios.min.js',
    ]);
    const axios = find(techs, 'Axios');
    if (axios) {
      expect(versionsOf(axios)).toEqual([]);
    }
  });
});

describe('T02 H4: 変数と URL で版が違うときは、今の「複数の版」の扱いにする', () => {
  it('Chart.js: 変数 4.4.1 と URL 3.9.1 → 2 つの版（どちらも捨てない）', () => {
    const tech = find(
      detect(['https://cdn.jsdelivr.net/npm/chart.js@3.9.1/dist/chart.min.js'], { chartjs: '4.4.1' }),
      'Chart.js'
    );
    expect(tech).toBeDefined();
    expect(versionsOf(tech)).toEqual(['3.9.1', '4.4.1']);
    expect(['3.9.1', '4.4.1']).toContain(tech?.version);
    // 変数の版のインスタンスには runtime の根拠、URL の版のインスタンスには script の URL の根拠
    const runtimeInst = tech?.instances?.find((i) => i.version === '4.4.1');
    const urlInst = tech?.instances?.find((i) => i.version === '3.9.1');
    expect(runtimeInst?.evidence.some((e) => e.type === 'runtime')).toBe(true);
    expect(urlInst?.evidence.some((e) => e.type === 'script-url')).toBe(true);
  });

  it('Axios: 変数 1.6.0 と URL 0.21.1 → 2 つの版', () => {
    const tech = find(
      detect(['https://cdnjs.cloudflare.com/ajax/libs/axios/0.21.1/axios.min.js'], { axios: '1.6.0' }),
      'Axios'
    );
    expect(versionsOf(tech)).toEqual(['0.21.1', '1.6.0']);
  });

  it('変数と URL が同じ版なら 1 つの版（陰性）', () => {
    const tech = find(
      detect(['https://cdn.jsdelivr.net/npm/chart.js@4.4.1/dist/chart.umd.min.js'], { chartjs: '4.4.1' }),
      'Chart.js'
    );
    expect(versionsOf(tech)).toEqual(['4.4.1']);
    expect(tech?.instances).toHaveLength(1);
  });

  it('URL がメジャーだけ（版にしない）なら、変数の版だけ（陰性）', () => {
    const tech = find(
      detect(['https://cdn.tiny.cloud/1/no-api-key/tinymce/6/tinymce.min.js'], { tinymce: '6.8.2' }),
      'TinyMCE'
    );
    expect(versionsOf(tech)).toEqual(['6.8.2']);
  });
});
