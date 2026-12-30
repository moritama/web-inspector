/**
 * T02（今回の版）: JS ライブラリの版を、実行時の変数から取る（指示書 H2・H4・§4.1・§4.3）
 *
 * - 本物の fetchRuntimeVersions（src/background/service-worker.ts）を呼び、chrome.scripting.executeScript を偽物にする。
 *   偽物は、渡された関数を「ソースの文字列から作り直して」node:vm の別の文脈（偽のページ）で実行する。
 *   Chrome も関数を直列化してページで作り直すので、外の関数・変数を参照していれば、ここで ReferenceError になる（§4.1「1 つで完結」）。
 * - 偽のページのライブラリは、読み取り以外（関数の呼び出し・値の書き換え）を記録する Proxy で包む（§4.1「呼び出さない・書き換えない」）。
 * - 戻り値は structuredClone を通す（拡張に返るのは直列化できる値だけ）。
 * - 検証（文字列・32 文字以下・版の形）は executeInspection の中のものを使う（H2「今と同じ検証」）。
 * 版はどれも技術の版（拡張の版ではない）。ホストは example.test。
 */
import * as vm from 'node:vm';
import { afterEach, describe, expect, it, vi } from 'vitest';
import * as serviceWorker from '../src/background/service-worker';
import { executeInspection } from '../src/background/service-worker';
import { DetectionEngine } from '../src/detection/engine';
import type { TechnologyRule } from '../src/detection/rules';
import type { DetectedTechnology, DomSignals, Evidence } from '../src/shared/types';

const PAGE_URL = 'https://libs.example.test/';
const TAB_ID = 4242;

type RuntimeResult = { versions: Record<string, string | null>; frameworkMarkers: string[] };

/** 実装の前でも型検査が通るよう、名前で取り出す（実装の方針: service-worker.ts から fetchRuntimeVersions を export する） */
const getFetchRuntimeVersions = (): ((tabId: number) => Promise<RuntimeResult>) => {
  const fn = (serviceWorker as unknown as Record<string, unknown>).fetchRuntimeVersions;
  if (typeof fn !== 'function') {
    throw new Error('fetchRuntimeVersions が src/background/service-worker.ts から export されていません');
  }
  return fn as (tabId: number) => Promise<RuntimeResult>;
};

// ---------------------------------------------------------------------------
// 偽のページ
// ---------------------------------------------------------------------------

interface PageLog {
  /** ページの関数の呼び出し（apply / construct） */
  calls: string[];
  /** ページの値の書き換え（set / defineProperty / deleteProperty） */
  writes: string[];
  /** 通信の API の呼び出し */
  network: string[];
}

const isObjectLike = (v: unknown): v is object => (typeof v === 'object' && v !== null) || typeof v === 'function';

/** 読み取りはそのまま通し、呼び出しと書き換えを記録する Proxy で包む（入れ子も包む） */
function watch<T extends object>(target: T, path: string, log: PageLog): T {
  return new Proxy(target, {
    get(t, key) {
      const value = Reflect.get(t, key, t);
      const desc = Reflect.getOwnPropertyDescriptor(t, key);
      // Proxy の不変条件（書き換え不可・再定義不可のデータ値）を守るため、その場合は包まない
      if (desc && 'value' in desc && desc.writable === false && desc.configurable === false) return value;
      return isObjectLike(value) ? watch(value, `${path}.${String(key)}`, log) : value;
    },
    set(_t, key) {
      log.writes.push(`set ${path}.${String(key)}`);
      return true;
    },
    defineProperty(_t, key) {
      log.writes.push(`define ${path}.${String(key)}`);
      return true;
    },
    deleteProperty(_t, key) {
      log.writes.push(`delete ${path}.${String(key)}`);
      return true;
    },
    apply() {
      log.calls.push(`call ${path}`);
      return undefined;
    },
    construct() {
      log.calls.push(`new ${path}`);
      return {};
    },
  });
}

/** ページの関数のつもりの値（呼ばれたら Proxy が記録する） */
const pageFn = (): ((...args: unknown[]) => unknown) => function pageFunction() {
  return undefined;
};

/** 静的なプロパティを持つ関数（DataTable・Chart・axios・DOMPurify・_ など、関数そのものがライブラリの本体のもの） */
const fnWith = (props: Record<string, unknown>): ((...args: unknown[]) => unknown) => Object.assign(pageFn(), props);

interface PageSpec {
  /** window に置くライブラリ（Proxy で包む） */
  libs?: Record<string, unknown>;
  /** 読むと例外を投げる window のプロパティ名 */
  throwingGlobals?: string[];
}

interface RuntimeRead {
  result: RuntimeResult;
  log: PageLog;
  injection: { world?: string; target?: { tabId?: number }; func?: unknown; args?: unknown[] } | undefined;
  /** chrome.scripting.executeScript を呼んだ回数 */
  injectionCount: number;
  addedGlobals: string[];
}

const fakeDocument = {
  getElementById: () => null,
  querySelectorAll: () => [],
  querySelector: () => null,
  body: null,
  documentElement: null,
};

/** 本物の fetchRuntimeVersions を、偽のページに対して実行する */
async function readRuntime(spec: PageSpec): Promise<RuntimeRead> {
  const log: PageLog = { calls: [], writes: [], network: [] };
  const sandbox: Record<string, unknown> = {};
  for (const [name, value] of Object.entries(spec.libs ?? {})) {
    sandbox[name] = isObjectLike(value) ? watch(value, name, log) : value;
  }
  for (const name of spec.throwingGlobals ?? []) {
    Object.defineProperty(sandbox, name, {
      get() {
        throw new Error(`page getter throws: ${name}`);
      },
      enumerable: true,
      configurable: true,
    });
  }
  const networkSpy = (name: string) =>
    function networkApi() {
      log.network.push(name);
      throw new Error(`network api called: ${name}`);
    };
  sandbox.fetch = networkSpy('fetch');
  sandbox.XMLHttpRequest = networkSpy('XMLHttpRequest');
  sandbox.WebSocket = networkSpy('WebSocket');
  sandbox.EventSource = networkSpy('EventSource');
  sandbox.Image = networkSpy('Image');
  sandbox.navigator = { sendBeacon: networkSpy('navigator.sendBeacon') };
  sandbox.document = fakeDocument;
  sandbox.window = sandbox;
  sandbox.self = sandbox;
  const keysBefore = new Set(Object.keys(sandbox));
  const context = vm.createContext(sandbox);

  let injection: RuntimeRead['injection'];
  const executeScript = vi.fn(async (inj: { func: (...a: unknown[]) => unknown; args?: unknown[]; world?: string; target?: { tabId?: number } }) => {
    injection = inj;
    // Chrome と同じく、関数をソースの文字列から作り直す（外の変数は見えない）
    const rebuilt = vm.runInContext(`(${inj.func.toString()})`, context) as (...a: unknown[]) => unknown;
    const args = structuredClone(inj.args ?? []);
    const out = await rebuilt(...args);
    // 拡張に返るのは直列化できる値だけ
    return [{ frameId: 0, result: structuredClone(out) }];
  });
  vi.stubGlobal('chrome', { scripting: { executeScript } });
  try {
    const result = await getFetchRuntimeVersions()(TAB_ID);
    const addedGlobals = Object.keys(sandbox).filter((k) => !keysBefore.has(k));
    return { result, log, injection, injectionCount: executeScript.mock.calls.length, addedGlobals };
  } finally {
    vi.unstubAllGlobals();
  }
}

const emptyDom = (overrides: Partial<DomSignals> = {}): DomSignals => ({
  url: PAGE_URL,
  title: 'libs',
  metaTags: [],
  scriptUrls: [],
  linkUrls: [],
  domMarkers: [],
  htmlSnippets: [],
  mixedContent: [],
  cookiesFromDocument: [],
  cssAssets: [],
  ...overrides,
});

/** 読み取り → executeInspection の検証 → 検出、までを通す */
async function inspectPage(spec: PageSpec, dom: Partial<DomSignals> = {}) {
  const read = await readRuntime(spec);
  const domSignals = emptyDom(dom);
  const report = await executeInspection({
    tab: { id: TAB_ID, url: PAGE_URL },
    fetchDomSignals: async () => domSignals,
    fetchRuntimeVersions: async () => read.result,
    getCachedHeaders: async () => ({ url: PAGE_URL, headers: {}, observed: true }),
    getInspectedCookies: async () => [],
    getAllFindingExceptions: async () => [],
    saveReport: async () => {},
    hasWebRequestPermission: true,
  });
  return { read, validated: domSignals.runtimeVersions ?? {}, report };
}

const findTech = (techs: DetectedTechnology[], name: string) => techs.find((t) => t.technology === name);
const runtimeEvidence = (tech: DetectedTechnology | undefined): Evidence[] =>
  (tech?.evidence ?? []).filter((e) => e.type === 'runtime');
const instanceVersions = (tech: DetectedTechnology | undefined): string[] =>
  (tech?.instances ?? []).map((i) => i.version).filter((v): v is string => typeof v === 'string').sort();

/** 指示書 §5.1 の ID と表示名の合成ルール（T03 で足す技術は、ここでは合成のルールで確かめる） */
const syntheticRule = (id: string, name: string): TechnologyRule => ({
  id,
  name,
  category: 'js-css-library',
  signals: [],
});

/** §4.1 の 11 の変数のキー（§5.1 の ID と同じ） */
const NEW_RUNTIME_KEYS = [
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
] as const;

/** 全部の変数があるページ（候補が複数の場合） */
const fullPage = (): PageSpec => ({
  libs: {
    next: { version: '16.6.0-canary.24', router: { push: pageFn() } },
    axios: fnWith({ VERSION: '1.6.0', get: pageFn() }),
    tinymce: { majorVersion: '5', minorVersion: '10.0', init: pageFn() },
    CKEDITOR: { version: '4.16.0 (Standard)', replace: pageFn() },
    DataTable: fnWith({ version: '2.0.8' }),
    Chart: fnWith({ version: '4.4.1', register: pageFn() }),
    jQuery: fnWith({
      fn: { jquery: '3.7.1', dataTable: fnWith({ version: '1.13.6' }) },
      ui: { version: '1.13.2' },
      migrateVersion: '3.4.1',
    }),
    Handlebars: { VERSION: '4.7.7', compile: pageFn() },
    DOMPurify: fnWith({ version: '3.0.6', sanitize: pageFn() }),
    _: fnWith({ VERSION: '1.13.7', map: pageFn() }),
  },
});

afterEach(() => {
  vi.unstubAllGlobals();
});

// ---------------------------------------------------------------------------
// 1. 読み取り（MAIN world に渡す関数）
// ---------------------------------------------------------------------------

describe('T02 §4.1: 実行時の変数の読み取り（fetchRuntimeVersions）', () => {
  it('MAIN world で、調査中のタブに 1 回だけ注入すること', async () => {
    const { injection, injectionCount } = await readRuntime(fullPage());
    expect(injectionCount).toBe(1);
    expect(injection?.world).toBe('MAIN');
    expect(injection?.target?.tabId).toBe(TAB_ID);
  });

  it('C55: 11 の変数を、§5.1 の ID と同じキーで読み取ること（候補が複数: 全部の変数があるページ）', async () => {
    const { result } = await readRuntime(fullPage());
    expect(result.versions).toMatchObject({
      nextjs: '16.6.0-canary.24',
      axios: '1.6.0',
      tinymce: '5.10.0',
      datatables: '2.0.8',
      chartjs: '4.4.1',
      'jquery-ui': '1.13.2',
      'jquery-migrate': '3.4.1',
      handlebars: '4.7.7',
      dompurify: '3.0.6',
      underscore: '1.13.7',
    });
    for (const key of NEW_RUNTIME_KEYS) {
      expect(Object.prototype.hasOwnProperty.call(result.versions, key), `キー ${key} がありません`).toBe(true);
    }
  });

  it('§4.1・C55: ページの関数を呼ばず、ページの値を書き換えず、外へ通信しないこと', async () => {
    const { log, addedGlobals } = await readRuntime(fullPage());
    expect(log.calls).toEqual([]);
    expect(log.writes).toEqual([]);
    expect(log.network).toEqual([]);
    expect(addedGlobals).toEqual([]);
  });

  it('§4.1: 変数の無いページでは、11 のキーはどれも版にならないこと（陰性）', async () => {
    const { result } = await readRuntime({ libs: {} });
    for (const key of NEW_RUNTIME_KEYS) {
      expect(result.versions[key] ?? null, key).toBeNull();
    }
  });

  it('拡張に返す値は、文字列か null だけであること（ページのオブジェクトをそのまま返さない。ほかの版は取れる）', async () => {
    const { result } = await readRuntime({
      libs: {
        next: { version: { major: 16 } },
        axios: fnWith({ VERSION: 1 }),
        Chart: fnWith({ version: ['4', '4', '1'] }),
        Handlebars: { VERSION: pageFn() },
        // 正しい版を持つほかの技術（直列化に失敗して結果全体を失う実装を見分けるため）
        Vue: { version: '3.4.21' },
        DOMPurify: fnWith({ version: '3.0.6' }),
      },
    });
    expect(result.versions.vue).toBe('3.4.21');
    expect(result.versions.dompurify).toBe('3.0.6');
    for (const key of ['nextjs', 'axios', 'chartjs', 'handlebars']) {
      expect(result.versions[key] ?? null, key).toBeNull();
    }
    expect(Object.keys(result.versions).length).toBeGreaterThan(0);
    for (const [key, value] of Object.entries(result.versions)) {
      expect(value === null || typeof value === 'string', `${key}: ${typeof value}`).toBe(true);
    }
  });
});

describe('T02 §4.1: 技術ごとの読み取り', () => {
  it('TinyMCE: majorVersion "5" と minorVersion "10.0" から 5.10.0 にすること（§4.3）', async () => {
    const { result } = await readRuntime({ libs: { tinymce: { majorVersion: '5', minorVersion: '10.0' } } });
    expect(result.versions.tinymce).toBe('5.10.0');
  });

  it('TinyMCE: minorVersion が無いときは版にしない（"5.undefined" などを作らない。陰性）', async () => {
    const { result } = await readRuntime({ libs: { tinymce: { majorVersion: '5' } } });
    expect(result.versions.tinymce ?? null).toBeNull();
  });

  it('TinyMCE: 値が文字列でないときは、文字列に変換しない（ページの toString を呼ばない。陰性）', async () => {
    const { result, log } = await readRuntime({
      libs: { tinymce: { majorVersion: { toString: pageFn() }, minorVersion: '10.0' } },
    });
    expect(result.versions.tinymce ?? null).toBeNull();
    expect(log.calls).toEqual([]);
  });

  it('CKEditor 4: 文字列でない CKEDITOR.version の split などを呼ばないこと（陰性）', async () => {
    const { result, log } = await readRuntime({ libs: { CKEDITOR: { version: { split: pageFn(), toString: pageFn() } } } });
    expect(result.versions.ckeditor4 ?? null).toBeNull();
    expect(log.calls).toEqual([]);
  });

  it('DataTables: DataTable.version を優先し、無ければ jQuery.fn.dataTable.version を読むこと', async () => {
    const both = await readRuntime({
      libs: { DataTable: fnWith({ version: '2.0.8' }), jQuery: fnWith({ fn: { dataTable: fnWith({ version: '1.13.6' }) } }) },
    });
    expect(both.result.versions.datatables).toBe('2.0.8');
    const legacy = await readRuntime({ libs: { jQuery: fnWith({ fn: { dataTable: fnWith({ version: '1.13.6' }) } }) } });
    expect(legacy.result.versions.datatables).toBe('1.13.6');
  });

  it('Underscore: _.cloneDeep が関数でないとき _.VERSION を underscore にし、lodash にしない（§4.3）', async () => {
    const { result } = await readRuntime({ libs: { _: fnWith({ VERSION: '1.13.7', map: pageFn() }) } });
    expect(result.versions.underscore).toBe('1.13.7');
    expect(result.versions.lodash ?? null).toBeNull();
  });

  it('Lodash: _.cloneDeep が関数なら今までどおり lodash にし、underscore にしない（§4.3）', async () => {
    const { result } = await readRuntime({ libs: { _: fnWith({ VERSION: '4.17.21', cloneDeep: pageFn() }) } });
    expect(result.versions.lodash).toBe('4.17.21');
    expect(result.versions.underscore ?? null).toBeNull();
  });

  it('jQuery UI と jQuery Migrate: jQuery.ui.version と jQuery.migrateVersion を読むこと', async () => {
    const { result } = await readRuntime({
      libs: { jQuery: fnWith({ fn: { jquery: '3.7.1' }, ui: { version: '1.12.1' }, migrateVersion: '3.4.1' }) },
    });
    expect(result.versions['jquery-ui']).toBe('1.12.1');
    expect(result.versions['jquery-migrate']).toBe('3.4.1');
    expect(result.versions.jquery).toBe('3.7.1');
  });
});

describe('T02 §4.1: 1 つの読み取りが例外を投げても、ほかの版は取れること', () => {
  it('window.jQuery の getter が例外を投げても、jQuery 以外の版は取れること', async () => {
    const page = fullPage();
    delete page.libs!.jQuery;
    const { result } = await readRuntime({ ...page, throwingGlobals: ['jQuery'] });
    expect(result.versions).toMatchObject({
      nextjs: '16.6.0-canary.24',
      axios: '1.6.0',
      tinymce: '5.10.0',
      datatables: '2.0.8',
      chartjs: '4.4.1',
      handlebars: '4.7.7',
      dompurify: '3.0.6',
      underscore: '1.13.7',
    });
    expect(result.versions.jquery ?? null).toBeNull();
    expect(result.versions['jquery-ui'] ?? null).toBeNull();
  });

  it('入れ子の getter（next.version）と window.Chart の getter が例外を投げ、axios はどのプロパティを読んでも例外を投げても、ほかの版は取れること（候補が複数）', async () => {
    const page = fullPage();
    page.libs!.next = Object.defineProperty({}, 'version', {
      get() {
        throw new Error('page getter throws: next.version');
      },
      enumerable: true,
    });
    page.libs!.axios = new Proxy(pageFn(), {
      get() {
        throw new Error('page proxy throws');
      },
    });
    delete page.libs!.Chart;
    const { result } = await readRuntime({ ...page, throwingGlobals: ['Chart'] });
    expect(result.versions.nextjs ?? null).toBeNull();
    expect(result.versions.axios ?? null).toBeNull();
    expect(result.versions.chartjs ?? null).toBeNull();
    expect(result.versions).toMatchObject({
      tinymce: '5.10.0',
      datatables: '2.0.8',
      'jquery-ui': '1.13.2',
      'jquery-migrate': '3.4.1',
      handlebars: '4.7.7',
      dompurify: '3.0.6',
      underscore: '1.13.7',
      jquery: '3.7.1',
    });
  });

  it('window._ の getter が例外を投げても、ほかの版は取れること', async () => {
    const page = fullPage();
    delete page.libs!._;
    const { result } = await readRuntime({ ...page, throwingGlobals: ['_'] });
    expect(result.versions.underscore ?? null).toBeNull();
    expect(result.versions.lodash ?? null).toBeNull();
    expect(result.versions.nextjs).toBe('16.6.0-canary.24');
    expect(result.versions.handlebars).toBe('4.7.7');
  });
});

describe('T02: 今の変数（jQuery・Bootstrap・Vue・Lodash・Moment・AngularJS）の読み取りが変わらないこと', () => {
  it('今の 7 つのキーを、今と同じ変数から読むこと', async () => {
    const { result } = await readRuntime({
      libs: {
        jQuery: fnWith({ fn: { jquery: '3.7.1', modal: fnWith({ Constructor: fnWith({ VERSION: '4.6.2' }) }) } }),
        bootstrap: { Modal: fnWith({ VERSION: '5.3.3' }) },
        Vue: { version: '2.7.16' },
        _: fnWith({ VERSION: '4.17.21', cloneDeep: pageFn() }),
        moment: fnWith({ version: '2.29.4' }),
        angular: { version: { full: '1.7.9' } },
      },
    });
    expect(result.versions).toMatchObject({
      jquery: '3.7.1',
      bootstrap4: '4.6.2',
      bootstrap5: '5.3.3',
      vue: '2.7.16',
      lodash: '4.17.21',
      moment: '2.29.4',
      angularjs: '1.7.9',
    });
  });

  it('Bootstrap 5: Modal・Tooltip が無くても、ほかの部品の VERSION から読むこと（今の動き）', async () => {
    const { result } = await readRuntime({ libs: { bootstrap: { Collapse: fnWith({ VERSION: '5.3.3' }) } } });
    expect(result.versions.bootstrap5).toBe('5.3.3');
  });
});

// ---------------------------------------------------------------------------
// 2. 検証（executeInspection の中の、今と同じ検証）
// ---------------------------------------------------------------------------

describe('T02 H2・§4.3: 読み取った値の検証', () => {
  it('CKEditor 4: CKEDITOR.version "4.16.0 (Standard)" は、最初の空白より前の 4.16.0 になること（§4.3）', async () => {
    const { validated } = await inspectPage({ libs: { CKEDITOR: { version: '4.16.0 (Standard)' } } });
    expect(validated.ckeditor4).toBe('4.16.0');
  });

  it('CKEditor 4: 空白の無い版（4.22.1）と、-lts の付いた版（4.25.1-lts (Standard)）も取れること', async () => {
    const plain = await inspectPage({ libs: { CKEDITOR: { version: '4.22.1' } } });
    expect(plain.validated.ckeditor4).toBe('4.22.1');
    const lts = await inspectPage({ libs: { CKEDITOR: { version: '4.25.1-lts (Standard)' } } });
    expect(lts.validated.ckeditor4).toBe('4.25.1-lts');
  });

  it('CKEditor 4: 版の形でない値（"custom build"）は版にしない（陰性）', async () => {
    const { validated } = await inspectPage({ libs: { CKEDITOR: { version: 'custom build' } } });
    expect(validated.ckeditor4 ?? null).toBeNull();
  });

  it('Next.js: 16.6.0-canary.24 の形の版は、今の検証を通ること（§4.1）', async () => {
    const { validated } = await inspectPage({ libs: { next: { version: '16.6.0-canary.24' } } });
    expect(validated.nextjs).toBe('16.6.0-canary.24');
  });

  it.each([
    ['40 文字の文字列', '16.' + '0'.repeat(37)],
    ['数値', 16],
    ['オブジェクト', { major: 16, minor: 6 }],
  ])('Next.js: next.version が %s なら版不明で、ほかの技術の版は取れること（§4.3。陰性）', async (_label, value) => {
    const { validated, report } = await inspectPage(
      { libs: { next: { version: value }, Chart: fnWith({ version: '4.4.1' }), Vue: { version: '3.4.21' } } },
      { scriptUrls: [`${PAGE_URL}_next/static/chunks/main-0123abcd.js`] }
    );
    expect(validated.nextjs ?? null).toBeNull();
    const next = findTech(report.technologies, 'Next.js');
    expect(next).toBeDefined();
    expect(next?.version ?? null).toBeNull();
    expect(runtimeEvidence(next)).toEqual([]);
    // その技術だけ版なし。同じページのほかの技術の版はそのまま
    expect(validated.chartjs).toBe('4.4.1');
    expect(validated.vue).toBe('3.4.21');
    expect(findTech(report.technologies, 'Chart.js')?.version).toBe('4.4.1');
    expect(findTech(report.technologies, 'Vue.js')?.version).toBe('3.4.21');
  });

  it('今の検証は変わらない: 不正な値は null、正しい値はそのまま（既存のキーと新しいキーの両方。候補が複数）', async () => {
    const { validated } = await inspectPage({
      libs: {
        jQuery: fnWith({ fn: { jquery: 'custom-build' }, ui: { version: '1.13.2' } }),
        Vue: { version: '3.4.21' },
        axios: fnWith({ VERSION: '1.6.0<script>' }),
        Chart: fnWith({ version: '4.4.1' }),
      },
    });
    expect(validated.jquery ?? null).toBeNull();
    expect(validated.vue).toBe('3.4.21');
    expect(validated.axios ?? null).toBeNull();
    expect(validated.chartjs).toBe('4.4.1');
    expect(validated['jquery-ui']).toBe('1.13.2');
  });
});

// ---------------------------------------------------------------------------
// 3. 検出（変数があれば強い根拠。重み 100）
// ---------------------------------------------------------------------------

describe('T02 §4.1: 変数は、その技術の強い根拠になる（今ある技術）', () => {
  it.each([
    ['Next.js', { next: { version: '16.6.0-canary.24' } }, '16.6.0-canary.24'],
    ['Axios', { axios: fnWith({ VERSION: '1.6.0' }) }, '1.6.0'],
    ['TinyMCE', { tinymce: { majorVersion: '5', minorVersion: '10.0' } }, '5.10.0'],
    ['DataTables', { DataTable: fnWith({ version: '2.0.8' }) }, '2.0.8'],
    ['Chart.js', { Chart: fnWith({ version: '4.4.1' }) }, '4.4.1'],
  ])('%s: 変数だけで検出し、版・重み 100 の runtime の根拠・versionSource runtime になること', async (name, libs, version) => {
    const { report } = await inspectPage({ libs });
    const tech = findTech(report.technologies, name);
    expect(tech, `${name} が検出されません`).toBeDefined();
    expect(tech?.version).toBe(version);
    expect(tech?.versionSource).toBe('runtime');
    const ev = runtimeEvidence(tech);
    expect(ev.length).toBeGreaterThanOrEqual(1);
    expect(ev.some((e) => e.value === version && e.weight === 100)).toBe(true);
    expect(tech?.confidenceLevel).toBe('high');
  });

  it.each([
    ['Next.js', { next: {} }],
    ['Axios', { axios: fnWith({}) }],
    ['TinyMCE', { tinymce: {} }],
    ['DataTables', { DataTable: fnWith({}) }],
    ['Chart.js', { Chart: fnWith({}) }],
  ])('%s: 版の変数が無ければ、変数からは検出しない（陰性）', async (name, libs) => {
    const { report } = await inspectPage({ libs });
    expect(findTech(report.technologies, name)).toBeUndefined();
  });

  it('全部の変数があるページで、今ある 5 つの技術がそれぞれの版で検出されること（候補が複数）', async () => {
    const { report } = await inspectPage(fullPage());
    expect(findTech(report.technologies, 'Next.js')?.version).toBe('16.6.0-canary.24');
    expect(findTech(report.technologies, 'Axios')?.version).toBe('1.6.0');
    expect(findTech(report.technologies, 'TinyMCE')?.version).toBe('5.10.0');
    expect(findTech(report.technologies, 'DataTables')?.version).toBe('2.0.8');
    expect(findTech(report.technologies, 'Chart.js')?.version).toBe('4.4.1');
    expect(findTech(report.technologies, 'jQuery')?.version).toBe('3.7.1');
  });

  it('CKEditor: ckeditor4 の変数で、ID ckeditor の「CKEditor」（4 か 5 か分からないもの）に版を付けないこと（§5.1。陰性）', async () => {
    const { report } = await inspectPage(
      { libs: { CKEDITOR: { version: '4.16.0 (Standard)' } } },
      { scriptUrls: [`${PAGE_URL}vendor/editor/ckeditor.js`] }
    );
    const generic = findTech(report.technologies, 'CKEditor');
    if (generic) {
      expect(generic.version ?? null).toBeNull();
      expect(runtimeEvidence(generic)).toEqual([]);
    }
  });

  it('Underscore の変数（cloneDeep なし）では、Lodash を出さないこと（§4.3。陰性）', async () => {
    const { report } = await inspectPage({ libs: { _: fnWith({ VERSION: '1.13.7', map: pageFn() }) } });
    expect(findTech(report.technologies, 'Lodash')).toBeUndefined();
  });

  it('Lodash の変数（cloneDeep あり）では、今までどおり Lodash 4.17.21 を出すこと（§4.3）', async () => {
    const { report } = await inspectPage({ libs: { _: fnWith({ VERSION: '4.17.21', cloneDeep: pageFn() }) } });
    expect(findTech(report.technologies, 'Lodash')?.version).toBe('4.17.21');
  });
});

describe('T02 §4.1・§5.1: 変数の根拠は、ID が実行時の版のキーと同じ技術に付く（T03 で足す技術。合成のルール）', () => {
  it.each([
    ['ckeditor4', 'CKEditor 4', { CKEDITOR: { version: '4.16.0 (Standard)' } }, '4.16.0'],
    ['jquery-ui', 'jQuery UI', { jQuery: fnWith({ ui: { version: '1.12.1' } }) }, '1.12.1'],
    ['jquery-migrate', 'jQuery Migrate', { jQuery: fnWith({ migrateVersion: '3.4.1' }) }, '3.4.1'],
    ['handlebars', 'Handlebars', { Handlebars: { VERSION: '4.7.7' } }, '4.7.7'],
    ['dompurify', 'DOMPurify', { DOMPurify: fnWith({ version: '3.0.6' }) }, '3.0.6'],
    ['underscore', 'Underscore.js', { _: fnWith({ VERSION: '1.13.7' }) }, '1.13.7'],
  ])('%s（%s）: 変数だけで、版と重み 100 の runtime の根拠が付くこと', async (id, name, libs, version) => {
    const { validated } = await inspectPage({ libs });
    const engine = new DetectionEngine([syntheticRule(id, name)]);
    const techs = engine.detect({ url: PAGE_URL, dom: emptyDom(), runtimeVersions: validated });
    const tech = findTech(techs, name);
    expect(tech, `${name} が検出されません`).toBeDefined();
    expect(tech?.version).toBe(version);
    expect(runtimeEvidence(tech).some((e) => e.value === version && e.weight === 100)).toBe(true);
  });

  it('Lodash の変数（cloneDeep あり）では、Underscore.js を出さないこと（§4.3。陰性）', async () => {
    const { validated } = await inspectPage({ libs: { _: fnWith({ VERSION: '4.17.21', cloneDeep: pageFn() }) } });
    const engine = new DetectionEngine([syntheticRule('underscore', 'Underscore.js')]);
    expect(engine.detect({ url: PAGE_URL, dom: emptyDom(), runtimeVersions: validated })).toEqual([]);
  });

  it('jQuery UI: §4.3「変数 1.12.1、URL は /js/jquery-ui.min.js」のうち変数の部分 → 版 1.12.1', async () => {
    const { validated } = await inspectPage({ libs: { jQuery: fnWith({ fn: { jquery: '3.7.1' }, ui: { version: '1.12.1' } }) } });
    const engine = new DetectionEngine([syntheticRule('jquery-ui', 'jQuery UI')]);
    const techs = engine.detect({ url: PAGE_URL, dom: emptyDom(), runtimeVersions: validated });
    expect(instanceVersions(findTech(techs, 'jQuery UI'))).toEqual(['1.12.1']);
  });
});

describe('T02: 今の変数の検出結果が変わらないこと（jQuery・Bootstrap・Vue・Lodash・Moment・AngularJS）', () => {
  it.each([
    ['jQuery', { jquery: '3.7.1' }, '3.7.1', 'window.jQuery.fn.jquery'],
    ['Bootstrap', { bootstrap5: '5.3.3' }, '5.3.3', 'window.bootstrap.Modal.VERSION'],
    ['Bootstrap', { bootstrap4: '4.6.2' }, '4.6.2', 'jQuery.fn.modal.Constructor.VERSION'],
    ['Vue.js', { vue: '2.7.16' }, '2.7.16', 'window.Vue.version'],
    ['Lodash', { lodash: '4.17.21' }, '4.17.21', 'window._.VERSION'],
    ['Moment.js', { moment: '2.29.4' }, '2.29.4', 'window.moment.version'],
    ['AngularJS', { angularjs: '1.7.9' }, '1.7.9', 'window.angular.version.full'],
  ])('%s %s: 版・根拠の名前・重み 100 が今と同じ', (name, runtimeVersions, version, evidenceName) => {
    const techs = new DetectionEngine().detect({ url: PAGE_URL, dom: emptyDom(), runtimeVersions });
    const tech = findTech(techs, name);
    expect(tech?.version).toBe(version);
    expect(tech?.versionSource).toBe('runtime');
    const ev = runtimeEvidence(tech);
    expect(ev).toHaveLength(1);
    expect(ev[0]).toMatchObject({ name: evidenceName, source: evidenceName, value: version, weight: 100, confidence: 'high' });
  });
});
