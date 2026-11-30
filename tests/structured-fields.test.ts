/**
 * Web Technology & Security Inspector
 * v1.8.3 T01 F1: RFC 9651 の共通パーサーの受け入れテスト (tests/structured-fields.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.3/design/T01.md
 *
 * - 公式のテストケース（tests/fixtures/structured-field-tests/ 直下の *.json すべて。schema/ と serialisation-tests/ は使わない）
 *   - must_fail: true は失敗（null）すること
 *   - それ以外は expected と一致すること
 *   - can_fail: true は失敗してもよいが、成功したら expected と一致すること
 * - expected の JSON の形（token・binary などの __type）への変換はテストの側に置く（指示書 §3.1）
 * - 例外を外に出さない（失敗は null）
 * - fixtures は読むだけで編集しない。除外したいケースは EXCLUDED_CASES にケースごとの理由を書く（差分レビューで必ず見る）
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  parseSfDictionary,
  parseSfItem,
  parseSfList,
  type SfBareItem,
  type SfDictionary,
  type SfItem,
  type SfList,
  type SfMember,
  type SfParameters,
} from '../src/shared/structured-fields';

const REPO_ROOT = path.resolve(__dirname, '..');
const FIXTURE_DIR = path.join(REPO_ROOT, 'tests', 'fixtures', 'structured-field-tests');

interface OfficialCase {
  name: string;
  raw: string[];
  header_type: 'item' | 'list' | 'dictionary';
  expected?: unknown;
  must_fail?: boolean;
  can_fail?: boolean;
}

/**
 * 通らないので除外する公式ケース（キーは「ファイル名 / ケース名」）。値は除外の理由（必須）。
 * 今は除外なし。足すときは、RFC 9651 のどの記述によって通らなくてよいのかを理由に書く。
 */
const EXCLUDED_CASES: Readonly<Record<string, string>> = {};

function loadOfficialCases(): Array<{ file: string; cases: OfficialCase[] }> {
  return fs
    .readdirSync(FIXTURE_DIR)
    .filter((f) => f.endsWith('.json'))
    .sort()
    .map((file) => ({
      file,
      cases: JSON.parse(fs.readFileSync(path.join(FIXTURE_DIR, file), 'utf8')) as OfficialCase[],
    }));
}

const OFFICIAL = loadOfficialCases();

// ---------------------------------------------------------------------------
// 解析結果を README.md の JSON の形に直す（テストの側の変換）
// ---------------------------------------------------------------------------

const BASE32_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

/** RFC 4648 §6 の base32（パディングつき）。公式ケースの binary の表し方 */
function base32(bytes: Uint8Array): string {
  let out = '';
  let buffer = 0;
  let bits = 0;
  for (const b of bytes) {
    buffer = ((buffer << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(buffer >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(buffer << (5 - bits)) & 31];
  }
  while (out.length % 8 !== 0) out += '=';
  return out;
}

function bareToJson(bare: SfBareItem): unknown {
  switch (bare.type) {
    case 'integer':
    case 'decimal':
    case 'string':
    case 'boolean':
      return bare.value;
    case 'token':
      return { __type: 'token', value: bare.value };
    case 'binary':
      expect(bare.value).toBeInstanceOf(Uint8Array);
      return { __type: 'binary', value: base32(bare.value) };
    case 'date':
      return { __type: 'date', value: bare.value };
    case 'displaystring':
      return { __type: 'displaystring', value: bare.value };
    default:
      throw new Error(`知らない bare item の型: ${JSON.stringify(bare)}`);
  }
}

function paramsToJson(params: SfParameters): unknown {
  expect(params).toBeInstanceOf(Map);
  return [...params.entries()].map(([k, v]) => [k, bareToJson(v)]);
}

function itemToJson(item: SfItem): unknown {
  expect(item.kind).toBe('item');
  return [bareToJson(item.value), paramsToJson(item.params)];
}

function memberToJson(member: SfMember): unknown {
  if (member.kind === 'innerlist') {
    return [member.items.map(itemToJson), paramsToJson(member.params)];
  }
  return itemToJson(member);
}

function listToJson(list: SfList): unknown {
  expect(Array.isArray(list)).toBe(true);
  return list.map(memberToJson);
}

function dictToJson(dict: SfDictionary): unknown {
  expect(dict).toBeInstanceOf(Map);
  return [...dict.entries()].map(([k, v]) => [k, memberToJson(v)]);
}

/** -0 と 0 を同じに扱う（JSON の往復で正規化。README の数値の表し方に合わせる） */
const normalize = (v: unknown): unknown => JSON.parse(JSON.stringify(v));

function parseAs(type: OfficialCase['header_type'], input: string): unknown {
  switch (type) {
    case 'item': {
      const r = parseSfItem(input);
      return r === null ? null : itemToJson(r);
    }
    case 'list': {
      const r = parseSfList(input);
      return r === null ? null : listToJson(r);
    }
    case 'dictionary': {
      const r = parseSfDictionary(input);
      return r === null ? null : dictToJson(r);
    }
  }
}

/** 例外を外に出さないことも同時に確かめる */
function parseNoThrow(type: OfficialCase['header_type'], input: string): unknown {
  let result: unknown;
  expect(() => {
    result = parseAs(type, input);
  }, `例外が外に出ました: ${JSON.stringify(input)}`).not.toThrow();
  return result;
}

// ---------------------------------------------------------------------------
// 公式のテストケース
// ---------------------------------------------------------------------------

describe('v1.8.3 T01: RFC 9651 の公式のテストケース（structured-field-tests）', () => {
  it('対象のファイル（直下の *.json。-generated.json を含む）が読めて、どれも 1 件以上のケースを持つ', () => {
    const files = OFFICIAL.map((o) => o.file);
    expect(files.some((f) => f.endsWith('-generated.json'))).toBe(true);
    expect(files).toContain('dictionary.json');
    expect(files).toContain('list.json');
    expect(files).toContain('item.json');
    for (const o of OFFICIAL) {
      expect(Array.isArray(o.cases), o.file).toBe(true);
      expect(o.cases.length, o.file).toBeGreaterThan(0);
    }
  });

  it('除外の一覧の各項目は、実在するケースを指し、理由が書かれている', () => {
    const allKeys = new Set(OFFICIAL.flatMap((o) => o.cases.map((c) => `${o.file} / ${c.name}`)));
    for (const [key, reason] of Object.entries(EXCLUDED_CASES)) {
      expect(allKeys.has(key), `除外の一覧のケースが見つかりません: ${key}`).toBe(true);
      expect(reason.trim().length, `除外の理由がありません: ${key}`).toBeGreaterThan(0);
    }
  });

  for (const { file, cases } of OFFICIAL) {
    describe(file, () => {
      for (const c of cases) {
        const key = `${file} / ${c.name}`;
        const runner = Object.prototype.hasOwnProperty.call(EXCLUDED_CASES, key) ? it.skip : it;
        // 複数行は ", " でつないでから解析する（RFC 9651 §4.2。headers.ts の getHeader と同じ）
        const input = c.raw.join(', ');
        if (c.must_fail) {
          runner(`${c.name}: 失敗する（null）`, () => {
            expect(parseNoThrow(c.header_type, input)).toBeNull();
          });
        } else if (c.can_fail) {
          runner(`${c.name}: 失敗してもよいが、成功したら expected と一致する`, () => {
            const got = parseNoThrow(c.header_type, input);
            if (got !== null) {
              expect(normalize(got)).toEqual(normalize(c.expected));
            }
          });
        } else {
          runner(`${c.name}: expected と一致する`, () => {
            const got = parseNoThrow(c.header_type, input);
            expect(got, `解析に失敗しました: ${JSON.stringify(input)}`).not.toBeNull();
            expect(normalize(got)).toEqual(normalize(c.expected));
          });
        }
      }
    });
  }
});

// ---------------------------------------------------------------------------
// 公開 API の形（T03 が項目の種類を使う）
// ---------------------------------------------------------------------------

describe('v1.8.3 T01: 共通パーサーの公開 API の形', () => {
  it('Dictionary は順序つきの Map で、token と string を区別して返す', () => {
    const d = parseSfDictionary('a=b, c="b", d=(self "https://a.example.test"), e');
    expect(d).not.toBeNull();
    expect([...d!.keys()]).toEqual(['a', 'c', 'd', 'e']);

    const a = d!.get('a')!;
    expect(a.kind).toBe('item');
    expect(a.kind === 'item' && a.value).toEqual({ type: 'token', value: 'b' });

    const c = d!.get('c')!;
    expect(c.kind === 'item' && c.value).toEqual({ type: 'string', value: 'b' });

    const inner = d!.get('d')!;
    expect(inner.kind).toBe('innerlist');
    if (inner.kind === 'innerlist') {
      expect(inner.items.map((i) => i.value)).toEqual([
        { type: 'token', value: 'self' },
        { type: 'string', value: 'https://a.example.test' },
      ]);
      expect(inner.params.size).toBe(0);
    }

    // '=' の無いキーは Boolean の true（RFC 9651 §4.2.2）
    const e = d!.get('e')!;
    expect(e.kind === 'item' && e.value).toEqual({ type: 'boolean', value: true });
  });

  it('同じキーが繰り返されたら後の値で上書きし、位置は最初のまま（RFC 9651 §4.2.2）', () => {
    const d = parseSfDictionary('a=1, b=2, a=(x)');
    expect(d).not.toBeNull();
    expect([...d!.keys()]).toEqual(['a', 'b']);
    expect(d!.get('a')!.kind).toBe('innerlist');
  });

  it('Parameters を Map で持つ（同じキーは後の値）', () => {
    const item = parseSfItem('abc;a=1;b=?0;a=2');
    expect(item).not.toBeNull();
    expect(item!.value).toEqual({ type: 'token', value: 'abc' });
    expect(item!.params.get('a')).toEqual({ type: 'integer', value: 2 });
    expect(item!.params.get('b')).toEqual({ type: 'boolean', value: false });
  });

  it('整数と小数を型で区別する', () => {
    expect(parseSfItem('1')!.value).toEqual({ type: 'integer', value: 1 });
    expect(parseSfItem('1.5')!.value).toEqual({ type: 'decimal', value: 1.5 });
    expect(parseSfItem('@1')!.value).toEqual({ type: 'date', value: 1 });
  });

  it('List は Item と Inner List を区別して返す', () => {
    const l = parseSfList('a, (b c);p, "d"');
    expect(l).not.toBeNull();
    expect(l!.map((m) => m.kind)).toEqual(['item', 'innerlist', 'item']);
  });

  it('空の入力は、List と Dictionary では空、Item では失敗', () => {
    expect(parseSfList('')).toEqual([]);
    expect(parseSfDictionary('')!.size).toBe(0);
    expect(parseSfItem('')).toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 陰性: 今の parsePermissionsPolicy が受け付けてしまう不正な値（指示書 §3.1・T01 の陰性）
// ---------------------------------------------------------------------------

describe('v1.8.3 T01: 不正な数値・byte sequence・キー・カンマは失敗する', () => {
  it.each([
    ['camera=1-2.3.', '数値の中に - と 2 つ目の .'],
    ['camera=1.', '小数が . で終わる'],
    ['camera=1.2345', '小数部が 4 桁'],
    ['camera=1234567890123.1', '整数部が 13 桁の小数'],
    ['camera=1234567890123456', '整数 16 桁'],
    ['camera=-1234567890123456', '負の整数 16 桁'],
    ['camera=:!!!:', 'base64 の文字でない'],
    ['camera=:aGVs bG8=:', 'base64 の中に空白'],
    ['camera=:a=GVsbG8=:', 'base64 の途中に ='],
    ['camera=@1.5', '日付が小数'],
    ['camera=%"%ZZ"', 'display string の不正な % の後'],
    ['camera=%"%c3"', 'display string の不正な UTF-8'],
    ['Camera=()', '大文字で始まるキー'],
    ['camEra=()', '大文字を含むキー'],
    ['camera=(),', '末尾のカンマ'],
    ['camera=(), , microphone=()', '連続のカンマ'],
    ['camera=(self,"https://a.example.test")', 'Inner List の中のカンマ'],
    ["camera=('self')", '単引用符'],
    ["camera 'none'; microphone 'none'", '旧 Feature-Policy の書き方'],
    ['camera=("https://例.example.test")', 'ASCII でない文字'],
  ])('Dictionary %j は失敗する（%s）', (value) => {
    expect(parseSfDictionary(value)).toBeNull();
  });

  it.each([
    ['camera=123456789012345', '整数 15 桁'],
    ['camera=-123456789012345', '負の整数 15 桁'],
    ['camera=123456789012.123', '整数部 12 桁・小数部 3 桁'],
    ['camera=:aGVsbG8=:', '正しい base64'],
    ['camera=()', '空の Inner List'],
    ['camera=(self "https://a.example.test")', 'token と string の Inner List'],
    ['camera=*', 'token の *'],
    ['camera=*;report-to=main', 'Parameters つき'],
    ['camera=(),\tmicrophone=()', 'カンマの後の HTAB（OWS）'],
  ])('Dictionary %j は成功する（%s）', (value) => {
    expect(parseSfDictionary(value)).not.toBeNull();
  });
});

// ---------------------------------------------------------------------------
// 例外を外に出さない
// ---------------------------------------------------------------------------

describe('v1.8.3 T01: 例外を外に出さない（失敗は null）', () => {
  const parsers = [
    ['parseSfItem', parseSfItem],
    ['parseSfList', parseSfList],
    ['parseSfDictionary', parseSfDictionary],
  ] as const;

  const NASTY = [
    '(',
    ')',
    '"',
    '\\',
    ':',
    '%',
    '%"',
    '@',
    '?',
    '-',
    ';',
    '=',
    ',',
    '(((((',
    'a=(b c;d=(e))',
    '\u0000',
    '\uD800',
    '\u{1F600}',
    '('.repeat(10000),
    'a=' + '9'.repeat(5000),
    ':' + 'A'.repeat(20000) + ':',
    `a=${'(b '.repeat(2000)}`,
    Array.from({ length: 2000 }, (_, i) => `k${i}=${i}`).join(', '),
  ];

  for (const [name, fn] of parsers) {
    it.each(NASTY.map((s) => [s.length > 40 ? `${s.slice(0, 40)}…(${s.length} 文字)` : s, s]))(
      `${name}: %j で例外を出さない`,
      (_label, input) => {
        expect(() => fn(input)).not.toThrow();
      }
    );

    it(`${name}: 文字列でない入力は null（例外を出さない）`, () => {
      for (const v of [undefined, null, 1, {}, []]) {
        let r: unknown = 'not-called';
        expect(() => {
          r = fn(v as unknown as string);
        }).not.toThrow();
        expect(r).toBeNull();
      }
    });

    it(`${name}: 記号の多いランダムな入力でも例外を出さない（固定の種）`, () => {
      const alphabet = 'ab*Z09-.:;=,()"\\%?@ \t/\'!#$&+^_`|~';
      let seed = 12345;
      const next = (): number => {
        seed = (seed * 1103515245 + 12345) & 0x7fffffff;
        return seed;
      };
      for (let i = 0; i < 2000; i++) {
        const len = next() % 24;
        let s = '';
        for (let j = 0; j < len; j++) s += alphabet[next() % alphabet.length];
        expect(() => fn(s), JSON.stringify(s)).not.toThrow();
      }
    });
  }
});
