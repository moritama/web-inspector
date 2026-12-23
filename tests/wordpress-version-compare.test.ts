/**
 * Web Technology & Security Inspector
 * WordPress のプラグインの版の比較（タスク T03。指示書 H9・§5.1）
 * (tests/wordpress-version-compare.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.6/design/T03.md
 *
 * - src/detection/wordpress-version.ts の compareWordPressVersions(a, b)（名前と形は固定）が、
 *   PHP の version_compare の規則（「外部の事実」の表）に合わせて、負・0・正の数を返す
 * - 違えるところ: 末尾の .0 は同じ版とみなす（1.2 = 1.2.0）。比べる前に .0 を切り落とさない（1.0-dev < 1.0）
 * - 先頭の v・v. と前後の空白を除き、小文字にそろえ、かっこの中を除いてから比べる
 * - 実データの範囲にある変わった版で例外を投げない
 *
 * ここに書いた版はすべて合成の技術の版で、この拡張機能の版とは関係ない。
 */
import { describe, expect, it } from 'vitest';
import { compareWordPressVersions } from '../src/detection/wordpress-version';

const sign = (n: number): number => (n < 0 ? -1 : n > 0 ? 1 : 0);
const cmp = (a: string, b: string): number => sign(compareWordPressVersions(a, b));

/** a < b を両方向で確かめる */
function expectLess(a: string, b: string): void {
  expect(cmp(a, b), `${a} < ${b}`).toBe(-1);
  expect(cmp(b, a), `${b} > ${a}`).toBe(1);
}

/** a = b を両方向で確かめる */
function expectSame(a: string, b: string): void {
  expect(cmp(a, b), `${a} = ${b}`).toBe(0);
  expect(cmp(b, a), `${b} = ${a}`).toBe(0);
}

describe('§5.1 の順序（PHP の version_compare の特別な語）', () => {
  // 指示書 §6 T03 の受け入れ条件の列
  const CHAIN = ['1.0-dev', '1.0alpha', '1.0b1', '1.0RC1', '1.0', '1.0pl1'];

  it('1.0-dev < 1.0alpha < 1.0b1 < 1.0RC1 < 1.0 < 1.0pl1（すべての組で、両方向）', () => {
    for (let i = 0; i < CHAIN.length; i++) {
      for (let j = i + 1; j < CHAIN.length; j++) {
        expectLess(CHAIN[i], CHAIN[j]);
      }
    }
  });

  it('戻り値は有限の数で、同じ版どうしは 0', () => {
    for (const v of CHAIN) {
      const r = compareWordPressVersions(v, v);
      expect(typeof r).toBe('number');
      expect(Number.isFinite(r)).toBe(true);
      expect(sign(r), v).toBe(0);
    }
  });

  it('alpha = a、beta = b、RC = rc、pl = p', () => {
    expectSame('1.0alpha', '1.0a');
    expectSame('1.0alpha1', '1.0a1');
    expectSame('1.0beta2', '1.0b2');
    expectSame('1.0RC1', '1.0rc1');
    expectSame('1.0pl1', '1.0p1');
  });

  it('それ以外の文字列 < dev', () => {
    expectLess('1.0-foo', '1.0-dev');
    expectLess('1.0zz', '1.0-dev');
  });

  it('数字と特別な語が同じ位置にあるとき、数字は # として比べる（RC < 数字 < pl）', () => {
    expectLess('1.0RC1', '1.0.1');
    expectLess('1.0.1', '1.0pl1');
  });

  it('同じ特別な語の後の数字は、数として比べる', () => {
    expectLess('1.0b1', '1.0b2');
    expectLess('1.0RC2', '1.0RC10');
  });
});

describe('§5.1 の区切りと数の比べ方', () => {
  it('-・_・+ は . とみなす', () => {
    expectSame('1.0-1', '1.0.1');
    expectSame('1.0_1', '1.0.1');
    expectSame('1.0+1', '1.0.1');
  });

  it('数字と文字の境目で区切る（4.3.2RC1 = 4.3.2.RC.1）', () => {
    expectSame('4.3.2RC1', '4.3.2.RC.1');
    expectSame('5.8.7b', '5.8.7.b');
  });

  it('各部分は数として比べる（文字列の順ではない）', () => {
    expectLess('1.9', '1.10');
    expectLess('2.9.9', '10.0');
    expectLess('1.2.3', '1.2.12');
  });

  it('桁の多い数でも、精度を失わずに比べる', () => {
    expectLess('1.12345678901234567889', '1.12345678901234567890');
  });

  it('桁の多い版どうしも比べる（1.2.3.4.5）', () => {
    expectLess('1.2.3.4', '1.2.3.4.5');
    expectLess('1.2.3.4.5', '1.2.3.5');
  });
});

describe('§5.1 の違えるところ（末尾の .0）', () => {
  it('末尾の .0 は同じ版とみなす（1.2 = 1.2.0、2 = 2.0.0）', () => {
    expectSame('1.2', '1.2.0');
    expectSame('2', '2.0.0');
    expectSame('1.0', '1.0.0.0');
  });

  it('比べる前に .0 を切り落とさない（1.0-dev < 1.0、1.0.0-dev < 1.0）', () => {
    expectLess('1.0-dev', '1.0');
    expectLess('1.0.0-dev', '1.0');
    expectLess('1.0-dev', '1.0.0');
  });

  it('足りない部分の相手が文字列なら # と比べる（1.0.0-beta1 < 1.0、1.0 < 1.0.0pl1）', () => {
    expectLess('1.0.0-beta1', '1.0');
    expectLess('1.0.0-RC1', '1.0');
    expectLess('1.0', '1.0.0pl1');
  });

  it('足りない部分の相手が 0 でない数字なら、長いほうが新しい（陰性: .0 以外は同じにしない）', () => {
    expectLess('1.0', '1.0.1');
    expectLess('1.2', '1.2.0.1');
    expectLess('2', '2.0.0.3');
  });
});

describe('§5.1 の前処理（v・空白・大文字・かっこ）', () => {
  it('先頭の v・v. を除く', () => {
    expectSame('v1.2', '1.2');
    expectSame('v.1.1', '1.1');
    expectSame('V1.2', '1.2');
  });

  it('前後の空白を除く', () => {
    expectSame(' 1.2 ', '1.2');
    expectSame('\t2.0.1\n', '2.0.1');
  });

  it('小文字にそろえてから比べる', () => {
    expectSame('1.0Beta', '1.0beta');
    expectSame('1.0ALPHA2', '1.0alpha2');
    expectLess('1.0BETA', '1.0rc');
  });

  it('かっこの中は除いてから比べる', () => {
    expectSame('3.0 (Beta r7)', '3.0');
    expectSame('47.0(20-11-2023)', '47.0');
  });
});

describe('§5.1 実データの範囲にある変わった版（例外を投げない）', () => {
  // 指示書 §5.1 の列（実データの範囲にある書き方）
  const ODD = [
    '5.8.7b',
    '2.0b1',
    '1.2.3.4.5',
    'v.1.1',
    '.51.1',
    '3.1.37.11.L',
    '1.6.2.',
    '5 alpha 2',
    '3.0 (Beta r7)',
    '47.0(20-11-2023)',
  ];
  const OTHERS = ['1.0', '0', '2.0.0', '1.0-dev', '10.4.1', '', '*', 'abc'];

  it('どの組でも例外を投げず、有限の数を返す。逆にすると符号が逆になる', () => {
    const all = [...ODD, ...OTHERS];
    for (const a of all) {
      for (const b of all) {
        let r1 = NaN;
        let r2 = NaN;
        expect(() => {
          r1 = compareWordPressVersions(a, b);
          r2 = compareWordPressVersions(b, a);
        }, `${JSON.stringify(a)} と ${JSON.stringify(b)}`).not.toThrow();
        expect(Number.isFinite(r1), `${a} と ${b}`).toBe(true);
        // 符号が逆（どちらも 0 を含む）。-0 と +0 を区別しないよう、和で比べる
        expect(sign(r1) + sign(r2), `${a} と ${b} の符号が逆の比較と合うこと`).toBe(0);
      }
    }
  });

  it('同じ値どうしは 0', () => {
    for (const v of ODD) expect(cmp(v, v), v).toBe(0);
  });

  it('変わった版も、意味のある順に並ぶ', () => {
    expectSame('1.6.2.', '1.6.2');
    expectLess('2.0b1', '2.0');
    expectLess('5 alpha 2', '5');
    expectSame('5 alpha 2', '5alpha2');
    expectLess('5.8.7b', '5.8.7');
    expectLess('5.8.6', '5.8.7b');
    expectLess('3.1.37.11.L', '3.1.37.11');
    expectLess('3.1.37.10', '3.1.37.11.L');
  });
});
