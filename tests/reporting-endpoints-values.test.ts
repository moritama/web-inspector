/**
 * Web Technology & Security Inspector
 * Reporting-Endpoints の値を W3C Reporting の「process reporting endpoints」に合わせる受け入れテスト（H7・§4.1）
 * (tests/reporting-endpoints-values.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.4/design/T03.md
 *
 * - Dictionary の各項目で、値が string でなければ読み飛ばす
 * - string を絶対 URL として解釈できなければ読み飛ばす（相対 URL は基準が無いので入れない。安全側）
 * - パラメーターは無視する（キーには入れる）
 * - 構文が不正なら定義なし、複数行は `, ` で連結して 1 つの Dictionary（今と同じ）
 * - 入力の確認も try の中で行い、例外を外に出さない
 * - キーが減ると、report-to を参照する SEC-CSPX-REPORT-01 と問題点の表の指摘が出る側に倒れる
 */

import { describe, expect, it } from 'vitest';
import { parseCSPHeaderValues } from '../src/security/csp-parser';
import { checkCspExtras, evaluateCspExtraIssues, parseReportingEndpoints } from '../src/security/csp-extras';
import type { CSPPolicy, CspExtrasContext } from '../src/shared/types';

const URL_HTTPS = 'https://re.example.test/';
const EP = 'https://r.example.test/rep';

const keysOf = (lines: string[] | undefined): string[] => [...parseReportingEndpoints(lines)].sort();

// ---------------------------------------------------------------------------
// §4.1 の表
// ---------------------------------------------------------------------------

describe('H7: §4.1 の表 — Reporting-Endpoints のキー', () => {
  it.each([
    [[`a="${EP}"`], ['a'], '絶対 URL の string'],
    [[`a="${EP}", b=1`], ['a'], 'b は値が string でない（integer）'],
    [[`a="${EP}", c="not a url"`], ['a'], 'c は URL として解釈できない'],
    [[`d="${EP}";x=1`], ['d'], 'パラメーターは無視してキーに入れる'],
    [['e=?1'], [], '値が boolean'],
    [['a='], [], '構文が不正'],
  ])('%j → キー %j（%s）', (lines, expected) => {
    expect(keysOf(lines as string[])).toEqual(expected);
  });

  it('複数行は今と同じく `, ` で連結して 1 つの Dictionary として解析する（行ごとの string でない値も読み飛ばす）', () => {
    expect(keysOf([`a="${EP}"`, 'b=1'])).toEqual(['a']);
    expect(keysOf([`a="${EP}"`, `f="${EP}/f"`])).toEqual(['a', 'f']);
  });

  it('複数行のうち 1 行の構文が不正なら、今と同じく定義なし', () => {
    expect(keysOf([`a="${EP}"`, 'a='])).toEqual([]);
  });
});

describe('H7: string でない値はどの型でも読み飛ばす', () => {
  it.each([
    ['b=1', 'integer'],
    ['b=1.5', 'decimal'],
    ['b=?1', 'boolean（true）'],
    ['b=?0', 'boolean（false）'],
    ['b', 'boolean（値の省略は true）'],
    [`b=${EP}`, 'token（引用符の無い URL）'],
    ['b=:AAAA:', 'byte sequence'],
    [`b=("${EP}")`, 'Inner List'],
  ])('%j（%s）はキーに入らない', (member) => {
    expect(keysOf([`a="${EP}", ${member}`])).toEqual(['a']);
  });
});

describe('H7: string は絶対 URL として解釈できるものだけ', () => {
  it.each([
    ['c="not a url"', '空白を含みスキームが無い'],
    ['c=""', '空の文字列'],
    ['c="/rep"', '相対 URL（基準が無いので入れない。設計メモ「仕様の解釈」）'],
    ['c="r.example.test/rep"', 'スキームが無い'],
  ])('%j（%s）はキーに入らない', (member) => {
    expect(keysOf([`a="${EP}", ${member}`])).toEqual(['a']);
  });

  it.each([
    [`g="${EP}"`, 'https'],
    ['g="https://r.example.test:8443/rep?x=1"', 'ポートとクエリ付き'],
  ])('陰性: %j（%s）はキーに入る', (member) => {
    expect(keysOf([member])).toEqual(['g']);
  });
});

describe('H7: 候補が複数', () => {
  it('有効な項目が複数あればすべて入り、無効な項目だけが抜ける', () => {
    const keys = keysOf([`a="${EP}", b=1, c="not a url", d="${EP}";x=1, e=?1, f="${EP}/f"`]);
    expect(keys).toEqual(['a', 'd', 'f']);
  });

  it('同じキーが繰り返されたら後の値で判定する（RFC 9651 の Dictionary）', () => {
    expect(keysOf([`a="${EP}", a=1`])).toEqual([]);
    expect(keysOf([`a=1, a="${EP}"`])).toEqual(['a']);
    expect(keysOf([`a="${EP}"`, 'a="not a url"'])).toEqual([]);
  });

  it('すべての項目が無効なら空（定義なし）', () => {
    expect(keysOf(['b=1, c="not a url", e=?1'])).toEqual([]);
  });
});

// ---------------------------------------------------------------------------
// 例外を外に出さない（入力の確認のループを try の中に）
// ---------------------------------------------------------------------------

describe('H7: 入力の確認も含め、例外を外に出さない', () => {
  it('要素を読むと例外を投げる配列でも、例外を出さず定義なし', () => {
    const lines: string[] = [];
    Object.defineProperty(lines, 0, {
      get() {
        throw new Error('要素の読み取りで失敗');
      },
      enumerable: true,
      configurable: true,
    });
    let keys: Set<string> | undefined;
    expect(() => {
      keys = parseReportingEndpoints(lines);
    }).not.toThrow();
    expect(keys).toBeInstanceOf(Set);
    expect(keys!.size).toBe(0);
  });

  it('string でない行が混ざると、今と同じく定義なし（例外を出さない）', () => {
    let keys: Set<string> | undefined;
    expect(() => {
      keys = parseReportingEndpoints([`a="${EP}"`, 42 as unknown as string]);
    }).not.toThrow();
    expect(keys!.size).toBe(0);
  });

  it('戻り値は今と同じ Set<string>', () => {
    expect(parseReportingEndpoints([`a="${EP}"`])).toBeInstanceOf(Set);
  });
});

// ---------------------------------------------------------------------------
// Reporting-Endpoints を参照するチェック（SEC-CSPX-REPORT-01・CSP-REPORT-TO-UNDEFINED-GROUP）
// ---------------------------------------------------------------------------

const H = (v: string): CSPPolicy[] => parseCSPHeaderValues(v, 'response-header', 'enforce');
const ctx = (reportingEndpoints?: string[]): CspExtrasContext => ({ mixedContentDetected: false, reportingEndpoints });
const CSP_WITH_REPORT_TO = "default-src 'self'; report-to csp-endpoint";

const reportFires = (lines: string[] | undefined): boolean =>
  checkCspExtras(H(CSP_WITH_REPORT_TO), URL_HTTPS, ctx(lines)).some((c) => c.checkId === 'SEC-CSPX-REPORT-01');

const reportIssueFires = (lines: string[] | undefined): boolean => {
  const policies = H(CSP_WITH_REPORT_TO);
  return evaluateCspExtraIssues(policies[0], policies, ctx(lines)).some((i) => i.id === 'CSP-REPORT-TO-UNDEFINED-GROUP');
};

describe('H7: report-to のグループの値が無効なら「未定義」として扱う（チェックの結果が変わる場合）', () => {
  it.each([
    [['csp-endpoint=1'], '値が integer'],
    [['csp-endpoint=?1'], '値が boolean'],
    [['csp-endpoint="not a url"'], 'URL として解釈できない'],
    [['csp-endpoint="/csp"'], '相対 URL'],
    [[`main="${EP}", csp-endpoint=1`], '別のグループは有効だが、report-to のグループは無効'],
  ])('陽性: %j（%s）では SEC-CSPX-REPORT-01 と問題点の表の指摘が両方出る', (lines) => {
    expect(reportFires(lines as string[])).toBe(true);
    expect(reportIssueFires(lines as string[])).toBe(true);
  });

  it.each([
    [[`csp-endpoint="${EP}"`], '絶対 URL'],
    [[`csp-endpoint="${EP}";x=1`], 'パラメーター付き'],
    [[`csp-endpoint="${EP}", bad=1`], '別の項目が無効でも、report-to のグループは有効'],
    [[`bad=1`, `csp-endpoint="${EP}"`], '複数行で、別の行の項目が無効'],
  ])('陰性: %j（%s）では SEC-CSPX-REPORT-01 も問題点の表の指摘も出ない', (lines) => {
    expect(reportFires(lines as string[])).toBe(false);
    expect(reportIssueFires(lines as string[])).toBe(false);
  });
});
