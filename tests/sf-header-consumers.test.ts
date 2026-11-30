/**
 * Web Technology & Security Inspector
 * v1.8.3 T01 F1: 共通パーサーを使う Permissions-Policy・Reporting-Endpoints の受け入れテスト
 * (tests/sf-header-consumers.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.3/design/T01.md
 *
 * - parsePermissionsPolicy（headers.ts）と parseReportingEndpoints（csp-extras.ts）は共通パーサー
 *   （src/shared/structured-fields.ts）を使う形に置き換える（H1）
 * - SEC-PERM-01〜03 の判定は、正しい値では今と同じ。変わるのは、今は通っている不正な値が SEC-PERM-03 になることだけ（§3.1）
 * - Reporting-Endpoints は、解析に失敗したら定義なし（§3.1。ブラウザは解析に失敗したヘッダーを無視する）
 * - T03 が「無視される項目」を判定するので、項目の種類（token か string か）を失わない（§3.1）
 */

import * as fs from 'node:fs';
import * as path from 'node:path';
import { describe, expect, it } from 'vitest';
import { checkCspExtras, evaluateCspExtraIssues, parseReportingEndpoints } from '../src/security/csp-extras';
import type { CspExtrasContext } from '../src/security/csp-extras';
import { parseCSPHeaderValues } from '../src/security/csp-parser';
import { checkHttpHeaders, parsePermissionsPolicy } from '../src/security/headers';
import type { CSPPolicy, SecurityCheckResult } from '../src/shared/types';

const REPO_ROOT = path.resolve(__dirname, '..');
const URL_HTTPS = 'https://sf.example.test/';

const BASE_HEADERS: Record<string, string[]> = {
  'strict-transport-security': ['max-age=31536000; includeSubDomains'],
  'content-security-policy': ["default-src 'self'; frame-ancestors 'none'"],
  'x-frame-options': ['DENY'],
  'x-content-type-options': ['nosniff'],
  'referrer-policy': ['strict-origin-when-cross-origin'],
  'cross-origin-opener-policy': ['same-origin'],
};

const runPP = (lines: string[] | undefined): SecurityCheckResult[] => {
  const headers: Record<string, string[]> = { ...BASE_HEADERS };
  if (lines) headers['permissions-policy'] = lines;
  return checkHttpHeaders(headers, URL_HTTPS, true);
};

const permIds = (checks: SecurityCheckResult[]): string[] =>
  checks
    // T03 で SEC-PERM-04・05 が増えても、このファイルは 01〜03 の判定だけを比べる
    .filter((c) => /^SEC-PERM-0[123]$/.test(c.checkId))
    .map((c) => c.checkId)
    .sort();

const byId = (checks: SecurityCheckResult[], id: string): SecurityCheckResult[] =>
  checks.filter((c) => c.checkId === id);

// ---------------------------------------------------------------------------
// 一本化（H1）
// ---------------------------------------------------------------------------

describe('v1.8.3 T01: RFC 9651 の解析を共通パーサーに一本化する（H1）', () => {
  it.each(['src/security/headers.ts', 'src/security/csp-extras.ts'])(
    '%s は src/shared/structured-fields から import する',
    (file) => {
      const source = fs.readFileSync(path.join(REPO_ROOT, file), 'utf8');
      expect(source).toMatch(/from\s+['"]\.\.\/shared\/structured-fields['"]/);
    }
  );
});

// ---------------------------------------------------------------------------
// parsePermissionsPolicy: 戻り値の形（Map<機能名, PermissionsPolicyAllowlist> | null）
// ---------------------------------------------------------------------------

describe('v1.8.3 T01: parsePermissionsPolicy の戻り値', () => {
  it('正しい値では Map を返し、all と items が今と同じ', () => {
    const p = parsePermissionsPolicy('camera=(self "https://a.example.test"), geolocation=*, microphone=(), usb=self, payment=(*)');
    expect(p).not.toBeNull();
    expect(p!.get('camera')!.all).toBe(false);
    expect(p!.get('camera')!.items).toEqual(['self', '"https://a.example.test"']);
    expect(p!.get('geolocation')!.all).toBe(true);
    expect(p!.get('geolocation')!.items).toEqual(['*']);
    expect(p!.get('microphone')!.all).toBe(false);
    expect(p!.get('microphone')!.items).toEqual([]);
    expect(p!.get('usb')!.all).toBe(false);
    expect(p!.get('usb')!.items).toEqual(['self']);
    expect(p!.get('payment')!.all).toBe(true);
  });

  it('項目の種類（token か string か）を失わない: member に共通パーサーの結果を持つ', () => {
    const p = parsePermissionsPolicy('camera=(self "https://a.example.test"), geolocation="https://a.example.test", usb=self');
    expect(p).not.toBeNull();

    const camera = p!.get('camera')!.member;
    expect(camera.kind).toBe('innerlist');
    if (camera.kind === 'innerlist') {
      expect(camera.items.map((i) => i.value.type)).toEqual(['token', 'string']);
    }

    const geo = p!.get('geolocation')!.member;
    expect(geo.kind).toBe('item');
    expect(geo.kind === 'item' && geo.value).toEqual({ type: 'string', value: 'https://a.example.test' });
    // 単独の string は * ではない
    expect(p!.get('geolocation')!.all).toBe(false);

    const usb = p!.get('usb')!.member;
    expect(usb.kind === 'item' && usb.value).toEqual({ type: 'token', value: 'self' });
  });

  it('"*" という string は token の * ではない（all にしない）', () => {
    const p = parsePermissionsPolicy('camera="*", microphone=("*")');
    expect(p).not.toBeNull();
    expect(p!.get('camera')!.all).toBe(false);
    expect(p!.get('microphone')!.all).toBe(false);
  });

  it('空の値（空白だけ）は空の Map', () => {
    expect(parsePermissionsPolicy('')!.size).toBe(0);
    expect(parsePermissionsPolicy('   ')!.size).toBe(0);
  });

  it('同じ機能が繰り返されたら後の値を使う（複数の候補）', () => {
    expect(parsePermissionsPolicy('camera=*, camera=()')!.get('camera')!.all).toBe(false);
    expect(parsePermissionsPolicy('camera=(), camera=*')!.get('camera')!.all).toBe(true);
  });

  it.each([
    'camera=1-2.3.',
    'camera=:!!!:',
    'camera=1234567890123456',
    'Camera=()',
    'camera=(),',
    'camera=(), , microphone=()',
    "camera=('self')",
    "camera 'none'; microphone 'none'",
  ])('不正な値 %j では null', (value) => {
    expect(parsePermissionsPolicy(value)).toBeNull();
  });

  it('例外を外に出さない', () => {
    for (const v of ['(', '"', 'a=(', 'a=:', 'a=%"%', '\u0000', '('.repeat(10000), undefined, null]) {
      expect(() => parsePermissionsPolicy(v as unknown as string)).not.toThrow();
    }
  });
});

// ---------------------------------------------------------------------------
// SEC-PERM-01〜03: 正しい値では今と同じ（陽性・陰性）
// ---------------------------------------------------------------------------

describe('v1.8.3 T01: SEC-PERM-01〜03 は正しい値では今と同じ', () => {
  it('ヘッダーが無いときは SEC-PERM-01 だけ', () => {
    expect(permIds(runPP(undefined))).toEqual(['SEC-PERM-01']);
  });

  it.each([
    'geolocation=(), camera=(), microphone=()',
    'camera=self',
    'camera=(self)',
    'camera=(self "https://cdn.example.test")',
    'fullscreen=*',
    'picture-in-picture=*, fullscreen=(*)',
  ])('正しい値 %j では SEC-PERM-01〜03 が出ない', (value) => {
    expect(permIds(runPP([value]))).toEqual([]);
  });

  it.each([
    ['camera=*', ['camera']],
    ['camera=(*)', ['camera']],
    ['camera=(self *)', ['camera']],
    ['microphone=*;report-to=main', ['microphone']],
    ['geolocation=*, payment=(*), usb=*', ['geolocation', 'payment', 'usb']],
  ])('強い権限を * で許可した %j では SEC-PERM-02 が 1 件だけ（warning / low）', (value, features) => {
    const checks = runPP([value as string]);
    expect(permIds(checks)).toEqual(['SEC-PERM-02']);
    const c = byId(checks, 'SEC-PERM-02')[0];
    expect(c.status).toBe('warning');
    expect(c.severity).toBe('low');
    expect(c.name).toBe('Permissions-Policy');
    for (const f of features as string[]) {
      expect(`${c.observed} ${c.description}`).toContain(f);
    }
  });

  it('複数行のヘッダーは ", " でつないで 1 つとして解析する（どちらかの行の * で SEC-PERM-02）', () => {
    expect(permIds(runPP(['camera=()', 'microphone=*']))).toEqual(['SEC-PERM-02']);
    expect(permIds(runPP(['camera=()', 'microphone=()']))).toEqual([]);
  });

  it('同じ機能が繰り返されたら後の値で判定する（複数の候補）', () => {
    expect(permIds(runPP(['camera=*, camera=()']))).toEqual([]);
    expect(permIds(runPP(['camera=(), camera=*']))).toEqual(['SEC-PERM-02']);
    expect(permIds(runPP(['camera=*', 'camera=()']))).toEqual([]);
  });

  it.each(["camera 'none'; microphone 'none'", 'camera *; microphone *', 'geolocation=(self', 'geolocation=(), , camera=()', 'geolocation=(),'])(
    '今も解析できない %j は SEC-PERM-03（info / info）',
    (value) => {
      const checks = runPP([value]);
      expect(permIds(checks)).toEqual(['SEC-PERM-03']);
      const c = byId(checks, 'SEC-PERM-03')[0];
      expect(c.status).toBe('info');
      expect(c.severity).toBe('info');
      expect(c.name).toBe('Permissions-Policy');
      expect(c.observed).toBe(value);
    }
  );
});

// ---------------------------------------------------------------------------
// 陰性（T01 の受け入れ）: 今は通っている不正な値が SEC-PERM-03 になる
// ---------------------------------------------------------------------------

describe('v1.8.3 T01: 不正な値は SEC-PERM-03 になる（RFC 9651 どおり）', () => {
  it.each([
    ['camera=1-2.3.', '不正な数値'],
    ['camera=:!!!:', 'base64 の文字でない byte sequence'],
    ['camera=1234567890123456', '整数 16 桁'],
    ['Camera=()', '大文字のキー'],
    ['camera=(),', '末尾のカンマ'],
  ])('%j（%s）は SEC-PERM-03 が 1 件だけ（info / info）で、SEC-PERM-02 は出ない', (value) => {
    const checks = runPP([value]);
    expect(permIds(checks)).toEqual(['SEC-PERM-03']);
    const c = byId(checks, 'SEC-PERM-03')[0];
    expect(c.status).toBe('info');
    expect(c.severity).toBe('info');
    expect(c.name).toBe('Permissions-Policy');
  });

  it('* の許可があっても、ヘッダーのどこかが不正なら SEC-PERM-02 を出さず SEC-PERM-03（ヘッダー全体が無視される）', () => {
    expect(permIds(runPP(['camera=*, Camera=()']))).toEqual(['SEC-PERM-03']);
    expect(permIds(runPP(['camera=*, microphone=1-2.3.']))).toEqual(['SEC-PERM-03']);
    expect(permIds(runPP(['camera=*, usb=:!!!:']))).toEqual(['SEC-PERM-03']);
  });

  it('複数行のうち 1 行だけが不正でも、つないだ全体が失敗して SEC-PERM-03', () => {
    expect(permIds(runPP(['camera=*', 'microphone=1234567890123456']))).toEqual(['SEC-PERM-03']);
    expect(permIds(runPP(['camera=()', 'Camera=()']))).toEqual(['SEC-PERM-03']);
  });

  it('整数 15 桁は正しい値なので SEC-PERM-03 を出さない（境界）', () => {
    expect(permIds(runPP(['camera=123456789012345']))).not.toContain('SEC-PERM-03');
  });
});

// ---------------------------------------------------------------------------
// Reporting-Endpoints（parseReportingEndpoints）
// ---------------------------------------------------------------------------

const H = (v: string): CSPPolicy[] => parseCSPHeaderValues(v, 'response-header', 'enforce');
const ctx = (reportingEndpoints?: string[]): CspExtrasContext => ({ mixedContentDetected: false, reportingEndpoints });
const CSP_WITH_REPORT_TO = "default-src 'self'; report-to csp-endpoint";
const RE_OK = 'csp-endpoint="https://reports.example.test/csp"';

const reportFires = (lines: string[] | undefined): boolean =>
  checkCspExtras(H(CSP_WITH_REPORT_TO), URL_HTTPS, ctx(lines)).some((c) => c.checkId === 'SEC-CSPX-REPORT-01');

const reportIssueFires = (lines: string[] | undefined): boolean => {
  const policies = H(CSP_WITH_REPORT_TO);
  return evaluateCspExtraIssues(policies[0], policies, ctx(lines)).some((i) => i.id === 'CSP-REPORT-TO-UNDEFINED-GROUP');
};

describe('v1.8.3 T01: parseReportingEndpoints は共通パーサーを使い、解析に失敗したら定義なし', () => {
  it('戻り値は今と同じ Set<string>（定義されたキー）', () => {
    const keys = parseReportingEndpoints([`main="https://reports.example.test/main", ${RE_OK}`]);
    expect(keys).toBeInstanceOf(Set);
    expect([...keys].sort()).toEqual(['csp-endpoint', 'main']);
  });

  it('複数行は 1 つのヘッダーとしてつないで解析する', () => {
    const keys = parseReportingEndpoints(['main="https://reports.example.test/main"', RE_OK]);
    expect([...keys].sort()).toEqual(['csp-endpoint', 'main']);
  });

  it('同じキーが繰り返されても 1 つ（複数の候補）', () => {
    const keys = parseReportingEndpoints([`${RE_OK}, csp-endpoint="https://reports.example.test/other"`]);
    expect([...keys]).toEqual(['csp-endpoint']);
  });

  it('前後の空白は今どおり許す', () => {
    expect(parseReportingEndpoints([` ${RE_OK} `]).has('csp-endpoint')).toBe(true);
  });

  it('ヘッダーが無い（undefined・空の配列）ときは空', () => {
    expect(parseReportingEndpoints(undefined).size).toBe(0);
    expect(parseReportingEndpoints([]).size).toBe(0);
  });

  it.each([
    [[`${RE_OK},`], '末尾のカンマ'],
    [['Csp-Endpoint="https://reports.example.test/csp"'], '大文字のキー'],
    [['csp-endpoint="https://reports.example.test/csp'], '閉じない引用符'],
    [[`${RE_OK} main="https://reports.example.test/main"`], 'カンマの無い 2 つ目の項目'],
    [['main="https://reports.example.test/main"', 'csp-endpoint=1-2.3.'], '複数行のうち 1 行が不正'],
    [[`${RE_OK}, , main="https://reports.example.test/main"`], '連続のカンマ'],
  ])('解析できない %j（%s）は定義なし（空の Set）', (lines) => {
    let keys: Set<string> | undefined;
    expect(() => {
      keys = parseReportingEndpoints(lines as string[]);
    }).not.toThrow();
    expect(keys!.size).toBe(0);
  });

  it('解析できない Reporting-Endpoints では、report-to のグループは未定義として SEC-CSPX-REPORT-01 と問題点の表の指摘が出る', () => {
    const bad = ['Csp-Endpoint="https://reports.example.test/csp"'];
    expect(reportFires(bad)).toBe(true);
    expect(reportIssueFires(bad)).toBe(true);
    const trailing = [`${RE_OK},`];
    expect(reportFires(trailing)).toBe(true);
    expect(reportIssueFires(trailing)).toBe(true);
  });

  it('陰性: 正しい Reporting-Endpoints がグループを定義していれば、今どおり出ない', () => {
    expect(reportFires([RE_OK])).toBe(false);
    expect(reportIssueFires([RE_OK])).toBe(false);
    expect(reportFires(['main="https://reports.example.test/main"', RE_OK])).toBe(false);
  });

  it('例外を外に出さない', () => {
    for (const v of [['('], ['"'], ['a=%"%'], ['\u0000'], ['('.repeat(10000)], [undefined as unknown as string]]) {
      expect(() => parseReportingEndpoints(v)).not.toThrow();
    }
  });
});
