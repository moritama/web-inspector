/**
 * Web Technology & Security Inspector
 * T05（H13）: 国内 CMS のセッション Cookie の用途の分類
 *
 * - `eccube`（EC-CUBE の既定のセッション名）と `BASERCMS`（baserCMS のセッション名）は、大文字・小文字を問わず
 *   authentication（認証・セッション）になり、HttpOnly が無いときの指摘（SEC-COOKIE-HTTPONLY）の対象になる
 * - 名前の完全一致だけ。`eccube_test`・`my_eccube` などは今までどおり（陰性）
 * - `THEBASE_V1` は、セッションの Cookie だと一次資料で確かめられなかったので general のまま（設計メモ T05 の「外部の事実」）
 *
 * Cookie の名前は合成。値は使わない（値は根拠に残さない）。
 */
import { describe, expect, it } from 'vitest';
import { checkCookies, classifyCookieAdvanced, evaluateCookie, formatCookieCategory } from '../src/security/cookies';

const PAGE_URL = 'https://shop.example.test/';
const ORIGIN = 'https://shop.example.test';

/** HttpOnly の有無だけを変えた合成の Cookie（Secure あり・host-only） */
const cookie = (name: string, httpOnly: boolean) => ({
  name,
  domain: 'shop.example.test',
  path: '/',
  secure: true,
  httpOnly,
  sameSite: 'lax',
  session: true,
  hostOnly: true,
});

const SESSION_NAMES = ['eccube', 'ECCUBE', 'EcCube', 'BASERCMS', 'basercms', 'BaserCMS'];
const UNCHANGED_NAMES = ['eccube_test', 'my_eccube', 'eccube2', 'basercms_test', 'my_basercms'];

describe('T05 H13: eccube・BASERCMS は認証・セッションに分類される（陽性）', () => {
  it.each(SESSION_NAMES)('%s は authentication で、あいまいではない', (name) => {
    const c = classifyCookieAdvanced(name);
    expect(c.category).toBe('authentication');
    expect(c.ambiguous).toBe(false);
  });

  it('画面の用途の表示は「認証・セッション」になる（目視確認の前提）', () => {
    expect(formatCookieCategory(classifyCookieAdvanced('eccube').category)).toBe('認証・セッション');
  });

  it.each(SESSION_NAMES)('%s に HttpOnly が無いと、認証の Cookie として HttpOnly の欠落が指摘される（evaluateCookie）', (name) => {
    const issue = evaluateCookie(cookie(name, false), true, ORIGIN);
    expect(issue).not.toBeNull();
    expect(issue!.category).toBe('authentication');
    expect(issue!.missingAttributes).toContain('HttpOnly');
  });

  it('eccube に HttpOnly が無いと、SEC-COOKIE-HTTPONLY が出て observed に名前がある（checkCookies）', () => {
    const { checks, inspectedCookies } = checkCookies([cookie('eccube', false)], PAGE_URL, true);
    const httpOnly = checks.find((c) => c.checkId === 'SEC-COOKIE-HTTPONLY');
    expect(httpOnly, 'SEC-COOKIE-HTTPONLY がありません').toBeDefined();
    expect(httpOnly!.observed).toContain('eccube');
    expect(inspectedCookies[0].category).toBe('authentication');
  });

  it('候補が複数: eccube と BASERCMS の両方に HttpOnly が無いと、指摘は 1 件で両方の名前が出る', () => {
    const { checks } = checkCookies([cookie('eccube', false), cookie('BASERCMS', false)], PAGE_URL, true);
    const httpOnly = checks.filter((c) => c.checkId === 'SEC-COOKIE-HTTPONLY');
    expect(httpOnly).toHaveLength(1);
    expect(httpOnly[0].observed).toContain('eccube');
    expect(httpOnly[0].observed).toContain('BASERCMS');
    expect(httpOnly[0].observed).toMatch(/2\s*件/);
  });

  it('陰性: HttpOnly があれば（Secure もあれば）指摘されない', () => {
    expect(evaluateCookie(cookie('eccube', true), true, ORIGIN)).toBeNull();
    expect(evaluateCookie(cookie('BASERCMS', true), true, ORIGIN)).toBeNull();
    const { checks } = checkCookies([cookie('eccube', true), cookie('BASERCMS', true)], PAGE_URL, true);
    expect(checks.some((c) => c.checkId === 'SEC-COOKIE-HTTPONLY')).toBe(false);
  });
});

describe('T05 H13: 名前が完全一致しないものは変わらない（陰性）', () => {
  it.each(UNCHANGED_NAMES)('%s は authentication にならない（general のまま）', (name) => {
    const c = classifyCookieAdvanced(name);
    expect(c.category).toBe('general');
    expect(c.matchedRules.some((r) => r.startsWith('known-dict:') || r.startsWith('known-prefix:'))).toBe(false);
  });

  it('eccube_test・my_eccube に HttpOnly が無くても、認証の Cookie の指摘（SEC-COOKIE-HTTPONLY）は出ない', () => {
    const { checks } = checkCookies([cookie('eccube_test', false), cookie('my_eccube', false)], PAGE_URL, true);
    expect(checks.some((c) => c.checkId === 'SEC-COOKIE-HTTPONLY')).toBe(false);
  });

  it('混在: eccube と eccube_test が並んでも、SEC-COOKIE-HTTPONLY には eccube だけが入る', () => {
    const { checks } = checkCookies([cookie('eccube_test', false), cookie('eccube', false)], PAGE_URL, true);
    const httpOnly = checks.find((c) => c.checkId === 'SEC-COOKIE-HTTPONLY');
    expect(httpOnly).toBeDefined();
    expect(httpOnly!.observed).not.toContain('eccube_test');
    expect(httpOnly!.observed).toMatch(/1\s*件/);
  });
});

describe('T05 H13: THEBASE_V1 は一次資料で確かめられなかったので general のまま', () => {
  it.each(['THEBASE_V1', 'thebase_v1'])('%s は general', (name) => {
    expect(classifyCookieAdvanced(name).category).toBe('general');
  });
});

describe('T05: 既存の分類は変わらない（回帰）', () => {
  it.each([
    ['PHPSESSID', 'authentication'],
    ['JSESSIONID', 'authentication'],
    ['_ga', 'analytics'],
    ['XSRF-TOKEN', 'csrf'],
    ['OptanonConsent', 'consent'],
    ['_fbp', 'advertising'],
    ['theme', 'preferences'],
  ])('%s は %s', (name, category) => {
    expect(classifyCookieAdvanced(name).category).toBe(category);
  });
});
