/**
 * Web Technology & Security Inspector
 * WordPress の認証の Cookie を authentication にする（指示書 H11・§6 T05）の受け入れテスト
 * (tests/wordpress-auth-cookie.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.7/design/T05.md（「外部の事実」に WordPress 本体の wp-includes/default-constants.php の規則）
 *
 * WordPress 本体の規則（wp_cookie_constants）:
 *   COOKIEHASH = md5(siteurl)（PHP の md5 は 32 桁の小文字の 16 進数）
 *   AUTH_COOKIE = 'wordpress_' . COOKIEHASH
 *   SECURE_AUTH_COOKIE = 'wordpress_sec_' . COOKIEHASH
 *   LOGGED_IN_COOKIE = 'wordpress_logged_in_' . COOKIEHASH
 *   TEST_COOKIE = 'wordpress_test_cookie'（認証ではない）
 *
 * - 陽性: wordpress_logged_in_<32 桁の 16 進数>・wordpress_sec_<同>・wordpress_<同> が authentication
 * - 陰性: wordpress_test_cookie・wordpress_foo・wp-settings-1（と wp-settings-time-1）は変わらない（general のまま）。
 *   32 桁の 16 進数でないもの（31 桁・33 桁・16 進数でない文字・前後に余分な文字）は authentication にしない
 * - 候補が複数: 3 つの認証の Cookie と認証でない WordPress の Cookie を一度に診断しても、それぞれ正しく分類される
 * - ほかの既知の Cookie の分類は変わらない
 */

import { describe, expect, it } from 'vitest';
import { checkCookies, classifyCookie, classifyCookieAdvanced, evaluateCookie } from '../src/security/cookies';
import type { InspectedCookieInfo } from '../src/shared/types';

/** 32 桁の 16 進数（md5 の形。合成の値） */
const HASH = '0123456789abcdef0123456789abcdef';
const HASH2 = 'fedcba9876543210fedcba9876543210';

const AUTH_NAMES = [`wordpress_logged_in_${HASH}`, `wordpress_sec_${HASH}`, `wordpress_${HASH}`];

function cookie(name: string, extra: Partial<InspectedCookieInfo> = {}): InspectedCookieInfo {
  return {
    name,
    domain: 'wp.example.test',
    path: '/',
    hostOnly: true,
    secure: true,
    httpOnly: true,
    sameSite: 'lax',
    session: true,
    ...extra,
  } as InspectedCookieInfo;
}

describe('T05 H11: WordPress の認証の Cookie は authentication（陽性）', () => {
  it.each(AUTH_NAMES)('%s → authentication', (name) => {
    expect(classifyCookie(name)).toBe('authentication');
    expect(classifyCookieAdvanced(name).category).toBe('authentication');
  });

  it.each([`wordpress_logged_in_${HASH2}`, `wordpress_sec_${HASH2}`, `wordpress_${HASH2}`])(
    '別のハッシュでも authentication（%s）',
    (name) => {
      expect(classifyCookie(name)).toBe('authentication');
    }
  );

  it('名前の大文字・小文字は問わない（今の分類と同じく小文字にしてから比べる）', () => {
    expect(classifyCookie(`WORDPRESS_LOGGED_IN_${HASH.toUpperCase()}`)).toBe('authentication');
  });

  it.each(AUTH_NAMES)('%s に HttpOnly が無いと、認証の Cookie として指摘される', (name) => {
    const issue = evaluateCookie(cookie(name, { httpOnly: false }), true, 'https://wp.example.test');
    expect(issue).not.toBeNull();
    expect(issue!.category).toBe('authentication');
    expect(issue!.missingAttributes).toContain('HttpOnly');
  });

  it.each(AUTH_NAMES)('%s に Secure と HttpOnly があれば、指摘は出ない', (name) => {
    expect(evaluateCookie(cookie(name), true, 'https://wp.example.test')).toBeNull();
  });
});

describe('T05 H11: 認証でない WordPress の Cookie と、規則に合わない名前は変わらない（陰性）', () => {
  it.each(['wordpress_test_cookie', 'wordpress_foo', 'wp-settings-1', 'wp-settings-time-1'])(
    '%s は authentication にならず、general のまま',
    (name) => {
      expect(classifyCookie(name)).not.toBe('authentication');
      expect(classifyCookie(name)).toBe('general');
    }
  );

  const nearMisses = [
    `wordpress_logged_in_${HASH.slice(0, 31)}`, // 31 桁
    `wordpress_logged_in_${HASH}0`, // 33 桁
    `wordpress_sec_${HASH.slice(0, 31)}g`, // 16 進数でない文字
    `wordpress_${HASH.slice(0, 31)}z`, // 16 進数でない文字
    `wordpress_logged_in_${HASH}_x`, // 後ろに余分な文字
    `xwordpress_logged_in_${HASH}`, // 前に余分な文字
    `my_wordpress_${HASH}`, // 前に余分な文字
    'wordpress_logged_in_', // ハッシュなし
    'wordpress_sec_', // ハッシュなし
    'wordpress_', // ハッシュなし（接頭辞だけ）
    `wordpress_foo_${HASH}`, // 認証の 3 種類以外の接頭辞＋32 桁
    `wordpress_other_${HASH}`, // 認証の 3 種類以外の接頭辞＋32 桁
    `wordpress_test_cookie_${HASH}`, // 認証の 3 種類以外の接頭辞＋32 桁
  ];

  it.each(nearMisses)('%s は authentication にしない', (name) => {
    expect(classifyCookie(name)).not.toBe('authentication');
  });

  it('ほかの既知の Cookie の分類は変わらない', () => {
    expect(classifyCookie('PHPSESSID')).toBe('authentication');
    expect(classifyCookie('_ga')).toBe('analytics');
    expect(classifyCookie('XSRF-TOKEN')).toBe('csrf');
    expect(classifyCookie('mw-wp-form-token')).toBe('csrf');
    expect(classifyCookie('OptanonConsent')).toBe('consent');
    expect(classifyCookie('theme')).toBe('preferences');
  });
});

describe('T05 H11: 候補が複数のとき（checkCookies に WordPress の Cookie をまとめて渡す）', () => {
  it('3 つの認証の Cookie は authentication、wordpress_test_cookie と wp-settings-1 は general', () => {
    const cookies = [
      ...AUTH_NAMES.map((n) => cookie(n)),
      cookie('wordpress_test_cookie', { httpOnly: false }),
      cookie('wp-settings-1', { httpOnly: false }),
      cookie('wp-settings-time-1', { httpOnly: false }),
    ];
    const { inspectedCookies } = checkCookies(cookies, 'https://wp.example.test/', true);
    const byName = new Map(inspectedCookies.map((c) => [c.name, c.category]));
    for (const n of AUTH_NAMES) expect(byName.get(n), n).toBe('authentication');
    expect(byName.get('wordpress_test_cookie')).toBe('general');
    expect(byName.get('wp-settings-1')).toBe('general');
    expect(byName.get('wp-settings-time-1')).toBe('general');
  });

  it('同じ種類の認証の Cookie が 2 つ（別のハッシュ）でも、どちらも authentication', () => {
    const { inspectedCookies } = checkCookies(
      [cookie(`wordpress_logged_in_${HASH}`), cookie(`wordpress_logged_in_${HASH2}`)],
      'https://wp.example.test/',
      true
    );
    expect(inspectedCookies).toHaveLength(2);
    for (const c of inspectedCookies) expect(c.category, c.name).toBe('authentication');
  });

  it('Cookie の値は結果に残さない（今までどおり）', () => {
    const marker = 'T05-wp-cookie-value-marker';
    const { checks, inspectedCookies } = checkCookies(
      [{ ...cookie(`wordpress_logged_in_${HASH}`, { httpOnly: false }), value: marker } as InspectedCookieInfo],
      'https://wp.example.test/',
      true
    );
    expect(JSON.stringify({ checks, inspectedCookies })).not.toContain(marker);
  });
});
