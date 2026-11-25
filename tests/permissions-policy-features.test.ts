/**
 * Web Technology & Security Inspector
 * v1.8.3 T03 F1: Permissions-Policy の機能名の一覧の受け入れテスト (tests/permissions-policy-features.test.ts)
 *
 * 設計メモ: docs/dev/v1.8.3/design/T03.md
 *
 * - 機能名の一覧は src に静的に持つ（区分・出典 URL・確認日つき）（H6）
 * - 中身は指示書 §3.3 の表（W3C webappsec-permissions-policy の features.md）と一致する
 * - 確認日の値はテストに書かない（書式だけを確かめる）
 */

import { describe, expect, it } from 'vitest';
import {
  getPermissionsPolicyFeatureCategory,
  PERMISSIONS_POLICY_FEATURES,
  PERMISSIONS_POLICY_FEATURES_CHECKED_AT,
  PERMISSIONS_POLICY_FEATURES_SOURCE_URL,
} from '../src/shared/permissions-policy-features';

/** 指示書 §3.3 の表（機能名は features.md の各節の表の 1 列目） */
const SPEC_TABLE: Record<'standardized' | 'proposed' | 'experimental' | 'retired', string[]> = {
  standardized: [
    'accelerometer', 'ambient-light-sensor', 'attribution-reporting', 'autoplay', 'battery', 'bluetooth', 'camera',
    'ch-ua', 'ch-ua-arch', 'ch-ua-bitness', 'ch-ua-full-version', 'ch-ua-full-version-list', 'ch-ua-high-entropy-values',
    'ch-ua-mobile', 'ch-ua-model', 'ch-ua-platform', 'ch-ua-platform-version', 'ch-ua-wow64', 'compute-pressure',
    'cross-origin-isolated', 'direct-sockets', 'display-capture', 'encrypted-media', 'execution-while-not-rendered',
    'execution-while-out-of-viewport', 'fullscreen', 'geolocation', 'gyroscope', 'hid', 'identity-credentials-get',
    'idle-detection', 'keyboard-map', 'magnetometer', 'mediasession', 'microphone', 'midi', 'navigation-override',
    'otp-credentials', 'payment', 'picture-in-picture', 'publickey-credentials-get',
    'publickey-credentials-remote-client-data-json', 'screen-wake-lock', 'serial', 'sync-xhr', 'storage-access',
    'tools', 'usb', 'web-share', 'window-management', 'xr-spatial-tracking',
  ],
  proposed: [
    'autofill', 'clipboard-read', 'clipboard-write', 'deferred-fetch', 'gamepad', 'language-detector', 'language-model',
    'manual-text', 'rewriter', 'speaker-selection', 'summarizer', 'translator', 'haptics', 'writer',
  ],
  experimental: [
    'all-screens-capture', 'browsing-topics', 'captured-surface-control', 'conversion-measurement',
    'digital-credentials-create', 'digital-credentials-get', 'focus-without-user-activation', 'join-ad-interest-group',
    'local-fonts', 'monetization', 'run-ad-auction', 'smart-card', 'sync-script', 'trust-token-redemption', 'unload',
    'vertical-scroll',
  ],
  retired: ['document-domain', 'window-placement'],
};

const CATEGORIES = ['standardized', 'proposed', 'experimental', 'retired'] as const;

describe('v1.8.3 T03: 機能名の一覧が §3.3 と一致する（H6）', () => {
  it('区分は standardized・proposed・experimental・retired の 4 つ', () => {
    expect(Object.keys(PERMISSIONS_POLICY_FEATURES).sort()).toEqual([...CATEGORIES].sort());
  });

  it.each(CATEGORIES.map((c) => [c]))('%s の機能名が §3.3 の表と同じ（順番は問わない・重複なし）', (category) => {
    const names = [...PERMISSIONS_POLICY_FEATURES[category]];
    expect(new Set(names).size, '重複があります').toBe(names.length);
    expect(names.sort()).toEqual([...SPEC_TABLE[category]].sort());
  });

  it('1 つの機能名は 1 つの区分にだけ属する', () => {
    const seen = new Map<string, string>();
    for (const c of CATEGORIES) {
      for (const name of PERMISSIONS_POLICY_FEATURES[c]) {
        expect(seen.has(name), `${name} が ${seen.get(name)} と ${c} の両方にあります`).toBe(false);
        seen.set(name, c);
      }
    }
  });

  it('機能名は小文字・数字・ハイフンだけ（Dictionary のキーとして書ける形。注の印や空白が混ざっていない）', () => {
    for (const c of CATEGORIES) {
      for (const name of PERMISSIONS_POLICY_FEATURES[c]) {
        expect(name, `${c}: ${JSON.stringify(name)}`).toMatch(/^[a-z][a-z0-9-]*$/);
      }
    }
  });
});

describe('v1.8.3 T03: 一覧に出典 URL と確認日がある（H6・C27）', () => {
  it('出典 URL は W3C webappsec-permissions-policy の features.md', () => {
    expect(PERMISSIONS_POLICY_FEATURES_SOURCE_URL).toBe(
      'https://github.com/w3c/webappsec-permissions-policy/blob/main/features.md'
    );
  });

  it('確認日は YYYY-MM-DD の実在する日付', () => {
    expect(PERMISSIONS_POLICY_FEATURES_CHECKED_AT).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    const d = new Date(`${PERMISSIONS_POLICY_FEATURES_CHECKED_AT}T00:00:00Z`);
    expect(Number.isNaN(d.getTime())).toBe(false);
    expect(d.toISOString().slice(0, 10)).toBe(PERMISSIONS_POLICY_FEATURES_CHECKED_AT);
  });
});

describe('v1.8.3 T03: getPermissionsPolicyFeatureCategory', () => {
  it.each(CATEGORIES.flatMap((c) => SPEC_TABLE[c].map((name) => [name, c])))('%s → %s', (name, category) => {
    expect(getPermissionsPolicyFeatureCategory(name)).toBe(category);
  });

  it.each(['interest-cohort', 'camera2', 'not-a-feature', ''])('一覧に無い %j → null', (name) => {
    expect(getPermissionsPolicyFeatureCategory(name)).toBeNull();
  });

  it('大文字は一覧と照合しない（Dictionary のキーは小文字だけなので、大文字の名前は一覧に無い扱い）', () => {
    expect(getPermissionsPolicyFeatureCategory('Camera')).toBeNull();
  });

  it('文字列でない入力でも例外を出さず null', () => {
    for (const v of [undefined, null, 1, {}, []]) {
      expect(() => getPermissionsPolicyFeatureCategory(v as unknown as string)).not.toThrow();
      expect(getPermissionsPolicyFeatureCategory(v as unknown as string)).toBeNull();
    }
  });
});
