/**
 * v1.8.8 T02（H5・H8、指示書 §4）のテスト用の部品: 合成の Wordfence フィードと、themes.json の形のデータ
 *
 * - 合成のフィードは、Wordfence Intelligence API v3 の production フィードの形（記録の `software[]` に
 *   `type`・`slug`・`affected_versions`・`patched_versions`、記録に `copyrights`）をまねる（設計メモ「外部の事実」）。
 * - themes.json の形は plugins.json と同じで、`pluginCount` → `themeCount`、`plugins` → `themes`（§4）。
 * 同梱のデータ（data/advisories/wordpress/）には頼らない。
 */
import * as crypto from 'crypto';

export type Rec = [string, string | 0, number, Array<[string, 0 | 1, string, 0 | 1]>, string[], 0 | 1];

export interface NoticeEntry {
  notice: string;
  license: string;
  licenseUrl: string;
}
export interface WpNotice {
  recordUrl: string;
  defiant: NoticeEntry;
  mitre: NoticeEntry;
}

export interface ThemeData {
  schemaVersion: number;
  fetchedAt: string;
  themeCount: number;
  recordCount: number;
  digest: string;
  notice: WpNotice;
  themes: Record<string, Rec[]>;
}

export interface PluginData {
  schemaVersion: number;
  fetchedAt: string;
  pluginCount: number;
  recordCount: number;
  digest: string;
  notice: WpNotice;
  plugins: Record<string, Rec[]>;
}

export const FETCHED_AT = '2000-01-02T03:04:05.000Z';
export const RECORD_URL = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/{id}';

/** フィードの copyrights（Wordfence の形。license_url はスネークケース） */
export const COPYRIGHTS = {
  message: 'FIXTURE copyright message',
  defiant: {
    notice: 'Copyright Defiant (synthetic fixture)',
    license: 'SYNTHETIC DEFIANT LICENSE TEXT copied verbatim by the generator.',
    license_url: 'https://www.wordfence.com/wordfence-intelligence-terms-and-conditions/',
  },
  mitre: {
    notice: 'Copyright MITRE (synthetic fixture)',
    license: 'SYNTHETIC MITRE LICENSE TEXT copied verbatim by the generator.',
    license_url: 'https://www.cve.org/Legal/TermsOfUse',
  },
};

/** 生成物の notice（COPYRIGHTS から写したもの） */
export const NOTICE: WpNotice = {
  recordUrl: RECORD_URL,
  defiant: { notice: COPYRIGHTS.defiant.notice, license: COPYRIGHTS.defiant.license, licenseUrl: COPYRIGHTS.defiant.license_url },
  mitre: { notice: COPYRIGHTS.mitre.notice, license: COPYRIGHTS.mitre.license, licenseUrl: COPYRIGHTS.mitre.license_url },
};

export const sha256 = (s: string): string => crypto.createHash('sha256').update(s, 'utf8').digest('hex');

/** n 番目の合成の UUID（version 4 の形） */
export const uuid = (n: number): string => `00000000-0000-4000-8000-${String(n).padStart(12, '0')}`;

/** UUID → 22 文字（base64url、パディングなし） */
export const id22 = (u: string): string => Buffer.from(u.replace(/-/g, ''), 'hex').toString('base64url');

/** 範囲 [from, from を含む, to, to を含む] */
export type RangeIn = [string, boolean, string, boolean];

/** フィードの software の 1 要素 */
export function sw(type: string, slug: string, ranges: RangeIn[], patched: string[]): Record<string, unknown> {
  return {
    type,
    name: `Synthetic ${slug}`,
    slug,
    affected_versions: Object.fromEntries(
      ranges.map(([f, fi, t, ti], i) => [`${f} - ${t}${i > 0 ? ` (${i})` : ''}`, { from_version: f, from_inclusive: fi, to_version: t, to_inclusive: ti }])
    ),
    patched: patched.length > 0,
    patched_versions: patched,
    remediation: 'FIXTURE-REMEDIATION-TEXT',
  };
}

/** フィードの記録の 1 件 */
export function rec(n: number, software: Array<Record<string, unknown>>, extra: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    id: uuid(n),
    title: 'FIXTURE-TITLE-TEXT',
    software,
    informational: false,
    description: 'FIXTURE-DESCRIPTION-TEXT',
    references: [],
    cwe: null,
    cvss: { vector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N', score: 5.3, rating: 'Medium' },
    cve: `CVE-2026-${20000 + n}`,
    cve_link: null,
    researchers: ['FIXTURE-RESEARCHER-NAME'],
    published: '2000-01-02 03:04:05',
    updated: '2000-01-02 03:04:05',
    copyrights: COPYRIGHTS,
    ...extra,
  };
}

/** 記録の配列 → フィード（UUID をキーにしたオブジェクト。Wordfence の形） */
export function feedOf(records: Array<Record<string, unknown>>): Record<string, Record<string, unknown>> {
  return Object.fromEntries(records.map((r) => [String(r.id), r]));
}

/**
 * フィードの順番をすべて入れ替える（記録・software・affected_versions のキー・patched_versions）。
 * H8: これを入力にしても出力が 1 バイトも変わらないこと。
 */
export function shuffledFeed(feed: Record<string, Record<string, unknown>>): Record<string, Record<string, unknown>> {
  const out: Record<string, Record<string, unknown>> = {};
  for (const [k, r] of Object.entries(structuredClone(feed)).reverse()) {
    const softwares = Array.isArray(r.software) ? [...(r.software as Array<Record<string, unknown>>)].reverse() : r.software;
    if (Array.isArray(softwares)) {
      for (const s of softwares) {
        if (s.affected_versions && typeof s.affected_versions === 'object') {
          s.affected_versions = Object.fromEntries(Object.entries(s.affected_versions as Record<string, unknown>).reverse());
        }
        if (Array.isArray(s.patched_versions)) s.patched_versions = [...s.patched_versions].reverse();
      }
    }
    out[k] = { ...r, software: softwares };
  }
  return out;
}

/** 1 slug 1 行の書式（plugins.json と同じ書き方。§4）で themes.json のテキストを作る */
export function canonicalThemeText(d: ThemeData): string {
  const notice = {
    recordUrl: d.notice.recordUrl,
    defiant: { notice: d.notice.defiant.notice, license: d.notice.defiant.license, licenseUrl: d.notice.defiant.licenseUrl },
    mitre: { notice: d.notice.mitre.notice, license: d.notice.mitre.license, licenseUrl: d.notice.mitre.licenseUrl },
  };
  const slugs = Object.keys(d.themes);
  return (
    [
      '{',
      `"schemaVersion": ${JSON.stringify(d.schemaVersion)},`,
      `"fetchedAt": ${JSON.stringify(d.fetchedAt)},`,
      `"themeCount": ${JSON.stringify(d.themeCount)},`,
      `"recordCount": ${JSON.stringify(d.recordCount)},`,
      `"digest": ${JSON.stringify(d.digest)},`,
      `"notice": ${JSON.stringify(notice)},`,
      '"themes": {',
      ...slugs.map((s, i) => `${JSON.stringify(s)}: ${JSON.stringify(d.themes[s])}${i < slugs.length - 1 ? ',' : ''}`),
      '}',
      '}',
    ].join('\n') + '\n'
  );
}

/** 1 slug 1 行の書式で plugins.json のテキストを作る（既存の tests/wordpress-plugins-data.test.ts と同じ） */
export function canonicalPluginText(d: PluginData): string {
  const slugs = Object.keys(d.plugins);
  return (
    [
      '{',
      `"schemaVersion": ${JSON.stringify(d.schemaVersion)},`,
      `"fetchedAt": ${JSON.stringify(d.fetchedAt)},`,
      `"pluginCount": ${JSON.stringify(d.pluginCount)},`,
      `"recordCount": ${JSON.stringify(d.recordCount)},`,
      `"digest": ${JSON.stringify(d.digest)},`,
      `"notice": ${JSON.stringify(d.notice)},`,
      '"plugins": {',
      ...slugs.map((s, i) => `${JSON.stringify(s)}: ${JSON.stringify(d.plugins[s])}${i < slugs.length - 1 ? ',' : ''}`),
      '}',
      '}',
    ].join('\n') + '\n'
  );
}

/** themes.json の形のデータを組み立てる（件数と digest は中身から計算する。slug は並べ替える） */
export function mkThemeData(themes: Record<string, Rec[]>, extra: Partial<Pick<ThemeData, 'schemaVersion' | 'fetchedAt' | 'notice'>> = {}): ThemeData {
  const sorted = Object.fromEntries(Object.keys(themes).sort().map((s) => [s, themes[s]]));
  return {
    schemaVersion: extra.schemaVersion ?? 1,
    fetchedAt: extra.fetchedAt ?? FETCHED_AT,
    themeCount: Object.keys(sorted).length,
    recordCount: Object.values(sorted).reduce((n, r) => n + r.length, 0),
    digest: sha256(JSON.stringify(sorted)),
    notice: extra.notice ?? NOTICE,
    themes: sorted,
  };
}

/** plugins.json の形のデータを組み立てる */
export function mkPluginData(plugins: Record<string, Rec[]>, extra: Partial<Pick<PluginData, 'schemaVersion' | 'fetchedAt' | 'notice'>> = {}): PluginData {
  const sorted = Object.fromEntries(Object.keys(plugins).sort().map((s) => [s, plugins[s]]));
  return {
    schemaVersion: extra.schemaVersion ?? 1,
    fetchedAt: extra.fetchedAt ?? FETCHED_AT,
    pluginCount: Object.keys(sorted).length,
    recordCount: Object.values(sorted).reduce((n, r) => n + r.length, 0),
    digest: sha256(JSON.stringify(sorted)),
    notice: extra.notice ?? NOTICE,
    plugins: sorted,
  };
}

/** 22 文字の合成の id（並び順がそろうよう 0 埋め） */
export const rid = (n: number): string => `id${String(n).padStart(20, '0')}`;

/** 記録のタプル 1 件 */
export const tuple = (n: number, patched: string[] = ['1.0.1'], cvss = 5): Rec => [rid(n), `2026-${String(10000 + n)}`, cvss, [['*', 1, '1.0.0', 1]], patched, 0];
