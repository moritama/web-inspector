#!/usr/bin/env node
/**
 * Web Technology & Security Inspector
 * WordPress プラグイン脆弱性データ生成・検証・取得スクリプト (scripts/advisories/wordpress-plugins.mjs)
 *
 * Wordfence Intelligence API (v3 production) のフィードから、拡張機能に同梱する
 * data/advisories/wordpress/plugins.json を決定的なバイト列で生成・検証する。
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const REPO_ROOT = path.resolve(__dirname, '..', '..');

export const WORDFENCE_PRODUCTION_URL = 'https://www.wordfence.com/api/intelligence/v3/vulnerabilities/production';
export const RECORD_URL_TEMPLATE = 'https://www.wordfence.com/threat-intel/vulnerabilities/id/{id}';
export const SCHEMA_VERSION = 1;
export const DEFAULT_OUTPUT = path.join(REPO_ROOT, 'data', 'advisories', 'wordpress', 'plugins.json');

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ID22_RE = /^[A-Za-z0-9_-]{22}$/;
const SLUG_RE = /^[a-z0-9._-]+$/;
const FETCHED_AT_RE = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:\d{2})$/;
const CVE_RE = /^CVE-(.+)$/i;
const CVE_BODY_RE = /^\d{4}-\d+$/;

const TOP_LEVEL_KEYS = ['schemaVersion', 'fetchedAt', 'pluginCount', 'recordCount', 'digest', 'notice', 'plugins'];

/**
 * 文字列の UTF-8 SHA-256 を 16 進 64 文字で返す。
 * @param {string} text
 * @returns {string}
 */
function sha256Hex(text) {
  return crypto.createHash('sha256').update(text, 'utf8').digest('hex');
}

/**
 * UUID 文字列を 22 文字の base64url（パディングなし）に変換する。
 * @param {string} uuid
 * @returns {string}
 */
export function uuidToId22(uuid) {
  if (typeof uuid !== 'string' || !UUID_RE.test(uuid)) {
    throw new Error('不正な UUID 形式です');
  }
  return Buffer.from(uuid.replace(/-/g, ''), 'hex').toString('base64url');
}

/**
 * 22 文字の base64url 文字列を小文字の UUID 文字列に戻す。
 * @param {string} id22
 * @returns {string}
 */
export function id22ToUuid(id22) {
  if (typeof id22 !== 'string' || !ID22_RE.test(id22)) {
    throw new Error('不正な 22 文字 ID 形式です');
  }
  const buf = Buffer.from(id22, 'base64url');
  if (buf.length !== 16) {
    throw new Error('22 文字 ID のデコード結果が 16 バイトではありません');
  }
  const hex = buf.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

/**
 * fetchedAt 文字列を検証し、UTC ISO 8601 形式に正規化する。
 * @param {unknown} value
 * @returns {string}
 */
function normalizeFetchedAt(value) {
  if (typeof value !== 'string' || !FETCHED_AT_RE.test(value)) {
    throw new Error('fetchedAt の形式が不正です');
  }
  const dt = new Date(value);
  if (Number.isNaN(dt.getTime())) {
    throw new Error('fetchedAt が有効な日時ではありません');
  }
  return dt.toISOString();
}

/**
 * copyrights の個別エントリ（defiant / mitre）を検証して正規化する。
 * @param {unknown} entry
 * @param {string} label
 * @returns {{ notice: string, license: string, licenseUrl: string }}
 */
function normalizeCopyrightEntry(entry, label) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
    throw new Error(`copyrights.${label} がオブジェクトではありません`);
  }
  const obj = /** @type {Record<string, unknown>} */ (entry);
  const notice = obj.notice;
  const license = obj.license;
  const licenseUrl = obj.license_url;
  if (typeof notice !== 'string' || notice.trim().length === 0) {
    throw new Error(`copyrights.${label}.notice が空または文字列ではありません`);
  }
  if (typeof license !== 'string' || license.trim().length === 0) {
    throw new Error(`copyrights.${label}.license が空または文字列ではありません`);
  }
  if (typeof licenseUrl !== 'string' || licenseUrl.trim().length === 0) {
    throw new Error(`copyrights.${label}.license_url が空または文字列ではありません`);
  }
  return { notice, license, licenseUrl };
}

/**
 * 2 つの著作権表示オブジェクトの内容が一致するか比較する。
 * @param {{ notice: string, license: string, licenseUrl: string }} a
 * @param {{ notice: string, license: string, licenseUrl: string }} b
 * @returns {boolean}
 */
function isSameCopyrightEntry(a, b) {
  return a.notice === b.notice && a.license === b.license && a.licenseUrl === b.licenseUrl;
}

/**
 * WordPress プラグイン脆弱性データを「1 slug 1 行」の決定的書式でシリアライズする。
 * @param {any} data
 * @returns {string}
 */
export function serializeWordPressPluginData(data) {
  const notice = {
    recordUrl: data.notice?.recordUrl,
    defiant: {
      notice: data.notice?.defiant?.notice,
      license: data.notice?.defiant?.license,
      licenseUrl: data.notice?.defiant?.licenseUrl,
    },
    mitre: {
      notice: data.notice?.mitre?.notice,
      license: data.notice?.mitre?.license,
      licenseUrl: data.notice?.mitre?.licenseUrl,
    },
  };
  const slugs = Object.keys(data.plugins || {});
  const lines = [
    '{',
    `"schemaVersion": ${JSON.stringify(data.schemaVersion)},`,
    `"fetchedAt": ${JSON.stringify(data.fetchedAt)},`,
    `"pluginCount": ${JSON.stringify(data.pluginCount)},`,
    `"recordCount": ${JSON.stringify(data.recordCount)},`,
    `"digest": ${JSON.stringify(data.digest)},`,
    `"notice": ${JSON.stringify(notice)},`,
    '"plugins": {',
    ...slugs.map((slug, index) => `${JSON.stringify(slug)}: ${JSON.stringify(data.plugins[slug])}${index < slugs.length - 1 ? ',' : ''}`),
    '}',
    '}',
  ];
  return `${lines.join('\n')}\n`;
}

/**
 * Wordfence フィードから WordPress プラグイン脆弱性データを構築・検証する。
 * @param {unknown} feed
 * @param {{ fetchedAt: string }} options
 * @returns {{
 *   data: any,
 *   text: string,
 *   stats: { excludedSlugCount: number, pluginCount: number, recordCount: number }
 * }}
 */
export function buildWordPressPluginData(feed, options) {
  const fetchedAt = normalizeFetchedAt(options?.fetchedAt);

  if (!feed || typeof feed !== 'object') {
    throw new Error('フィードがオブジェクトではありません');
  }

  const rawRecords = Array.isArray(feed) ? feed : Object.values(feed);

  /** @type {{ notice: string, license: string, licenseUrl: string } | null} */
  let defiantNotice = null;
  /** @type {{ notice: string, license: string, licenseUrl: string } | null} */
  let mitreNotice = null;

  for (const r of rawRecords) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) continue;
    const copyrights = /** @type {Record<string, unknown> | undefined} */ (/** @type {Record<string, unknown>} */ (r).copyrights);
    if (!copyrights || typeof copyrights !== 'object' || Array.isArray(copyrights)) continue;

    if (copyrights.defiant !== undefined && copyrights.defiant !== null) {
      const normalized = normalizeCopyrightEntry(copyrights.defiant, 'defiant');
      if (!defiantNotice) {
        defiantNotice = normalized;
      } else if (!isSameCopyrightEntry(defiantNotice, normalized)) {
        throw new Error('copyrights.defiant の文面が記録間で一致しません');
      }
    }

    if (copyrights.mitre !== undefined && copyrights.mitre !== null) {
      const normalized = normalizeCopyrightEntry(copyrights.mitre, 'mitre');
      if (!mitreNotice) {
        mitreNotice = normalized;
      } else if (!isSameCopyrightEntry(mitreNotice, normalized)) {
        throw new Error('copyrights.mitre の文面が記録間で一致しません');
      }
    }
  }

  if (!defiantNotice || !mitreNotice) {
    throw new Error('copyrights の defiant または mitre の表示が見つかりません');
  }

  /** @type {Map<string, Map<string, any>>} */
  const pluginMap = new Map();
  /** @type {Set<string>} */
  const excludedSlugs = new Set();

  for (const r of rawRecords) {
    if (!r || typeof r !== 'object' || Array.isArray(r)) continue;
    const rec = /** @type {Record<string, unknown>} */ (r);
    if (!Array.isArray(rec.software)) continue;

    const pluginSoftware = rec.software.filter(
      (s) => s && typeof s === 'object' && !Array.isArray(s) && /** @type {Record<string, unknown>} */ (s).type === 'plugin'
    );
    if (pluginSoftware.length === 0) continue;

    const id22 = uuidToId22(/** @type {string} */ (rec.id));

    let cvss = 0;
    if (rec.cvss !== null && rec.cvss !== undefined) {
      if (typeof rec.cvss !== 'object' || Array.isArray(rec.cvss)) {
        throw new Error('CVSS の形式が不正です');
      }
      const rawScore = /** @type {Record<string, unknown>} */ (rec.cvss).score;
      if (rawScore !== null && rawScore !== undefined) {
        if (typeof rawScore !== 'number' && (typeof rawScore !== 'string' || rawScore.trim() === '')) {
          throw new Error('CVSS スコアが数値ではありません');
        }
        const score = Number(rawScore);
        if (!Number.isFinite(score) || score < 0 || score > 10) {
          throw new Error('CVSS スコアが 0〜10 の範囲外です');
        }
        cvss = score;
      }
    }

    /** @type {string | 0} */
    let cve = 0;
    if (typeof rec.cve === 'string') {
      const m = rec.cve.match(CVE_RE);
      if (m) {
        cve = m[1];
      }
    }

    const informational = rec.informational === true ? 1 : 0;

    for (const s of pluginSoftware) {
      const sw = /** @type {Record<string, unknown>} */ (s);
      const rawSlug = String(sw.slug ?? '');
      const slug = rawSlug.toLowerCase();
      if (!SLUG_RE.test(slug)) {
        excludedSlugs.add(rawSlug);
        continue;
      }

      const affected = sw.affected_versions && typeof sw.affected_versions === 'object' && !Array.isArray(sw.affected_versions)
        ? Object.values(sw.affected_versions)
        : [];
      const ranges = [];
      for (const v of affected) {
        if (!v || typeof v !== 'object' || Array.isArray(v)) continue;
        const ver = /** @type {Record<string, unknown>} */ (v);
        ranges.push([
          String(ver.from_version ?? '*'),
          ver.from_inclusive ? 1 : 0,
          String(ver.to_version ?? '*'),
          ver.to_inclusive ? 1 : 0,
        ]);
      }

      const patched = Array.isArray(sw.patched_versions) ? sw.patched_versions.map(String) : [];

      let slugRecords = pluginMap.get(slug);
      if (!slugRecords) {
        slugRecords = new Map();
        pluginMap.set(slug, slugRecords);
      }

      const existing = slugRecords.get(id22);
      if (existing) {
        for (const rng of ranges) {
          const serializedRng = JSON.stringify(rng);
          if (!existing[3].some((/** @type {any} */ e) => JSON.stringify(e) === serializedRng)) {
            existing[3].push(rng);
          }
        }
        for (const pv of patched) {
          if (!existing[4].includes(pv)) {
            existing[4].push(pv);
          }
        }
      } else {
        slugRecords.set(id22, [id22, cve, cvss, ranges, patched, informational]);
      }
    }
  }

  const sortedSlugs = Array.from(pluginMap.keys()).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  /** @type {Record<string, any[]>} */
  const plugins = {};
  let recordCount = 0;

  for (const slug of sortedSlugs) {
    const recs = Array.from(pluginMap.get(slug).values()).sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
    plugins[slug] = recs;
    recordCount += recs.length;
  }

  const pluginCount = sortedSlugs.length;
  if (recordCount === 0) {
    throw new Error('有効なプラグイン脆弱性記録が 0 件です');
  }

  const digest = sha256Hex(JSON.stringify(plugins));
  const data = {
    schemaVersion: SCHEMA_VERSION,
    fetchedAt,
    pluginCount,
    recordCount,
    digest,
    notice: {
      recordUrl: RECORD_URL_TEMPLATE,
      defiant: defiantNotice,
      mitre: mitreNotice,
    },
    plugins,
  };

  const text = serializeWordPressPluginData(data);
  return {
    data,
    text,
    stats: {
      excludedSlugCount: excludedSlugs.size,
      pluginCount,
      recordCount,
    },
  };
}

/**
 * plugins.json のテキストの形式・整合性・並び順・著作権表示・1 slug 1 行書式を検証する。
 * @param {string} text
 * @returns {{ ok: boolean, errors: string[] }}
 */
export function checkWordPressPluginDataText(text) {
  /** @type {string[]} */
  const errors = [];
  if (typeof text !== 'string') {
    return { ok: false, errors: ['入力が文字列ではありません'] };
  }

  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { ok: false, errors: ['JSON として解析できません'] };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { ok: false, errors: ['ルートが JSON オブジェクトではありません'] };
  }

  const topKeys = Object.keys(parsed);
  if (topKeys.length !== TOP_LEVEL_KEYS.length || !topKeys.every((k, i) => k === TOP_LEVEL_KEYS[i])) {
    errors.push('上位キーの構成または並び順が仕様と一致しません');
  }

  if (parsed.schemaVersion !== SCHEMA_VERSION) {
    errors.push(`schemaVersion が ${SCHEMA_VERSION} ではありません`);
  }

  if (
    typeof parsed.fetchedAt !== 'string' ||
    !FETCHED_AT_RE.test(parsed.fetchedAt) ||
    Number.isNaN(Date.parse(parsed.fetchedAt)) ||
    new Date(parsed.fetchedAt).toISOString() !== parsed.fetchedAt
  ) {
    errors.push('fetchedAt の形式または正規化が不正です');
  }

  if (!parsed.notice || typeof parsed.notice !== 'object' || Array.isArray(parsed.notice)) {
    errors.push('notice がオブジェクトではありません');
  } else {
    if (parsed.notice.recordUrl !== RECORD_URL_TEMPLATE) {
      errors.push('notice.recordUrl が仕様のテンプレートと一致しません');
    }
    for (const vendor of ['defiant', 'mitre']) {
      const entry = parsed.notice[vendor];
      if (!entry || typeof entry !== 'object' || Array.isArray(entry)) {
        errors.push(`notice.${vendor} がオブジェクトではありません`);
        continue;
      }
      for (const field of ['notice', 'license', 'licenseUrl']) {
        if (typeof entry[field] !== 'string' || entry[field].trim().length === 0) {
          errors.push(`notice.${vendor}.${field} が空または文字列ではありません`);
        }
      }
    }
  }

  let actualPluginCount = 0;
  let actualRecordCount = 0;

  if (!parsed.plugins || typeof parsed.plugins !== 'object' || Array.isArray(parsed.plugins)) {
    errors.push('plugins がオブジェクトではありません');
  } else {
    const slugs = Object.keys(parsed.plugins);
    actualPluginCount = slugs.length;
    if (slugs.length === 0) {
      errors.push('plugins が空です');
    }

    let prevSlug = null;
    for (const slug of slugs) {
      if (!SLUG_RE.test(slug)) {
        errors.push(`不正な slug が含まれています: ${slug}`);
      }
      if (prevSlug !== null && !(prevSlug < slug)) {
        errors.push(`slug の並び順が文字コード昇順ではありません: ${prevSlug} >= ${slug}`);
      }
      prevSlug = slug;

      const recs = parsed.plugins[slug];
      if (!Array.isArray(recs) || recs.length === 0) {
        errors.push(`slug "${slug}" の記録配列が空または配列ではありません`);
        continue;
      }

      actualRecordCount += recs.length;
      let prevId = null;
      for (let i = 0; i < recs.length; i++) {
        const rec = recs[i];
        if (!Array.isArray(rec) || rec.length !== 6) {
          errors.push(`slug "${slug}" の記録[${i}] が長さ 6 の配列ではありません`);
          continue;
        }
        const [id22, cve, cvss, ranges, patched, info] = rec;

        if (typeof id22 !== 'string' || !ID22_RE.test(id22) || Buffer.from(id22, 'base64url').length !== 16) {
          errors.push(`slug "${slug}" の記録[${i}] の id22 が不正です`);
        } else {
          if (prevId !== null && !(prevId < id22)) {
            errors.push(`slug "${slug}" の記録 id の並び順が厳密な昇順ではありません`);
          }
          prevId = id22;
        }

        if (cve !== 0 && (typeof cve !== 'string' || !CVE_BODY_RE.test(cve))) {
          errors.push(`slug "${slug}" の記録[${i}] の CVE が不正です`);
        }

        if (typeof cvss !== 'number' || !Number.isFinite(cvss) || cvss < 0 || cvss > 10) {
          errors.push(`slug "${slug}" の記録[${i}] の CVSS が 0〜10 の数値ではありません`);
        }

        if (!Array.isArray(ranges)) {
          errors.push(`slug "${slug}" の記録[${i}] の範囲が配列ではありません`);
        } else {
          for (const rng of ranges) {
            if (
              !Array.isArray(rng) ||
              rng.length !== 4 ||
              typeof rng[0] !== 'string' ||
              (rng[1] !== 0 && rng[1] !== 1) ||
              typeof rng[2] !== 'string' ||
              (rng[3] !== 0 && rng[3] !== 1)
            ) {
              errors.push(`slug "${slug}" の記録[${i}] の範囲要素が不正です`);
              break;
            }
          }
        }

        if (!Array.isArray(patched) || !patched.every((p) => typeof p === 'string')) {
          errors.push(`slug "${slug}" の記録[${i}] の修正版配列が不正です`);
        }

        if (info !== 0 && info !== 1) {
          errors.push(`slug "${slug}" の記録[${i}] の informational フラグが 0 または 1 ではありません`);
        }
      }
    }

    if (parsed.pluginCount !== actualPluginCount) {
      errors.push(`pluginCount (${parsed.pluginCount}) が実数 (${actualPluginCount}) と一致しません`);
    }
    if (parsed.recordCount !== actualRecordCount) {
      errors.push(`recordCount (${parsed.recordCount}) が実数 (${actualRecordCount}) と一致しません`);
    }
    const expectedDigest = sha256Hex(JSON.stringify(parsed.plugins));
    if (parsed.digest !== expectedDigest) {
      errors.push('digest が plugins の SHA-256 と一致しません');
    }
  }

  if (errors.length === 0) {
    const canonical = serializeWordPressPluginData(parsed);
    if (text !== canonical) {
      errors.push('1 slug 1 行の標準書式とバイト列が一致しません');
    }
  }

  return { ok: errors.length === 0, errors };
}

/**
 * Retry-After ヘッダまたは指数バックオフから待機時間（ミリ秒）を算出する。
 * @param {Response} res
 * @param {number} attempt
 * @returns {number}
 */
function resolveRetryDelayMs(res, attempt) {
  const baseMs = 2000 * (2 ** attempt);
  const retryAfter = res?.headers?.get?.('retry-after');
  if (retryAfter && /^\d+$/.test(retryAfter.trim())) {
    const sec = Math.min(60, Math.max(1, Number(retryAfter.trim())));
    return sec * 1000;
  }
  return baseMs;
}

/**
 * Wordfence Intelligence API (v3 production) からフィードを取得する。
 * 例外メッセージやプロパティに API キー・応答本文・元の例外を含めない。
 * @param {{
 *   apiKey: string,
 *   fetchImpl?: typeof fetch,
 *   timeoutMs?: number,
 *   sleep?: (ms: number) => Promise<void>,
 *   maxRetries?: number
 * }} options
 * @returns {Promise<unknown>}
 */
export async function fetchWordfenceFeed({
  apiKey,
  fetchImpl = globalThis.fetch,
  timeoutMs = 300_000,
  sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms)),
  maxRetries = 3,
} = {}) {
  if (typeof apiKey !== 'string' || apiKey.trim().length === 0) {
    throw new Error('環境変数 WORDFENCE_API_KEY が設定されていません');
  }

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);

    /** @type {Response} */
    let res;
    try {
      res = await fetchImpl(WORDFENCE_PRODUCTION_URL, {
        headers: {
          Authorization: `Bearer ${apiKey}`,
          Accept: 'application/json',
        },
        signal: controller.signal,
      });
    } catch {
      clearTimeout(timer);
      if (controller.signal.aborted) {
        throw new Error('Wordfence フィードの取得がタイムアウトしました');
      }
      if (attempt < maxRetries) {
        await sleep(2000 * (2 ** attempt));
        continue;
      }
      throw new Error('Wordfence フィードの取得中に通信エラーが発生しました');
    }

    if (res.status === 429 || (res.status >= 500 && res.status <= 599)) {
      clearTimeout(timer);
      if (attempt < maxRetries) {
        await sleep(resolveRetryDelayMs(res, attempt));
        continue;
      }
      throw new Error(`Wordfence フィードの取得に失敗しました (HTTP ${res.status})`);
    }

    if (!res.ok) {
      clearTimeout(timer);
      throw new Error(`Wordfence フィードの取得に失敗しました (HTTP ${res.status})`);
    }

    let bodyText;
    try {
      bodyText = await res.text();
    } catch {
      clearTimeout(timer);
      if (controller.signal.aborted) {
        throw new Error('Wordfence フィードの応答読み取りがタイムアウトしました');
      }
      throw new Error('Wordfence フィードの応答読み取りに失敗しました');
    } finally {
      clearTimeout(timer);
    }

    try {
      return JSON.parse(bodyText);
    } catch {
      throw new Error('Wordfence フィードの応答を JSON として解析できませんでした');
    }
  }

  throw new Error('Wordfence フィードの取得に失敗しました');
}

/**
 * CLI 引数を解析する。
 * @param {string[]} argv
 */
function parseArgs(argv) {
  /** @type {{ input?: string, fetchedAt?: string, fetch: boolean, check: boolean, output?: string, unknown: boolean }} */
  const opts = { fetch: false, check: false, unknown: false };
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (arg === '--input' && i + 1 < argv.length) {
      opts.input = argv[++i];
    } else if (arg === '--fetched-at' && i + 1 < argv.length) {
      opts.fetchedAt = argv[++i];
    } else if (arg === '--output' && i + 1 < argv.length) {
      opts.output = argv[++i];
    } else if (arg === '--fetch') {
      opts.fetch = true;
    } else if (arg === '--check') {
      opts.check = true;
    } else {
      opts.unknown = true;
    }
  }
  return opts;
}

/**
 * 既存ファイルから前回の記録数を読み取る（取得できない場合は null）。
 * @param {string} outputPath
 * @returns {number | null}
 */
function readPreviousRecordCount(outputPath) {
  try {
    const raw = fs.readFileSync(outputPath, 'utf-8');
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return null;
    if (parsed.plugins && typeof parsed.plugins === 'object' && !Array.isArray(parsed.plugins)) {
      let sum = 0;
      for (const recs of Object.values(parsed.plugins)) {
        if (Array.isArray(recs)) sum += recs.length;
      }
      return sum;
    }
    if (typeof parsed.recordCount === 'number' && Number.isFinite(parsed.recordCount)) {
      return parsed.recordCount;
    }
    return null;
  } catch {
    return null;
  }
}

/**
 * WordPress プラグイン脆弱性データ CLI の実行本体。例外を外に投げず終了コードを返す。
 * @param {string[]} argv
 * @param {{
 *   env?: Record<string, string | undefined>,
 *   fetchImpl?: typeof fetch,
 *   sleep?: (ms: number) => Promise<void>,
 *   now?: () => Date,
 *   timeoutMs?: number
 * }} [deps]
 * @returns {Promise<number>}
 */
export async function runWordPressPlugins(argv, deps = {}) {
  const env = deps.env ?? process.env;
  const fetchImpl = deps.fetchImpl ?? globalThis.fetch;
  const sleep = deps.sleep ?? ((ms) => new Promise((resolve) => setTimeout(resolve, ms)));
  const now = deps.now ?? (() => new Date());
  const timeoutMs = deps.timeoutMs ?? 300_000;

  const apiKey = typeof env?.WORDFENCE_API_KEY === 'string' ? env.WORDFENCE_API_KEY : '';
  const redact = (msg) => (apiKey ? String(msg).split(apiKey).join('[REDACTED]') : String(msg));
  const logInfo = (msg) => console.log(redact(msg));
  const logError = (msg) => console.error(redact(msg));

  const args = parseArgs(argv);
  const modeCount = (args.input !== undefined ? 1 : 0) + (args.fetch ? 1 : 0) + (args.check ? 1 : 0);
  if (args.unknown || modeCount !== 1) {
    logError('使い方: node scripts/advisories/wordpress-plugins.mjs (--input <file> --fetched-at <iso> | --fetch | --check) [--output <file>]');
    return 1;
  }

  const outputPath = args.output ? path.resolve(args.output) : DEFAULT_OUTPUT;

  if (args.check) {
    try {
      if (!fs.existsSync(outputPath) || !fs.statSync(outputPath).isFile()) {
        logError(`検証対象のファイルが存在しません: ${outputPath}`);
        return 1;
      }
      const text = fs.readFileSync(outputPath, 'utf-8');
      const result = checkWordPressPluginDataText(text);
      if (!result.ok) {
        for (const err of result.errors) {
          logError(`[wp-plugins][check] ${err}`);
        }
        return 1;
      }
      logInfo(`[wp-plugins][check] OK: ${outputPath}`);
      return 0;
    } catch (err) {
      logError(`[wp-plugins][check] 検証中にエラーが発生しました: ${err instanceof Error ? err.message : '不明なエラー'}`);
      return 1;
    }
  }

  const hasPrevious = fs.existsSync(outputPath);
  const failCode = hasPrevious ? 2 : 1;

  try {
    let feed;
    /** @type {string} */
    let fetchedAt;

    if (args.input !== undefined) {
      if (!args.fetchedAt) {
        logError('--input を指定する場合は --fetched-at <ISO8601> が必須です');
        return failCode;
      }
      fetchedAt = normalizeFetchedAt(args.fetchedAt);
      const inputPath = path.resolve(args.input);
      let rawInput;
      try {
        rawInput = fs.readFileSync(inputPath, 'utf-8');
      } catch {
        throw new Error(`入力ファイルを読み込めませんでした: ${inputPath}`);
      }
      try {
        feed = JSON.parse(rawInput);
      } catch {
        throw new Error('入力ファイルを JSON として解析できませんでした');
      }
    } else {
      if (!apiKey || apiKey.trim().length === 0) {
        logError('環境変数 WORDFENCE_API_KEY が設定されていません');
        return failCode;
      }
      feed = await fetchWordfenceFeed({
        apiKey,
        fetchImpl,
        timeoutMs,
        sleep,
      });
      fetchedAt = now().toISOString();
    }

    const built = buildWordPressPluginData(feed, { fetchedAt });

    if (hasPrevious) {
      const prevCount = readPreviousRecordCount(outputPath);
      if (prevCount !== null && prevCount > 0 && built.stats.recordCount < prevCount * 0.8) {
        logError(`記録数が前回の 80% 未満のため更新を中止しました (前回: ${prevCount}, 今回: ${built.stats.recordCount})`);
        return failCode;
      }
    }

    const outDir = path.dirname(outputPath);
    fs.mkdirSync(outDir, { recursive: true });
    const tmpPath = path.join(outDir, `.${path.basename(outputPath)}.tmp-${process.pid}-${Date.now()}`);
    try {
      fs.writeFileSync(tmpPath, built.text, 'utf-8');
      fs.renameSync(tmpPath, outputPath);
    } catch (err) {
      try {
        if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
      } catch {
        // 一時ファイル削除の失敗は無視
      }
      throw err;
    }

    logInfo(
      `[wp-plugins] 生成完了: plugins=${built.stats.pluginCount}, records=${built.stats.recordCount}, excludedSlugs=${built.stats.excludedSlugCount}`
    );
    return 0;
  } catch (err) {
    logError(`[wp-plugins] 失敗: ${err instanceof Error ? err.message : '不明なエラー'}`);
    return failCode;
  }
}

/** CLI として直接実行されたかを判定する */
function isMainModule() {
  if (!process.argv[1]) return false;
  try {
    const scriptPath = fs.realpathSync(process.argv[1]);
    return import.meta.url === pathToFileURL(scriptPath).href;
  } catch {
    return import.meta.url === pathToFileURL(process.argv[1]).href;
  }
}

if (isMainModule()) {
  process.exitCode = await runWordPressPlugins(process.argv.slice(2));
}
