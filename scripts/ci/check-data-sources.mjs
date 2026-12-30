#!/usr/bin/env node
/**
 * Web Technology & Security Inspector
 * 同梱データの出典とライセンスの検証 (scripts/ci/check-data-sources.mjs)
 *
 * - advisory-db.json の sources と distro._source の全要素に license または licenseNote があるか検証する (H9・§5.2)
 * - THIRD_PARTY_NOTICES.md が存在する場合、DB の出典がすべて記載されているか検証する (§5.3)
 */

import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const REPO_ROOT = path.resolve(path.dirname(__filename), '..', '..');

/**
 * 著作権表示・許諾文の照合対象となる WordPress データの提供元定義
 */
const WORDPRESS_NOTICE_PROVIDERS = [
  { key: 'defiant', label: 'Defiant' },
  { key: 'mitre', label: 'MITRE' },
];

/**
 * 照合対象となる notice フィールド定義
 */
const WORDPRESS_NOTICE_FIELDS = [
  { key: 'notice', label: '著作権表示 (notice)' },
  { key: 'license', label: '許諾文 (license)' },
  { key: 'licenseUrl', label: '規約の URL (licenseUrl)' },
];

/**
 * WordPress プラグインまたはテーマ脆弱性データの著作権表示・許諾文を検証する
 *
 * @param {{ wordpressData: any, displayedWordPressNotice?: any, noticesText: string | null | undefined, issues: string[], kind?: 'plugin' | 'theme' }} params
 */
function checkWordPressNotices({ wordpressData, displayedWordPressNotice, noticesText, issues, kind = 'plugin' }) {
  const isTheme = kind === 'theme';
  const fileLabel = isTheme ? 'themes.json' : 'plugins.json';
  const dataTitle = isTheme ? 'WordPress テーマ脆弱性データ' : 'WordPress プラグイン脆弱性データ';
  const dataShort = isTheme ? 'WordPress テーマデータ (themes.json)' : 'WordPress データ';

  if (typeof wordpressData !== 'object' || wordpressData === null || Array.isArray(wordpressData)) {
    issues.push(`${dataTitle} (${fileLabel}) が有効なオブジェクトではありません`);
    return;
  }

  const wpNotice = wordpressData.notice;
  if (typeof wpNotice !== 'object' || wpNotice === null || Array.isArray(wpNotice)) {
    issues.push(`${dataTitle} (${fileLabel}) に notice がありません`);
    return;
  }

  const checkDisplayed = displayedWordPressNotice !== undefined;
  const displayedIsObj =
    typeof displayedWordPressNotice === 'object' &&
    displayedWordPressNotice !== null &&
    !Array.isArray(displayedWordPressNotice);

  if (checkDisplayed && !displayedIsObj) {
    issues.push('画面表示用の WordPress 著作権設定 (wordpress-data-notice.json) が有効なオブジェクトではありません (Defiant / MITRE)');
  }

  for (const provider of WORDPRESS_NOTICE_PROVIDERS) {
    const entry = wpNotice[provider.key];
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      issues.push(`${dataShort}の notice.${provider.key} (${provider.label}) がありません`);
      continue;
    }

    const displayedEntry = checkDisplayed && displayedIsObj ? displayedWordPressNotice[provider.key] : undefined;
    const displayedEntryOk =
      typeof displayedEntry === 'object' && displayedEntry !== null && !Array.isArray(displayedEntry);
    if (checkDisplayed && displayedIsObj && !displayedEntryOk) {
      issues.push(`画面表示用の WordPress 著作権設定に ${provider.key} (${provider.label}) がありません`);
    }

    for (const field of WORDPRESS_NOTICE_FIELDS) {
      const value = entry[field.key];
      if (typeof value !== 'string' || value.trim().length === 0) {
        issues.push(`${dataShort}の notice.${provider.key}.${field.key} (${provider.label} の ${field.label}) が空または文字列ではありません`);
        continue;
      }

      if (typeof noticesText === 'string' && !noticesText.includes(value)) {
        const prefix = isTheme ? 'テーマデータ (themes.json) の ' : '';
        issues.push(`THIRD_PARTY_NOTICES.md に${prefix}${provider.label} の ${field.label} が一字一句一致する形で記載されていません`);
      }

      if (checkDisplayed && displayedIsObj && displayedEntryOk) {
        if (displayedEntry[field.key] !== value) {
          issues.push(`画面表示用の ${provider.label} の ${field.label} が ${fileLabel} の notice.${provider.key}.${field.key} と一致しません`);
        }
      }
    }
  }
}

/**
 * 同梱 DB および WordPress プラグイン・テーマデータの出典・ライセンス・著作権表示を検証する
 *
 * @param {{ db: any, noticesText: string | null | undefined, wordpressData?: any, displayedWordPressNotice?: any, wordpressThemesData?: any }} input
 * @returns {{ ok: boolean, issues: string[], warnings: string[] }}
 */
export function checkDataSources({ db, noticesText, wordpressData, displayedWordPressNotice, wordpressThemesData }) {
  const issues = [];
  const warnings = [];

  if (!db || !Array.isArray(db.sources) || db.sources.length === 0) {
    issues.push('db.sources が空でない配列ではありません');
    return { ok: false, issues, warnings };
  }

  for (const s of db.sources) {
    if (typeof s !== 'object' || s === null || Array.isArray(s)) {
      issues.push(`sources にオブジェクトでない要素が含まれています: ${JSON.stringify(s)}`);
      continue;
    }
    const hasLicense = typeof s.license === 'string' && s.license.trim().length > 0;
    const hasLicenseNote = typeof s.licenseNote === 'string' && s.licenseNote.trim().length > 0;
    if (!hasLicense && !hasLicenseNote) {
      issues.push(`出典 "${s.name}" に license も licenseNote もありません`);
    }
  }

  if (db.distro && Array.isArray(db.distro._source)) {
    for (const s of db.distro._source) {
      if (typeof s !== 'object' || s === null || Array.isArray(s)) {
        issues.push(`distro._source にオブジェクトでない要素が含まれています: ${JSON.stringify(s)}`);
        continue;
      }
      const hasLicense = typeof s.license === 'string' && s.license.trim().length > 0;
      const hasLicenseNote = typeof s.licenseNote === 'string' && s.licenseNote.trim().length > 0;
      if (!hasLicense && !hasLicenseNote) {
        issues.push(`distro._source の出典 "${s.name}" に license も licenseNote もありません`);
      }
    }
  }

  if (noticesText === null || noticesText === undefined) {
    warnings.push('THIRD_PARTY_NOTICES.md が無いため、出典の照合をスキップしました');
  } else if (typeof noticesText === 'string') {
    for (const s of db.sources) {
      if (!s || typeof s !== 'object') continue;
      const nameFound = typeof s.name === 'string' && noticesText.includes(s.name);
      const urlFound = typeof s.url === 'string' && noticesText.includes(s.url);
      if (!nameFound && !urlFound) {
        issues.push(`THIRD_PARTY_NOTICES.md に出典 "${s.name}" (${s.url}) が記載されていません`);
      }
    }
  }

  if (wordpressData !== undefined) {
    checkWordPressNotices({ wordpressData, displayedWordPressNotice, noticesText, issues, kind: 'plugin' });
  }
  if (wordpressThemesData !== undefined) {
    checkWordPressNotices({ wordpressData: wordpressThemesData, displayedWordPressNotice, noticesText, issues, kind: 'theme' });
  }

  return { ok: issues.length === 0, issues, warnings };
}

function parseArgs(argv) {
  let dbPath = path.join(REPO_ROOT, 'src', 'detection', 'advisory-db.json');
  let noticesPath = path.join(REPO_ROOT, 'THIRD_PARTY_NOTICES.md');
  let hasDbArg = false;
  let hasNoticesArg = false;
  let wordpressDataPath = null;
  let wordpressThemesDataPath = null;
  let explicitThemesDataArg = false;
  let displayedNoticePath = null;

  for (let i = 2; i < argv.length; i++) {
    if (argv[i] === '--db' && argv[i + 1]) {
      dbPath = path.resolve(argv[++i]);
      hasDbArg = true;
    } else if (argv[i] === '--notices' && argv[i + 1]) {
      noticesPath = path.resolve(argv[++i]);
      hasNoticesArg = true;
    } else if (argv[i] === '--wordpress-data' && argv[i + 1]) {
      wordpressDataPath = path.resolve(argv[++i]);
    } else if (argv[i] === '--wordpress-themes-data' && argv[i + 1]) {
      wordpressThemesDataPath = path.resolve(argv[++i]);
      explicitThemesDataArg = true;
    } else if (argv[i] === '--displayed-notice' && argv[i + 1]) {
      displayedNoticePath = path.resolve(argv[++i]);
    }
  }

  const isNoArgsMode =
    wordpressDataPath === null &&
    wordpressThemesDataPath === null &&
    !hasDbArg &&
    !hasNoticesArg;

  const shouldCheckWordPress = wordpressDataPath !== null || wordpressThemesDataPath !== null || isNoArgsMode;
  if (shouldCheckWordPress) {
    if (wordpressDataPath === null && isNoArgsMode) {
      wordpressDataPath = path.join(REPO_ROOT, 'data', 'advisories', 'wordpress', 'plugins.json');
    }
    if (wordpressThemesDataPath === null && isNoArgsMode) {
      wordpressThemesDataPath = path.join(REPO_ROOT, 'data', 'advisories', 'wordpress', 'themes.json');
    }
    if (displayedNoticePath === null) {
      displayedNoticePath = path.join(REPO_ROOT, 'src', 'shared', 'wordpress-data-notice.json');
    }
  }

  return {
    dbPath,
    noticesPath,
    wordpressDataPath,
    wordpressThemesDataPath,
    explicitThemesDataArg,
    displayedNoticePath,
  };
}

/**
 * JSON ファイルを読み込みパースする（存在しない・不正 JSON 時はエラー終了する）
 *
 * @param {string} filePath 読み込む JSON ファイルパス
 * @param {string} label エラー表示用のラベル
 * @returns {any}
 */
function readJsonFileOrExit(filePath, label) {
  if (!fs.existsSync(filePath)) {
    console.error(`[check-data-sources] エラー: ${label} が存在しません: ${filePath}`);
    process.exit(1);
  }
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf-8'));
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    console.error(`[check-data-sources] エラー: ${label} の JSON 解析に失敗しました (${filePath}): ${message}`);
    process.exit(1);
  }
}

function main() {
  const {
    dbPath,
    noticesPath,
    wordpressDataPath,
    wordpressThemesDataPath,
    explicitThemesDataArg,
    displayedNoticePath,
  } = parseArgs(process.argv);
  const db = readJsonFileOrExit(dbPath, 'DB ファイル');

  let noticesText = null;
  if (fs.existsSync(noticesPath)) {
    noticesText = fs.readFileSync(noticesPath, 'utf-8');
  }

  let wordpressData;
  let wordpressThemesData;
  let displayedWordPressNotice;
  if (wordpressDataPath !== null) {
    wordpressData = readJsonFileOrExit(wordpressDataPath, 'WordPress プラグインデータファイル');
  }
  if (wordpressThemesDataPath !== null) {
    // T02: 引数なし時の既定 themes.json は、まだ存在しない場合は警告を出してスキップする（--wordpress-themes-data 指定時は必須）
    const allowMissingThemes = !explicitThemesDataArg;
    if (!fs.existsSync(wordpressThemesDataPath) && allowMissingThemes) {
      console.warn(`[check-data-sources] [warn] WordPress テーマデータファイル (themes.json) がまだ存在しないため照合をスキップします: ${wordpressThemesDataPath}`);
    } else {
      wordpressThemesData = readJsonFileOrExit(wordpressThemesDataPath, 'WordPress テーマデータファイル');
    }
  }
  if ((wordpressData !== undefined || wordpressThemesData !== undefined) && displayedNoticePath !== null) {
    displayedWordPressNotice = readJsonFileOrExit(displayedNoticePath, 'WordPress 画面表示用著作権ファイル');
  }

  const result = checkDataSources({ db, noticesText, wordpressData, displayedWordPressNotice, wordpressThemesData });

  for (const w of result.warnings) {
    console.warn(`[check-data-sources] [warn] ${w}`);
  }
  if (!result.ok) {
    console.error('[check-data-sources] エラー: 検証に失敗しました:');
    for (const issue of result.issues) {
      console.error(`  - ${issue}`);
    }
    process.exit(1);
  }
  console.log('[check-data-sources] 出典とライセンスの検証に合格しました');
}

if (process.argv[1] && fs.realpathSync(process.argv[1]) === fs.realpathSync(__filename)) {
  main();
}
