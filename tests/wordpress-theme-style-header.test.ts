/**
 * Web Technology & Security Inspector
 * WordPress のテーマの style.css のヘッダーの読み方（タスク T01。指示書 H2・§3.2）
 * (tests/wordpress-theme-style-header.test.ts)
 *
 * 設計メモ: 今回の版の作業フォルダ（docs/dev/ の下）の design/T01.md
 *
 * - parseThemeStyleHeader(text) → { version: string | null, template: string | null }（名前と形は固定）
 * - WordPress の get_file_data に合わせる: 行頭の空白・/・*・#・@ を許す。項目名は大文字と小文字を区別しない。
 *   値の末尾の * / と空白を除く。最初に見つかったものを使う。先頭の 8,192 文字だけを見る
 * - Version: 最初の空白より前だけ。先頭の v を許す数字の形で 32 文字以下。形が違えば null
 * - Template: slug の形（[A-Za-z0-9._-]、64 文字以下）だけ。形が違えば null
 *
 * 版はどれも合成のテーマの版（拡張の版ではない）。
 */
import { describe, expect, it } from 'vitest';
import { parseThemeStyleHeader } from '../src/detection/wordpress-theme';

/** style.css の先頭の形（WordPress のテーマの書き方）に包む */
const css = (...lines: string[]): string => ['/*', 'Theme Name: Example Theme', ...lines, '*/', 'body { margin: 0; }'].join('\n');

describe('§3.2 の表: Version', () => {
  it.each([
    ['Version: 2.3.0', '2.3.0'],
    ['Version: 3.0.1 (2022/09/13 update)', '3.0.1'],
    [' * version:1.4.2 */', '1.4.2'],
    ['Version: 2', '2'],
    ['Version: 1.0-beta2', '1.0-beta2'],
  ])('%s → %s', (line, expected) => {
    expect(parseThemeStyleHeader(css(line)).version).toBe(expected);
  });

  it.each([
    ['Version: latest'],
    ['Version:'],
    ['Version:    '],
    ['Conversion: 9.9'],
  ])('%s → null（陰性）', (line) => {
    expect(parseThemeStyleHeader(css(line)).version).toBeNull();
  });

  it('Version の項目が無い → null（陰性）', () => {
    expect(parseThemeStyleHeader(css('Author: Someone', 'Text Domain: example')).version).toBeNull();
  });

  it('空の文字列 → version も template も null', () => {
    expect(parseThemeStyleHeader('')).toEqual({ version: null, template: null });
  });
});

describe('§3.2 の表: 8,192 文字の境界', () => {
  const line = 'Version: 2.3.0';
  it('行の終わりがちょうど 8,192 文字目なら読む（8177 + 改行 1 + 14 = 8192）', () => {
    const text = 'x'.repeat(8177) + '\n' + line;
    expect(text.length).toBe(8192);
    expect(parseThemeStyleHeader(text).version).toBe('2.3.0');
  });

  it('Version: が 8,192 文字より後に始まる → null（8191 + 改行 1 = 8192 文字の後に置く。陰性）', () => {
    const text = 'x'.repeat(8191) + '\n' + line + '\n';
    expect(text.indexOf('Version:')).toBe(8192);
    expect(parseThemeStyleHeader(text).version).toBeNull();
  });

  it('Template: も 8,192 文字より後なら読まない（陰性）', () => {
    const text = 'x'.repeat(9000) + '\nTemplate: parent-theme\n';
    expect(parseThemeStyleHeader(text).template).toBeNull();
  });
});

describe('§3.2 の表: Template', () => {
  it('Template: parent-theme → template は parent-theme', () => {
    expect(parseThemeStyleHeader(css('Template: parent-theme', 'Version: 1.0.0')).template).toBe('parent-theme');
  });

  it('Template の項目が無い → null（陰性）', () => {
    expect(parseThemeStyleHeader(css('Version: 1.0.0')).template).toBeNull();
  });

  it.each([
    ['Template: ../evil'],
    ['Template: a/b'],
    ['Template: parent theme'],
    ['Template: <script>'],
    ['Template:'],
  ])('slug の形でない %s → null（陰性）', (line) => {
    expect(parseThemeStyleHeader(css(line)).template).toBeNull();
  });

  it('64 文字の slug は読み、65 文字は null', () => {
    const s64 = 'a'.repeat(64);
    const s65 = 'a'.repeat(65);
    expect(parseThemeStyleHeader(css(`Template: ${s64}`)).template).toBe(s64);
    expect(parseThemeStyleHeader(css(`Template: ${s65}`)).template).toBeNull();
  });

  it('. と _ を含む slug を読む', () => {
    expect(parseThemeStyleHeader(css('Template: my_parent.theme-2')).template).toBe('my_parent.theme-2');
  });
});

describe('get_file_data に合わせた読み方', () => {
  it.each([
    ['VERSION: 2.3.0'],
    ['version: 2.3.0'],
    ['  Version: 2.3.0'],
    ['\tVersion: 2.3.0'],
    [' * Version: 2.3.0'],
    ['// Version: 2.3.0'],
    ['# Version: 2.3.0'],
    ['@Version: 2.3.0'],
    ['Version: 2.3.0 */'],
    ['Version:2.3.0*/'],
  ])('%s → 2.3.0', (line) => {
    expect(parseThemeStyleHeader(css(line)).version).toBe('2.3.0');
  });

  it('1 行の注釈の中（/* Version: 2.3.0 */）でも読む', () => {
    expect(parseThemeStyleHeader('/* Version: 2.3.0 */\nbody{}').version).toBe('2.3.0');
  });

  it('項目名の前に別の語がある行は読まない（Theme Version: など。陰性）', () => {
    expect(parseThemeStyleHeader(css('Theme Version: 9.9.9')).version).toBeNull();
    expect(parseThemeStyleHeader(css('Requires at least: 6.0', 'Tested up to: 6.8')).version).toBeNull();
  });

  it('改行が CRLF・CR だけでも読む', () => {
    expect(parseThemeStyleHeader('/*\r\nTheme Name: X\r\nVersion: 2.3.0\r\nTemplate: parent-theme\r\n*/').version).toBe('2.3.0');
    expect(parseThemeStyleHeader('/*\r\nTheme Name: X\r\nVersion: 2.3.0\r\nTemplate: parent-theme\r\n*/').template).toBe('parent-theme');
    expect(parseThemeStyleHeader('/*\rTheme Name: X\rVersion: 2.3.0\r*/').version).toBe('2.3.0');
  });

  it('同じ項目が 2 つあれば、最初に見つかったものを使う（候補が複数）', () => {
    const r = parseThemeStyleHeader(css('Version: 1.1.0', 'Template: first-parent', 'Version: 9.9.9', 'Template: second-parent'));
    expect(r.version).toBe('1.1.0');
    expect(r.template).toBe('first-parent');
  });

  it('最初の Version が形の違う値なら、後ろの Version で補わない（最初に見つかったものを使う。陰性）', () => {
    expect(parseThemeStyleHeader(css('Version: latest', 'Version: 2.3.0')).version).toBeNull();
  });
});

describe('Version の形', () => {
  it('先頭の v を許す', () => {
    const v = parseThemeStyleHeader(css('Version: v2.3.0')).version;
    expect(v).not.toBeNull();
    expect(v).toMatch(/^v?2\.3\.0$/);
  });

  it('32 文字以下は読み、33 文字は null（1. + 0 を 30 個 = 32 文字、31 個 = 33 文字）', () => {
    const v32 = '1.' + '0'.repeat(30);
    const v33 = '1.' + '0'.repeat(31);
    expect(v32.length).toBe(32);
    expect(v33.length).toBe(33);
    expect(parseThemeStyleHeader(css(`Version: ${v32}`)).version).toBe(v32);
    expect(parseThemeStyleHeader(css(`Version: ${v33}`)).version).toBeNull();
  });

  it.each([['Version: abc'], ['Version: .1'], ['Version: <b>1.0</b>'], ['Version: 1.0"onerror=x']])(
    '数字の形でない %s → null（陰性）',
    (line) => {
      expect(parseThemeStyleHeader(css(line)).version).toBeNull();
    }
  );
});

describe('戻り値の形（H2: 使うのは Version と Template だけ）', () => {
  it('キーは version と template の 2 つだけで、ほかのヘッダー（Theme Name・Description など）を返さない', () => {
    const r = parseThemeStyleHeader(
      css('Description: WPI-SECRET-DESCRIPTION', 'Author: Someone', 'Version: 2.3.0', 'Template: parent-theme')
    );
    expect(Object.keys(r).sort()).toEqual(['template', 'version']);
    expect(JSON.stringify(r)).not.toContain('WPI-SECRET-DESCRIPTION');
    expect(JSON.stringify(r)).not.toContain('Example Theme');
  });

  it('文字列でない入力でも例外を投げず、両方 null', () => {
    const parse = parseThemeStyleHeader as unknown as (t: unknown) => { version: unknown; template: unknown };
    for (const bad of [null, undefined, 42, {}, []]) {
      expect(parse(bad)).toEqual({ version: null, template: null });
    }
  });
});
