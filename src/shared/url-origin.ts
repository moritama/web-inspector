/**
 * Web Technology & Security Inspector
 * WHATWG URL の origin 解析ユーティリティ (src/shared/url-origin.ts)
 */

/**
 * WHATWG URL として絶対 URL で解釈し、origin が opaque でなければ直列化した origin を返す。
 * 解釈できない・opaque（直列化が 'null'）・file: のときは null。文字列でない入力も null。例外を出さない。
 */
export function parseOrigin(value: unknown): string | null {
  if (typeof value !== 'string') return null;
  try {
    const url = new URL(value);
    // file: の origin は Node とブラウザで結果が異なるため、安全側で無効（null）とする
    if (url.protocol === 'file:') return null;
    return url.origin === 'null' ? null : url.origin;
  } catch {
    return null;
  }
}
