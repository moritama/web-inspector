/**
 * Web Technology & Security Inspector
 * RFC 9651 (Structured Fields for HTTP) パーサー (src/shared/structured-fields.ts)
 * v1.8.3 T01 / F1
 *
 * 仕様: RFC 9651 (https://www.rfc-editor.org/rfc/rfc9651)
 *
 * 入力文字列を RFC 9651 の文法に従って解析する。
 * 例外は外に出さず、構文エラー・型エラー・範囲外の入力はすべて null を返す。
 */

export type SfBareItem =
  | { type: 'integer'; value: number }
  | { type: 'decimal'; value: number }
  | { type: 'string'; value: string }
  | { type: 'token'; value: string }
  | { type: 'binary'; value: Uint8Array }
  | { type: 'boolean'; value: boolean }
  | { type: 'date'; value: number }
  | { type: 'displaystring'; value: string };

/** Parameters（順序つき。同じキーは後の値で上書き） */
export type SfParameters = Map<string, SfBareItem>;

export interface SfItem {
  kind: 'item';
  value: SfBareItem;
  params: SfParameters;
}

export interface SfInnerList {
  kind: 'innerlist';
  items: SfItem[];
  params: SfParameters;
}

export type SfMember = SfItem | SfInnerList;
export type SfList = SfMember[];
/** Dictionary（順序つき。同じキーは後の値で上書きし、位置は最初のまま） */
export type SfDictionary = Map<string, SfMember>;

const B64_CHARS = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const B64_INDEX: Record<string, number> = {};
for (let i = 0; i < B64_CHARS.length; i++) {
  B64_INDEX[B64_CHARS[i]] = i;
}

/** Base64 デコード (RFC 9651 §4.2.7) */
function decodeBase64(b64: string): Uint8Array | null {
  // 有効な文字とパディングの検査（= は末尾のみ最大2個）
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(b64)) {
    return null;
  }
  const padIndex = b64.indexOf('=');
  const payload = padIndex === -1 ? b64 : b64.slice(0, padIndex);
  if (payload.length % 4 === 1) {
    return null;
  }
  const bytes: number[] = [];
  let buffer = 0;
  let bits = 0;
  for (let i = 0; i < payload.length; i++) {
    const val = B64_INDEX[payload[i]];
    if (val === undefined) return null;
    buffer = (buffer << 6) | val;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((buffer >>> bits) & 0xff);
    }
  }
  return new Uint8Array(bytes);
}

const textDecoder = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });

class SfParser {
  private input: string;
  private pos = 0;
  private len: number;

  constructor(input: string) {
    this.input = input;
    this.len = input.length;
  }

  isEof(): boolean {
    return this.pos >= this.len;
  }

  peek(): string {
    return this.pos < this.len ? this.input[this.pos] : '';
  }

  consume(): string {
    return this.input[this.pos++];
  }

  /** SP (0x20) のみスキップ (RFC 9651 §4.2) */
  skipSP(): void {
    while (this.pos < this.len && this.input[this.pos] === ' ') {
      this.pos++;
    }
  }

  /** OWS (SP または HTAB) をスキップ (RFC 9651 §4.2.1 / §4.2.2) */
  skipOWS(): void {
    while (this.pos < this.len && (this.input[this.pos] === ' ' || this.input[this.pos] === '\t')) {
      this.pos++;
    }
  }

  /** キーを解析 (RFC 9651 §4.2.3.3) */
  parseKey(): string | null {
    if (this.isEof()) return null;
    const first = this.input[this.pos];
    // 1文字目は小文字英字 または *
    if (!((first >= 'a' && first <= 'z') || first === '*')) {
      return null;
    }
    const start = this.pos;
    this.pos++;
    while (this.pos < this.len) {
      const c = this.input[this.pos];
      if (
        (c >= 'a' && c <= 'z') ||
        (c >= '0' && c <= '9') ||
        c === '_' ||
        c === '-' ||
        c === '.' ||
        c === '*'
      ) {
        this.pos++;
      } else {
        break;
      }
    }
    return this.input.slice(start, this.pos);
  }

  /** Parameters を解析 (RFC 9651 §4.2.3.2) */
  parseParameters(): SfParameters | null {
    const params: SfParameters = new Map();
    while (this.pos < this.len && this.input[this.pos] === ';') {
      this.pos++; // ';' を消費
      this.skipSP();
      const paramKey = this.parseKey();
      if (paramKey === null) return null;
      let paramValue: SfBareItem = { type: 'boolean', value: true };
      if (this.pos < this.len && this.input[this.pos] === '=') {
        this.pos++; // '=' を消費
        const val = this.parseBareItem();
        if (val === null) return null;
        paramValue = val;
      }
      params.set(paramKey, paramValue);
    }
    return params;
  }

  /** 整数または小数を解析 (RFC 9651 §4.2.4) */
  private parseIntegerOrDecimal(): SfBareItem | null {
    let sign = 1;
    if (this.input[this.pos] === '-') {
      sign = -1;
      this.pos++;
    }
    if (this.isEof()) return null;
    const first = this.input[this.pos];
    if (first < '0' || first > '9') return null;

    let isDecimal = false;
    let numStr = '';

    while (this.pos < this.len) {
      const c = this.input[this.pos];
      if (c >= '0' && c <= '9') {
        numStr += c;
        this.pos++;
        if (!isDecimal && numStr.length > 15) return null;
        if (isDecimal && numStr.length > 16) return null;
      } else if (!isDecimal && c === '.') {
        if (numStr.length > 12) return null;
        numStr += '.';
        this.pos++;
        isDecimal = true;
      } else {
        break;
      }
    }

    if (isDecimal) {
      if (numStr.endsWith('.')) return null;
      const dotIndex = numStr.indexOf('.');
      if (numStr.length - dotIndex - 1 > 3) return null;
      const value = sign * Number(numStr);
      return { type: 'decimal', value };
    } else {
      const value = sign * parseInt(numStr, 10);
      return { type: 'integer', value };
    }
  }

  /** 文字列を解析 (RFC 9651 §4.2.5) */
  private parseString(): SfBareItem | null {
    if (this.input[this.pos] !== '"') return null;
    this.pos++;
    let out = '';
    while (this.pos < this.len) {
      const c = this.input[this.pos++];
      if (c === '\\') {
        if (this.isEof()) return null;
        const next = this.input[this.pos++];
        if (next !== '"' && next !== '\\') return null;
        out += next;
      } else if (c === '"') {
        return { type: 'string', value: out };
      } else {
        const code = c.charCodeAt(0);
        if (code <= 0x1f || code >= 0x7f) return null;
        out += c;
      }
    }
    return null; // 閉じ引用符なし
  }

  /** トークンを解析 (RFC 9651 §4.2.6) */
  private parseToken(): SfBareItem | null {
    const first = this.input[this.pos];
    if (!((first >= 'a' && first <= 'z') || (first >= 'A' && first <= 'Z') || first === '*')) {
      return null;
    }
    const start = this.pos;
    this.pos++;
    while (this.pos < this.len) {
      const c = this.input[this.pos];
      if (/[a-zA-Z0-9!#$%&'*+\-.^_`|~:/]/.test(c)) {
        this.pos++;
      } else {
        break;
      }
    }
    return { type: 'token', value: this.input.slice(start, this.pos) };
  }

  /** バイトシーケンスを解析 (RFC 9651 §4.2.7) */
  private parseByteSequence(): SfBareItem | null {
    if (this.input[this.pos] !== ':') return null;
    this.pos++;
    const colonIndex = this.input.indexOf(':', this.pos);
    if (colonIndex === -1) return null;
    const b64 = this.input.slice(this.pos, colonIndex);
    this.pos = colonIndex + 1;
    const bytes = decodeBase64(b64);
    if (bytes === null) return null;
    return { type: 'binary', value: bytes };
  }

  /** ブール値を解析 (RFC 9651 §4.2.8) */
  private parseBoolean(): SfBareItem | null {
    if (this.input[this.pos] !== '?') return null;
    this.pos++;
    if (this.isEof()) return null;
    const c = this.input[this.pos++];
    if (c === '1') return { type: 'boolean', value: true };
    if (c === '0') return { type: 'boolean', value: false };
    return null;
  }

  /** 日付を解析 (RFC 9651 §4.2.9) */
  private parseDate(): SfBareItem | null {
    if (this.input[this.pos] !== '@') return null;
    this.pos++;
    const num = this.parseIntegerOrDecimal();
    if (num === null || num.type !== 'integer') return null;
    return { type: 'date', value: num.value };
  }

  /** ディスプレイ文字列を解析 (RFC 9651 §4.2.10) */
  private parseDisplayString(): SfBareItem | null {
    if (this.input[this.pos] !== '%' || this.pos + 1 >= this.len || this.input[this.pos + 1] !== '"') {
      return null;
    }
    this.pos += 2;
    const bytes: number[] = [];
    while (this.pos < this.len) {
      const c = this.input[this.pos++];
      if (c === '"') {
        const uint8 = new Uint8Array(bytes);
        try {
          const value = textDecoder.decode(uint8);
          return { type: 'displaystring', value };
        } catch {
          return null;
        }
      } else if (c === '%') {
        if (this.pos + 2 > this.len) return null;
        const h1 = this.input[this.pos++];
        const h2 = this.input[this.pos++];
        if (!/^[0-9a-f]{2}$/.test(h1 + h2)) return null;
        bytes.push(parseInt(h1 + h2, 16));
      } else {
        const code = c.charCodeAt(0);
        if (code <= 0x1f || code >= 0x7f) return null;
        bytes.push(code);
      }
    }
    return null; // 閉じ引用符なし
  }

  /** Bare Item を解析 (RFC 9651 §4.2.3.1) */
  parseBareItem(): SfBareItem | null {
    if (this.isEof()) return null;
    const c = this.input[this.pos];
    if (c === '-' || (c >= '0' && c <= '9')) {
      return this.parseIntegerOrDecimal();
    }
    if (c === '"') {
      return this.parseString();
    }
    if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c === '*') {
      return this.parseToken();
    }
    if (c === ':') {
      return this.parseByteSequence();
    }
    if (c === '?') {
      return this.parseBoolean();
    }
    if (c === '@') {
      return this.parseDate();
    }
    if (c === '%') {
      return this.parseDisplayString();
    }
    return null;
  }

  /** Item を解析 (RFC 9651 §4.2.3) */
  parseItem(): SfItem | null {
    const value = this.parseBareItem();
    if (value === null) return null;
    const params = this.parseParameters();
    if (params === null) return null;
    return { kind: 'item', value, params };
  }

  /** Inner List を解析 (RFC 9651 §4.2.1.2) */
  parseInnerList(): SfInnerList | null {
    if (this.input[this.pos] !== '(') return null;
    this.pos++;
    const items: SfItem[] = [];
    while (this.pos < this.len) {
      this.skipSP();
      if (this.pos < this.len && this.input[this.pos] === ')') {
        this.pos++;
        const params = this.parseParameters();
        if (params === null) return null;
        return { kind: 'innerlist', items, params };
      }
      const item = this.parseItem();
      if (item === null) return null;
      items.push(item);
      if (this.isEof()) return null;
      const next = this.input[this.pos];
      if (next !== ' ' && next !== ')') return null;
    }
    return null; // 閉じ括弧なし
  }
}

/**
 * ASCII 検証 (RFC 9651 §4.2 手順 1)
 */
function isAsciiString(s: string): boolean {
  for (let i = 0; i < s.length; i++) {
    if (s.charCodeAt(i) > 0x7f) {
      return false;
    }
  }
  return true;
}

/**
 * RFC 9651 Item の解析
 * 構文エラーや型不一致の場合は null を返す（例外は出さない）
 */
export function parseSfItem(input: string): SfItem | null {
  if (typeof input !== 'string' || !isAsciiString(input)) return null;
  try {
    const parser = new SfParser(input);
    parser.skipSP();
    if (parser.isEof()) return null;
    const item = parser.parseItem();
    if (item === null) return null;
    parser.skipSP();
    if (!parser.isEof()) return null;
    return item;
  } catch {
    return null;
  }
}

/**
 * RFC 9651 List の解析
 * 構文エラーや型不一致の場合は null を返す（例外は出さない）
 */
export function parseSfList(input: string): SfList | null {
  if (typeof input !== 'string' || !isAsciiString(input)) return null;
  try {
    const parser = new SfParser(input);
    parser.skipSP();
    if (parser.isEof()) return [];
    const members: SfMember[] = [];
    while (!parser.isEof()) {
      const member = parser.peek() === '(' ? parser.parseInnerList() : parser.parseItem();
      if (member === null) return null;
      members.push(member);
      parser.skipOWS();
      if (parser.isEof()) break;
      if (parser.consume() !== ',') return null;
      parser.skipOWS();
      if (parser.isEof()) return null; // 末尾のカンマはエラー
    }
    parser.skipSP();
    if (!parser.isEof()) return null;
    return members;
  } catch {
    return null;
  }
}

/**
 * RFC 9651 Dictionary の解析
 * 構文エラーや型不一致の場合は null を返す（例外は出さない）
 */
export function parseSfDictionary(input: string): SfDictionary | null {
  if (typeof input !== 'string' || !isAsciiString(input)) return null;
  try {
    const parser = new SfParser(input);
    parser.skipSP();
    if (parser.isEof()) return new Map();
    const dict: SfDictionary = new Map();
    while (!parser.isEof()) {
      const key = parser.parseKey();
      if (key === null) return null;
      let member: SfMember;
      if (parser.peek() === '=') {
        parser.consume(); // '=' を消費
        const m = parser.peek() === '(' ? parser.parseInnerList() : parser.parseItem();
        if (m === null) return null;
        member = m;
      } else {
        const params = parser.parseParameters();
        if (params === null) return null;
        member = { kind: 'item', value: { type: 'boolean', value: true }, params };
      }
      dict.set(key, member);
      parser.skipOWS();
      if (parser.isEof()) break;
      if (parser.consume() !== ',') return null;
      parser.skipOWS();
      if (parser.isEof()) return null; // 末尾のカンマはエラー
    }
    parser.skipSP();
    if (!parser.isEof()) return null;
    return dict;
  } catch {
    return null;
  }
}
