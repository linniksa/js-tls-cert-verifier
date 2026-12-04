// Strict DER reader (X.690 DER subset used by RFC 5280).
// Only structure is parsed here; no cryptography.

export class DerError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'DerError';
  }
}

export const CLASS_UNIVERSAL = 0;
export const CLASS_CONTEXT = 2;

export const TAG_BOOLEAN = 0x01;
export const TAG_INTEGER = 0x02;
export const TAG_BIT_STRING = 0x03;
export const TAG_OCTET_STRING = 0x04;
export const TAG_NULL = 0x05;
export const TAG_OID = 0x06;
export const TAG_UTC_TIME = 0x17;
export const TAG_GENERALIZED_TIME = 0x18;
export const TAG_SEQUENCE = 0x30; // constructed universal 16
export const TAG_SET = 0x31;

export interface Tlv {
  /** Full identifier octet (class | constructed | number). Only low-tag-number form is accepted. */
  tag: number;
  cls: number;
  constructed: boolean;
  number: number;
  /** Offset of the identifier octet in the underlying buffer. */
  start: number;
  /** Offset of the first content octet. */
  contentStart: number;
  /** Offset after the last content octet. */
  end: number;
}

/** A cursor over a byte range of a buffer. */
export class DerReader {
  readonly buf: Uint8Array;
  pos: number;
  readonly limit: number;

  constructor(buf: Uint8Array, start = 0, limit = buf.length) {
    this.buf = buf;
    this.pos = start;
    this.limit = limit;
  }

  static of(buf: Uint8Array, tlv: Tlv): DerReader {
    return new DerReader(buf, tlv.contentStart, tlv.end);
  }

  empty(): boolean {
    return this.pos >= this.limit;
  }

  peekTag(): number | undefined {
    return this.empty() ? undefined : this.buf[this.pos];
  }

  read(): Tlv {
    const start = this.pos;
    if (start >= this.limit) throw new DerError('unexpected end of data');
    const tag = this.buf[start];
    if ((tag & 0x1f) === 0x1f) throw new DerError('high tag number form is not supported');
    let p = start + 1;
    if (p >= this.limit) throw new DerError('truncated length');
    const first = this.buf[p++];
    let length: number;
    if (first < 0x80) {
      length = first;
    } else if (first === 0x80) {
      throw new DerError('indefinite length is not allowed in DER');
    } else {
      const n = first & 0x7f;
      if (n > 4) throw new DerError('length too large');
      if (p + n > this.limit) throw new DerError('truncated length');
      if (this.buf[p] === 0) throw new DerError('non-minimal length encoding');
      length = 0;
      for (let i = 0; i < n; i++) length = length * 256 + this.buf[p++];
      if (length < 0x80) throw new DerError('non-minimal length encoding');
    }
    const end = p + length;
    if (end > this.limit) throw new DerError('content exceeds enclosing element');
    this.pos = end;
    return {
      tag,
      cls: tag >> 6,
      constructed: (tag & 0x20) !== 0,
      number: tag & 0x1f,
      start,
      contentStart: p,
      end,
    };
  }

  expect(tag: number, what: string): Tlv {
    if (this.peekTag() !== tag) throw new DerError(`expected ${what}`);
    return this.read();
  }

  /** Reads an element if its identifier equals `tag`. */
  optional(tag: number): Tlv | undefined {
    return this.peekTag() === tag ? this.read() : undefined;
  }

  finish(what: string): void {
    if (!this.empty()) throw new DerError(`trailing data in ${what}`);
  }
}

export function content(buf: Uint8Array, t: Tlv): Uint8Array {
  return buf.subarray(t.contentStart, t.end);
}

export function whole(buf: Uint8Array, t: Tlv): Uint8Array {
  return buf.subarray(t.start, t.end);
}

export function parseBoolean(buf: Uint8Array, t: Tlv): boolean {
  if (t.end - t.contentStart !== 1) throw new DerError('invalid BOOLEAN');
  const v = buf[t.contentStart];
  if (v === 0x00) return false;
  if (v === 0xff) return true;
  throw new DerError('non-DER BOOLEAN');
}

/** Validates INTEGER minimal encoding and returns the content bytes. */
export function integerBytes(buf: Uint8Array, t: Tlv): Uint8Array {
  const c = content(buf, t);
  if (c.length === 0) throw new DerError('empty INTEGER');
  if (c.length > 1) {
    if ((c[0] === 0x00 && (c[1] & 0x80) === 0) || (c[0] === 0xff && (c[1] & 0x80) !== 0)) {
      throw new DerError('non-minimal INTEGER');
    }
  }
  return c;
}

/** Non-negative INTEGER that fits a safe JS integer. */
export function parseSmallUint(buf: Uint8Array, t: Tlv): number {
  const c = integerBytes(buf, t);
  if (c[0] & 0x80) throw new DerError('negative INTEGER');
  if (c.length > 7) throw new DerError('INTEGER too large');
  let v = 0;
  for (const b of c) v = v * 256 + b;
  if (!Number.isSafeInteger(v)) throw new DerError('INTEGER too large');
  return v;
}

export function parseOid(buf: Uint8Array, t: Tlv): string {
  const c = content(buf, t);
  if (c.length === 0) throw new DerError('empty OID');
  // Real OIDs are short; the cap keeps BigInt arc decoding cheap (DoS guard).
  if (c.length > 64) throw new DerError('OID too long');
  if (c[c.length - 1] & 0x80) throw new DerError('truncated OID');
  const arcs: bigint[] = [];
  let v = 0n;
  let fresh = true;
  for (const b of c) {
    if (fresh && b === 0x80) throw new DerError('non-minimal OID arc');
    v = (v << 7n) | BigInt(b & 0x7f);
    fresh = false;
    if ((b & 0x80) === 0) {
      arcs.push(v);
      v = 0n;
      fresh = true;
    }
  }
  const first = arcs[0];
  const head = first < 40n ? [0n, first] : first < 80n ? [1n, first - 40n] : [2n, first - 80n];
  return [...head, ...arcs.slice(1)].join('.');
}

/** Returns BIT STRING payload; `unusedBits` is validated per DER. */
export function parseBitString(buf: Uint8Array, t: Tlv): { bytes: Uint8Array; unusedBits: number } {
  const c = content(buf, t);
  if (c.length === 0) throw new DerError('empty BIT STRING');
  const unused = c[0];
  if (unused > 7) throw new DerError('invalid BIT STRING');
  if (c.length === 1 && unused !== 0) throw new DerError('invalid BIT STRING');
  if (unused !== 0 && (c[c.length - 1] & ((1 << unused) - 1)) !== 0) {
    throw new DerError('non-DER BIT STRING padding');
  }
  return { bytes: c.subarray(1), unusedBits: unused };
}

export function isIA5(bytes: Uint8Array): boolean {
  for (const b of bytes) if (b > 0x7f) return false;
  return true;
}

export function ascii(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('latin1');
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) if (a[i] !== b[i]) return false;
  return true;
}

export function hex(bytes: Uint8Array): string {
  return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString('hex');
}

/**
 * UTCTime YYMMDDHHMMSSZ (years 1950–2049) or GeneralizedTime YYYYMMDDHHMMSSZ,
 * the RFC 5280 §4.1.2.5 profile. Returns ms. Deliberately narrower than Go's
 * parser, which also accepts some UTCTimes without seconds or with offsets.
 */
export function parseTime(buf: Uint8Array, t: Tlv): number {
  const s = ascii(content(buf, t));
  let m: RegExpExecArray | null;
  let year: number;
  if (t.tag === TAG_UTC_TIME && (m = /^(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s))) {
    year = Number(m[1]);
    year += year < 50 ? 2000 : 1900;
  } else if (t.tag === TAG_GENERALIZED_TIME && (m = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(s))) {
    year = Number(m[1]);
  } else {
    throw new DerError('malformed time');
  }
  const [mo, d, h, mi, se] = m.slice(2).map(Number);
  const r = new Date(Date.UTC(2000, mo - 1, d, h, mi, se));
  r.setUTCFullYear(year, mo - 1, d); // Date.UTC maps years 0–99 to 1900–1999
  const ms = r.getTime();
  if (year < 0 || r.getUTCFullYear() !== year || r.getUTCMonth() !== mo - 1 || r.getUTCDate() !== d || r.getUTCHours() !== h || r.getUTCMinutes() !== mi || r.getUTCSeconds() !== se) {
    throw new DerError('invalid time');
  }
  return ms;
}
