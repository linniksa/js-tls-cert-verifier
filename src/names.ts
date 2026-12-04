// Name helpers ported from Go crypto/x509 (go1.27.4).
// Copyright 2011 The Go Authors. BSD-3-Clause, see NOTICE.

/** Port of parser.go: domainNameValid. */
export function domainNameValid(s: string, constraint: boolean): boolean {
  if (s.length === 0) return true;
  if (s[s.length - 1] === '.') return false;
  if (constraint && s[0] === '.') s = s.slice(1);
  let lastDot = -1;
  for (let i = 0; i <= s.length; i++) {
    if (i < s.length) {
      const c = s.charCodeAt(i);
      if (c < 33 || c > 126) return false;
    }
    if (i === s.length || s[i] === '.') {
      let labelLen = i;
      if (lastDot >= 0) labelLen -= lastDot + 1;
      if (labelLen === 0) return false;
      lastDot = i;
    }
  }
  return true;
}

export interface Mailbox {
  local: string;
  domain: string;
}

/** Port of verify.go: parseRFC2821Mailbox. */
export function parseRFC2821Mailbox(input: string): Mailbox | undefined {
  if (input.length === 0) return undefined;
  let i = 0;
  const local: number[] = [];
  const at = (k: number) => input.charCodeAt(k);
  if (input[0] === '"') {
    i = 1;
    for (;;) {
      if (i >= input.length) return undefined;
      const c = at(i++);
      if (c === 0x22) break;
      if (c === 0x5c) {
        if (i >= input.length) return undefined;
        const n = at(i);
        if (n === 11 || n === 12 || (n >= 1 && n <= 9) || (n >= 14 && n <= 127)) {
          local.push(n);
          i++;
        } else {
          return undefined;
        }
      } else if (
        c === 11 || c === 12 || c === 32 || c === 33 || c === 127 ||
        (c >= 1 && c <= 8) || (c >= 14 && c <= 31) || (c >= 35 && c <= 91) || (c >= 93 && c <= 126)
      ) {
        local.push(c);
      } else {
        return undefined;
      }
    }
  } else {
    while (i < input.length) {
      const c = at(i);
      if (c === 0x5c) {
        i++;
        if (i >= input.length) return undefined;
        // Go uses `fallthrough`, which appends the escaped byte unconditionally.
        local.push(at(i));
        i++;
        continue;
      }
      if (!isAtext(c)) break;
      local.push(c);
      i++;
    }
    if (local.length === 0) return undefined;
    const ls = Buffer.from(local).toString('latin1');
    if (ls[0] === '.' || ls[ls.length - 1] === '.' || ls.includes('..')) return undefined;
  }
  if (i >= input.length || input[i] !== '@') return undefined;
  const domain = input.slice(i + 1);
  if (!domainNameValid(domain, false)) return undefined;
  if (domain.includes('@')) return undefined;
  return { local: Buffer.from(local).toString('latin1'), domain };
}

function isAtext(c: number): boolean {
  return (
    (c >= 0x30 && c <= 0x39) || (c >= 0x61 && c <= 0x7a) || (c >= 0x41 && c <= 0x5a) ||
    '!#$%&\'*+-/=?^_`{|}~.'.includes(String.fromCharCode(c))
  );
}

/** ASCII-only lower-casing (RFC 6125 §6.4.1), like Go's toLowerCaseASCII. */
export function toLowerASCII(s: string): string {
  return s.replace(/[A-Z]/g, (c) => String.fromCharCode(c.charCodeAt(0) + 32));
}
