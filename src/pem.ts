// Strict PEM reader: only "CERTIFICATE" blocks are accepted. Any other block
// type (private keys, TRUSTED CERTIFICATE, CRLs) is an error rather than being
// skipped, so a mis-assembled bundle is reported instead of silently trusted.

export class PemError extends Error {
  readonly code: 'malformed_pem' | 'unexpected_pem_block' | 'too_many_certificates';
  constructor(code: PemError['code'], message: string) {
    super(message);
    this.name = 'PemError';
    this.code = code;
  }
}

const BEGIN = /^-----BEGIN ([A-Z0-9 ]+)-----$/;
const END = /^-----END ([A-Z0-9 ]+)-----$/;
const B64 = /^[A-Za-z0-9+/]*={0,2}$/;

export function parsePemCertificates(text: string, maxCount: number): Buffer[] {
  const out: Buffer[] = [];
  // Lines are scanned by offset; splitting a large bundle up front would
  // allocate one string per line before any limit is checked.
  let pos = 0;
  let i = 0;
  const more = () => pos < text.length;
  const next = () => {
    let end = text.indexOf('\n', pos);
    if (end < 0) end = text.length;
    const l = text.slice(pos, end).trim();
    pos = end + 1;
    i++;
    return l;
  };
  while (more()) {
    const line = next();
    if (line.startsWith('-----END')) throw new PemError('malformed_pem', `unexpected END line at line ${i}`);
    if (!line.startsWith('-----BEGIN')) continue; // explanatory text between blocks is allowed
    const m = BEGIN.exec(line);
    if (!m) throw new PemError('malformed_pem', `malformed BEGIN line at line ${i}`);
    if (m[1] !== 'CERTIFICATE') {
      throw new PemError('unexpected_pem_block', `PEM block of type "${m[1]}" at line ${i}; only CERTIFICATE is allowed`);
    }
    const startLine = i;
    const body: string[] = [];
    let closed = false;
    while (more()) {
      const l = next();
      const e = END.exec(l);
      if (e) {
        if (e[1] !== 'CERTIFICATE') throw new PemError('malformed_pem', `END line does not match BEGIN at line ${i}`);
        closed = true;
        break;
      }
      if (l.startsWith('-----')) throw new PemError('malformed_pem', `unexpected boundary at line ${i}`);
      if (l.includes(':')) throw new PemError('malformed_pem', `PEM headers are not allowed (line ${i})`);
      body.push(l);
    }
    if (!closed) throw new PemError('malformed_pem', `unterminated CERTIFICATE block starting at line ${startLine}`);
    const b64 = body.join('');
    if (b64.length === 0 || b64.length % 4 !== 0 || !B64.test(b64)) {
      throw new PemError('malformed_pem', `invalid base64 in CERTIFICATE block starting at line ${startLine}`);
    }
    const der = Buffer.from(b64, 'base64');
    if (der.toString('base64') !== b64) {
      throw new PemError('malformed_pem', `non-canonical base64 in CERTIFICATE block starting at line ${startLine}`);
    }
    out.push(der);
    if (out.length > maxCount) throw new PemError('too_many_certificates', `more than ${maxCount} certificates`);
  }
  return out;
}

export function toPem(der: Uint8Array): string {
  const b64 = Buffer.from(der).toString('base64');
  return `-----BEGIN CERTIFICATE-----\n${b64.replace(/.{1,64}/g, '$&\n')}-----END CERTIFICATE-----\n`;
}
