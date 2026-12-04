// Minimal DER editing for parser regression tests. Edited certificates keep
// their original signature, so they are only meaningful where the property
// under test is decided before (or independently of) signature verification.
import { pem } from './fixtures.ts';

export type Node = [tag: number, body: Buffer];

export function tlv(tag: number, body: Buffer): Buffer {
  const n = body.length;
  const len = n < 128 ? [n] : n < 256 ? [0x81, n] : [0x82, n >> 8, n & 0xff];
  return Buffer.concat([Buffer.from([tag, ...len]), body]);
}

export function children(buf: Buffer): Node[] {
  const out: Node[] = [];
  for (let i = 0; i < buf.length; ) {
    let len = buf[i + 1];
    let hdr = 2;
    if (len & 0x80) {
      const k = len & 0x7f;
      len = buf.subarray(i + 2, i + 2 + k).reduce((a, b) => a * 256 + b, 0);
      hdr += k;
    }
    out.push([buf[i], buf.subarray(i + hdr, i + hdr + len)]);
    i += hdr + len;
  }
  return out;
}

const join = (nodes: Node[]) => Buffer.concat(nodes.map(([t, b]) => tlv(t, b)));

export const derOf = (name: string) => Buffer.from(pem(name).split('\n').slice(1, -2).join(''), 'base64');

/** Rewrites the TBSCertificate fields of a fixture; the signature is left as is. */
export function editTbs(name: string, edit: (fields: Node[]) => void): Buffer {
  const [[, certBody]] = children(derOf(name));
  const [[, tbsBody], sigAlg, sig] = children(certBody);
  const fields = children(tbsBody);
  edit(fields);
  return tlv(0x30, Buffer.concat([tlv(0x30, join(fields)), tlv(...sigAlg), tlv(...sig)]));
}

/** Replaces (or adds) the extension with DER-encoded OID `oid`. */
export function withExtension(name: string, oid: string, critical: boolean, value: Buffer): Buffer {
  return editTbs(name, (fields) => {
    const last = fields[fields.length - 1];
    const [[, exts]] = children(last[1]);
    const oidTlv = Buffer.from(oid, 'hex');
    const kept = children(exts).filter(([, b]) => !b.subarray(0, oidTlv.length).equals(oidTlv));
    const ext = tlv(0x30, Buffer.concat([oidTlv, critical ? Buffer.from('0101ff', 'hex') : Buffer.alloc(0), tlv(0x04, value)]));
    last[1] = tlv(0x30, Buffer.concat([join(kept), ext]));
  });
}

export const OIDS = {
  keyUsage: '0603551d0f',
  certificatePolicies: '0603551d20',
  authorityInfoAccess: '06082b06010505070101',
  nameConstraints: '0603551d1e',
};
