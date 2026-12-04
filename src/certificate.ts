// Certificate model. node:crypto X509Certificate parses and validates the
// structure and provides validity dates, the signature algorithm OID, the
// public key, EKU, the CA flag and hostname/IP matching. The DER reader is
// used only for what node:crypto does not expose (see docs/UPSTREAM_MAP.md,
// "Gaps in node:crypto"): raw issuer/subject bytes, extension criticality,
// basicConstraints pathLen, keyUsage bits, nameConstraints, SAN entries for
// constraints, key identifiers, policy constraints, signature parameters. Extension handling follows
// Go crypto/x509 parser.go (go1.27.4), BSD-3-Clause, see NOTICE.

import { X509Certificate, type KeyObject } from 'node:crypto';
import { isIP } from 'node:net';
import {
  DerError, DerReader, TAG_BIT_STRING, TAG_BOOLEAN, TAG_INTEGER, TAG_OCTET_STRING, TAG_OID,
  TAG_SEQUENCE, TAG_SET, ascii, bytesEqual, content, integerBytes,
  isIA5, parseBitString, parseBoolean, parseOid, parseSmallUint, parseTime, whole, type Tlv,
} from './der.ts';
import { OID } from './oids.ts';
import { domainNameValid, parseRFC2821Mailbox } from './names.ts';

export class CertificateParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'CertificateParseError';
  }
}

export interface IPNet {
  ip: Uint8Array;
  mask: Uint8Array;
}

export interface GeneralNames {
  dns: string[];
  emails: string[];
  ips: Uint8Array[];
  uris: string[];
  /** Host part of each URI (lower-cased later by constraint checks); '' when absent. */
  uriHosts: string[];
}

export interface NameConstraints {
  critical: boolean;
  permittedDNS: string[];
  excludedDNS: string[];
  permittedIP: IPNet[];
  excludedIP: IPNet[];
  permittedEmail: string[];
  excludedEmail: string[];
  permittedURI: string[];
  excludedURI: string[];
}

export interface Extension {
  oid: string;
  critical: boolean;
  value: Uint8Array;
}

export interface ParsedCertificate {
  der: Buffer;
  x509: X509Certificate;
  /** SHA-256 of the DER, hex. */
  fingerprint256: string;
  subject: string;
  issuer: string;
  version: number;
  serialHex: string;
  tbs: Uint8Array;
  signatureAlgorithm: { oid: string; params: Uint8Array | undefined };
  signature: Uint8Array;
  rawIssuer: Uint8Array;
  rawSubject: Uint8Array;
  /** emailAddress attributes of the subject DN (RFC 5280 §4.2.1.10, used when there is no SAN). */
  subjectEmails: string[];
  notBefore: number;
  notAfter: number;
  spki: Uint8Array;
  /** undefined when node:crypto cannot load the key (unsupported algorithm). */
  publicKey: KeyObject | undefined;
  extensions: Extension[];
  basicConstraintsValid: boolean;
  isCA: boolean;
  /** -1 when absent. */
  maxPathLen: number;
  /** Bit mask (see KU), undefined when the extension is absent. */
  keyUsage: number | undefined;
  /** OIDs, undefined when the extension is absent. */
  extKeyUsage: string[] | undefined;
  san: GeneralNames | undefined;
  /** Raw SAN extension value, for loop detection. */
  rawSAN: Uint8Array | undefined;
  nameConstraints: NameConstraints | undefined;
  subjectKeyId: Uint8Array | undefined;
  authorityKeyId: Uint8Array | undefined;
  /** requireExplicitPolicy from policyConstraints, -1 when absent. */
  requireExplicitPolicy: number;
  policyMappingsUseAnyPolicy: boolean;
  unhandledCriticalExtensions: string[];
}

function fail(msg: string): never {
  throw new CertificateParseError(msg);
}

export function parseCertificate(input: Uint8Array, maxBytes: number): ParsedCertificate {
  if (input.length === 0) fail('empty certificate');
  if (input.length > maxBytes) fail(`certificate is larger than ${maxBytes} bytes`);
  const der = Buffer.from(input);
  let x509: X509Certificate;
  try {
    x509 = new X509Certificate(der);
  } catch (e) {
    fail(`node:crypto rejected the certificate: ${(e as Error).message}`);
  }
  // X509Certificate accepts PEM anywhere in the buffer before trying DER, so
  // DER carrying an embedded PEM block would be read as a different
  // certificate by node:crypto and by the DER reader below.
  if (!x509.raw.equals(der)) fail('node:crypto parsed different bytes than the DER input');
  try {
    return parseStructure(der, x509);
  } catch (e) {
    if (e instanceof DerError) fail(`malformed certificate: ${e.message}`);
    throw e;
  }
}

function parseAlgorithm(buf: Uint8Array, t: Tlv): { oid: string; params: Uint8Array | undefined } {
  const r = DerReader.of(buf, t);
  const oid = parseOid(buf, r.expect(TAG_OID, 'algorithm OID'));
  const params = r.empty() ? undefined : whole(buf, r.read());
  r.finish('AlgorithmIdentifier');
  return { oid, params };
}

function parseStructure(der: Buffer, x509: X509Certificate): ParsedCertificate {
  const top = new DerReader(der);
  const certT = top.expect(TAG_SEQUENCE, 'Certificate');
  top.finish('certificate');
  const cert = DerReader.of(der, certT);
  const tbsT = cert.expect(TAG_SEQUENCE, 'TBSCertificate');
  const outerAlgT = cert.expect(TAG_SEQUENCE, 'signatureAlgorithm');
  const sigT = cert.expect(TAG_BIT_STRING, 'signature');
  cert.finish('Certificate');

  const sigBits = parseBitString(der, sigT);
  if (sigBits.unusedBits !== 0) fail('signature has unused bits');

  const tbs = DerReader.of(der, tbsT);
  let version = 1;
  const verT = tbs.optional(0xa0);
  if (verT) {
    const vr = DerReader.of(der, verT);
    const v = parseSmallUint(der, vr.expect(TAG_INTEGER, 'version'));
    vr.finish('version');
    if (v === 0) fail('explicitly encoded default version');
    if (v > 2) fail('invalid version');
    version = v + 1;
  }
  const serialT = tbs.expect(TAG_INTEGER, 'serialNumber');
  const serial = integerBytes(der, serialT);
  if (serial[0] & 0x80) fail('negative serial number');
  const innerAlgT = tbs.expect(TAG_SEQUENCE, 'signature');
  if (!bytesEqual(whole(der, innerAlgT), whole(der, outerAlgT))) {
    fail('inner and outer signature algorithm identifiers do not match');
  }
  const issuerT = tbs.expect(TAG_SEQUENCE, 'issuer');
  const validityT = tbs.expect(TAG_SEQUENCE, 'validity');
  const subjectT = tbs.expect(TAG_SEQUENCE, 'subject');
  const spkiT = tbs.expect(TAG_SEQUENCE, 'subjectPublicKeyInfo');
  if (tbs.optional(0x81)) { if (version < 2) fail('issuerUniqueID in v1 certificate'); }
  if (tbs.optional(0x82)) { if (version < 2) fail('subjectUniqueID in v1 certificate'); }
  const extsT = tbs.optional(0xa3);
  tbs.finish('TBSCertificate');

  // Validity is read here, not from node:crypto: older Node 24 releases do not
  // report a failed time conversion, so a malformed date could become a
  // finite timestamp.
  const vr = DerReader.of(der, validityT);
  const notBefore = parseTime(der, vr.read());
  const notAfter = parseTime(der, vr.read());
  vr.finish('validity');

  const spki = whole(der, spkiT);
  {
    // Go parser.go parsePublicKey: EC keys must use the namedCurve encoding.
    const sr = DerReader.of(der, spkiT);
    const alg = parseAlgorithm(der, sr.expect(TAG_SEQUENCE, 'SPKI algorithm'));
    sr.expect(TAG_BIT_STRING, 'subjectPublicKey');
    sr.finish('SubjectPublicKeyInfo');
    if (alg.oid === '1.2.840.10045.2.1' && (alg.params === undefined || alg.params[0] !== TAG_OID)) {
      fail('invalid ECDSA parameters (explicit curves are not allowed)');
    }
    // Go parser.go parsePublicKey: rsaEncryption parameters must be NULL.
    if (alg.oid === '1.2.840.113549.1.1.1' && !(alg.params?.length === 2 && alg.params[0] === 0x05 && alg.params[1] === 0)) {
      fail('RSA key missing NULL parameters');
    }
  }
  let publicKey: KeyObject | undefined;
  try {
    publicKey = x509.publicKey;
  } catch {
    publicKey = undefined;
  }

  const out: ParsedCertificate = {
    der,
    x509,
    fingerprint256: x509.fingerprint256.replace(/:/g, '').toLowerCase(),
    subject: x509.subject,
    issuer: x509.issuer,
    version,
    serialHex: Buffer.from(serial).toString('hex'),
    tbs: whole(der, tbsT),
    signatureAlgorithm: { oid: x509.signatureAlgorithmOid, params: parseAlgorithm(der, outerAlgT).params },
    signature: sigBits.bytes,
    rawIssuer: whole(der, issuerT),
    rawSubject: whole(der, subjectT),
    subjectEmails: subjectEmails(der, subjectT),
    notBefore,
    notAfter,
    spki,
    publicKey,
    extensions: [],
    basicConstraintsValid: false,
    isCA: false,
    maxPathLen: -1,
    keyUsage: undefined,
    extKeyUsage: undefined,
    san: undefined,
    rawSAN: undefined,
    nameConstraints: undefined,
    subjectKeyId: undefined,
    authorityKeyId: undefined,
    requireExplicitPolicy: -1,
    policyMappingsUseAnyPolicy: false,
    unhandledCriticalExtensions: [],
  };

  if (extsT) {
    if (version !== 3) fail('extensions in a non-v3 certificate');
    const er = DerReader.of(der, extsT);
    const seqT = er.expect(TAG_SEQUENCE, 'Extensions');
    er.finish('extensions wrapper');
    const list = DerReader.of(der, seqT);
    if (list.empty()) fail('empty extensions');
    const seen = new Set<string>();
    while (!list.empty()) {
      const r = DerReader.of(der, list.expect(TAG_SEQUENCE, 'Extension'));
      const oid = parseOid(der, r.expect(TAG_OID, 'extnID'));
      let critical = false;
      const critT = r.optional(TAG_BOOLEAN);
      if (critT) {
        critical = parseBoolean(der, critT);
        if (!critical) fail('explicitly encoded default critical=FALSE');
      }
      const value = content(der, r.expect(TAG_OCTET_STRING, 'extnValue'));
      r.finish('Extension');
      if (seen.has(oid)) fail(`duplicate extension ${oid}`);
      seen.add(oid);
      out.extensions.push({ oid, critical, value });
    }
    processExtensions(out);
  }
  return out;
}

function single(value: Uint8Array, tag: number, what: string): Tlv {
  const r = new DerReader(value);
  const t = r.expect(tag, what);
  r.finish(what);
  return t;
}

function processExtensions(out: ParsedCertificate): void {
  const hasEKU = out.extensions.some((e) => e.oid === OID.extKeyUsage);
  for (const e of out.extensions) {
    let unhandled = false;
    const v = e.value;
    switch (e.oid) {
      case OID.keyUsage: {
        const bits = parseBitString(v, single(v, TAG_BIT_STRING, 'keyUsage'));
        let mask = 0;
        for (let i = 0; i < bits.bytes.length && i < 2; i++) {
          for (let b = 0; b < 8; b++) if (bits.bytes[i] & (0x80 >> b)) mask |= 1 << (i * 8 + b);
        }
        // RFC 5280 §4.2.1.3 (and Chromium ParseKeyUsage): at least one bit is set.
        if (mask === 0) fail('empty keyUsage');
        out.keyUsage = mask;
        break;
      }
      case OID.basicConstraints: {
        const r = DerReader.of(v, single(v, TAG_SEQUENCE, 'basicConstraints'));
        const caT = r.optional(TAG_BOOLEAN);
        out.isCA = caT ? parseBoolean(v, caT) : false;
        const plT = r.optional(TAG_INTEGER);
        if (plT) {
          const bytes = integerBytes(v, plT);
          if (bytes[0] & 0x80) fail('invalid basic constraints');
          out.maxPathLen = parseSmallUint(v, plT);
        }
        r.finish('basicConstraints');
        out.basicConstraintsValid = true;
        break;
      }
      case OID.subjectAltName: {
        out.san = parseGeneralNames(v);
        out.rawSAN = v;
        const s = out.san;
        if (s.dns.length + s.emails.length + s.ips.length + s.uris.length === 0) unhandled = true;
        break;
      }
      case OID.nameConstraints:
        unhandled = parseNameConstraints(out, e);
        break;
      case OID.authorityKeyIdentifier: {
        if (e.critical) fail('authority key identifier incorrectly marked critical');
        const r = DerReader.of(v, single(v, TAG_SEQUENCE, 'authorityKeyIdentifier'));
        const kid = r.optional(0x80);
        if (kid) out.authorityKeyId = content(v, kid);
        break;
      }
      case OID.subjectKeyIdentifier: {
        if (e.critical) fail('subject key identifier incorrectly marked critical');
        out.subjectKeyId = content(v, single(v, TAG_OCTET_STRING, 'subjectKeyIdentifier'));
        break;
      }
      case OID.extKeyUsage: {
        // Values come from node:crypto (X509Certificate.keyUsage).
        const list = out.x509.keyUsage;
        if (!Array.isArray(list) || list.length === 0) fail('empty or unreadable extended key usage');
        out.extKeyUsage = [...list];
        break;
      }
      case OID.certificatePolicies: {
        const r = DerReader.of(v, single(v, TAG_SEQUENCE, 'certificatePolicies'));
        if (r.empty()) fail('empty certificatePolicies');
        const ids = new Set<string>();
        while (!r.empty()) {
          const pi = DerReader.of(v, r.expect(TAG_SEQUENCE, 'PolicyInformation'));
          const id = parseOid(v, pi.expect(TAG_OID, 'policyIdentifier'));
          if (ids.has(id)) fail(`duplicate certificate policy ${id}`); // Go
          ids.add(id);
          const qs = pi.optional(TAG_SEQUENCE);
          pi.finish('PolicyInformation');
          if (!qs) continue;
          const qr = DerReader.of(v, qs);
          if (qr.empty()) fail('empty policyQualifiers');
          while (!qr.empty()) {
            const q = DerReader.of(v, qr.expect(TAG_SEQUENCE, 'PolicyQualifierInfo'));
            const qid = parseOid(v, q.expect(TAG_OID, 'policyQualifierId'));
            const qv = q.read();
            q.finish('PolicyQualifierInfo');
            if (qid === OID.qtCPS && qv.tag !== 0x16) fail('CPS qualifier is not an IA5String');
            if (qid === OID.qtUserNotice && qv.tag !== TAG_SEQUENCE) fail('UserNotice qualifier is not a SEQUENCE');
            // Chromium: a critical extension may only carry CPS and UserNotice qualifiers.
            if (e.critical && qid !== OID.qtCPS && qid !== OID.qtUserNotice) unhandled = true;
          }
        }
        break;
      }
      case OID.policyMappings: {
        const r = DerReader.of(v, single(v, TAG_SEQUENCE, 'policyMappings'));
        while (!r.empty()) {
          const m = DerReader.of(v, r.expect(TAG_SEQUENCE, 'PolicyMapping'));
          const a = parseOid(v, m.expect(TAG_OID, 'issuerDomainPolicy'));
          const b = parseOid(v, m.expect(TAG_OID, 'subjectDomainPolicy'));
          m.finish('PolicyMapping');
          if (a === OID.anyPolicy || b === OID.anyPolicy) out.policyMappingsUseAnyPolicy = true;
        }
        break;
      }
      case OID.policyConstraints: {
        const r = DerReader.of(v, single(v, TAG_SEQUENCE, 'policyConstraints'));
        const req = r.optional(0x80);
        if (req) out.requireExplicitPolicy = parseSmallUint(v, req);
        const inh = r.optional(0x81);
        if (inh) parseSmallUint(v, inh);
        r.finish('policyConstraints');
        break;
      }
      case OID.inhibitAnyPolicy:
        parseSmallUint(v, single(v, TAG_INTEGER, 'inhibitAnyPolicy'));
        break;
      case OID.authorityInfoAccess: {
        if (e.critical) fail('authority info access incorrectly marked critical');
        // Structure only, as Go: SEQUENCE OF AccessDescription { OID, GeneralName }.
        const r = DerReader.of(v, single(v, TAG_SEQUENCE, 'authorityInfoAccess'));
        if (r.empty()) fail('empty authority info access');
        while (!r.empty()) {
          const ad = DerReader.of(v, r.expect(TAG_SEQUENCE, 'AccessDescription'));
          parseOid(v, ad.expect(TAG_OID, 'accessMethod'));
          checkGeneralNameForm(ad.read(), 'accessLocation');
          ad.finish('AccessDescription');
        }
        break;
      }
      case OID.msApplicationPolicies:
        // Chromium: may be ignored when extendedKeyUsage is also present.
        if (!hasEKU) unhandled = true;
        break;
      default:
        // Includes critical CRL distribution points, which Go accepts and
        // Chromium rejects: no revocation is processed here, so fail closed.
        unhandled = true;
    }
    if (e.critical && unhandled) out.unhandledCriticalExtensions.push(e.oid);
  }
}

function parseURIHost(uri: string): string {
  // WHATWG URL (Node built-in) instead of Go's net/url; '' when there is no
  // host. WHATWG repairs "https:host/x" into a URL with a host, so the
  // authority must be present in the signed string itself.
  const m = /^[a-z][a-z0-9+.-]*:\/\/([^/?#]*)/i.exec(uri);
  if (!m) return '';
  const authority = m[1].slice(m[1].lastIndexOf('@') + 1); // drop userinfo
  const host = authority.startsWith('[') ? authority.slice(0, authority.indexOf(']') + 1) : authority.replace(/:[0-9]*$/, '');
  if (host.length === 0) return ''; // e.g. "https:///example.com/" (WHATWG would take the host from the path)
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    fail(`cannot parse URI ${JSON.stringify(uri)}`);
  }
  // Any normalization (percent-decoding, IDNA, IPv4 forms) means the signed
  // host is not the one WHATWG reports; treat it as having no usable host.
  return u.hostname === host.toLowerCase() ? u.hostname : '';
}

function parseGeneralNames(v: Uint8Array): GeneralNames {
  const r = DerReader.of(v, single(v, TAG_SEQUENCE, 'GeneralNames'));
  if (r.empty()) fail('empty subject alternative names');
  const out: GeneralNames = { dns: [], emails: [], ips: [], uris: [], uriHosts: [] };
  while (!r.empty()) {
    const t = r.read();
    const data = content(v, t);
    // Go parser.go forEachSAN dispatches on tag^0x80 and ignores the rest.
    // Hostname matching here is done by node:crypto, a second parser, so any
    // GeneralName whose form it might read differently is rejected instead
    // of ignored: [0] [3] [4] [5] must be constructed, [1] [2] [6] [7] [8]
    // primitive, and nothing above [8] exists.
    checkGeneralNameForm(t, 'subjectAltName');
    switch (t.tag ^ 0x80) {
      case 1:
        if (!isIA5(data)) fail('SAN rfc822Name is malformed');
        out.emails.push(ascii(data));
        break;
      case 2:
        if (!isIA5(data)) fail('SAN dNSName is malformed');
        out.dns.push(ascii(data));
        break;
      case 6: {
        if (!isIA5(data)) fail('SAN uniformResourceIdentifier is malformed');
        const uri = ascii(data);
        const host = parseURIHost(uri);
        if (host.length > 0 && !domainNameValid(host, false)) fail(`cannot parse URI ${JSON.stringify(uri)}: invalid domain`);
        out.uris.push(uri);
        out.uriHosts.push(host);
        break;
      }
      case 7:
        if (data.length === 16 && isIPv4Mapped(data)) fail('SAN iPAddress contains IPv4-mapped IPv6 address');
        if (data.length !== 4 && data.length !== 16) fail(`cannot parse IP address of length ${data.length}`);
        out.ips.push(data);
        break;
      default:
        // otherName, x400Address, directoryName, ediPartyName, registeredID: not used for matching.
        break;
    }
  }
  return out;
}

/**
 * GeneralName tags [0]–[8]; [0] [3] [4] [5] constructed, the rest primitive.
 * Checked before a name is interpreted or skipped, so a malformed form can
 * neither be read differently by node:crypto nor silently dropped.
 */
function checkGeneralNameForm(t: Tlv, where: string): void {
  if (t.cls !== 2 || t.number > 8 || t.constructed !== [0, 3, 4, 5].includes(t.number)) {
    fail(`malformed GeneralName in ${where}`);
  }
}

const OID_EMAIL_ADDRESS = '1.2.840.113549.1.9.1';

function subjectEmails(der: Uint8Array, subjectT: Tlv): string[] {
  const out: string[] = [];
  const rdns = DerReader.of(der, subjectT);
  while (!rdns.empty()) {
    const set = DerReader.of(der, rdns.expect(TAG_SET, 'RelativeDistinguishedName'));
    while (!set.empty()) {
      const atv = DerReader.of(der, set.expect(TAG_SEQUENCE, 'AttributeTypeAndValue'));
      const type = parseOid(der, atv.expect(TAG_OID, 'attribute type'));
      const value = atv.read();
      atv.finish('AttributeTypeAndValue');
      if (type !== OID_EMAIL_ADDRESS) continue;
      // Kept even if malformed: it then fails to parse as a mailbox, which only
      // matters (and then rejects) when email constraints apply.
      const data = content(der, value);
      out.push(isIA5(data) ? ascii(data) : '');
    }
  }
  return out;
}

export function isIPv4Mapped(ip: Uint8Array): boolean {
  for (let i = 0; i < 10; i++) if (ip[i] !== 0) return false;
  return ip[10] === 0xff && ip[11] === 0xff;
}

function isValidIPMask(mask: Uint8Array): boolean {
  let seenZero = false;
  for (const b of mask) {
    if (seenZero) {
      if (b !== 0) return false;
      continue;
    }
    if ([0x00, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe].includes(b)) seenZero = true;
    else if (b !== 0xff) return false;
  }
  return true;
}

/** Port of parser.go: parseNameConstraintsExtension. Returns `unhandled`. */
function parseNameConstraints(out: ParsedCertificate, e: Extension): boolean {
  const v = e.value;
  const r = DerReader.of(v, single(v, TAG_SEQUENCE, 'NameConstraints'));
  const permT = r.optional(0xa0);
  const exclT = r.optional(0xa1);
  r.finish('NameConstraints');
  if (!permT && !exclT) fail('empty name constraints extension');
  // GeneralSubtrees is SIZE (1..MAX): a present but empty list is malformed.
  for (const t of [permT, exclT]) if (t && t.end === t.contentStart) fail('empty GeneralSubtrees in name constraints');
  let unhandled = false;
  const values = (t: Tlv | undefined) => {
    const res = { dns: [] as string[], ip: [] as IPNet[], email: [] as string[], uri: [] as string[] };
    if (!t) return res;
    const sr = DerReader.of(v, t);
    while (!sr.empty()) {
      const st = DerReader.of(v, sr.expect(TAG_SEQUENCE, 'GeneralSubtree'));
      const b = st.read();
      checkGeneralNameForm(b, 'name constraints');
      const data = content(v, b);
      const tag = b.tag;
      if (tag === 0x82) {
        const d = ascii(data);
        if (!isIA5(data)) fail('invalid constraint value');
        if (!domainNameValid(d, true)) fail(`failed to parse dnsName constraint ${JSON.stringify(d)}`);
        res.dns.push(d);
      } else if (tag === 0x87) {
        let ip: Uint8Array;
        let mask: Uint8Array;
        if (data.length === 8) {
          ip = data.subarray(0, 4);
          mask = data.subarray(4);
        } else if (data.length === 32) {
          ip = data.subarray(0, 16);
          mask = data.subarray(16);
        } else {
          fail(`IP constraint contained value of length ${data.length}`);
        }
        if (!isValidIPMask(mask)) fail('IP constraint contained invalid mask');
        if (ip.length === 16 && isIPv4Mapped(ip)) fail('IP constraint contained IPv4-mapped IPv6 address');
        res.ip.push({ ip, mask });
      } else if (tag === 0x81) {
        const c = ascii(data);
        if (!isIA5(data)) fail('invalid constraint value');
        if (c.includes('@')) {
          if (!parseRFC2821Mailbox(c)) fail(`failed to parse rfc822Name constraint ${JSON.stringify(c)}`);
        } else if (!domainNameValid(c, true)) {
          fail(`failed to parse rfc822Name constraint ${JSON.stringify(c)}`);
        }
        res.email.push(c);
      } else if (tag === 0x86) {
        const d = ascii(data);
        if (!isIA5(data)) fail('invalid constraint value');
        if (looksLikeIP(d)) fail(`failed to parse URI constraint ${JSON.stringify(d)}: cannot be IP address`);
        if (!domainNameValid(d, true)) fail(`failed to parse URI constraint ${JSON.stringify(d)}`);
        res.uri.push(d);
      } else {
        unhandled = true;
      }
      // Go ignores minimum/maximum; a bound that is ignored would widen the
      // subtree, so any value after the base (DER omits minimum 0) is rejected.
      if (!st.empty()) fail('name constraint minimum/maximum is not supported');
    }
    return res;
  };
  const p = values(permT);
  const x = values(exclT);
  out.nameConstraints = {
    critical: e.critical,
    permittedDNS: p.dns, excludedDNS: x.dns,
    permittedIP: p.ip, excludedIP: x.ip,
    permittedEmail: p.email, excludedEmail: x.email,
    permittedURI: p.uri, excludedURI: x.uri,
  };
  return unhandled;
}

function looksLikeIP(s: string): boolean {
  return isIP(s) !== 0;
}
