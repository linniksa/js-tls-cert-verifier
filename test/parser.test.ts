// Parser and input-handling regressions (cross-provider review findings).
// Certificates are fixtures edited at the DER level; each property is decided
// by the parser, before any signature is checked.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVerifier } from '../src/index.ts';
import { generateKeyPairSync } from 'node:crypto';
import { alreadyInChain, checkIssuerKey, parseCertificate, parseRFC2821Mailbox, pssParamsAcceptable } from '../src/internal.ts';
import { bundle, cert, fixtures, pem, VERIFY_TIME } from './helpers/fixtures.ts';
import { OIDS, children, derOf, editTbs, tlv, withExtension } from './helpers/der.ts';

const parse = (der: Buffer) => parseCertificate(der, 65536);
const seq = (...parts: Buffer[]) => tlv(0x30, Buffer.concat(parts));
const oid = (hex: string) => Buffer.from(hex, 'hex');
const POLICY_A = oid('06092b0601040183b20301'); // 1.3.6.1.4.1.55555.1

test('control: unedited fixtures parse', () => {
  for (const n of ['leafA', 'interA', 'rootRSA']) parse(derOf(n));
});

test('validity: an impossible calendar date is rejected', () => {
  const der = editTbs('leafA', (f) => {
    const [[, nb], na] = children(f[4][1]);
    const bad = Buffer.from(nb);
    bad.write('13', 2, 'latin1'); // month 13
    f[4][1] = Buffer.concat([tlv(0x17, bad), tlv(...na)]);
  });
  assert.throws(() => parse(der), /invalid time/);
});

test('SPKI: rsaEncryption without NULL parameters is rejected (Go)', () => {
  const der = editTbs('rootRSA', (f) => {
    const [[, alg], key] = children(f[6][1]);
    const [algOid] = children(alg);
    f[6][1] = Buffer.concat([seq(tlv(...algOid)), tlv(...key)]);
  });
  assert.throws(() => parse(der), /NULL parameters/);
});

test('keyUsage: an empty bit string is rejected', () => {
  assert.throws(() => parse(withExtension('leafA', OIDS.keyUsage, true, Buffer.from('030100', 'hex'))), /empty keyUsage/);
});

test('certificatePolicies: duplicates are rejected; a critical unknown qualifier is unhandled', () => {
  const dup = seq(seq(POLICY_A), seq(POLICY_A));
  assert.throws(() => parse(withExtension('leafA', OIDS.certificatePolicies, false, dup)), /duplicate certificate policy/);
  const unknownQualifier = seq(seq(POLICY_A, seq(seq(oid('06092b0601040183b20302'), Buffer.from('0500', 'hex')))));
  assert.deepEqual(parse(withExtension('leafA', OIDS.certificatePolicies, true, unknownQualifier)).unhandledCriticalExtensions, ['2.5.29.32']);
  const cps = seq(seq(POLICY_A, seq(seq(oid('06082b06010505070201'), tlv(0x16, Buffer.from('https://cps.example/'))))));
  assert.deepEqual(parse(withExtension('leafA', OIDS.certificatePolicies, true, cps)).unhandledCriticalExtensions, []);
});

test('authorityInfoAccess: empty or incomplete descriptions are rejected', () => {
  const ocsp = oid('06082b06010505073001');
  assert.throws(() => parse(withExtension('leafA', OIDS.authorityInfoAccess, false, seq())), /empty authority info access/);
  assert.throws(() => parse(withExtension('leafA', OIDS.authorityInfoAccess, false, seq(seq(ocsp)))), /accessLocation|end of data|expected/);
  parse(withExtension('leafA', OIDS.authorityInfoAccess, false, seq(seq(ocsp, tlv(0x86, Buffer.from('http://ocsp.example/'))))));
});

test('RSASSA-PSS parameters: Go-equivalent field checks', () => {
  const sha256 = (nul: boolean) => seq(oid('0609608648016503040201'), ...(nul ? [Buffer.from('0500', 'hex')] : []));
  const pss = (h: boolean, m: boolean, salt = 32, mgfHash = sha256(m), trailer?: number) =>
    seq(
      tlv(0xa0, sha256(h)),
      tlv(0xa1, seq(oid('06092a864886f70d010108'), mgfHash)),
      tlv(0xa2, tlv(0x02, Buffer.from([salt]))),
      ...(trailer === undefined ? [] : [tlv(0xa3, tlv(0x02, Buffer.from([trailer])))]),
    );
  for (const [h, m] of [[true, true], [false, false], [true, false], [false, true]]) assert.ok(pssParamsAcceptable(pss(h, m)), `hash NULL=${h} mgf NULL=${m}`);
  assert.ok(!pssParamsAcceptable(pss(true, true, 32, undefined, 1)), 'an encoded default trailerField is rejected (BoringSSL)');
  assert.ok(!pssParamsAcceptable(pss(true, true, 20)), 'salt length must equal hash length');
  assert.ok(!pssParamsAcceptable(pss(true, true, 32, seq(oid('0609608648016503040202')))), 'MGF1 hash must match');
  assert.ok(!pssParamsAcceptable(undefined));
});

test('verify: input accessors and Date objects cannot change or break the verdict', () => {
  const v = createVerifier(pem('rootA'));
  const base = { hostname: 'app.example.com', leaf: pem('leafA'), intermediates: [pem('interA')] };
  const reason = (r: ReturnType<typeof v.verify>) => (r.ok ? 'ok' : r.reason);
  const nullProtoThrow = { get hostname(): string { throw Object.create(null); }, leaf: pem('leafA') };
  assert.equal(reason(v.verify(nullProtoThrow)), 'invalid_input');
  assert.equal(reason(v.verify({ ...base, time: new Proxy(VERIFY_TIME, {}) })), 'invalid_input');
  const tricky = new Date(VERIFY_TIME);
  tricky.getTime = () => NaN; // the internal time value is used, not the method
  assert.equal(reason(v.verify({ ...base, time: tricky })), 'ok');
  const presented = [pem('interA')];
  presented[Symbol.iterator] = () => { throw new Error('iterator must not be used'); };
  assert.equal(reason(v.verify({ ...base, intermediates: presented, time: VERIFY_TIME })), 'ok');
});

test('limits: an exhausted signature budget is reported even when a completed chain failed a filter', () => {
  // eku-alternate-path: the first chain found fails EKU, the alternate one is valid.
  const c = fixtures.cases.find((x) => x.name === 'eku-alternate-path')!;
  const run = (maxSignatureChecks: number) => {
    const r = createVerifier(bundle(c.bundle), { limits: { maxSignatureChecks } }).verify({
      hostname: c.hostname, leaf: cert(c.leaf), intermediates: (c.intermediates ?? []).map(cert), time: VERIFY_TIME,
    });
    return r.ok ? 'ok' : r.reason;
  };
  assert.equal(run(100), 'ok');
  assert.equal(run(2), 'path_building_limit');
});

test('limits: maxChainLength', () => {
  const run = (maxChainLength: number) => {
    const r = createVerifier(pem('rootA'), { limits: { maxChainLength } }).verify({ hostname: 'app.example.com', leaf: pem('leafA'), intermediates: [pem('interA')], time: VERIFY_TIME });
    return r.ok ? 'ok' : r.reason;
  };
  assert.equal(run(3), 'ok');
  assert.equal(run(2), 'chain_too_long');
});

test('bundle: a key-rollover certificate (self-issued, signed by the previous key) stays an untrusted intermediate', () => {
  const v = createVerifier(pem('rootA') + pem('rootRNew'));
  assert.deepEqual(v.bundleIntermediates.map((c) => c.subject.match(/CN=([^\n]+)/)![1]), ['Test Root R']);
  assert.equal(v.trustAnchors.length, 1);
  const r = v.verify({ hostname: 'app.example.com', leaf: pem('leafUnderRNew'), time: VERIFY_TIME });
  assert.equal(r.ok ? 'ok' : r.reason, 'unknown_authority');
});

test('name constraints: empty subtree lists and malformed base forms are rejected, not ignored', () => {
  const dns = (name: string, tag = 0x82) => seq(tlv(tag, Buffer.from(name)));
  // permitted present but empty, excluded non-empty
  assert.throws(() => parse(withExtension('interA', OIDS.nameConstraints, true, seq(tlv(0xa0, Buffer.alloc(0)), tlv(0xa1, dns('evil.example'))))), /empty GeneralSubtrees/);
  // a constructed [2] base in a non-critical extension would otherwise drop the DNS restriction
  assert.throws(() => parse(withExtension('interA', OIDS.nameConstraints, false, seq(tlv(0xa0, seq(tlv(0xa2, tlv(0x16, Buffer.from('example.com')))))))), /malformed GeneralName/);
  // control: a well-formed constraint parses
  assert.deepEqual(parse(withExtension('interA', OIDS.nameConstraints, false, seq(tlv(0xa0, dns('example.com'))))).nameConstraints?.permittedDNS, ['example.com']);
});

test('certificatePolicies and AIA: value syntax is checked', () => {
  const CPS = oid('06082b06010505070201');
  assert.throws(() => parse(withExtension('leafA', OIDS.certificatePolicies, false, seq())), /empty certificatePolicies/);
  assert.throws(() => parse(withExtension('leafA', OIDS.certificatePolicies, true, seq(seq(POLICY_A, seq(seq(CPS, Buffer.from('0500', 'hex'))))))), /CPS qualifier/);
  const ocsp = oid('06082b06010505073001');
  assert.throws(() => parse(withExtension('leafA', OIDS.authorityInfoAccess, false, seq(seq(ocsp, tlv(0x89, Buffer.from([1])))))), /malformed GeneralName in accessLocation/);
});

test('validity: GeneralizedTime years 0000-0099 are real years', () => {
  const der = editTbs('leafA', (f) => {
    const [, na] = children(f[4][1]);
    f[4][1] = Buffer.concat([tlv(0x18, Buffer.from('00990101000000Z')), tlv(...na)]);
  });
  assert.equal(new Date(parse(der).notBefore).getUTCFullYear(), 99);
});

test('signature: id-RSASSA-PSS issuer keys are not accepted (Go and Chromium parse only rsaEncryption)', () => {
  const { publicKey } = generateKeyPairSync('rsa-pss', { modulusLength: 2048 });
  assert.equal(checkIssuerKey(publicKey)?.kind, 'unsupported_algorithm');
  assert.equal(checkIssuerKey(parse(derOf('rootRSA')).publicKey!), undefined);
});

test('mailbox parsing handles a local part longer than the argument limit', () => {
  const m = parseRFC2821Mailbox(`${'a'.repeat(300000)}@example.com`);
  assert.equal(m?.local.length, 300000);
});

test('path building: cycle detection keeps scanning past a SAN-presence mismatch', () => {
  const withSAN = parse(derOf('sameKeyWithSAN'));
  const noSAN = parse(derOf('sameKeyNoSAN'));
  assert.ok(alreadyInChain(noSAN, [withSAN, noSAN]));
  assert.ok(!alreadyInChain(noSAN, [withSAN]));
});

test('verify: byte inputs and arrays are read through their internal slots', () => {
  const v = createVerifier(pem('rootA'));
  const base = { hostname: 'app.example.com', leaf: pem('leafA'), intermediates: [pem('interA')], time: VERIFY_TIME };
  const reason = (r: ReturnType<typeof v.verify>) => (r.ok ? 'ok' : r.reason);
  assert.equal(reason(v.verify({ ...base, leaf: new Proxy(derOf('leafA'), {}) })), 'invalid_input');
  const big = new Uint8Array(1 << 20);
  Object.defineProperty(big, 'length', { value: 1 });
  assert.equal(reason(v.verify({ ...base, leaf: big })), 'input_too_large');
  assert.equal(reason(v.verify({ ...base, intermediates: new Proxy([pem('interA')], { get: (t, k) => (k === 'length' ? 1e9 : Reflect.get(t, k)) }) })), 'input_too_large');
  assert.equal(reason(v.verify({ ...base, intermediates: null as never })), 'invalid_input');
  assert.equal(reason(v.verify({ ...base, intermediates: [new Proxy(derOf('interA'), {})] })), 'invalid_input');
});

test('createVerifier: unreadable options and array limits are configuration errors', () => {
  const code = (fn: () => unknown) => {
    try {
      fn();
    } catch (e) {
      return (e as { code?: string }).code;
    }
    return 'no error';
  };
  assert.equal(code(() => createVerifier(pem('rootA'), { get limits(): never { throw new Error('x'); } })), 'invalid_argument');
  assert.equal(code(() => createVerifier(pem('rootA'), { limits: [] as never })), 'invalid_limits');
  assert.equal(code(() => createVerifier(new Proxy(Buffer.from(pem('rootA')), {}) as never)), 'invalid_argument');
});
