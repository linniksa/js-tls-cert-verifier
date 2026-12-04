// createVerifier: explicit configuration errors, bundle classification, limits.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createVerifier, VerifierConfigError } from '../src/index.ts';
import { bundle, cert, pem, VERIFY_TIME } from './helpers/fixtures.ts';
import { parseCertificate, toPem } from '../src/internal.ts';
import { withExtension } from './helpers/der.ts';

function configError(fn: () => unknown, code: string) {
  assert.throws(fn, (e: unknown) => e instanceof VerifierConfigError && e.code === code);
}

test('bundle: roots become anchors, other CAs stay untrusted intermediates', () => {
  const v = createVerifier(bundle(['rootA', 'interA', 'rootRSA']));
  assert.deepEqual(v.trustAnchors.map((a) => a.subject.match(/CN=([^\n]+)/)![1]).sort(), ['Test Root A', 'Test Root RSA']);
  assert.deepEqual(v.bundleIntermediates.map((a) => a.subject.match(/CN=([^\n]+)/)![1]), ['Test Intermediate A']);
});

test('bundle: explicit configuration errors', () => {
  configError(() => createVerifier(''), 'empty_bundle');
  configError(() => createVerifier('# only comments\n'), 'empty_bundle');
  configError(() => createVerifier(pem('interA')), 'no_trust_anchors');
  configError(() => createVerifier(pem('leafA') + pem('rootA')), 'not_a_ca');
  configError(() => createVerifier(pem('rootA') + '-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n'), 'unexpected_pem_block');
  configError(() => createVerifier(pem('rootA').replace('-----END CERTIFICATE-----', '')), 'malformed_pem');
  configError(() => createVerifier(pem('rootA').replace(/\n([A-Za-z0-9+/]{10})/, '\n!$1')), 'malformed_pem');
  const truncated = Buffer.from(pem('rootA').split('\n').slice(1, -2).join(''), 'base64').subarray(0, 100);
  configError(() => createVerifier(`-----BEGIN CERTIFICATE-----\n${truncated.toString('base64')}\n-----END CERTIFICATE-----\n`), 'malformed_certificate');
  configError(() => createVerifier(42 as unknown as string), 'invalid_argument');
  configError(() => createVerifier(pem('rootA'), { limits: { maxSignatureChecks: 0 } }), 'invalid_limits');
  configError(() => createVerifier(pem('rootA'), { limits: { maxBundleBytes: 100 } }), 'bundle_too_large');
  configError(() => createVerifier(bundle(['rootA', 'rootB', 'rootRSA']), { limits: { maxBundleCertificates: 2 } }), 'too_many_certificates');
});

test('bundle: explanatory text between blocks and CRLF line endings are accepted', () => {
  const text = `# Corporate roots\r\n${pem('rootA').replace(/\n/g, '\r\n')}\r\nsubject=foo\r\n`;
  assert.equal(createVerifier(text).trustAnchors.length, 1);
});

test('verify: bad input never throws', () => {
  const v = createVerifier(pem('rootA'));
  for (const input of [null, {}, { hostname: 1 }, { hostname: 'a', leaf: 5 }, { hostname: 'a', leaf: pem('leafA'), intermediates: 'x' }, { hostname: 'a', leaf: pem('leafA'), time: new Date(NaN) }]) {
    const r = v.verify(input as never);
    assert.equal(r.ok, false);
    assert.equal((r as { reason: string }).reason, 'invalid_input');
  }
  const throwing = { get hostname(): string { throw new Error('accessor'); }, leaf: pem('leafA') };
  assert.equal((v.verify(throwing) as { reason: string }).reason, 'invalid_input');
});

test('createVerifier: malformed options are configuration errors', () => {
  configError(() => createVerifier(pem('rootA'), null as never), 'invalid_argument');
  configError(() => createVerifier(pem('rootA'), { limits: 17 as never }), 'invalid_limits');
  configError(() => createVerifier(pem('rootA'), { limits: { toString: 1 } as never }), 'invalid_limits');
});

test('verify: DER and PEM inputs are equivalent; result contains the chain with sources', () => {
  const v = createVerifier(bundle(['rootA']));
  const der = Buffer.from(pem('leafA').split('\n').slice(1, -2).join(''), 'base64');
  for (const leaf of [pem('leafA'), der, new Uint8Array(der)]) {
    const r = v.verify({ hostname: 'app.example.com', leaf, intermediates: [cert('interA')], time: VERIFY_TIME });
    assert.ok(r.ok);
    assert.deepEqual(r.chain.map((c) => c.source), ['leaf', 'presented', 'trust_anchor']);
  }
});

test('verify: lowering a limit takes effect', () => {
  const v = createVerifier(bundle(['rootA']), { limits: { maxIntermediates: 1 } });
  const r = v.verify({ hostname: 'app.example.com', leaf: pem('leafA'), intermediates: [cert('interA'), cert('rootA')], time: VERIFY_TIME });
  assert.equal(r.ok ? 'ok' : r.reason, 'input_too_large');
});

test('bundle: v1 certificates are rejected; unverifiable self-issued roots are a configuration error', async () => {
  const { upstreamCases } = await import('./corpus/upstream.ts');
  const v1 = upstreamCases.find((c) => c.name === 'X509v1Intermediate')!.intermediates![0]; // a v1 CA certificate
  configError(() => createVerifier(v1), 'not_a_ca');
  const der = Buffer.from(pem('rootB').split('\n').slice(1, -2).join(''), 'base64');
  der[der.length - 3] ^= 1; // break the self-signature
  configError(() => createVerifier(pem('rootA') + toPem(der)), 'unverifiable_root');
});

test('verify: oversized OIDs are rejected cheaply (review finding, DoS)', () => {
  const v = createVerifier(bundle(['rootA']));
  const t0 = performance.now();
  const r = v.verify({ hostname: 'app.example.com', leaf: pem('leafA'), intermediates: [...Array(15).fill(cert('hugeOID')), cert('interA')], time: VERIFY_TIME });
  assert.ok(r.ok);
  assert.ok(performance.now() - t0 < 500, `took ${performance.now() - t0} ms`);
  assert.throws(() => parseCertificate(cert('hugeOID') as Buffer, 65536), /OID too long/);
});

test('DER with an embedded PEM block is rejected (node:crypto would read the embedded certificate)', () => {
  // leafB with a non-critical private extension whose value holds leafA's PEM.
  const crafted = withExtension('leafB', '06092b0601040183b2030a', false, Buffer.from('\n' + pem('leafA')));
  const v = createVerifier(pem('rootA'));
  const r = v.verify({ hostname: 'app.example.com', leaf: crafted, intermediates: [pem('interA')], time: VERIFY_TIME });
  assert.equal(r.ok ? 'ok' : r.reason, 'malformed_certificate');
  // Positive control: the embedded certificate on its own verifies.
  assert.equal(v.verify({ hostname: 'app.example.com', leaf: pem('leafA'), intermediates: [pem('interA')], time: VERIFY_TIME }).ok, true);
});

test('oversized DER input is rejected as input_too_large', () => {
  const v = createVerifier(pem('rootA'));
  const r = v.verify({ hostname: 'app.example.com', leaf: new Uint8Array(1 << 20), time: VERIFY_TIME });
  assert.equal(r.ok ? 'ok' : r.reason, 'input_too_large');
});
