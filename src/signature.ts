// Signature checks delegate the cryptography to node:crypto
// (X509Certificate.verify with the issuer's KeyObject). This module only
// decides which algorithms and keys are acceptable.
// The algorithm allowlist follows Go x509.go signatureAlgorithmDetails minus
// SHA-1/MD5/DSA (Go rejects them), minus Ed25519 (Chromium's BoringSSL pki
// verifier rejects it) and minus ML-DSA (Chromium 156 accepts it; stricter here).

import type { KeyObject } from 'node:crypto';
import { KU, OID } from './oids.ts';
import { DerError, DerReader, TAG_INTEGER, TAG_NULL, TAG_OID, TAG_SEQUENCE, bytesEqual, parseOid, parseSmallUint, type Tlv } from './der.ts';
import type { ParsedCertificate } from './certificate.ts';

export type SignatureFailure =
  | { kind: 'not_authorized_to_sign'; message: string }
  | { kind: 'insecure_algorithm'; message: string }
  | { kind: 'unsupported_algorithm'; message: string }
  | { kind: 'weak_key'; message: string }
  | { kind: 'bad_signature'; message: string };

const NULL_PARAMS = Uint8Array.of(0x05, 0x00);

const PSS_SALT: Record<string, number> = {
  '2.16.840.1.101.3.4.2.1': 32, // SHA-256
  '2.16.840.1.101.3.4.2.2': 48, // SHA-384
  '2.16.840.1.101.3.4.2.3': 64, // SHA-512
};
const MGF1 = '1.2.840.113549.1.1.8';

/**
 * Go x509.go getSignatureAlgorithmFromAI: RSASSA-PSS-params must name
 * SHA-256/384/512 (parameters absent or NULL), MGF1 with the same hash and a
 * salt length equal to the hash length. trailerField must be absent (its
 * default, 1, may not be encoded in DER; BoringSSL rejects it, Go accepts it).
 */
export function pssParamsAcceptable(params: Uint8Array | undefined): boolean {
  if (!params) return false;
  try {
    const top = new DerReader(params);
    const r = DerReader.of(params, top.expect(TAG_SEQUENCE, 'RSASSA-PSS-params'));
    top.finish('RSASSA-PSS-params');
    const hashAlg = (wrapper: Tlv) => {
      const w = DerReader.of(params, wrapper);
      const a = DerReader.of(params, w.expect(TAG_SEQUENCE, 'AlgorithmIdentifier'));
      w.finish('explicit');
      return a;
    };
    const hashOid = (a: DerReader) => {
      const oid = parseOid(params, a.expect(TAG_OID, 'algorithm'));
      const p = a.optional(TAG_NULL);
      if (p && p.end !== p.contentStart) return undefined;
      a.finish('AlgorithmIdentifier');
      return oid;
    };
    const hash = hashOid(hashAlg(r.expect(0xa0, 'hashAlgorithm')));
    const mgf = hashAlg(r.expect(0xa1, 'maskGenAlgorithm'));
    if (parseOid(params, mgf.expect(TAG_OID, 'mgf')) !== MGF1) return false;
    const mgfHash = DerReader.of(params, mgf.expect(TAG_SEQUENCE, 'mgf1 hash'));
    mgf.finish('maskGenAlgorithm');
    if (hash === undefined || hashOid(mgfHash) !== hash) return false;
    const salt = DerReader.of(params, r.expect(0xa2, 'saltLength'));
    const saltLen = parseSmallUint(params, salt.expect(TAG_INTEGER, 'saltLength'));
    salt.finish('saltLength');
    r.finish('RSASSA-PSS-params');
    return PSS_SALT[hash] === saltLen;
  } catch (e) {
    if (e instanceof DerError) return false;
    throw e;
  }
}

const INSECURE = new Set<string>([OID.sha1WithRSA, OID.md5WithRSA, OID.md2WithRSA, OID.ecdsaWithSHA1, OID.dsaWithSHA1]);

const ALLOWED_CURVES = new Set(['prime256v1', 'secp384r1', 'secp521r1', 'P-256', 'P-384', 'P-521']);

export const MIN_RSA_BITS = 2048;

/** Checks that a CA public key is acceptable for verifying signatures. */
export function checkIssuerKey(key: KeyObject): SignatureFailure | undefined {
  const type = key.asymmetricKeyType;
  const details = key.asymmetricKeyDetails ?? {};
  // id-RSASSA-PSS public keys are not accepted (Go and Chromium parse only rsaEncryption).
  if (type === 'rsa') {
    const bits = details.modulusLength ?? 0;
    if (bits < MIN_RSA_BITS) return { kind: 'weak_key', message: `RSA key of ${bits} bits is below ${MIN_RSA_BITS}` };
    return undefined;
  }
  if (type === 'ec') {
    const curve = details.namedCurve ?? '';
    if (!ALLOWED_CURVES.has(curve)) return { kind: 'weak_key', message: `EC curve ${curve || 'unknown'} is not allowed` };
    return undefined;
  }
  return { kind: 'unsupported_algorithm', message: `public key type ${type ?? 'unknown'} is not supported` };
}

/** Port of Certificate.CheckSignatureFrom (signature part), using node:crypto. */
export function checkSignatureFrom(child: ParsedCertificate, parent: ParsedCertificate): SignatureFailure | undefined {
  // Go x509.go CheckSignatureFrom (RFC 5280 §4.2.1.9 and §4.2.1.3).
  if ((parent.version === 3 && !parent.basicConstraintsValid) || (parent.basicConstraintsValid && !parent.isCA)) {
    return { kind: 'not_authorized_to_sign', message: 'issuer is not a CA (basicConstraints cA is not TRUE)' };
  }
  if (parent.keyUsage !== undefined && parent.keyUsage !== 0 && (parent.keyUsage & KU.keyCertSign) === 0) {
    return { kind: 'not_authorized_to_sign', message: 'issuer keyUsage does not include keyCertSign' };
  }
  const key = parent.publicKey;
  if (!key) return { kind: 'unsupported_algorithm', message: 'issuer public key is not supported by node:crypto' };
  const keyProblem = checkIssuerKey(key);
  if (keyProblem) return keyProblem;

  const { oid, params } = child.signatureAlgorithm;
  if (INSECURE.has(oid)) return { kind: 'insecure_algorithm', message: `insecure signature algorithm ${oid}` };

  const type = key.asymmetricKeyType;
  switch (oid) {
    case OID.sha256WithRSA:
    case OID.sha384WithRSA:
    case OID.sha512WithRSA:
      if (params !== undefined && !bytesEqual(params, NULL_PARAMS)) return bad('invalid RSA PKCS#1 parameters');
      if (type !== 'rsa') return bad('signature algorithm does not match the issuer key type');
      break;
    case OID.rsassaPss:
      if (!pssParamsAcceptable(params)) {
        return { kind: 'unsupported_algorithm', message: 'unsupported RSASSA-PSS parameters' };
      }
      if (type !== 'rsa') return bad('signature algorithm does not match the issuer key type');
      break;
    case OID.ecdsaWithSHA256:
    case OID.ecdsaWithSHA384:
    case OID.ecdsaWithSHA512:
      if (params !== undefined) return bad('ECDSA signature algorithm must not have parameters');
      if (type !== 'ec') return bad('signature algorithm does not match the issuer key type');
      break;
    default:
      return { kind: 'unsupported_algorithm', message: `unsupported signature algorithm ${oid}` };
  }
  let ok = false;
  try {
    ok = child.x509.verify(key);
  } catch {
    ok = false;
  }
  return ok ? undefined : bad('signature verification failed');
}

function bad(message: string): SignatureFailure {
  return { kind: 'bad_signature', message };
}
