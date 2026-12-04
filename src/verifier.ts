import { X509Certificate } from 'node:crypto';
import { CertificateParseError, parseCertificate, type ParsedCertificate } from './certificate.ts';
import { PemError, parsePemCertificates } from './pem.ts';
import { LEAF, Pool, buildChains, chainAllowsServerAuth, isValid, policyGuard, type Failure } from './path.ts';
import { ConstraintError, checkChainConstraints } from './name-constraints.ts';
import { canonicalReference, matchesHostname, type ReferenceName } from './hostname.ts';
import { checkIssuerKey } from './signature.ts';
import { bytesEqual } from './der.ts';
import { KU } from './oids.ts';
import {
  VerifierConfigError, type CertificateInput, type CertificateSummary, type ChainEntry, type Verifier,
  type VerifierLimits, type VerifierOptions, type VerifyInput, type VerifyResult,
} from './types.ts';

export const DEFAULT_LIMITS: Readonly<VerifierLimits> = Object.freeze({
  maxBundleBytes: 4 * 1024 * 1024,
  maxBundleCertificates: 1000,
  maxCertificateBytes: 64 * 1024,
  maxIntermediates: 16,
  maxSignatureChecks: 100,
  maxChainLength: 12,
  maxNameConstraintComparisons: 1 << 20,
});

/** Upper bounds a caller may configure; limits exist to bound work. */
const HARD_LIMITS: Readonly<VerifierLimits> = Object.freeze({
  maxBundleBytes: 64 * 1024 * 1024,
  maxBundleCertificates: 10000,
  maxCertificateBytes: 1024 * 1024,
  maxIntermediates: 64,
  maxSignatureChecks: 1000,
  maxChainLength: 32,
  maxNameConstraintComparisons: 1 << 24,
});

function resolveLimits(partial: unknown): VerifierLimits {
  if (partial !== undefined && (partial === null || typeof partial !== 'object' || Array.isArray(partial))) {
    throw new VerifierConfigError('invalid_limits', 'limits must be an object');
  }
  const out = { ...DEFAULT_LIMITS };
  for (const [k, v] of Object.entries(partial ?? {})) {
    if (!Object.hasOwn(DEFAULT_LIMITS, k)) throw new VerifierConfigError('invalid_limits', `unknown limit ${k}`);
    const key = k as keyof VerifierLimits;
    if (!Number.isSafeInteger(v) || (v as number) < 1 || (v as number) > HARD_LIMITS[key]) {
      throw new VerifierConfigError('invalid_limits', `limit ${k} must be an integer in [1, ${HARD_LIMITS[key]}]`);
    }
    out[key] = v as number;
  }
  return Object.freeze(out);
}

function summary(c: ParsedCertificate): CertificateSummary {
  return {
    subject: c.subject,
    issuer: c.issuer,
    fingerprint256: c.fingerprint256,
    notBefore: new Date(c.notBefore),
    notAfter: new Date(c.notAfter),
  };
}

function verifiesWith(c: ParsedCertificate, issuer: ParsedCertificate): boolean {
  try {
    return c.x509.verify(issuer.publicKey!);
  } catch {
    return false;
  }
}

// %TypedArray%.prototype accessors: read the internal slots, so a Proxy or an
// object with a shadowing `length` cannot report a size other than the bytes copied.
const TA = Object.getPrototypeOf(Uint8Array.prototype);
const taTag = Object.getOwnPropertyDescriptor(TA, Symbol.toStringTag)!.get!;
const taBuffer = Object.getOwnPropertyDescriptor(TA, 'buffer')!.get!;
const taOffset = Object.getOwnPropertyDescriptor(TA, 'byteOffset')!.get!;
const taLength = Object.getOwnPropertyDescriptor(TA, 'byteLength')!.get!;

/** A view of the bytes of a genuine Uint8Array (including Buffer), or undefined. */
function byteView(x: unknown): Buffer | undefined {
  if (taTag.call(x) !== 'Uint8Array') return undefined;
  return Buffer.from(taBuffer.call(x) as ArrayBuffer, taOffset.call(x) as number, taLength.call(x) as number);
}

function isSelfSigned(c: ParsedCertificate): boolean {
  if (!bytesEqual(c.rawSubject, c.rawIssuer)) return false;
  // Classification only: the anchor's own signature is never relied on for
  // trust, so any algorithm node:crypto supports is acceptable here.
  try {
    const x = new X509Certificate(c.der);
    return x.verify(x.publicKey);
  } catch {
    return false;
  }
}

export interface InternalVerifyInput extends Omit<VerifyInput, 'hostname'> {
  /** Internal: undefined skips hostname matching (Go corpus cases without DNSName). */
  hostname: string | undefined;
}

/**
 * Parses the CA bundle once. Self-issued, self-signed CA certificates become
 * trust anchors; every other CA certificate is only an untrusted intermediate.
 */
export function createVerifier(caBundlePem: string | Uint8Array, options: VerifierOptions = {}): Verifier {
  const proto = X509Certificate.prototype as unknown as Record<string, unknown>;
  for (const f of ['signatureAlgorithmOid', 'checkHost', 'checkIP']) {
    if (!(f in proto)) throw new VerifierConfigError('unsupported_runtime', `node:crypto X509Certificate.${f} is not available in this runtime`);
  }
  if (options === null || typeof options !== 'object') {
    throw new VerifierConfigError('invalid_argument', 'options must be an object');
  }
  let limits: VerifierLimits;
  try {
    limits = resolveLimits(options.limits);
  } catch (e) {
    if (e instanceof VerifierConfigError) throw e;
    throw new VerifierConfigError('invalid_argument', 'options could not be read');
  }
  const bytes = typeof caBundlePem === 'string' ? undefined : byteView(caBundlePem);
  if (typeof caBundlePem !== 'string' && !bytes) {
    throw new VerifierConfigError('invalid_argument', 'caBundlePem must be a string or a Uint8Array');
  }
  const size = bytes ? bytes.byteLength : Buffer.byteLength(caBundlePem as string, 'utf8');
  if (size > limits.maxBundleBytes) {
    throw new VerifierConfigError('bundle_too_large', `CA bundle is ${size} bytes, limit is ${limits.maxBundleBytes}`);
  }
  const text = bytes ? bytes.toString('utf8') : (caBundlePem as string);
  let ders: Buffer[];
  try {
    ders = parsePemCertificates(text, limits.maxBundleCertificates);
  } catch (e) {
    if (e instanceof PemError) throw new VerifierConfigError(e.code, e.message);
    throw e;
  }
  if (ders.length === 0) throw new VerifierConfigError('empty_bundle', 'CA bundle contains no certificates');

  const roots = new Pool();
  const intermediates = new Pool();
  ders.forEach((der, index) => {
    let c: ParsedCertificate;
    try {
      c = parseCertificate(der, limits.maxCertificateBytes);
    } catch (e) {
      if (e instanceof CertificateParseError) {
        throw new VerifierConfigError('malformed_certificate', `bundle certificate #${index}: ${e.message}`, index);
      }
      throw e;
    }
    if (!(c.basicConstraintsValid && c.isCA)) {
      throw new VerifierConfigError('not_a_ca', `bundle certificate #${index} (${c.subject}) is not a CA certificate (v3 basicConstraints cA=TRUE required)`, index);
    }
    if (isSelfSigned(c)) roots.add(c);
    else intermediates.add(c);
  });
  // A self-issued certificate that is not self-signed is either a key-rollover
  // certificate (signed by a previous key: authorityKeyIdentifier names a key
  // other than its own) or a root whose self-signature does not verify. The
  // first stays an untrusted intermediate; the second must not be silently
  // demoted, so it is a configuration error.
  for (const c of intermediates.certs) {
    if (!bytesEqual(c.rawSubject, c.rawIssuer)) continue;
    const aki = c.authorityKeyId;
    const ski = c.subjectKeyId;
    const namesOtherKey = aki !== undefined && aki.length > 0 && ski !== undefined && !bytesEqual(aki, ski);
    const signedByPeer = [...roots.certs, ...intermediates.certs].some((o) => o !== c && bytesEqual(o.rawSubject, c.rawIssuer) && !!o.publicKey && verifiesWith(c, o));
    const rollover = namesOtherKey || signedByPeer;
    if (!rollover) {
      throw new VerifierConfigError('unverifiable_root', `bundle certificate ${c.subject} is self-issued but its self-signature does not verify`);
    }
  }
  if (roots.certs.length === 0) {
    throw new VerifierConfigError('no_trust_anchors', 'CA bundle contains no self-signed root certificate');
  }

  const trustAnchors = Object.freeze(roots.certs.map(summary));
  const bundleIntermediates = Object.freeze(intermediates.certs.map(summary));

  const verifier: Verifier = {
    verify(input: VerifyInput): VerifyResult {
      // Each field is read once, so accessors cannot throw later or change values between checks.
      let snapshot: InternalVerifyInput;
      try {
        if (!input || typeof input !== 'object') return { ok: false, reason: 'invalid_input', message: 'input must be an object' };
        const { hostname, leaf, intermediates: presented, time } = input;
        let list = presented;
        if (Array.isArray(presented)) {
          const n = presented.length;
          if (!Number.isSafeInteger(n) || n > limits.maxIntermediates) {
            return { ok: false, reason: 'input_too_large', message: `too many intermediates presented, limit is ${limits.maxIntermediates}` };
          }
          // Copied by index into an owned array: a custom iterator or a Proxy cannot change it later.
          list = Array.from({ length: n }, (_, i) => presented[i]);
        }
        snapshot = { hostname, leaf, intermediates: list, time };
      } catch {
        return { ok: false, reason: 'invalid_input', message: 'input could not be read' };
      }
      if (typeof snapshot.hostname !== 'string') return { ok: false, reason: 'invalid_input', message: 'hostname must be a string' };
      return verifyInternal(snapshot, roots, intermediates, limits);
    },
    trustAnchors,
    bundleIntermediates,
    limits,
  };
  return Object.freeze(verifier);
}

function toDer(input: CertificateInput, what: string, limits: VerifierLimits): Buffer | VerifyResult {
  if (typeof input === 'string') {
    if (input.length > limits.maxCertificateBytes * 2) {
      return { ok: false, reason: 'input_too_large', message: `${what} PEM is too large` };
    }
    let ders: Buffer[];
    try {
      ders = parsePemCertificates(input, 1);
    } catch (e) {
      return { ok: false, reason: 'malformed_certificate', message: `${what}: ${(e as Error).message}` };
    }
    if (ders.length !== 1) return { ok: false, reason: 'malformed_certificate', message: `${what}: expected exactly one PEM certificate` };
    return ders[0];
  }
  const view = byteView(input);
  if (view) {
    if (view.length > limits.maxCertificateBytes) {
      return { ok: false, reason: 'input_too_large', message: `${what} is larger than ${limits.maxCertificateBytes} bytes` };
    }
    return Buffer.from(view); // owned copy
  }
  return { ok: false, reason: 'invalid_input', message: `${what} must be DER bytes (Uint8Array) or a PEM string` };
}

function fail(f: Failure): VerifyResult {
  return { ok: false, reason: f.reason, message: f.message, certificate: f.cert ? summary(f.cert) : undefined };
}

export function verifyInternal(
  input: InternalVerifyInput,
  roots: Pool,
  bundleIntermediates: Pool,
  limits: VerifierLimits,
): VerifyResult {
  try {
    // Read once from the Date internal slot: getTime() may be overridden, and a
    // non-Date (including a Proxy) throws here.
    let now: number;
    try {
      now = input.time === undefined ? Date.now() : Date.prototype.getTime.call(input.time);
    } catch {
      now = NaN;
    }
    if (!Number.isFinite(now)) return { ok: false, reason: 'invalid_input', message: 'time must be a valid Date' };
    let ref: ReferenceName | undefined;
    if (input.hostname !== undefined) {
      ref = canonicalReference(input.hostname);
      if (!ref) return { ok: false, reason: 'invalid_hostname', message: `hostname ${JSON.stringify(String(input.hostname).slice(0, 256))} is not a canonical DNS name or IP address` };
    }
    const presented = input.intermediates === undefined ? [] : input.intermediates;
    if (!Array.isArray(presented)) return { ok: false, reason: 'invalid_input', message: 'intermediates must be an array' };
    if (presented.length > limits.maxIntermediates) {
      return { ok: false, reason: 'input_too_large', message: `${presented.length} intermediates presented, limit is ${limits.maxIntermediates}` };
    }

    const leafDer = toDer(input.leaf, 'leaf', limits);
    if (!Buffer.isBuffer(leafDer)) return leafDer;
    let leaf: ParsedCertificate;
    try {
      leaf = parseCertificate(leafDer, limits.maxCertificateBytes);
    } catch (e) {
      if (e instanceof CertificateParseError) {
        const tooLarge = leafDer.length > limits.maxCertificateBytes;
        return { ok: false, reason: tooLarge ? 'input_too_large' : 'malformed_certificate', message: `leaf: ${e.message}` };
      }
      throw e;
    }

    // Presented intermediates are parsed up front; one that does not parse is
    // dropped from the pool rather than failing the whole verification, so a
    // corrupted extra certificate cannot hide another valid path. An
    // unparseable certificate can never be part of an accepted chain.
    const pool = new Pool();
    const presentedSet = new Set<string>();
    for (let i = 0; i < presented.length; i++) {
      const der = toDer(presented[i], `intermediate #${i}`, limits);
      if (!Buffer.isBuffer(der)) {
        if (der.ok === false && (der.reason === 'invalid_input' || der.reason === 'input_too_large')) return der;
        continue;
      }
      try {
        const c = parseCertificate(der, limits.maxCertificateBytes);
        if (pool.add(c)) presentedSet.add(c.fingerprint256);
      } catch (e) {
        if (!(e instanceof CertificateParseError)) throw e;
        if (der.length > limits.maxCertificateBytes) {
          return { ok: false, reason: 'input_too_large', message: `intermediate #${i} is larger than ${limits.maxCertificateBytes} bytes` };
        }
      }
    }
    for (const c of bundleIntermediates.certs) pool.add(c);

    const opts = {
      now,
      roots,
      intermediates: pool,
      maxSignatureChecks: limits.maxSignatureChecks,
      maxChainLength: limits.maxChainLength,
    };

    // Go Verify: leaf validity first.
    const leafInvalid = isValid(leaf, LEAF, [], opts);
    if (leafInvalid) return fail(leafInvalid);

    // Chromium: a trust anchor is not accepted as the end-entity certificate.
    if (roots.contains(leaf)) {
      return fail({ reason: 'leaf_is_trust_anchor', message: 'the leaf certificate is itself a trust anchor', cert: leaf });
    }

    // local / Chromium: the leaf key must be acceptable too.
    if (!leaf.publicKey) return fail({ reason: 'unsupported_algorithm', message: 'leaf public key is not supported', cert: leaf });
    const keyProblem = checkIssuerKey(leaf.publicKey);
    if (keyProblem) return fail({ reason: keyProblem.kind, message: `leaf: ${keyProblem.message}`, cert: leaf });

    // local: leaf keyUsage must allow a TLS server signature or RSA key transport.
    if (leaf.keyUsage !== undefined) {
      const isRSA = leaf.publicKey.asymmetricKeyType === 'rsa';
      const okKU = (leaf.keyUsage & KU.digitalSignature) !== 0 || (isRSA && (leaf.keyUsage & KU.keyEncipherment) !== 0);
      if (!okKU) return fail({ reason: 'invalid_key_usage', message: 'leaf keyUsage allows neither digitalSignature nor (RSA) keyEncipherment', cert: leaf });
    }
    // RFC 5280 §4.2.1.3, §4.2.1.10: CA-only extensions on a certificate that is not a CA.
    if (!leaf.isCA && leaf.keyUsage !== undefined && (leaf.keyUsage & KU.keyCertSign) !== 0) {
      return fail({ reason: 'invalid_key_usage', message: 'keyCertSign is set on a certificate that is not a CA', cert: leaf });
    }
    if (!leaf.isCA && leaf.nameConstraints) {
      return fail({ reason: 'name_constraints_violation', message: 'nameConstraints on a certificate that is not a CA', cert: leaf });
    }

    if (ref && !matchesHostname(leaf, ref)) {
      const name = ref.kind === 'ip' ? ref.text : ref.name;
      return fail({ reason: 'hostname_mismatch', message: `certificate is not valid for ${name}`, cert: leaf });
    }

    const built = buildChains(leaf, opts);
    if (built.chains.length === 0) {
      if (built.limitReached) {
        return { ok: false, reason: 'path_building_limit', message: `signature check limit (${limits.maxSignatureChecks}) reached while building the chain` };
      }
      if (built.hint) return fail({ ...built.hint, message: `no valid chain to a trust anchor: ${built.hint.message}` });
      return fail({ reason: 'unknown_authority', message: 'certificate signed by unknown authority', cert: leaf });
    }

    // Go Verify: filter candidate chains by policy, EKU and name constraints.
    let firstFailure: Failure | undefined;
    let constraintFailure: Failure | undefined;
    let undecided = built.limitReached;
    const ncBudget = { left: limits.maxNameConstraintComparisons }; // shared by all candidate chains
    for (const chain of built.chains) {
      const policy = policyGuard(chain);
      if (policy) {
        firstFailure ??= policy;
        continue;
      }
      if (!chainAllowsServerAuth(chain)) {
        firstFailure ??= { reason: 'incompatible_usage', message: 'chain does not allow TLS server authentication (extendedKeyUsage)', cert: leaf };
        continue;
      }
      try {
        checkChainConstraints(chain, ncBudget);
      } catch (e) {
        if (!(e instanceof ConstraintError)) throw e;
        if (e.budget) {
          undecided = true;
          break; // the shared budget is spent; later chains cannot be decided either
        }
        constraintFailure ??= { reason: 'name_constraints_violation', message: e.message, cert: leaf };
        continue;
      }
      return { ok: true, chain: chain.map((c, i) => entry(c, i, chain.length, presentedSet)) };
    }
    if (undecided) {
      return { ok: false, reason: 'path_building_limit', message: 'work limit (signatures or name-constraint comparisons) reached before a valid chain was found' };
    }
    return fail(constraintFailure ?? firstFailure!);
  } catch {
    // The caught value is not inspected: its properties could run caller code.
    return { ok: false, reason: 'internal_error', message: 'unexpected internal error' };
  }
}

function entry(c: ParsedCertificate, i: number, n: number, presented: Set<string>): ChainEntry {
  const source: ChainEntry['source'] =
    i === 0 ? 'leaf' : i === n - 1 ? 'trust_anchor' : presented.has(c.fingerprint256) ? 'presented' : 'bundle_intermediate';
  return { ...summary(c), source };
}


