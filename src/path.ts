// Path building, ported from Go crypto/x509 verify.go and cert_pool.go
// (go1.27.4: buildChains, considerCandidate, isValid, alreadyInChain,
// findPotentialParents, checkChainForKeyUsage).
// Copyright 2011 The Go Authors. BSD-3-Clause, see NOTICE.
//
// Additions over Go are marked "Chromium:" or "local:" and documented in
// docs/UPSTREAM_MAP.md.

import { bytesEqual, hex } from './der.ts';
import type { ParsedCertificate } from './certificate.ts';
import { KU, OID } from './oids.ts';
import { checkSignatureFrom } from './signature.ts';
import type { FailureReason } from './types.ts';

export const LEAF = 0;
export const INTERMEDIATE = 1;
export const ROOT = 2;

export interface Failure {
  reason: FailureReason;
  message: string;
  cert?: ParsedCertificate;
}

export class Pool {
  private readonly byName = new Map<string, ParsedCertificate[]>();
  private readonly byHash = new Set<string>();
  readonly certs: ParsedCertificate[] = [];

  add(c: ParsedCertificate): boolean {
    if (this.byHash.has(c.fingerprint256)) return false;
    this.byHash.add(c.fingerprint256);
    const k = hex(c.rawSubject);
    const list = this.byName.get(k);
    if (list) list.push(c);
    else this.byName.set(k, [c]);
    this.certs.push(c);
    return true;
  }

  contains(c: ParsedCertificate): boolean {
    return this.byHash.has(c.fingerprint256);
  }

  /** Port of CertPool.findPotentialParents. */
  findPotentialParents(c: ParsedCertificate): ParsedCertificate[] {
    const list = this.byName.get(hex(c.rawIssuer));
    if (!list) return [];
    const matching: ParsedCertificate[] = [];
    const oneKeyID: ParsedCertificate[] = [];
    const mismatch: ParsedCertificate[] = [];
    const aki = c.authorityKeyId ?? new Uint8Array(0);
    for (const cand of list) {
      const ski = cand.subjectKeyId ?? new Uint8Array(0);
      if (bytesEqual(ski, aki)) matching.push(cand);
      else if ((ski.length === 0 && aki.length > 0) || (ski.length > 0 && aki.length === 0)) oneKeyID.push(cand);
      else mismatch.push(cand);
    }
    return [...matching, ...oneKeyID, ...mismatch];
  }
}

export interface BuildOptions {
  now: number;
  roots: Pool;
  intermediates: Pool;
  maxSignatureChecks: number;
  maxChainLength: number;
}

/** Port of Certificate.isValid. */
export function isValid(c: ParsedCertificate, certType: number, chain: ParsedCertificate[], opts: BuildOptions): Failure | undefined {
  if (c.unhandledCriticalExtensions.length > 0) {
    return { reason: 'unhandled_critical_extension', message: `unhandled critical extension ${c.unhandledCriticalExtensions.join(', ')}`, cert: c };
  }
  if (chain.length > 0) {
    const child = chain[chain.length - 1];
    if (!bytesEqual(child.rawIssuer, c.rawSubject)) {
      return { reason: 'unknown_authority', message: 'issuer name does not match subject', cert: c };
    }
  }
  if (opts.now < c.notBefore) {
    return { reason: 'not_yet_valid', message: `current time ${iso(opts.now)} is before ${iso(c.notBefore)}`, cert: c };
  }
  if (opts.now > c.notAfter) {
    return { reason: 'expired', message: `current time ${iso(opts.now)} is after ${iso(c.notAfter)}`, cert: c };
  }
  if (certType === INTERMEDIATE && (!c.basicConstraintsValid || !c.isCA)) {
    return { reason: 'not_authorized_to_sign', message: 'issuer is not a CA (basicConstraints cA is not TRUE)', cert: c };
  }
  // Chromium: an intermediate with keyUsage must assert keyCertSign, even when
  // the bit string is empty (Go CheckSignatureFrom only rejects a non-zero KU).
  if (certType === INTERMEDIATE && c.keyUsage !== undefined && (c.keyUsage & KU.keyCertSign) === 0) {
    return { reason: 'not_authorized_to_sign', message: 'issuer keyUsage does not include keyCertSign', cert: c };
  }
  if (c.basicConstraintsValid && c.maxPathLen >= 0) {
    const numIntermediates = chain.length - 1;
    if (numIntermediates > c.maxPathLen) {
      return { reason: 'path_length_exceeded', message: `pathLenConstraint ${c.maxPathLen} exceeded by ${numIntermediates} intermediates`, cert: c };
    }
  }
  return undefined;
}

/** Port of alreadyInChain: subject, SPKI and SAN equality. */
export function alreadyInChain(cand: ParsedCertificate, chain: ParsedCertificate[]): boolean {
  for (const c of chain) {
    if (!bytesEqual(cand.rawSubject, c.rawSubject)) continue;
    if (!bytesEqual(cand.spki, c.spki)) continue;
    if (!cand.rawSAN && !c.rawSAN) return true;
    // Go returns false here, ending the scan; a later entry may still match.
    if (!cand.rawSAN || !c.rawSAN) continue;
    if (bytesEqual(cand.rawSAN, c.rawSAN)) return true;
  }
  return false;
}

export interface BuildResult {
  chains: ParsedCertificate[][];
  /** First candidate failure (Go: hintErr), or the limit failure. */
  hint?: Failure;
  limitReached: boolean;
}

/** Port of Certificate.buildChains. */
export function buildChains(leaf: ParsedCertificate, opts: BuildOptions): BuildResult {
  const state = { sigChecks: 0, limit: false };
  const res = build(leaf, [leaf], state, opts);
  return { chains: res.chains, hint: res.hint, limitReached: state.limit };
}

function build(
  c: ParsedCertificate,
  current: ParsedCertificate[],
  state: { sigChecks: number; limit: boolean },
  opts: BuildOptions,
): { chains: ParsedCertificate[][]; hint?: Failure } {
  const chains: ParsedCertificate[][] = [];
  let hint: Failure | undefined;
  const note = (f: Failure) => {
    if (!hint) hint = f;
  };

  const consider = (certType: number, cand: ParsedCertificate) => {
    state.sigChecks++;
    if (state.sigChecks > opts.maxSignatureChecks) {
      state.limit = true;
      return;
    }
    if (!cand.publicKey || alreadyInChain(cand, current)) return;
    const sig = checkSignatureFrom(c, cand);
    if (sig) {
      note({ reason: sig.kind, message: sig.message, cert: sig.kind === 'bad_signature' ? c : cand });
      return;
    }
    const invalid = isValid(cand, certType, current, opts);
    if (invalid) {
      note(invalid);
      return;
    }
    // local: bound the chain length (Go relies on the signature budget only).
    if (current.length + 1 > opts.maxChainLength) {
      note({ reason: 'chain_too_long', message: `chain longer than ${opts.maxChainLength} certificates`, cert: cand });
      return;
    }
    const next = [...current, cand];
    if (certType === ROOT) {
      chains.push(next);
    } else {
      const sub = build(cand, next, state, opts);
      chains.push(...sub.chains);
      if (sub.hint) note(sub.hint);
    }
  };

  outer: for (const [certType, pool] of [[ROOT, opts.roots], [INTERMEDIATE, opts.intermediates]] as const) {
    for (const cand of pool.findPotentialParents(c)) {
      consider(certType, cand);
      if (state.limit) break outer;
    }
  }
  return { chains, hint };
}

/** Port of checkChainForKeyUsage for the single requested usage serverAuth. */
export function chainAllowsServerAuth(chain: ParsedCertificate[]): boolean {
  for (let i = chain.length - 1; i >= 0; i--) {
    const eku = chain[i].extKeyUsage;
    if (!eku) continue;
    if (eku.includes(OID.ekuAny)) continue;
    if (!eku.includes(OID.ekuServerAuth)) return false;
  }
  return true;
}

/**
 * local: reduction of Go's policiesValid for the browser's inputs
 * (initial policy set {anyPolicy}, no explicit policy required). Under those
 * inputs RFC 5280 §6.1 can only fail through requireExplicitPolicy or an
 * anyPolicy mapping; such chains are rejected instead of evaluated.
 */
export function policyGuard(chain: ParsedCertificate[]): Failure | undefined {
  for (const c of chain) {
    if (c.requireExplicitPolicy >= 0) {
      return { reason: 'unsupported_policy', message: 'policyConstraints.requireExplicitPolicy is not supported', cert: c };
    }
    if (c.policyMappingsUseAnyPolicy) {
      return { reason: 'unsupported_policy', message: 'policyMappings must not map anyPolicy', cert: c };
    }
  }
  return undefined;
}

function iso(ms: number): string {
  return new Date(ms).toISOString();
}
