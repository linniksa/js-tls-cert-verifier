// Hostname matching. Matching is delegated to node:crypto
// X509Certificate.checkHost / checkIP (X509_check_host / X509_check_ip of
// the OpenSSL or BoringSSL backend) with SAN-only, left-most full-label
// wildcards. On top of that
// one browser rule is added that the TLS libraries do not implement: Chromium
// 156 (net/cert/x509_certificate.cc VerifyHostname) refuses a wildcard
// directly under a public suffix (*.com, *.co.uk, *.corp).

import { BlockList, isIP } from 'node:net';
import { ipText } from './name-constraints.ts';
import { publicSuffix } from './psl.ts';
import { toLowerASCII } from './names.ts';
import type { ParsedCertificate } from './certificate.ts';

export type ReferenceName = { kind: 'ip'; text: string } | { kind: 'dns'; name: string };

const LABEL = /^[a-z0-9_-]{1,63}$/;

const CHECK_HOST = {
  subject: 'never',
  wildcards: true,
  partialWildcards: false,
  multiLabelWildcards: false,
  singleLabelSubdomains: false,
} as const;

/**
 * Canonicalizes the reference identifier. Returns undefined when the input is
 * not a canonical A-label DNS name (ASCII case is folded, one trailing dot is
 * allowed) or IP literal; callers treat that as a failure.
 */
export function canonicalReference(hostname: string): ReferenceName | undefined {
  if (typeof hostname !== 'string' || hostname.length === 0 || hostname.length > 255) return undefined;
  let h = toLowerASCII(hostname);
  const bare = h.startsWith('[') && h.endsWith(']') ? h.slice(1, -1) : h;
  if (bare.includes('%')) return undefined; // IPv6 zone IDs never appear in certificates
  if (isIP(bare) === 6) return { kind: 'ip', text: bare };
  if (bare !== h) return undefined;
  let canon: string;
  try {
    canon = new URL(`https://${h}/`).hostname; // WHATWG host parser, as browsers use
  } catch {
    return undefined;
  }
  if (canon !== h) return undefined; // e.g. "0x7f.1" → "127.0.0.1", Unicode → punycode
  if (isIP(h) === 4) return { kind: 'ip', text: h };
  if (h.endsWith('.')) h = h.slice(0, -1);
  if (h.length === 0 || h.length > 253 || !h.split('.').every((l) => LABEL.test(l))) return undefined;
  return { kind: 'dns', name: h };
}

/**
 * Chromium rule: a wildcard may match `reference` only if the registry
 * (public suffix) of `reference` is strictly shorter than its parent domain,
 * i.e. the wildcard does not sit directly on a public suffix, and the name is
 * not purely numeric. Chromium additionally allows a wildcard when
 * `reference` itself is a public suffix (registry length 0, e.g. "co.uk"
 * matched by "*.uk"); that case is refused here.
 */
export function wildcardAllowed(reference: string): boolean {
  const i = reference.indexOf('.');
  if (i < 0) return false;
  if (!/[^0-9.]/.test(reference)) return false;
  return publicSuffix(reference).length < reference.length - i - 1;
}

/**
 * node:crypto decides the match; the matched name or address must also be in
 * the SAN list read by this package (the one name constraints were checked
 * against), so the two parsers cannot disagree in the accepting direction.
 */
export function matchesHostname(cert: ParsedCertificate, ref: ReferenceName): boolean {
  const san = cert.san ?? { dns: [], ips: [] };
  if (ref.kind === 'ip') {
    if (cert.x509.checkIP(ref.text) === undefined) return false;
    const family = isIP(ref.text) === 4 ? 'ipv4' : 'ipv6';
    const want = new BlockList();
    want.addAddress(ref.text, family);
    return san.ips.some((ip) => (ip.length === 4) === (family === 'ipv4') && want.check(ipText(ip), family));
  }
  const matched = cert.x509.checkHost(ref.name, CHECK_HOST);
  if (matched === undefined) return false;
  const inSAN = (name: string) => san.dns.some((d) => toLowerASCII(d) === toLowerASCII(name));
  if (!matched.startsWith('*')) return inSAN(matched);
  if (wildcardAllowed(ref.name) && inSAN(matched)) return true;
  // A forbidden wildcard was returned; an exact SAN may still match.
  return inSAN(ref.name);
}
