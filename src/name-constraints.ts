// Name constraint checking, ported from Go crypto/x509 constraints.go
// (go1.27.4). Copyright 2025 The Go Authors. BSD-3-Clause, see NOTICE.
//
// Go sorts and prunes constraint sets to answer queries in O(log n). The
// accept/reject semantics are "some constraint is a label suffix of the name"
// (dnsHasSuffix), plus the excluded-wildcard parent rule; this port evaluates
// the same predicates linearly and bounds the work with an explicit
// comparison budget instead.

import type { GeneralNames, IPNet, NameConstraints, ParsedCertificate } from './certificate.ts';
import { BlockList, isIP } from 'node:net';
import { domainNameValid, parseRFC2821Mailbox, toLowerASCII, type Mailbox } from './names.ts';

export class ConstraintError extends Error {
  readonly budget: boolean;
  constructor(message: string, budget = false) {
    super(message);
    this.name = 'ConstraintError';
    this.budget = budget;
  }
}

export interface Budget {
  left: number;
}

function spend(b: Budget, n: number): void {
  b.left -= n;
  if (b.left < 0) throw new ConstraintError('name constraint comparison limit exceeded', true);
}

/** Port of constraints.go: dnsHasSuffix(a=constraint, b=name). */
export function dnsHasSuffix(a: string, b: string): boolean {
  const lenA = a.length;
  const lenB = b.length;
  if (lenA > lenB) return false;
  const offset = lenA - lenB;
  for (let i = lenA - 1; i >= 0; i--) {
    let ar = a.charCodeAt(i);
    let br = b.charCodeAt(i - offset);
    if (ar === br) continue;
    if (br < ar) [ar, br] = [br, ar];
    if (ar >= 0x41 && ar <= 0x5a && br === ar + 0x20) continue;
    return false;
  }
  if (lenA > 0 && a[0] !== '.' && lenB > lenA && b[lenB - lenA - 1] !== '.') return false;
  return true;
}

function trimFirstLabel(name: string): string {
  const i = name.indexOf('.');
  return i < 0 ? '' : name.slice(i);
}

function dnsQuery(list: string[], permitted: boolean, s: string, b: Budget): string | undefined {
  if (list.length === 0) return undefined;
  spend(b, list.length);
  if (list.some((c) => c.length === 0)) return '';
  for (const c of list) if (dnsHasSuffix(c, s)) return c;
  if (!permitted && s.length > 0 && s[0] === '*') {
    const trimmed = trimFirstLabel(toLowerASCII(s));
    for (const c of list) {
      const t = trimFirstLabel(toLowerASCII(c));
      if (t !== '' && t === trimmed) return c;
    }
  }
  return undefined;
}

export function ipText(ip: Uint8Array): string {
  if (ip.length === 4) return Array.from(ip).join('.');
  const groups: string[] = [];
  for (let i = 0; i < 16; i += 2) groups.push(((ip[i] << 8) | ip[i + 1]).toString(16));
  return groups.join(':');
}

function prefixLength(mask: Uint8Array): number {
  let n = 0;
  for (const b of mask) n += [0x00, 0x80, 0xc0, 0xe0, 0xf0, 0xf8, 0xfc, 0xfe, 0xff].indexOf(b);
  return n;
}

const blockLists = new WeakMap<IPNet[], { v4: BlockList; v6: BlockList }>();

/**
 * IP subtree matching via node:net BlockList. IPv4 and IPv6 subtrees are kept
 * in separate lists so that an address only matches subtrees of its own
 * family, as in Go (no IPv4-mapped cross-matching).
 */
function ipQuery(list: IPNet[], ip: Uint8Array, b: Budget): IPNet | undefined {
  if (list.length === 0) return undefined;
  spend(b, list.length);
  let bl = blockLists.get(list);
  if (!bl) {
    bl = { v4: new BlockList(), v6: new BlockList() };
    for (const n of list) {
      const masked = n.ip.map((x, i) => x & n.mask[i]);
      if (n.ip.length === 4) bl.v4.addSubnet(ipText(masked), prefixLength(n.mask), 'ipv4');
      else bl.v6.addSubnet(ipText(masked), prefixLength(n.mask), 'ipv6');
    }
    blockLists.set(list, bl);
  }
  const hit = ip.length === 4 ? bl.v4.check(ipText(ip), 'ipv4') : bl.v6.check(ipText(ip), 'ipv6');
  return hit ? (list.find((n) => n.ip.length === ip.length) as IPNet) : undefined;
}

/**
 * Host constraints for URI and rfc822Name. Permitted: RFC 5280 §4.2.1.10,
 * "host" is exactly that host and ".host" any subdomain (Go also lets "host"
 * permit subdomains). Excluded: Go's DNS rule, "host" excludes the host and its
 * subdomains. The result is never more permissive than either rule.
 */
function hostQuery(list: string[], permitted: boolean, host: string, b: Budget): string | undefined {
  if (list.length === 0) return undefined;
  spend(b, list.length);
  for (const c of list) {
    if (c.length === 0) return c;
    if (!permitted || c[0] === '.' ? dnsHasSuffix(c, host) : toLowerASCII(c) === host) return c;
  }
  return undefined;
}

interface MailboxConstraints {
  mailboxes: { text: string; local: string; domain: string }[];
  domains: string[];
}
const mailboxCache = new WeakMap<string[], MailboxConstraints>();

/** Email constraints are split and parsed once per certificate, not per SAN. */
function mailboxConstraints(list: string[]): MailboxConstraints {
  let m = mailboxCache.get(list);
  if (!m) {
    m = { mailboxes: [], domains: [] };
    for (const c of list) {
      if (!c.includes('@')) {
        m.domains.push(c);
        continue;
      }
      const parsed = parseRFC2821Mailbox(c);
      if (parsed) m.mailboxes.push({ text: c, local: parsed.local, domain: toLowerASCII(parsed.domain) });
    }
    mailboxCache.set(list, m);
  }
  return m;
}

function emailQuery(list: string[], permitted: boolean, m: Mailbox, b: Budget): string | undefined {
  if (list.length === 0) return undefined;
  const { mailboxes, domains } = mailboxConstraints(list);
  spend(b, mailboxes.length);
  for (const c of mailboxes) if (c.local === m.local && c.domain === m.domain) return c.text;
  return hostQuery(domains, permitted, m.domain, b);
}

/** Generic permitted/excluded evaluation, as constraints.go: checkConstraints. */
function check<V>(
  type: string,
  permitted: unknown[],
  excluded: unknown[],
  q: (list: never[], permitted: boolean) => unknown,
  shown: V,
): void {
  if (permitted.length > 0 && q(permitted as never[], true) === undefined) {
    throw new ConstraintError(`${type} ${JSON.stringify(shown)} is not permitted by any constraint`);
  }
  if (excluded.length > 0) {
    const hit = q(excluded as never[], false);
    if (hit !== undefined) {
      throw new ConstraintError(`${type} ${JSON.stringify(shown)} is excluded by constraint ${JSON.stringify(typeof hit === 'string' ? hit : 'IP range')}`);
    }
  }
}

interface ParsedURI {
  uri: string;
  domain: string;
}

/** Port of constraints.go: parseURIs. */
function parseURIs(san: GeneralNames): ParsedURI[] {
  return san.uris.map((uri, i) => {
    const host = toLowerASCII(san.uriHosts[i]); // hostname from WHATWG URL, without port
    if (host.length === 0) throw new ConstraintError(`URI with empty host (${JSON.stringify(uri)}) cannot be matched against constraints`);
    if (isIP(host) !== 0 || (host.startsWith('[') && host.endsWith(']'))) {
      throw new ConstraintError(`URI with IP (${JSON.stringify(uri)}) cannot be matched against constraints`);
    }
    return { uri, domain: host };
  });
}

function checkOne(nc: NameConstraints, san: GeneralNames, uris: ParsedURI[], emails: Mailbox[], b: Budget): void {
  for (const ip of san.ips) {
    check('IP address', nc.permittedIP, nc.excludedIP, (l: IPNet[]) => ipQuery(l, ip, b), ipText(ip));
  }
  for (const d of san.dns) {
    if (!domainNameValid(d, false)) throw new ConstraintError(`cannot parse dnsName ${JSON.stringify(d)}`);
    check('DNS name', nc.permittedDNS, nc.excludedDNS, (l: string[], p: boolean) => dnsQuery(l, p, d, b), d);
  }
  for (const u of uris) {
    if (!domainNameValid(u.domain, false)) throw new ConstraintError(`URI SAN ${JSON.stringify(u.uri)} failed to parse`);
    check('URI', nc.permittedURI, nc.excludedURI, (l: string[], p: boolean) => hostQuery(l, p, u.domain, b), u.uri);
  }
  for (const e of emails) {
    if (!domainNameValid(e.domain, false)) throw new ConstraintError(`cannot parse rfc822Name ${JSON.stringify(e)}`);
    check('email address', nc.permittedEmail, nc.excludedEmail, (l: string[], p: boolean) => emailQuery(l, p, e, b), `${e.local}@${e.domain}`);
  }
}

/**
 * Port of constraints.go: checkChainConstraints. chain[0] is the leaf. The
 * constraints of chain[j] apply to the SANs of every chain[i] with i < j.
 * `budget` is shared by all candidate chains of one verification.
 */
export function checkChainConstraints(chain: ParsedCertificate[], budget: Budget): void {
  const constrained = chain.map((c, j) => ({ c, j })).filter((x) => x.c.nameConstraints !== undefined);
  if (constrained.length === 0) return;
  for (let i = 0; i < chain.length; i++) {
    const cert = chain[i];
    const applicable = constrained.filter((x) => x.j > i);
    if (applicable.length === 0) continue;
    // RFC 5280 §4.2.1.10: without a SAN, rfc822Name constraints apply to the
    // subject's emailAddress attributes (Go skips such certificates).
    const emailConstrained = applicable.some(({ c }) => c.nameConstraints!.permittedEmail.length + c.nameConstraints!.excludedEmail.length > 0);
    const san: GeneralNames | undefined = cert.san ??
      (emailConstrained && cert.subjectEmails.length > 0 ? { dns: [], ips: [], emails: cert.subjectEmails, uris: [], uriHosts: [] } : undefined);
    if (!san) continue;
    const uris = parseURIs(san);
    const emails = san.emails.map((e) => {
      const m = parseRFC2821Mailbox(e);
      if (!m) throw new ConstraintError(`cannot parse rfc822Name ${JSON.stringify(e)}`);
      return { local: m.local, domain: toLowerASCII(m.domain) };
    });
    for (const { c } of applicable) checkOne(c.nameConstraints!, san, uris, emails, budget);
  }
}
