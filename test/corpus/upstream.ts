// Runs Go's own table-driven tests (exported by test/corpus/go-export) on this library.
import { readFileSync } from 'node:fs';
import { DEFAULT_LIMITS, Pool, parseCertificate, parsePemCertificates, verifyInternal } from '../../src/internal.ts';

export interface UpstreamCase {
  suite: string;
  name: string;
  roots: string[] | null;
  intermediates: string[] | null;
  leaf: string;
  dnsName: string;
  time: number;
  keyUsages: number[] | null;
  goOk: boolean;
  goError?: string;
}

const EKU_SERVER_AUTH = 1; // Go ExtKeyUsageServerAuth

export const upstreamCases: UpstreamCase[] = JSON.parse(readFileSync(new URL('go-upstream-cases.json', import.meta.url), 'utf8')).cases;

export function applicable(c: UpstreamCase): string | undefined {
  const ku = c.keyUsages ?? [];
  if (ku.length === 0 || (ku.length === 1 && ku[0] === EKU_SERVER_AUTH)) return undefined;
  return `requests key usages ${ku.join(',')}; this library verifies TLS server authentication only`;
}

function pool(pems: string[] | null): Pool {
  const p = new Pool();
  for (const text of pems ?? []) {
    for (const der of parsePemCertificates(text, 100)) {
      try {
        p.add(parseCertificate(der, DEFAULT_LIMITS.maxCertificateBytes));
      } catch {
        // skipped, like CertPool.AppendCertsFromPEM
      }
    }
  }
  return p;
}

export function runUpstream(c: UpstreamCase) {
  return verifyInternal(
    { hostname: c.dnsName || undefined, leaf: c.leaf, intermediates: [], time: new Date(c.time * 1000) },
    pool(c.roots),
    pool(c.intermediates),
    DEFAULT_LIMITS,
  );
}

if (import.meta.url === `file://${process.argv[1]}`) {
  for (const c of upstreamCases) {
    const skip = applicable(c);
    if (skip) continue;
    const r = runUpstream(c);
    if (r.ok !== c.goOk) console.log(`${c.suite} | ${c.name} | ours=${r.ok ? 'ok' : r.reason + ': ' + r.message} | go=${c.goOk ? 'ok' : c.goError}`);
  }
}
