// Port of Go's src/crypto/x509/x509limbo_test.go harness (go1.27.4) onto this
// library. Trusted certificates are used directly as roots (as Go's CertPool
// does), so this compares path validation, not bundle classification.
import { readFileSync } from 'node:fs';
import { DEFAULT_LIMITS, Pool, parseCertificate, parsePemCertificates, verifyInternal } from '../../src/internal.ts';
import { limboPath } from './fetch-limbo.ts';

interface Testcase {
  id: string;
  features: string[];
  validation_kind: string;
  trusted_certs: string[];
  untrusted_intermediates: string[];
  peer_certificate: string;
  validation_time: string | null;
  signature_algorithms: string[];
  key_usage: string[];
  extended_key_usage: string[];
  expected_result: 'SUCCESS' | 'FAILURE';
  expected_peer_name: { kind: string; value: string } | null;
  description: string;
}

export interface Outcome {
  id: string;
  skip?: string;
  expected: boolean;
  go: boolean | undefined;
  ours: boolean;
  reason?: string;
  message?: string;
}

function skipReason(tc: Testcase): string | undefined {
  for (const f of ['has-crl', 'max-chain-depth', 'name-constraint-dn']) {
    if (tc.features.includes(f)) return `feature ${f}`;
  }
  if (tc.validation_kind !== 'SERVER') return 'client validation';
  if (tc.signature_algorithms.length !== 0 || (tc.key_usage.length !== 0 && !tc.key_usage.includes('digitalSignature'))) {
    return 'custom algorithms or key usage';
  }
  for (const e of tc.extended_key_usage) if (e !== 'serverAuth') return `EKU ${e}`;
  if (tc.expected_peer_name && !['DNS', 'IP'].includes(tc.expected_peer_name.kind)) return `peer kind ${tc.expected_peer_name.kind}`;
  return undefined;
}

function poolOf(pems: string[]): Pool {
  const p = new Pool();
  for (const text of pems) {
    let ders: Buffer[] = [];
    try {
      ders = parsePemCertificates(text, 1000);
    } catch {
      continue;
    }
    for (const d of ders) {
      try {
        p.add(parseCertificate(d, DEFAULT_LIMITS.maxCertificateBytes));
      } catch {
        // like Go's AppendCertsFromPEM: unparseable certificates are skipped
      }
    }
  }
  return p;
}

export async function runLimbo(filter?: (id: string) => boolean): Promise<Outcome[]> {
  const limbo = JSON.parse(readFileSync(await limboPath(), 'utf8')) as { testcases: Testcase[] };
  const go = JSON.parse(readFileSync(new URL('go-limbo-verdicts.json', import.meta.url), 'utf8')).verdicts as Record<string, { skip?: string; ok: boolean }>;
  const out: Outcome[] = [];
  for (const tc of limbo.testcases) {
    if (filter && !filter(tc.id)) continue;
    const expected = tc.expected_result === 'SUCCESS';
    const g = go[tc.id];
    const skip = skipReason(tc);
    if (skip) {
      out.push({ id: tc.id, skip, expected, go: undefined, ours: false });
      continue;
    }
    const res = verifyInternal(
      {
        hostname: tc.expected_peer_name?.value,
        leaf: tc.peer_certificate,
        intermediates: [],
        time: tc.validation_time ? new Date(tc.validation_time) : new Date(),
      },
      poolOf(tc.trusted_certs),
      poolOf(tc.untrusted_intermediates),
      // The corpus contains chains longer than the browser default.
      { ...DEFAULT_LIMITS, maxIntermediates: 64 },
    );
    out.push({
      id: tc.id,
      expected,
      go: g?.skip ? undefined : g?.ok,
      ours: res.ok,
      reason: res.ok ? undefined : res.reason,
      message: res.ok ? undefined : res.message,
    });
  }
  return out;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const outcomes = await runLimbo();
  const ran = outcomes.filter((o) => !o.skip);
  const s = {
    total: outcomes.length,
    skipped: outcomes.length - ran.length,
    ran: ran.length,
    matchesExpected: ran.filter((o) => o.ours === o.expected).length,
    matchesGo: ran.filter((o) => o.ours === o.go).length,
    goMatchesExpected: ran.filter((o) => o.go === o.expected).length,
    oursAcceptsExpectedReject: ran.filter((o) => o.ours && !o.expected).map((o) => o.id),
    oursRejectsExpectedAccept: ran.filter((o) => !o.ours && o.expected).map((o) => `${o.id}: ${o.reason}: ${o.message}`),
    differsFromGo: ran.filter((o) => o.ours !== o.go).map((o) => `${o.id}: ours=${o.ours ? 'ok' : o.reason} go=${o.go} expected=${o.expected}`),
  };
  console.log(JSON.stringify(s, null, 2));
}
