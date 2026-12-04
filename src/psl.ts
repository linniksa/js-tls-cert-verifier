// Public suffix lookup over the ICANN section of the Chromium 156 PSL snapshot.
// Standard PSL algorithm (https://github.com/publicsuffix/list/wiki/Format):
// the longest matching rule wins, exception rules override wildcards, and a
// name with no matching rule falls back to the implicit "*" rule, so an unknown
// TLD such as "corp" is a public suffix (Chromium INCLUDE_UNKNOWN_REGISTRIES).

import { brotliDecompressSync } from 'node:zlib';
import { PSL_ICANN_RULES_BR } from './psl-data.ts';

let exact: Set<string> | undefined;
let wildcard: Set<string> | undefined;
let exception: Set<string> | undefined;

function load(): void {
  exact = new Set();
  wildcard = new Set();
  exception = new Set();
  for (const r of brotliDecompressSync(Buffer.from(PSL_ICANN_RULES_BR, 'base64')).toString().split('\n')) {
    if (r.startsWith('!')) exception.add(r.slice(1));
    else if (r.startsWith('*.')) wildcard.add(r.slice(2));
    else exact.add(r);
  }
}

/** Returns the public suffix of a canonical (lower-case, A-label) domain. */
export function publicSuffix(domain: string): string {
  if (!exact) load();
  const labels = domain.split('.');
  let best = labels[labels.length - 1]; // implicit "*" rule
  for (let i = labels.length - 1; i >= 0; i--) {
    const candidate = labels.slice(i).join('.');
    if (exception!.has(candidate)) {
      return labels.slice(i + 1).join('.');
    }
    if (exact!.has(candidate) && candidate.length > best.length) best = candidate;
    if (i > 0 && wildcard!.has(candidate)) {
      const withWild = labels.slice(i - 1).join('.');
      // An exception one label deeper overrides the wildcard.
      if (!exception!.has(withWild) && withWild.length > best.length) best = withWild;
    }
  }
  return best;
}
