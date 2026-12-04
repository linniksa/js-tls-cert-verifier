// Go go1.27.4 verify_test.go (verifyTests) and name_constraints_test.go
// (nameConstraintsTests), exported with Go's verdicts by test/corpus/go-export.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { applicable, runUpstream, upstreamCases } from './corpus/upstream.ts';

const DIFFERENCES: Record<string, string> = {
  'verifyTests/LeafInRoots': 'P19: Chromium does not accept a trust anchor as the end-entity certificate',
  'nameConstraintsTests/unknown name types are unconstrained': 'D10: an undefined GeneralName tag [9] in SAN is rejected (two parsers read SAN)',
  'nameConstraintsTests/unknown name types allowed in constrained chain': 'D10: as above',
  'nameConstraintsTests/unknown excluded constraint does not affect other names': 'D4: an undefined GeneralName tag [9] in NameConstraints makes the CA malformed',
  'nameConstraintsTests/unknown permitted constraint does not affect other names': 'D4: as above',
};

for (const c of upstreamCases) {
  const id = `${c.suite}/${c.name}`;
  const skip = applicable(c);
  test(id, { skip }, () => {
    const r = runUpstream(c);
    if (DIFFERENCES[id]) {
      assert.notEqual(r.ok, c.goOk, 'listed difference no longer differs');
    } else {
      assert.equal(r.ok, c.goOk, `ours=${r.ok ? 'ok' : `${r.reason}: ${r.message}`} go=${c.goOk ? 'ok' : c.goError}`);
    }
  });
}
