// x509-limbo corpus at the version pinned by Go go1.27.4, run through a port
// of Go's x509limbo_test.go harness. Every disagreement with the corpus
// expectation or with Go is pinned in corpus/limbo-differences.json and
// categorized in docs/VERIFICATION_REPORT.md.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync } from 'node:fs';
import { runLimbo } from './corpus/limbo.ts';
import { CACHE } from './corpus/fetch-limbo.ts';

const pinned: { id: string; expected: string; go: string; ours: string }[] = JSON.parse(
  readFileSync(new URL('corpus/limbo-differences.json', import.meta.url), 'utf8'),
);

const offline = !!process.env.LIMBO_OFFLINE && !existsSync(CACHE);

test('x509-limbo: results match the pinned difference list', { skip: offline && 'limbo.json not cached (LIMBO_OFFLINE)' }, async () => {
  const outcomes = await runLimbo();
  const ran = outcomes.filter((o) => !o.skip);
  assert.ok(ran.length > 9700, `ran ${ran.length}`);
  const got = new Map(
    ran
      .filter((o) => o.ours !== o.expected || o.ours !== o.go)
      .map((o) => [o.id, o.ours ? 'ok' : o.reason!]),
  );
  const want = new Map(pinned.map((p) => [p.id, p.ours]));
  assert.deepEqual([...got.entries()].sort(), [...want.entries()].sort());
  // Security direction: wherever we accept, Go accepts too.
  for (const o of ran) if (o.ours) assert.equal(o.go, true, `${o.id}: accepted here but rejected by Go`);
});
