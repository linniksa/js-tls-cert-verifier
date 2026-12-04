// Regenerates test/corpus/limbo-differences.json (every case where this
// library disagrees with the corpus expectation or with Go).
import { writeFileSync } from 'node:fs';
import { runLimbo } from './limbo.ts';

const outcomes = await runLimbo();
const diffs = outcomes
  .filter((o) => !o.skip && (o.ours !== o.expected || o.ours !== o.go))
  .map((o) => ({ id: o.id, expected: o.expected ? 'SUCCESS' : 'FAILURE', go: o.go ? 'ok' : 'reject', ours: o.ours ? 'ok' : o.reason }));
writeFileSync(new URL('limbo-differences.json', import.meta.url), JSON.stringify(diffs, null, 1) + '\n');
console.log(`${diffs.length} differences`);
