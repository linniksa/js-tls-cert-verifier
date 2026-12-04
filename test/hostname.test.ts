// Wildcard and reference-name rules that differ between Go and Chromium
// (docs/UPSTREAM_MAP.md H1–H8). Certificate-level positive/negative controls
// are in fixtures.test.ts; these check the PSL decision table directly.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { canonicalReference, publicSuffix, wildcardAllowed } from '../src/internal.ts';

test('public suffix: single, multi-label, wildcard and exception rules', () => {
  assert.equal(publicSuffix('example.com'), 'com');
  assert.equal(publicSuffix('a.example.co.uk'), 'co.uk');
  assert.equal(publicSuffix('foo.kawasaki.jp'), 'foo.kawasaki.jp'); // *.kawasaki.jp
  assert.equal(publicSuffix('city.kawasaki.jp'), 'kawasaki.jp'); // !city.kawasaki.jp
  assert.equal(publicSuffix('app.corp'), 'corp'); // unknown TLD → implicit "*"
  // IDN rules are stored as A-labels: a two-label IDN rule (Thai), where the implicit "*" rule would give one label.
  assert.equal(publicSuffix('shop.xn--12c1fe0br.xn--o3cw4h'), 'xn--12c1fe0br.xn--o3cw4h');
  // Private-section entries are not public suffixes for this purpose (Chromium EXCLUDE_PRIVATE_REGISTRIES).
  assert.equal(publicSuffix('foo.appspot.com'), 'com');
});

test('wildcards are refused directly under a public suffix (Chromium VerifyHostname)', () => {
  const cases: [string, boolean][] = [
    ['app.example.com', true], // *.example.com
    ['example.com', false], // *.com
    ['example.co.uk', false], // *.co.uk
    ['app.example.co.uk', true],
    ['app.corp', false], // *.corp
    ['app.example.corp', true],
    ['foo.appspot.com', true], // private registry: allowed, as in Chromium
    ['city.kawasaki.jp', false], // registry of city.kawasaki.jp is kawasaki.jp (exception rule), as in Chromium
    ['co.uk', false], // the name itself is a public suffix (Chromium would allow *.uk here)
    ['a.city.kawasaki.jp', true],
    ['localhost', false], // no parent domain
    ['1.2.3.4', false], // numeric
  ];
  for (const [ref, want] of cases) assert.equal(wildcardAllowed(ref), want, ref);
});

test('reference names must be canonical', () => {
  assert.deepEqual(canonicalReference('App.Example.COM'), { kind: 'dns', name: 'app.example.com' });
  assert.deepEqual(canonicalReference('app.example.com.'), { kind: 'dns', name: 'app.example.com' });
  assert.deepEqual(canonicalReference('10.0.0.1'), { kind: 'ip', text: '10.0.0.1' });
  assert.deepEqual(canonicalReference('[::1]'), { kind: 'ip', text: '::1' });
  assert.deepEqual(canonicalReference('xn--e1afmkfd.xn--p1ai'), { kind: 'dns', name: 'xn--e1afmkfd.xn--p1ai' });
  for (const bad of ['', 'a b', '127.1', '0x7f.0.0.1', 'пример.рф', '[10.0.0.1]', 'a..b', 'x'.repeat(64) + '.com', 'fe80::1%eth0']) {
    assert.equal(canonicalReference(bad), undefined, JSON.stringify(bad));
  }
});
