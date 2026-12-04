# Verification report

Original verification record for 0.1.0: what was run, what was not, and what that means for readiness. Rule-by-rule sources are in [UPSTREAM_MAP.md](UPSTREAM_MAP.md).

## Environment

Linux x64, Node v24.22.3 (OpenSSL backend), Go go1.27.4 for the oracles. No network during verification; the limbo corpus is downloaded once and checked by SHA-256.

## Test suites (`npm test`)

| Suite | What it checks | Result |
|---|---|---|
| `test/fixtures.test.ts` | 105 generated cases (fixed time 2026-06-15T12:00:00Z), each with an expected reason, positive and negative controls. Each case is also run through Go `x509.Verify` with an explicit root pool. A case with a different verdict than Go must be listed, and the test checks its direction. Another test checks that every required rejection reason and positive scenario has a case | all pass. 18 verdict differences from Go: 17 stricter here, 1 more lenient (a critical `msApplicationPolicies` next to an EKU is accepted, Chromium exception P9) |
| `test/upstream.test.ts` | Go's own `verifyTests` and `nameConstraintsTests` tables, exported from go1.27.4 with `go test -overlay` (GOROOT untouched): 133 cases | 129 run and pass, 4 skipped (non-serverAuth EKU); 5 listed differences (`LeafInRoots`; four cases with the undefined GeneralName tag [9] in SAN or NameConstraints, rejected here as malformed) |
| `test/limbo.test.ts` | x509-limbo at the version Go pins, through a port of Go's `x509limbo_test.go` harness | 9746 cases run; 9705 match the corpus expectation (Go: 9694). All 54 differences from the corpus or Go are pinned. Invariant checked: **whenever this package accepts, Go accepts too** |
| `test/parser.test.ts` | Parser and input-handling regressions on DER-edited fixtures: calendar dates, RSA SPKI parameters, empty keyUsage, certificatePolicies, AIA, RSASSA-PSS parameters, input accessors, Proxy and shadowed byte inputs, `Date` objects, signature budget vs filters, chain length, key-rollover bundle, name-constraint subtree forms, policy qualifier and AIA syntax, PSS issuer keys, cycle detection, long mailboxes | pass |
| `test/hostname.test.ts` | PSL table (exceptions, wildcards, unknown TLDs), `wildcardAllowed`, rejected reference identifiers | pass |
| `test/config.test.ts` | Bundle configuration errors, CRLF and comments in PEM, DER/PEM equivalence, `verify` never throws, limits, v1 and unverifiable roots, malformed options, a 15× huge-OID input under 500 ms, DER with an embedded PEM block, oversized DER | pass |

Totals at the last run: 274 tests, 270 pass, 0 fail, 4 skipped. `tsc` typecheck clean. `npm pack --dry-run`: 32 files, 48.2 kB packed, 127.0 kB unpacked; no test data, keys or PSL source in the tarball.

### x509-limbo differences (54)

| Group | Count | Meaning |
|---|---|---|
| Accepted here and by Go, corpus expects failure | 35 | Inherited Go leniency (missing AKI/SKI, serial encoding, CN-only cases that never apply because CN is ignored, EKU on roots, RSA modulus not divisible by 8, …). Same verdict as Go. |
| Rejected here, Go accepts, corpus expects failure | 13 | Stricter rules that agree with the corpus: NC work limits, empty EKU, empty keyUsage on a root, keyCertSign or NameConstraints on a non-CA leaf, `requireExplicitPolicy`, wildcard on a public suffix, DSA, RSA < 2048, and a CA certificate in leaf position whose keyUsage lacks digitalSignature (the leaf KU rule; there is no blanket CA-as-leaf rejection). |
| Rejected here and by Go, corpus expects success | 4 | Inherited Go strictness: self-issued certificates counted for pathLen and NC, `otherName` NC in a critical extension, fractional `notAfter`. |
| Rejected here, Go accepts, corpus expects success | 2 | Leaf keyUsage rule (P17): a leaf whose KU has only keyCertSign is rejected. Deliberate, fail closed. |

No difference is in the accepting direction relative to Go.

## Reviews

Four review passes. Each finding below was reproduced or traced in the code before it was fixed. Fixes have a regression test unless marked otherwise.

**1. Independent session, same provider (Claude).**

| Finding | Fix |
|---|---|
| SAN read by two parsers (node:crypto for hostname, ours for Name Constraints); a form one skips and the other reads could bypass NC | Strict GeneralName tags and forms (D10); the name matched by `checkHost`/`checkIP` must be in our SAN list |
| A long OID could cause quadratic work | OIDs capped at 64 bytes |
| v1 CA certificates could become trust anchors | Every bundle certificate must be v3 with BC cA=TRUE |
| A self-issued root with a broken self-signature was silently demoted | `unverifiable_root` configuration error |
| Inaccuracies in UPSTREAM_MAP (file names, Go test names, H7, P12, ML-DSA) | Corrected |

**2. Cross-provider: OpenAI `gpt-6.2-astra` via Codex CLI, clean read-only session, first run.** Its final report was blocked by the provider's content filter; these findings were recovered from its probe log.

| Finding | Severity | Fix |
|---|---|---|
| `new X509Certificate(buf)` parses a PEM block found anywhere in the buffer before DER. A DER certificate with an embedded PEM block in an extension was read as the embedded certificate by node:crypto (signature, key, EKU, hostname) and as the outer one by the DER reader (issuer, BC, pathLen, NC, SAN). Wrapping a constrained intermediate this way would drop its constraints | high | `x509.raw` must equal the input bytes |
| A 1 MiB DER input was copied before the 64 KiB limit was checked; a rejected hostname was echoed in full | low | size checked first; message truncated |
| `verify` threw when an input getter threw; `createVerifier(pem, null)` threw `TypeError`; `limits: 17` and `limits: { toString: 1 }` were accepted | low | input read once inside a guard; options and limits type-checked with own keys |
| `*.example.com` does not match `a_b.example.com` (node:crypto refuses underscores under a wildcard) | info | stricter than Chromium; kept |

**3. Cross-provider: `gpt-6.2-astra`, second run, complete report (21 findings).**

| Finding | Severity | Resolution |
|---|---|---|
| GeneralSubtree minimum/maximum were ignored (as in Go), widening a bounded subtree | high | rejected at parse (D4) |
| README said removing an intermediate from the bundle revokes it; the server can still present it | high | README corrected |
| Validity dates came from node:crypto; Node 24.11 does not check `ASN1_TIME_to_tm`, so a malformed date could become a finite time | high | dates parsed strictly in `src/der.ts` (D12). Source finding, not reproduced on 24.11 |
| URI and email host constraints matched subdomains (Go behavior) | medium | RFC 5280: `host` exact, `.host` subdomains |
| WHATWG `URL` supplied a host for `https:host/path` (no authority) | medium | authority required in the signed string |
| certificatePolicies: duplicate OIDs accepted; unknown qualifiers in a critical extension skipped | medium | duplicates rejected (Go); unknown critical qualifiers unhandled (Chromium) |
| Root with an empty keyUsage could sign | medium | empty keyUsage is malformed |
| Non-CA leaf with keyCertSign or NameConstraints accepted | medium | rejected |
| rsaEncryption SPKI without NULL parameters accepted (Go rejects) | medium | rejected |
| Empty-constraint scan not charged to the NC budget | medium | charged; fixture `limit-name-constraint-empty-last` |
| Verification time read twice through an overridable `getTime` | medium | read once from the Date internal slot |
| Formatting a thrown non-Error could make `verify` throw | medium | fixed messages |
| Array spread used a custom iterator after the length check | medium | copied by index |
| `alreadyInChain` stopped scanning at a SAN-presence mismatch (as in Go) | medium | scan continues |
| Budget exhaustion after a completed chain failed a filter was reported as the filter failure | medium | `path_building_limit` |
| A valid key-rollover CA in the bundle caused `unverifiable_root` | medium | AKI naming another key → untrusted intermediate |
| RSASSA-PSS accepted only three exact encodings; Go also accepts absent hash parameters | low | parsed field by field, Go's rule |
| AIA validation overstated | low | each AccessDescription fully validated |
| This report overcounted Go differences | low | the fixture test now requires a real verdict difference and checks its direction |
| No `chain_too_long` test; `X509v1Intermediate` is rejected for its key size, not for v1 | low | test added; map corrected |
| Two regression tests asserted less than their names claimed | low | huge-OID test asserts the parser rejection; oversized-DER test renamed |

**4. Cross-provider: `gpt-6.2-astra`, re-review of the fixed state.** 35 items: 12 confirmed earlier fixes as correct (SAN cross-check, OID cap, v1 anchors, broken root, embedded PEM, underscore wildcard, empty keyUsage, non-CA leaf checks, Date handling, Go-difference count, chain length, test names). The rest:

| Finding | Severity | Resolution |
|---|---|---|
| `https:///host/path` (empty authority) still got a host from WHATWG `URL` | high | the host is taken from the signed authority; any WHATWG normalization of it means no usable host |
| Email constraints skipped the subject `emailAddress` of a SAN-less certificate (Go behavior) | medium | applied, as RFC 5280 requires |
| An empty permitted list next to a non-empty excluded list was accepted; a constructed DNS base in a non-critical NameConstraints was dropped as "unsupported" | medium | each list must be non-empty; every base must be a well-formed GeneralName |
| Empty certificatePolicies accepted; CPS/UserNotice values not type-checked | medium | rejected |
| Issuer keys with the id-RSASSA-PSS SPKI algorithm accepted (Go does not parse them) | medium | rejected |
| AIA accessLocation tag/form not checked | medium | GeneralName form check shared with SAN and NameConstraints |
| Mailbox constraints re-parsed per SAN; NC budget was per candidate chain | medium | parsed once per certificate; one budget per verification |
| `String.fromCharCode(...bytes)` on a long mailbox could throw `RangeError` → `internal_error` | medium | non-variadic conversion |
| An oversized `intermediates` array (or Proxy) escaped the snapshot | medium | rejected as `input_too_large` before anything else reads it |
| The final error handler inspected the caught value | medium | constant message |
| README: removing a root does not distrust a CA that another root cross-signed | medium | README corrected |
| Rollover classification took a missing SKI as evidence of a different key | low | requires a non-empty AKI that differs from a present SKI, or a verified same-name bundle signer |
| Byte-input size read through caller-visible `length` | low | `%TypedArray%` internal-slot accessors; Proxies are `invalid_input` |
| PEM parser split the whole bundle into lines up front | low | scanned by offset (no dedicated test: memory behavior) |
| Throwing `options` getters escaped; `limits: []` and `intermediates: null` accepted | low | `invalid_argument`, `invalid_limits`, `invalid_input` |
| GeneralizedTime years 0000–0099 rejected | low | `setUTCFullYear` |
| Excluded URI/email hosts were narrower than Go's | low | excluded hosts keep Go's subdomain rule |
| A name-constraint violation on one chain could hide budget exhaustion on another | low | `path_building_limit` when any chain was left undecided (no dedicated test) |
| An explicit default trailerField was accepted in PSS parameters (BoringSSL rejects) | low | rejected |
| The cycle fix had no test that distinguishes it | low | test with same-key certificates with and without SAN |
| The fixture "coverage" test only counted cases; the IDN PSL test passed without IDN data | low | replaced by required-reason and required-scenario checks; two-label IDN rule |
| Documentation: AKI/SKI role, H8 wording, D12 source name, README DER statement, CA-as-leaf attribution | low | corrected |

The fixed state after pass 4 has **not** been re-reviewed.

## Not done

- **No re-review after pass 4.**
- **No runs on Node 24.11** (the minimum in `engines`), Windows or macOS.
- **No BoringSSL-backed runtime in the current scope.** An earlier, now out-of-scope run of the full suite under Electron 45.5.0 (`ELECTRON_RUN_AS_NODE`, BoringSSL) passed on Linux; Electron integration is not part of this package.
- **No comparison against a real Chromium binary.** Chromium behavior is taken from source at the pinned tag; full equivalence is not claimed.
- **No fuzzing.** Malformed-input coverage comes from fixtures, limbo and the DER reader's strictness.
- Revocation, CT and other WebPKI policy are out of scope by design (README, trust boundary).

## Readiness

**Publication:** after a re-review of the state after pass 4, once `"private": true` is removed. Licensing (BSD-3 with the Go notice, PSL MPL-2.0 note) and the tarball contents were checked.

**Production:** not yet. It needs an independent security review by a party outside this development process, runs on the supported Node range (24.11 and the latest 24.x) and target platforms, and fuzzing of `parseCertificate` and `parsePemCertificates`.
