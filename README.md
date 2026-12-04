# tls-cert-verifier

Offline verification of a TLS server certificate chain and hostname against a CA bundle, for Node.js ≥ 24.11.

- Path building and validation are ported from Go `crypto/x509` at go1.27.4 (`7b28810`).
- Parsing, signature checks and host/IP matching use the public `node:crypto` API. A small DER reader covers the fields `node:crypto` does not expose, and re-reads validity dates, which older Node 24 releases convert unreliably.
- Hostname rules follow Chromium 156, including the public suffix check for wildcards.
- No network, subprocesses or system trust store.

Install with `npm install tls-cert-verifier`. Read the [verification report](https://github.com/linniksa/js-tls-cert-verifier/blob/main/docs/VERIFICATION_REPORT.md) before using it in production.

## API

```js
import { createVerifier, VerifierConfigError } from 'tls-cert-verifier';

// Parses and classifies the bundle once. Throws VerifierConfigError (with a code) on a bad bundle.
const verifier = createVerifier(caBundlePem);

const result = verifier.verify({
  hostname: 'app.example.com',  // DNS name (A-labels) or IP: '10.0.0.1', '[2001:db8::1]'
  leaf,                         // DER bytes or one PEM block
  intermediates,                // what the server sent after the leaf, in any order (untrusted)
  time: new Date(),             // optional
});
// → { ok: true, chain: [...leaf → trust anchor, each with source] }
// → { ok: false, reason: 'expired' | 'hostname_mismatch' | 'unknown_authority' | ..., message, certificate? }
```

`verify` never throws. `reason` is one of the `FailureReason` values in [src/types.ts](https://github.com/linniksa/js-tls-cert-verifier/blob/main/src/types.ts). Configuration errors (`VerifierConfigError.code`) are `invalid_argument`, `empty_bundle`, `malformed_pem`, `unexpected_pem_block` (for example a private key in the bundle), `malformed_certificate`, `not_a_ca`, `no_trust_anchors`, `unverifiable_root`, `bundle_too_large`, `too_many_certificates`, `invalid_limits` and `unsupported_runtime`.

How the bundle is classified: only a self-issued certificate whose signature verifies with its own key becomes a trust anchor. Every other CA certificate in the bundle, like every certificate the server sends, is only an untrusted intermediate. A self-issued certificate that is not self-signed is accepted as an intermediate only when it looks like a key rollover (it verifies under another same-name bundle certificate, or its authorityKeyIdentifier names a key other than its own); otherwise it is reported as `unverifiable_root`.

Limits (`createVerifier(pem, { limits })`, each capped by a hard maximum):

| Limit | Default |
|---|---|
| Bundle size / certificates | 4 MiB / 1000 |
| One certificate (DER) | 64 KiB |
| Presented intermediates | 16 |
| Signature checks per verification (Go) | 100 |
| Chain length | 12 |
| Name-constraint comparisons | 2²⁰ |

## Trust boundary

What `ok: true` means: the presented chain is signed up to a trust anchor in *your* bundle, valid at `time`, allowed for TLS server authentication and for `hostname`. Nothing else is checked:

- **Revocation is not checked.** There are no CRLs, OCSP or network. A revoked certificate is accepted until it expires. Removing a **root** from the bundle (and creating a new verifier) disables the paths that end at it, but a CA below it can still validate through another root that cross-signed it. Removing an **intermediate** does nothing: the server can still present it. To distrust a CA, remove every root that can reach it, or check the returned `chain` (fingerprints, subjects) in your own code and reject it.
- **No Certificate Transparency or other public-WebPKI policy.** If you use the result to override a platform or browser verifier, you take over those responsibilities, along with any caching of the verdict.
- **The bundle is the trust decision.** Every root in it can issue certificates for any name, unless that root carries Name Constraints.
- **TLS handshake facts** (the cipher suite, the handshake signature) are not seen here. They are the TLS stack's job.

## Behavior vs Go and Chromium

Rule-by-rule mapping with sources and tests: [docs/UPSTREAM_MAP.md](https://github.com/linniksa/js-tls-cert-verifier/blob/main/docs/UPSTREAM_MAP.md). Main points:

- **Go:** path building, cycles, signature budget, BasicConstraints, pathLen, EKU nesting, Name Constraints (DNS/IP/email/URI) and unknown critical extensions.
- **Chromium:** wildcards are refused directly under an ICANN public suffix (`*.com`, `*.co.uk`, `*.corp`). Intermediates need keyCertSign. Ed25519 is rejected. A trust anchor cannot be the leaf. A critical `msApplicationPolicies` is allowed when EKU is present.
- **Stricter than Go:** RSA ≥ 2048. Leaf keyUsage must allow digitalSignature (or keyEncipherment for RSA), and a non-CA leaf must not carry keyCertSign or NameConstraints. Empty keyUsage and empty EKU are malformed. `requireExplicitPolicy` and anyPolicy mappings are rejected, not evaluated. Permitted URI and email hosts follow RFC 5280 (`host` is exact, `.host` means subdomains); excluded ones also cover subdomains, as in Go. Email constraints also apply to the subject `emailAddress` of a certificate without SAN. Issuer keys with the id-RSASSA-PSS SPKI algorithm are rejected. Name-constraint subtrees with minimum/maximum are rejected. `directoryName` constraints in a critical NameConstraints extension are rejected (as in Go).
- **Not claimed:** full equivalence with Chromium.

## Gaps in node:crypto

`X509Certificate` does not expose raw issuer/subject bytes, extension criticality, basicConstraints pathLen, keyUsage bits, nameConstraints, the full SAN list, key identifiers, policy constraints or signature parameters. These fields are read by `src/der.ts` and `src/certificate.ts`, and only after `node:crypto` has accepted the certificate.

## Development

| Command | What it does |
|---|---|
| `npm test` | Unit, fixture, Go upstream and x509-limbo tests. Downloads limbo.json once, checked by SHA-256. |
| `cd test/fixtures/gen && go run . -out ..` | Regenerates the fixtures and the Go oracle. |
| `test/corpus/go-export/export.sh` | Re-exports Go's own table tests. |

## License

BSD-3-Clause. Contains code derived from Go (BSD-3-Clause) and Public Suffix List data (MPL-2.0); see [NOTICE](NOTICE).
