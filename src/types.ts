export type CertificateInput = Uint8Array | string;

export interface VerifyInput {
  /** Reference identifier: DNS name (A-labels) or IP literal, e.g. "app.example.com", "10.0.0.1", "[::1]". */
  hostname: string;
  /** Leaf certificate as DER bytes or a single PEM block. */
  leaf: CertificateInput;
  /** Certificates presented by the server after the leaf, in any order. Untrusted. */
  intermediates?: readonly CertificateInput[];
  /** Verification time. Defaults to the current time. */
  time?: Date;
}

export type FailureReason =
  | 'invalid_input'
  | 'input_too_large'
  | 'malformed_certificate'
  | 'invalid_hostname'
  | 'hostname_mismatch'
  | 'expired'
  | 'not_yet_valid'
  | 'unknown_authority'
  | 'bad_signature'
  | 'insecure_algorithm'
  | 'unsupported_algorithm'
  | 'weak_key'
  | 'not_authorized_to_sign'
  | 'path_length_exceeded'
  | 'name_constraints_violation'
  | 'incompatible_usage'
  | 'invalid_key_usage'
  | 'unhandled_critical_extension'
  | 'unsupported_policy'
  | 'leaf_is_trust_anchor'
  | 'chain_too_long'
  | 'path_building_limit'
  | 'internal_error';

export interface CertificateSummary {
  subject: string;
  issuer: string;
  fingerprint256: string;
  notBefore: Date;
  notAfter: Date;
}

export interface ChainEntry extends CertificateSummary {
  source: 'leaf' | 'presented' | 'bundle_intermediate' | 'trust_anchor';
}

export type VerifyResult =
  | { ok: true; chain: ChainEntry[] }
  | {
      ok: false;
      reason: FailureReason;
      message: string;
      /** The certificate the failure was attributed to, when known. */
      certificate?: CertificateSummary;
    };

export interface VerifierLimits {
  /** Max size of the CA bundle text, bytes. */
  maxBundleBytes: number;
  maxBundleCertificates: number;
  /** Max DER size of any single certificate. */
  maxCertificateBytes: number;
  /** Max number of server-presented intermediates. */
  maxIntermediates: number;
  /** Max signature checks per verification (Go: maxChainSignatureChecks). */
  maxSignatureChecks: number;
  /** Max certificates in a chain, leaf and root included. */
  maxChainLength: number;
  /** Max name-constraint comparisons per candidate chain. */
  maxNameConstraintComparisons: number;
}

export interface VerifierOptions {
  limits?: Partial<VerifierLimits>;
}

export interface Verifier {
  verify(input: VerifyInput): VerifyResult;
  readonly trustAnchors: readonly CertificateSummary[];
  readonly bundleIntermediates: readonly CertificateSummary[];
  readonly limits: Readonly<VerifierLimits>;
}

export type ConfigErrorCode =
  | 'invalid_argument'
  | 'bundle_too_large'
  | 'malformed_pem'
  | 'unexpected_pem_block'
  | 'too_many_certificates'
  | 'empty_bundle'
  | 'malformed_certificate'
  | 'not_a_ca'
  | 'no_trust_anchors'
  | 'unverifiable_root'
  | 'invalid_limits'
  | 'unsupported_runtime';

export class VerifierConfigError extends Error {
  readonly code: ConfigErrorCode;
  /** Index of the offending certificate in the bundle, when applicable. */
  readonly index: number | undefined;
  constructor(code: ConfigErrorCode, message: string, index?: number) {
    super(message);
    this.name = 'VerifierConfigError';
    this.code = code;
    this.index = index;
  }
}
