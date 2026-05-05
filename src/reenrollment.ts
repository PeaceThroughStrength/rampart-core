/**
 * Rampart Core — Post-Zeroization Re-Enrollment
 *
 * Substrate primitives for device key lifecycle: initial enrollment,
 * key rotation, and post-tamper re-keying. After zeroization the device
 * holds a new keypair the backend has never seen. Re-enrollment requires
 * an out-of-band trust anchor (authorized custodian, factory provisioner,
 * etc.) who signs a re-enrollment envelope attesting "this physical device
 * has been re-keyed."
 *
 * The substrate provides envelope construction, canonicalization, and
 * verification. Applications provide the trust-anchor identity, staleness
 * policy, and the workflow that produces the envelope.
 */

import crypto from 'node:crypto';
import { verifyEcdsaP256 } from './crypto.js';

// ─── Types ───────────────────────────────────────────────────────────────────

export type ReenrollmentReason =
  | 'initial'
  | 'rotation'
  | 'post_tamper'
  | 'custody_transfer';

export interface ReenrollmentEnvelope {
  /** Device serial / identifier. */
  deviceSerial: string;
  /** SPKI PEM of the new public key. */
  newPublicKeyPem: string;
  /** SHA-256 hex fingerprint of the new public key's SPKI DER. */
  newPublicKeyFingerprint: string;
  /** Fingerprint of the prior key, or null for initial enrollment. */
  priorPublicKeyFingerprint: string | null;
  /** Fingerprint of the trust-anchor authority that signed this envelope. */
  trustAnchorFingerprint: string;
  /** Base64-encoded DER ECDSA P-256 signature over the canonical re-enrollment bytes. */
  trustAnchorSignatureBase64: string;
  /** ISO 8601 ms-precision timestamp of enrollment. */
  enrolledAt: string;
  /** Reason for re-enrollment. */
  reason: ReenrollmentReason;
}

export type ReenrollmentFailureReason =
  | 'trust_anchor_signature_invalid'
  | 'trust_anchor_pubkey_not_found'
  | 'prior_fingerprint_mismatch'
  | 'envelope_too_stale'
  | 'fingerprint_does_not_match_pubkey'
  | 'malformed_envelope';

export interface ReenrollmentVerificationResult {
  valid: boolean;
  reason?: ReenrollmentFailureReason;
}

// ─── Canonicalization ────────────────────────────────────────────────────────

/**
 * Produce the canonical byte string that the trust anchor signs.
 *
 * Includes every field of the envelope EXCEPT the trust-anchor signature
 * itself (since the signature is computed over these bytes). Fields are
 * serialized in a fixed, deterministic order as minified JSON.
 */
export function canonicalizeReenrollment(envelope: ReenrollmentEnvelope): string {
  return (
    '{' +
    `"deviceSerial":"${envelope.deviceSerial}",` +
    `"newPublicKeyFingerprint":"${envelope.newPublicKeyFingerprint}",` +
    `"priorPublicKeyFingerprint":${envelope.priorPublicKeyFingerprint === null ? 'null' : `"${envelope.priorPublicKeyFingerprint}"`},` +
    `"trustAnchorFingerprint":"${envelope.trustAnchorFingerprint}",` +
    `"enrolledAt":"${envelope.enrolledAt}",` +
    `"reason":"${envelope.reason}"` +
    '}'
  );
}

// ─── Fingerprint computation ─────────────────────────────────────────────────

/**
 * Compute the SHA-256 fingerprint of an SPKI PEM public key.
 * This is the standard fingerprint used throughout the substrate:
 * SHA-256 of the UTF-8 PEM string (including headers/footers/newlines).
 */
export function computePubkeyFingerprint(pem: string): string {
  return crypto.createHash('sha256').update(pem, 'utf8').digest('hex');
}

// ─── Verification ────────────────────────────────────────────────────────────

/**
 * Verify a re-enrollment envelope.
 *
 * @param envelope - The re-enrollment envelope to verify.
 * @param expectedPriorFingerprint - What the registry has on record for this
 *   device's current fingerprint, or null if the device is unknown.
 * @param pubkeyResolver - Resolves a fingerprint to a PEM public key.
 * @param maxStalenessMs - Maximum age of the envelope in milliseconds.
 * @returns Verification result. Never throws.
 */
export async function verifyReenrollment(
  envelope: ReenrollmentEnvelope,
  expectedPriorFingerprint: string | null,
  pubkeyResolver: (fingerprint: string) => Promise<string | null>,
  maxStalenessMs: number,
): Promise<ReenrollmentVerificationResult> {
  try {
    // 1. Validate basic structure
    if (
      !envelope.deviceSerial ||
      !envelope.newPublicKeyPem ||
      !envelope.newPublicKeyFingerprint ||
      !envelope.trustAnchorFingerprint ||
      !envelope.trustAnchorSignatureBase64 ||
      !envelope.enrolledAt ||
      !envelope.reason
    ) {
      return { valid: false, reason: 'malformed_envelope' };
    }

    // 2. Verify the claimed fingerprint matches the actual public key
    const actualFingerprint = computePubkeyFingerprint(envelope.newPublicKeyPem);
    if (actualFingerprint !== envelope.newPublicKeyFingerprint) {
      return { valid: false, reason: 'fingerprint_does_not_match_pubkey' };
    }

    // 3. Verify prior fingerprint matches registry expectation
    if (expectedPriorFingerprint !== null) {
      // Registry has a record — the envelope must reference it
      if (envelope.priorPublicKeyFingerprint !== expectedPriorFingerprint) {
        return { valid: false, reason: 'prior_fingerprint_mismatch' };
      }
    } else {
      // Registry has no record — envelope must claim initial enrollment
      // (priorPublicKeyFingerprint should be null)
      if (envelope.priorPublicKeyFingerprint !== null) {
        return { valid: false, reason: 'prior_fingerprint_mismatch' };
      }
    }

    // 4. Check staleness
    const enrolledAtMs = new Date(envelope.enrolledAt).getTime();
    if (!Number.isFinite(enrolledAtMs)) {
      return { valid: false, reason: 'malformed_envelope' };
    }
    const ageMs = Date.now() - enrolledAtMs;
    if (ageMs > maxStalenessMs) {
      return { valid: false, reason: 'envelope_too_stale' };
    }

    // 5. Resolve the trust anchor's public key
    let trustAnchorPem: string | null;
    try {
      trustAnchorPem = await pubkeyResolver(envelope.trustAnchorFingerprint);
    } catch {
      return { valid: false, reason: 'trust_anchor_pubkey_not_found' };
    }
    if (!trustAnchorPem) {
      return { valid: false, reason: 'trust_anchor_pubkey_not_found' };
    }

    // 6. Verify the trust anchor's signature over the canonical bytes
    const canonical = canonicalizeReenrollment(envelope);
    const sigValid = verifyEcdsaP256(
      canonical,
      envelope.trustAnchorSignatureBase64,
      trustAnchorPem,
    );
    if (!sigValid) {
      return { valid: false, reason: 'trust_anchor_signature_invalid' };
    }

    return { valid: true };
  } catch {
    return { valid: false, reason: 'malformed_envelope' };
  }
}
