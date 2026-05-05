/**
 * Rampart Core — Multi-Signature Attestation
 *
 * Substrate primitive for N-of-M signature attestation over a canonical event
 * payload. All signers attest to the *same* canonical bytes — the substrate's
 * canonicalize function is called once per event regardless of how many
 * signatures will be attached.
 *
 * Application-agnostic: any application that needs two-or-more parties to
 * attest to the same canonical bytes can use this primitive. The application
 * provides workflow semantics (who signs, when, how signatures are collected).
 * The substrate provides the envelope type, verification, and composition.
 */

import { verifyEcdsaP256 } from './crypto.js';

// ─── Types ───────────────────────────────────────────────────────────────────

/** A single signature within a multi-signature envelope. */
export interface MultiSigSignature {
  /** SHA-256 fingerprint of the signer's public key (hex, 64 chars). */
  signerFingerprint: string;
  /** Base64-encoded DER ASN.1 ECDSA P-256 signature. */
  signatureBase64: string;
  /** ISO 8601 timestamp with ms precision — when the signer claims to have signed. */
  signedAt: string;
}

/** A canonical event payload with one or more signatures attached. */
export interface MultiSigEnvelope {
  /** The canonical payload bytes (UTF-8 JSON string). All signers sign these exact bytes. */
  canonicalJson: string;
  /** Ordered list of signatures. May contain duplicates (same signer signing twice). */
  signatures: MultiSigSignature[];
}

/** Per-signature verification outcome. */
export interface SignatureVerificationResult {
  fingerprint: string;
  valid: boolean;
  reason?: string;
}

/** Aggregate multi-signature verification outcome. */
export interface MultiSigVerificationResult {
  /** True only if every signature in the envelope verified successfully. */
  valid: boolean;
  /** Per-signature outcomes, in the same order as the envelope's signatures array. */
  perSignatureResults: SignatureVerificationResult[];
}

// ─── Verification ────────────────────────────────────────────────────────────

/**
 * Verify every signature in a multi-signature envelope.
 *
 * @param envelope - The envelope containing canonical bytes and signatures.
 * @param pubkeyResolver - Async function that resolves a signer's fingerprint
 *   to their SPKI PEM public key. Returns null if the key is not found.
 * @returns Aggregate result: `valid` is true only if ALL signatures verify.
 *   Never throws — resolution/parsing errors are recorded as per-signature failures.
 */
export async function verifyMultiSig(
  envelope: MultiSigEnvelope,
  pubkeyResolver: (fingerprint: string) => Promise<string | null>,
): Promise<MultiSigVerificationResult> {
  // Empty envelope = no attestation = invalid
  if (!envelope.signatures || envelope.signatures.length === 0) {
    return { valid: false, perSignatureResults: [] };
  }

  const perSignatureResults: SignatureVerificationResult[] = [];
  let allValid = true;

  for (const sig of envelope.signatures) {
    const fp = sig.signerFingerprint;

    // Resolve the public key PEM for this signer
    let pubkeyPem: string | null;
    try {
      pubkeyPem = await pubkeyResolver(fp);
    } catch {
      perSignatureResults.push({ fingerprint: fp, valid: false, reason: 'pubkey_resolver_error' });
      allValid = false;
      continue;
    }

    if (!pubkeyPem) {
      perSignatureResults.push({ fingerprint: fp, valid: false, reason: 'pubkey_not_found' });
      allValid = false;
      continue;
    }

    // Verify the signature against the canonical bytes
    const ok = verifyEcdsaP256(envelope.canonicalJson, sig.signatureBase64, pubkeyPem);
    if (ok) {
      perSignatureResults.push({ fingerprint: fp, valid: true });
    } else {
      perSignatureResults.push({ fingerprint: fp, valid: false, reason: 'signature_invalid' });
      allValid = false;
    }
  }

  return { valid: allValid, perSignatureResults };
}

// ─── Envelope composition ────────────────────────────────────────────────────

/**
 * Return a new envelope with the given signature appended.
 *
 * Pure function: the original envelope is not mutated.
 * Does not validate — that is `verifyMultiSig`'s job.
 * Does not deduplicate by fingerprint — if a signer signs twice, both
 * signatures appear. The application layer decides whether duplicates
 * are an error.
 */
export function addSignatureToEnvelope(
  envelope: MultiSigEnvelope,
  newSignature: MultiSigSignature,
): MultiSigEnvelope {
  return {
    canonicalJson: envelope.canonicalJson,
    signatures: [...envelope.signatures, newSignature],
  };
}
