import crypto from 'node:crypto';
import { canonicalizeForSigning, type CanonicalizeInput } from './canonicalize.js';

/**
 * Verify an ECDSA P-256 signature over SHA-256(canonical-payload-bytes).
 *
 * Accepts either a pre-computed canonical JSON string or a structured event
 * object (which will be canonicalized first). The signature is expected as a
 * base64-encoded DER ASN.1 ECDSA signature. The public key is SPKI PEM.
 *
 * Returns false (never throws) on any verification failure, malformed input,
 * or cryptographic error — fail-closed by design.
 */
export const verifyEcdsaP256 = (
  canonicalOrEvent: string | CanonicalizeInput,
  signatureBase64: string,
  publicKeyPem: string
): boolean => {
  try {
    const canonical =
      typeof canonicalOrEvent === 'string'
        ? canonicalOrEvent
        : canonicalizeForSigning(canonicalOrEvent);

    const signature = Buffer.from(signatureBase64, 'base64');
    if (signature.length === 0) {
      return false;
    }

    const verifier = crypto.createVerify('sha256');
    verifier.update(canonical, 'utf8');
    verifier.end();

    return verifier.verify(publicKeyPem, signature);
  } catch {
    return false;
  }
};
