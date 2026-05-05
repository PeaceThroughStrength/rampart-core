/**
 * Rampart Core — Browser ECDSA P-256 Signature Verification (WebCrypto)
 *
 * Parallel implementation of the Node.js verifyEcdsaP256 (in crypto.ts) for
 * browser environments using the Web Cryptography API. Both implementations
 * must produce identical results for identical inputs — this is verified by
 * the cross-implementation parity test.
 *
 * Design principles:
 *   - Never throws. Returns false on any error (malformed key, bad signature,
 *     unsupported algorithm, etc.). A verification function that throws is a
 *     security hazard — callers must not distinguish "invalid" from "malformed."
 *   - Pure function: no I/O beyond the WebCrypto API.
 *   - Signature is base64-encoded DER ASN.1 ECDSA (same wire format as Node.js).
 *   - Public key is SPKI PEM (same format as Node.js).
 */

/**
 * Decode a PEM-encoded SPKI public key into raw DER bytes.
 * Returns null if the PEM format is unrecognizable.
 */
function pemToArrayBuffer(pem: string): ArrayBuffer | null {
  try {
    // Strip header, footer, and all whitespace/newlines
    const b64 = pem
      .replace(/-----BEGIN PUBLIC KEY-----/, '')
      .replace(/-----END PUBLIC KEY-----/, '')
      .replace(/\s+/g, '');
    if (b64.length === 0) return null;

    const binaryString = atob(b64);
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
      bytes[i] = binaryString.charCodeAt(i);
    }
    return bytes.buffer;
  } catch {
    return null;
  }
}

/**
 * Decode a base64-encoded DER ECDSA signature into raw bytes.
 * Returns null on malformed input.
 */
function base64ToUint8Array(b64: string): Uint8Array | null {
  try {
    if (!b64 || b64.length === 0) return null;
    const binaryString = atob(b64);
    const bytes = new Uint8Array(binaryString.length);
    for (let i = 0; i < binaryString.length; i++) {
      bytes[i] = binaryString.charCodeAt(i);
    }
    return bytes;
  } catch {
    return null;
  }
}

/**
 * Convert a DER-encoded ECDSA signature to the raw IEEE P1363 format
 * expected by WebCrypto's verify() for ECDSA.
 *
 * DER format: 0x30 <len> 0x02 <r-len> <r> 0x02 <s-len> <s>
 * P1363 format: <r-padded-to-32-bytes> <s-padded-to-32-bytes> (64 bytes total for P-256)
 *
 * Returns null if the DER encoding is malformed.
 */
function derToP1363(der: Uint8Array): Uint8Array | null {
  try {
    if (der.length < 8 || der[0] !== 0x30) return null;

    let offset = 2; // skip SEQUENCE tag and length

    // Handle multi-byte length in SEQUENCE
    if (der[1] & 0x80) {
      const lenBytes = der[1] & 0x7f;
      offset = 2 + lenBytes;
    }

    // Parse r
    if (der[offset] !== 0x02) return null;
    offset++;
    const rLen = der[offset];
    offset++;
    let rStart = offset;
    let rActualLen = rLen;
    // Skip leading zero padding (DER uses it for positive sign)
    if (rActualLen > 0 && der[rStart] === 0x00) {
      rStart++;
      rActualLen--;
    }
    offset += rLen;

    // Parse s
    if (der[offset] !== 0x02) return null;
    offset++;
    const sLen = der[offset];
    offset++;
    let sStart = offset;
    let sActualLen = sLen;
    if (sActualLen > 0 && der[sStart] === 0x00) {
      sStart++;
      sActualLen--;
    }

    // P-256 uses 32-byte r and s values
    const coordSize = 32;
    const result = new Uint8Array(coordSize * 2);

    // Right-align r into first 32 bytes
    const rPad = coordSize - rActualLen;
    if (rPad < 0) return null; // r too large for P-256
    result.set(der.slice(rStart, rStart + rActualLen), rPad);

    // Right-align s into second 32 bytes
    const sPad = coordSize - sActualLen;
    if (sPad < 0) return null; // s too large for P-256
    result.set(der.slice(sStart, sStart + sActualLen), coordSize + sPad);

    return result;
  } catch {
    return null;
  }
}

/**
 * Verify an ECDSA P-256 signature over SHA-256(canonical-payload-bytes)
 * using the browser's WebCrypto API.
 *
 * @param canonicalJson - The canonical JSON string (UTF-8 bytes are hashed).
 * @param signatureBase64 - Base64-encoded DER ASN.1 ECDSA signature.
 * @param publicKeyPem - SPKI PEM-encoded ECDSA P-256 public key.
 * @returns Promise<boolean> - true if the signature is valid, false otherwise.
 *   Never throws. Returns false on any error.
 */
export async function verifyEcdsaP256Browser(
  canonicalJson: string,
  signatureBase64: string,
  publicKeyPem: string,
): Promise<boolean> {
  try {
    // 1. Decode the PEM public key to SPKI DER bytes
    const keyDer = pemToArrayBuffer(publicKeyPem);
    if (!keyDer) return false;

    // 2. Import the public key via WebCrypto
    const cryptoKey = await crypto.subtle.importKey(
      'spki',
      keyDer,
      { name: 'ECDSA', namedCurve: 'P-256' },
      false, // not extractable
      ['verify'],
    );

    // 3. Decode the base64 DER signature
    const derSig = base64ToUint8Array(signatureBase64);
    if (!derSig || derSig.length === 0) return false;

    // 4. Convert DER to P1363 format (WebCrypto expects raw r||s, not DER)
    const p1363Sig = derToP1363(derSig);
    if (!p1363Sig) return false;

    // 5. Encode the canonical JSON as UTF-8 bytes
    const messageBytes = new TextEncoder().encode(canonicalJson);

    // 6. Verify the signature
    const valid = await crypto.subtle.verify(
      { name: 'ECDSA', hash: { name: 'SHA-256' } },
      cryptoKey,
      p1363Sig.buffer as ArrayBuffer,
      messageBytes,
    );

    return valid;
  } catch {
    return false;
  }
}
