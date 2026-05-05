import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { verifyEcdsaP256Browser } from '../src/crypto-browser.js';
import { verifyEcdsaP256 } from '../src/crypto.js';
import { canonicalizeForSigning } from '../src/canonicalize.js';
import {
  EVENT_NO_LOCATION_FIELDS,
  EVENT_WITH_LOCATION_FIELDS,
} from './fixtures/known-good.js';

/**
 * Generate an ephemeral ECDSA P-256 key pair, sign the canonical form of
 * the given event fields, and return the signature as base64 + the PEM public key.
 */
function signEvent(fields: Parameters<typeof canonicalizeForSigning>[0]) {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });

  const canonical = canonicalizeForSigning(fields);

  const signer = crypto.createSign('sha256');
  signer.update(canonical, 'utf8');
  signer.end();
  const signatureBase64 = signer.sign(privateKey, 'base64');

  const publicKeyPem = publicKey.export({ type: 'spki', format: 'pem' }) as string;

  return { canonical, signatureBase64, publicKeyPem };
}

// ─── Cross-implementation parity ─────────────────────────────────────────────

describe('crypto-browser: cross-implementation parity', () => {
  it('Node.js and WebCrypto both verify the same valid signature (no location)', async () => {
    const { canonical, signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);

    const nodeResult = verifyEcdsaP256(canonical, signatureBase64, publicKeyPem);
    const browserResult = await verifyEcdsaP256Browser(canonical, signatureBase64, publicKeyPem);

    expect(nodeResult).toBe(true);
    expect(browserResult).toBe(true);
  });

  it('Node.js and WebCrypto both verify the same valid signature (with location)', async () => {
    const { canonical, signatureBase64, publicKeyPem } = signEvent(EVENT_WITH_LOCATION_FIELDS);

    const nodeResult = verifyEcdsaP256(canonical, signatureBase64, publicKeyPem);
    const browserResult = await verifyEcdsaP256Browser(canonical, signatureBase64, publicKeyPem);

    expect(nodeResult).toBe(true);
    expect(browserResult).toBe(true);
  });

  it('both implementations reject a mutated canonical string', async () => {
    const { signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    const mutated = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS) + 'x';

    const nodeResult = verifyEcdsaP256(mutated, signatureBase64, publicKeyPem);
    const browserResult = await verifyEcdsaP256Browser(mutated, signatureBase64, publicKeyPem);

    expect(nodeResult).toBe(false);
    expect(browserResult).toBe(false);
  });

  it('both implementations reject a wrong public key', async () => {
    const { canonical, signatureBase64 } = signEvent(EVENT_NO_LOCATION_FIELDS);
    const { publicKey: wrongKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const wrongPem = wrongKey.export({ type: 'spki', format: 'pem' }) as string;

    const nodeResult = verifyEcdsaP256(canonical, signatureBase64, wrongPem);
    const browserResult = await verifyEcdsaP256Browser(canonical, signatureBase64, wrongPem);

    expect(nodeResult).toBe(false);
    expect(browserResult).toBe(false);
  });
});

// ─── Browser-specific edge cases ─────────────────────────────────────────────

describe('crypto-browser: verifyEcdsaP256Browser', () => {
  it('verifies a freshly signed event', async () => {
    const { canonical, signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    expect(await verifyEcdsaP256Browser(canonical, signatureBase64, publicKeyPem)).toBe(true);
  });

  it('returns false for a mutated canonical (one character changed)', async () => {
    const { canonical, signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    const mutated = canonical.slice(0, -2) + 'X}';
    expect(await verifyEcdsaP256Browser(mutated, signatureBase64, publicKeyPem)).toBe(false);
  });

  it('returns false for an invalid signature (one byte mutated)', async () => {
    const { canonical, signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    // Decode, mutate one byte, re-encode
    const sigBuf = Buffer.from(signatureBase64, 'base64');
    sigBuf[sigBuf.length - 1] ^= 0x01;
    const mutatedSig = sigBuf.toString('base64');
    expect(await verifyEcdsaP256Browser(canonical, mutatedSig, publicKeyPem)).toBe(false);
  });

  it('returns false for malformed PEM public key (does not throw)', async () => {
    const { canonical, signatureBase64 } = signEvent(EVENT_NO_LOCATION_FIELDS);
    expect(await verifyEcdsaP256Browser(canonical, signatureBase64, 'not-a-pem-key')).toBe(false);
  });

  it('returns false for malformed base64 signature (does not throw)', async () => {
    const { canonical, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    expect(await verifyEcdsaP256Browser(canonical, '!!!not-base64!!!', publicKeyPem)).toBe(false);
  });

  it('returns false for empty canonical JSON (does not throw)', async () => {
    const { signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    expect(await verifyEcdsaP256Browser('', signatureBase64, publicKeyPem)).toBe(false);
  });

  it('returns false for empty signature (does not throw)', async () => {
    const { canonical, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    expect(await verifyEcdsaP256Browser(canonical, '', publicKeyPem)).toBe(false);
  });
});
