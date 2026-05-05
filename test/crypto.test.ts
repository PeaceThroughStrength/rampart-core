import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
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
const signEvent = (fields: Parameters<typeof canonicalizeForSigning>[0]) => {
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
};

// ─── Round-trip sign-then-verify ─────────────────────────────────────────────

describe('crypto: ECDSA P-256 round-trip verification', () => {
  it('verifies a freshly signed event without location', () => {
    const { canonical, signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    expect(verifyEcdsaP256(canonical, signatureBase64, publicKeyPem)).toBe(true);
  });

  it('verifies a freshly signed event with location', () => {
    const { canonical, signatureBase64, publicKeyPem } = signEvent(EVENT_WITH_LOCATION_FIELDS);
    expect(verifyEcdsaP256(canonical, signatureBase64, publicKeyPem)).toBe(true);
  });

  it('verifies when passing structured event object instead of canonical string', () => {
    const { signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    // Pass the structured object — verifyEcdsaP256 should canonicalize internally
    expect(verifyEcdsaP256(EVENT_NO_LOCATION_FIELDS, signatureBase64, publicKeyPem)).toBe(true);
  });

  it('verifies when passing structured event with location as object', () => {
    const { signatureBase64, publicKeyPem } = signEvent(EVENT_WITH_LOCATION_FIELDS);
    expect(verifyEcdsaP256(EVENT_WITH_LOCATION_FIELDS, signatureBase64, publicKeyPem)).toBe(true);
  });
});

// ─── Fail-closed behavior ────────────────────────────────────────────────────

describe('crypto: fail-closed verification', () => {
  it('returns false for mutated canonical string', () => {
    const { signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    const mutated = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS) + 'x';
    expect(verifyEcdsaP256(mutated, signatureBase64, publicKeyPem)).toBe(false);
  });

  it('returns false when any base field is mutated', () => {
    const { signatureBase64, publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);

    const keys = [
      'eventId', 'deviceSerial', 'backendId', 'eventType',
      'occurredAt', 'firmwareVersion', 'nonce',
    ] as const;

    for (const key of keys) {
      const mutated = { ...EVENT_NO_LOCATION_FIELDS, [key]: EVENT_NO_LOCATION_FIELDS[key] + '_X' };
      expect(
        verifyEcdsaP256(mutated, signatureBase64, publicKeyPem),
        `mutation of '${key}' should fail verification`
      ).toBe(false);
    }
  });

  it('returns false for empty signature', () => {
    const { publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    const canonical = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS);
    expect(verifyEcdsaP256(canonical, '', publicKeyPem)).toBe(false);
  });

  it('returns false for garbage signature', () => {
    const { publicKeyPem } = signEvent(EVENT_NO_LOCATION_FIELDS);
    const canonical = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS);
    expect(verifyEcdsaP256(canonical, 'not-a-real-signature', publicKeyPem)).toBe(false);
  });

  it('returns false for wrong public key', () => {
    const { canonical, signatureBase64 } = signEvent(EVENT_NO_LOCATION_FIELDS);
    // Generate a different key pair
    const { publicKey: wrongKey } = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
    const wrongPem = wrongKey.export({ type: 'spki', format: 'pem' }) as string;
    expect(verifyEcdsaP256(canonical, signatureBase64, wrongPem)).toBe(false);
  });

  it('returns false for malformed PEM key (never throws)', () => {
    const { canonical, signatureBase64 } = signEvent(EVENT_NO_LOCATION_FIELDS);
    expect(verifyEcdsaP256(canonical, signatureBase64, 'not-a-pem-key')).toBe(false);
  });
});
