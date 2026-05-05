import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import {
  canonicalizeReenrollment,
  computePubkeyFingerprint,
  verifyReenrollment,
  type ReenrollmentEnvelope,
} from '../src/reenrollment.js';
import { verifyEcdsaP256 } from '../src/crypto.js';
import { verifyEcdsaP256Browser } from '../src/crypto-browser.js';

// ─── Helpers ─────────────────────────────────────────────────────────────────

function generateKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }) as string;
  const fp = computePubkeyFingerprint(pem);
  return { privateKey, publicKey, pem, fp };
}

function signCanonical(data: string, privateKey: crypto.KeyObject): string {
  const signer = crypto.createSign('sha256');
  signer.update(data, 'utf8');
  signer.end();
  return signer.sign(privateKey, 'base64');
}

function buildEnvelope(
  deviceSerial: string,
  deviceKp: ReturnType<typeof generateKeyPair>,
  priorFp: string | null,
  trustAnchorKp: ReturnType<typeof generateKeyPair>,
  reason: ReenrollmentEnvelope['reason'] = 'initial',
  enrolledAt?: string,
): ReenrollmentEnvelope {
  const envelope: ReenrollmentEnvelope = {
    deviceSerial,
    newPublicKeyPem: deviceKp.pem,
    newPublicKeyFingerprint: deviceKp.fp,
    priorPublicKeyFingerprint: priorFp,
    trustAnchorFingerprint: trustAnchorKp.fp,
    trustAnchorSignatureBase64: '', // filled below
    enrolledAt: enrolledAt ?? new Date().toISOString(),
    reason,
  };
  const canonical = canonicalizeReenrollment(envelope);
  envelope.trustAnchorSignatureBase64 = signCanonical(canonical, trustAnchorKp.privateKey);
  return envelope;
}

function makeResolver(keys: Map<string, string>): (fp: string) => Promise<string | null> {
  return async (fp) => keys.get(fp) ?? null;
}

const STALENESS = 300_000; // 5 minutes

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('verifyReenrollment', () => {
  it('initial enrollment (prior=null, registry unknown) verifies correctly', async () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', device, null, trustAnchor, 'initial');
    const resolver = makeResolver(new Map([[trustAnchor.fp, trustAnchor.pem]]));

    const result = await verifyReenrollment(envelope, null, resolver, STALENESS);
    expect(result.valid).toBe(true);
    expect(result.reason).toBeUndefined();
  });

  it('rotation (prior set, registry matches) verifies correctly', async () => {
    const trustAnchor = generateKeyPair();
    const oldDevice = generateKeyPair();
    const newDevice = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', newDevice, oldDevice.fp, trustAnchor, 'rotation');
    const resolver = makeResolver(new Map([[trustAnchor.fp, trustAnchor.pem]]));

    const result = await verifyReenrollment(envelope, oldDevice.fp, resolver, STALENESS);
    expect(result.valid).toBe(true);
  });

  it('mismatched prior fingerprint → prior_fingerprint_mismatch', async () => {
    const trustAnchor = generateKeyPair();
    const newDevice = generateKeyPair();
    const wrongPrior = generateKeyPair();
    const actualPrior = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', newDevice, wrongPrior.fp, trustAnchor, 'rotation');
    const resolver = makeResolver(new Map([[trustAnchor.fp, trustAnchor.pem]]));

    const result = await verifyReenrollment(envelope, actualPrior.fp, resolver, STALENESS);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('prior_fingerprint_mismatch');
  });

  it('trust anchor pubkey not in registry → trust_anchor_pubkey_not_found', async () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', device, null, trustAnchor, 'initial');
    const emptyResolver = makeResolver(new Map()); // trust anchor not registered

    const result = await verifyReenrollment(envelope, null, emptyResolver, STALENESS);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('trust_anchor_pubkey_not_found');
  });

  it('trust anchor signature invalid (mutated) → trust_anchor_signature_invalid', async () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', device, null, trustAnchor, 'initial');
    envelope.trustAnchorSignatureBase64 = 'BADSIGNATURE==';
    const resolver = makeResolver(new Map([[trustAnchor.fp, trustAnchor.pem]]));

    const result = await verifyReenrollment(envelope, null, resolver, STALENESS);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('trust_anchor_signature_invalid');
  });

  it('envelope too stale → envelope_too_stale', async () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    const oldTime = new Date(Date.now() - 600_000).toISOString(); // 10 min ago
    const envelope = buildEnvelope('DEV-001', device, null, trustAnchor, 'initial', oldTime);
    const resolver = makeResolver(new Map([[trustAnchor.fp, trustAnchor.pem]]));

    const result = await verifyReenrollment(envelope, null, resolver, STALENESS);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('envelope_too_stale');
  });

  it('new pubkey fingerprint does not match actual key → fingerprint_does_not_match_pubkey', async () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', device, null, trustAnchor, 'initial');
    envelope.newPublicKeyFingerprint = 'a'.repeat(64); // wrong fingerprint
    // Re-sign with the wrong fingerprint in the canonical (the signature will be over wrong data)
    const canonical = canonicalizeReenrollment(envelope);
    envelope.trustAnchorSignatureBase64 = signCanonical(canonical, trustAnchor.privateKey);
    const resolver = makeResolver(new Map([[trustAnchor.fp, trustAnchor.pem]]));

    const result = await verifyReenrollment(envelope, null, resolver, STALENESS);
    expect(result.valid).toBe(false);
    expect(result.reason).toBe('fingerprint_does_not_match_pubkey');
  });

  it('reason field is preserved through canonicalization', () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    for (const reason of ['initial', 'rotation', 'post_tamper', 'custody_transfer'] as const) {
      const envelope = buildEnvelope('DEV-X', device, null, trustAnchor, reason);
      const canonical = canonicalizeReenrollment(envelope);
      expect(canonical).toContain(`"reason":"${reason}"`);
    }
  });

  it('verification is deterministic — same inputs produce same result', async () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', device, null, trustAnchor, 'initial');
    const resolver = makeResolver(new Map([[trustAnchor.fp, trustAnchor.pem]]));

    const r1 = await verifyReenrollment(envelope, null, resolver, STALENESS);
    const r2 = await verifyReenrollment(envelope, null, resolver, STALENESS);
    expect(r1.valid).toBe(r2.valid);
    expect(r1.reason).toBe(r2.reason);
  });

  it('cross-implementation parity: Node.js and WebCrypto agree on trust-anchor sig', async () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', device, null, trustAnchor, 'initial');
    const canonical = canonicalizeReenrollment(envelope);

    const nodeValid = verifyEcdsaP256(canonical, envelope.trustAnchorSignatureBase64, trustAnchor.pem);
    const browserValid = await verifyEcdsaP256Browser(canonical, envelope.trustAnchorSignatureBase64, trustAnchor.pem);

    expect(nodeValid).toBe(true);
    expect(browserValid).toBe(true);
  });
});

describe('canonicalizeReenrollment', () => {
  it('produces deterministic minified JSON with fixed field order', () => {
    const trustAnchor = generateKeyPair();
    const device = generateKeyPair();
    const envelope = buildEnvelope('DEV-001', device, null, trustAnchor, 'initial');
    const c1 = canonicalizeReenrollment(envelope);
    const c2 = canonicalizeReenrollment(envelope);
    expect(c1).toBe(c2);
    expect(c1).toMatch(/^\{.*\}$/); // JSON object
    expect(c1).not.toContain(' ');  // minified
    expect(c1).not.toContain('trustAnchorSignatureBase64'); // signature not in canonical
  });
});
