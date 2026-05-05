import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import {
  verifyMultiSig,
  addSignatureToEnvelope,
  type MultiSigEnvelope,
  type MultiSigSignature,
} from '../src/multisig.js';
import { canonicalizeForSigning } from '../src/canonicalize.js';
import { EVENT_NO_LOCATION_FIELDS } from './fixtures/known-good.js';

// ─── Helpers ─────────────────────────────────────────────────────────────────

function generateKeyPair() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync('ec', {
    namedCurve: 'prime256v1',
  });
  const pem = publicKey.export({ type: 'spki', format: 'pem' }) as string;
  const fp = crypto.createHash('sha256').update(pem, 'utf8').digest('hex');
  return { privateKey, publicKey, pem, fp };
}

function signCanonical(canonical: string, privateKey: crypto.KeyObject): string {
  const signer = crypto.createSign('sha256');
  signer.update(canonical, 'utf8');
  signer.end();
  return signer.sign(privateKey, 'base64');
}

function makeSig(
  canonical: string,
  kp: ReturnType<typeof generateKeyPair>,
): MultiSigSignature {
  return {
    signerFingerprint: kp.fp,
    signatureBase64: signCanonical(canonical, kp.privateKey),
    signedAt: new Date().toISOString(),
  };
}

const CANONICAL = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS);

function makeResolver(
  keys: Map<string, string>,
): (fp: string) => Promise<string | null> {
  return async (fp) => keys.get(fp) ?? null;
}

// ─── verifyMultiSig ──────────────────────────────────────────────────────────

describe('verifyMultiSig', () => {
  it('single valid signature → valid: true', async () => {
    const kp = generateKeyPair();
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: [makeSig(CANONICAL, kp)],
    };
    const resolver = makeResolver(new Map([[kp.fp, kp.pem]]));
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(true);
    expect(result.perSignatureResults).toHaveLength(1);
    expect(result.perSignatureResults[0].valid).toBe(true);
  });

  it('single invalid signature → valid: false', async () => {
    const kp = generateKeyPair();
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: [{
        signerFingerprint: kp.fp,
        signatureBase64: 'BADSIG==',
        signedAt: new Date().toISOString(),
      }],
    };
    const resolver = makeResolver(new Map([[kp.fp, kp.pem]]));
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(false);
    expect(result.perSignatureResults[0].valid).toBe(false);
    expect(result.perSignatureResults[0].reason).toBe('signature_invalid');
  });

  it('two valid signatures → valid: true, both per-sig results valid', async () => {
    const kp1 = generateKeyPair();
    const kp2 = generateKeyPair();
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: [makeSig(CANONICAL, kp1), makeSig(CANONICAL, kp2)],
    };
    const resolver = makeResolver(new Map([[kp1.fp, kp1.pem], [kp2.fp, kp2.pem]]));
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(true);
    expect(result.perSignatureResults).toHaveLength(2);
    expect(result.perSignatureResults[0].valid).toBe(true);
    expect(result.perSignatureResults[1].valid).toBe(true);
  });

  it('two signatures, one invalid → valid: false, failing sig reason populated', async () => {
    const kp1 = generateKeyPair();
    const kp2 = generateKeyPair();
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: [
        makeSig(CANONICAL, kp1),
        {
          signerFingerprint: kp2.fp,
          signatureBase64: 'INVALID==',
          signedAt: new Date().toISOString(),
        },
      ],
    };
    const resolver = makeResolver(new Map([[kp1.fp, kp1.pem], [kp2.fp, kp2.pem]]));
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(false);
    expect(result.perSignatureResults[0].valid).toBe(true);
    expect(result.perSignatureResults[1].valid).toBe(false);
    expect(result.perSignatureResults[1].reason).toBe('signature_invalid');
  });

  it('pubkey not found → per-sig pubkey_not_found', async () => {
    const kp1 = generateKeyPair();
    const kp2 = generateKeyPair();
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: [makeSig(CANONICAL, kp1), makeSig(CANONICAL, kp2)],
    };
    // Only kp1 in resolver; kp2 is unknown
    const resolver = makeResolver(new Map([[kp1.fp, kp1.pem]]));
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(false);
    expect(result.perSignatureResults[0].valid).toBe(true);
    expect(result.perSignatureResults[1].valid).toBe(false);
    expect(result.perSignatureResults[1].reason).toBe('pubkey_not_found');
  });

  it('three valid signatures → valid: true', async () => {
    const kps = [generateKeyPair(), generateKeyPair(), generateKeyPair()];
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: kps.map((kp) => makeSig(CANONICAL, kp)),
    };
    const resolver = makeResolver(new Map(kps.map((kp) => [kp.fp, kp.pem])));
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(true);
    expect(result.perSignatureResults).toHaveLength(3);
    expect(result.perSignatureResults.every((r) => r.valid)).toBe(true);
  });

  it('mutated canonicalJson causes all signatures to fail', async () => {
    const kp1 = generateKeyPair();
    const kp2 = generateKeyPair();
    // Sign the original canonical
    const sig1 = makeSig(CANONICAL, kp1);
    const sig2 = makeSig(CANONICAL, kp2);
    // Mutate the canonical in the envelope
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL + 'TAMPERED',
      signatures: [sig1, sig2],
    };
    const resolver = makeResolver(new Map([[kp1.fp, kp1.pem], [kp2.fp, kp2.pem]]));
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(false);
    expect(result.perSignatureResults[0].valid).toBe(false);
    expect(result.perSignatureResults[1].valid).toBe(false);
  });

  it('empty signatures array → valid: false', async () => {
    const env: MultiSigEnvelope = { canonicalJson: CANONICAL, signatures: [] };
    const resolver = makeResolver(new Map());
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(false);
    expect(result.perSignatureResults).toHaveLength(0);
  });

  it('malformed signature is caught as signature_invalid (not thrown)', async () => {
    const kp = generateKeyPair();
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: [{
        signerFingerprint: kp.fp,
        signatureBase64: '!!!not-base64!!!',
        signedAt: new Date().toISOString(),
      }],
    };
    const resolver = makeResolver(new Map([[kp.fp, kp.pem]]));
    const result = await verifyMultiSig(env, resolver);
    expect(result.valid).toBe(false);
    expect(result.perSignatureResults[0].valid).toBe(false);
    expect(result.perSignatureResults[0].reason).toBe('signature_invalid');
  });

  it('resolver that throws is caught as pubkey_resolver_error', async () => {
    const kp = generateKeyPair();
    const env: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: [makeSig(CANONICAL, kp)],
    };
    const failingResolver = async () => { throw new Error('network failure'); };
    const result = await verifyMultiSig(env, failingResolver);
    expect(result.valid).toBe(false);
    expect(result.perSignatureResults[0].reason).toBe('pubkey_resolver_error');
  });
});

// ─── addSignatureToEnvelope ──────────────────────────────────────────────────

describe('addSignatureToEnvelope', () => {
  it('appends a signature and returns a new envelope (purity)', () => {
    const kp1 = generateKeyPair();
    const kp2 = generateKeyPair();
    const original: MultiSigEnvelope = {
      canonicalJson: CANONICAL,
      signatures: [makeSig(CANONICAL, kp1)],
    };
    const newSig = makeSig(CANONICAL, kp2);
    const updated = addSignatureToEnvelope(original, newSig);

    // Updated has both signatures
    expect(updated.signatures).toHaveLength(2);
    expect(updated.signatures[1].signerFingerprint).toBe(kp2.fp);

    // Original is unchanged (purity)
    expect(original.signatures).toHaveLength(1);
    expect(original.signatures[0].signerFingerprint).toBe(kp1.fp);

    // Same canonical bytes
    expect(updated.canonicalJson).toBe(CANONICAL);
  });
});
