import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import {
  buildAnchorEnvelope,
  verifyAnchorEnvelope,
  canonicalizeApplicationRoot,
  type ApplicationRoot,
} from '../src/anchor.js';
import { buildMerkleTree } from '../src/merkle.js';

const sha256 = (s: string): string =>
  crypto.createHash('sha256').update(s, 'utf8').digest('hex');

function makeAppRoot(id: string, leafCount: number): ApplicationRoot {
  return {
    applicationId: id,
    windowStart: '2026-04-27T00:00:00.000Z',
    windowEnd: '2026-04-27T01:00:00.000Z',
    leafCount,
    applicationMerkleRoot: sha256(`${id}-root-${leafCount}`),
  };
}

describe('buildAnchorEnvelope + verifyAnchorEnvelope', () => {
  it('empty applicationRoots → meta-tree root = SHA-256("")', () => {
    const env = buildAnchorEnvelope([]);
    expect(env.metaTreeRoot).toBe(sha256(''));
    expect(env.applicationRoots).toHaveLength(0);
    expect(env.envelopeVersion).toBe('1.0');
    expect(verifyAnchorEnvelope(env)).toBe(true);
  });

  it('single application root → meta-tree root = SHA-256(canonicalize(appRoot))', () => {
    const ar = makeAppRoot('vehicle', 10);
    const env = buildAnchorEnvelope([ar]);
    const expectedLeaf = sha256(canonicalizeApplicationRoot(ar));
    // Single leaf: root = the leaf itself
    expect(env.metaTreeRoot).toBe(expectedLeaf);
    expect(verifyAnchorEnvelope(env)).toBe(true);
  });

  it('two application roots → verifies correctly', () => {
    const ar1 = makeAppRoot('vehicle', 15);
    const ar2 = makeAppRoot('itv', 8);
    const env = buildAnchorEnvelope([ar1, ar2]);
    expect(env.applicationRoots).toHaveLength(2);
    expect(env.metaTreeRoot).toMatch(/^[0-9a-f]{64}$/);
    expect(verifyAnchorEnvelope(env)).toBe(true);
  });

  it('verifyAnchorEnvelope returns false if applicationRoot is mutated', () => {
    const ar1 = makeAppRoot('vehicle', 15);
    const ar2 = makeAppRoot('itv', 8);
    const env = buildAnchorEnvelope([ar1, ar2]);

    // Mutate one application root's leaf count
    const mutated = {
      ...env,
      applicationRoots: [
        { ...env.applicationRoots[0], leafCount: 999 },
        env.applicationRoots[1],
      ],
    };
    expect(verifyAnchorEnvelope(mutated)).toBe(false);
  });

  it('verifyAnchorEnvelope returns false if metaTreeRoot is mutated', () => {
    const env = buildAnchorEnvelope([makeAppRoot('x', 5)]);
    const mutated = { ...env, metaTreeRoot: 'a'.repeat(64) };
    expect(verifyAnchorEnvelope(mutated)).toBe(false);
  });
});

describe('canonicalizeApplicationRoot', () => {
  it('produces deterministic minified JSON', () => {
    const ar = makeAppRoot('itv', 42);
    const c1 = canonicalizeApplicationRoot(ar);
    const c2 = canonicalizeApplicationRoot(ar);
    expect(c1).toBe(c2);
    expect(c1).not.toContain(' ');
    expect(c1).toContain('"applicationId":"itv"');
    expect(c1).toContain('"leafCount":42');
  });

  it('identical inputs produce identical bytes', () => {
    const ar1 = makeAppRoot('vehicle', 10);
    const ar2 = { ...ar1 };
    expect(canonicalizeApplicationRoot(ar1)).toBe(canonicalizeApplicationRoot(ar2));
  });

  it('round-trip: envelope generated and re-verified preserves all fields', () => {
    const roots = [makeAppRoot('vehicle', 20), makeAppRoot('itv', 30)];
    const env = buildAnchorEnvelope(roots);

    // Re-verify
    expect(verifyAnchorEnvelope(env)).toBe(true);

    // All fields present
    expect(env.applicationRoots[0].applicationId).toBe('vehicle');
    expect(env.applicationRoots[0].leafCount).toBe(20);
    expect(env.applicationRoots[1].applicationId).toBe('itv');
    expect(env.applicationRoots[1].leafCount).toBe(30);
    expect(env.envelopeVersion).toBe('1.0');
    expect(env.generatedAt).toMatch(/^\d{4}-/);
  });
});
