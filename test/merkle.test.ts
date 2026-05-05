import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { buildMerkleTree, generateProof, verifyProof } from '../src/merkle.js';

const sha256 = (s: string): string =>
  crypto.createHash('sha256').update(s, 'utf8').digest('hex');

const hashPair = (a: string, b: string): string => {
  const sorted = a < b ? a + b : b + a;
  return sha256(sorted);
};

// Fixed leaf hashes for deterministic tests
const LEAVES = Array.from({ length: 8 }, (_, i) => sha256(`leaf-${i}`));

describe('buildMerkleTree', () => {
  it('empty array → root = SHA-256(""), leafCount = 0', () => {
    const tree = buildMerkleTree([]);
    expect(tree.root).toBe(sha256(''));
    expect(tree.leafCount).toBe(0);
    expect(tree.depth).toBe(0);
  });

  it('single leaf → root = the leaf hash, depth = 0', () => {
    const tree = buildMerkleTree([LEAVES[0]]);
    expect(tree.root).toBe(LEAVES[0]);
    expect(tree.leafCount).toBe(1);
    expect(tree.depth).toBe(0);
  });

  it('two leaves → root = hashPair(a, b)', () => {
    const tree = buildMerkleTree([LEAVES[0], LEAVES[1]]);
    expect(tree.root).toBe(hashPair(LEAVES[0], LEAVES[1]));
    expect(tree.leafCount).toBe(2);
    expect(tree.depth).toBe(1);
  });

  it('three leaves (unbalanced) → handles carry-up of odd node', () => {
    const tree = buildMerkleTree([LEAVES[0], LEAVES[1], LEAVES[2]]);
    expect(tree.leafCount).toBe(3);
    expect(tree.depth).toBe(2);
    // Level 1: hashPair(L0, L1), L2 (carried up)
    // Level 2: hashPair(hashPair(L0,L1), L2)
    const level1Left = hashPair(LEAVES[0], LEAVES[1]);
    const expectedRoot = hashPair(level1Left, LEAVES[2]);
    expect(tree.root).toBe(expectedRoot);
  });

  it('eight leaves (balanced) → correct depth and deterministic root', () => {
    const tree = buildMerkleTree(LEAVES);
    expect(tree.leafCount).toBe(8);
    expect(tree.depth).toBe(3);
    expect(tree.root).toMatch(/^[0-9a-f]{64}$/);
  });

  it('sorted-pair invariant: swapping two leaves produces the same parent', () => {
    const a = LEAVES[0];
    const b = LEAVES[1];
    expect(hashPair(a, b)).toBe(hashPair(b, a));
  });

  it('different leaf sets produce different roots', () => {
    const tree1 = buildMerkleTree(LEAVES.slice(0, 4));
    const tree2 = buildMerkleTree(LEAVES.slice(4, 8));
    expect(tree1.root).not.toBe(tree2.root);
  });
});

describe('generateProof + verifyProof', () => {
  it('proof for leaf 0 of 8 verifies against the tree root', () => {
    const tree = buildMerkleTree(LEAVES);
    const proof = generateProof(LEAVES, 0);
    expect(verifyProof(proof, tree.root)).toBe(true);
  });

  it('all 8 proofs verify for an 8-leaf tree', () => {
    const tree = buildMerkleTree(LEAVES);
    for (let i = 0; i < 8; i++) {
      const proof = generateProof(LEAVES, i);
      expect(verifyProof(proof, tree.root)).toBe(true);
    }
  });

  it('proof with mutated sibling fails verification', () => {
    const tree = buildMerkleTree(LEAVES);
    const proof = generateProof(LEAVES, 0);
    const mutated = {
      ...proof,
      siblings: proof.siblings.map((s, i) =>
        i === 0 ? { ...s, hash: 'f'.repeat(64) } : s,
      ),
    };
    expect(verifyProof(mutated, tree.root)).toBe(false);
  });

  it('proof for a 3-leaf (unbalanced) tree verifies', () => {
    const leaves3 = LEAVES.slice(0, 3);
    const tree = buildMerkleTree(leaves3);
    for (let i = 0; i < 3; i++) {
      const proof = generateProof(leaves3, i);
      expect(verifyProof(proof, tree.root)).toBe(true);
    }
  });

  it('proof verification is deterministic', () => {
    const tree = buildMerkleTree(LEAVES);
    const p1 = generateProof(LEAVES, 3);
    const p2 = generateProof(LEAVES, 3);
    expect(p1.leafHash).toBe(p2.leafHash);
    expect(p1.siblings).toEqual(p2.siblings);
    expect(verifyProof(p1, tree.root)).toBe(verifyProof(p2, tree.root));
  });

  it('out-of-range leafIndex throws RangeError', () => {
    expect(() => generateProof(LEAVES, -1)).toThrow(RangeError);
    expect(() => generateProof(LEAVES, 8)).toThrow(RangeError);
  });
});
