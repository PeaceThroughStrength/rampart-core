/**
 * Rampart Core — Merkle Tree Construction and Proof Generation
 *
 * Substrate-level balanced binary Merkle tree with sorted-pair concatenation.
 * When hashing two children to produce a parent, the pair is sorted
 * lexicographically before concatenation:
 *   parent = SHA-256(min(a, b) || max(a, b))
 *
 * This removes left/right ambiguity in proof verification and matches
 * production blockchain Merkle implementations.
 *
 * Odd leaf counts are handled by promoting the unpaired node to the next
 * level without hashing (carry-up). This is equivalent to duplicating the
 * last node, but avoids allocating a copy.
 */

import crypto from 'node:crypto';

// ─── Types ───────────────────────────────────────────────────────────────────

export interface MerkleTree {
  /** Hex-encoded SHA-256 root hash. */
  root: string;
  /** Number of original leaves. */
  leafCount: number;
  /** Tree depth (0 for single leaf, ceil(log2(n)) for n leaves). */
  depth: number;
}

export interface MerkleProof {
  /** The hash of the leaf being proven. */
  leafHash: string;
  /** The index of the leaf in the original array. */
  leafIndex: number;
  /** Sibling hashes from leaf to root, with their position relative to the path node. */
  siblings: Array<{ position: 'left' | 'right'; hash: string }>;
}

// ─── Internal helpers ────────────────────────────────────────────────────────

const sha256hex = (data: string): string =>
  crypto.createHash('sha256').update(data, 'utf8').digest('hex');

/** Hash two children using sorted-pair concatenation. */
function hashPair(a: string, b: string): string {
  const sorted = a < b ? a + b : b + a;
  return sha256hex(sorted);
}

/**
 * Build the full level array for the tree (all intermediate hashes).
 * Returns an array of levels, where levels[0] = leaves, levels[depth] = [root].
 */
function buildLevels(leafHashes: string[]): string[][] {
  if (leafHashes.length === 0) {
    return [[sha256hex('')]];
  }
  if (leafHashes.length === 1) {
    return [[leafHashes[0]]];
  }

  const levels: string[][] = [[...leafHashes]];
  let current = [...leafHashes];

  while (current.length > 1) {
    const next: string[] = [];
    for (let i = 0; i < current.length; i += 2) {
      if (i + 1 < current.length) {
        next.push(hashPair(current[i], current[i + 1]));
      } else {
        // Odd node: carry up without hashing
        next.push(current[i]);
      }
    }
    levels.push(next);
    current = next;
  }

  return levels;
}

// ─── Public API ──────────────────────────────────────────────────────────────

/**
 * Build a balanced binary Merkle tree over the given leaf hashes.
 *
 * Empty input: root = SHA-256(""), leafCount = 0, depth = 0.
 * Single leaf: root = the leaf hash, depth = 0.
 * N leaves: balanced tree with sorted-pair concatenation.
 */
export function buildMerkleTree(leafHashes: string[]): MerkleTree {
  const levels = buildLevels(leafHashes);
  const root = levels[levels.length - 1][0];
  const depth = levels.length - 1;

  return {
    root,
    leafCount: leafHashes.length,
    depth,
  };
}

/**
 * Generate an inclusion proof for the leaf at the given index.
 *
 * The proof consists of sibling hashes from leaf to root. Each sibling
 * is tagged with its position ('left' or 'right') relative to the path
 * node at that level.
 */
export function generateProof(
  leafHashes: string[],
  leafIndex: number,
): MerkleProof {
  if (leafIndex < 0 || leafIndex >= leafHashes.length) {
    throw new RangeError(
      `leafIndex ${leafIndex} out of range [0, ${leafHashes.length - 1}]`,
    );
  }

  const levels = buildLevels(leafHashes);
  const siblings: MerkleProof['siblings'] = [];

  let idx = leafIndex;
  for (let level = 0; level < levels.length - 1; level++) {
    const layer = levels[level];
    if (layer.length <= 1) break;

    if (idx % 2 === 0) {
      // Path node is on the left; sibling is on the right (if it exists)
      if (idx + 1 < layer.length) {
        siblings.push({ position: 'right', hash: layer[idx + 1] });
      }
      // else: odd node, no sibling at this level (carry-up)
    } else {
      // Path node is on the right; sibling is on the left
      siblings.push({ position: 'left', hash: layer[idx - 1] });
    }

    idx = Math.floor(idx / 2);
  }

  return {
    leafHash: leafHashes[leafIndex],
    leafIndex,
    siblings,
  };
}

/**
 * Verify an inclusion proof against an expected root.
 *
 * Recomputes the root from the leaf hash and siblings using sorted-pair
 * concatenation at each level.
 */
export function verifyProof(
  proof: MerkleProof,
  expectedRoot: string,
): boolean {
  let current = proof.leafHash;

  for (const sibling of proof.siblings) {
    current = hashPair(current, sibling.hash);
  }

  return current === expectedRoot;
}
