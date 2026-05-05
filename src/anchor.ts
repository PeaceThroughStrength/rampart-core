/**
 * Rampart Core — Anchor Envelope and Meta-Tree Construction
 *
 * The meta-tree pattern: each application's hash-chained ledger produces
 * a per-application Merkle root over a defined window. The per-application
 * roots are themselves leaves in a system-level meta-tree. The meta-tree
 * root is the single cryptographic identity for the entire attestation
 * network within that anchor window.
 *
 * The meta-tree root is what gets submitted to an external blockchain
 * endpoint (SIMBA-compatible or otherwise). Any application can verify
 * its events are included in the meta-tree by walking from event →
 * application root → meta-tree root.
 */

import crypto from 'node:crypto';
import { buildMerkleTree } from './merkle.js';

// ─── Types ───────────────────────────────────────────────────────────────────

export interface ApplicationRoot {
  /** Application-defined identifier (e.g., "vehicle", "itv"). */
  applicationId: string;
  /** ISO 8601 ms-precision start of the anchor window. */
  windowStart: string;
  /** ISO 8601 ms-precision end of the anchor window. */
  windowEnd: string;
  /** Number of events (leaves) in this application's Merkle tree. */
  leafCount: number;
  /** Hex-encoded SHA-256 root of the application's Merkle tree. */
  applicationMerkleRoot: string;
}

export interface AnchorEnvelope {
  /** Hex-encoded SHA-256 root of the meta-tree (the blockchain-submitted root). */
  metaTreeRoot: string;
  /** The application roots that are leaves of the meta-tree. */
  applicationRoots: ApplicationRoot[];
  /** ISO 8601 ms-precision generation timestamp. */
  generatedAt: string;
  /** Envelope format version. */
  envelopeVersion: '1.0';
}

// ─── Canonicalization ────────────────────────────────────────────────────────

/**
 * Produce canonical bytes for an ApplicationRoot.
 * Used to compute the leaf hash that goes into the meta-tree.
 * Deterministic: fixed field order, minified JSON.
 */
export function canonicalizeApplicationRoot(appRoot: ApplicationRoot): string {
  return (
    '{' +
    `"applicationId":"${appRoot.applicationId}",` +
    `"windowStart":"${appRoot.windowStart}",` +
    `"windowEnd":"${appRoot.windowEnd}",` +
    `"leafCount":${appRoot.leafCount},` +
    `"applicationMerkleRoot":"${appRoot.applicationMerkleRoot}"` +
    '}'
  );
}

// ─── Internal helpers ────────────────────────────────────────────────────────

const sha256hex = (data: string): string =>
  crypto.createHash('sha256').update(data, 'utf8').digest('hex');

// ─── Public API ──────────────────────────────────────────────────────────────

/**
 * Build an anchor envelope from per-application Merkle roots.
 *
 * The meta-tree is a Merkle tree whose leaves are SHA-256 hashes of
 * the canonical-serialized ApplicationRoot records.
 */
export function buildAnchorEnvelope(
  applicationRoots: ApplicationRoot[],
): AnchorEnvelope {
  // Compute leaf hashes for the meta-tree
  const metaLeafHashes = applicationRoots.map((ar) =>
    sha256hex(canonicalizeApplicationRoot(ar)),
  );

  // Build the meta-tree
  const metaTree = buildMerkleTree(metaLeafHashes);

  return {
    metaTreeRoot: metaTree.root,
    applicationRoots,
    generatedAt: new Date().toISOString(),
    envelopeVersion: '1.0',
  };
}

/**
 * Verify an anchor envelope by recomputing the meta-tree root from its
 * applicationRoots and confirming it matches the claimed metaTreeRoot.
 */
export function verifyAnchorEnvelope(envelope: AnchorEnvelope): boolean {
  if (
    !envelope ||
    !envelope.metaTreeRoot ||
    !Array.isArray(envelope.applicationRoots)
  ) {
    return false;
  }

  const metaLeafHashes = envelope.applicationRoots.map((ar) =>
    sha256hex(canonicalizeApplicationRoot(ar)),
  );

  const metaTree = buildMerkleTree(metaLeafHashes);
  return metaTree.root === envelope.metaTreeRoot;
}
