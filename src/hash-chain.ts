/**
 * Rampart Core — Hash-Chain Ledger Linking
 *
 * Pure functions for building and verifying tamper-evident hash chains over
 * ledger records. Every record carries a `prev_hash` (the chain_hash of the
 * predecessor) and a `chain_hash` computed as SHA-256(prev_hash || canonical_json).
 *
 * This primitive is application-agnostic. Any ledger table — vehicle, ITV, or
 * a future application — can use the same chain-linking logic. The substrate
 * provides the hash computation and chain-walk verification. Applications
 * provide storage, retrieval, and the definition of "previous record."
 *
 * Forward-architecture note: a future Merkle-tree builder can consume the
 * chain_hash values produced here as leaf inputs without rework.
 */

import crypto from 'node:crypto';

/**
 * Compute the chain hash for a ledger record.
 *
 * @param prevHash - The chain_hash of the previous record in the chain,
 *   or `null` for a genesis record (first record in the chain).
 * @param currentCanonicalJson - The canonical JSON string of the current
 *   event (the same bytes that were signed by the device).
 * @returns Hex-encoded SHA-256 hash.
 *
 * Algorithm:
 *   - Genesis (prevHash is null): SHA-256(currentCanonicalJson)
 *   - Linked: SHA-256(prevHash + currentCanonicalJson)
 *
 * The concatenation is string concatenation of the hex-encoded prevHash
 * and the UTF-8 canonical JSON. This is deterministic and unambiguous
 * because prevHash is always exactly 64 hex characters.
 */
export function computeChainHash(
  prevHash: string | null,
  currentCanonicalJson: string
): string {
  const input =
    prevHash !== null ? prevHash + currentCanonicalJson : currentCanonicalJson;
  return crypto.createHash('sha256').update(input, 'utf8').digest('hex');
}

/**
 * A single record in a hash chain, carrying enough information to verify
 * its position in the chain.
 */
export interface ChainRecord {
  /** The canonical JSON string of the event. */
  canonical_json: string;
  /** The chain hash stored on this record. */
  chain_hash: string;
  /** The chain hash of the predecessor, or null for genesis. */
  prev_hash: string | null;
}

/**
 * Walk an ordered array of chain records and verify integrity.
 *
 * Checks two properties at each position:
 *   1. The record's chain_hash matches the recomputed
 *      SHA-256(prev_hash || canonical_json).
 *   2. The record's prev_hash matches the predecessor's chain_hash
 *      (for i > 0). The first record's prev_hash is not checked against
 *      a predecessor (it may be null for genesis or may reference a
 *      record outside this segment).
 *
 * @param records - Records in chain order (oldest first).
 * @returns `{ valid: true, breakIndex: null }` if intact, or
 *   `{ valid: false, breakIndex: i }` at the first mismatch.
 */
export function verifyChainSegment(
  records: ReadonlyArray<ChainRecord>
): { valid: boolean; breakIndex: number | null } {
  if (records.length === 0) {
    return { valid: true, breakIndex: null };
  }

  for (let i = 0; i < records.length; i++) {
    const record = records[i];

    // Check 1: chain_hash matches recomputation
    const expected = computeChainHash(record.prev_hash, record.canonical_json);
    if (expected !== record.chain_hash) {
      return { valid: false, breakIndex: i };
    }

    // Check 2: prev_hash continuity (for records after the first)
    if (i > 0 && record.prev_hash !== records[i - 1].chain_hash) {
      return { valid: false, breakIndex: i };
    }
  }

  return { valid: true, breakIndex: null };
}
