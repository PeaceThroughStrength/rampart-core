import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { computeChainHash, verifyChainSegment, type ChainRecord } from '../src/hash-chain.js';

const sha256 = (s: string): string =>
  crypto.createHash('sha256').update(s, 'utf8').digest('hex');

// Deterministic test canonical JSON strings
const CANONICAL_A = '{"eventId":"aaa","deviceSerial":"DEV-001","backendId":"test","eventType":"TEST_A","occurredAt":"2026-01-01T00:00:00.000Z","firmwareVersion":"1.0.0","nonce":"nonce_a"}';
const CANONICAL_B = '{"eventId":"bbb","deviceSerial":"DEV-001","backendId":"test","eventType":"TEST_B","occurredAt":"2026-01-01T00:01:00.000Z","firmwareVersion":"1.0.0","nonce":"nonce_b"}';
const CANONICAL_C = '{"eventId":"ccc","deviceSerial":"DEV-001","backendId":"test","eventType":"TEST_C","occurredAt":"2026-01-01T00:02:00.000Z","firmwareVersion":"1.0.0","nonce":"nonce_c"}';

// ─── computeChainHash ────────────────────────────────────────────────────────

describe('computeChainHash', () => {
  it('genesis record (prevHash = null) computes SHA-256 of canonical JSON only', () => {
    const result = computeChainHash(null, CANONICAL_A);
    const expected = sha256(CANONICAL_A);
    expect(result).toBe(expected);
  });

  it('genesis hash matches direct SHA-256 computation', () => {
    const result = computeChainHash(null, CANONICAL_A);
    expect(result).toBe(sha256(CANONICAL_A));
    // Confirm it is exactly 64 hex chars
    expect(result).toMatch(/^[0-9a-f]{64}$/);
  });

  it('linked record computes SHA-256(prevHash + canonicalJson)', () => {
    const prevHash = sha256(CANONICAL_A);
    const result = computeChainHash(prevHash, CANONICAL_B);
    const expected = sha256(prevHash + CANONICAL_B);
    expect(result).toBe(expected);
  });

  it('chain of three records computes correctly forward', () => {
    const hash1 = computeChainHash(null, CANONICAL_A);
    const hash2 = computeChainHash(hash1, CANONICAL_B);
    const hash3 = computeChainHash(hash2, CANONICAL_C);

    // Verify each step independently
    expect(hash1).toBe(sha256(CANONICAL_A));
    expect(hash2).toBe(sha256(hash1 + CANONICAL_B));
    expect(hash3).toBe(sha256(hash2 + CANONICAL_C));

    // All three are distinct
    expect(new Set([hash1, hash2, hash3]).size).toBe(3);
  });

  it('two chains with different genesis records produce different hashes', () => {
    const chainA_hash1 = computeChainHash(null, CANONICAL_A);
    const chainB_hash1 = computeChainHash(null, CANONICAL_B);
    expect(chainA_hash1).not.toBe(chainB_hash1);

    // Even with the same second record, the chains diverge
    const chainA_hash2 = computeChainHash(chainA_hash1, CANONICAL_C);
    const chainB_hash2 = computeChainHash(chainB_hash1, CANONICAL_C);
    expect(chainA_hash2).not.toBe(chainB_hash2);
  });

  it('different prevHash values produce different chain hashes for the same canonical', () => {
    const hash_a = computeChainHash('a'.repeat(64), CANONICAL_A);
    const hash_b = computeChainHash('b'.repeat(64), CANONICAL_A);
    expect(hash_a).not.toBe(hash_b);
  });

  it('handles very long canonical strings', () => {
    const longCanonical = '{"eventId":"long","data":"' + 'x'.repeat(10000) + '"}';
    const result = computeChainHash(null, longCanonical);
    expect(result).toMatch(/^[0-9a-f]{64}$/);
  });
});

// ─── verifyChainSegment ──────────────────────────────────────────────────────

describe('verifyChainSegment', () => {
  it('returns valid for an empty array', () => {
    const result = verifyChainSegment([]);
    expect(result).toEqual({ valid: true, breakIndex: null });
  });

  it('returns valid for a single genesis record', () => {
    const hash = computeChainHash(null, CANONICAL_A);
    const records: ChainRecord[] = [
      { canonical_json: CANONICAL_A, chain_hash: hash, prev_hash: null },
    ];
    expect(verifyChainSegment(records)).toEqual({ valid: true, breakIndex: null });
  });

  it('returns valid for an intact three-record chain', () => {
    const hash1 = computeChainHash(null, CANONICAL_A);
    const hash2 = computeChainHash(hash1, CANONICAL_B);
    const hash3 = computeChainHash(hash2, CANONICAL_C);

    const records: ChainRecord[] = [
      { canonical_json: CANONICAL_A, chain_hash: hash1, prev_hash: null },
      { canonical_json: CANONICAL_B, chain_hash: hash2, prev_hash: hash1 },
      { canonical_json: CANONICAL_C, chain_hash: hash3, prev_hash: hash2 },
    ];

    expect(verifyChainSegment(records)).toEqual({ valid: true, breakIndex: null });
  });

  it('detects a tampered middle record (canonical_json modified)', () => {
    const hash1 = computeChainHash(null, CANONICAL_A);
    const hash2 = computeChainHash(hash1, CANONICAL_B);
    const hash3 = computeChainHash(hash2, CANONICAL_C);

    const records: ChainRecord[] = [
      { canonical_json: CANONICAL_A, chain_hash: hash1, prev_hash: null },
      // Tamper: canonical_json was changed but chain_hash was not recomputed
      { canonical_json: CANONICAL_B + 'TAMPERED', chain_hash: hash2, prev_hash: hash1 },
      { canonical_json: CANONICAL_C, chain_hash: hash3, prev_hash: hash2 },
    ];

    const result = verifyChainSegment(records);
    expect(result.valid).toBe(false);
    expect(result.breakIndex).toBe(1);
  });

  it('detects a tampered chain_hash', () => {
    const hash1 = computeChainHash(null, CANONICAL_A);
    const hash2 = computeChainHash(hash1, CANONICAL_B);

    const records: ChainRecord[] = [
      { canonical_json: CANONICAL_A, chain_hash: hash1, prev_hash: null },
      // Tamper: chain_hash was altered
      { canonical_json: CANONICAL_B, chain_hash: 'f'.repeat(64), prev_hash: hash1 },
    ];

    const result = verifyChainSegment(records);
    expect(result.valid).toBe(false);
    expect(result.breakIndex).toBe(1);
  });

  it('detects a tampered prev_hash (linkage break)', () => {
    const hash1 = computeChainHash(null, CANONICAL_A);
    const wrongPrev = 'a'.repeat(64);
    // Compute a "valid" chain_hash for the wrong prev — the hash recomputation
    // will pass, but the linkage check (prev_hash !== predecessor.chain_hash) will fail
    const hash2 = computeChainHash(wrongPrev, CANONICAL_B);

    const records: ChainRecord[] = [
      { canonical_json: CANONICAL_A, chain_hash: hash1, prev_hash: null },
      { canonical_json: CANONICAL_B, chain_hash: hash2, prev_hash: wrongPrev },
    ];

    const result = verifyChainSegment(records);
    expect(result.valid).toBe(false);
    expect(result.breakIndex).toBe(1);
  });

  it('detects tampering at the genesis record', () => {
    const hash1 = computeChainHash(null, CANONICAL_A);

    const records: ChainRecord[] = [
      // Tamper: canonical was changed but hash not recomputed
      { canonical_json: 'TAMPERED_GENESIS', chain_hash: hash1, prev_hash: null },
    ];

    const result = verifyChainSegment(records);
    expect(result.valid).toBe(false);
    expect(result.breakIndex).toBe(0);
  });

  it('validates a chain segment that starts mid-chain (non-null first prev_hash)', () => {
    // Simulate verifying a segment that starts in the middle of a longer chain.
    // The first record's prev_hash references a record outside this segment.
    const externalPrev = 'e'.repeat(64);
    const hash2 = computeChainHash(externalPrev, CANONICAL_B);
    const hash3 = computeChainHash(hash2, CANONICAL_C);

    const records: ChainRecord[] = [
      { canonical_json: CANONICAL_B, chain_hash: hash2, prev_hash: externalPrev },
      { canonical_json: CANONICAL_C, chain_hash: hash3, prev_hash: hash2 },
    ];

    // The first record's prev_hash isn't checked against a predecessor
    // (there's no predecessor in this segment), so this should pass.
    expect(verifyChainSegment(records)).toEqual({ valid: true, breakIndex: null });
  });
});
