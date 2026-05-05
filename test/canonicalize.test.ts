import { describe, expect, it } from 'vitest';
import crypto from 'node:crypto';
import { canonicalizeForSigning } from '../src/canonicalize.js';
import {
  LEGACY_CANONICAL_JSON,
  LEGACY_CANONICAL_JSON_SHA256,
  LEGACY_CANONICAL_JSON_ALT,
  LEGACY_CANONICAL_JSON_ALT_SHA256,
  EVENT_NO_LOCATION_CANONICAL,
  EVENT_NO_LOCATION_SHA256,
  EVENT_NO_LOCATION_FIELDS,
  EVENT_WITH_LOCATION_CANONICAL,
  EVENT_WITH_LOCATION_SHA256,
  EVENT_WITH_LOCATION_FIELDS,
} from './fixtures/known-good.js';
import eventWithoutLocation from './fixtures/event-without-location.json';
import eventWithLocation from './fixtures/event-with-location.json';

const sha256 = (s: string): string =>
  crypto.createHash('sha256').update(s, 'utf8').digest('hex');

// ─── Byte-identity against legacy vectors ────────────────────────────────────

describe('byte-identity: legacy vectors through rampart-core', () => {
  it('legacy primary vector produces byte-identical canonical JSON', () => {
    const parsed = JSON.parse(LEGACY_CANONICAL_JSON) as Record<string, string>;
    const result = canonicalizeForSigning(parsed as any);
    expect(result).toBe(LEGACY_CANONICAL_JSON);
  });

  it('legacy primary vector SHA-256 matches expected hash', () => {
    const parsed = JSON.parse(LEGACY_CANONICAL_JSON) as Record<string, string>;
    const result = canonicalizeForSigning(parsed as any);
    expect(sha256(result)).toBe(LEGACY_CANONICAL_JSON_SHA256);
  });

  it('legacy alt vector produces byte-identical canonical JSON', () => {
    const parsed = JSON.parse(LEGACY_CANONICAL_JSON_ALT) as Record<string, string>;
    const result = canonicalizeForSigning(parsed as any);
    expect(result).toBe(LEGACY_CANONICAL_JSON_ALT);
  });

  it('legacy alt vector SHA-256 matches expected hash', () => {
    const parsed = JSON.parse(LEGACY_CANONICAL_JSON_ALT) as Record<string, string>;
    const result = canonicalizeForSigning(parsed as any);
    expect(sha256(result)).toBe(LEGACY_CANONICAL_JSON_ALT_SHA256);
  });
});

// ─── Seven-field canonicalization (no location) ──────────────────────────────

describe('canonicalize: 7-field events (no location)', () => {
  it('produces expected canonical JSON from structured fields', () => {
    const result = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS);
    expect(result).toBe(EVENT_NO_LOCATION_CANONICAL);
  });

  it('SHA-256 of canonical output matches expected hash', () => {
    const result = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS);
    expect(sha256(result)).toBe(EVENT_NO_LOCATION_SHA256);
  });

  it('matches JSON fixture expected_canonical', () => {
    const result = canonicalizeForSigning(eventWithoutLocation.event as any);
    expect(result).toBe(eventWithoutLocation.expected_canonical);
  });

  it('matches JSON fixture expected_sha256', () => {
    const result = canonicalizeForSigning(eventWithoutLocation.event as any);
    expect(sha256(result)).toBe(eventWithoutLocation.expected_sha256);
  });

  it('matches JSON fixture expected_canonical_hex', () => {
    const result = canonicalizeForSigning(eventWithoutLocation.event as any);
    const hex = Buffer.from(result, 'utf8').toString('hex');
    expect(hex).toBe(eventWithoutLocation.expected_canonical_hex);
  });

  it('accepts events via the { payload: ... } wrapper form', () => {
    const result = canonicalizeForSigning({ payload: EVENT_NO_LOCATION_FIELDS });
    expect(result).toBe(EVENT_NO_LOCATION_CANONICAL);
  });

  it('preserves field order regardless of input key order', () => {
    const reordered = {
      nonce: EVENT_NO_LOCATION_FIELDS.nonce,
      eventType: EVENT_NO_LOCATION_FIELDS.eventType,
      backendId: EVENT_NO_LOCATION_FIELDS.backendId,
      occurredAt: EVENT_NO_LOCATION_FIELDS.occurredAt,
      eventId: EVENT_NO_LOCATION_FIELDS.eventId,
      firmwareVersion: EVENT_NO_LOCATION_FIELDS.firmwareVersion,
      deviceSerial: EVENT_NO_LOCATION_FIELDS.deviceSerial,
    };
    const result = canonicalizeForSigning(reordered as any);
    expect(result).toBe(EVENT_NO_LOCATION_CANONICAL);
  });
});

// ─── Eight-field canonicalization (with location) ────────────────────────────

describe('canonicalize: 8-field events (with location)', () => {
  it('produces expected canonical JSON from structured fields', () => {
    const result = canonicalizeForSigning(EVENT_WITH_LOCATION_FIELDS);
    expect(result).toBe(EVENT_WITH_LOCATION_CANONICAL);
  });

  it('SHA-256 of canonical output matches expected hash', () => {
    const result = canonicalizeForSigning(EVENT_WITH_LOCATION_FIELDS);
    expect(sha256(result)).toBe(EVENT_WITH_LOCATION_SHA256);
  });

  it('matches JSON fixture expected_canonical', () => {
    const result = canonicalizeForSigning(eventWithLocation.event as any);
    expect(result).toBe(eventWithLocation.expected_canonical);
  });

  it('matches JSON fixture expected_sha256', () => {
    const result = canonicalizeForSigning(eventWithLocation.event as any);
    expect(sha256(result)).toBe(eventWithLocation.expected_sha256);
  });

  it('matches JSON fixture expected_canonical_hex', () => {
    const result = canonicalizeForSigning(eventWithLocation.event as any);
    const hex = Buffer.from(result, 'utf8').toString('hex');
    expect(hex).toBe(eventWithLocation.expected_canonical_hex);
  });
});

// ─── Field validation ────────────────────────────────────────────────────────

describe('canonicalize: field validation', () => {
  const base = { ...EVENT_NO_LOCATION_FIELDS };

  it('rejects event with missing required field', () => {
    const { eventId, ...incomplete } = base;
    expect(() => canonicalizeForSigning(incomplete as any)).toThrow(
      "field 'eventId' must be a string"
    );
  });

  it('rejects event with non-string field value', () => {
    expect(() =>
      canonicalizeForSigning({ ...base, nonce: 12345 } as any)
    ).toThrow("field 'nonce' must be a string");
  });

  it('rejects event with characters requiring JSON escaping', () => {
    expect(() =>
      canonicalizeForSigning({ ...base, eventType: 'TYPE"QUOTED' })
    ).toThrow('JSON escaping');
  });

  it('rejects event with backslash in field value', () => {
    expect(() =>
      canonicalizeForSigning({ ...base, backendId: 'back\\end' })
    ).toThrow('JSON escaping');
  });

  it('rejects event with control character in field value', () => {
    expect(() =>
      canonicalizeForSigning({ ...base, deviceSerial: 'DEVICE\x00BAD' })
    ).toThrow('JSON escaping');
  });
});

// ─── Location field omission ─────────────────────────────────────────────────

describe('canonicalize: location field omission', () => {
  it('omits location when property is undefined', () => {
    const fields = { ...EVENT_NO_LOCATION_FIELDS, location: undefined };
    const result = canonicalizeForSigning(fields);
    expect(result).not.toContain('location');
    expect(result).toBe(EVENT_NO_LOCATION_CANONICAL);
  });

  it('omits location when property is absent from input', () => {
    const result = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS);
    expect(result).not.toContain('location');
  });

  it('adding location changes the canonical bytes and hash', () => {
    const withoutLoc = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS);
    const withLoc = canonicalizeForSigning(EVENT_WITH_LOCATION_FIELDS);
    expect(withoutLoc).not.toBe(withLoc);
    expect(sha256(withoutLoc)).not.toBe(sha256(withLoc));
  });
});
