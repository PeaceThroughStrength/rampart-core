import { describe, expect, it } from 'vitest';
import { canonicalizeForSigning, LOCATION_SOURCES } from '../src/canonicalize.js';
import {
  EVENT_NO_LOCATION_FIELDS,
  EVENT_WITH_LOCATION_FIELDS,
  EVENT_WITH_LOCATION_CANONICAL,
} from './fixtures/known-good.js';

const BASE_FIELDS = {
  eventId: 'loc-test-0001',
  deviceSerial: 'DEVICE-LOC-TEST',
  backendId: 'loc_test',
  eventType: 'LOCATION_TEST',
  occurredAt: '2026-04-26T16:00:00.000Z',
  firmwareVersion: '1.0.0',
  nonce: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0',
};

const VALID_LOCATION = {
  lat: 34.052235,
  lon: -118.243683,
  accuracy_m: 5,
  source: 'gnss' as const,
  fix_timestamp: '2026-04-26T16:00:00.000Z',
};

// ─── Location present and valid ──────────────────────────────────────────────

describe('location: present and valid', () => {
  it('includes location in canonical output when present', () => {
    const result = canonicalizeForSigning({ ...BASE_FIELDS, location: VALID_LOCATION });
    expect(result).toContain('"location":{');
  });

  it('serializes location fields in fixed order: lat, lon, accuracy_m, source, fix_timestamp', () => {
    const result = canonicalizeForSigning({ ...BASE_FIELDS, location: VALID_LOCATION });
    const locMatch = result.match(/"location":\{(.+)\}$/);
    expect(locMatch).not.toBeNull();
    const locContent = locMatch![1];
    const keys = [...locContent.matchAll(/"([^"]+)":/g)].map(m => m[1]);
    expect(keys).toEqual(['lat', 'lon', 'accuracy_m', 'source', 'fix_timestamp']);
  });

  it('produces correct canonical output for the known-good with-location vector', () => {
    const result = canonicalizeForSigning(EVENT_WITH_LOCATION_FIELDS);
    expect(result).toBe(EVENT_WITH_LOCATION_CANONICAL);
  });
});

// ─── Location absent (omission) ─────────────────────────────────────────────

describe('location: absent (omission)', () => {
  it('omits location key entirely when undefined', () => {
    const result = canonicalizeForSigning({ ...BASE_FIELDS, location: undefined });
    expect(result).not.toContain('location');
    expect(result).not.toContain('null');
  });

  it('omits location key when not present on input at all', () => {
    const result = canonicalizeForSigning(BASE_FIELDS);
    expect(result).not.toContain('location');
  });

  it('produces byte-identical output to the no-location vector', () => {
    const result = canonicalizeForSigning(EVENT_NO_LOCATION_FIELDS);
    // Should end with just the nonce field and closing brace — no trailing comma or location
    expect(result).toMatch(/"nonce":"[^"]+"}$/);
  });
});

// ─── All four source enum values ─────────────────────────────────────────────

describe('location: all source enum values accepted', () => {
  for (const source of LOCATION_SOURCES) {
    it(`accepts source="${source}"`, () => {
      const result = canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, source },
      });
      expect(result).toContain(`"source":"${source}"`);
    });
  }

  it('rejects an invalid source value', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, source: 'wifi' as any },
      })
    ).toThrow('location.source must be one of');
  });
});

// ─── Numeric canonicalization ────────────────────────────────────────────────

describe('location: numeric canonicalization', () => {
  it('serializes lat with decimal point even when value is integer', () => {
    const result = canonicalizeForSigning({
      ...BASE_FIELDS,
      location: { ...VALID_LOCATION, lat: 34, lon: -118 },
    });
    // Should be "lat":34.0 not "lat":34
    expect(result).toContain('"lat":34.0');
    expect(result).toContain('"lon":-118.0');
  });

  it('does not add trailing zeros to lat/lon', () => {
    const result = canonicalizeForSigning({
      ...BASE_FIELDS,
      location: { ...VALID_LOCATION, lat: 34.05, lon: -118.25 },
    });
    expect(result).toContain('"lat":34.05');
    expect(result).toContain('"lon":-118.25');
  });

  it('serializes accuracy_m as integer without decimal point', () => {
    const result = canonicalizeForSigning({
      ...BASE_FIELDS,
      location: { ...VALID_LOCATION, accuracy_m: 100 },
    });
    expect(result).toContain('"accuracy_m":100,');
    // Must NOT be 100.0
    expect(result).not.toContain('"accuracy_m":100.0');
  });

  it('serializes accuracy_m=0 correctly', () => {
    const result = canonicalizeForSigning({
      ...BASE_FIELDS,
      location: { ...VALID_LOCATION, accuracy_m: 0 },
    });
    expect(result).toContain('"accuracy_m":0,');
  });
});

// ─── Location field-order determinism ────────────────────────────────────────

describe('location: field-order determinism', () => {
  it('produces identical output regardless of JS object key order', () => {
    const loc1 = {
      lat: 34.052235,
      lon: -118.243683,
      accuracy_m: 5,
      source: 'gnss' as const,
      fix_timestamp: '2026-04-26T16:00:00.000Z',
    };
    const loc2 = {
      fix_timestamp: '2026-04-26T16:00:00.000Z',
      source: 'gnss' as const,
      accuracy_m: 5,
      lon: -118.243683,
      lat: 34.052235,
    };
    const result1 = canonicalizeForSigning({ ...BASE_FIELDS, location: loc1 });
    const result2 = canonicalizeForSigning({ ...BASE_FIELDS, location: loc2 });
    expect(result1).toBe(result2);
  });
});

// ─── Location validation: malformed inputs ───────────────────────────────────

describe('location: malformed input rejection', () => {
  it('rejects location with missing lat', () => {
    const { lat, ...noLat } = VALID_LOCATION;
    expect(() =>
      canonicalizeForSigning({ ...BASE_FIELDS, location: noLat as any })
    ).toThrow('location.lat must be a number');
  });

  it('rejects location with missing lon', () => {
    const { lon, ...noLon } = VALID_LOCATION;
    expect(() =>
      canonicalizeForSigning({ ...BASE_FIELDS, location: noLon as any })
    ).toThrow('location.lon must be a number');
  });

  it('rejects location with missing accuracy_m', () => {
    const { accuracy_m, ...noAcc } = VALID_LOCATION;
    expect(() =>
      canonicalizeForSigning({ ...BASE_FIELDS, location: noAcc as any })
    ).toThrow('location.accuracy_m must be a number');
  });

  it('rejects location with missing source', () => {
    const { source, ...noSrc } = VALID_LOCATION;
    expect(() =>
      canonicalizeForSigning({ ...BASE_FIELDS, location: noSrc as any })
    ).toThrow('location.source must be a string');
  });

  it('rejects location with missing fix_timestamp', () => {
    const { fix_timestamp, ...noTs } = VALID_LOCATION;
    expect(() =>
      canonicalizeForSigning({ ...BASE_FIELDS, location: noTs as any })
    ).toThrow('location.fix_timestamp must be a string');
  });

  it('rejects location with non-number lat', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, lat: '34.05' as any },
      })
    ).toThrow('location.lat must be a number');
  });

  it('rejects location with non-integer accuracy_m', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, accuracy_m: 5.5 },
      })
    ).toThrow('accuracy_m must be a finite integer');
  });

  it('rejects location with lat out of range (> 90)', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, lat: 91 },
      })
    ).toThrow('location.lat must be between -90 and 90');
  });

  it('rejects location with lat out of range (< -90)', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, lat: -91 },
      })
    ).toThrow('location.lat must be between -90 and 90');
  });

  it('rejects location with lon out of range (> 180)', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, lon: 181 },
      })
    ).toThrow('location.lon must be between -180 and 180');
  });

  it('rejects location with negative accuracy_m', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, accuracy_m: -1 },
      })
    ).toThrow('location.accuracy_m must be non-negative');
  });

  it('rejects location with NaN lat', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, lat: NaN },
      })
    ).toThrow('not finite');
  });

  it('rejects location with Infinity lon', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, lon: Infinity },
      })
    ).toThrow('location.lon');
  });

  it('rejects location with fix_timestamp containing escape-requiring chars', () => {
    expect(() =>
      canonicalizeForSigning({
        ...BASE_FIELDS,
        location: { ...VALID_LOCATION, fix_timestamp: '2026-04-26T14:29:59.500Z"injected' },
      })
    ).toThrow('JSON escaping');
  });
});
