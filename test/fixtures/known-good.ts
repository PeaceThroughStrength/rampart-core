/**
 * Known-good canonical test vectors for rampart-core.
 *
 * LEGACY VECTORS: These are byte-identical copies of the vectors in
 * packages/rampart-protocol/test/fixtures/known-good.ts. They exist here
 * to verify that rampart-core's canonicalizeForSigning produces byte-identical
 * output to rampart-protocol for events without a location field.
 *
 * NEW VECTORS: Additional vectors exercising the location field and
 * domain-agnostic event types.
 */

// ─── Legacy vectors (from rampart-protocol) ──────────────────────────────────

export const LEGACY_CANONICAL_JSON =
  '{' +
  '"eventId":"00000000-0000-0000-0000-000000000000",' +
  '"deviceSerial":"RAMPART-SERIAL-0001",' +
  '"backendId":"dev_dummy",' +
  '"eventType":"CRYPTO_SELF_TEST",' +
  '"occurredAt":"2025-01-01T00:00:00.000Z",' +
  '"firmwareVersion":"0.0.1",' +
  '"nonce":"0123456789abcdef0123456789abcdef"' +
  '}';

export const LEGACY_CANONICAL_JSON_SHA256 =
  'e833cb4d8717b117f756a67afc9de7de1905048f32a962cb977eccdfeac4e356';

// DER-encoded ASN.1 ECDSA P-256 signature over SHA-256(LEGACY_CANONICAL_JSON)
export const LEGACY_SIGNATURE_DER_HEX =
  '304502201FE7B9C91A61F129459D6C3D5CC18D71A11178A18E4083950B45F5F5060E38370221009F41B2D734002958BF63B621186B015A188F5BF31F853576E816EB63D7625444';

export const LEGACY_PUBLIC_KEY_PEM =
  '-----BEGIN PUBLIC KEY-----\n' +
  'MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEGjorCzJjpC2/bDOR0PzdfzcsuQAt\n' +
  '2x8j2G2srjsKB7GuhY9yeXmZxjgq6Q+eX9A9lLwYxwKLlnJ+UM/dRGfnww==\n' +
  '-----END PUBLIC KEY-----\n';

export const LEGACY_CANONICAL_JSON_ALT =
  '{' +
  '"eventId":"11111111-1111-1111-1111-111111111111",' +
  '"deviceSerial":"RAMPART-SERIAL-0002",' +
  '"backendId":"dev_dummy",' +
  '"eventType":"SIREN_ON",' +
  '"occurredAt":"2025-02-02T02:02:02.000Z",' +
  '"firmwareVersion":"0.0.2",' +
  '"nonce":"fedcba9876543210fedcba9876543210"' +
  '}';

export const LEGACY_CANONICAL_JSON_ALT_SHA256 =
  'cbdede558e0dae2b0490a91c571571d1cbf045d05ac2cfa911d5cb6ad57f590c';

// ─── New vectors (domain-agnostic, no application-specific event types) ──────

/** Event without location — exercises the 7-field base canonical form. */
export const EVENT_NO_LOCATION_CANONICAL =
  '{' +
  '"eventId":"a1b2c3d4-e5f6-7890-abcd-ef1234567890",' +
  '"deviceSerial":"DEVICE-001",' +
  '"backendId":"core_test",' +
  '"eventType":"SELF_TEST",' +
  '"occurredAt":"2026-04-26T12:00:00.000Z",' +
  '"firmwareVersion":"1.0.0",' +
  '"nonce":"abcdef0123456789abcdef0123456789"' +
  '}';

export const EVENT_NO_LOCATION_SHA256 =
  'cf3b4d86616d7047cd3c9a7c911efbbaf186918fd9d1d36eceafce465367a7e4';

/** Event with GNSS location — exercises the 8th-field canonical form. */
export const EVENT_WITH_LOCATION_CANONICAL =
  '{' +
  '"eventId":"b2c3d4e5-f6a7-8901-bcde-f12345678901",' +
  '"deviceSerial":"DEVICE-002",' +
  '"backendId":"core_test",' +
  '"eventType":"LOCATION_REPORT",' +
  '"occurredAt":"2026-04-26T14:30:00.000Z",' +
  '"firmwareVersion":"1.0.0",' +
  '"nonce":"1234567890abcdef1234567890abcdef",' +
  '"location":{' +
  '"lat":34.052235,' +
  '"lon":-118.243683,' +
  '"accuracy_m":5,' +
  '"source":"gnss",' +
  '"fix_timestamp":"2026-04-26T14:29:59.500Z"' +
  '}' +
  '}';

export const EVENT_WITH_LOCATION_SHA256 =
  'b33f7578f2e9b3eb9a60b57c39d3093bdde884e7fb84a31f324bf1c3d47ad7f1';

// ─── Structured event objects (for passing to canonicalizeForSigning) ────────

export const EVENT_NO_LOCATION_FIELDS = {
  eventId: 'a1b2c3d4-e5f6-7890-abcd-ef1234567890',
  deviceSerial: 'DEVICE-001',
  backendId: 'core_test',
  eventType: 'SELF_TEST',
  occurredAt: '2026-04-26T12:00:00.000Z',
  firmwareVersion: '1.0.0',
  nonce: 'abcdef0123456789abcdef0123456789',
} as const;

export const EVENT_WITH_LOCATION_FIELDS = {
  eventId: 'b2c3d4e5-f6a7-8901-bcde-f12345678901',
  deviceSerial: 'DEVICE-002',
  backendId: 'core_test',
  eventType: 'LOCATION_REPORT',
  occurredAt: '2026-04-26T14:30:00.000Z',
  firmwareVersion: '1.0.0',
  nonce: '1234567890abcdef1234567890abcdef',
  location: {
    lat: 34.052235,
    lon: -118.243683,
    accuracy_m: 5,
    source: 'gnss' as const,
    fix_timestamp: '2026-04-26T14:29:59.500Z',
  },
} as const;
