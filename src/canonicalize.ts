/**
 * Rampart Core — Canonical Event Serialization
 *
 * This module produces the deterministic canonical JSON byte sequence over
 * which ECDSA P-256 signatures are computed. It is the single source of truth
 * for what bytes get signed and verified across firmware, backend, and clients.
 *
 * ─── CANONICALIZATION RULES ───────────────────────────────────────────────────
 *
 * 1. SIGNED FIELDS (base, always present):
 *    Seven string fields in fixed order:
 *      eventId, deviceSerial, backendId, eventType, occurredAt,
 *      firmwareVersion, nonce
 *    All seven MUST be non-empty strings containing no characters that require
 *    JSON escaping (double-quote, backslash, or control characters U+0000–U+001F).
 *
 * 2. OPTIONAL LOCATION FIELD:
 *    When the input event has a `location` property:
 *      - It is serialized as the 8th key in the canonical JSON object, after `nonce`.
 *      - Internal field order is fixed:
 *          lat, lon, accuracy_m, source, fix_timestamp
 *      - `lat` and `lon` are IEEE 754 doubles serialized as canonical decimal
 *        strings: no trailing zeros beyond significance, no exponential notation,
 *        decimal point always present (e.g. 34.0, not 34).
 *      - `accuracy_m` is an integer serialized with no decimal point.
 *      - `source` is one of: "gnss", "cellular_lbs", "ble_proximity", "fused".
 *      - `fix_timestamp` is an ISO 8601 string with millisecond precision.
 *    When the input event does NOT have a `location` property (or it is undefined):
 *      - The field is OMITTED from the canonical byte sequence entirely.
 *      - Not null. Not empty object. Omitted — as if the field were never declared.
 *
 * 3. VALIDATION:
 *    If `location` is present but malformed (missing required sub-fields,
 *    wrong types, or source value not in the enum), the function throws rather
 *    than producing partial canonical bytes.
 *
 * 4. OUTPUT:
 *    Minified JSON (no whitespace). UTF-8 with no escaping beyond what JSON
 *    requires. This is the byte sequence that is SHA-256 hashed then signed.
 *
 * 5. BACKWARD COMPATIBILITY:
 *    Events without a `location` field produce byte-identical canonical output
 *    to prior implementations of this canonicalization algorithm. This is
 *    verified by the byte-identity tests against known-good legacy vectors.
 * ──────────────────────────────────────────────────────────────────────────────
 */

// ─── Location types ──────────────────────────────────────────────────────────

/** Valid positioning source identifiers. */
export const LOCATION_SOURCES = ['gnss', 'cellular_lbs', 'ble_proximity', 'fused'] as const;
export type LocationSource = (typeof LOCATION_SOURCES)[number];

/** Optional location field on the canonical event payload. */
export type LocationField = {
  lat: number;
  lon: number;
  accuracy_m: number;
  source: LocationSource;
  fix_timestamp: string;
};

// ─── Core signed-field types ─────────────────────────────────────────────────

export type SignedCanonicalFields = {
  eventId: string;
  deviceSerial: string;
  backendId: string;
  eventType: string;
  occurredAt: string;
  firmwareVersion: string;
  nonce: string;
  location?: LocationField;
};

export type CanonicalizeInput =
  | SignedCanonicalFields
  | {
      payload: SignedCanonicalFields;
    };

// ─── Internal helpers ────────────────────────────────────────────────────────

const ESCAPING_REQUIRED_RE = /["\\\u0000-\u001F]/;

const BASE_FIELD_KEYS: ReadonlyArray<keyof Omit<SignedCanonicalFields, 'location'>> = [
  'eventId',
  'deviceSerial',
  'backendId',
  'eventType',
  'occurredAt',
  'firmwareVersion',
  'nonce',
];

const ensureNoEscapingRequired = (fieldName: string, value: string): void => {
  if (ESCAPING_REQUIRED_RE.test(value)) {
    throw new Error(
      `canonicalizeForSigning(): field '${fieldName}' contains characters that require ` +
        `JSON escaping (" \\ or control chars). Firmware canonicalization does not escape, ` +
        `so this input is rejected.`
    );
  }
};

/**
 * Serialize a float to its canonical decimal representation.
 * Rules: no trailing zeros beyond significance, no exponential notation,
 * decimal point always present.
 */
const canonicalFloat = (n: number): string => {
  // Guard against non-finite values
  if (!Number.isFinite(n)) {
    throw new Error(`canonicalizeForSigning(): location numeric field is not finite: ${n}`);
  }

  let s = JSON.stringify(n);

  // Guard against exponential notation (unlikely for lat/lon range, but safe)
  if (s.includes('e') || s.includes('E')) {
    // Use toFixed with enough precision to avoid exponential, then strip trailing zeros
    s = n.toFixed(20);
    // Strip trailing zeros after decimal, keeping at least one digit after '.'
    s = s.replace(/0+$/, '');
    if (s.endsWith('.')) {
      s += '0';
    }
  }

  // Ensure decimal point is present for float fields
  if (!s.includes('.')) {
    s += '.0';
  }

  return s;
};

/**
 * Serialize an integer to its canonical representation.
 * Rules: no decimal point, no exponential notation.
 */
const canonicalInt = (n: number): string => {
  if (!Number.isFinite(n) || !Number.isInteger(n)) {
    throw new Error(
      `canonicalizeForSigning(): location accuracy_m must be a finite integer; got ${n}`
    );
  }
  return String(n);
};

/** Validate and canonically serialize the location object. */
const serializeLocation = (loc: LocationField): string => {
  // Type validation
  if (typeof loc.lat !== 'number') {
    throw new Error(`canonicalizeForSigning(): location.lat must be a number; got ${typeof loc.lat}`);
  }
  if (typeof loc.lon !== 'number') {
    throw new Error(`canonicalizeForSigning(): location.lon must be a number; got ${typeof loc.lon}`);
  }
  if (typeof loc.accuracy_m !== 'number') {
    throw new Error(
      `canonicalizeForSigning(): location.accuracy_m must be a number; got ${typeof loc.accuracy_m}`
    );
  }
  if (typeof loc.source !== 'string') {
    throw new Error(
      `canonicalizeForSigning(): location.source must be a string; got ${typeof loc.source}`
    );
  }
  if (!(LOCATION_SOURCES as readonly string[]).includes(loc.source)) {
    throw new Error(
      `canonicalizeForSigning(): location.source must be one of ${LOCATION_SOURCES.join(', ')}; got "${loc.source}"`
    );
  }
  if (typeof loc.fix_timestamp !== 'string') {
    throw new Error(
      `canonicalizeForSigning(): location.fix_timestamp must be a string; got ${typeof loc.fix_timestamp}`
    );
  }

  // Range validation
  if (loc.lat < -90 || loc.lat > 90) {
    throw new Error(
      `canonicalizeForSigning(): location.lat must be between -90 and 90; got ${loc.lat}`
    );
  }
  if (loc.lon < -180 || loc.lon > 180) {
    throw new Error(
      `canonicalizeForSigning(): location.lon must be between -180 and 180; got ${loc.lon}`
    );
  }
  if (loc.accuracy_m < 0) {
    throw new Error(
      `canonicalizeForSigning(): location.accuracy_m must be non-negative; got ${loc.accuracy_m}`
    );
  }

  // Escaping check on string fields
  ensureNoEscapingRequired('location.source', loc.source);
  ensureNoEscapingRequired('location.fix_timestamp', loc.fix_timestamp);

  // Deterministic serialization in fixed field order:
  // lat, lon, accuracy_m, source, fix_timestamp
  return (
    '"location":{' +
    `"lat":${canonicalFloat(loc.lat)},` +
    `"lon":${canonicalFloat(loc.lon)},` +
    `"accuracy_m":${canonicalInt(loc.accuracy_m)},` +
    `"source":"${loc.source}",` +
    `"fix_timestamp":"${loc.fix_timestamp}"` +
    '}'
  );
};

const getSignedPayload = (input: CanonicalizeInput): SignedCanonicalFields => {
  const maybePayload = (input as { payload?: unknown }).payload;
  return maybePayload && typeof maybePayload === 'object'
    ? (maybePayload as SignedCanonicalFields)
    : (input as SignedCanonicalFields);
};

// ─── Public API ──────────────────────────────────────────────────────────────

/**
 * Produce the canonical JSON string that is SHA-256 hashed and then signed.
 *
 * When the input has no `location` field, the output is byte-identical to the
 * original rampart-protocol canonicalizeForSigning — exactly the 7 base fields
 * in fixed order, minified, no escaping.
 *
 * When the input has a `location` field, it is appended as the 8th key with
 * deterministic sub-field serialization per the canonicalization rules above.
 */
export const canonicalizeForSigning = (input: CanonicalizeInput): string => {
  const payload = getSignedPayload(input);

  // Validate all 7 base string fields
  for (const key of BASE_FIELD_KEYS) {
    const value = (payload as Record<string, unknown>)[key];
    if (typeof value !== 'string') {
      throw new Error(
        `canonicalizeForSigning(): field '${String(key)}' must be a string; got ${typeof value}`
      );
    }
    ensureNoEscapingRequired(String(key), value);
  }

  // Build the 7 base fields in exact fixed order, no whitespace
  let result =
    '{' +
    `"eventId":"${payload.eventId}",` +
    `"deviceSerial":"${payload.deviceSerial}",` +
    `"backendId":"${payload.backendId}",` +
    `"eventType":"${payload.eventType}",` +
    `"occurredAt":"${payload.occurredAt}",` +
    `"firmwareVersion":"${payload.firmwareVersion}",` +
    `"nonce":"${payload.nonce}"`;

  // Append location if present (omitted entirely when absent)
  if (payload.location !== undefined && payload.location !== null) {
    result += ',' + serializeLocation(payload.location);
  }

  result += '}';
  return result;
};
