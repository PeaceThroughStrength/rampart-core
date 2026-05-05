# rampart-core

Domain-agnostic substrate for the Rampart attestation protocol: canonical event serialization, ECDSA P-256 signature verification, and generic event schema types.

This package defines the cryptographic and serialization primitives that any application built on the Rampart protocol depends on. It contains no application-specific logic — no event type vocabularies, no business rules, no sensor-specific types. Applications register their own event types and payload schemas on top of this substrate.

## Scope

**What belongs in rampart-core:**
- Canonical event payload construction (deterministic JSON serialization)
- ECDSA P-256 signature verification
- Generic event schema types (EventEnvelope, SignedPayload, Evidence, LocationField)
- Location field schema and canonicalization rules
- Test vectors for cross-implementation byte-identity verification

**What does NOT belong in rampart-core:**
- Application-specific event type enums or vocabularies
- Application-specific payload schemas (e.g., vehicle status, custody handoff, temperature readings)
- Business logic (alert thresholds, notification rules, state machines)
- Hardware-specific driver code

## Public API

### `canonicalizeForSigning(input)`

Produces the deterministic canonical JSON byte sequence over which signatures are computed.

```typescript
import { canonicalizeForSigning } from 'rampart-core';

const canonical = canonicalizeForSigning({
  eventId: '...',
  deviceSerial: '...',
  backendId: '...',
  eventType: '...',
  occurredAt: '...',
  firmwareVersion: '...',
  nonce: '...',
  // location is optional — omit for events without positioning
});
```

Also accepts a `{ payload: { ... } }` wrapper form for convenience.

### `verifyEcdsaP256(canonicalOrEvent, signatureBase64, publicKeyPem)`

Verifies an ECDSA P-256 signature over SHA-256 of the canonical payload bytes. Accepts either a pre-computed canonical JSON string or a structured event object (which is canonicalized internally). Returns `false` on any failure — never throws. Fail-closed by design.

```typescript
import { verifyEcdsaP256 } from 'rampart-core';

const valid = verifyEcdsaP256(canonicalJson, signatureBase64, publicKeyPem);
```

### Types

- `SignedCanonicalFields` — the 7 base fields + optional `location`
- `LocationField` — `{ lat, lon, accuracy_m, source, fix_timestamp }`
- `LocationSource` — `"gnss" | "cellular_lbs" | "ble_proximity" | "fused"`
- `EventEnvelope` — full event envelope (signed + unsigned fields)
- `Evidence` — unsigned evidence metadata
- `SignedPayload` — interface form of the signed field set

## Canonicalization Specification

### Base fields (always present)

Seven string fields serialized in this exact order, minified (no whitespace), with no JSON escaping:

1. `eventId`
2. `deviceSerial`
3. `backendId`
4. `eventType`
5. `occurredAt`
6. `firmwareVersion`
7. `nonce`

All seven fields must be non-empty strings. Values containing characters that require JSON escaping (double-quote `"`, backslash `\`, or control characters U+0000-U+001F) are rejected — the function throws rather than producing ambiguous canonical bytes.

### Optional location field

When the input event has a `location` property, it is serialized as the 8th key in the canonical JSON object, immediately after `nonce`. The internal field order within the location object is fixed:

1. `lat` — number, decimal degrees. Canonical decimal representation: no trailing zeros beyond significance, no exponential notation, decimal point always present (e.g., `34.0` not `34`).
2. `lon` — number, decimal degrees. Same representation rules as `lat`.
3. `accuracy_m` — integer, meters. No decimal point.
4. `source` — string, one of: `"gnss"`, `"cellular_lbs"`, `"ble_proximity"`, `"fused"`.
5. `fix_timestamp` — string, ISO 8601 with millisecond precision.

**When location is absent:** the field is **omitted entirely** from the canonical byte sequence. Not `"location": null`. Not `"location": {}`. Omitted — as if the field were never declared. This ensures byte-identical output for events that predate the location field.

**Validation:** if `location` is present but malformed (missing required sub-fields, wrong types, source value not in the enum, lat/lon out of range, non-integer accuracy_m, NaN/Infinity), the function throws with a descriptive error rather than producing partial canonical bytes.

### Example canonical output

Without location:
```
{"eventId":"...","deviceSerial":"...","backendId":"...","eventType":"...","occurredAt":"...","firmwareVersion":"...","nonce":"..."}
```

With location:
```
{"eventId":"...","deviceSerial":"...","backendId":"...","eventType":"...","occurredAt":"...","firmwareVersion":"...","nonce":"...","location":{"lat":34.052235,"lon":-118.243683,"accuracy_m":5,"source":"gnss","fix_timestamp":"2026-04-26T14:29:59.500Z"}}
```

### Backward compatibility

Events without a `location` field produce byte-identical canonical output to the original `rampart-protocol` package's `canonicalizeForSigning` function. This is verified by the byte-identity tests in `test/canonicalize.test.ts` against known-good legacy vectors.

## Build and test

```bash
npm install
npm run build    # tsup — produces dist/
npm test         # vitest
npm run typecheck
```
