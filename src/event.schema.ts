/**
 * Rampart Core — Generic Event Schema Types
 *
 * Domain-agnostic types for the Rampart attestation protocol.
 * These base types define the structural envelope that every event must
 * conform to. Applications extend them with their own domain-specific
 * payload schemas and event type vocabularies.
 */

import type { LocationField, LocationSource } from './canonicalize.js';

// Re-export location types for consumer convenience
export type { LocationField, LocationSource };

/**
 * The exact set of fields included in the canonical payload string that
 * is signed. Canonical key order:
 *   eventId, deviceSerial, backendId, eventType, occurredAt,
 *   firmwareVersion, nonce, [location]
 */
export interface SignedPayload {
  /** Signed field #1 — unique event identifier (UUID v4). */
  eventId: string;
  /** Signed field #2 — device serial number. */
  deviceSerial: string;
  /** Signed field #3 — backend environment identifier. */
  backendId: string;
  /** Signed field #4 — event type string (domain-specific, but signing is type-agnostic). */
  eventType: string;
  /** Signed field #5 — ISO 8601 timestamp as emitted by firmware. */
  occurredAt: string;
  /** Signed field #6 — firmware version string. */
  firmwareVersion: string;
  /** Signed field #7 — cryptographic nonce (hex string). */
  nonce: string;
  /**
   * Optional signed field #8 — geospatial location.
   * When present, serialized deterministically in fixed field order:
   *   lat, lon, accuracy_m, source, fix_timestamp
   * When absent, omitted entirely from the canonical byte sequence.
   */
  location?: LocationField;
}

/** Evidence attached to an event (unsigned metadata). */
export interface Evidence {
  /**
   * Hash of raw evidence bytes (NOT part of the signed canonical payload).
   * Recommended: SHA-256 hex.
   */
  raw_hash: string;
  /** Atomic evidence kind identifier. Domain-specific. Unsigned. */
  kind?: string;
  /** Sensor identifier. Unsigned; raw factual metadata only. */
  sensor?: string;
}

/**
 * Full event envelope transmitted to / stored by the backend.
 *
 * Signed vs unsigned fields:
 * - Signed: the fields in SignedPayload (7 base + optional location).
 * - Unsigned: schema_version, device_seq, evidence, ingest_time,
 *   signatureBase64, publicKeyPem, payload, and any future envelope fields.
 */
export interface EventEnvelope extends SignedPayload {
  /** Schema version of this envelope (NOT signed). */
  schema_version: number;
  /** Device-side monotonic sequence number (NOT signed). */
  device_seq: number;
  /** Server-added ingest timestamp. ISO 8601. NOT signed. */
  ingest_time: string;
  /** Evidence metadata (NOT signed). */
  evidence: Evidence;
  /**
   * ECDSA P-256 signature over SHA-256(canonical-payload-bytes),
   * DER-encoded ASN.1 transported as base64. NOT itself signed.
   */
  signatureBase64: string;
  /**
   * SPKI public key in PEM format used to verify signatureBase64. NOT signed.
   */
  publicKeyPem: string;
  /**
   * Unsigned event payload. Application-defined; the substrate does not
   * constrain its shape. Each application registers its own payload schema.
   */
  payload?: Record<string, unknown>;
}
