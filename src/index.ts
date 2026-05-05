export {
  canonicalizeForSigning,
  LOCATION_SOURCES,
  type CanonicalizeInput,
  type LocationField,
  type LocationSource,
  type SignedCanonicalFields,
} from './canonicalize.js';

export { verifyEcdsaP256 } from './crypto.js';

export type {
  EventEnvelope,
  Evidence,
  SignedPayload,
} from './event.schema.js';

// Re-export SignedCanonicalFields as SignedPayload alias for migration compatibility
export type { SignedCanonicalFields as SignedPayloadFields } from './canonicalize.js';

export {
  computeChainHash,
  verifyChainSegment,
  type ChainRecord,
} from './hash-chain.js';

export { verifyEcdsaP256Browser } from './crypto-browser.js';

export {
  verifyMultiSig,
  addSignatureToEnvelope,
  type MultiSigEnvelope,
  type MultiSigSignature,
  type MultiSigVerificationResult,
  type SignatureVerificationResult,
} from './multisig.js';

export {
  scoreCorroboration,
  type SensorObservation,
  type CorroborationConfig,
  type CorroborationResult,
  type ScoreBreakdown,
} from './corroboration.js';

export {
  canonicalizeReenrollment,
  computePubkeyFingerprint,
  verifyReenrollment,
  type ReenrollmentEnvelope,
  type ReenrollmentReason,
  type ReenrollmentVerificationResult,
  type ReenrollmentFailureReason,
} from './reenrollment.js';

export {
  buildMerkleTree,
  generateProof,
  verifyProof,
  type MerkleTree,
  type MerkleProof,
} from './merkle.js';

export {
  buildAnchorEnvelope,
  verifyAnchorEnvelope,
  canonicalizeApplicationRoot,
  type ApplicationRoot,
  type AnchorEnvelope,
} from './anchor.js';

export {
  createTaxonomyRegistry,
  type EventTypeDefinition,
  type SchemaNode,
  type TaxonomyRegistry,
} from './taxonomy.js';
