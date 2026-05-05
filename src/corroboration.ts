/**
 * Rampart Core — Multi-Sensor Corroboration Framework
 *
 * Substrate-level primitives for combining independent sensor observations
 * into a single corroborated finding. A single sensor reporting an anomaly
 * is a signal; multiple independent sensors reporting correlated anomalies
 * is evidence.
 *
 * The substrate is sensor-agnostic and threshold-agnostic. It provides
 * the scoring math and the result type. Applications provide the sensor
 * identifiers, thresholds, weights, and domain-specific correlation logic.
 *
 * Three scoring factors:
 *   1. Time proximity — how tightly clustered observations are within the window
 *   2. Direction agreement — what fraction of observations share signal direction
 *   3. Magnitude correlation — consistency of signal magnitudes across sensors
 *
 * The composite score is a weighted average of the three factors in [0.0, 1.0].
 */

// ─── Types ───────────────────────────────────────────────────────────────────

/** A single sensor observation. Application-defined sensor identifiers. */
export interface SensorObservation {
  /** Application-defined sensor identifier (e.g., "accel", "door", "light"). */
  sensorId: string;
  /** ISO 8601 timestamp with ms precision — when the observation was recorded. */
  observedAt: string;
  /** Signal direction categorization. */
  signalDirection: 'rising' | 'falling' | 'step' | 'anomaly';
  /** Application-normalized signal magnitude in [0.0, 1.0]. */
  magnitude: number;
  /** Application-defined metadata (sensor-specific extras). */
  metadata?: Record<string, string | number | boolean>;
}

/** Configuration for the corroboration scoring function. */
export interface CorroborationConfig {
  /** Correlation window in milliseconds. Observations outside the window are pruned. */
  windowMs: number;
  /** Minimum composite score to emit a corroborated finding, in [0.0, 1.0]. */
  threshold: number;
  /** Minimum number of distinct observations before scoring is attempted. */
  minObservations: number;
  /** Optional per-factor weights. Default: equal (1/3 each). */
  weights?: {
    timeProximity?: number;
    directionAgreement?: number;
    magnitudeCorrelation?: number;
  };
}

/** Breakdown of the three scoring factors. */
export interface ScoreBreakdown {
  timeProximity: number;
  directionAgreement: number;
  magnitudeCorrelation: number;
}

/** Result of corroboration scoring. */
export interface CorroborationResult {
  /** True if score >= threshold AND observations >= minObservations. */
  corroborated: boolean;
  /** Composite score in [0.0, 1.0]. */
  score: number;
  /** Observations that fell within the correlation window and were scored. */
  contributingObservations: SensorObservation[];
  /** Per-factor score breakdown. */
  scoreBreakdown: ScoreBreakdown;
}

// ─── Scoring helpers ─────────────────────────────────────────────────────────

/**
 * Time proximity factor: how tightly clustered observations are within the window.
 * All observations at the same timestamp → 1.0.
 * Observations spanning the full window → 0.0.
 */
function computeTimeProximity(timestamps: number[], windowMs: number): number {
  if (timestamps.length <= 1) return 1.0;
  if (windowMs <= 0) return 1.0;

  const min = Math.min(...timestamps);
  const max = Math.max(...timestamps);
  const span = max - min;

  // span / windowMs gives the fraction of the window used; invert for proximity
  return Math.max(0, 1.0 - span / windowMs);
}

/**
 * Direction agreement factor: what fraction of observations share the most
 * common signal direction.
 *
 * "anomaly" is treated as a universal direction — it agrees with everything,
 * including itself. Non-anomaly observations are grouped by their specific
 * direction. The agreement score is the size of the largest agreeing group
 * (including anomalies) divided by total observations.
 */
function computeDirectionAgreement(directions: string[]): number {
  if (directions.length <= 1) return 1.0;

  const anomalyCount = directions.filter((d) => d === 'anomaly').length;
  const nonAnomaly = directions.filter((d) => d !== 'anomaly');

  if (nonAnomaly.length === 0) {
    // All anomaly → perfect agreement
    return 1.0;
  }

  // Count each non-anomaly direction
  const counts = new Map<string, number>();
  for (const d of nonAnomaly) {
    counts.set(d, (counts.get(d) ?? 0) + 1);
  }

  // Largest non-anomaly group + all anomalies = largest agreeing group
  const maxGroupSize = Math.max(...counts.values()) + anomalyCount;
  return maxGroupSize / directions.length;
}

/**
 * Magnitude correlation factor: consistency of signal magnitudes.
 *
 * Computed as 1 - coefficient of variation (stddev / mean), clamped to [0, 1].
 * Identical magnitudes → 1.0. Wide spread → approaches 0.0.
 *
 * If mean is zero (all magnitudes are 0), returns 1.0 (perfect consistency
 * at zero).
 */
function computeMagnitudeCorrelation(magnitudes: number[]): number {
  if (magnitudes.length <= 1) return 1.0;

  const mean = magnitudes.reduce((a, b) => a + b, 0) / magnitudes.length;
  if (mean === 0) return 1.0;

  const variance =
    magnitudes.reduce((sum, m) => sum + (m - mean) ** 2, 0) / magnitudes.length;
  const stddev = Math.sqrt(variance);
  const cv = stddev / mean;

  return Math.max(0, Math.min(1, 1.0 - cv));
}

// ─── Public API ──────────────────────────────────────────────────────────────

const DEFAULT_WEIGHT = 1 / 3;

/**
 * Score a set of sensor observations for corroboration.
 *
 * Pure function: no I/O, no clock dependency. Deterministic for the same
 * inputs and config.
 *
 * Observations outside the correlation window (measured from the most recent
 * observation's timestamp) are pruned before scoring.
 */
export function scoreCorroboration(
  observations: SensorObservation[],
  config: CorroborationConfig,
): CorroborationResult {
  const emptyResult: CorroborationResult = {
    corroborated: false,
    score: 0,
    contributingObservations: [],
    scoreBreakdown: { timeProximity: 0, directionAgreement: 0, magnitudeCorrelation: 0 },
  };

  if (!observations || observations.length === 0) {
    return emptyResult;
  }

  // Parse timestamps
  const withTs = observations.map((obs) => ({
    obs,
    ts: new Date(obs.observedAt).getTime(),
  }));

  // Find the most recent timestamp as the window anchor
  const maxTs = Math.max(...withTs.map((w) => w.ts));

  // Prune observations outside the window
  const inWindow = withTs.filter((w) => maxTs - w.ts <= config.windowMs);

  if (inWindow.length < config.minObservations) {
    return {
      ...emptyResult,
      contributingObservations: inWindow.map((w) => w.obs),
    };
  }

  // Extract arrays for scoring
  const timestamps = inWindow.map((w) => w.ts);
  const directions = inWindow.map((w) => w.obs.signalDirection);
  const magnitudes = inWindow.map((w) => w.obs.magnitude);

  // Compute factors
  const timeProximity = computeTimeProximity(timestamps, config.windowMs);
  const directionAgreement = computeDirectionAgreement(directions);
  const magnitudeCorrelation = computeMagnitudeCorrelation(magnitudes);

  // Weighted composite score
  const wt = config.weights?.timeProximity ?? DEFAULT_WEIGHT;
  const wd = config.weights?.directionAgreement ?? DEFAULT_WEIGHT;
  const wm = config.weights?.magnitudeCorrelation ?? DEFAULT_WEIGHT;
  const totalWeight = wt + wd + wm;

  const score =
    totalWeight > 0
      ? (wt * timeProximity + wd * directionAgreement + wm * magnitudeCorrelation) /
        totalWeight
      : 0;

  const corroborated = score >= config.threshold;

  return {
    corroborated,
    score,
    contributingObservations: inWindow.map((w) => w.obs),
    scoreBreakdown: { timeProximity, directionAgreement, magnitudeCorrelation },
  };
}
