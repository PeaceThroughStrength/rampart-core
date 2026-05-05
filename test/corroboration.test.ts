import { describe, expect, it } from 'vitest';
import {
  scoreCorroboration,
  type SensorObservation,
  type CorroborationConfig,
} from '../src/corroboration.js';

// ─── Helpers ─────────────────────────────────────────────────────────────────

const baseTs = new Date('2026-04-27T12:00:00.000Z').getTime();

function obs(
  sensorId: string,
  offsetMs: number,
  direction: SensorObservation['signalDirection'] = 'anomaly',
  magnitude = 0.9,
): SensorObservation {
  return {
    sensorId,
    observedAt: new Date(baseTs + offsetMs).toISOString(),
    signalDirection: direction,
    magnitude,
  };
}

const DEFAULT_CONFIG: CorroborationConfig = {
  windowMs: 1000,
  threshold: 0.6,
  minObservations: 2,
};

// ─── Tests ───────────────────────────────────────────────────────────────────

describe('scoreCorroboration', () => {
  it('single observation with minObservations=2 returns corroborated: false', () => {
    const result = scoreCorroboration(
      [obs('accel', 0)],
      { ...DEFAULT_CONFIG, minObservations: 2 },
    );
    expect(result.corroborated).toBe(false);
    expect(result.contributingObservations).toHaveLength(1);
  });

  it('three observations within 100ms, all anomaly, mag ~0.9 → corroborated: true', () => {
    const result = scoreCorroboration(
      [obs('door', 0), obs('accel', 50), obs('light', 100)],
      { ...DEFAULT_CONFIG, minObservations: 2, threshold: 0.6 },
    );
    expect(result.corroborated).toBe(true);
    expect(result.score).toBeGreaterThan(0.8);
    expect(result.scoreBreakdown.timeProximity).toBeGreaterThan(0.8);
    expect(result.scoreBreakdown.directionAgreement).toBe(1.0);
    expect(result.scoreBreakdown.magnitudeCorrelation).toBe(1.0);
  });

  it('three observations spanning full window with mixed directions/magnitudes → low score', () => {
    const result = scoreCorroboration(
      [
        obs('door', 0, 'rising', 0.85),
        obs('accel', 500, 'falling', 0.4),
        obs('light', 1000, 'step', 0.1),
      ],
      { ...DEFAULT_CONFIG, minObservations: 2, threshold: 0.6 },
    );
    expect(result.corroborated).toBe(false);
    expect(result.score).toBeLessThan(0.6);
    // Time proximity: 0.0 (span = full window)
    expect(result.scoreBreakdown.timeProximity).toBeCloseTo(0.0, 1);
    // Direction agreement: 1/3 (each direction unique, no anomaly)
    expect(result.scoreBreakdown.directionAgreement).toBeCloseTo(1 / 3, 1);
    // Magnitude: divergent
    expect(result.scoreBreakdown.magnitudeCorrelation).toBeLessThan(0.5);
  });

  it('two observations identical timestamp, same direction, same magnitude → highest score', () => {
    const t = new Date('2026-04-27T12:00:00.000Z').toISOString();
    const result = scoreCorroboration(
      [
        { sensorId: 'a', observedAt: t, signalDirection: 'rising', magnitude: 0.8 },
        { sensorId: 'b', observedAt: t, signalDirection: 'rising', magnitude: 0.8 },
      ],
      { ...DEFAULT_CONFIG, minObservations: 2, threshold: 0.0 },
    );
    expect(result.corroborated).toBe(true);
    expect(result.scoreBreakdown.timeProximity).toBe(1.0);
    expect(result.scoreBreakdown.directionAgreement).toBe(1.0);
    expect(result.scoreBreakdown.magnitudeCorrelation).toBe(1.0);
    expect(result.score).toBeCloseTo(1.0, 5);
  });

  it('score breakdown values are returned and weighted correctly', () => {
    const result = scoreCorroboration(
      [obs('a', 0, 'anomaly', 0.9), obs('b', 100, 'anomaly', 0.9)],
      { ...DEFAULT_CONFIG, minObservations: 2, threshold: 0.0 },
    );
    expect(result.scoreBreakdown).toHaveProperty('timeProximity');
    expect(result.scoreBreakdown).toHaveProperty('directionAgreement');
    expect(result.scoreBreakdown).toHaveProperty('magnitudeCorrelation');
    // With default weights (1/3 each), score = average of three factors
    const avg =
      (result.scoreBreakdown.timeProximity +
        result.scoreBreakdown.directionAgreement +
        result.scoreBreakdown.magnitudeCorrelation) /
      3;
    expect(result.score).toBeCloseTo(avg, 10);
  });

  it('custom weights produce different scores than defaults', () => {
    const observations = [
      obs('a', 0, 'rising', 0.9),
      obs('b', 800, 'falling', 0.1),
    ];

    const defaultResult = scoreCorroboration(observations, {
      ...DEFAULT_CONFIG,
      minObservations: 2,
      threshold: 0.0,
    });

    const timeHeavy = scoreCorroboration(observations, {
      ...DEFAULT_CONFIG,
      minObservations: 2,
      threshold: 0.0,
      weights: { timeProximity: 0.9, directionAgreement: 0.05, magnitudeCorrelation: 0.05 },
    });

    // timeProximity is low (span=800 out of 1000), so a time-heavy weight should lower score
    expect(timeHeavy.score).not.toBeCloseTo(defaultResult.score, 2);
  });

  it('empty observation array returns corroborated: false, score: 0', () => {
    const result = scoreCorroboration([], DEFAULT_CONFIG);
    expect(result.corroborated).toBe(false);
    expect(result.score).toBe(0);
    expect(result.contributingObservations).toHaveLength(0);
  });

  it('observations outside the window are excluded (window pruning)', () => {
    const result = scoreCorroboration(
      [
        obs('old', -5000), // 5 seconds before the latest → outside 1000ms window
        obs('a', 0),
        obs('b', 100),
      ],
      { ...DEFAULT_CONFIG, minObservations: 2, threshold: 0.0, windowMs: 1000 },
    );
    // Only 2 observations should contribute (the old one is pruned)
    expect(result.contributingObservations).toHaveLength(2);
    expect(result.contributingObservations.every((o) => o.sensorId !== 'old')).toBe(true);
  });

  it('threshold 0.0 with minObservations met always corroborates', () => {
    const result = scoreCorroboration(
      [obs('a', 0, 'rising', 0.1), obs('b', 900, 'falling', 0.9)],
      { ...DEFAULT_CONFIG, minObservations: 2, threshold: 0.0 },
    );
    expect(result.corroborated).toBe(true);
    expect(result.score).toBeGreaterThan(0);
  });

  it('threshold 1.0 requires perfect score on all factors', () => {
    // Slightly imperfect observations (different timestamps, 50ms apart)
    const result = scoreCorroboration(
      [obs('a', 0, 'anomaly', 0.9), obs('b', 50, 'anomaly', 0.9)],
      { ...DEFAULT_CONFIG, minObservations: 2, threshold: 1.0 },
    );
    // timeProximity = 1 - 50/1000 = 0.95 — not perfect
    expect(result.corroborated).toBe(false);
    expect(result.score).toBeLessThan(1.0);
  });

  it('score is deterministic — same inputs produce identical result', () => {
    const observations = [obs('a', 0), obs('b', 200, 'rising', 0.7), obs('c', 400, 'anomaly', 0.85)];
    const config = { ...DEFAULT_CONFIG, minObservations: 2, threshold: 0.5 };

    const r1 = scoreCorroboration(observations, config);
    const r2 = scoreCorroboration(observations, config);

    expect(r1.score).toBe(r2.score);
    expect(r1.corroborated).toBe(r2.corroborated);
    expect(r1.scoreBreakdown).toEqual(r2.scoreBreakdown);
  });
});
