import { describe, expect, it } from 'vitest';
import {
  createTaxonomyRegistry,
  type EventTypeDefinition,
} from '../src/taxonomy.js';

// ─── Registry mechanics ──────────────────────────────────────────────────────

describe('TaxonomyRegistry: mechanics', () => {
  it('register + lookup round trip', () => {
    const reg = createTaxonomyRegistry();
    const def: EventTypeDefinition = {
      eventType: 'TEST_EVENT',
      applicationId: 'test',
      description: 'A test event',
    };
    reg.register(def);
    expect(reg.lookup('TEST_EVENT')).toEqual(def);
  });

  it('lookup returns null for unknown event type', () => {
    const reg = createTaxonomyRegistry();
    expect(reg.lookup('UNKNOWN')).toBeNull();
  });

  it('list returns all registered definitions', () => {
    const reg = createTaxonomyRegistry();
    reg.register({ eventType: 'A', applicationId: 'x', description: 'a' });
    reg.register({ eventType: 'B', applicationId: 'x', description: 'b' });
    reg.register({ eventType: 'C', applicationId: 'y', description: 'c' });
    expect(reg.list()).toHaveLength(3);
  });

  it('list filters by applicationId', () => {
    const reg = createTaxonomyRegistry();
    reg.register({ eventType: 'A', applicationId: 'itv', description: 'a', classification: 'class_v' });
    reg.register({ eventType: 'B', applicationId: 'itv', description: 'b', classification: 'class_viii' });
    reg.register({ eventType: 'C', applicationId: 'vehicle', description: 'c' });
    expect(reg.list({ applicationId: 'itv' })).toHaveLength(2);
    expect(reg.list({ applicationId: 'vehicle' })).toHaveLength(1);
  });

  it('list filters by classification', () => {
    const reg = createTaxonomyRegistry();
    reg.register({ eventType: 'A', applicationId: 'itv', description: 'a', classification: 'class_v' });
    reg.register({ eventType: 'B', applicationId: 'itv', description: 'b', classification: 'class_v' });
    reg.register({ eventType: 'C', applicationId: 'itv', description: 'c', classification: 'class_viii' });
    expect(reg.list({ classification: 'class_v' })).toHaveLength(2);
    expect(reg.list({ classification: 'class_viii' })).toHaveLength(1);
  });

  it('list filters by both applicationId and classification', () => {
    const reg = createTaxonomyRegistry();
    reg.register({ eventType: 'A', applicationId: 'itv', description: 'a', classification: 'custody' });
    reg.register({ eventType: 'B', applicationId: 'vehicle', description: 'b', classification: 'custody' });
    expect(reg.list({ applicationId: 'itv', classification: 'custody' })).toHaveLength(1);
  });
});

// ─── Payload validation ──────────────────────────────────────────────────────

describe('TaxonomyRegistry: payload validation', () => {
  it('unknown event type → invalid with error', () => {
    const reg = createTaxonomyRegistry();
    const result = reg.validatePayload('UNKNOWN', {});
    expect(result.valid).toBe(false);
    expect(result.errors?.[0]).toContain('unknown event type');
  });

  it('no schema → any payload is valid', () => {
    const reg = createTaxonomyRegistry();
    reg.register({ eventType: 'ANY', applicationId: 'test', description: 'no schema' });
    expect(reg.validatePayload('ANY', { foo: 'bar' }).valid).toBe(true);
    expect(reg.validatePayload('ANY', null).valid).toBe(true);
  });

  it('required field missing → invalid', () => {
    const reg = createTaxonomyRegistry();
    reg.register({
      eventType: 'TEMP',
      applicationId: 'test',
      description: 'temp',
      payloadSchema: {
        type: 'object',
        required: ['measured_temp_c', 'threshold_temp_c'],
        properties: {
          measured_temp_c: { type: 'number' },
          threshold_temp_c: { type: 'number' },
        },
      },
    });
    const result = reg.validatePayload('TEMP', { threshold_temp_c: 8 });
    expect(result.valid).toBe(false);
    expect(result.errors).toEqual(expect.arrayContaining([expect.stringContaining('measured_temp_c')]));
  });

  it('wrong type → invalid', () => {
    const reg = createTaxonomyRegistry();
    reg.register({
      eventType: 'T',
      applicationId: 'test',
      description: 't',
      payloadSchema: {
        type: 'object',
        properties: { severity: { type: 'string', enum: ['low', 'medium', 'high'] } },
      },
    });
    const result = reg.validatePayload('T', { severity: 42 });
    expect(result.valid).toBe(false);
    expect(result.errors?.[0]).toContain("expected type 'string'");
  });

  it('enum violation → invalid', () => {
    const reg = createTaxonomyRegistry();
    reg.register({
      eventType: 'E',
      applicationId: 'test',
      description: 'e',
      payloadSchema: {
        type: 'object',
        properties: { level: { type: 'string', enum: ['low', 'high'] } },
      },
    });
    const result = reg.validatePayload('E', { level: 'extreme' });
    expect(result.valid).toBe(false);
    expect(result.errors?.[0]).toContain('not in enum');
  });

  it('valid payload passes schema', () => {
    const reg = createTaxonomyRegistry();
    reg.register({
      eventType: 'OK',
      applicationId: 'test',
      description: 'ok',
      payloadSchema: {
        type: 'object',
        required: ['temp', 'unit'],
        properties: { temp: { type: 'number', minimum: -50, maximum: 100 }, unit: { type: 'string' } },
      },
    });
    expect(reg.validatePayload('OK', { temp: 22.5, unit: 'celsius' }).valid).toBe(true);
  });

  it('numeric range violation → invalid', () => {
    const reg = createTaxonomyRegistry();
    reg.register({
      eventType: 'R',
      applicationId: 'test',
      description: 'r',
      payloadSchema: { type: 'object', properties: { score: { type: 'number', minimum: 0, maximum: 1 } } },
    });
    expect(reg.validatePayload('R', { score: 1.5 }).valid).toBe(false);
    expect(reg.validatePayload('R', { score: -0.1 }).valid).toBe(false);
    expect(reg.validatePayload('R', { score: 0.5 }).valid).toBe(true);
  });

  it('additional properties allowed by default', () => {
    const reg = createTaxonomyRegistry();
    reg.register({
      eventType: 'X',
      applicationId: 'test',
      description: 'x',
      payloadSchema: { type: 'object', required: ['a'], properties: { a: { type: 'string' } } },
    });
    // Extra field 'b' should not cause failure
    expect(reg.validatePayload('X', { a: 'val', b: 'extra' }).valid).toBe(true);
  });
});
