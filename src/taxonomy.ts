/**
 * Rampart Core — Event Type Taxonomy Registry
 *
 * Substrate-level primitive for registering and validating application-defined
 * event type vocabularies. The substrate's eventType field is a free string;
 * this registry lets applications declare their vocabularies with optional
 * payload schemas, then validate incoming events against them.
 *
 * The registry is in-memory. Persistence is the application's choice.
 * The schema validator handles the patterns ITV vocabularies use: required
 * fields, type constraints, enum constraints, simple nested objects.
 */

// ─── Types ───────────────────────────────────────────────────────────────────

/** Definition of a single event type in a vocabulary. */
export interface EventTypeDefinition {
  /** The canonical event type string (e.g., "CLASS_V_TAMPER_DETECTED"). */
  eventType: string;
  /** Which application owns this event type (e.g., "itv", "vehicle"). */
  applicationId: string;
  /** Optional JSON-schema-like object for payload validation. */
  payloadSchema?: SchemaNode;
  /** Human-readable description. */
  description: string;
  /** Optional classification tag (e.g., "class_v", "class_viii", "custody"). */
  classification?: string;
}

/**
 * Minimal JSON-schema-like node for payload validation.
 * Supports: type, required, properties, enum, items, minimum, maximum.
 */
export interface SchemaNode {
  type?: 'string' | 'number' | 'boolean' | 'object' | 'array';
  required?: string[];
  properties?: Record<string, SchemaNode>;
  enum?: (string | number | boolean)[];
  items?: SchemaNode;
  minimum?: number;
  maximum?: number;
  /** Allow additional properties not listed in `properties`. Default: true. */
  additionalProperties?: boolean;
}

export interface TaxonomyRegistry {
  register(definition: EventTypeDefinition): void;
  lookup(eventType: string): EventTypeDefinition | null;
  list(filter?: { applicationId?: string; classification?: string }): EventTypeDefinition[];
  validatePayload(eventType: string, payload: unknown): { valid: boolean; errors?: string[] };
}

// ─── Schema validator ────────────────────────────────────────────────────────

function validateNode(
  value: unknown,
  schema: SchemaNode,
  path: string,
  errors: string[],
): void {
  if (value === undefined || value === null) {
    errors.push(`${path}: value is ${value === null ? 'null' : 'undefined'}`);
    return;
  }

  // Type check
  if (schema.type) {
    const actualType = Array.isArray(value) ? 'array' : typeof value;
    if (actualType !== schema.type) {
      errors.push(`${path}: expected type '${schema.type}', got '${actualType}'`);
      return;
    }
  }

  // Enum check
  if (schema.enum && !schema.enum.includes(value as any)) {
    errors.push(`${path}: value '${String(value)}' not in enum [${schema.enum.join(', ')}]`);
  }

  // Numeric range
  if (schema.type === 'number' && typeof value === 'number') {
    if (schema.minimum !== undefined && value < schema.minimum) {
      errors.push(`${path}: value ${value} is below minimum ${schema.minimum}`);
    }
    if (schema.maximum !== undefined && value > schema.maximum) {
      errors.push(`${path}: value ${value} is above maximum ${schema.maximum}`);
    }
  }

  // Object properties
  if (schema.type === 'object' && typeof value === 'object' && !Array.isArray(value)) {
    const obj = value as Record<string, unknown>;

    // Required fields
    if (schema.required) {
      for (const key of schema.required) {
        if (!(key in obj) || obj[key] === undefined) {
          errors.push(`${path}.${key}: required field missing`);
        }
      }
    }

    // Property validation
    if (schema.properties) {
      for (const [key, propSchema] of Object.entries(schema.properties)) {
        if (key in obj && obj[key] !== undefined) {
          validateNode(obj[key], propSchema, `${path}.${key}`, errors);
        }
      }
    }
  }

  // Array items
  if (schema.type === 'array' && Array.isArray(value) && schema.items) {
    for (let i = 0; i < value.length; i++) {
      validateNode(value[i], schema.items, `${path}[${i}]`, errors);
    }
  }
}

// ─── Registry implementation ─────────────────────────────────────────────────

class TaxonomyRegistryImpl implements TaxonomyRegistry {
  private definitions = new Map<string, EventTypeDefinition>();

  register(definition: EventTypeDefinition): void {
    this.definitions.set(definition.eventType, definition);
  }

  lookup(eventType: string): EventTypeDefinition | null {
    return this.definitions.get(eventType) ?? null;
  }

  list(filter?: { applicationId?: string; classification?: string }): EventTypeDefinition[] {
    let result = [...this.definitions.values()];
    if (filter?.applicationId) {
      result = result.filter((d) => d.applicationId === filter.applicationId);
    }
    if (filter?.classification) {
      result = result.filter((d) => d.classification === filter.classification);
    }
    return result;
  }

  validatePayload(
    eventType: string,
    payload: unknown,
  ): { valid: boolean; errors?: string[] } {
    const def = this.definitions.get(eventType);
    if (!def) {
      return { valid: false, errors: [`unknown event type: '${eventType}'`] };
    }
    if (!def.payloadSchema) {
      // No schema defined — any payload is valid
      return { valid: true };
    }
    const errors: string[] = [];
    validateNode(payload, def.payloadSchema, 'payload', errors);
    return errors.length === 0 ? { valid: true } : { valid: false, errors };
  }
}

// ─── Public API ──────────────────────────────────────────────────────────────

/** Create a new in-memory taxonomy registry. */
export function createTaxonomyRegistry(): TaxonomyRegistry {
  return new TaxonomyRegistryImpl();
}
