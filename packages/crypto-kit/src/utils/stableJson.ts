type JsonValue = null | boolean | number | string | JsonValue[] | { [k: string]: JsonValue };

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && Object.getPrototypeOf(value) === Object.prototype;
}

export function stableStringify(value: unknown): string {
  return JSON.stringify(stabilize(value));
}

function stabilize(value: unknown): JsonValue {
  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "number" ||
    typeof value === "string"
  ) {
    return value;
  }
  if (Array.isArray(value)) return value.map(stabilize) as JsonValue;
  if (isPlainObject(value)) {
    const keys = Object.keys(value).sort();
    const out: Record<string, JsonValue> = {};
    for (const k of keys) out[k] = stabilize(value[k]);
    return out as JsonValue;
  }
  throw new Error("stableStringify only supports JSON-compatible values");
}

