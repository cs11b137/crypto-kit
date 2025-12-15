import { describe, expect, it } from "vitest";
import { stableStringify } from "../src/utils/stableJson";

describe("stableStringify", () => {
  it("sorts object keys deterministically", () => {
    const s = stableStringify({ b: 1, a: { d: 2, c: 3 } });
    expect(s).toBe('{"a":{"c":3,"d":2},"b":1}');
  });
});

