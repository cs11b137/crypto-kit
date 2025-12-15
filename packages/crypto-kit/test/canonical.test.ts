import { describe, expect, it } from "vitest";
import { canonicalizeQuery, canonicalString } from "../src/canonical";

describe("canonical", () => {
  it("canonicalizeQuery sorts by key then value", () => {
    const sp = new URLSearchParams([
      ["b", "2"],
      ["a", "9"],
      ["a", "1"]
    ]);
    expect(canonicalizeQuery(sp)).toBe("a=1&a=9&b=2");
  });

  it("canonicalString uses newline separators", () => {
    expect(
      canonicalString({
        method: "post",
        pathname: "/api/echo",
        query: "a=1",
        bodyHash: "hash",
        ts: 1,
        nonce: "n"
      })
    ).toBe("POST\n/api/echo\na=1\nhash\n1\nn");
  });
});

