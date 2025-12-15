import { describe, expect, it } from "vitest";
import { randomBytes } from "../src/utils/webcrypto";
import { sm4DecryptJsonBase64, sm4EncryptJsonBase64 } from "../src/sm4";

describe("sm4", () => {
  it("encrypt/decrypt roundtrip (cbc)", () => {
    const key = randomBytes(16);
    const iv = randomBytes(16);
    const plaintext = { hello: "world", n: 1 };
    const ct = sm4EncryptJsonBase64(plaintext, key, iv);
    const back = sm4DecryptJsonBase64<typeof plaintext>(ct, key, iv);
    expect(back).toEqual(plaintext);
  });
});

