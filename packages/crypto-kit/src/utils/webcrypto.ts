import { bytesToBase64, utf8ToBytes } from "./encoding";

export function requireWebCrypto(): Crypto {
  const cryptoObj = globalThis.crypto;
  if (!cryptoObj?.subtle) {
    throw new Error(
      "WebCrypto(SubtleCrypto) is not available in this runtime; please use a modern browser or Node.js 18+."
    );
  }
  return cryptoObj;
}

export function randomBytes(length: number): Uint8Array {
  const cryptoObj = requireWebCrypto();
  const out = new Uint8Array(length);
  cryptoObj.getRandomValues(out);
  return out;
}

export function randomUUID(): string {
  const cryptoObj = requireWebCrypto();
  if (typeof cryptoObj.randomUUID === "function") return cryptoObj.randomUUID();
  const b = randomBytes(16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

export async function sha256Bytes(data: Uint8Array): Promise<Uint8Array> {
  const cryptoObj = requireWebCrypto();
  const digest = await cryptoObj.subtle.digest("SHA-256", data);
  return new Uint8Array(digest);
}

export async function sha256Base64Utf8(value: string): Promise<string> {
  const digest = await sha256Bytes(utf8ToBytes(value));
  return bytesToBase64(digest);
}

