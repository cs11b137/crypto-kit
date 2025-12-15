import { base64ToBytes, bytesToHex } from "./utils/encoding";
import * as smCrypto from "sm-crypto";

type SmCryptoSm4 = {
  encrypt: (
    plaintext: string,
    key: string,
    opts: { mode: "cbc"; iv: string; cipherType: "base64" }
  ) => string;
  decrypt: (ciphertext: string, key: string, opts: { mode: "cbc"; iv: string; cipherType: "base64" }) => string;
};

function getSm4(): SmCryptoSm4 {
  const mod = smCrypto as any;
  const sm4 = mod?.sm4 ?? mod?.default?.sm4;
  if (!sm4) throw new Error("sm-crypto sm4 is unavailable");
  return sm4 as SmCryptoSm4;
}

export function sm4EncryptBase64(plaintextUtf8: string, key16: Uint8Array, iv16: Uint8Array): string {
  if (key16.length !== 16) throw new Error("SM4 key must be 16 bytes");
  if (iv16.length !== 16) throw new Error("SM4 iv must be 16 bytes");
  const sm4 = getSm4();
  return sm4.encrypt(plaintextUtf8, bytesToHex(key16), { mode: "cbc", iv: bytesToHex(iv16), cipherType: "base64" });
}

export function sm4DecryptBase64(ciphertextBase64: string, key16: Uint8Array, iv16: Uint8Array): string {
  if (key16.length !== 16) throw new Error("SM4 key must be 16 bytes");
  if (iv16.length !== 16) throw new Error("SM4 iv must be 16 bytes");
  const sm4 = getSm4();
  return sm4.decrypt(ciphertextBase64, bytesToHex(key16), { mode: "cbc", iv: bytesToHex(iv16), cipherType: "base64" });
}

export function sm4EncryptJsonBase64(value: unknown, key16: Uint8Array, iv16: Uint8Array): string {
  return sm4EncryptBase64(JSON.stringify(value), key16, iv16);
}

export function sm4DecryptJsonBase64<T>(ciphertextBase64: string, key16: Uint8Array, iv16: Uint8Array): T {
  const text = sm4DecryptBase64(ciphertextBase64, key16, iv16);
  return JSON.parse(text) as T;
}

export function sm4KeyFromBase64(keyB64: string): Uint8Array {
  const b = base64ToBytes(keyB64);
  if (b.length !== 16) throw new Error("Expected 16-byte SM4 key in base64");
  return b;
}

export function sm4IvFromBase64(ivB64: string): Uint8Array {
  const b = base64ToBytes(ivB64);
  if (b.length !== 16) throw new Error("Expected 16-byte SM4 iv in base64");
  return b;
}
