import { base64ToBytes, bytesToBase64 } from "./utils/encoding";
import { requireWebCrypto } from "./utils/webcrypto";

export const RSA_OAEP_SHA256: RsaHashedImportParams & RsaOaepParams = {
  name: "RSA-OAEP",
  hash: "SHA-256"
};

export const RSA_SIGN_RS256: RsaHashedImportParams = {
  name: "RSASSA-PKCS1-v1_5",
  hash: "SHA-256"
};

export async function importRsaOaepPublicKey(jwk: JsonWebKey): Promise<CryptoKey> {
  const cryptoObj = requireWebCrypto();
  return cryptoObj.subtle.importKey("jwk", jwk, RSA_OAEP_SHA256, false, ["encrypt"]);
}

export async function rsaOaepEncryptBase64(publicKey: CryptoKey, plaintextUtf8: string): Promise<string> {
  const cryptoObj = requireWebCrypto();
  const bytes = new TextEncoder().encode(plaintextUtf8);
  const encrypted = await cryptoObj.subtle.encrypt({ name: "RSA-OAEP" }, publicKey, bytes);
  return bytesToBase64(new Uint8Array(encrypted));
}

export async function importRsaSignPrivateKey(jwk: JsonWebKey): Promise<CryptoKey> {
  const cryptoObj = requireWebCrypto();
  return cryptoObj.subtle.importKey("jwk", jwk, RSA_SIGN_RS256, false, ["sign"]);
}

export async function importRsaVerifyPublicKey(jwk: JsonWebKey): Promise<CryptoKey> {
  const cryptoObj = requireWebCrypto();
  return cryptoObj.subtle.importKey("jwk", jwk, RSA_SIGN_RS256, false, ["verify"]);
}

export async function rsaSignBase64(privateKey: CryptoKey, messageUtf8: string): Promise<string> {
  const cryptoObj = requireWebCrypto();
  const bytes = new TextEncoder().encode(messageUtf8);
  const sig = await cryptoObj.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, privateKey, bytes);
  return bytesToBase64(new Uint8Array(sig));
}

export async function rsaVerifyBase64(
  publicKey: CryptoKey,
  messageUtf8: string,
  signatureBase64: string
): Promise<boolean> {
  const cryptoObj = requireWebCrypto();
  const bytes = new TextEncoder().encode(messageUtf8);
  const sig = base64ToBytes(signatureBase64);
  return cryptoObj.subtle.verify({ name: "RSASSA-PKCS1-v1_5" }, publicKey, sig, bytes);
}

