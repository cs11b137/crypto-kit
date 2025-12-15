export type Base64 = string;

export type HandshakePublicKeyResponse = {
  alg: "RSA-OAEP-256";
  kid: string;
  jwk: JsonWebKey;
  pem?: string;
};

export type HandshakeEstablishEncryptedPayload = {
  clientId: string;
  sessionKey: Base64; // 16 bytes
  ivSeed: Base64; // 16 bytes
  ts: number; // ms
  nonce: string; // uuid
  clientPublicKeyJwk?: JsonWebKey;
};

export type HandshakeEstablishRequest = {
  alg: "RSA-OAEP-256";
  payload: Base64; // RSA-OAEP encrypted JSON payload (base64)
};

export type HandshakeEstablishResponse = {
  sessionToken: string;
  expiresIn: number; // seconds
};

export type EncryptedPacket = {
  alg: "SM4-CBC";
  iv: Base64; // 16 bytes
  ciphertext: Base64;
  kid?: string;
};

export type EncryptedEnvelope<T = unknown> = {
  data: T;
  meta: {
    ts: number;
    nonce: string;
  };
};

export type CryptoHeaders = {
  "x-session-token": string;
  "x-ts": string;
  "x-nonce": string;
  "x-sign"?: string;
};

