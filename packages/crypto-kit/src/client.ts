import type {
  EncryptedEnvelope,
  EncryptedPacket,
  HandshakeEstablishEncryptedPayload,
  HandshakeEstablishRequest,
  HandshakeEstablishResponse,
  HandshakePublicKeyResponse
} from "./types";
import { canonicalString, canonicalizeQuery, bodyHashBase64 } from "./canonical";
import { rsaOaepEncryptBase64, importRsaOaepPublicKey, importRsaSignPrivateKey, rsaSignBase64, importRsaVerifyPublicKey, rsaVerifyBase64 } from "./rsaWebCrypto";
import { base64ToBytes, bytesToBase64 } from "./utils/encoding";
import { randomBytes, randomUUID } from "./utils/webcrypto";
import { sm4DecryptJsonBase64, sm4EncryptJsonBase64 } from "./sm4";

export type ClientKeyPair = {
  publicKeyJwk: JsonWebKey;
  privateKeyJwk: JsonWebKey;
};

export type CryptoKitClientOptions = {
  serverBaseURL: string;
  publicKeyPath?: string; // default: /handshake/public-key
  establishPath?: string; // default: /handshake/establish
  clientId?: string;
  clientKeyPair?: ClientKeyPair;
  handshakeTimeoutMs?: number;
};

export type SessionInfo = {
  clientId: string;
  sessionToken: string;
  expiresAt: number;
};

type HandshakeCache = {
  publicKey: HandshakePublicKeyResponse;
  encryptKey: CryptoKey;
  verifyKey?: CryptoKey;
};

type SessionCache = {
  clientId: string;
  sessionToken: string;
  sessionKey16: Uint8Array;
  ivSeed16: Uint8Array;
  expiresAt: number;
};

export class CryptoKitClient {
  private readonly serverBaseURL: string;
  private readonly publicKeyPath: string;
  private readonly establishPath: string;
  private readonly handshakeTimeoutMs: number;
  private readonly clientId: string;
  private readonly clientKeyPair?: ClientKeyPair;

  private handshake?: HandshakeCache;
  private session?: SessionCache;
  private signKey?: CryptoKey;

  constructor(options: CryptoKitClientOptions) {
    this.serverBaseURL = options.serverBaseURL.replace(/\/+$/, "");
    this.publicKeyPath = options.publicKeyPath ?? "/handshake/public-key";
    this.establishPath = options.establishPath ?? "/handshake/establish";
    this.handshakeTimeoutMs = options.handshakeTimeoutMs ?? 10_000;
    this.clientId = options.clientId ?? randomUUID();
    this.clientKeyPair = options.clientKeyPair;
  }

  getServerBaseURL(): string {
    return this.serverBaseURL;
  }

  getClientId(): string {
    return this.clientId;
  }

  getSessionInfo(): SessionInfo | undefined {
    if (!this.session) return;
    return { clientId: this.session.clientId, sessionToken: this.session.sessionToken, expiresAt: this.session.expiresAt };
  }

  encryptEnvelopeToPacket(envelope: EncryptedEnvelope, iv16?: Uint8Array): EncryptedPacket {
    if (!this.session) throw new Error("No session established");
    const iv = iv16 ?? randomBytes(16);
    const ciphertext = sm4EncryptJsonBase64(envelope, this.session.sessionKey16, iv);
    return { alg: "SM4-CBC", iv: bytesToBase64(iv), ciphertext };
  }

  decryptPacketToEnvelope<T = unknown>(packet: EncryptedPacket): EncryptedEnvelope<T> {
    if (!this.session) throw new Error("No session established");
    const iv = base64ToBytes(packet.iv);
    return sm4DecryptJsonBase64<EncryptedEnvelope<T>>(packet.ciphertext, this.session.sessionKey16, iv);
  }

  async signCanonical(canonical: string): Promise<string | undefined> {
    return this.trySign(canonical);
  }

  async ensureHandshake(): Promise<SessionInfo> {
    if (this.session && Date.now() < this.session.expiresAt - 5_000) return this.getSessionInfo()!;
    await this.fetchServerPublicKey();
    await this.establishSession();
    return this.getSessionInfo()!;
  }

  async encryptBusinessBody(body: unknown, meta?: { ts?: number; nonce?: string }): Promise<{
    headers: { "x-session-token": string; "x-ts": string; "x-nonce": string; "x-sign"?: string };
    packet: EncryptedPacket;
  }> {
    return this.encryptBusinessRequest({ method: "POST", url: "/", body, meta });
  }

  async encryptBusinessRequest(input: {
    method: string;
    url: string;
    body: unknown;
    meta?: { ts?: number; nonce?: string };
  }): Promise<{
    headers: { "x-session-token": string; "x-ts": string; "x-nonce": string; "x-sign"?: string };
    packet: EncryptedPacket;
  }> {
    const session = await this.ensureHandshake();
    const ts = input.meta?.ts ?? Date.now();
    const nonce = input.meta?.nonce ?? randomUUID();

    const parsed = new URL(input.url, this.serverBaseURL);
    const packet = this.encryptEnvelopeToPacket({ data: input.body, meta: { ts, nonce } });
    const canonical = canonicalString({
      method: input.method,
      pathname: parsed.pathname,
      query: canonicalizeQuery(parsed.searchParams),
      bodyHash: await bodyHashBase64(packet),
      ts,
      nonce
    });
    const sign = await this.trySign(canonical);

    return {
      headers: {
        "x-session-token": session.sessionToken,
        "x-ts": String(ts),
        "x-nonce": nonce,
        ...(sign ? { "x-sign": sign } : {})
      },
      packet
    };
  }

  decryptBusinessPacket<T = unknown>(packet: EncryptedPacket): EncryptedEnvelope<T> {
    return this.decryptPacketToEnvelope<T>(packet);
  }

  async verifyServerSignatureOrThrow(
    canonical: string,
    signatureBase64: string
  ): Promise<void> {
    const handshake = this.handshake ?? (await this.fetchServerPublicKey());
    if (!handshake.verifyKey) throw new Error("Server verify key is unavailable");
    const ok = await rsaVerifyBase64(handshake.verifyKey, canonical, signatureBase64);
    if (!ok) throw new Error("Server signature verification failed");
  }

  private async fetchServerPublicKey(): Promise<HandshakeCache> {
    if (this.handshake) return this.handshake;
    if (typeof fetch !== "function") throw new Error("Global fetch is required for handshake");

    const controller = new AbortController();
    const t = setTimeout(() => controller.abort(), this.handshakeTimeoutMs);
    try {
      const res = await fetch(`${this.serverBaseURL}${this.publicKeyPath}`, { method: "GET", signal: controller.signal });
      if (!res.ok) throw new Error(`Handshake public key failed: ${res.status}`);
      const data = (await res.json()) as HandshakePublicKeyResponse;
      if (data.alg !== "RSA-OAEP-256") throw new Error(`Unsupported handshake alg: ${data.alg}`);

      const encryptKey = await importRsaOaepPublicKey(data.jwk);
      const verifyKey = await importRsaVerifyPublicKey(data.jwk).catch(() => undefined);
      this.handshake = { publicKey: data, encryptKey, verifyKey };
      return this.handshake;
    } finally {
      clearTimeout(t);
    }
  }

  private async establishSession(): Promise<void> {
    const handshake = await this.fetchServerPublicKey();
    const sessionKey16 = randomBytes(16);
    const ivSeed16 = randomBytes(16);
    const ts = Date.now();
    const nonce = randomUUID();

    const payload: HandshakeEstablishEncryptedPayload = {
      clientId: this.clientId,
      sessionKey: bytesToBase64(sessionKey16),
      ivSeed: bytesToBase64(ivSeed16),
      ts,
      nonce,
      clientPublicKeyJwk: this.clientKeyPair?.publicKeyJwk
    };

    const encryptedPayload = await rsaOaepEncryptBase64(handshake.encryptKey, JSON.stringify(payload));
    const req: HandshakeEstablishRequest = { alg: "RSA-OAEP-256", payload: encryptedPayload };

    const canonical = canonicalString({
      method: "POST",
      pathname: this.establishPath,
      query: "",
      bodyHash: await bodyHashBase64(req),
      ts,
      nonce
    });
    const sign = await this.trySign(canonical);

    if (typeof fetch !== "function") throw new Error("Global fetch is required for handshake");
    const res = await fetch(`${this.serverBaseURL}${this.establishPath}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-ts": String(ts),
        "x-nonce": nonce,
        ...(sign ? { "x-sign": sign } : {})
      },
      body: JSON.stringify(req)
    });
    if (!res.ok) throw new Error(`Handshake establish failed: ${res.status}`);
    const data = (await res.json()) as HandshakeEstablishResponse;
    this.session = {
      clientId: this.clientId,
      sessionToken: data.sessionToken,
      sessionKey16,
      ivSeed16,
      expiresAt: Date.now() + data.expiresIn * 1000
    };
  }

  private async trySign(message: string): Promise<string | undefined> {
    if (!this.clientKeyPair) return;
    if (!this.signKey) this.signKey = await importRsaSignPrivateKey(this.clientKeyPair.privateKeyJwk);
    return rsaSignBase64(this.signKey, message);
  }
}
