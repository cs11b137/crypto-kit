import {
  constants,
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  privateDecrypt,
  randomBytes,
  randomUUID,
  sign,
  verify
} from "node:crypto";
import type { KeyObject } from "node:crypto";
import type {
  EncryptedEnvelope,
  EncryptedPacket,
  HandshakeEstablishEncryptedPayload,
  HandshakeEstablishRequest,
  HandshakeEstablishResponse,
  HandshakePublicKeyResponse
} from "../types";
import { canonicalString, canonicalizeQuery } from "../canonical";
import { base64ToBytes, bytesToBase64, bytesToBase64Url } from "../utils/encoding";
import { sm4DecryptJsonBase64, sm4EncryptJsonBase64 } from "../sm4";
import { bodyHashBase64Node } from "./nodeHash";

export type ServerCryptoKitOptions = {
  rsaModulusLength?: number;
  sessionExpiresInSeconds?: number;
  replayWindowMs?: number;
  maxNonceEntries?: number;
};

export type ServerSession = {
  clientId: string;
  sessionToken: string;
  sessionKey16: Uint8Array;
  ivSeed16: Uint8Array;
  createdAt: number;
  lastSeen: number;
  nonceMap: Map<string, number>;
  clientPublicKeyJwk?: JsonWebKey;
  clientPublicKey?: KeyObject;
};

function now(): number {
  return Date.now();
}

function normalizeHeader(headers: Record<string, unknown> | undefined, name: string): string | undefined {
  if (!headers) return;
  const key = Object.keys(headers).find((k) => k.toLowerCase() === name.toLowerCase());
  if (!key) return;
  const v = (headers as any)[key];
  if (typeof v === "string") return v;
  return;
}

function sha256Base64Url(valueUtf8: string): string {
  return createHash("sha256").update(valueUtf8, "utf8").digest("base64url");
}

function randomToken(): string {
  return bytesToBase64Url(new Uint8Array(randomBytes(32)));
}

function isEncryptedPacket(value: unknown): value is EncryptedPacket {
  if (!value || typeof value !== "object") return false;
  const v = value as any;
  return v.alg === "SM4-CBC" && typeof v.iv === "string" && typeof v.ciphertext === "string";
}

export class ServerCryptoKit {
  private readonly privateKey: KeyObject;
  private readonly publicKey: KeyObject;
  private readonly publicKeyJwk: JsonWebKey;
  private readonly publicKeyPem: string;
  private readonly kid: string;

  private readonly sessionExpiresInSeconds: number;
  private readonly replayWindowMs: number;
  private readonly maxNonceEntries: number;
  private readonly sessionByToken = new Map<string, ServerSession>();

  constructor(options: ServerCryptoKitOptions = {}) {
    const rsaModulusLength = options.rsaModulusLength ?? 2048;
    const kp = generateKeyPairSync("rsa", {
      modulusLength: rsaModulusLength,
      publicKeyEncoding: { format: "pem", type: "spki" },
      privateKeyEncoding: { format: "pem", type: "pkcs8" }
    });

    this.privateKey = createPrivateKey(kp.privateKey);
    this.publicKeyPem = kp.publicKey;
    this.publicKey = createPublicKey(kp.publicKey);
    this.publicKeyJwk = this.publicKey.export({ format: "jwk" }) as JsonWebKey;
    this.kid = sha256Base64Url(String(this.publicKeyJwk.n ?? ""));

    this.sessionExpiresInSeconds = options.sessionExpiresInSeconds ?? 3600;
    this.replayWindowMs = options.replayWindowMs ?? 5 * 60_000;
    this.maxNonceEntries = options.maxNonceEntries ?? 5000;
  }

  getHandshakePublicKey(): HandshakePublicKeyResponse {
    return { alg: "RSA-OAEP-256", kid: this.kid, jwk: this.publicKeyJwk, pem: this.publicKeyPem };
  }

  establishFromRequest(
    req: HandshakeEstablishRequest,
    headers?: Record<string, unknown>
  ): HandshakeEstablishResponse {
    if (req.alg !== "RSA-OAEP-256") throw new Error(`Unsupported establish alg: ${req.alg}`);

    const tsHeader = normalizeHeader(headers, "x-ts");
    const nonceHeader = normalizeHeader(headers, "x-nonce");
    const signHeader = normalizeHeader(headers, "x-sign");
    const ts = tsHeader ? Number(tsHeader) : undefined;
    const nonce = nonceHeader ?? undefined;
    if (!ts || !nonce) throw new Error("Missing x-ts/x-nonce on establish");
    if (Math.abs(now() - ts) > this.replayWindowMs) throw new Error("Handshake timestamp out of window");

    const decrypted = privateDecrypt(
      { key: this.privateKey, oaepHash: "sha256", padding: constants.RSA_PKCS1_OAEP_PADDING },
      Buffer.from(req.payload, "base64")
    ).toString("utf8");
    const payload = JSON.parse(decrypted) as HandshakeEstablishEncryptedPayload;
    if (!payload.clientId || !payload.sessionKey || !payload.ivSeed) throw new Error("Invalid establish payload");
    if (payload.ts !== ts || payload.nonce !== nonce) throw new Error("Handshake meta mismatch");

    if (payload.clientPublicKeyJwk && signHeader) {
      const clientPublicKey = createPublicKey({ format: "jwk", key: payload.clientPublicKeyJwk });
      const canonical = canonicalString({
        method: "POST",
        pathname: "/handshake/establish",
        query: "",
        bodyHash: bodyHashBase64Node(req),
        ts,
        nonce
      });
      const ok = verify("sha256", Buffer.from(canonical, "utf8"), clientPublicKey, Buffer.from(signHeader, "base64"));
      if (!ok) throw new Error("Handshake signature verification failed");
    }

    const sessionToken = randomToken();
    const session: ServerSession = {
      clientId: payload.clientId,
      sessionToken,
      sessionKey16: base64ToBytes(payload.sessionKey),
      ivSeed16: base64ToBytes(payload.ivSeed),
      createdAt: now(),
      lastSeen: now(),
      nonceMap: new Map(),
      clientPublicKeyJwk: payload.clientPublicKeyJwk,
      clientPublicKey: payload.clientPublicKeyJwk
        ? createPublicKey({ format: "jwk", key: payload.clientPublicKeyJwk })
        : undefined
    };
    if (session.sessionKey16.length !== 16) throw new Error("Invalid sessionKey length");
    if (session.ivSeed16.length !== 16) throw new Error("Invalid ivSeed length");

    this.sessionByToken.set(sessionToken, session);
    return { sessionToken, expiresIn: this.sessionExpiresInSeconds };
  }

  decryptIncomingRequest(input: {
    method: string;
    url: string;
    headers?: Record<string, unknown>;
    body: unknown;
  }): { session: ServerSession; envelope: EncryptedEnvelope } {
    const sessionToken = normalizeHeader(input.headers, "x-session-token");
    const tsHeader = normalizeHeader(input.headers, "x-ts");
    const nonce = normalizeHeader(input.headers, "x-nonce");
    const signature = normalizeHeader(input.headers, "x-sign");
    if (!sessionToken || !tsHeader || !nonce) throw new Error("Missing crypto headers");

    const ts = Number(tsHeader);
    if (!ts || Math.abs(now() - ts) > this.replayWindowMs) throw new Error("Request timestamp out of window");

    const session = this.sessionByToken.get(sessionToken);
    if (!session) throw new Error("Invalid session token");

    this.consumeNonce(session, nonce, ts);

    if (!isEncryptedPacket(input.body)) throw new Error("Invalid encrypted request body");

    const parsedUrl = new URL(input.url, "http://localhost");
    const pathname = parsedUrl.pathname;
    const query = canonicalizeQuery(parsedUrl.searchParams);
    const canonical = canonicalString({
      method: input.method,
      pathname,
      query,
      bodyHash: bodyHashBase64Node(input.body),
      ts,
      nonce
    });

    if (session.clientPublicKey) {
      if (!signature) throw new Error("Missing x-sign");
      const ok = verify("sha256", Buffer.from(canonical, "utf8"), session.clientPublicKey, Buffer.from(signature, "base64"));
      if (!ok) throw new Error("Request signature verification failed");
    }

    const iv = base64ToBytes((input.body as EncryptedPacket).iv);
    const envelope = sm4DecryptJsonBase64<EncryptedEnvelope>(
      (input.body as EncryptedPacket).ciphertext,
      session.sessionKey16,
      iv
    );
    if (envelope.meta.ts !== ts || envelope.meta.nonce !== nonce) throw new Error("Envelope meta mismatch");

    session.lastSeen = now();
    return { session, envelope };
  }

  encryptOutgoingResponse(input: {
    method: string;
    url: string;
    sessionToken: string;
    body: unknown;
  }): { packet: EncryptedPacket; headers: Record<string, string> } {
    const session = this.sessionByToken.get(input.sessionToken);
    if (!session) throw new Error("Invalid session token");

    const ts = now();
    const nonce = randomUUID();
    const envelope: EncryptedEnvelope = { data: input.body, meta: { ts, nonce } };
    const iv = new Uint8Array(randomBytes(16));
    const ciphertext = sm4EncryptJsonBase64(envelope, session.sessionKey16, iv);
    const packet: EncryptedPacket = { alg: "SM4-CBC", iv: bytesToBase64(iv), ciphertext };

    const parsedUrl = new URL(input.url, "http://localhost");
    const pathname = parsedUrl.pathname;
    const query = canonicalizeQuery(parsedUrl.searchParams);
    const canonical = canonicalString({
      method: input.method,
      pathname,
      query,
      bodyHash: bodyHashBase64Node(packet),
      ts,
      nonce
    });
    const sig = sign("sha256", Buffer.from(canonical, "utf8"), this.privateKey).toString("base64");
    return {
      packet,
      headers: {
        "x-ts": String(ts),
        "x-nonce": nonce,
        "x-sign": sig
      }
    };
  }

  private consumeNonce(session: ServerSession, nonce: string, ts: number): void {
    for (const [n, t] of session.nonceMap) {
      if (ts - t > this.replayWindowMs) session.nonceMap.delete(n);
    }
    if (session.nonceMap.has(nonce)) throw new Error("Replay detected");
    session.nonceMap.set(nonce, ts);
    if (session.nonceMap.size > this.maxNonceEntries) {
      const oldest = Array.from(session.nonceMap.entries()).sort((a, b) => a[1] - b[1]).slice(0, 200);
      for (const [n] of oldest) session.nonceMap.delete(n);
    }
  }
}
