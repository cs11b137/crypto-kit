import type { AxiosInstance, AxiosRequestConfig, AxiosResponse } from "axios";
import type { EncryptedEnvelope, EncryptedPacket } from "./types";
import { canonicalString, canonicalizeQuery, bodyHashBase64 } from "./canonical";
import { randomUUID } from "./utils/webcrypto";
import { CryptoKitClient } from "./client";

export type AxiosCryptoOptions = {
  shouldEncryptRequest?: (config: AxiosRequestConfig) => boolean;
  shouldDecryptResponse?: (response: AxiosResponse) => boolean;
  verifyServerResponseSignature?: boolean;
};

function isEncryptedPacket(value: unknown): value is EncryptedPacket {
  if (!value || typeof value !== "object") return false;
  const v = value as any;
  return v.alg === "SM4-CBC" && typeof v.iv === "string" && typeof v.ciphertext === "string";
}

export function attachCryptoInterceptors(
  axios: AxiosInstance,
  client: CryptoKitClient,
  options: AxiosCryptoOptions = {}
): () => void {
  const shouldEncryptRequest =
    options.shouldEncryptRequest ??
    ((config) => {
      const url = String(config.url ?? "");
      const method = String(config.method ?? "get").toLowerCase();
      if (method === "get" || method === "head") return false;
      return !url.startsWith("/handshake/") && !url.includes("/handshake/");
    });

  const shouldDecryptResponse = options.shouldDecryptResponse ?? (() => true);
  const verifyServerResponseSignature = options.verifyServerResponseSignature ?? true;

  const reqId = axios.interceptors.request.use(async (config) => {
    if (!shouldEncryptRequest(config)) return config;

    const session = await client.ensureHandshake();
    const ts = Date.now();
    const nonce = randomUUID();

    const url = new URL(String(config.url ?? ""), String(config.baseURL ?? client.getServerBaseURL()));
    const pathname = url.pathname;
    const query = canonicalizeQuery(url.searchParams);

    const envelope: EncryptedEnvelope = { data: config.data ?? null, meta: { ts, nonce } };
    const packet: EncryptedPacket = client.encryptEnvelopeToPacket(envelope);

    config.data = packet;
    config.headers = {
      ...(config.headers ?? {}),
      "content-type": "application/json",
      "x-session-token": session.sessionToken,
      "x-ts": String(ts),
      "x-nonce": nonce
    };

    const canonical = canonicalString({
      method: String(config.method ?? "GET"),
      pathname,
      query,
      bodyHash: await bodyHashBase64(packet),
      ts,
      nonce
    });

    const sign = await client.signCanonical(canonical);
    if (sign) (config.headers as any)["x-sign"] = sign;

    (config as any).__crypto_kit__ = { pathname, query };
    return config;
  });

  const resId = axios.interceptors.response.use(async (response) => {
    if (!shouldDecryptResponse(response)) return response;
    if (!isEncryptedPacket(response.data)) return response;

    const packet = response.data as EncryptedPacket;
    const envelope = client.decryptPacketToEnvelope<any>(packet);
    response.data = envelope.data;

    if (verifyServerResponseSignature) {
      const ts = Number(response.headers?.["x-ts"]);
      const nonce = String(response.headers?.["x-nonce"] ?? "");
      const signature = String(response.headers?.["x-sign"] ?? "");
      if (ts && nonce && signature) {
        const { pathname, query } = (response.config as any).__crypto_kit__ ?? { pathname: "", query: "" };
        const canonical = canonicalString({
          method: String(response.config.method ?? "GET"),
          pathname,
          query,
          bodyHash: await bodyHashBase64(packet),
          ts,
          nonce
        });
        await client.verifyServerSignatureOrThrow(canonical, signature);
      }
    }
    return response;
  });

  return () => {
    axios.interceptors.request.eject(reqId);
    axios.interceptors.response.eject(resId);
  };
}
