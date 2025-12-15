import { stableStringify } from "./utils/stableJson";
import { sha256Base64Utf8 } from "./utils/webcrypto";

export type CanonicalInput = {
  method: string;
  pathname: string;
  query: string;
  bodyHash: string;
  ts: number;
  nonce: string;
};

export function canonicalizeQuery(searchParams: URLSearchParams): string {
  const entries = Array.from(searchParams.entries());
  entries.sort(([aK, aV], [bK, bV]) => (aK === bK ? aV.localeCompare(bV) : aK.localeCompare(bK)));
  return entries.map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(v)}`).join("&");
}

export function canonicalString(input: CanonicalInput): string {
  return [
    input.method.toUpperCase(),
    input.pathname,
    input.query,
    input.bodyHash,
    String(input.ts),
    input.nonce
  ].join("\n");
}

export async function bodyHashBase64(body: unknown): Promise<string> {
  return sha256Base64Utf8(stableStringify(body));
}

