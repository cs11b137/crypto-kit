import { createHash } from "node:crypto";
import { stableStringify } from "../utils/stableJson";

export function sha256Base64Node(valueUtf8: string): string {
  return createHash("sha256").update(valueUtf8, "utf8").digest("base64");
}

export function bodyHashBase64Node(body: unknown): string {
  return sha256Base64Node(stableStringify(body));
}

