import Fastify from "fastify";
import cors from "@fastify/cors";
import type { FastifyReply, FastifyRequest } from "fastify";
import { ServerCryptoKit } from "@wuwenjun/crypto-kit/node";
import type { HandshakeEstablishRequest } from "@wuwenjun/crypto-kit";

declare module "fastify" {
  interface FastifyRequest {
    cryptoKit?: {
      sessionToken: string;
      clientId: string;
      data: unknown;
    };
  }
}

const app = Fastify({ logger: true });
await app.register(cors, { origin: true });

const kit = new ServerCryptoKit();

app.get("/handshake/public-key", async () => {
  return kit.getHandshakePublicKey();
});

app.post(
  "/handshake/establish",
  async (req: FastifyRequest<{ Body: HandshakeEstablishRequest }>, reply: FastifyReply) => {
    try {
      return kit.establishFromRequest(req.body, req.headers as any);
    } catch (err: any) {
      reply.code(400);
      return { error: "handshake_failed", message: err?.message ?? String(err) };
    }
  }
);

app.addHook("preHandler", async (req, reply) => {
  if (!req.url.startsWith("/api/")) return;
  try {
    const out = kit.decryptIncomingRequest({
      method: req.method,
      url: req.url,
      headers: req.headers as any,
      body: (req.body as any) ?? null
    });
    req.cryptoKit = {
      sessionToken: (req.headers["x-session-token"] as string) ?? "",
      clientId: out.session.clientId,
      data: out.envelope.data
    };
  } catch (err: any) {
    reply.code(401);
    return reply.send({ error: "unauthorized", message: err?.message ?? String(err) });
  }
});

app.addHook("preSerialization", async (req, reply, payload) => {
  if (!req.url.startsWith("/api/")) return payload;
  if (!req.cryptoKit) return payload;

  const encrypted = kit.encryptOutgoingResponse({
    method: req.method,
    url: req.url,
    sessionToken: req.cryptoKit.sessionToken,
    body: payload
  });
  for (const [k, v] of Object.entries(encrypted.headers)) reply.header(k, v);
  reply.header("content-type", "application/json");
  return encrypted.packet;
});

app.post("/api/ping", async (req) => {
  return { ok: true, clientId: req.cryptoKit?.clientId ?? null, now: Date.now() };
});

app.post("/api/echo", async (req) => {
  return { ok: true, echo: req.cryptoKit?.data ?? null };
});

await app.listen({ port: 3000, host: "0.0.0.0" });
