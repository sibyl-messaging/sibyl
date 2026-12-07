import { randomBytes } from "node:crypto";

import type { FastifyInstance } from "fastify";
import { Pool } from "pg";
import nacl from "tweetnacl";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { buildRelayApp } from "../src/app.js";
import type { Env } from "../src/config/env.js";
import { RATE_LIMITS } from "../src/services/rateLimiter.js";

// The whole HTTP app against a real database: rate limits, the maintenance
// route and log lines. Needs TEST_DATABASE_URL; uses a throwaway schema.
const databaseUrl = process.env.TEST_DATABASE_URL;
const schema = `sibyl_routes_${randomBytes(6).toString("hex")}`;
const CRON_SECRET = "cron-secret-for-route-tests-0123456789";
const HELPER_ORIGIN = "https://helper.example";
const TOO_MANY = { error: "Too many requests. Try again soon." };

// 20 seconds into a minute, so a one-minute window has 40 seconds left. Near
// the real time, so nothing treats these counters as old.
const NOW_MS = Math.floor(Date.now() / 600_000) * 600_000 + 20_000;

let pool: Pool;
const apps: FastifyInstance[] = [];
const logLines: string[] = [];

function testEnv(overrides: Partial<Env> = {}): Env {
  return {
    HOST: "127.0.0.1",
    PORT: 0,
    DATABASE_URL: databaseUrl ?? "",
    HELPER_WEB_ORIGIN: HELPER_ORIGIN,
    JWT_SECRET: "route-test-jwt-secret-0123456789-0123456789",
    ACCESS_TOKEN_TTL_MIN: 15,
    REFRESH_TOKEN_TTL_DAYS: 30,
    CRON_SECRET,
    TRUST_PROXY: false,
    ...overrides
  };
}

async function makeApp(overrides: Partial<Env> = {}): Promise<FastifyInstance> {
  const app = await buildRelayApp({
    env: testEnv(overrides),
    pgPool: pool,
    ownsPool: false,
    now: () => NOW_MS,
    logStream: { write: (line: string) => void logLines.push(line) } as NodeJS.WritableStream
  });
  apps.push(app);
  return app;
}

function helperToken(index: number): string {
  return `${"T".repeat(40)}${String(index).padStart(4, "0")}`;
}

describe.skipIf(!databaseUrl)("relay HTTP routes", () => {
  let app: FastifyInstance;

  beforeAll(async () => {
    pool = new Pool({
      connectionString: databaseUrl,
      max: 10,
      options: `-c search_path=${schema}`
    });
    await pool.query(`CREATE SCHEMA ${schema}`);
    app = await makeApp();
    // Keep the after-response sweep out of these tests' counters.
    await pool.query("UPDATE relay_maintenance SET last_run_at = 'infinity'");
  });

  afterAll(async () => {
    for (const each of apps) await each.close();
    if (!pool) return;
    await pool.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await pool.end();
  });

  it("answers 429 with Retry-After once one address passes the sign-in limit", async () => {
    const challenge = (remoteAddress: string) =>
      app.inject({
        method: "POST",
        url: "/v1/auth/challenge",
        payload: {},
        remoteAddress,
        headers: { origin: HELPER_ORIGIN }
      });
    for (let index = 0; index < RATE_LIMITS.authChallenge.limit; index += 1) {
      expect((await challenge("198.51.100.20")).statusCode).toBe(400);
    }
    const refused = await challenge("198.51.100.20");
    expect(refused.statusCode).toBe(429);
    expect(refused.json()).toEqual(TOO_MANY);
    expect(refused.headers["retry-after"]).toBe("40");
    // The browser page can read the header.
    expect(refused.headers["access-control-expose-headers"]).toBe("retry-after");
    expect((await challenge("198.51.100.21")).statusCode).toBe(400);
  });

  it("limits each borrowed phone by its token, whatever address it comes from", async () => {
    const statusCall = (token: string, index: number) =>
      app.inject({
        method: "POST",
        url: "/v2/stamp-helpers/status",
        payload: { registrationToken: token },
        remoteAddress: `10.1.${index >> 8}.${index & 255}`
      });
    const token = helperToken(1);
    for (let index = 0; index < RATE_LIMITS.helperToken.limit; index += 1) {
      expect((await statusCall(token, index)).statusCode).toBe(404);
    }
    const refused = await statusCall(token, 999);
    expect(refused.statusCode).toBe(429);
    expect(Number(refused.headers["retry-after"])).toBe(40);
    expect((await statusCall(helperToken(2), 1000)).statusCode).toBe(404);

    const buckets = await pool.query<{ bucket: string }>(
      "SELECT DISTINCT bucket FROM rate_limit_windows ORDER BY bucket"
    );
    expect(buckets.rows.map((row) => row.bucket)).toEqual(
      expect.arrayContaining(["helper_address", "helper_token"])
    );
  });

  it("limits helper link requests per signed-in person", async () => {
    const signing = nacl.sign.keyPair();
    const deviceId = `dev_${randomBytes(8).toString("hex")}`;
    const username = `route_${randomBytes(4).toString("hex")}`;
    const register = await app.inject({
      method: "POST",
      url: "/v1/users/register",
      payload: {
        username,
        deviceId,
        signingPublicKey: Buffer.from(signing.publicKey).toString("base64"),
        x25519PublicKey: randomBytes(32).toString("base64")
      }
    });
    expect(register.statusCode).toBe(200);
    const challenge = (
      await app.inject({
        method: "POST",
        url: "/v1/auth/challenge",
        payload: { username, deviceId }
      })
    ).json<{ challengeId: string; nonce: string }>();
    const verified = await app.inject({
      method: "POST",
      url: "/v1/auth/verify",
      payload: {
        challengeId: challenge.challengeId,
        signature: Buffer.from(
          nacl.sign.detached(Buffer.from(challenge.nonce, "base64"), signing.secretKey)
        ).toString("base64")
      }
    });
    const { accessToken } = verified.json<{ accessToken: string }>();

    const attach = (index: number) =>
      app.inject({
        method: "POST",
        url: "/v2/stamp-helpers/attach",
        payload: {},
        remoteAddress: `10.2.${index >> 8}.${index & 255}`,
        headers: { authorization: `Bearer ${accessToken}` }
      });
    for (let index = 0; index < RATE_LIMITS.helperAttach.limit; index += 1) {
      expect((await attach(index)).statusCode).toBe(400);
    }
    const refused = await attach(999);
    expect(refused.statusCode).toBe(429);
    expect(refused.json()).toEqual(TOO_MANY);
    // 10-minute window, 20 seconds in.
    expect(refused.headers["retry-after"]).toBe("580");
  });

  it("lists stamp books only for a signed-in member of the conversation", async () => {
    const signUp = async () => {
      const signing = nacl.sign.keyPair();
      const deviceId = `dev_${randomBytes(8).toString("hex")}`;
      const username = `books_${randomBytes(4).toString("hex")}`;
      await app.inject({
        method: "POST",
        url: "/v1/users/register",
        payload: {
          username,
          deviceId,
          signingPublicKey: Buffer.from(signing.publicKey).toString("base64"),
          x25519PublicKey: randomBytes(32).toString("base64")
        }
      });
      const challenge = (
        await app.inject({ method: "POST", url: "/v1/auth/challenge", payload: { username, deviceId } })
      ).json<{ challengeId: string; nonce: string }>();
      const verified = await app.inject({
        method: "POST",
        url: "/v1/auth/verify",
        payload: {
          challengeId: challenge.challengeId,
          signature: Buffer.from(
            nacl.sign.detached(Buffer.from(challenge.nonce, "base64"), signing.secretKey)
          ).toString("base64")
        }
      });
      return { username, token: verified.json<{ accessToken: string }>().accessToken };
    };
    const alice = await signUp();
    const bob = await signUp();
    const mallory = await signUp();
    const created = await app.inject({
      method: "POST",
      url: "/v1/conversations",
      payload: { recipientUsername: bob.username },
      headers: { authorization: `Bearer ${alice.token}` }
    });
    const { conversationId } = created.json<{ conversationId: string }>();
    await app.inject({
      method: "POST",
      url: `/v1/conversations/${conversationId}/accept`,
      payload: {},
      headers: { authorization: `Bearer ${bob.token}` }
    });
    const books = (token?: string) =>
      app.inject({
        method: "GET",
        url: `/v2/stamp-books?conversationId=${conversationId}`,
        headers: token ? { authorization: `Bearer ${token}` } : {}
      });
    expect((await books()).statusCode).toBe(401);
    expect((await books(mallory.token)).statusCode).toBe(403);
    const listed = await books(bob.token);
    expect(listed.statusCode).toBe(200);
    expect(listed.json()).toEqual({ books: [] });
  });

  it("reads the client address from X-Forwarded-For only when told to", async () => {
    const proxied = await makeApp({ TRUST_PROXY: true });
    const challenge = (forwardedFor: string) =>
      proxied.inject({
        method: "POST",
        url: "/v1/auth/challenge",
        payload: {},
        remoteAddress: "10.9.9.9",
        headers: { "x-forwarded-for": forwardedFor }
      });
    for (let index = 0; index < RATE_LIMITS.authChallenge.limit; index += 1) {
      expect((await challenge("203.0.113.50")).statusCode).toBe(400);
    }
    expect((await challenge("203.0.113.50")).statusCode).toBe(429);
    expect((await challenge("203.0.113.51")).statusCode).toBe(400);

    // Without trust, a forged header changes nothing: the socket address
    // (here the same for all) is what counts.
    const direct = (forwardedFor: string) =>
      app.inject({
        method: "POST",
        url: "/v1/auth/verify",
        payload: {},
        remoteAddress: "10.9.9.10",
        headers: { "x-forwarded-for": forwardedFor }
      });
    for (let index = 0; index < RATE_LIMITS.authVerify.limit; index += 1) {
      expect((await direct(`203.0.113.${index}`)).statusCode).toBe(400);
    }
    expect((await direct("203.0.113.200")).statusCode).toBe(429);
  });

  it("runs the sweep from /internal/maintenance only with the cron secret", async () => {
    const call = (authorization?: string) =>
      app.inject({
        method: "GET",
        url: "/internal/maintenance",
        headers: authorization ? { authorization } : {}
      });
    expect((await call()).statusCode).toBe(401);
    expect((await call("Bearer wrong-secret")).statusCode).toBe(401);
    expect((await call(CRON_SECRET)).statusCode).toBe(401);
    const ran = await call(`Bearer ${CRON_SECRET}`);
    expect(ran.statusCode).toBe(200);
    expect(ran.json()).toEqual({
      ok: true,
      purged: {
        expiredStamps: expect.any(Number),
        wipedPairs: expect.any(Number),
        messages: expect.any(Number),
        helperRegistrations: expect.any(Number),
        helperClaims: expect.any(Number),
        stamps: expect.any(Number),
        authChallenges: expect.any(Number),
        refreshTokens: expect.any(Number),
        deliveryAudit: expect.any(Number),
        rateLimitWindows: expect.any(Number)
      }
    });
    await pool.query("UPDATE relay_maintenance SET last_run_at = 'infinity'");

    const withoutSecret = await makeApp({ CRON_SECRET: undefined });
    const hidden = await withoutSecret.inject({
      method: "GET",
      url: "/internal/maintenance",
      headers: { authorization: `Bearer ${CRON_SECRET}` }
    });
    expect(hidden.statusCode).toBe(404);
  });

  it("logs no client address, port, host or query string", async () => {
    logLines.length = 0;
    const lookup = await app.inject({
      method: "GET",
      url: "/v1/users/lookup?username=secret_person_42",
      remoteAddress: "198.51.100.77",
      headers: { host: "relay.private.example" }
    });
    expect(lookup.statusCode).toBe(401);
    const missing = await app.inject({
      method: "GET",
      url: "/no/such/route?username=secret_person_42",
      remoteAddress: "198.51.100.77"
    });
    expect(missing.statusCode).toBe(404);
    expect(missing.json()).toEqual({ error: "Not found" });

    const text = logLines.join("");
    expect(logLines.length).toBeGreaterThan(0);
    for (const secret of [
      "secret_person_42",
      "198.51.100.77",
      "relay.private.example",
      "remoteAddress",
      "remotePort",
      "hostname",
      "\"host\""
    ]) {
      expect(text).not.toContain(secret);
    }
    const entries = logLines.map((line) => JSON.parse(line) as Record<string, unknown>);
    expect(entries).toContainEqual(
      expect.objectContaining({
        msg: "incoming request",
        req: { id: expect.any(String), method: "GET", path: "/v1/users/lookup" }
      })
    );
    expect(entries).toContainEqual(
      expect.objectContaining({ msg: "request completed", res: { statusCode: 401 } })
    );
  });
});
