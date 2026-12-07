import { describe, expect, it } from "vitest";

import { loadEnv } from "../src/config/env.js";

const base = {
  DATABASE_URL: "postgres://user@localhost:5432/sibyl_test",
  JWT_SECRET: "test-only-secret-0123456789abcdef0123"
};

describe("loadEnv", () => {
  it("refuses to start as a Vercel preview, whatever else is set", () => {
    expect(() => loadEnv({ ...base, VERCEL: "1", VERCEL_ENV: "preview" })).toThrow(
      /does not run as a Vercel preview/
    );
  });

  it("starts in production on Vercel, trusting the proxy", () => {
    const env = loadEnv({ ...base, VERCEL: "1", VERCEL_ENV: "production" });
    expect(env.DATABASE_URL).toBe(base.DATABASE_URL);
    expect(env.TRUST_PROXY).toBe(true);
  });

  it("starts outside Vercel without trusting a proxy", () => {
    const env = loadEnv({ ...base });
    expect(env.TRUST_PROXY).toBe(false);
  });
});
