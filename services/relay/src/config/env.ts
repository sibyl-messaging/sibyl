import { z } from "zod";

// An env value set to an empty string counts as not set.
const optionalString = z.preprocess(
  (value) => (value === "" ? undefined : value),
  z.string().min(1).optional()
);

// "true"/"1" and "false"/"0". z.coerce.boolean would read "false" as true.
const optionalBoolean = z.preprocess(
  (value) => (value === "" ? undefined : value),
  z
    .enum(["true", "false", "1", "0"])
    .optional()
    .transform((value) =>
      value === undefined ? undefined : value === "true" || value === "1"
    )
);

const envSchema = z
  .object({
    HOST: z.string().default("0.0.0.0"),
    PORT: z.coerce.number().int().positive().default(8080),
    DATABASE_URL: z.string().min(1),
    REDIS_URL: z.string().min(1).optional(),
    HELPER_WEB_ORIGIN: z.string().min(1).optional(),
    JWT_SECRET: z.string().min(32),
    ACCESS_TOKEN_TTL_MIN: z.coerce.number().int().positive().default(15),
    REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().positive().default(30),
    // Bearer secret for GET /internal/maintenance. Unset turns the route off.
    CRON_SECRET: optionalString,
    // Read the client address from X-Forwarded-For. Only safe behind a proxy
    // that sets it, so it is on by default only on Vercel.
    TRUST_PROXY: optionalBoolean,
    VERCEL: optionalString
  })
  .transform(({ VERCEL, TRUST_PROXY, ...env }) => ({
    ...env,
    TRUST_PROXY: TRUST_PROXY ?? VERCEL !== undefined
  }));

export type Env = z.infer<typeof envSchema>;

export function loadEnv(source: NodeJS.ProcessEnv = process.env): Env {
  // The Neon integration gives Vercel previews the production database
  // settings. Code from a branch that is not merged must never run against
  // live data, so the relay refuses to start as a preview. vercel.json also
  // stops branches from building relay previews at all.
  if (source.VERCEL_ENV === "preview") {
    throw new Error(
      "The relay does not run as a Vercel preview, because previews would use the production database."
    );
  }
  return envSchema.parse(source);
}
