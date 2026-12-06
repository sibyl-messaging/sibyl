import { createHmac, hkdfSync } from "node:crypto";

import type { Pool } from "pg";

export interface RateLimitRule {
  /** Name stored with each counter; one per rule. */
  bucket: string;
  /** Requests allowed in one window. */
  limit: number;
  windowSeconds: number;
}

/**
 * Every limit the relay applies, in one place. They are set well above
 * honest use: a borrowed phone polls its status every 1.5 s (40 a minute),
 * up to 20 borrowed phones can sit on one home network (a 10-part stamp, two
 * people), many homes can share one carrier address, and CI runs the whole
 * end-to-end flow from 127.0.0.1 with phones that poll every 150 ms.
 */
export const RATE_LIMITS = {
  /** New accounts per client address. A whole workshop on one Wi-Fi fits. */
  accountRegister: { bucket: "account_register", limit: 60, windowSeconds: 600 },
  /** Sign-in challenges per client address. An app signs in every 15 min. */
  authChallenge: { bucket: "auth_challenge", limit: 60, windowSeconds: 60 },
  /** Sign-in answers per client address. */
  authVerify: { bucket: "auth_verify", limit: 60, windowSeconds: 60 },
  /** Borrowed phones per client address. Each registers once per QR. */
  helperRegister: { bucket: "helper_register", limit: 120, windowSeconds: 600 },
  /**
   * Calls per borrowed phone (status, approve, encapsulation, reveal,
   * confirm, abort). 7 times the 1.5 s poll, so retries never trip it.
   */
  helperToken: { bucket: "helper_token", limit: 300, windowSeconds: 60 },
  /** The same calls per client address: 75 phones polling every 1.5 s. */
  helperAddress: { bucket: "helper_address", limit: 3000, windowSeconds: 60 },
  /** Helper link requests per signed-in person. 10 per stamp, plus retries. */
  helperAttach: { bucket: "helper_attach", limit: 120, windowSeconds: 600 }
} as const satisfies Record<string, RateLimitRule>;

/** The sweep deletes counters older than this. */
export const RATE_LIMIT_MAX_WINDOW_SECONDS = Math.max(
  ...Object.values(RATE_LIMITS).map((rule) => rule.windowSeconds)
);

export interface RateLimitCheck {
  rule: RateLimitRule;
  /** A client address, token or user id. Stored only as an HMAC. */
  subject: string;
}

export type RateLimitResult =
  | { allowed: true }
  | { allowed: false; retryAfterSeconds: number };

const SUBJECT_KEY_LABEL = "sibyl/rate-limit/v1";

export interface RateLimiterOptions {
  now?: () => number;
}

/**
 * Fixed-window counters in Postgres, so every relay instance shares them.
 * One statement per request counts all of its checks at once.
 */
export class RateLimiter {
  private readonly subjectKey: Buffer;
  private readonly now: () => number;

  constructor(
    private readonly pool: Pool,
    secret: string,
    options: RateLimiterOptions = {}
  ) {
    // A key of its own, so a counter row reveals nothing about the JWT key
    // and the same address gives unrelated subjects in other deployments.
    this.subjectKey = Buffer.from(
      hkdfSync("sha256", secret, Buffer.alloc(0), SUBJECT_KEY_LABEL, 32)
    );
    this.now = options.now ?? Date.now;
  }

  /** The stored form of a subject. The bucket is mixed in, so one client
   * address gives unrelated subjects in different buckets. */
  subjectHash(bucket: string, subject: string): Buffer {
    return createHmac("sha256", this.subjectKey)
      .update(bucket, "utf8")
      .update("\0", "utf8")
      .update(subject, "utf8")
      .digest();
  }

  async hit(checks: readonly RateLimitCheck[]): Promise<RateLimitResult> {
    if (checks.length === 0) {
      return { allowed: true };
    }
    const nowMs = this.now();
    const byKey = new Map<
      string,
      { rule: RateLimitRule; subject: string; windowStartMs: number }
    >();
    for (const check of checks) {
      const windowMs = check.rule.windowSeconds * 1000;
      const subject = this.subjectHash(check.rule.bucket, check.subject).toString("hex");
      // The same counter twice in one statement is an error in Postgres.
      byKey.set(`${check.rule.bucket}:${subject}`, {
        rule: check.rule,
        subject,
        windowStartMs: Math.floor(nowMs / windowMs) * windowMs
      });
    }
    // One order for every request, so two requests never lock each other's
    // counters in opposite orders.
    const rows = [...byKey.entries()]
      .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
      .map(([, row]) => row);

    const result = await this.pool.query<{
      bucket: string;
      subject: string;
      hits: number;
    }>(
      `INSERT INTO rate_limit_windows (bucket, subject, window_start, hits)
       SELECT hit.bucket, decode(hit.subject, 'hex'), hit.window_start, 1
       FROM unnest($1::TEXT[], $2::TEXT[], $3::TIMESTAMPTZ[])
         AS hit(bucket, subject, window_start)
       ON CONFLICT (bucket, subject, window_start)
       DO UPDATE SET hits = rate_limit_windows.hits + 1
       RETURNING bucket, encode(subject, 'hex') AS subject, hits`,
      [
        rows.map((row) => row.rule.bucket),
        rows.map((row) => row.subject),
        rows.map((row) => new Date(row.windowStartMs).toISOString())
      ]
    );

    let retryAfterSeconds = 0;
    for (const counted of result.rows) {
      const row = byKey.get(`${counted.bucket}:${counted.subject}`);
      if (!row || counted.hits <= row.rule.limit) {
        continue;
      }
      const windowEndMs = row.windowStartMs + row.rule.windowSeconds * 1000;
      retryAfterSeconds = Math.max(
        retryAfterSeconds,
        Math.max(1, Math.ceil((windowEndMs - nowMs) / 1000))
      );
    }
    return retryAfterSeconds > 0
      ? { allowed: false, retryAfterSeconds }
      : { allowed: true };
  }
}
