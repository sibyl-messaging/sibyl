import type { FastifyBaseLogger } from "fastify";
import type { Pool } from "pg";

import { RATE_LIMIT_MAX_WINDOW_SECONDS } from "./rateLimiter.js";
import { wipePairKeys } from "./stampRepository.js";

/** How long the relay keeps things. Interval strings go straight into SQL. */
export const RETENTION = {
  /** A message nobody acknowledged. */
  unacknowledgedMessage: "7 days",
  /** A helper registration or link request after it expired. */
  expiredHelper: "1 hour",
  /**
   * A finished stamp book and everything under it: every stamp used
   * ("consumed"), or stopped or out of time during setup.
   */
  finishedStamp: "30 days",
  /** Legacy envelope delivery records. */
  deliveryAudit: "7 days",
  /** The shortest time between two sweeps. */
  sweepInterval: "10 minutes"
} as const;

// Each instance asks the database at most this often whether a sweep is due.
const GATE_CHECK_INTERVAL_MS = 60_000;

export interface PurgeCounts {
  /** Stamps whose setup window passed before they were ready. */
  expiredStamps: number;
  /** Pairs whose leftover key exchange was deleted. */
  wipedPairs: number;
  messages: number;
  helperRegistrations: number;
  helperClaims: number;
  /** Finished stamps deleted with their parts, helpers and messages. */
  stamps: number;
  authChallenges: number;
  refreshTokens: number;
  deliveryAudit: number;
  rateLimitWindows: number;
}

export interface MaintenanceServiceOptions {
  now?: () => number;
}

export class MaintenanceService {
  private readonly now: () => number;
  private nextGateCheckMs = 0;

  constructor(
    private readonly pool: Pool,
    options: MaintenanceServiceOptions = {}
  ) {
    this.now = options.now ?? Date.now;
  }

  /**
   * Called after every response. Never waits and never throws: a sweep that
   * fails is logged and tried again later.
   */
  kick(log: FastifyBaseLogger): void {
    const nowMs = this.now();
    if (nowMs < this.nextGateCheckMs) {
      return;
    }
    this.nextGateCheckMs = nowMs + GATE_CHECK_INTERVAL_MS;
    const task = this.runIfDue().then(
      (counts) => {
        if (counts) log.info({ purged: counts }, "maintenance.sweep");
      },
      (error: unknown) => {
        log.warn({ err: error }, "maintenance.sweep_failed");
      }
    );
    keepAliveUntilDone(task);
  }

  /** Runs the sweep if no instance ran one in the last 10 minutes. */
  async runIfDue(): Promise<PurgeCounts | null> {
    return (await this.claimRun()) ? this.purgeExpired() : null;
  }

  /** Runs the sweep now, for the daily cron. */
  async runNow(): Promise<PurgeCounts> {
    await this.pool.query(
      `INSERT INTO relay_maintenance (id, last_run_at)
       VALUES (1, NOW())
       ON CONFLICT (id) DO UPDATE SET last_run_at = EXCLUDED.last_run_at`
    );
    return this.purgeExpired();
  }

  /**
   * Only one caller wins while the last run is recent: the row lock makes
   * every other UPDATE wait, then see the new last_run_at and match nothing.
   */
  async claimRun(): Promise<boolean> {
    const claimed = await this.pool.query(
      `UPDATE relay_maintenance
       SET last_run_at = NOW()
       WHERE id = 1
         AND last_run_at < NOW() - INTERVAL '${RETENTION.sweepInterval}'
       RETURNING id`
    );
    return Boolean(claimed.rowCount);
  }

  async purgeExpired(): Promise<PurgeCounts> {
    // Nothing else moves a stamp to "expired". Only setups expire: a ready
    // stamp book lasts until every stamp in it is used, however old it is.
    const expiredStamps = await this.count(
      `UPDATE stamp_bundles
       SET state = 'expired', finished_at = NOW()
       WHERE state IN ('proposed', 'pairing')
         AND expires_at <= NOW()`
    );

    // Confirming and stopping delete key exchanges as they happen. This
    // catches rows from before that, and stamps that expired during setup
    // once no helper of them can still be polling (a helper registration
    // never outlives its stamp's setup window by an hour).
    const wipedPairs = await wipePairKeys(
      this.pool,
      `pair.id IN (
         SELECT stale.id
         FROM stamp_helper_pairs stale
         JOIN stamp_bundles bundle ON bundle.id = stale.bundle_id
         WHERE (
             stale.state = 'confirmed' OR
             bundle.state = 'failed' OR
             (bundle.state = 'expired' AND
              bundle.expires_at < NOW() - INTERVAL '${RETENTION.expiredHelper}')
           )
           AND (
             stale.hpke_encapsulation IS NOT NULL OR
             EXISTS (
               SELECT 1
               FROM stamp_helper_sides side
               LEFT JOIN stamp_helper_registrations registration
                 ON registration.id = side.helper_registration_id
               WHERE side.pair_id = stale.id
                 AND (
                   side.hpke_public_key IS NOT NULL OR
                   registration.hpke_public_key IS NOT NULL OR
                   registration.check_commitment IS NOT NULL OR
                   registration.check_nonce IS NOT NULL
                 )
             )
           )
       )`,
      []
    );

    // Acknowledged messages are deleted on acknowledgement; rows from before
    // that still carry acknowledged_at.
    const messages = await this.count(
      `DELETE FROM stamp_messages
       WHERE accepted_at < NOW() - INTERVAL '${RETENTION.unacknowledgedMessage}'
          OR acknowledged_at IS NOT NULL`
    );

    // A link request never outlives its registration, so this also takes
    // every request of the registrations deleted below.
    const helperClaims = await this.count(
      `DELETE FROM stamp_helper_attachment_claims
       WHERE expires_at < NOW() - INTERVAL '${RETENTION.expiredHelper}'`
    );
    const helperRegistrations = await this.inTransaction(async (query) => {
      // NOW() is the same for both statements in one transaction. The side
      // keeps joined_at, so it never takes another helper.
      await query(
        `UPDATE stamp_helper_sides
         SET helper_registration_id = NULL
         WHERE helper_registration_id IN (
           SELECT id
           FROM stamp_helper_registrations
           WHERE expires_at < NOW() - INTERVAL '${RETENTION.expiredHelper}'
         )`
      );
      return query(
        `DELETE FROM stamp_helper_registrations
         WHERE expires_at < NOW() - INTERVAL '${RETENTION.expiredHelper}'`
      );
    });

    const stamps = await this.inTransaction(async (query) => {
      // Messages point at their bundle without ON DELETE CASCADE. Parts,
      // sides, link requests and book stamps cascade from the bundle. A
      // ready book is never finished: it becomes "consumed" only when its
      // last stamp is used.
      const finished = `
        SELECT id
        FROM stamp_bundles
        WHERE state IN ('consumed', 'failed', 'expired')
          AND COALESCE(finished_at, consumed_at, expires_at)
            < NOW() - INTERVAL '${RETENTION.finishedStamp}'`;
      await query(`DELETE FROM stamp_messages WHERE bundle_id IN (${finished})`);
      return query(`DELETE FROM stamp_bundles WHERE id IN (${finished})`);
    });

    const authChallenges = await this.count(
      "DELETE FROM auth_challenges WHERE expires_at < NOW()"
    );
    const refreshTokens = await this.count(
      "DELETE FROM refresh_tokens WHERE expires_at < NOW()"
    );
    const deliveryAudit = await this.count(
      `DELETE FROM delivery_audit
       WHERE queued_at < NOW() - INTERVAL '${RETENTION.deliveryAudit}'`
    );
    const rateLimitWindows = await this.count(
      `DELETE FROM rate_limit_windows
       WHERE window_start < NOW() - make_interval(secs => $1)`,
      [RATE_LIMIT_MAX_WINDOW_SECONDS]
    );

    return {
      expiredStamps,
      wipedPairs,
      messages,
      helperRegistrations,
      helperClaims,
      stamps,
      authChallenges,
      refreshTokens,
      deliveryAudit,
      rateLimitWindows
    };
  }

  private async count(sql: string, values: unknown[] = []): Promise<number> {
    const result = await this.pool.query(sql, values);
    return result.rowCount ?? 0;
  }

  private async inTransaction(
    work: (query: (sql: string) => Promise<number>) => Promise<number>
  ): Promise<number> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      const count = await work(async (sql) => {
        const result = await client.query(sql);
        return result.rowCount ?? 0;
      });
      await client.query("COMMIT");
      return count;
    } catch (error) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw error;
    } finally {
      client.release();
    }
  }
}

type WaitUntil = (task: Promise<unknown>) => void;

/**
 * On Vercel a function can be frozen once its response is sent. Its request
 * context offers waitUntil, which keeps it running until the task ends (the
 * same hook @vercel/functions uses). Elsewhere the task simply runs on.
 */
function keepAliveUntilDone(task: Promise<unknown>): void {
  const context = (
    globalThis as unknown as Record<
      symbol,
      { get?: () => { waitUntil?: WaitUntil } | undefined } | undefined
    >
  )[Symbol.for("@vercel/request-context")];
  context?.get?.()?.waitUntil?.(task);
}
