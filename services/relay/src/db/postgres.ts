import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { Pool, type PoolClient } from "pg";

export function createPgPool(connectionString: string): Pool {
  const isSupabaseConnection =
    connectionString.includes("supabase.co") ||
    connectionString.includes("pooler.supabase.com");

  return new Pool({
    connectionString,
    max: 20,
    ssl: isSupabaseConnection
      ? {
          rejectUnauthorized: false
        }
      : undefined
  });
}

// Any fixed number works; it only has to be the same for every relay instance.
const SCHEMA_LOCK_KEY = 7_419_520_003;
const SCHEMA_HASH_KEY = "init_sql_sha256";
const UNDEFINED_TABLE = "42P01";

export function readInitSql(): string {
  const __dirname = dirname(fileURLToPath(import.meta.url));
  return readFileSync(join(__dirname, "../../sql/init.sql"), "utf8");
}

export function initSqlHash(sql: string): string {
  return createHash("sha256").update(sql, "utf8").digest("hex");
}

/**
 * Several cold starts can run this at once. They take turns behind one
 * advisory lock so two copies of the schema script never race each other.
 * The lock is transaction scoped, so it is released by COMMIT or ROLLBACK
 * even behind a transaction-mode connection pooler, where a session lock
 * could be taken on one server connection and never released.
 *
 * The script's ALTER TABLE statements lock tables even when there is nothing
 * to change, so it only runs when its SHA-256 differs from the one stored by
 * the last run. Returns whether the script ran.
 */
export async function ensureDatabaseSchema(
  pool: Pool,
  sql: string = readInitSql()
): Promise<boolean> {
  const hash = initSqlHash(sql);
  // Cheap check without the lock: most cold starts end here.
  if ((await storedSchemaHash(pool)) === hash) {
    return false;
  }

  const client = await pool.connect();
  let failed = false;
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [
      SCHEMA_LOCK_KEY
    ]);
    // Another instance may have run the same script while this one waited.
    if ((await storedSchemaHashInTransaction(client)) === hash) {
      await client.query("COMMIT");
      return false;
    }
    await client.query(sql);
    await client.query(
      `INSERT INTO schema_meta (key, value, updated_at)
       VALUES ($1, $2, NOW())
       ON CONFLICT (key) DO UPDATE
       SET value = EXCLUDED.value, updated_at = EXCLUDED.updated_at`,
      [SCHEMA_HASH_KEY, hash]
    );
    await client.query("COMMIT");
    return true;
  } catch (error) {
    failed = true;
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  } finally {
    // A connection that failed mid-script is dropped instead of reused.
    client.release(failed);
  }
}

async function storedSchemaHash(pool: Pool): Promise<string | null> {
  try {
    const result = await pool.query<{ value: string }>(
      "SELECT value FROM schema_meta WHERE key = $1",
      [SCHEMA_HASH_KEY]
    );
    return result.rows[0]?.value ?? null;
  } catch (error) {
    // A database made before schema_meta existed.
    if ((error as { code?: string }).code === UNDEFINED_TABLE) {
      return null;
    }
    throw error;
  }
}

// Inside a transaction a failed query would abort it, so look the table up
// first instead of catching the error.
async function storedSchemaHashInTransaction(
  client: PoolClient
): Promise<string | null> {
  const table = await client.query<{ present: boolean }>(
    "SELECT to_regclass('schema_meta') IS NOT NULL AS present"
  );
  if (!table.rows[0]?.present) {
    return null;
  }
  const result = await client.query<{ value: string }>(
    "SELECT value FROM schema_meta WHERE key = $1",
    [SCHEMA_HASH_KEY]
  );
  return result.rows[0]?.value ?? null;
}
