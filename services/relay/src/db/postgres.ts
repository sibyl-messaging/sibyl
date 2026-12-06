import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import { Pool } from "pg";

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

/**
 * Several cold starts can run this at once. They take turns behind one
 * advisory lock so two copies of the schema script never race each other.
 * The lock is transaction scoped, so it is released by COMMIT or ROLLBACK
 * even behind a transaction-mode connection pooler, where a session lock
 * could be taken on one server connection and never released.
 */
export async function ensureDatabaseSchema(pool: Pool): Promise<void> {
  const __dirname = dirname(fileURLToPath(import.meta.url));
  const sqlPath = join(__dirname, "../../sql/init.sql");
  const sql = readFileSync(sqlPath, "utf8");
  const client = await pool.connect();
  let failed = false;
  try {
    await client.query("BEGIN");
    await client.query("SELECT pg_advisory_xact_lock($1::bigint)", [
      SCHEMA_LOCK_KEY
    ]);
    await client.query(sql);
    await client.query("COMMIT");
  } catch (error) {
    failed = true;
    await client.query("ROLLBACK").catch(() => undefined);
    throw error;
  } finally {
    // A connection that failed mid-script is dropped instead of reused.
    client.release(failed);
  }
}
