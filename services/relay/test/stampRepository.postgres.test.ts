import { randomBytes } from "node:crypto";

import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import type { StampHelperSlot } from "@sibyl/protocol";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { PostgresStampRelayRepository } from "../src/services/stampRepository.js";
import { StampService } from "../src/services/stampService.js";

// These tests need a real PostgreSQL database because the bugs they cover are
// about concurrent transactions. Set TEST_DATABASE_URL to run them; each run
// uses its own throwaway schema.
const databaseUrl = process.env.TEST_DATABASE_URL;
const schema = `sibyl_test_${randomBytes(6).toString("hex")}`;
const ROUNDS = 5;

let pool: Pool;
let service: StampService;

function randomPublicKey(): string {
  return randomBytes(32).toString("base64");
}

async function createConversation(name: string): Promise<string> {
  const conversationId = `con_race_${name}`;
  await pool.query(
    `INSERT INTO conversations (id, status, created_by_device_id)
     VALUES ($1, 'active', 'dev_alice')`,
    [conversationId]
  );
  await pool.query(
    `INSERT INTO conversation_members (conversation_id, user_id, role, accepted_at)
     VALUES ($1, 'usr_alice', 'initiator', NOW()), ($1, 'usr_bob', 'recipient', NOW())`,
    [conversationId]
  );
  return conversationId;
}

async function registerAndClaim(slot: StampHelperSlot, userId: string) {
  const registration = await service.registerHelper({
    hpkePublicKey: randomPublicKey()
  });
  const linkCode = String(100_000 + Math.floor(Math.random() * 900_000));
  await service.attachHelper(
    {
      bundleId: slot.bundleId,
      pairId: slot.pairId,
      registrationId: registration.registrationId,
      linkCode
    },
    userId
  );
  return { registrationToken: registration.registrationToken, linkCode };
}

async function registerAndAttach(slot: StampHelperSlot, userId: string) {
  const claimed = await registerAndClaim(slot, userId);
  await service.approveAttachmentClaim(claimed);
  return claimed.registrationToken;
}

async function pairStates(bundleId: string): Promise<string[]> {
  const pairs = await pool.query<{ state: string }>(
    "SELECT state FROM stamp_helper_pairs WHERE bundle_id = $1 ORDER BY share_index",
    [bundleId]
  );
  return pairs.rows.map((row) => row.state);
}

describe.skipIf(!databaseUrl)("Postgres stamp confirmation", () => {
  beforeAll(async () => {
    pool = new Pool({
      connectionString: databaseUrl,
      max: 10,
      options: `-c search_path=${schema}`
    });
    await pool.query(`CREATE SCHEMA ${schema}`);
    const sqlPath = join(
      dirname(fileURLToPath(import.meta.url)),
      "../sql/init.sql"
    );
    await pool.query(readFileSync(sqlPath, "utf8"));
    await pool.query(
      `INSERT INTO users (id, username) VALUES ('usr_alice', 'alice'), ('usr_bob', 'bob')`
    );
    await pool.query(
      `INSERT INTO devices (id, user_id, signing_public_key, x25519_public_key)
       VALUES ('dev_alice', 'usr_alice', $1, $2), ('dev_bob', 'usr_bob', $3, $4)`,
      [randomPublicKey(), randomPublicKey(), randomPublicKey(), randomPublicKey()]
    );
    service = new StampService(new PostgresStampRelayRepository(pool));
  });

  afterAll(async () => {
    if (!pool) return;
    await pool.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await pool.end();
  });

  it("becomes ready when every helper confirms at the same moment", async () => {
    for (let round = 0; round < ROUNDS; round += 1) {
      const conversationId = await createConversation(`confirm_${round}`);
      const created = await service.createBundle({
        conversationId,
        shareCount: 2,
        initiatorUserId: "usr_alice",
        recipientUserId: "usr_bob"
      });

      const tokens: string[] = [];
      for (let index = 0; index < created.initiatorSlots.length; index += 1) {
        const initiator = await registerAndAttach(
          created.initiatorSlots[index]!,
          "usr_alice"
        );
        const recipient = await registerAndAttach(
          created.recipientSlots[index]!,
          "usr_bob"
        );
        await service.publishHpkeEncapsulation({
          registrationToken: initiator,
          hpkeEncapsulation: randomPublicKey()
        });
        tokens.push(initiator, recipient);
      }

      // Both people often tap "I copied all 26" together. All four
      // confirmations race here: two per pair, and the last of each pair.
      await Promise.all(
        tokens.map((registrationToken) =>
          service.confirmHelper({ registrationToken })
        )
      );

      expect(await pairStates(created.descriptor.bundleId)).toEqual([
        "confirmed",
        "confirmed"
      ]);
      expect(
        (await service.getBundle(created.descriptor.bundleId, "usr_alice")).state
      ).toBe("ready");
    }
  });

  it("pairs both helpers when both people type their codes at the same moment", async () => {
    for (let round = 0; round < ROUNDS; round += 1) {
      const conversationId = await createConversation(`approve_${round}`);
      const created = await service.createBundle({
        conversationId,
        shareCount: 2,
        initiatorUserId: "usr_alice",
        recipientUserId: "usr_bob"
      });
      const claims = [];
      for (let index = 0; index < created.initiatorSlots.length; index += 1) {
        claims.push(await registerAndClaim(created.initiatorSlots[index]!, "usr_alice"));
        claims.push(await registerAndClaim(created.recipientSlots[index]!, "usr_bob"));
      }

      // The first approval moves the bundle out of "proposed". After that,
      // the two people approving each pair at once race each other.
      await service.approveAttachmentClaim(claims[0]!);
      await Promise.all(
        claims.slice(1).map((claim) => service.approveAttachmentClaim(claim))
      );

      expect(await pairStates(created.descriptor.bundleId)).toEqual([
        "paired",
        "paired"
      ]);
    }
  });
});
