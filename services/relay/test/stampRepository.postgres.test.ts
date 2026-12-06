import { createHash, randomBytes } from "node:crypto";

import {
  CHECK_NONCE_BYTES,
  computeCheckCommitment,
  HELPER_ENCAPSULATION_BYTES,
  HELPER_PUBLIC_KEY_BYTES,
  type StampHelperSlot
} from "@sibyl/protocol";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { ensureDatabaseSchema } from "../src/db/postgres.js";
import { PostgresStampRelayRepository } from "../src/services/stampRepository.js";
import { StampService } from "../src/services/stampService.js";

// These tests need a real PostgreSQL database because the bugs they cover are
// about concurrent transactions. Set TEST_DATABASE_URL to run them; each run
// uses its own throwaway schema.
const databaseUrl = process.env.TEST_DATABASE_URL;
const schema = `sibyl_test_${randomBytes(6).toString("hex")}`;
const ROUNDS = 5;
const VERSION_CHECK = "CHECK ((version = ANY (ARRAY[2, 3])))";

let pool: Pool;
let repository: PostgresStampRelayRepository;
let service: StampService;

interface Helper {
  registrationToken: string;
  registrationId: string;
  linkCode: string;
  checkNonce: string;
}

function randomBase64(length: number): string {
  return randomBytes(length).toString("base64");
}

function tokenHash(registrationToken: string): string {
  return createHash("sha256").update(registrationToken, "utf8").digest("hex");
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

async function createBundle(name: string) {
  const conversationId = await createConversation(name);
  const created = await service.createBundle({
    conversationId,
    shareCount: 2,
    initiatorUserId: "usr_alice",
    recipientUserId: "usr_bob"
  });
  return { ...created, conversationId };
}

async function registerHelper() {
  const publicKey = randomBytes(HELPER_PUBLIC_KEY_BYTES);
  const nonce = randomBytes(CHECK_NONCE_BYTES);
  const registration = await service.registerHelper({
    hpkePublicKey: publicKey.toString("base64"),
    checkCommitment: Buffer.from(computeCheckCommitment(publicKey, nonce)).toString("base64")
  });
  return { ...registration, checkNonce: nonce.toString("base64") };
}

async function registerAndClaim(slot: StampHelperSlot, userId: string): Promise<Helper> {
  const registration = await registerHelper();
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
  return {
    registrationToken: registration.registrationToken,
    registrationId: registration.registrationId,
    linkCode,
    checkNonce: registration.checkNonce
  };
}

async function registerAndAttach(slot: StampHelperSlot, userId: string): Promise<Helper> {
  const claimed = await registerAndClaim(slot, userId);
  await service.approveAttachmentClaim({
    registrationToken: claimed.registrationToken,
    linkCode: claimed.linkCode
  });
  return claimed;
}

async function reveal(helper: Helper) {
  return service.revealCheckNonce({
    registrationToken: helper.registrationToken,
    checkNonce: helper.checkNonce
  });
}

/** Every pair attached, encapsulated, and revealed: ready to confirm. */
async function prepareConfirmableBundle(name: string) {
  const created = await createBundle(name);
  const helpers: Helper[] = [];
  for (let index = 0; index < created.initiatorSlots.length; index += 1) {
    const initiator = await registerAndAttach(created.initiatorSlots[index]!, "usr_alice");
    const recipient = await registerAndAttach(created.recipientSlots[index]!, "usr_bob");
    await service.publishHpkeEncapsulation({
      registrationToken: initiator.registrationToken,
      hpkeEncapsulation: randomBase64(HELPER_ENCAPSULATION_BYTES)
    });
    await reveal(initiator);
    await reveal(recipient);
    helpers.push(initiator, recipient);
  }
  return { created, helpers };
}

async function pairStates(bundleId: string): Promise<string[]> {
  const pairs = await pool.query<{ state: string }>(
    "SELECT state FROM stamp_helper_pairs WHERE bundle_id = $1 ORDER BY share_index",
    [bundleId]
  );
  return pairs.rows.map((row) => row.state);
}

async function bundleRow(bundleId: string) {
  const result = await pool.query<{ state: string; failed_reason: string | null }>(
    "SELECT state, failed_reason FROM stamp_bundles WHERE id = $1",
    [bundleId]
  );
  return result.rows[0]!;
}

async function versionCheck(): Promise<{ oid: number; definition: string }> {
  const result = await pool.query<{ oid: number; definition: string }>(
    `SELECT oid::INTEGER AS oid, pg_get_constraintdef(oid) AS definition
     FROM pg_constraint
     WHERE conrelid = 'stamp_messages'::regclass
       AND conname = 'stamp_messages_version_check'`
  );
  return result.rows[0]!;
}

describe.skipIf(!databaseUrl)("Postgres stamp setup", () => {
  beforeAll(async () => {
    pool = new Pool({
      connectionString: databaseUrl,
      max: 10,
      options: `-c search_path=${schema}`
    });
    await pool.query(`CREATE SCHEMA ${schema}`);
    // Several cold starts at once on an empty schema. Without the schema
    // lock, the copies race on CREATE TABLE and one of them fails.
    await Promise.all([
      ensureDatabaseSchema(pool),
      ensureDatabaseSchema(pool),
      ensureDatabaseSchema(pool)
    ]);
    await pool.query(
      `INSERT INTO users (id, username) VALUES ('usr_alice', 'alice'), ('usr_bob', 'bob')`
    );
    await pool.query(
      `INSERT INTO devices (id, user_id, signing_public_key, x25519_public_key)
       VALUES ('dev_alice', 'usr_alice', $1, $2), ('dev_bob', 'usr_bob', $3, $4)`,
      [randomBase64(32), randomBase64(32), randomBase64(32), randomBase64(32)]
    );
    repository = new PostgresStampRelayRepository(pool);
    service = new StampService(repository);
  });

  afterAll(async () => {
    if (!pool) return;
    await pool.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await pool.end();
  });

  it("upgrades the message version check once and leaves it alone after that", async () => {
    const fresh = await versionCheck();
    expect(fresh.definition).toBe(VERSION_CHECK);
    await ensureDatabaseSchema(pool);
    expect(await versionCheck()).toEqual(fresh);

    // A database made before protocol v3.
    await pool.query(
      `ALTER TABLE stamp_messages DROP CONSTRAINT stamp_messages_version_check;
       ALTER TABLE stamp_messages
         ADD CONSTRAINT stamp_messages_version_check CHECK (version = 2)`
    );
    await ensureDatabaseSchema(pool);
    const upgraded = await versionCheck();
    expect(upgraded.definition).toBe(VERSION_CHECK);
    await ensureDatabaseSchema(pool);
    expect((await versionCheck()).oid).toBe(upgraded.oid);
  });

  it("becomes ready when every helper confirms at the same moment", async () => {
    for (let round = 0; round < ROUNDS; round += 1) {
      const { created, helpers } = await prepareConfirmableBundle(`confirm_${round}`);

      // Both people often tap "I copied all 26" together. All four
      // confirmations race here: two per pair, and the last of each pair.
      await Promise.all(
        helpers.map((helper) =>
          service.confirmHelper({ registrationToken: helper.registrationToken })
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
      const created = await createBundle(`approve_${round}`);
      const claims: Helper[] = [];
      for (let index = 0; index < created.initiatorSlots.length; index += 1) {
        claims.push(await registerAndClaim(created.initiatorSlots[index]!, "usr_alice"));
        claims.push(await registerAndClaim(created.recipientSlots[index]!, "usr_bob"));
      }

      // The first approval moves the bundle out of "proposed". After that,
      // the two people approving each pair at once race each other.
      const approve = (claim: Helper) =>
        service.approveAttachmentClaim({
          registrationToken: claim.registrationToken,
          linkCode: claim.linkCode
        });
      await approve(claims[0]!);
      await Promise.all(claims.slice(1).map(approve));

      expect(await pairStates(created.descriptor.bundleId)).toEqual([
        "paired",
        "paired"
      ]);
      const attachedKeys = await pool.query<{ hpke_public_key: string | null }>(
        `SELECT side.hpke_public_key
         FROM stamp_helper_sides side
         JOIN stamp_helper_pairs pair ON pair.id = side.pair_id
         WHERE pair.bundle_id = $1`,
        [created.descriptor.bundleId]
      );
      expect(attachedKeys.rows.every((row) => row.hpke_public_key === null)).toBe(true);
    }
  });

  it("accepts a check nonce only after the key exchange, and only one nonce", async () => {
    const created = await createBundle("reveal");
    const initiator = await registerAndAttach(created.initiatorSlots[0]!, "usr_alice");
    await expect(reveal(initiator)).rejects.toMatchObject({ statusCode: 409 });
    const recipient = await registerAndAttach(created.recipientSlots[0]!, "usr_bob");
    await expect(reveal(recipient)).rejects.toMatchObject({ statusCode: 409 });

    await service.publishHpkeEncapsulation({
      registrationToken: initiator.registrationToken,
      hpkeEncapsulation: randomBase64(HELPER_ENCAPSULATION_BYTES)
    });
    const first = await reveal(initiator);
    expect(first).toMatchObject({ ownCheckNonceRevealed: true, peerCheckNonce: null });
    await expect(reveal(initiator)).resolves.toEqual(first);
    await expect(
      service.revealCheckNonce({
        registrationToken: initiator.registrationToken,
        checkNonce: randomBase64(CHECK_NONCE_BYTES)
      })
    ).rejects.toMatchObject({ statusCode: 400 });
    // Even a nonce that got past the commitment check cannot replace it.
    await expect(
      repository.revealCheckNonce(
        tokenHash(initiator.registrationToken),
        randomBase64(CHECK_NONCE_BYTES),
        Date.now()
      )
    ).resolves.toBeNull();
    await expect(
      service.getHelperStatus({ registrationToken: recipient.registrationToken })
    ).resolves.toMatchObject({ peerCheckNonce: initiator.checkNonce });

    // Confirmation waits for the second reveal.
    await expect(
      service.confirmHelper({ registrationToken: initiator.registrationToken })
    ).rejects.toMatchObject({ statusCode: 409 });
    await reveal(recipient);
    await expect(
      service.confirmHelper({ registrationToken: initiator.registrationToken })
    ).resolves.toMatchObject({ helper: { ownConfirmed: true } });
  });

  it("ends failed or ready, never both, when an abort races the confirmations", async () => {
    let failedRounds = 0;
    for (let round = 0; round < ROUNDS * 2; round += 1) {
      const { created, helpers } = await prepareConfirmableBundle(`abort_${round}`);
      const abort = () =>
        service.abortHelper({
          registrationToken: helpers[round % helpers.length]!.registrationToken,
          reason: "check_mismatch"
        });
      const confirms = helpers.map(
        (helper) => () =>
          service.confirmHelper({ registrationToken: helper.registrationToken })
      );
      // Alternate whether the abort is sent first or last.
      const calls = round % 2 === 0 ? [abort, ...confirms] : [...confirms, abort];
      const results = await Promise.allSettled(calls.map((call) => call()));
      const abortResult = results[round % 2 === 0 ? 0 : results.length - 1]!;

      const bundle = await bundleRow(created.descriptor.bundleId);
      const pairs = await pairStates(created.descriptor.bundleId);
      expect(["failed", "ready"]).toContain(bundle.state);
      if (bundle.state === "failed") {
        failedRounds += 1;
        expect(abortResult.status).toBe("fulfilled");
        expect(bundle.failed_reason).toBe("check_mismatch");
        expect(pairs.every((state) => state === "confirmed")).toBe(false);
        for (const helper of helpers) {
          await expect(
            service.getHelperStatus({ registrationToken: helper.registrationToken })
          ).resolves.toMatchObject({ state: "failed" });
        }
      } else {
        // The abort arrived after the last confirmation and was refused.
        expect(abortResult).toMatchObject({
          status: "rejected",
          reason: { statusCode: 409 }
        });
        expect(pairs).toEqual(["confirmed", "confirmed"]);
      }
    }
    expect(failedRounds).toBeGreaterThan(0);
  });

  it("never offers or attaches bundles and helpers from protocol v2", async () => {
    const created = await createBundle("old_version");
    await expect(
      service.getActiveBundle(created.conversationId, "usr_alice")
    ).resolves.toMatchObject({ descriptor: { bundleId: created.descriptor.bundleId } });

    // A helper registered before v3 has no check commitment.
    const oldHelper = await registerHelper();
    await pool.query(
      "UPDATE stamp_helper_registrations SET check_commitment = NULL WHERE id = $1",
      [oldHelper.registrationId]
    );
    await expect(
      service.attachHelper(
        {
          bundleId: created.descriptor.bundleId,
          pairId: created.initiatorSlots[0]!.pairId,
          registrationId: oldHelper.registrationId,
          linkCode: "123456"
        },
        "usr_alice"
      )
    ).rejects.toMatchObject({ statusCode: 409 });
    await expect(
      service.getHelperStatus({ registrationToken: oldHelper.registrationToken })
    ).rejects.toMatchObject({ statusCode: 404 });

    // A bundle made before v3.
    await pool.query(
      "UPDATE stamp_bundles SET protocol_version = 2 WHERE id = $1",
      [created.descriptor.bundleId]
    );
    await expect(
      service.getActiveBundle(created.conversationId, "usr_alice")
    ).resolves.toBeNull();
    await expect(
      service.getActiveBundle(created.conversationId, "usr_bob")
    ).resolves.toBeNull();
    const newHelper = await registerHelper();
    await expect(
      service.attachHelper(
        {
          bundleId: created.descriptor.bundleId,
          pairId: created.initiatorSlots[0]!.pairId,
          registrationId: newHelper.registrationId,
          linkCode: "123456"
        },
        "usr_alice"
      )
    ).rejects.toMatchObject({ statusCode: 409 });

    // A v2 message still waiting for delivery is not sent to v3 apps.
    await pool.query(
      `INSERT INTO stamp_messages (
         id, version, conversation_id, bundle_id, sender_user_id,
         recipient_user_id, ciphertext, sender_signing_key_id, signature,
         client_created_at
       ) VALUES ('msg_old_v2', 2, $1, $2, 'usr_alice', 'usr_bob', 'ABC',
                 'dev_alice', 'sig', NOW())`,
      [created.conversationId, created.descriptor.bundleId]
    );
    await expect(service.getPendingMessages("usr_bob")).resolves.toEqual([]);
  });
});
