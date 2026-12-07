import { createHash, createHmac, hkdfSync, randomBytes } from "node:crypto";

import { ed25519 } from "@noble/curves/ed25519";
import {
  CHECK_NONCE_BYTES,
  computeCheckCommitment,
  HELPER_ENCAPSULATION_BYTES,
  HELPER_PUBLIC_KEY_BYTES,
  signStampCiphertextMessage,
  STAMP_PROTOCOL_VERSION,
  type StampHelperSlot,
  type StampHelperStatus
} from "@sibyl/protocol";
import {
  HelperCryptoSession,
  HelperPairing,
  type PairingAction
} from "@sibyl/protocol/helper";
import { Pool } from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";

import { ensureDatabaseSchema, readInitSql } from "../src/db/postgres.js";
import { MaintenanceService } from "../src/services/maintenanceService.js";
import { RateLimiter } from "../src/services/rateLimiter.js";
import { PostgresStampRelayRepository } from "../src/services/stampRepository.js";
import { StampService } from "../src/services/stampService.js";
import type { AuthContext } from "../src/types/domain.js";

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
const extraSchemas: { name: string; pool: Pool }[] = [];

const ALICE: AuthContext = { userId: "usr_alice", username: "alice", deviceId: "dev_alice" };
const BOB: AuthContext = { userId: "usr_bob", username: "bob", deviceId: "dev_bob" };

function signingKeys() {
  const privateKey = randomBytes(32);
  return {
    privateKey,
    publicKey: Buffer.from(ed25519.getPublicKey(privateKey)).toString("base64")
  };
}

const SIGNING = { alice: signingKeys(), bob: signingKeys() };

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

async function createConversation(name: string, db: Pool = pool): Promise<string> {
  const conversationId = `con_race_${name}`;
  await db.query(
    `INSERT INTO conversations (id, status, created_by_device_id)
     VALUES ($1, 'active', 'dev_alice')`,
    [conversationId]
  );
  await db.query(
    `INSERT INTO conversation_members (conversation_id, user_id, role, accepted_at)
     VALUES ($1, 'usr_alice', 'initiator', NOW()), ($1, 'usr_bob', 'recipient', NOW())`,
    [conversationId]
  );
  return conversationId;
}

async function createBundle(name: string, stampCount?: number) {
  const conversationId = await createConversation(name);
  const created = await service.createBundle({
    conversationId,
    shareCount: 2,
    stampCount,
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
async function prepareConfirmableBundle(name: string, stampCount?: number) {
  const created = await createBundle(name, stampCount);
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

async function seedPeople(db: Pool): Promise<void> {
  await db.query(
    `INSERT INTO users (id, username) VALUES ('usr_alice', 'alice'), ('usr_bob', 'bob')`
  );
  await db.query(
    `INSERT INTO devices (id, user_id, signing_public_key, x25519_public_key)
     VALUES ('dev_alice', 'usr_alice', $1, $2), ('dev_bob', 'usr_bob', $3, $4)`,
    [randomBase64(32), randomBase64(32), randomBase64(32), randomBase64(32)]
  );
}

/** A schema of its own, for tests that count every row the sweep touches. */
async function freshSchema(name: string): Promise<Pool> {
  const schemaName = `${schema}_${name}`;
  const db = new Pool({
    connectionString: databaseUrl,
    max: 12,
    options: `-c search_path=${schemaName}`
  });
  extraSchemas.push({ name: schemaName, pool: db });
  await db.query(`CREATE SCHEMA ${schemaName}`);
  await ensureDatabaseSchema(db);
  await seedPeople(db);
  return db;
}

async function confirm(helper: Helper) {
  return service.confirmHelper({ registrationToken: helper.registrationToken });
}

async function status(helper: Helper): Promise<StampHelperStatus> {
  return service.getHelperStatus({ registrationToken: helper.registrationToken });
}

interface PartKeys {
  encapsulation: string | null;
  /** Per side: legacy side key, registration key, commitment, nonce. */
  sides: (string | null)[][];
}

/** The raw key material of every part of a bundle, in share order. */
async function keyMaterial(bundleId: string, db: Pool = pool): Promise<PartKeys[]> {
  const result = await db.query<{
    share_index: number;
    hpke_encapsulation: string | null;
    side_key: string | null;
    registration_key: string | null;
    check_commitment: string | null;
    check_nonce: string | null;
  }>(
    `SELECT pair.share_index, pair.hpke_encapsulation,
            side.hpke_public_key AS side_key,
            registration.hpke_public_key AS registration_key,
            registration.check_commitment, registration.check_nonce
     FROM stamp_helper_pairs pair
     JOIN stamp_helper_sides side ON side.pair_id = pair.id
     LEFT JOIN stamp_helper_registrations registration
       ON registration.id = side.helper_registration_id
     WHERE pair.bundle_id = $1
     ORDER BY pair.share_index, side.role`,
    [bundleId]
  );
  const parts: PartKeys[] = [];
  for (const row of result.rows) {
    const part = (parts[row.share_index] ??= {
      encapsulation: row.hpke_encapsulation,
      sides: []
    });
    part.sides.push([
      row.side_key,
      row.registration_key,
      row.check_commitment,
      row.check_nonce
    ]);
  }
  return parts;
}

/** Encapsulation, both keys, both commitments, both nonces. */
function holdsKeyExchange(part: PartKeys): boolean {
  return (
    part.encapsulation !== null &&
    part.sides.length === 2 &&
    part.sides.every((side) => side.slice(1).every((value) => value !== null))
  );
}

function wiped(part: PartKeys): boolean {
  return (
    part.encapsulation === null &&
    part.sides.every((side) => side.every((value) => value === null))
  );
}

function signedMessage(
  created: Awaited<ReturnType<typeof createBundle>>,
  messageId: string,
  privateKey: Uint8Array
) {
  return signStampCiphertextMessage(
    {
      version: STAMP_PROTOCOL_VERSION,
      messageId,
      conversationId: created.conversationId,
      bundleId: created.descriptor.bundleId,
      stampIndex: 0,
      senderUserId: "usr_alice",
      recipientUserId: "usr_bob",
      ciphertext: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
      createdAtMs: Date.now(),
      senderSigningKeyId: ALICE.deviceId
    },
    privateKey
  );
}

interface BookRef {
  conversationId: string;
  descriptor: { bundleId: string };
}

/** A message on one stamp of a book, signed by the person named. */
function bookMessage(
  book: BookRef,
  messageId: string,
  stampIndex: number,
  from: "alice" | "bob"
) {
  const fromAlice = from === "alice";
  return signStampCiphertextMessage(
    {
      version: STAMP_PROTOCOL_VERSION,
      messageId,
      conversationId: book.conversationId,
      bundleId: book.descriptor.bundleId,
      stampIndex,
      senderUserId: fromAlice ? "usr_alice" : "usr_bob",
      recipientUserId: fromAlice ? "usr_bob" : "usr_alice",
      ciphertext: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
      createdAtMs: Date.now(),
      senderSigningKeyId: fromAlice ? ALICE.deviceId : BOB.deviceId
    },
    SIGNING[from].privateKey
  );
}

function send(
  book: BookRef,
  messageId: string,
  stampIndex: number,
  from: "alice" | "bob",
  stamps: StampService = service
) {
  return stamps.acceptMessage(
    bookMessage(book, messageId, stampIndex, from),
    from === "alice" ? ALICE : BOB,
    SIGNING[from].publicKey
  );
}

/** A book of `stampCount` stamps whose every part is confirmed. */
async function readyBook(name: string, stampCount = 3) {
  const { created, helpers } = await prepareConfirmableBundle(name, stampCount);
  for (const helper of helpers) await confirm(helper);
  return created;
}

async function bookStamps(bundleId: string, db: Pool = pool) {
  const result = await db.query<{
    stamp_index: number;
    sender_user_id: string;
    recipient_user_id: string;
    message_id: string | null;
  }>(
    `SELECT stamp_index, sender_user_id, recipient_user_id, message_id
     FROM stamp_book_stamps
     WHERE bundle_id = $1
     ORDER BY stamp_index`,
    [bundleId]
  );
  return result.rows;
}

/** The parts of the schema that stamp books added. */
async function stampBookSchema() {
  const check = async (table: string, name: string) =>
    (
      await pool.query<{ definition: string }>(
        `SELECT pg_get_constraintdef(oid) AS definition
         FROM pg_constraint
         WHERE conrelid = $1::regclass AND conname = $2`,
        [table, name]
      )
    ).rows[0]?.definition ?? null;
  const present = async (sql: string, values: unknown[]) =>
    Boolean((await pool.query(sql, values)).rowCount);
  return {
    stampCountCheck: await check("stamp_bundles", "stamp_bundles_stamp_count_check"),
    stampIndexCheck: await check("stamp_messages", "stamp_messages_stamp_index_check"),
    oneMessagePerBundle: (await check("stamp_messages", "stamp_messages_bundle_id_key")) !== null,
    oneMessagePerStamp: await present(
      "SELECT 1 FROM pg_indexes WHERE indexname = $1 AND schemaname = current_schema()",
      ["stamp_messages_bundle_stamp_idx"]
    ),
    stampTable: await present("SELECT to_regclass('stamp_book_stamps') AS t WHERE to_regclass('stamp_book_stamps') IS NOT NULL", [])
  };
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
    await seedPeople(pool);
    repository = new PostgresStampRelayRepository(pool);
    service = new StampService(repository);
  });

  afterAll(async () => {
    for (const extra of extraSchemas) {
      await extra.pool.query(`DROP SCHEMA IF EXISTS ${extra.name} CASCADE`);
      await extra.pool.end();
    }
    if (!pool) return;
    await pool.query(`DROP SCHEMA IF EXISTS ${schema} CASCADE`);
    await pool.end();
  });

  it("runs the schema file only when it changed, and upgrades old databases", async () => {
    const keyColumnRequired = async () =>
      (
        await pool.query<{ attnotnull: boolean }>(
          `SELECT attnotnull FROM pg_attribute
           WHERE attrelid = 'stamp_helper_registrations'::regclass
             AND attname = 'hpke_public_key'`
        )
      ).rows[0]!.attnotnull;
    const fresh = await versionCheck();
    expect(fresh.definition).toBe(VERSION_CHECK);
    expect(await keyColumnRequired()).toBe(false);
    // The stored hash matches, so the file is not run again.
    await expect(ensureDatabaseSchema(pool)).resolves.toBe(false);
    expect(await versionCheck()).toEqual(fresh);

    // A database made before protocol v3, before helper keys could be
    // deleted, and before the file's hash was stored.
    await pool.query(
      `ALTER TABLE stamp_messages DROP CONSTRAINT stamp_messages_version_check;
       ALTER TABLE stamp_messages
         ADD CONSTRAINT stamp_messages_version_check CHECK (version = 2);
       ALTER TABLE stamp_helper_registrations
         ALTER COLUMN hpke_public_key SET NOT NULL`
    );
    await expect(ensureDatabaseSchema(pool)).resolves.toBe(false);
    expect((await versionCheck()).definition).toBe("CHECK ((version = 2))");
    await pool.query("DELETE FROM schema_meta");
    await expect(ensureDatabaseSchema(pool)).resolves.toBe(true);
    const upgraded = await versionCheck();
    expect(upgraded.definition).toBe(VERSION_CHECK);
    expect(await keyColumnRequired()).toBe(false);

    // A changed file runs again and leaves the current constraint alone.
    await expect(
      ensureDatabaseSchema(pool, `${readInitSql()}\n-- changed\n`)
    ).resolves.toBe(true);
    expect((await versionCheck()).oid).toBe(upgraded.oid);
    await expect(ensureDatabaseSchema(pool)).resolves.toBe(true);
    await expect(ensureDatabaseSchema(pool)).resolves.toBe(false);

    // A database made before stamp books: one message per bundle, no stamp
    // count, no stamp rows. The file brings it up to date.
    const current = await stampBookSchema();
    expect(current).toEqual({
      stampCountCheck: "CHECK (((stamp_count >= 1) AND (stamp_count <= 10)))",
      stampIndexCheck: "CHECK (((stamp_index >= 0) AND (stamp_index <= 9)))",
      oneMessagePerBundle: false,
      oneMessagePerStamp: true,
      stampTable: true
    });
    await pool.query(
      `ALTER TABLE stamp_messages DROP COLUMN stamp_index;
       ALTER TABLE stamp_messages
         ADD CONSTRAINT stamp_messages_bundle_id_key UNIQUE (bundle_id);
       ALTER TABLE stamp_bundles DROP COLUMN stamp_count;
       DROP TABLE stamp_book_stamps`
    );
    expect(await stampBookSchema()).toEqual({
      stampCountCheck: null,
      stampIndexCheck: null,
      oneMessagePerBundle: true,
      oneMessagePerStamp: false,
      stampTable: false
    });
    await pool.query("DELETE FROM schema_meta");
    await expect(ensureDatabaseSchema(pool)).resolves.toBe(true);
    expect(await stampBookSchema()).toEqual(current);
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
  it("deletes a pair's key exchange once both helpers confirm, and keeps answering", async () => {
    const { created, helpers } = await prepareConfirmableBundle("wipe_confirm");
    const bundleId = created.descriptor.bundleId;
    const [initiator0, recipient0, initiator1, recipient1] = helpers as [
      Helper,
      Helper,
      Helper,
      Helper
    ];
    expect((await keyMaterial(bundleId)).map(holdsKeyExchange)).toEqual([true, true]);

    // One confirmation keeps everything: the partner may still need it.
    await confirm(initiator0);
    expect((await keyMaterial(bundleId)).map(holdsKeyExchange)).toEqual([true, true]);

    await confirm(recipient0);
    let parts = await keyMaterial(bundleId);
    expect(wiped(parts[0]!)).toBe(true);
    expect(holdsKeyExchange(parts[1]!)).toBe(true);
    const timestamps = await pool.query<{ revealed: boolean; joined: boolean; confirmed: boolean }>(
      `SELECT registration.check_revealed_at IS NOT NULL AS revealed,
              side.joined_at IS NOT NULL AS joined,
              side.confirmed_at IS NOT NULL AS confirmed
       FROM stamp_helper_sides side
       JOIN stamp_helper_registrations registration
         ON registration.id = side.helper_registration_id
       WHERE side.pair_id = $1`,
      [created.initiatorSlots[0]!.pairId]
    );
    expect(timestamps.rows).toEqual([
      { revealed: true, joined: true, confirmed: true },
      { revealed: true, joined: true, confirmed: true }
    ]);

    for (const [helper, role] of [
      [initiator0, "initiator"],
      [recipient0, "recipient"]
    ] as const) {
      const current = await status(helper);
      expect(current).toMatchObject({
        state: "confirmed",
        role,
        pairId: created.initiatorSlots[0]!.pairId,
        bundleId,
        shareIndex: 0,
        shareContext: { bundleId, shareIndex: 0, shareCount: 2 },
        ownHpkePublicKey: null,
        peerHpkePublicKey: null,
        hpkeEncapsulation: null,
        peerCheckCommitment: null,
        peerCheckNonce: null,
        ownCheckNonceRevealed: true,
        ownConfirmed: true,
        peerConfirmed: true
      });
      // A repeated confirmation, or a late repeat of the reveal, still works.
      await expect(confirm(helper)).resolves.toMatchObject({
        helper: { state: "confirmed", ownConfirmed: true }
      });
      await expect(reveal(helper)).resolves.toMatchObject({ state: "confirmed" });
    }
    expect(wiped((await keyMaterial(bundleId))[0]!)).toBe(true);

    // The partner pair still works through the deletion, then its own runs.
    await expect(status(initiator1)).resolves.toMatchObject({ state: "paired" });
    await confirm(initiator1);
    await confirm(recipient1);
    parts = await keyMaterial(bundleId);
    expect(parts.every(wiped)).toBe(true);
    expect((await bundleRow(bundleId)).state).toBe("ready");
    await expect(confirm(initiator0)).resolves.toMatchObject({
      helper: { state: "confirmed" }
    });
  });

  it("keeps real helper phones on their code after the keys are deleted", async () => {
    const created = await createBundle("wipe_phones");
    const phones: { pairing: HelperPairing; token: string; last: PairingAction | null }[] = [];
    for (const [slot, userId] of [
      [created.initiatorSlots[0]!, "usr_alice"],
      [created.recipientSlots[0]!, "usr_bob"]
    ] as const) {
      const session = await HelperCryptoSession.create();
      const registration = await service.registerHelper({
        hpkePublicKey: Buffer.from(session.publicKey).toString("base64"),
        checkCommitment: Buffer.from(session.checkCommitment).toString("base64")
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
      const approved = await service.approveAttachmentClaim({
        registrationToken: registration.registrationToken,
        linkCode
      });
      phones.push({
        pairing: new HelperPairing(session, approved.helper.stampCount!),
        token: registration.registrationToken,
        last: null
      });
    }

    const poll = async (phone: (typeof phones)[number]) => {
      const current = await service.getHelperStatus({ registrationToken: phone.token });
      const action = await phone.pairing.observe(current, Date.now());
      if (action.type === "publish_encapsulation") {
        await service.publishHpkeEncapsulation({
          registrationToken: phone.token,
          hpkeEncapsulation: action.hpkeEncapsulation
        });
        phone.pairing.markEncapsulationPublished();
      } else if (action.type === "reveal_check_nonce") {
        await service.revealCheckNonce({
          registrationToken: phone.token,
          checkNonce: action.checkNonce
        });
        phone.pairing.markCheckNonceRevealed();
      } else if (action.type === "failed") {
        throw new Error(action.detail);
      }
      phone.last = action;
      return action;
    };
    for (let round = 0; round < 10; round += 1) {
      for (const phone of phones) await poll(phone);
      if (phones.every((phone) => phone.last?.type === "compare_codes")) break;
    }
    const codes = phones.map((phone) =>
      phone.last?.type === "compare_codes" ? phone.last.checkCode : null
    );
    expect(codes[0]).toMatch(/^\d{6}$/);
    expect(codes[1]).toBe(codes[0]);
    for (const phone of phones) {
      expect(phone.pairing.checkTypedCode(codes[0]!).result).toBe("match");
      await service.confirmHelper({ registrationToken: phone.token });
    }
    expect(wiped((await keyMaterial(created.descriptor.bundleId))[0]!)).toBe(true);
    // The phones keep polling while the numbers are shown. Nulls must not
    // look like tampering.
    for (const phone of phones) {
      await expect(poll(phone)).resolves.toMatchObject({ type: "compare_codes" });
    }
  });

  it("deletes the key exchange of every part when a stamp is stopped", async () => {
    const { created, helpers } = await prepareConfirmableBundle("wipe_abort");
    const other = await prepareConfirmableBundle("wipe_abort_other");
    const bundleId = created.descriptor.bundleId;
    // Relays before v3 kept the key on the side row. It goes too.
    await pool.query(
      `UPDATE stamp_helper_sides side
       SET hpke_public_key = $2
       FROM stamp_helper_pairs pair
       WHERE pair.id = side.pair_id AND pair.bundle_id = $1`,
      [bundleId, randomBase64(HELPER_PUBLIC_KEY_BYTES)]
    );
    await confirm(helpers[0]!);
    expect((await keyMaterial(bundleId)).map(holdsKeyExchange)).toEqual([true, true]);

    await service.abortHelper({
      registrationToken: helpers[3]!.registrationToken,
      reason: "check_mismatch"
    });
    expect((await keyMaterial(bundleId)).every(wiped)).toBe(true);
    const bundle = await pool.query<{ state: string; finished: boolean }>(
      "SELECT state, finished_at IS NOT NULL AS finished FROM stamp_bundles WHERE id = $1",
      [bundleId]
    );
    expect(bundle.rows[0]).toEqual({ state: "failed", finished: true });
    // Another stamp keeps its keys.
    expect(
      (await keyMaterial(other.created.descriptor.bundleId)).map(holdsKeyExchange)
    ).toEqual([true, true]);

    for (const helper of helpers) {
      await expect(status(helper)).resolves.toMatchObject({
        state: "failed",
        bundleId,
        ownHpkePublicKey: null,
        peerHpkePublicKey: null,
        hpkeEncapsulation: null
      });
    }
    // Stopping again succeeds; confirming and revealing are refused.
    await expect(
      service.abortHelper({
        registrationToken: helpers[0]!.registrationToken,
        reason: "check_mismatch"
      })
    ).resolves.toMatchObject({ helper: { state: "failed" } });
    await expect(confirm(helpers[1]!)).rejects.toMatchObject({ statusCode: 409 });
    await expect(reveal(helpers[1]!)).rejects.toMatchObject({ statusCode: 409 });
  });

  it("deletes a message when it is acknowledged and never lets its stamp send again", async () => {
    const { created, helpers } = await prepareConfirmableBundle("ack", 1);
    for (const helper of helpers) await confirm(helper);
    const bundleId = created.descriptor.bundleId;
    const privateKey = randomBytes(32);
    const signingPublicKey = Buffer.from(ed25519.getPublicKey(privateKey)).toString("base64");
    const message = signedMessage(created, "msg_ack_first", privateKey);
    await service.acceptMessage(message, ALICE, signingPublicKey);
    const messageRows = () =>
      pool.query("SELECT id FROM stamp_messages WHERE bundle_id = $1", [bundleId]);
    expect((await messageRows()).rowCount).toBe(1);

    await service.acknowledgeMessage(message.messageId, "usr_bob");
    expect((await messageRows()).rowCount).toBe(0);
    await expect(service.getPendingMessages("usr_bob")).resolves.toEqual([]);
    // A repeated acknowledgement is still fine; strangers still get 404.
    await expect(
      service.acknowledgeMessage(message.messageId, "usr_bob")
    ).resolves.toBeUndefined();
    await expect(
      service.acknowledgeMessage(message.messageId, "usr_alice")
    ).rejects.toMatchObject({ statusCode: 404 });
    await expect(
      service.acknowledgeMessage("msg_never_sent", "usr_bob")
    ).rejects.toMatchObject({ statusCode: 404 });

    // With the message row gone, the used stamp alone still blocks a second
    // use, whether the message id is new or the same one again.
    for (const messageId of ["msg_ack_second", message.messageId]) {
      await expect(
        service.acceptMessage(signedMessage(created, messageId, privateKey), ALICE, signingPublicKey)
      ).rejects.toMatchObject({ statusCode: 409 });
    }
    const bundle = await pool.query(
      "SELECT state, consumed_message_id FROM stamp_bundles WHERE id = $1",
      [bundleId]
    );
    expect(bundle.rows[0]).toEqual({ state: "consumed", consumed_message_id: null });
    expect(await bookStamps(bundleId)).toEqual([
      {
        stamp_index: 0,
        sender_user_id: "usr_alice",
        recipient_user_id: "usr_bob",
        message_id: "msg_ack_first"
      }
    ]);
    expect((await messageRows()).rowCount).toBe(0);
  });

  it("makes one stamp row per stamp, each with its direction, when the book becomes ready", async () => {
    const { created, helpers } = await prepareConfirmableBundle("book_rows", 4);
    for (const helper of helpers.slice(0, -1)) await confirm(helper);
    expect(await bookStamps(created.descriptor.bundleId)).toEqual([]);
    await confirm(helpers.at(-1)!);
    const alice = { sender_user_id: "usr_alice", recipient_user_id: "usr_bob", message_id: null };
    const bob = { sender_user_id: "usr_bob", recipient_user_id: "usr_alice", message_id: null };
    expect(await bookStamps(created.descriptor.bundleId)).toEqual([
      { stamp_index: 0, ...alice },
      { stamp_index: 1, ...bob },
      { stamp_index: 2, ...alice },
      { stamp_index: 3, ...bob }
    ]);
    const helperStatus = await status(helpers[1]!);
    expect(helperStatus.stampCount).toBe(4);
  });

  it("lets both people send at the same moment, each with their own stamp", async () => {
    for (let round = 0; round < ROUNDS; round += 1) {
      const book = await readyBook(`both_send_${round}`);
      const [fromAlice, fromBob] = await Promise.all([
        send(book, `msg_both_alice_${round}`, 0, "alice"),
        send(book, `msg_both_bob_${round}`, 1, "bob")
      ]);
      expect([fromAlice.stampIndex, fromBob.stampIndex]).toEqual([0, 1]);
      const toBob = await service.getPendingMessages("usr_bob");
      const toAlice = await service.getPendingMessages("usr_alice");
      expect(toBob.find((message) => message.messageId === `msg_both_alice_${round}`)).toMatchObject({
        stampIndex: 0,
        senderUserId: "usr_alice"
      });
      expect(toAlice.find((message) => message.messageId === `msg_both_bob_${round}`)).toMatchObject({
        stampIndex: 1,
        senderUserId: "usr_bob"
      });
      expect((await bundleRow(book.descriptor.bundleId)).state).toBe("ready");
      const listed = await service.listStampBooks(book.conversationId, "usr_bob");
      expect(listed.books.map((item) => item.stamps.map((stamp) => stamp.used))).toEqual([
        [true, true, false]
      ]);
    }
  });

  it("refuses a stamp that is for messages the other way, or not in the book", async () => {
    const book = await readyBook("wrong_way");
    await expect(send(book, "msg_wrong_alice", 1, "alice")).rejects.toMatchObject({
      statusCode: 409,
      message: expect.stringContaining("other way")
    });
    await expect(send(book, "msg_wrong_bob", 0, "bob")).rejects.toMatchObject({
      statusCode: 409,
      message: expect.stringContaining("other way")
    });
    await expect(send(book, "msg_wrong_missing", 4, "alice")).rejects.toMatchObject({
      statusCode: 409,
      message: expect.stringContaining("no stamp with that number")
    });
    // Signed as Alice to herself: not between the two people of the book.
    const toSelf = signStampCiphertextMessage(
      {
        ...(({ signature: _signature, ...rest }) => rest)(bookMessage(book, "msg_wrong_self", 0, "alice")),
        recipientUserId: "usr_alice"
      },
      SIGNING.alice.privateKey
    );
    await expect(
      service.acceptMessage(toSelf, ALICE, SIGNING.alice.publicKey)
    ).rejects.toMatchObject({ statusCode: 409 });
    expect((await bookStamps(book.descriptor.bundleId)).every((stamp) => stamp.message_id === null)).toBe(true);
    // The right people on the same stamps still work.
    await send(book, "msg_right_alice", 0, "alice");
    await send(book, "msg_right_bob", 1, "bob");
  });

  it("uses a stamp once, even when it is sent several times at the same moment", async () => {
    for (let round = 0; round < ROUNDS; round += 1) {
      const book = await readyBook(`same_stamp_${round}`);
      const attempts = await Promise.allSettled(
        Array.from({ length: 4 }, (_, attempt) =>
          send(book, `msg_same_${round}_${attempt}`, 1, "bob")
        )
      );
      expect(attempts.filter((item) => item.status === "fulfilled")).toHaveLength(1);
      for (const item of attempts) {
        if (item.status === "rejected") {
          expect(item.reason).toMatchObject({ statusCode: 409 });
        }
      }
      await expect(send(book, `msg_same_${round}_late`, 1, "bob")).rejects.toMatchObject({
        statusCode: 409,
        message: expect.stringContaining("already used")
      });
      const messages = await pool.query(
        "SELECT stamp_index FROM stamp_messages WHERE bundle_id = $1",
        [book.descriptor.bundleId]
      );
      expect(messages.rows).toEqual([{ stamp_index: 1 }]);
    }
  });

  it("refuses a message id that was already used and leaves the other stamp unused", async () => {
    const book = await readyBook("same_message_id");
    await send(book, "msg_same_id", 0, "alice");
    await expect(send(book, "msg_same_id", 2, "alice")).rejects.toMatchObject({
      statusCode: 409,
      message: expect.stringContaining("message id")
    });
    expect(await bookStamps(book.descriptor.bundleId)).toEqual([
      { stamp_index: 0, sender_user_id: "usr_alice", recipient_user_id: "usr_bob", message_id: "msg_same_id" },
      { stamp_index: 1, sender_user_id: "usr_bob", recipient_user_id: "usr_alice", message_id: null },
      { stamp_index: 2, sender_user_id: "usr_alice", recipient_user_id: "usr_bob", message_id: null }
    ]);
    await send(book, "msg_other_id", 2, "alice");
  });

  it("finishes the book when its last stamp is used, even when the last two go together", async () => {
    for (let round = 0; round < ROUNDS; round += 1) {
      const book = await readyBook(`last_stamp_${round}`);
      await send(book, `msg_last_${round}_0`, 0, "alice");
      expect((await bundleRow(book.descriptor.bundleId)).state).toBe("ready");
      await Promise.all([
        send(book, `msg_last_${round}_1`, 1, "bob"),
        send(book, `msg_last_${round}_2`, 2, "alice")
      ]);
      const finished = await pool.query<{ state: string; finished: boolean }>(
        "SELECT state, finished_at IS NOT NULL AS finished FROM stamp_bundles WHERE id = $1",
        [book.descriptor.bundleId]
      );
      expect(finished.rows[0]).toEqual({ state: "consumed", finished: true });
      expect((await service.listStampBooks(book.conversationId, "usr_alice")).books).toEqual([]);
      await expect(send(book, `msg_last_${round}_again`, 0, "alice")).rejects.toMatchObject({
        statusCode: 409
      });
    }
  });

  it("keeps a ready book usable after its setup window ends", async () => {
    const book = await readyBook("old_book");
    await pool.query(
      "UPDATE stamp_bundles SET expires_at = NOW() - INTERVAL '40 days' WHERE id = $1",
      [book.descriptor.bundleId]
    );
    await send(book, "msg_old_book_1", 1, "bob");
    expect((await service.listStampBooks(book.conversationId, "usr_alice")).books).toHaveLength(1);
    // A setup past its window is no longer offered; the ready book is.
    await expect(service.getActiveBundle(book.conversationId, "usr_alice")).resolves.toBeNull();
  });

  it("treats a ready stamp from before stamp books as a book of one stamp", async () => {
    const book = await readyBook("legacy_book");
    const bundleId = book.descriptor.bundleId;
    // What a bundle made ready by the previous relay looks like.
    await pool.query("DELETE FROM stamp_book_stamps WHERE bundle_id = $1", [bundleId]);
    await pool.query("UPDATE stamp_bundles SET stamp_count = 1 WHERE id = $1", [bundleId]);

    const listed = await service.listStampBooks(book.conversationId, "usr_bob");
    expect(listed.books.find((item) => item.descriptor.bundleId === bundleId)?.stamps).toEqual([
      { stampIndex: 0, senderUserId: "usr_alice", recipientUserId: "usr_bob", used: false }
    ]);
    await expect(send(book, "msg_legacy_bob", 1, "bob")).rejects.toMatchObject({ statusCode: 409 });
    await send(book, "msg_legacy_alice", 0, "alice");
    expect((await bundleRow(bundleId)).state).toBe("consumed");
    expect(await bookStamps(bundleId)).toEqual([
      {
        stamp_index: 0,
        sender_user_id: "usr_alice",
        recipient_user_id: "usr_bob",
        message_id: "msg_legacy_alice"
      }
    ]);
  });

  it("lists only the caller's ready books", async () => {
    const book = await readyBook("listing");
    await expect(service.listStampBooks(book.conversationId, "usr_mallory")).resolves.toEqual({
      books: []
    });
    const listed = await service.listStampBooks(book.conversationId, "usr_alice");
    expect(listed.books.map((item) => item.descriptor.bundleId)).toEqual([book.descriptor.bundleId]);
    expect(listed.books[0]!.descriptor).toMatchObject({ stampCount: 3, state: "ready" });
  });

  it("leaves a ready stamp book alone in the sweep, however old, until its last stamp is used", async () => {
    const db = await freshSchema("books");
    const stamps = new StampService(new PostgresStampRelayRepository(db));
    const conversationId = await createConversation("books", db);
    const make = async () => ({
      conversationId,
      ...(await stamps.createBundle({
        conversationId,
        shareCount: 2,
        stampCount: 2,
        initiatorUserId: "usr_alice",
        recipientUserId: "usr_bob"
      }))
    });
    const oldBook = await make();
    const usedUp = await make();
    for (const book of [oldBook, usedUp]) {
      await db.query(
        `UPDATE stamp_bundles
         SET state = 'ready',
             expires_at = NOW() - INTERVAL '40 days',
             created_at = NOW() - INTERVAL '40 days'
         WHERE id = $1`,
        [book.descriptor.bundleId]
      );
    }
    await send(oldBook, "msg_sweep_old_0", 0, "alice", stamps);
    await send(usedUp, "msg_sweep_used_0", 0, "alice", stamps);
    await send(usedUp, "msg_sweep_used_1", 1, "bob", stamps);
    await db.query(
      `UPDATE stamp_bundles
       SET consumed_at = NOW() - INTERVAL '31 days',
           finished_at = NOW() - INTERVAL '31 days'
       WHERE id = $1`,
      [usedUp.descriptor.bundleId]
    );
    await db.query("UPDATE stamp_messages SET accepted_at = NOW() - INTERVAL '8 days'");

    const counts = await new MaintenanceService(db).purgeExpired();
    expect(counts).toMatchObject({ expiredStamps: 0, stamps: 1, messages: 3 });
    const books = await db.query<{ id: string; state: string }>(
      "SELECT id, state FROM stamp_bundles"
    );
    expect(books.rows).toEqual([{ id: oldBook.descriptor.bundleId, state: "ready" }]);
    expect((await bookStamps(oldBook.descriptor.bundleId, db)).map((stamp) => stamp.message_id)).toEqual([
      "msg_sweep_old_0",
      null
    ]);
    expect(await bookStamps(usedUp.descriptor.bundleId, db)).toEqual([]);

    // Bob can still send with his stamp, which finishes the book.
    await send(oldBook, "msg_sweep_old_1", 1, "bob", stamps);
    const finished = await db.query("SELECT state FROM stamp_bundles WHERE id = $1", [
      oldBook.descriptor.bundleId
    ]);
    expect(finished.rows[0]).toEqual({ state: "consumed" });
  });

  it("sweeps exactly the rows the retention rules name", async () => {
    const db = await freshSchema("purge");
    const stamps = new StampService(new PostgresStampRelayRepository(db));
    const conversationId = await createConversation("purge", db);
    const newBundle = async () => {
      const made = await stamps.createBundle({
        conversationId,
        shareCount: 2,
        initiatorUserId: "usr_alice",
        recipientUserId: "usr_bob"
      });
      return made;
    };
    const setBundle = (bundleId: string, assignments: string) =>
      db.query(`UPDATE stamp_bundles SET ${assignments} WHERE id = $1`, [bundleId]);
    const newHelper = async () => {
      const publicKey = randomBytes(HELPER_PUBLIC_KEY_BYTES);
      const nonce = randomBytes(CHECK_NONCE_BYTES);
      return stamps.registerHelper({
        hpkePublicKey: publicKey.toString("base64"),
        checkCommitment: Buffer.from(computeCheckCommitment(publicKey, nonce)).toString("base64")
      });
    };
    const claim = async (slot: StampHelperSlot, registrationId: string, linkCode: string) =>
      stamps.attachHelper(
        { bundleId: slot.bundleId, pairId: slot.pairId, registrationId, linkCode },
        slot.role === "initiator" ? "usr_alice" : "usr_bob"
      );
    const encapsulate = (bundleId: string, shareIndex: number) =>
      db.query(
        "UPDATE stamp_helper_pairs SET hpke_encapsulation = $3 WHERE bundle_id = $1 AND share_index = $2",
        [bundleId, shareIndex, randomBase64(HELPER_ENCAPSULATION_BYTES)]
      );

    // Setup windows: only proposed and pairing stamps expire.
    const proposedLate = await newBundle();
    const pairingLate = await newBundle();
    const readyLate = await newBundle();
    const proposedOnTime = await newBundle();
    const failedLate = await newBundle();
    // Finished stamps.
    const consumedOld = await newBundle();
    const failedOld = await newBundle();
    const failedRecent = await newBundle();
    const expiredLegacy = await newBundle();
    // Message holders.
    const holders = [await newBundle(), await newBundle(), await newBundle()];

    // Helpers, attached while every stamp is still open.
    const oldHelper = await newHelper();
    await claim(pairingLate.initiatorSlots[0]!, oldHelper.registrationId, "111111");
    await stamps.approveAttachmentClaim({
      registrationToken: oldHelper.registrationToken,
      linkCode: "111111"
    });
    const recentHelper = await newHelper();
    const recentClaim = await claim(proposedOnTime.initiatorSlots[0]!, recentHelper.registrationId, "222222");
    const liveHelper = await newHelper();
    const oldClaim = await claim(proposedOnTime.initiatorSlots[1]!, liveHelper.registrationId, "333333");
    const consumedHelper = await newHelper();
    const consumedClaim = await claim(consumedOld.initiatorSlots[0]!, consumedHelper.registrationId, "444444");

    await setBundle(proposedLate.descriptor.bundleId, "expires_at = NOW() - INTERVAL '1 minute'");
    await encapsulate(proposedLate.descriptor.bundleId, 0);
    await setBundle(pairingLate.descriptor.bundleId, "expires_at = NOW() - INTERVAL '2 hours'");
    await encapsulate(pairingLate.descriptor.bundleId, 0);
    await setBundle(readyLate.descriptor.bundleId, "state = 'ready', expires_at = NOW() - INTERVAL '40 days'");
    // Pairs confirmed by a relay that did not delete keys yet.
    await db.query(
      `UPDATE stamp_helper_pairs SET state = 'confirmed', hpke_encapsulation = $2
       WHERE bundle_id = $1`,
      [readyLate.descriptor.bundleId, randomBase64(HELPER_ENCAPSULATION_BYTES)]
    );
    await setBundle(failedLate.descriptor.bundleId, "state = 'failed', finished_at = NOW(), expires_at = NOW() - INTERVAL '1 minute'");
    await encapsulate(failedLate.descriptor.bundleId, 1);
    await setBundle(consumedOld.descriptor.bundleId, "state = 'consumed', consumed_message_id = 'msg_consumed_old', consumed_at = NOW() - INTERVAL '31 days', finished_at = NOW() - INTERVAL '31 days'");
    await setBundle(failedOld.descriptor.bundleId, "state = 'failed', finished_at = NOW() - INTERVAL '31 days'");
    await setBundle(failedRecent.descriptor.bundleId, "state = 'failed', finished_at = NOW() - INTERVAL '29 days'");
    await setBundle(expiredLegacy.descriptor.bundleId, "state = 'expired', finished_at = NULL, expires_at = NOW() - INTERVAL '31 days'");
    for (const holder of holders) {
      await setBundle(holder.descriptor.bundleId, "state = 'consumed', consumed_at = NOW(), finished_at = NOW()");
    }

    await db.query(
      "UPDATE stamp_helper_registrations SET expires_at = NOW() - INTERVAL '2 hours' WHERE id = $1",
      [oldHelper.registrationId]
    );
    await db.query(
      "UPDATE stamp_helper_attachment_claims SET expires_at = NOW() - INTERVAL '2 hours' WHERE registration_id = $1",
      [oldHelper.registrationId]
    );
    await db.query(
      "UPDATE stamp_helper_registrations SET expires_at = NOW() - INTERVAL '30 minutes' WHERE id = $1",
      [recentHelper.registrationId]
    );
    await db.query(
      "UPDATE stamp_helper_attachment_claims SET expires_at = NOW() - INTERVAL '30 minutes' WHERE id = $1",
      [recentClaim.claimId]
    );
    await db.query(
      "UPDATE stamp_helper_attachment_claims SET expires_at = NOW() - INTERVAL '61 minutes' WHERE id = $1",
      [oldClaim.claimId]
    );

    const insertMessage = (id: string, bundleId: string, accepted: string, acknowledged: string | null) =>
      db.query(
        `INSERT INTO stamp_messages (
           id, version, conversation_id, bundle_id, sender_user_id,
           recipient_user_id, ciphertext, sender_signing_key_id, signature,
           client_created_at, accepted_at, acknowledged_at
         ) VALUES ($1, 3, $2, $3, 'usr_alice', 'usr_bob', 'ABC', 'dev_alice',
                   'sig', NOW(), NOW() - $4::INTERVAL, NOW() - $5::INTERVAL)`,
        [id, conversationId, bundleId, accepted, acknowledged]
      );
    await insertMessage("msg_unacked_old", holders[0]!.descriptor.bundleId, "8 days", null);
    await insertMessage("msg_unacked_recent", holders[1]!.descriptor.bundleId, "6 days", null);
    await insertMessage("msg_acked_legacy", holders[2]!.descriptor.bundleId, "1 hour", "30 minutes");

    await db.query(
      `INSERT INTO auth_challenges (id, device_id, nonce, expires_at) VALUES
         ('chl_old', 'dev_alice', 'n', NOW() - INTERVAL '1 second'),
         ('chl_live', 'dev_alice', 'n', NOW() + INTERVAL '5 minutes')`
    );
    await db.query(
      `INSERT INTO refresh_tokens (id, device_id, token_hash, expires_at) VALUES
         ('rft_old', 'dev_alice', 'h1', NOW() - INTERVAL '1 second'),
         ('rft_live', 'dev_alice', 'h2', NOW() + INTERVAL '30 days')`
    );
    await db.query(
      `INSERT INTO delivery_audit (
         id, conversation_id, envelope_id, sender_device_id, recipient_device_id, queued_at
       ) VALUES
         ('aud_old', $1, 'env1', 'dev_alice', 'dev_bob', NOW() - INTERVAL '8 days'),
         ('aud_recent', $1, 'env2', 'dev_alice', 'dev_bob', NOW() - INTERVAL '6 days')`,
      [conversationId]
    );
    await db.query(
      `INSERT INTO rate_limit_windows (bucket, subject, window_start, hits) VALUES
         ('test', '\\x01', NOW() - INTERVAL '2 hours', 3),
         ('test', '\\x02', NOW(), 3)`
    );

    const counts = await new MaintenanceService(db).purgeExpired();
    expect(counts).toEqual({
      expiredStamps: 2, // proposedLate, pairingLate
      wipedPairs: 4, // readyLate x2, failedLate, pairingLate (over an hour past)
      messages: 2, // msg_unacked_old, msg_acked_legacy
      helperRegistrations: 1, // oldHelper
      helperClaims: 2, // oldClaim, oldHelper's approved claim
      stamps: 3, // consumedOld, failedOld, expiredLegacy
      authChallenges: 1,
      refreshTokens: 1,
      deliveryAudit: 1,
      rateLimitWindows: 1
    });

    const states = await db.query<{ id: string; state: string; finished: boolean }>(
      "SELECT id, state, finished_at IS NOT NULL AS finished FROM stamp_bundles"
    );
    const stateOf = (bundle: { descriptor: { bundleId: string } }) =>
      states.rows.find((row) => row.id === bundle.descriptor.bundleId);
    expect(stateOf(proposedLate)).toMatchObject({ state: "expired", finished: true });
    expect(stateOf(pairingLate)).toMatchObject({ state: "expired", finished: true });
    expect(stateOf(readyLate)).toMatchObject({ state: "ready" });
    expect(stateOf(proposedOnTime)).toMatchObject({ state: "proposed" });
    expect(stateOf(failedLate)).toMatchObject({ state: "failed" });
    expect(stateOf(failedRecent)).toMatchObject({ state: "failed" });
    for (const gone of [consumedOld, failedOld, expiredLegacy]) {
      expect(stateOf(gone)).toBeUndefined();
      const children = await db.query(
        `SELECT
           (SELECT COUNT(*) FROM stamp_helper_pairs WHERE bundle_id = $1)::INT AS pairs,
           (SELECT COUNT(*) FROM stamp_helper_sides WHERE pair_id = ANY($2))::INT AS sides`,
        [gone.descriptor.bundleId, gone.initiatorSlots.map((slot) => slot.pairId)]
      );
      expect(children.rows[0]).toEqual({ pairs: 0, sides: 0 });
    }

    // Keys: wiped where nobody can need them, kept within the hour.
    expect((await keyMaterial(readyLate.descriptor.bundleId, db)).every(wiped)).toBe(true);
    expect((await keyMaterial(failedLate.descriptor.bundleId, db)).every(wiped)).toBe(true);
    expect((await keyMaterial(pairingLate.descriptor.bundleId, db)).every(wiped)).toBe(true);
    expect((await keyMaterial(proposedLate.descriptor.bundleId, db))[0]!.encapsulation).not.toBeNull();

    const ids = async (table: string) =>
      (await db.query<{ id: string }>(`SELECT id FROM ${table} ORDER BY id`)).rows.map((row) => row.id);
    expect(await ids("stamp_messages")).toEqual(["msg_unacked_recent"]);
    expect(await ids("stamp_helper_registrations")).toEqual(
      [recentHelper.registrationId, liveHelper.registrationId, consumedHelper.registrationId].sort()
    );
    expect(await ids("stamp_helper_attachment_claims")).toEqual([recentClaim.claimId]);
    expect(consumedClaim.claimId).not.toBe(recentClaim.claimId);
    expect(await ids("auth_challenges")).toEqual(["chl_live"]);
    expect(await ids("refresh_tokens")).toEqual(["rft_live"]);
    expect(await ids("delivery_audit")).toEqual(["aud_recent"]);
    const windows = await db.query("SELECT encode(subject, 'hex') AS subject FROM rate_limit_windows");
    expect(windows.rows).toEqual([{ subject: "02" }]);
    // The side whose helper was deleted keeps joined_at, so it never takes a
    // second helper.
    const side = await db.query(
      `SELECT helper_registration_id, joined_at IS NOT NULL AS joined
       FROM stamp_helper_sides WHERE pair_id = $1 AND role = 'initiator'`,
      [pairingLate.initiatorSlots[0]!.pairId]
    );
    expect(side.rows[0]).toEqual({ helper_registration_id: null, joined: true });

    // A second sweep finds nothing new.
    const again = await new MaintenanceService(db).purgeExpired();
    expect(Object.values(again).every((count) => count === 0)).toBe(true);
  });

  it("runs the opportunistic sweep exactly once when many requests race for it", async () => {
    const db = await freshSchema("gate");
    const instances = Array.from({ length: 10 }, () => new MaintenanceService(db));
    const race = async () =>
      (await Promise.all(instances.map((instance) => instance.runIfDue()))).filter(
        (counts) => counts !== null
      ).length;
    expect(await race()).toBe(1);
    expect(await race()).toBe(0);
    await db.query("UPDATE relay_maintenance SET last_run_at = NOW() - INTERVAL '9 minutes'");
    expect(await race()).toBe(0);
    await db.query("UPDATE relay_maintenance SET last_run_at = NOW() - INTERVAL '11 minutes'");
    expect(await race()).toBe(1);
    // The daily cron runs whatever the gate says, and moves it forward.
    await expect(instances[0]!.runNow()).resolves.toMatchObject({ stamps: 0 });
    await db.query("UPDATE relay_maintenance SET last_run_at = NOW() - INTERVAL '11 minutes'");
    await instances[0]!.runNow();
    expect(await race()).toBe(0);
  });

  it("never lets a failing sweep reach the request", async () => {
    const broken = new Pool({
      connectionString: databaseUrl,
      max: 2,
      options: `-c search_path=${schema}_no_such_schema`
    });
    try {
      const warnings: unknown[] = [];
      const log = {
        info: () => undefined,
        warn: (...args: unknown[]) => warnings.push(args)
      } as unknown as Parameters<MaintenanceService["kick"]>[0];
      const maintenance = new MaintenanceService(broken);
      expect(() => maintenance.kick(log)).not.toThrow();
      for (let wait = 0; wait < 50 && warnings.length === 0; wait += 1) {
        await new Promise((resolve) => setTimeout(resolve, 20));
      }
      expect(warnings).toHaveLength(1);
      // Within a minute the same instance does not ask again.
      maintenance.kick(log);
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(warnings).toHaveLength(1);
    } finally {
      await broken.end();
    }
  });

  it("lets exactly the limit through in a window and stores only HMACs", async () => {
    const db = await freshSchema("limits");
    const secret = "rate-limit-test-secret-0123456789-0123456789";
    // 15 seconds into a minute.
    let nowMs = Date.UTC(2026, 11, 7, 12, 0, 15);
    const limiter = new RateLimiter(db, secret, { now: () => nowMs });
    const rule = { bucket: "test_minute", limit: 5, windowSeconds: 60 };
    const hit = (subject: string) => limiter.hit([{ rule, subject }]);

    for (let index = 0; index < 5; index += 1) {
      await expect(hit("203.0.113.7")).resolves.toEqual({ allowed: true });
    }
    await expect(hit("203.0.113.7")).resolves.toEqual({
      allowed: false,
      retryAfterSeconds: 45
    });
    // Others have their own counter.
    await expect(hit("203.0.113.8")).resolves.toEqual({ allowed: true });
    nowMs += 44_500;
    await expect(hit("203.0.113.7")).resolves.toEqual({
      allowed: false,
      retryAfterSeconds: 1
    });
    // The next window starts from zero.
    nowMs += 1_000;
    await expect(hit("203.0.113.7")).resolves.toEqual({ allowed: true });

    // Concurrent requests: still exactly the limit.
    const raced = await Promise.all(
      Array.from({ length: 20 }, () => hit("198.51.100.1"))
    );
    expect(raced.filter((result) => result.allowed)).toHaveLength(5);

    // Several checks at once: any one over its limit refuses, with the
    // longest wait.
    const slow = { bucket: "test_ten_minutes", limit: 1, windowSeconds: 600 };
    await expect(
      limiter.hit([{ rule, subject: "token-a" }, { rule: slow, subject: "203.0.113.9" }])
    ).resolves.toEqual({ allowed: true });
    const both = await limiter.hit([
      { rule, subject: "token-a" },
      { rule: slow, subject: "203.0.113.9" }
    ]);
    expect(both.allowed).toBe(false);
    expect(both.allowed ? 0 : both.retryAfterSeconds).toBeGreaterThan(60);
    expect(both.allowed ? 0 : both.retryAfterSeconds).toBeLessThanOrEqual(600);

    const rows = await db.query<{ bucket: string; subject: Buffer }>(
      "SELECT bucket, subject FROM rate_limit_windows"
    );
    const key = Buffer.from(hkdfSync("sha256", secret, Buffer.alloc(0), "sibyl/rate-limit/v1", 32));
    const expected = createHmac("sha256", key).update("test_minute\u0000203.0.113.7").digest();
    expect(rows.rows.some((row) => row.subject.equals(expected))).toBe(true);
    for (const row of rows.rows) {
      expect(row.subject).toHaveLength(32);
      for (const raw of ["203.0.113", "198.51.100", "token-a"]) {
        expect(row.subject.includes(Buffer.from(raw))).toBe(false);
      }
    }
    // Another deployment's secret gives other subjects for the same address.
    const otherLimiter = new RateLimiter(db, `${secret}-other`, { now: () => nowMs });
    expect(otherLimiter.subjectHash("test_minute", "203.0.113.7").equals(expected)).toBe(false);
  });
});
