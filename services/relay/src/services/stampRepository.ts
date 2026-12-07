import {
  STAMP_PROTOCOL_VERSION,
  stampDirection,
  type SignedStampCiphertextMessage,
  type StampBundleDescriptor,
  type StampHelperAbortReason,
  type StampHelperAttachmentClaim,
  type StampHelperRole,
  type StampHelperSlot,
  type StampHelperStatus
} from "@sibyl/protocol";
import type { Pool, PoolClient } from "pg";

// Interpolated into SQL as a plain number. Rows from older protocol versions
// stay in the database but are never offered, attached, or advanced again.
const PROTOCOL_VERSION: number = STAMP_PROTOCOL_VERSION;

export interface StampPairCreateRecord {
  pairId: string;
  shareIndex: number;
}

export interface CreateStampBundleRecord {
  bundleId: string;
  sessionId: string;
  conversationId: string;
  initiatorUserId: string;
  recipientUserId: string;
  shareCount: number;
  stampCount: number;
  expiresAtMs: number;
  pairs: StampPairCreateRecord[];
}

export interface RegisterStampHelperRecord {
  registrationId: string;
  accessTokenHash: string;
  hpkePublicKey: string;
  checkCommitment: string;
  expiresAtMs: number;
}

export interface StoredStampHelperCheckCommitment {
  hpkePublicKey: string;
  checkCommitment: string;
}

export interface CreateStampHelperClaimRecord {
  claimId: string;
  bundleId: string;
  pairId: string;
  registrationId: string;
  userId: string;
  linkCodeHash: string;
  nowMs: number;
}

export type StoredStampHelperClaim = Omit<
  StampHelperAttachmentClaim,
  "version" | "linkCode"
>;

/** Why the relay refused a message. */
export type StampSendRefusal =
  /** No ready book with these two people in this conversation. */
  | "unavailable"
  /** The book has no stamp with that index. */
  | "not_in_book"
  /** The stamp is for messages the other way. */
  | "wrong_direction"
  /** The stamp already carried a message. */
  | "used"
  /** The message id was already used for another message. */
  | "duplicate_message_id";

export type StampSendResult =
  | { accepted: true }
  | { accepted: false; reason: StampSendRefusal };

/** A ready stamp book and which of its stamps already carried a message. */
export interface StoredStampBook {
  descriptor: StampBundleDescriptor;
  usedStampIndexes: number[];
}

export interface StampRelayRepository {
  createBundle(input: CreateStampBundleRecord): Promise<StampBundleDescriptor>;
  getBundleForUser(
    bundleId: string,
    userId: string
  ): Promise<StampBundleDescriptor | null>;
  getBundleById(bundleId: string): Promise<StampBundleDescriptor | null>;
  /** The newest setup still in its window and not yet ready. */
  getLatestSetupForConversationAndUser(
    conversationId: string,
    userId: string,
    nowMs: number
  ): Promise<StampBundleDescriptor | null>;
  /** Every ready stamp book of a conversation that this user is part of. */
  listReadyStampBooks(
    conversationId: string,
    userId: string
  ): Promise<StoredStampBook[]>;
  getHelperSlots(
    bundleId: string,
    role: StampHelperRole
  ): Promise<StampHelperSlot[]>;
  getCompletedShareIndexes(
    bundleId: string,
    role: StampHelperRole
  ): Promise<number[]>;
  registerHelper(input: RegisterStampHelperRecord): Promise<void>;
  createAttachmentClaim(
    input: CreateStampHelperClaimRecord
  ): Promise<StoredStampHelperClaim | null>;
  getAttachmentClaim(
    claimId: string,
    userId: string,
    nowMs: number
  ): Promise<StoredStampHelperClaim | null>;
  approveAttachmentClaim(
    tokenHash: string,
    linkCodeHash: string,
    nowMs: number
  ): Promise<StampHelperStatus | null>;
  publishHpkeEncapsulation(
    tokenHash: string,
    hpkeEncapsulation: string,
    nowMs: number
  ): Promise<StampHelperStatus | null>;
  getHelperStatus(
    tokenHash: string,
    nowMs: number
  ): Promise<StampHelperStatus | null>;
  getHelperCheckCommitment(
    tokenHash: string,
    nowMs: number
  ): Promise<StoredStampHelperCheckCommitment | null>;
  revealCheckNonce(
    tokenHash: string,
    checkNonce: string,
    nowMs: number
  ): Promise<StampHelperStatus | null>;
  confirmHelper(
    tokenHash: string,
    nowMs: number
  ): Promise<StampHelperStatus | null>;
  abortHelper(
    tokenHash: string,
    reason: StampHelperAbortReason,
    nowMs: number
  ): Promise<StampHelperStatus | null>;
  /**
   * Uses one stamp of a ready book for this message and stores the message,
   * in one transaction. Exactly one message can ever use a stamp.
   */
  consumeStampAndStoreMessage(
    message: SignedStampCiphertextMessage
  ): Promise<StampSendResult>;
  getPendingMessages(userId: string): Promise<SignedStampCiphertextMessage[]>;
  acknowledgeMessage(messageId: string, userId: string): Promise<boolean>;
}

interface BundleRow {
  id: string;
  session_id: string;
  initiator_user_id: string;
  recipient_user_id: string;
  share_count: number;
  stamp_count: number;
  bundle_sequence: number;
  state: StampBundleDescriptor["state"];
  created_at: Date;
}

const BUNDLE_COLUMNS = `id, session_id, initiator_user_id, recipient_user_id,
       share_count, stamp_count, bundle_sequence, state, created_at`;

const UNIQUE_VIOLATION = "23505";

function isDuplicateMessageId(error: unknown): boolean {
  const { code, constraint } = error as { code?: string; constraint?: string };
  return (
    code === UNIQUE_VIOLATION &&
    (constraint === "stamp_book_stamps_message_id_key" ||
      constraint === "stamp_messages_pkey")
  );
}

interface ClaimRow {
  claim_id: string;
  pair_id: string;
  bundle_id: string;
  share_index: number;
  role: StampHelperRole;
  expires_at: Date;
  approved_at: Date | null;
  helper_confirmed_at: Date | null;
  registration_attached_at: Date | null;
}

interface HelperStatusRow {
  registration_id: string;
  own_public_key: string | null;
  own_check_nonce_revealed: boolean;
  pair_id: string | null;
  bundle_id: string | null;
  share_index: number | null;
  role: StampHelperRole | null;
  pair_state: "waiting" | "paired" | "confirmed" | null;
  hpke_encapsulation: string | null;
  peer_joined: boolean;
  peer_public_key: string | null;
  peer_check_commitment: string | null;
  peer_check_nonce: string | null;
  own_confirmed_at: Date | null;
  peer_confirmed_at: Date | null;
  expires_at: Date;
  session_id: string | null;
  initiator_user_id: string | null;
  recipient_user_id: string | null;
  share_count: number | null;
  stamp_count: number | null;
  bundle_sequence: number | null;
  bundle_state: StampBundleDescriptor["state"] | null;
  has_pending_claim: boolean;
}

interface MessageRow {
  version: typeof STAMP_PROTOCOL_VERSION;
  id: string;
  conversation_id: string;
  bundle_id: string;
  stamp_index: number;
  sender_user_id: string;
  recipient_user_id: string;
  ciphertext: string;
  client_created_at: Date;
  sender_signing_key_id: string;
  signature: string;
}

export class PostgresStampRelayRepository implements StampRelayRepository {
  constructor(private readonly pool: Pool) {}

  async createBundle(
    input: CreateStampBundleRecord
  ): Promise<StampBundleDescriptor> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(
        "SELECT id FROM conversations WHERE id = $1 FOR UPDATE",
        [input.conversationId]
      );
      const sequenceResult = await client.query<{ next_sequence: number }>(
        `SELECT COALESCE(MAX(bundle_sequence), -1) + 1 AS next_sequence
         FROM stamp_bundles
         WHERE conversation_id = $1
           AND initiator_user_id = $2
           AND recipient_user_id = $3`,
        [input.conversationId, input.initiatorUserId, input.recipientUserId]
      );
      const bundleSequence = Number(sequenceResult.rows[0]?.next_sequence ?? 0);
      const bundleResult = await client.query<BundleRow>(
        `INSERT INTO stamp_bundles (
           id, session_id, conversation_id, initiator_user_id,
           recipient_user_id, share_count, bundle_sequence, state, expires_at,
           protocol_version, stamp_count
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, 'proposed', $8, ${PROTOCOL_VERSION}, $9)
         RETURNING ${BUNDLE_COLUMNS}`,
        [
          input.bundleId,
          input.sessionId,
          input.conversationId,
          input.initiatorUserId,
          input.recipientUserId,
          input.shareCount,
          bundleSequence,
          new Date(input.expiresAtMs).toISOString(),
          input.stampCount
        ]
      );
      for (const pair of input.pairs) {
        await this.insertPair(client, input.bundleId, pair);
      }
      await client.query("COMMIT");
      return mapBundleRow(bundleResult.rows[0]!);
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async getBundleForUser(
    bundleId: string,
    userId: string
  ): Promise<StampBundleDescriptor | null> {
    return this.queryBundle(bundleId, userId);
  }

  async getBundleById(bundleId: string): Promise<StampBundleDescriptor | null> {
    return this.queryBundle(bundleId);
  }

  async getLatestSetupForConversationAndUser(
    conversationId: string,
    userId: string,
    nowMs: number
  ): Promise<StampBundleDescriptor | null> {
    const result = await this.pool.query<BundleRow>(
      `SELECT ${BUNDLE_COLUMNS}
       FROM stamp_bundles
       WHERE conversation_id = $1
         AND ($2 = initiator_user_id OR $2 = recipient_user_id)
         AND state IN ('proposed', 'pairing')
         AND expires_at > $3
         AND protocol_version = ${PROTOCOL_VERSION}
       ORDER BY created_at DESC
       LIMIT 1`,
      [conversationId, userId, new Date(nowMs).toISOString()]
    );
    return result.rows[0] ? mapBundleRow(result.rows[0]) : null;
  }

  async listReadyStampBooks(
    conversationId: string,
    userId: string
  ): Promise<StoredStampBook[]> {
    // No setup window here: a ready book lasts until every stamp is used.
    const result = await this.pool.query<BundleRow & { used_stamp_indexes: number[] }>(
      `SELECT ${BUNDLE_COLUMNS},
              ARRAY(
                SELECT stamp.stamp_index
                FROM stamp_book_stamps stamp
                WHERE stamp.bundle_id = stamp_bundles.id
                  AND stamp.consumed_at IS NOT NULL
                ORDER BY stamp.stamp_index
              ) AS used_stamp_indexes
       FROM stamp_bundles
       WHERE conversation_id = $1
         AND ($2 = initiator_user_id OR $2 = recipient_user_id)
         AND state = 'ready'
         AND protocol_version = ${PROTOCOL_VERSION}
       ORDER BY created_at ASC, id ASC`,
      [conversationId, userId]
    );
    return result.rows.map((row) => ({
      descriptor: mapBundleRow(row),
      usedStampIndexes: row.used_stamp_indexes.map(Number)
    }));
  }

  async getHelperSlots(
    bundleId: string,
    role: StampHelperRole
  ): Promise<StampHelperSlot[]> {
    const result = await this.pool.query<{
      pair_id: string;
      share_index: number;
      expires_at: Date;
    }>(
      `SELECT pair.id AS pair_id, pair.share_index, bundle.expires_at
       FROM stamp_helper_pairs pair
       JOIN stamp_bundles bundle ON bundle.id = pair.bundle_id
       WHERE pair.bundle_id = $1
       ORDER BY pair.share_index ASC`,
      [bundleId]
    );
    return result.rows.map((row) => ({
      version: STAMP_PROTOCOL_VERSION,
      pairId: row.pair_id,
      bundleId,
      shareIndex: row.share_index,
      role,
      expiresAtMs: row.expires_at.getTime()
    }));
  }

  async getCompletedShareIndexes(
    bundleId: string,
    role: StampHelperRole
  ): Promise<number[]> {
    const result = await this.pool.query<{ share_index: number }>(
      `SELECT pair.share_index
       FROM stamp_helper_pairs pair
       JOIN stamp_helper_sides side ON side.pair_id = pair.id
       WHERE pair.bundle_id = $1
         AND side.role = $2
         AND side.confirmed_at IS NOT NULL
       ORDER BY pair.share_index ASC`,
      [bundleId, role]
    );
    return result.rows.map((row) => row.share_index);
  }

  async registerHelper(input: RegisterStampHelperRecord): Promise<void> {
    await this.pool.query(
      `INSERT INTO stamp_helper_registrations (
         id, access_token_hash, hpke_public_key, check_commitment, expires_at
       ) VALUES ($1, $2, $3, $4, $5)`,
      [
        input.registrationId,
        input.accessTokenHash,
        input.hpkePublicKey,
        input.checkCommitment,
        new Date(input.expiresAtMs).toISOString()
      ]
    );
  }

  async createAttachmentClaim(
    input: CreateStampHelperClaimRecord
  ): Promise<StoredStampHelperClaim | null> {
    const claimed = await this.pool.query<ClaimRow>(
      `WITH inserted AS (
         INSERT INTO stamp_helper_attachment_claims (
           id, registration_id, pair_id, role, claimant_user_id,
           link_code_hash, expires_at
         )
         SELECT $1,
                registration.id,
                pair.id,
                side.role,
                $5,
                $6,
                LEAST(registration.expires_at, bundle.expires_at)
         FROM stamp_helper_registrations registration
         JOIN stamp_helper_pairs pair ON pair.id = $3 AND pair.bundle_id = $2
         JOIN stamp_bundles bundle ON bundle.id = pair.bundle_id
         JOIN stamp_helper_sides side ON side.pair_id = pair.id
         WHERE registration.id = $4
           AND registration.expires_at > $7
           AND registration.attached_at IS NULL
           AND registration.check_commitment IS NOT NULL
           AND bundle.expires_at > $7
           AND bundle.state IN ('proposed', 'pairing')
           AND bundle.protocol_version = ${PROTOCOL_VERSION}
           AND side.helper_registration_id IS NULL
           AND side.joined_at IS NULL
           AND (
             (side.role = 'initiator' AND bundle.initiator_user_id = $5) OR
             (side.role = 'recipient' AND bundle.recipient_user_id = $5)
           )
         ON CONFLICT (registration_id, link_code_hash) DO NOTHING
         RETURNING id, registration_id, pair_id, role, expires_at, approved_at
       )
       SELECT inserted.id AS claim_id,
              pair.id AS pair_id,
              pair.bundle_id,
              pair.share_index,
              inserted.role,
              inserted.expires_at,
              inserted.approved_at,
              NULL::TIMESTAMPTZ AS helper_confirmed_at,
              registration.attached_at AS registration_attached_at
       FROM inserted
       JOIN stamp_helper_pairs pair ON pair.id = inserted.pair_id
       JOIN stamp_helper_registrations registration
         ON registration.id = inserted.registration_id`,
      [
        input.claimId,
        input.bundleId,
        input.pairId,
        input.registrationId,
        input.userId,
        input.linkCodeHash,
        new Date(input.nowMs).toISOString()
      ]
    );
    return claimed.rows[0]
      ? mapStoredClaimRow(claimed.rows[0], input.nowMs)
      : null;
  }

  async getAttachmentClaim(
    claimId: string,
    userId: string,
    nowMs: number
  ): Promise<StoredStampHelperClaim | null> {
    const result = await this.pool.query<ClaimRow>(
      `SELECT claim.id AS claim_id,
              pair.id AS pair_id,
              pair.bundle_id,
              pair.share_index,
              claim.role,
              claim.expires_at,
              claim.approved_at,
              side.confirmed_at AS helper_confirmed_at,
              registration.attached_at AS registration_attached_at
       FROM stamp_helper_attachment_claims claim
       JOIN stamp_helper_registrations registration
         ON registration.id = claim.registration_id
       JOIN stamp_helper_pairs pair ON pair.id = claim.pair_id
       JOIN stamp_helper_sides side
         ON side.pair_id = claim.pair_id AND side.role = claim.role
       WHERE claim.id = $1
         AND claim.claimant_user_id = $2`,
      [claimId, userId]
    );
    return result.rows[0] ? mapStoredClaimRow(result.rows[0], nowMs) : null;
  }

  async approveAttachmentClaim(
    tokenHash: string,
    linkCodeHash: string,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      // Like confirmHelper: helper changes to one bundle run one at a time, so
      // when both people approve the same pair together, the second approval
      // sees the first and marks the pair paired. Always lock the bundle first.
      await client.query(
        `SELECT bundle.id
         FROM stamp_helper_attachment_claims claim
         JOIN stamp_helper_registrations registration
           ON registration.id = claim.registration_id
         JOIN stamp_helper_pairs pair ON pair.id = claim.pair_id
         JOIN stamp_bundles bundle ON bundle.id = pair.bundle_id
         WHERE registration.access_token_hash = $1
           AND claim.link_code_hash = $2
           AND claim.approved_at IS NULL
         FOR UPDATE OF bundle`,
        [tokenHash, linkCodeHash]
      );
      const selected = await client.query<{
        claim_id: string;
        registration_id: string;
        pair_id: string;
        bundle_id: string;
        role: StampHelperRole;
      }>(
        `SELECT claim.id AS claim_id,
                registration.id AS registration_id,
                pair.id AS pair_id,
                pair.bundle_id,
                claim.role
         FROM stamp_helper_attachment_claims claim
         JOIN stamp_helper_registrations registration
           ON registration.id = claim.registration_id
         JOIN stamp_helper_pairs pair ON pair.id = claim.pair_id
         JOIN stamp_bundles bundle ON bundle.id = pair.bundle_id
         JOIN stamp_helper_sides side
           ON side.pair_id = pair.id AND side.role = claim.role
         WHERE registration.access_token_hash = $1
           AND claim.link_code_hash = $2
           AND claim.approved_at IS NULL
           AND claim.expires_at > $3
           AND registration.expires_at > $3
           AND registration.attached_at IS NULL
           AND registration.check_commitment IS NOT NULL
           AND bundle.expires_at > $3
           AND bundle.state IN ('proposed', 'pairing')
           AND bundle.protocol_version = ${PROTOCOL_VERSION}
           AND side.helper_registration_id IS NULL
           -- A side keeps joined_at after the sweep deletes its helper's
           -- registration, so it can never take a second helper.
           AND side.joined_at IS NULL
         FOR UPDATE OF claim, registration, side`,
        [tokenHash, linkCodeHash, new Date(nowMs).toISOString()]
      );
      const claim = selected.rows[0];
      if (!claim) {
        await client.query("ROLLBACK");
        return null;
      }

      // The helper's key is read from its registration row; the old
      // stamp_helper_sides.hpke_public_key column is no longer written.
      await client.query(
        `UPDATE stamp_helper_sides
         SET helper_registration_id = $1,
             joined_at = NOW()
         WHERE pair_id = $2
           AND role = $3
           AND helper_registration_id IS NULL`,
        [claim.registration_id, claim.pair_id, claim.role]
      );
      await client.query(
        `UPDATE stamp_helper_registrations
         SET attached_at = NOW()
         WHERE id = $1 AND attached_at IS NULL`,
        [claim.registration_id]
      );
      await client.query(
        `UPDATE stamp_helper_attachment_claims
         SET approved_at = NOW()
         WHERE id = $1`,
        [claim.claim_id]
      );
      await client.query(
        `UPDATE stamp_bundles
         SET state = 'pairing'
         WHERE id = $1 AND state = 'proposed'`,
        [claim.bundle_id]
      );
      await client.query(
        `UPDATE stamp_helper_pairs pair
         SET state = 'paired'
         WHERE pair.id = $1
           AND pair.state = 'waiting'
           AND 2 = (
             SELECT COUNT(*)
             FROM stamp_helper_sides side
             WHERE side.pair_id = pair.id
               AND side.helper_registration_id IS NOT NULL
           )`,
        [claim.pair_id]
      );
      await client.query("COMMIT");
      return this.getHelperStatus(tokenHash, nowMs);
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
  }

  async publishHpkeEncapsulation(
    tokenHash: string,
    hpkeEncapsulation: string,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const published = await this.pool.query(
      `UPDATE stamp_helper_pairs pair
       SET hpke_encapsulation = COALESCE(pair.hpke_encapsulation, $2)
       FROM stamp_helper_sides side,
            stamp_helper_registrations registration,
            stamp_bundles bundle
       WHERE registration.access_token_hash = $1
         AND registration.id = side.helper_registration_id
         AND side.role = 'initiator'
         AND side.pair_id = pair.id
         AND pair.bundle_id = bundle.id
         AND pair.state = 'paired'
         AND bundle.state = 'pairing'
         AND bundle.protocol_version = ${PROTOCOL_VERSION}
         AND registration.expires_at > $3
         AND bundle.expires_at > $3
         AND (
           pair.hpke_encapsulation IS NULL OR
           pair.hpke_encapsulation = $2
         )
       RETURNING pair.id`,
      [tokenHash, hpkeEncapsulation, new Date(nowMs).toISOString()]
    );
    return published.rowCount
      ? this.getHelperStatus(tokenHash, nowMs)
      : null;
  }

  async getHelperStatus(
    tokenHash: string,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    // Everything about the partner (key, commitment, revealed nonce) is read
    // from the partner's own registration row. Those values only ever appear,
    // until the pair is confirmed or the bundle fails: then they are deleted
    // (see wipePairKeys), and the state says why they are gone. "Joined" and
    // "revealed" come from timestamps, which are kept, so they never go back.
    const result = await this.pool.query<HelperStatusRow>(
      `SELECT registration.id AS registration_id,
              registration.hpke_public_key AS own_public_key,
              registration.check_revealed_at IS NOT NULL AS own_check_nonce_revealed,
              pair.id AS pair_id,
              pair.bundle_id,
              pair.share_index,
              own.role,
              pair.state AS pair_state,
              pair.hpke_encapsulation,
              peer.joined_at IS NOT NULL AS peer_joined,
              peer_registration.hpke_public_key AS peer_public_key,
              peer_registration.check_commitment AS peer_check_commitment,
              peer_registration.check_nonce AS peer_check_nonce,
              own.confirmed_at AS own_confirmed_at,
              peer.confirmed_at AS peer_confirmed_at,
              COALESCE(LEAST(registration.expires_at, bundle.expires_at), registration.expires_at) AS expires_at,
              bundle.session_id,
              bundle.initiator_user_id,
              bundle.recipient_user_id,
              bundle.share_count,
              bundle.stamp_count,
              bundle.bundle_sequence,
              bundle.state AS bundle_state,
              EXISTS (
                SELECT 1
                FROM stamp_helper_attachment_claims pending_claim
                WHERE pending_claim.registration_id = registration.id
                  AND pending_claim.approved_at IS NULL
                  AND pending_claim.expires_at > $2
              ) AS has_pending_claim
       FROM stamp_helper_registrations registration
       LEFT JOIN stamp_helper_sides own
         ON own.helper_registration_id = registration.id
       LEFT JOIN stamp_helper_pairs pair ON pair.id = own.pair_id
       LEFT JOIN stamp_bundles bundle ON bundle.id = pair.bundle_id
       LEFT JOIN stamp_helper_sides peer
         ON peer.pair_id = own.pair_id AND peer.role <> own.role
       LEFT JOIN stamp_helper_registrations peer_registration
         ON peer_registration.id = peer.helper_registration_id
       WHERE registration.access_token_hash = $1
         AND registration.expires_at > $2
         -- Protocol v3 only: a v3 helper has a check commitment until it is
         -- attached to a v3 bundle, which may then delete the commitment.
         AND (
           registration.check_commitment IS NOT NULL OR
           bundle.protocol_version = ${PROTOCOL_VERSION}
         )`,
      [tokenHash, new Date(nowMs).toISOString()]
    );
    return result.rows[0] ? mapHelperStatusRow(result.rows[0]) : null;
  }

  async getHelperCheckCommitment(
    tokenHash: string,
    nowMs: number
  ): Promise<StoredStampHelperCheckCommitment | null> {
    const result = await this.pool.query<{
      hpke_public_key: string;
      check_commitment: string;
    }>(
      `SELECT hpke_public_key, check_commitment
       FROM stamp_helper_registrations
       WHERE access_token_hash = $1
         AND expires_at > $2
         AND check_commitment IS NOT NULL`,
      [tokenHash, new Date(nowMs).toISOString()]
    );
    const row = result.rows[0];
    return row
      ? { hpkePublicKey: row.hpke_public_key, checkCommitment: row.check_commitment }
      : null;
  }

  /**
   * Stores this helper's check nonce. The service has already checked that
   * the nonce opens the helper's commitment. A nonce is only accepted once
   * the pair's key exchange is fixed, and never changes after that: sending
   * the same nonce again succeeds, a different one is refused.
   */
  async revealCheckNonce(
    tokenHash: string,
    checkNonce: string,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      // Same lock as confirmHelper and abortHelper, so a reveal never lands
      // in a bundle that another helper just stopped.
      await lockBundleForHelper(client, tokenHash);
      const revealed = await client.query(
        `UPDATE stamp_helper_registrations registration
         SET check_nonce = COALESCE(registration.check_nonce, $2),
             check_revealed_at = COALESCE(registration.check_revealed_at, NOW())
         FROM stamp_helper_sides side,
              stamp_helper_pairs pair,
              stamp_bundles bundle
         WHERE registration.access_token_hash = $1
           AND side.helper_registration_id = registration.id
           AND pair.id = side.pair_id
           AND bundle.id = pair.bundle_id
           AND registration.expires_at > $3
           AND registration.check_commitment IS NOT NULL
           AND pair.state IN ('paired', 'confirmed')
           AND pair.hpke_encapsulation IS NOT NULL
           AND bundle.state = 'pairing'
           AND bundle.expires_at > $3
           AND bundle.protocol_version = ${PROTOCOL_VERSION}
           AND (
             registration.check_nonce IS NULL OR
             registration.check_nonce = $2
           )
         RETURNING registration.id`,
        [tokenHash, checkNonce, new Date(nowMs).toISOString()]
      );
      if (!revealed.rowCount) {
        await client.query("ROLLBACK");
        return null;
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
    return this.getHelperStatus(tokenHash, nowMs);
  }

  async confirmHelper(
    tokenHash: string,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      // Helper changes to one bundle must run one at a time. Otherwise two
      // helpers confirming together each count only their own side, so the
      // pair (or the last pair of the bundle) never becomes confirmed and the
      // bundle is stuck in pairing. Under READ COMMITTED, every statement after
      // this lock sees whatever the previous confirmation committed.
      await lockBundleForHelper(client, tokenHash);
      const confirmed = await client.query(
        `UPDATE stamp_helper_sides side
         SET confirmed_at = COALESCE(side.confirmed_at, NOW())
         FROM stamp_helper_registrations registration
         WHERE registration.access_token_hash = $1
           AND registration.id = side.helper_registration_id
           AND registration.expires_at > $2
           AND EXISTS (
             SELECT 1
             FROM stamp_helper_pairs pair
             JOIN stamp_bundles bundle ON bundle.id = pair.bundle_id
             WHERE pair.id = side.pair_id
               AND bundle.expires_at > $2
               AND bundle.state IN ('pairing', 'ready')
               AND bundle.protocol_version = ${PROTOCOL_VERSION}
               AND (
                 -- A repeated confirmation after both helpers confirmed.
                 -- The pair's keys are deleted by then, so the checks
                 -- below no longer apply; nothing changes.
                 pair.state = 'confirmed' OR (
                   pair.state = 'paired'
                   AND pair.hpke_encapsulation IS NOT NULL
                   -- Both helpers must have revealed their check nonces,
                   -- so both people could compare their check codes.
                   AND NOT EXISTS (
                     SELECT 1
                     FROM stamp_helper_sides pair_side
                     LEFT JOIN stamp_helper_registrations pair_registration
                       ON pair_registration.id = pair_side.helper_registration_id
                     WHERE pair_side.pair_id = pair.id
                       AND pair_registration.check_nonce IS NULL
                   )
                 )
               )
           )
         RETURNING side.pair_id`,
        [tokenHash, new Date(nowMs).toISOString()]
      );
      if (!confirmed.rowCount) {
        await client.query("ROLLBACK");
        return null;
      }

      const pairId = (confirmed.rows[0] as { pair_id: string }).pair_id;
      await client.query(
        `UPDATE stamp_helper_pairs pair
         SET state = 'confirmed'
         WHERE pair.id = $1
           AND pair.state = 'paired'
           AND 2 = (
             SELECT COUNT(*)
             FROM stamp_helper_sides side
             WHERE side.pair_id = pair.id
               AND side.confirmed_at IS NOT NULL
           )`,
        [pairId]
      );
      // Both people saw matching codes and both phones hold their numbers,
      // so the relay no longer needs this pair's key exchange. Same
      // transaction: no one ever reads a confirmed pair that still has keys.
      await wipePairKeys(
        client,
        "pair.id = $1 AND pair.state = 'confirmed'",
        [pairId]
      );
      const ready = await client.query<BookStampsBundleRow>(
        `UPDATE stamp_bundles bundle
         SET state = 'ready'
         FROM stamp_helper_pairs current_pair
         WHERE current_pair.id = $1
           AND current_pair.bundle_id = bundle.id
           AND bundle.state = 'pairing'
           AND NOT EXISTS (
             SELECT 1
             FROM stamp_helper_pairs pair
             WHERE pair.bundle_id = bundle.id
               AND pair.state <> 'confirmed'
           )
         RETURNING bundle.id, bundle.initiator_user_id,
                   bundle.recipient_user_id, bundle.stamp_count`,
        [pairId]
      );
      // The stamps of the book exist from the moment it is ready.
      if (ready.rows[0]) {
        await insertBookStamps(client, ready.rows[0]);
      }
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
    return this.getHelperStatus(tokenHash, nowMs);
  }

  /**
   * Fails the whole bundle this helper belongs to, so every helper of it
   * stops. Allowed while the bundle is being set up; stopping an already
   * failed bundle again succeeds without changing it.
   */
  async abortHelper(
    tokenHash: string,
    reason: StampHelperAbortReason,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      // Bundle first, like confirmHelper: an abort and a confirmation of the
      // same bundle run one at a time, so the bundle ends either failed or
      // ready, never both.
      // No check_commitment test here: a v3 bundle only ever takes v3
      // helpers, and a stopped bundle has already deleted their commitments.
      const locked = await client.query<{
        id: string;
        state: StampBundleDescriptor["state"];
      }>(
        `SELECT bundle.id, bundle.state
         FROM stamp_helper_registrations registration
         JOIN stamp_helper_sides side
           ON side.helper_registration_id = registration.id
         JOIN stamp_helper_pairs pair ON pair.id = side.pair_id
         JOIN stamp_bundles bundle ON bundle.id = pair.bundle_id
         WHERE registration.access_token_hash = $1
           AND registration.expires_at > $2
           AND bundle.protocol_version = ${PROTOCOL_VERSION}
         FOR UPDATE OF bundle`,
        [tokenHash, new Date(nowMs).toISOString()]
      );
      const bundle = locked.rows[0];
      if (
        !bundle ||
        (bundle.state !== "proposed" &&
          bundle.state !== "pairing" &&
          bundle.state !== "failed")
      ) {
        await client.query("ROLLBACK");
        return null;
      }
      await client.query(
        `UPDATE stamp_bundles
         SET state = 'failed',
             failed_reason = $2,
             finished_at = NOW()
         WHERE id = $1
           AND state IN ('proposed', 'pairing')`,
        [bundle.id, reason]
      );
      // A stopped stamp is never used, so none of its key exchanges are
      // needed. Every helper of it now reports "failed".
      await wipePairKeys(client, "pair.bundle_id = $1", [bundle.id]);
      await client.query("COMMIT");
    } catch (error) {
      await client.query("ROLLBACK");
      throw error;
    } finally {
      client.release();
    }
    return this.getHelperStatus(tokenHash, nowMs);
  }

  async consumeStampAndStoreMessage(
    message: SignedStampCiphertextMessage
  ): Promise<StampSendResult> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      // Sends on one book run one at a time, so when two sends use the last
      // two stamps together, the second one sees the first and marks the
      // book consumed. The stamp UPDATE below is what makes a stamp single
      // use: under READ COMMITTED it re-reads the row after any concurrent
      // send on the same stamp commits, and then matches nothing.
      const locked = await client.query<
        BookStampsBundleRow & { conversation_id: string; state: StampBundleDescriptor["state"] }
      >(
        `SELECT id, conversation_id, initiator_user_id, recipient_user_id,
                stamp_count, state
         FROM stamp_bundles
         WHERE id = $1
           AND protocol_version = $2
         FOR UPDATE`,
        [message.bundleId, message.version]
      );
      const bundle = locked.rows[0];
      const refuse = async (reason: StampSendRefusal): Promise<StampSendResult> => {
        await client.query("ROLLBACK");
        return { accepted: false, reason };
      };
      // No setup window here: a ready book lasts until every stamp is used.
      if (
        !bundle ||
        bundle.state !== "ready" ||
        bundle.conversation_id !== message.conversationId ||
        message.senderUserId === message.recipientUserId ||
        ![bundle.initiator_user_id, bundle.recipient_user_id].includes(message.senderUserId) ||
        ![bundle.initiator_user_id, bundle.recipient_user_id].includes(message.recipientUserId)
      ) {
        return refuse("unavailable");
      }
      if (message.stampIndex >= bundle.stamp_count) {
        return refuse("not_in_book");
      }
      const direction = stampDirection(
        {
          initiatorUserId: bundle.initiator_user_id,
          recipientUserId: bundle.recipient_user_id
        },
        message.stampIndex
      );
      if (
        direction.senderUserId !== message.senderUserId ||
        direction.recipientUserId !== message.recipientUserId
      ) {
        return refuse("wrong_direction");
      }
      // A book made ready before stamp rows existed gets them now: a book of
      // stamp_count stamps, which is 1 for those books.
      await insertBookStamps(client, bundle);
      const consumed = await client.query(
        `UPDATE stamp_book_stamps
         SET consumed_at = NOW(),
             message_id = $3
         WHERE bundle_id = $1
           AND stamp_index = $2
           AND sender_user_id = $4
           AND recipient_user_id = $5
           AND consumed_at IS NULL
         RETURNING stamp_index`,
        [
          message.bundleId,
          message.stampIndex,
          message.messageId,
          message.senderUserId,
          message.recipientUserId
        ]
      );
      if (!consumed.rowCount) {
        return refuse("used");
      }
      await client.query(
        `INSERT INTO stamp_messages (
           id, version, conversation_id, bundle_id, stamp_index,
           sender_user_id, recipient_user_id, ciphertext,
           sender_signing_key_id, signature, client_created_at
         ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`,
        [
          message.messageId,
          message.version,
          message.conversationId,
          message.bundleId,
          message.stampIndex,
          message.senderUserId,
          message.recipientUserId,
          message.ciphertext,
          message.senderSigningKeyId,
          message.signature,
          new Date(message.createdAtMs).toISOString()
        ]
      );
      // The book is finished once its last stamp is used.
      await client.query(
        `UPDATE stamp_bundles
         SET state = 'consumed',
             consumed_at = NOW(),
             finished_at = NOW()
         WHERE id = $1
           AND state = 'ready'
           AND NOT EXISTS (
             SELECT 1
             FROM stamp_book_stamps stamp
             WHERE stamp.bundle_id = $1
               AND stamp.consumed_at IS NULL
           )`,
        [message.bundleId]
      );
      await client.query("COMMIT");
      return { accepted: true };
    } catch (error) {
      await client.query("ROLLBACK");
      if (isDuplicateMessageId(error)) {
        return { accepted: false, reason: "duplicate_message_id" };
      }
      throw error;
    } finally {
      client.release();
    }
  }

  async getPendingMessages(userId: string): Promise<SignedStampCiphertextMessage[]> {
    const result = await this.pool.query<MessageRow>(
      `SELECT version, id, conversation_id, bundle_id, stamp_index,
              sender_user_id, recipient_user_id, ciphertext,
              client_created_at, sender_signing_key_id, signature
       FROM stamp_messages
       WHERE recipient_user_id = $1
         AND acknowledged_at IS NULL
         AND version = ${PROTOCOL_VERSION}
       ORDER BY accepted_at ASC`,
      [userId]
    );
    return result.rows.map(mapMessageRow);
  }

  /**
   * The recipient has the message, so the relay deletes it. Single use does
   * not depend on this row: its stamp stays used in stamp_book_stamps.
   */
  async acknowledgeMessage(messageId: string, userId: string): Promise<boolean> {
    const deleted = await this.pool.query(
      `DELETE FROM stamp_messages
       WHERE id = $1 AND recipient_user_id = $2
       RETURNING id`,
      [messageId, userId]
    );
    if (deleted.rowCount) {
      return true;
    }
    // A repeated acknowledgement. The message is gone, but the stamp it used
    // still names it (or, before stamp books, the bundle).
    const consumed = await this.pool.query(
      `SELECT 1
       FROM stamp_book_stamps
       WHERE message_id = $1 AND recipient_user_id = $2
       UNION ALL
       SELECT 1
       FROM stamp_bundles
       WHERE consumed_message_id = $1 AND recipient_user_id = $2`,
      [messageId, userId]
    );
    return Boolean(consumed.rowCount);
  }

  private async insertPair(
    client: PoolClient,
    bundleId: string,
    pair: StampPairCreateRecord
  ): Promise<void> {
    await client.query(
      `INSERT INTO stamp_helper_pairs (id, bundle_id, share_index)
       VALUES ($1, $2, $3)`,
      [pair.pairId, bundleId, pair.shareIndex]
    );
    await client.query(
      `INSERT INTO stamp_helper_sides (pair_id, role)
       VALUES ($1, 'initiator'), ($1, 'recipient')`,
      [pair.pairId]
    );
  }

  private async queryBundle(
    bundleId: string,
    userId?: string
  ): Promise<StampBundleDescriptor | null> {
    const values: string[] = [bundleId];
    const userClause = userId
      ? "AND (initiator_user_id = $2 OR recipient_user_id = $2)"
      : "";
    if (userId) values.push(userId);
    const result = await this.pool.query<BundleRow>(
      `SELECT ${BUNDLE_COLUMNS}
       FROM stamp_bundles
       WHERE id = $1
         AND protocol_version = ${PROTOCOL_VERSION}
         ${userClause}`,
      values
    );
    return result.rows[0] ? mapBundleRow(result.rows[0]) : null;
  }
}

/**
 * Deletes the key exchange of the pairs matched by `pairFilter` (a condition
 * on `pair`): the HPKE encapsulation, both helpers' public keys, their check
 * commitments and check nonces. Ids, roles, states and timestamps stay, so
 * helpers can keep polling and repeat a confirmation. Call it only for pairs
 * whose helpers will report "confirmed" or "failed" from now on: a helper
 * phone treats a value that disappears in any other state as tampering.
 * Returns how many pairs matched.
 */
export async function wipePairKeys(
  client: Pool | PoolClient,
  pairFilter: string,
  values: unknown[]
): Promise<number> {
  const result = await client.query<{ pairs: number }>(
    `WITH target AS (
       SELECT pair.id
       FROM stamp_helper_pairs pair
       WHERE ${pairFilter}
     ),
     wiped_registrations AS (
       UPDATE stamp_helper_registrations registration
       SET hpke_public_key = NULL,
           check_commitment = NULL,
           check_nonce = NULL
       FROM stamp_helper_sides side
       WHERE side.pair_id IN (SELECT id FROM target)
         AND side.helper_registration_id = registration.id
         AND (
           registration.hpke_public_key IS NOT NULL OR
           registration.check_commitment IS NOT NULL OR
           registration.check_nonce IS NOT NULL
         )
       RETURNING registration.id
     ),
     wiped_sides AS (
       UPDATE stamp_helper_sides side
       SET hpke_public_key = NULL
       WHERE side.pair_id IN (SELECT id FROM target)
         AND side.hpke_public_key IS NOT NULL
       RETURNING side.pair_id
     ),
     wiped_pairs AS (
       UPDATE stamp_helper_pairs pair
       SET hpke_encapsulation = NULL
       WHERE pair.id IN (SELECT id FROM target)
         AND pair.hpke_encapsulation IS NOT NULL
       RETURNING pair.id
     )
     SELECT COUNT(*)::INTEGER AS pairs FROM target`,
    values
  );
  return result.rows[0]?.pairs ?? 0;
}

interface BookStampsBundleRow {
  id: string;
  initiator_user_id: string;
  recipient_user_id: string;
  stamp_count: number;
}

/**
 * Makes the stamp rows of a ready book: one per stamp, each with the sender
 * and recipient the protocol's direction rule gives it. Rows that exist are
 * left alone. Call inside the transaction that holds the bundle's lock.
 */
async function insertBookStamps(
  client: PoolClient,
  bundle: BookStampsBundleRow
): Promise<void> {
  const people = {
    initiatorUserId: bundle.initiator_user_id,
    recipientUserId: bundle.recipient_user_id
  };
  const indexes: number[] = [];
  const senders: string[] = [];
  const recipients: string[] = [];
  for (let stampIndex = 0; stampIndex < bundle.stamp_count; stampIndex += 1) {
    const direction = stampDirection(people, stampIndex);
    indexes.push(stampIndex);
    senders.push(direction.senderUserId);
    recipients.push(direction.recipientUserId);
  }
  await client.query(
    `INSERT INTO stamp_book_stamps (
       bundle_id, stamp_index, sender_user_id, recipient_user_id
     )
     SELECT $1, stamp.stamp_index, stamp.sender_user_id, stamp.recipient_user_id
     FROM unnest($2::SMALLINT[], $3::TEXT[], $4::TEXT[])
       AS stamp(stamp_index, sender_user_id, recipient_user_id)
     ON CONFLICT (bundle_id, stamp_index) DO NOTHING`,
    [bundle.id, indexes, senders, recipients]
  );
}

async function lockBundleForHelper(
  client: PoolClient,
  tokenHash: string
): Promise<void> {
  await client.query(
    `SELECT bundle.id
     FROM stamp_helper_registrations registration
     JOIN stamp_helper_sides side
       ON side.helper_registration_id = registration.id
     JOIN stamp_helper_pairs pair ON pair.id = side.pair_id
     JOIN stamp_bundles bundle ON bundle.id = pair.bundle_id
     WHERE registration.access_token_hash = $1
     FOR UPDATE OF bundle`,
    [tokenHash]
  );
}

function mapBundleRow(row: BundleRow): StampBundleDescriptor {
  return {
    version: STAMP_PROTOCOL_VERSION,
    sessionId: row.session_id,
    bundleId: row.id,
    initiatorUserId: row.initiator_user_id,
    recipientUserId: row.recipient_user_id,
    shareCount: row.share_count,
    stampCount: row.stamp_count,
    bundleSequence: row.bundle_sequence,
    createdAtMs: row.created_at.getTime(),
    state: row.state
  };
}

function mapStoredClaimRow(
  row: ClaimRow,
  nowMs: number
): StoredStampHelperClaim {
  return {
    claimId: row.claim_id,
    pairId: row.pair_id,
    bundleId: row.bundle_id,
    shareIndex: row.share_index,
    role: row.role,
    state: row.helper_confirmed_at
      ? "completed"
      : row.approved_at
        ? "approved"
      : row.expires_at.getTime() <= nowMs || row.registration_attached_at !== null
        ? "expired"
        : "pending",
    expiresAtMs: row.expires_at.getTime()
  };
}

function mapHelperStatusRow(row: HelperStatusRow): StampHelperStatus {
  const attached = row.pair_id !== null;
  // Not the peer's key: that is deleted once the pair is confirmed, and a
  // confirmed pair must keep reporting "confirmed", never "waiting".
  const hasPeer = row.peer_joined;
  const state: StampHelperStatus["state"] = !attached
    ? row.has_pending_claim
      ? "waiting_for_code"
      : "waiting_for_scan"
    : row.bundle_state === "failed"
      ? "failed"
      : !hasPeer
        ? "waiting_for_partner"
        : row.pair_state === "confirmed"
          ? "confirmed"
          : "paired";
  const shareContext =
    row.session_id &&
    row.bundle_id &&
    row.initiator_user_id &&
    row.recipient_user_id &&
    row.share_index !== null &&
    row.share_count !== null &&
    row.bundle_sequence !== null
      ? {
          version: STAMP_PROTOCOL_VERSION,
          sessionId: row.session_id,
          bundleId: row.bundle_id,
          initiatorUserId: row.initiator_user_id,
          recipientUserId: row.recipient_user_id,
          shareIndex: row.share_index,
          shareCount: row.share_count,
          bundleSequence: row.bundle_sequence
        }
      : null;
  return {
    version: STAMP_PROTOCOL_VERSION,
    registrationId: row.registration_id,
    state,
    pairId: row.pair_id,
    bundleId: row.bundle_id,
    shareIndex: row.share_index,
    role: row.role,
    shareContext,
    stampCount: attached ? row.stamp_count : null,
    ownHpkePublicKey: row.own_public_key,
    peerHpkePublicKey: row.peer_public_key,
    hpkeEncapsulation: row.hpke_encapsulation,
    peerCheckCommitment: row.peer_check_commitment,
    peerCheckNonce: row.peer_check_nonce,
    ownCheckNonceRevealed: row.own_check_nonce_revealed,
    ownConfirmed: row.own_confirmed_at !== null,
    peerConfirmed: row.peer_confirmed_at !== null,
    expiresAtMs: row.expires_at.getTime()
  };
}

function mapMessageRow(row: MessageRow): SignedStampCiphertextMessage {
  return {
    version: row.version,
    messageId: row.id,
    conversationId: row.conversation_id,
    bundleId: row.bundle_id,
    stampIndex: row.stamp_index,
    senderUserId: row.sender_user_id,
    recipientUserId: row.recipient_user_id,
    ciphertext: row.ciphertext,
    createdAtMs: row.client_created_at.getTime(),
    senderSigningKeyId: row.sender_signing_key_id,
    signature: row.signature
  };
}
