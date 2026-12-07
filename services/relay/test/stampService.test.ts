import { createHash } from "node:crypto";

import { ed25519 } from "@noble/curves/ed25519";
import {
  CHECK_NONCE_BYTES,
  computeCheckCommitment,
  stampDirection,
  HELPER_ENCAPSULATION_BYTES,
  HELPER_PUBLIC_KEY_BYTES,
  signStampCiphertextMessage,
  stampHelperQrPayloadSchema,
  STAMP_PROTOCOL_VERSION,
  type SignedStampCiphertextMessage,
  type StampBundleDescriptor,
  type StampHelperAbortReason,
  type StampHelperRole,
  type StampHelperSlot,
  type StampHelperStatus
} from "@sibyl/protocol";
import {
  HelperCryptoSession,
  HelperPairing,
  type PairingAction
} from "@sibyl/protocol/helper";
import { describe, expect, it } from "vitest";

import type {
  CreateStampBundleRecord,
  CreateStampHelperClaimRecord,
  RegisterStampHelperRecord,
  StampRelayRepository,
  StampSendResult,
  StoredStampBook,
  StoredStampHelperCheckCommitment,
  StoredStampHelperClaim
} from "../src/services/stampRepository.js";
import { StampService } from "../src/services/stampService.js";
import type { AuthContext } from "../src/types/domain.js";

const NOW_MS = 1_750_000_000_000;
const ALICE_AUTH: AuthContext = {
  userId: "alice",
  username: "alice",
  deviceId: "alice_device"
};
const BOB_AUTH: AuthContext = {
  userId: "bob",
  username: "bob",
  deviceId: "bob_device"
};

interface MemoryRegistration extends RegisterStampHelperRecord {
  attached: boolean;
  checkNonce: string | null;
  revealed: boolean;
  /** Key, commitment and nonce deleted, as wipePairKeys does. */
  wiped: boolean;
}

interface MemorySide {
  role: StampHelperRole;
  registrationId: string | null;
  confirmed: boolean;
}

interface MemoryPair {
  pairId: string;
  bundleId: string;
  shareIndex: number;
  state: "waiting" | "paired" | "confirmed";
  hpkeEncapsulation: string | null;
  sides: Record<StampHelperRole, MemorySide>;
}

interface MemoryClaim {
  claimId: string;
  registrationId: string;
  pairId: string;
  bundleId: string;
  shareIndex: number;
  role: StampHelperRole;
  userId: string;
  linkCodeHash: string;
  expiresAtMs: number;
  approved: boolean;
}

/** Mirrors the rules of PostgresStampRelayRepository without a database. */
class MemoryStampRepository implements StampRelayRepository {
  readonly bundles = new Map<string, StampBundleDescriptor>();
  readonly failedReasons = new Map<string, StampHelperAbortReason>();
  readonly records: CreateStampBundleRecord[] = [];
  readonly registrations = new Map<string, MemoryRegistration>();
  readonly claims = new Map<string, MemoryClaim>();
  readonly pairs = new Map<string, MemoryPair>();
  readonly messages = new Map<string, SignedStampCiphertextMessage>();
  /** "bundle:stamp" to the message that used it; kept after the message. */
  readonly consumedBy = new Map<string, SignedStampCiphertextMessage>();

  constructor(private readonly nowMs: number) {}

  async createBundle(input: CreateStampBundleRecord): Promise<StampBundleDescriptor> {
    this.records.push(structuredClone(input));
    const descriptor: StampBundleDescriptor = {
      version: STAMP_PROTOCOL_VERSION,
      sessionId: input.sessionId,
      bundleId: input.bundleId,
      initiatorUserId: input.initiatorUserId,
      recipientUserId: input.recipientUserId,
      shareCount: input.shareCount,
      stampCount: input.stampCount,
      bundleSequence: 0,
      createdAtMs: this.nowMs,
      state: "proposed"
    };
    this.bundles.set(input.bundleId, descriptor);
    for (const pair of input.pairs) {
      this.pairs.set(pair.pairId, {
        pairId: pair.pairId,
        bundleId: input.bundleId,
        shareIndex: pair.shareIndex,
        state: "waiting",
        hpkeEncapsulation: null,
        sides: {
          initiator: { role: "initiator", registrationId: null, confirmed: false },
          recipient: { role: "recipient", registrationId: null, confirmed: false }
        }
      });
    }
    return descriptor;
  }

  async getBundleForUser(bundleId: string, userId: string): Promise<StampBundleDescriptor | null> {
    const bundle = this.bundles.get(bundleId);
    return bundle &&
      (bundle.initiatorUserId === userId || bundle.recipientUserId === userId)
      ? bundle
      : null;
  }

  async getBundleById(bundleId: string): Promise<StampBundleDescriptor | null> {
    return this.bundles.get(bundleId) ?? null;
  }

  async getLatestSetupForConversationAndUser(
    conversationId: string,
    userId: string,
    nowMs: number
  ): Promise<StampBundleDescriptor | null> {
    const record = [...this.records]
      .reverse()
      .find(
        (item) =>
          item.conversationId === conversationId &&
          (item.initiatorUserId === userId || item.recipientUserId === userId) &&
          item.expiresAtMs > nowMs &&
          ["proposed", "pairing"].includes(this.bundles.get(item.bundleId)!.state)
      );
    return record ? this.bundles.get(record.bundleId) ?? null : null;
  }

  async listReadyStampBooks(
    conversationId: string,
    userId: string
  ): Promise<StoredStampBook[]> {
    return this.records
      .filter(
        (item) =>
          item.conversationId === conversationId &&
          (item.initiatorUserId === userId || item.recipientUserId === userId) &&
          this.bundles.get(item.bundleId)!.state === "ready"
      )
      .map((item) => ({
        descriptor: this.bundles.get(item.bundleId)!,
        usedStampIndexes: Array.from(
          { length: item.stampCount },
          (_, index) => index
        ).filter((index) => this.consumedBy.has(`${item.bundleId}:${index}`))
      }));
  }

  async getHelperSlots(
    bundleId: string,
    role: StampHelperRole
  ): Promise<StampHelperSlot[]> {
    return [...this.pairs.values()]
      .filter((pair) => pair.bundleId === bundleId)
      .sort((a, b) => a.shareIndex - b.shareIndex)
      .map((pair) => this.slot(pair, role));
  }

  async getCompletedShareIndexes(
    bundleId: string,
    role: StampHelperRole
  ): Promise<number[]> {
    return [...this.pairs.values()]
      .filter(
        (pair) => pair.bundleId === bundleId && pair.sides[role].confirmed
      )
      .map((pair) => pair.shareIndex)
      .sort((a, b) => a - b);
  }

  async registerHelper(input: RegisterStampHelperRecord): Promise<void> {
    this.registrations.set(input.registrationId, {
      ...input,
      attached: false,
      checkNonce: null,
      revealed: false,
      wiped: false
    });
  }

  async createAttachmentClaim(
    input: CreateStampHelperClaimRecord
  ): Promise<StoredStampHelperClaim | null> {
    const pair = this.pairs.get(input.pairId);
    const bundle = this.bundles.get(input.bundleId);
    const registration = this.registrations.get(input.registrationId);
    if (
      !pair || !bundle || pair.bundleId !== bundle.bundleId || !registration ||
      registration.expiresAtMs <= input.nowMs || registration.attached ||
      this.expiresAt(bundle.bundleId) <= input.nowMs ||
      (bundle.state !== "proposed" && bundle.state !== "pairing")
    ) {
      return null;
    }
    const role = bundle.initiatorUserId === input.userId
      ? "initiator"
      : bundle.recipientUserId === input.userId
        ? "recipient"
        : null;
    if (!role || pair.sides[role].registrationId) {
      return null;
    }
    if (
      [...this.claims.values()].some(
        (claim) =>
          claim.registrationId === registration.registrationId &&
          claim.linkCodeHash === input.linkCodeHash
      )
    ) {
      return null;
    }
    const claim: MemoryClaim = {
      claimId: input.claimId,
      registrationId: input.registrationId,
      pairId: input.pairId,
      bundleId: input.bundleId,
      shareIndex: pair.shareIndex,
      role,
      userId: input.userId,
      linkCodeHash: input.linkCodeHash,
      expiresAtMs: Math.min(registration.expiresAtMs, this.expiresAt(bundle.bundleId)),
      approved: false
    };
    this.claims.set(claim.claimId, claim);
    return this.storedClaim(claim, input.nowMs);
  }

  async getAttachmentClaim(
    claimId: string,
    userId: string,
    nowMs: number
  ): Promise<StoredStampHelperClaim | null> {
    const claim = this.claims.get(claimId);
    return claim && claim.userId === userId ? this.storedClaim(claim, nowMs) : null;
  }

  async approveAttachmentClaim(
    tokenHash: string,
    linkCodeHash: string,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const access = this.findRegistration(tokenHash);
    if (!access || access.registration.attached) return null;
    const claim = [...this.claims.values()].find(
      (item) =>
        item.registrationId === access.registration.registrationId &&
        item.linkCodeHash === linkCodeHash &&
        !item.approved &&
        item.expiresAtMs > nowMs
    );
    if (!claim) return null;
    const pair = this.pairs.get(claim.pairId)!;
    const bundle = this.bundles.get(pair.bundleId)!;
    if (
      pair.sides[claim.role].registrationId ||
      (bundle.state !== "proposed" && bundle.state !== "pairing")
    ) {
      return null;
    }
    pair.sides[claim.role].registrationId = access.registration.registrationId;
    access.registration.attached = true;
    claim.approved = true;
    if (pair.sides.initiator.registrationId && pair.sides.recipient.registrationId) {
      pair.state = "paired";
    }
    if (bundle.state === "proposed") {
      this.bundles.set(bundle.bundleId, { ...bundle, state: "pairing" });
    }
    return this.status(access.registration, pair, pair.sides[claim.role]);
  }

  async getHelperStatus(tokenHash: string, nowMs: number): Promise<StampHelperStatus | null> {
    const access = this.findRegistration(tokenHash);
    if (!access || access.registration.expiresAtMs <= nowMs) {
      return null;
    }
    return this.status(access.registration, access.pair, access.side);
  }

  async getHelperCheckCommitment(
    tokenHash: string,
    nowMs: number
  ): Promise<StoredStampHelperCheckCommitment | null> {
    const access = this.findRegistration(tokenHash);
    if (!access || access.registration.expiresAtMs <= nowMs || access.registration.wiped) {
      return null;
    }
    return {
      hpkePublicKey: access.registration.hpkePublicKey,
      checkCommitment: access.registration.checkCommitment
    };
  }

  async publishHpkeEncapsulation(
    tokenHash: string,
    hpkeEncapsulation: string,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const access = this.findRegistration(tokenHash);
    if (
      !access?.pair || !access.side || access.side.role !== "initiator" ||
      access.pair.state !== "paired" || access.registration.expiresAtMs <= nowMs ||
      this.bundles.get(access.pair.bundleId)!.state !== "pairing" ||
      (access.pair.hpkeEncapsulation !== null &&
        access.pair.hpkeEncapsulation !== hpkeEncapsulation)
    ) {
      return null;
    }
    access.pair.hpkeEncapsulation = hpkeEncapsulation;
    return this.status(access.registration, access.pair, access.side);
  }

  async revealCheckNonce(
    tokenHash: string,
    checkNonce: string,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const access = this.findRegistration(tokenHash);
    if (
      !access?.pair || !access.side || access.pair.state === "waiting" ||
      !access.pair.hpkeEncapsulation || access.registration.expiresAtMs <= nowMs ||
      this.bundles.get(access.pair.bundleId)!.state !== "pairing" ||
      this.expiresAt(access.pair.bundleId) <= nowMs ||
      access.registration.wiped ||
      (access.registration.checkNonce !== null &&
        access.registration.checkNonce !== checkNonce)
    ) {
      return null;
    }
    access.registration.checkNonce = checkNonce;
    access.registration.revealed = true;
    return this.status(access.registration, access.pair, access.side);
  }

  async confirmHelper(tokenHash: string, nowMs: number): Promise<StampHelperStatus | null> {
    const access = this.findRegistration(tokenHash);
    if (!access?.pair || !access.side || access.registration.expiresAtMs <= nowMs) {
      return null;
    }
    const bundle = this.bundles.get(access.pair.bundleId)!;
    if (bundle.state !== "pairing" && bundle.state !== "ready") {
      return null;
    }
    // A repeat after both confirmed: the keys are gone, nothing changes.
    if (access.pair.state === "confirmed") {
      return this.status(access.registration, access.pair, access.side);
    }
    const bothRevealed = Object.values(access.pair.sides).every((side) =>
      side.registrationId
        ? this.registrations.get(side.registrationId)!.checkNonce !== null
        : false
    );
    if (access.pair.state !== "paired" || !access.pair.hpkeEncapsulation || !bothRevealed) {
      return null;
    }
    access.side.confirmed = true;
    if (access.pair.sides.initiator.confirmed && access.pair.sides.recipient.confirmed) {
      access.pair.state = "confirmed";
      this.wipe(access.pair);
    }
    const bundlePairs = [...this.pairs.values()].filter(
      (pair) => pair.bundleId === bundle.bundleId
    );
    if (
      bundle.state === "pairing" &&
      bundlePairs.every((pair) => pair.state === "confirmed")
    ) {
      this.bundles.set(bundle.bundleId, { ...bundle, state: "ready" });
    }
    return this.status(access.registration, access.pair, access.side);
  }

  async abortHelper(
    tokenHash: string,
    reason: StampHelperAbortReason,
    nowMs: number
  ): Promise<StampHelperStatus | null> {
    const access = this.findRegistration(tokenHash);
    if (!access?.pair || !access.side || access.registration.expiresAtMs <= nowMs) {
      return null;
    }
    const bundle = this.bundles.get(access.pair.bundleId)!;
    if (bundle.state === "proposed" || bundle.state === "pairing") {
      this.bundles.set(bundle.bundleId, { ...bundle, state: "failed" });
      this.failedReasons.set(bundle.bundleId, reason);
    } else if (bundle.state !== "failed") {
      return null;
    }
    for (const pair of this.pairs.values()) {
      if (pair.bundleId === bundle.bundleId) this.wipe(pair);
    }
    return this.status(access.registration, access.pair, access.side);
  }

  async consumeStampAndStoreMessage(
    message: SignedStampCiphertextMessage
  ): Promise<StampSendResult> {
    const bundle = this.bundles.get(message.bundleId);
    const people = bundle ? [bundle.initiatorUserId, bundle.recipientUserId] : [];
    if (
      !bundle || bundle.state !== "ready" ||
      message.senderUserId === message.recipientUserId ||
      !people.includes(message.senderUserId) ||
      !people.includes(message.recipientUserId)
    ) {
      return { accepted: false, reason: "unavailable" };
    }
    if (message.stampIndex >= bundle.stampCount) {
      return { accepted: false, reason: "not_in_book" };
    }
    if (stampDirection(bundle, message.stampIndex).senderUserId !== message.senderUserId) {
      return { accepted: false, reason: "wrong_direction" };
    }
    const key = `${bundle.bundleId}:${message.stampIndex}`;
    if (this.consumedBy.has(key)) {
      return { accepted: false, reason: "used" };
    }
    this.consumedBy.set(key, message);
    this.messages.set(message.messageId, message);
    const allUsed = Array.from({ length: bundle.stampCount }, (_, index) => index).every(
      (index) => this.consumedBy.has(`${bundle.bundleId}:${index}`)
    );
    if (allUsed) {
      this.bundles.set(bundle.bundleId, { ...bundle, state: "consumed" });
    }
    return { accepted: true };
  }

  async getPendingMessages(userId: string): Promise<SignedStampCiphertextMessage[]> {
    return [...this.messages.values()].filter(
      (message) => message.recipientUserId === userId
    );
  }

  async acknowledgeMessage(messageId: string, userId: string): Promise<boolean> {
    const message = this.messages.get(messageId);
    if (message && message.recipientUserId === userId) {
      this.messages.delete(messageId);
      return true;
    }
    // A repeat: the message is gone but its stamp still names it.
    return [...this.consumedBy.values()].some(
      (consumed) => consumed.messageId === messageId && consumed.recipientUserId === userId
    );
  }

  private wipe(pair: MemoryPair): void {
    pair.hpkeEncapsulation = null;
    for (const side of Object.values(pair.sides)) {
      if (side.registrationId) {
        const registration = this.registrations.get(side.registrationId)!;
        registration.wiped = true;
        registration.checkNonce = null;
      }
    }
  }

  private findRegistration(tokenHash: string): {
    registration: MemoryRegistration;
    pair: MemoryPair | null;
    side: MemorySide | null;
  } | null {
    const registration = [...this.registrations.values()].find(
      (item) => item.accessTokenHash === tokenHash
    );
    if (!registration) return null;
    for (const pair of this.pairs.values()) {
      for (const side of Object.values(pair.sides)) {
        if (side.registrationId === registration.registrationId) {
          return { registration, pair, side };
        }
      }
    }
    return { registration, pair: null, side: null };
  }

  private status(
    registration: MemoryRegistration,
    pair: MemoryPair | null,
    side: MemorySide | null
  ): StampHelperStatus {
    if (!pair || !side) {
      const hasPendingClaim = [...this.claims.values()].some(
        (claim) =>
          claim.registrationId === registration.registrationId &&
          !claim.approved &&
          claim.expiresAtMs > this.nowMs
      );
      return {
        version: STAMP_PROTOCOL_VERSION,
        registrationId: registration.registrationId,
        state: hasPendingClaim ? "waiting_for_code" : "waiting_for_scan",
        pairId: null,
        bundleId: null,
        shareIndex: null,
        role: null,
        shareContext: null,
        stampCount: null,
        ownHpkePublicKey: registration.wiped ? null : registration.hpkePublicKey,
        peerHpkePublicKey: null,
        hpkeEncapsulation: null,
        peerCheckCommitment: null,
        peerCheckNonce: null,
        ownCheckNonceRevealed: registration.revealed,
        ownConfirmed: false,
        peerConfirmed: false,
        expiresAtMs: registration.expiresAtMs
      };
    }
    const peer = side.role === "initiator" ? pair.sides.recipient : pair.sides.initiator;
    const peerRegistration = peer.registrationId
      ? this.registrations.get(peer.registrationId)
      : undefined;
    const bundle = this.bundles.get(pair.bundleId)!;
    return {
      version: STAMP_PROTOCOL_VERSION,
      registrationId: registration.registrationId,
      state: bundle.state === "failed"
        ? "failed"
        : !peerRegistration
          ? "waiting_for_partner"
          : pair.state === "confirmed"
            ? "confirmed"
            : "paired",
      pairId: pair.pairId,
      bundleId: pair.bundleId,
      shareIndex: pair.shareIndex,
      role: side.role,
      shareContext: {
        version: STAMP_PROTOCOL_VERSION,
        sessionId: bundle.sessionId,
        bundleId: bundle.bundleId,
        initiatorUserId: bundle.initiatorUserId,
        recipientUserId: bundle.recipientUserId,
        shareIndex: pair.shareIndex,
        shareCount: bundle.shareCount,
        bundleSequence: bundle.bundleSequence
      },
      stampCount: bundle.stampCount,
      ownHpkePublicKey: registration.wiped ? null : registration.hpkePublicKey,
      peerHpkePublicKey: peerRegistration && !peerRegistration.wiped
        ? peerRegistration.hpkePublicKey
        : null,
      hpkeEncapsulation: pair.hpkeEncapsulation,
      peerCheckCommitment: peerRegistration && !peerRegistration.wiped
        ? peerRegistration.checkCommitment
        : null,
      peerCheckNonce: peerRegistration?.checkNonce ?? null,
      ownCheckNonceRevealed: registration.revealed,
      ownConfirmed: side.confirmed,
      peerConfirmed: peer.confirmed,
      expiresAtMs: Math.min(registration.expiresAtMs, this.expiresAt(pair.bundleId))
    };
  }

  private slot(pair: MemoryPair, role: StampHelperRole): StampHelperSlot {
    return {
      version: STAMP_PROTOCOL_VERSION,
      pairId: pair.pairId,
      bundleId: pair.bundleId,
      shareIndex: pair.shareIndex,
      role,
      expiresAtMs: this.expiresAt(pair.bundleId)
    };
  }

  private storedClaim(claim: MemoryClaim, nowMs: number): StoredStampHelperClaim {
    const side = this.pairs.get(claim.pairId)!.sides[claim.role];
    return {
      claimId: claim.claimId,
      bundleId: claim.bundleId,
      pairId: claim.pairId,
      shareIndex: claim.shareIndex,
      role: claim.role,
      state: side.confirmed
        ? "completed"
        : claim.approved
          ? "approved"
          : claim.expiresAtMs <= nowMs
            ? "expired"
            : "pending",
      expiresAtMs: claim.expiresAtMs
    };
  }

  private expiresAt(bundleId: string): number {
    return this.records.find((item) => item.bundleId === bundleId)!.expiresAtMs;
  }
}

function createHarness() {
  const repository = new MemoryStampRepository(NOW_MS);
  let idCounter = 0;
  let tokenCounter = 0;
  const service = new StampService(repository, {
    now: () => NOW_MS,
    idFactory: (prefix) => `${prefix}_test_${idCounter++}`,
    tokenFactory: () => `${"A".repeat(42)}${String(tokenCounter++).padStart(2, "0")}`
  });
  return { repository, service };
}

function base64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

interface HelperKeys {
  hpkePublicKey: string;
  checkCommitment: string;
  checkNonce: string;
}

/** A full-size helper key with a nonce and the commitment that it opens. */
function helperKeys(value: number): HelperKeys {
  const publicKey = new Uint8Array(HELPER_PUBLIC_KEY_BYTES).fill(value);
  const nonce = new Uint8Array(CHECK_NONCE_BYTES).fill(value + 100);
  return {
    hpkePublicKey: base64(publicKey),
    checkCommitment: base64(computeCheckCommitment(publicKey, nonce)),
    checkNonce: base64(nonce)
  };
}

function encapsulation(value: number): string {
  return base64(new Uint8Array(HELPER_ENCAPSULATION_BYTES).fill(value));
}

async function registerAndAttach(
  service: StampService,
  slot: StampHelperSlot,
  userId: string,
  keyValue: number
) {
  const keys = helperKeys(keyValue);
  const registration = await service.registerHelper({
    hpkePublicKey: keys.hpkePublicKey,
    checkCommitment: keys.checkCommitment
  });
  const linkCode = String(100_000 + keyValue).slice(-6);
  const claim = await service.attachHelper(
    {
      bundleId: slot.bundleId,
      pairId: slot.pairId,
      registrationId: registration.registrationId,
      linkCode
    },
    userId
  );
  await service.approveAttachmentClaim({
    registrationToken: registration.registrationToken,
    linkCode
  });
  return { ...registration, claimId: claim.claimId, checkNonce: keys.checkNonce };
}

async function createTwoPartBundle(service: StampService) {
  return service.createBundle({
    conversationId: "conversation_alice_bob",
    shareCount: 2,
    initiatorUserId: "alice",
    recipientUserId: "bob"
  });
}

/** Attaches both helpers of one part and publishes the encapsulation. */
async function preparePair(
  service: StampService,
  created: Awaited<ReturnType<typeof createTwoPartBundle>>,
  index: number
) {
  const initiator = await registerAndAttach(
    service, created.initiatorSlots[index]!, "alice", index + 1
  );
  const recipient = await registerAndAttach(
    service, created.recipientSlots[index]!, "bob", index + 11
  );
  await service.publishHpkeEncapsulation({
    registrationToken: initiator.registrationToken,
    hpkeEncapsulation: encapsulation(index + 21)
  });
  return { initiator, recipient };
}

async function revealBoth(
  service: StampService,
  pair: Awaited<ReturnType<typeof preparePair>>
) {
  for (const helper of [pair.initiator, pair.recipient]) {
    await service.revealCheckNonce({
      registrationToken: helper.registrationToken,
      checkNonce: helper.checkNonce
    });
  }
}

async function prepareReadyBundle() {
  const harness = createHarness();
  const created = await createTwoPartBundle(harness.service);
  const pairs = [];
  for (let index = 0; index < created.initiatorSlots.length; index += 1) {
    const pair = await preparePair(harness.service, created, index);
    await revealBoth(harness.service, pair);
    await harness.service.confirmHelper({ registrationToken: pair.initiator.registrationToken });
    await harness.service.confirmHelper({ registrationToken: pair.recipient.registrationToken });
    pairs.push(pair);
  }
  return { ...harness, created, pairs };
}

function signedMessage(
  bundleId: string,
  messageId: string,
  privateKey: Uint8Array,
  stampIndex = 0
) {
  const fromAlice = stampIndex % 2 === 0;
  return signStampCiphertextMessage({
    version: STAMP_PROTOCOL_VERSION,
    messageId,
    conversationId: "conversation_alice_bob",
    bundleId,
    stampIndex,
    senderUserId: fromAlice ? "alice" : "bob",
    recipientUserId: fromAlice ? "bob" : "alice",
    ciphertext: "PLMXO",
    createdAtMs: NOW_MS,
    senderSigningKeyId: fromAlice ? ALICE_AUTH.deviceId : BOB_AUTH.deviceId
  }, privateKey);
}

describe("stamp relay helper setup", () => {
  it("puts only a public registration id in the QR and hashes the private token", async () => {
    const { repository, service } = createHarness();
    const keys = helperKeys(1);
    const registration = await service.registerHelper({
      hpkePublicKey: keys.hpkePublicKey,
      checkCommitment: keys.checkCommitment
    });
    expect(registration.checkCommitment).toBe(keys.checkCommitment);
    const qr = stampHelperQrPayloadSchema.parse({
      version: STAMP_PROTOCOL_VERSION,
      registrationId: registration.registrationId
    });
    expect(JSON.stringify(qr)).not.toContain(registration.registrationToken);
    expect(JSON.stringify(repository.registrations)).not.toContain(registration.registrationToken);
    expect([...repository.registrations.values()][0]!.accessTokenHash).toBe(
      createHash("sha256").update(registration.registrationToken).digest("hex")
    );
    await expect(
      service.getHelperStatus({ registrationToken: registration.registrationId })
    ).rejects.toThrow();
  });

  it("requires the borrowed phone's six-digit approval before attachment", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const keys = helperKeys(1);
    const helper = await service.registerHelper({
      hpkePublicKey: keys.hpkePublicKey,
      checkCommitment: keys.checkCommitment
    });
    await expect(
      service.attachHelper({
        bundleId: created.descriptor.bundleId,
        pairId: created.recipientSlots[0]!.pairId,
        registrationId: helper.registrationId,
        linkCode: "123456"
      }, "mallory")
    ).rejects.toThrow("does not match");
    const claim = await service.attachHelper({
      bundleId: created.descriptor.bundleId,
      pairId: created.initiatorSlots[0]!.pairId,
      registrationId: helper.registrationId,
      linkCode: "123456"
    }, "alice");
    expect(claim.role).toBe("initiator");
    expect(claim.state).toBe("pending");
    expect(
      await service.getHelperStatus({ registrationToken: helper.registrationToken })
    ).toMatchObject({ state: "waiting_for_code", pairId: null });
    await expect(
      service.approveAttachmentClaim({
        registrationToken: helper.registrationToken,
        linkCode: "654321"
      })
    ).rejects.toThrow("incorrect or expired");
    const approved = await service.approveAttachmentClaim({
      registrationToken: helper.registrationToken,
      linkCode: "123456"
    });
    expect(approved.helper).toMatchObject({ role: "initiator", pairId: claim.pairId });
    expect(
      await service.getAttachmentClaim(claim.claimId, "alice")
    ).toMatchObject({ state: "approved" });
  });

  it("lets either main phone recover its active slots through polling", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const pair = await preparePair(service, created, 0);
    await revealBoth(service, pair);
    await service.confirmHelper({ registrationToken: pair.initiator.registrationToken });
    await service.confirmHelper({ registrationToken: pair.recipient.registrationToken });

    await expect(
      service.getActiveBundle("conversation_alice_bob", "alice")
    ).resolves.toMatchObject({
      descriptor: { bundleId: created.descriptor.bundleId, version: STAMP_PROTOCOL_VERSION },
      helperSlots: [{ role: "initiator" }, { role: "initiator" }],
      completedShareIndexes: [0]
    });
    await expect(
      service.getActiveBundle("conversation_alice_bob", "bob")
    ).resolves.toMatchObject({
      helperSlots: [{ role: "recipient" }, { role: "recipient" }],
      completedShareIndexes: [0]
    });
  });

  it("pairs helpers, rejects the recipient as HPKE sender, and blocks early confirmation", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const alice = await registerAndAttach(service, created.initiatorSlots[0]!, "alice", 1);
    let status = await service.getHelperStatus({ registrationToken: alice.registrationToken });
    expect(status.state).toBe("waiting_for_partner");
    await expect(
      service.confirmHelper({ registrationToken: alice.registrationToken })
    ).rejects.toThrow("Both helpers must join");
    const bob = await registerAndAttach(service, created.recipientSlots[0]!, "bob", 11);
    status = await service.getHelperStatus({ registrationToken: alice.registrationToken });
    expect(status.state).toBe("paired");
    expect(status.peerHpkePublicKey).toBe(helperKeys(11).hpkePublicKey);
    await expect(service.publishHpkeEncapsulation({
      registrationToken: bob.registrationToken,
      hpkeEncapsulation: encapsulation(21)
    })).rejects.toThrow("initiating helper");
    const hpkeReady = await service.publishHpkeEncapsulation({
      registrationToken: alice.registrationToken,
      hpkeEncapsulation: encapsulation(21)
    });
    expect(hpkeReady.hpkeEncapsulation).toBe(encapsulation(21));
    await revealBoth(service, { initiator: alice, recipient: bob });
    await service.confirmHelper({ registrationToken: alice.registrationToken });
    expect(
      await service.getAttachmentClaim(alice.claimId, "alice")
    ).toMatchObject({ state: "completed" });
  });

  it("gives both helpers their partner's key, commitment, and nonce once revealed", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const pair = await preparePair(service, created, 0);
    const aliceKeys = helperKeys(1);
    const bobKeys = helperKeys(11);

    const aliceStatus = await service.getHelperStatus({
      registrationToken: pair.initiator.registrationToken
    });
    const bobStatus = await service.getHelperStatus({
      registrationToken: pair.recipient.registrationToken
    });
    const sharedContext = {
      version: STAMP_PROTOCOL_VERSION,
      bundleId: created.descriptor.bundleId,
      shareIndex: 0,
      shareCount: 2
    };
    expect(aliceStatus).toMatchObject({
      version: STAMP_PROTOCOL_VERSION,
      state: "paired",
      role: "initiator",
      shareContext: sharedContext,
      ownHpkePublicKey: aliceKeys.hpkePublicKey,
      peerHpkePublicKey: bobKeys.hpkePublicKey,
      peerCheckCommitment: bobKeys.checkCommitment,
      hpkeEncapsulation: encapsulation(21),
      peerCheckNonce: null,
      ownCheckNonceRevealed: false
    });
    expect(bobStatus).toMatchObject({
      state: "paired",
      role: "recipient",
      shareContext: sharedContext,
      ownHpkePublicKey: bobKeys.hpkePublicKey,
      peerHpkePublicKey: aliceKeys.hpkePublicKey,
      peerCheckCommitment: aliceKeys.checkCommitment,
      hpkeEncapsulation: encapsulation(21),
      peerCheckNonce: null,
      ownCheckNonceRevealed: false
    });

    const revealed = await service.revealCheckNonce({
      registrationToken: pair.initiator.registrationToken,
      checkNonce: aliceKeys.checkNonce
    });
    expect(revealed).toMatchObject({ ownCheckNonceRevealed: true, peerCheckNonce: null });
    await expect(
      service.getHelperStatus({ registrationToken: pair.recipient.registrationToken })
    ).resolves.toMatchObject({
      ownCheckNonceRevealed: false,
      peerCheckNonce: aliceKeys.checkNonce
    });
  });

  it("rejects a reveal before the encapsulation exists", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const alice = await registerAndAttach(service, created.initiatorSlots[0]!, "alice", 1);
    await expect(
      service.revealCheckNonce({
        registrationToken: alice.registrationToken,
        checkNonce: alice.checkNonce
      })
    ).rejects.toMatchObject({ statusCode: 409 });
    const bob = await registerAndAttach(service, created.recipientSlots[0]!, "bob", 11);
    for (const helper of [alice, bob]) {
      await expect(
        service.revealCheckNonce({
          registrationToken: helper.registrationToken,
          checkNonce: helper.checkNonce
        })
      ).rejects.toMatchObject({ statusCode: 409 });
    }
    expect(
      await service.getHelperStatus({ registrationToken: bob.registrationToken })
    ).toMatchObject({ peerCheckNonce: null, ownCheckNonceRevealed: false });
  });

  it("rejects a nonce that does not open the helper's commitment", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const { initiator } = await preparePair(service, created, 0);
    await expect(
      service.revealCheckNonce({
        registrationToken: initiator.registrationToken,
        checkNonce: helperKeys(2).checkNonce
      })
    ).rejects.toMatchObject({ statusCode: 400 });
    expect(
      await service.getHelperStatus({ registrationToken: initiator.registrationToken })
    ).toMatchObject({ ownCheckNonceRevealed: false });
  });

  it("accepts the same nonce again but never a different one", async () => {
    const { repository, service } = createHarness();
    const created = await createTwoPartBundle(service);
    const { initiator } = await preparePair(service, created, 0);
    const request = {
      registrationToken: initiator.registrationToken,
      checkNonce: initiator.checkNonce
    };
    const first = await service.revealCheckNonce(request);
    await expect(service.revealCheckNonce(request)).resolves.toEqual(first);
    await expect(
      service.revealCheckNonce({ ...request, checkNonce: helperKeys(3).checkNonce })
    ).rejects.toMatchObject({ statusCode: 400 });
    // Below the commitment check, the repository also refuses to replace it.
    const tokenHash = createHash("sha256")
      .update(initiator.registrationToken)
      .digest("hex");
    await expect(
      repository.revealCheckNonce(tokenHash, helperKeys(3).checkNonce, NOW_MS)
    ).resolves.toBeNull();
    expect(
      [...repository.registrations.values()].find(
        (item) => item.registrationId === initiator.registrationId
      )!.checkNonce
    ).toBe(initiator.checkNonce);
  });

  it("blocks confirmation until both helpers reveal their checks", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const pair = await preparePair(service, created, 0);
    const confirmBoth = async () => {
      for (const helper of [pair.initiator, pair.recipient]) {
        await expect(
          service.confirmHelper({ registrationToken: helper.registrationToken })
        ).rejects.toThrow("reveal their checks");
      }
    };
    await confirmBoth();
    await service.revealCheckNonce({
      registrationToken: pair.initiator.registrationToken,
      checkNonce: pair.initiator.checkNonce
    });
    await confirmBoth();
    await service.revealCheckNonce({
      registrationToken: pair.recipient.registrationToken,
      checkNonce: pair.recipient.checkNonce
    });
    const confirmed = await service.confirmHelper({
      registrationToken: pair.recipient.registrationToken
    });
    expect(confirmed.helper).toMatchObject({ ownConfirmed: true });
  });

  it("fails the whole bundle for every helper when one helper aborts", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const first = await preparePair(service, created, 0);
    await revealBoth(service, first);
    await service.confirmHelper({ registrationToken: first.initiator.registrationToken });
    const secondInitiator = await registerAndAttach(
      service, created.initiatorSlots[1]!, "alice", 2
    );
    const secondRecipient = await registerAndAttach(
      service, created.recipientSlots[1]!, "bob", 12
    );
    const helpers = [first.initiator, first.recipient, secondInitiator, secondRecipient];

    const aborted = await service.abortHelper({
      registrationToken: secondRecipient.registrationToken,
      reason: "check_mismatch"
    });
    expect(aborted.helper.state).toBe("failed");
    expect(aborted.bundle.state).toBe("failed");
    for (const helper of helpers) {
      await expect(
        service.getHelperStatus({ registrationToken: helper.registrationToken })
      ).resolves.toMatchObject({ state: "failed" });
    }
    await expect(
      service.abortHelper({
        registrationToken: first.initiator.registrationToken,
        reason: "cancelled"
      })
    ).resolves.toMatchObject({ helper: { state: "failed" } });
    await expect(
      service.confirmHelper({ registrationToken: first.recipient.registrationToken })
    ).rejects.toMatchObject({ statusCode: 409 });
    await expect(
      service.publishHpkeEncapsulation({
        registrationToken: secondInitiator.registrationToken,
        hpkeEncapsulation: encapsulation(22)
      })
    ).rejects.toMatchObject({ statusCode: 409 });
    await expect(
      service.getActiveBundle("conversation_alice_bob", "alice")
    ).resolves.toBeNull();
  });

  it("refuses to abort a bundle that is ready or a helper that is not attached", async () => {
    const { service, created, pairs } = await prepareReadyBundle();
    await expect(
      service.abortHelper({
        registrationToken: pairs[1]!.recipient.registrationToken,
        reason: "cancelled"
      })
    ).rejects.toMatchObject({ statusCode: 409 });
    expect((await service.getBundle(created.descriptor.bundleId, "alice")).state).toBe("ready");

    const loose = await service.registerHelper({
      hpkePublicKey: helperKeys(40).hpkePublicKey,
      checkCommitment: helperKeys(40).checkCommitment
    });
    await expect(
      service.abortHelper({ registrationToken: loose.registrationToken, reason: "cancelled" })
    ).rejects.toMatchObject({ statusCode: 409 });
  });

  it("becomes ready only after both ends of every pair confirm", async () => {
    const { service, created } = await prepareReadyBundle();
    expect((await service.getBundle(created.descriptor.bundleId, "alice")).state).toBe("ready");
  });

  it("rejects requests shaped for protocol v2", async () => {
    const { service } = createHarness();
    const oldKey = base64(new Uint8Array(32).fill(1));
    const keys = helperKeys(1);
    await expect(
      service.registerHelper({ hpkePublicKey: oldKey } as never)
    ).rejects.toThrow();
    await expect(
      service.registerHelper({ hpkePublicKey: keys.hpkePublicKey } as never)
    ).rejects.toThrow();
    await expect(
      service.registerHelper({ hpkePublicKey: oldKey, checkCommitment: keys.checkCommitment })
    ).rejects.toThrow();
    await expect(
      service.registerHelper({
        hpkePublicKey: keys.hpkePublicKey,
        checkCommitment: keys.checkCommitment,
        version: 2
      } as never)
    ).rejects.toThrow();
    expect(() =>
      stampHelperQrPayloadSchema.parse({ version: 2, registrationId: "sth_test_0" })
    ).toThrow();

    const created = await createTwoPartBundle(service);
    const { initiator } = await preparePair(service, created, 0);
    await expect(
      service.publishHpkeEncapsulation({
        registrationToken: initiator.registrationToken,
        hpkeEncapsulation: oldKey
      })
    ).rejects.toThrow();
    await expect(
      service.revealCheckNonce({
        registrationToken: initiator.registrationToken,
        checkNonce: base64(new Uint8Array(16).fill(1))
      })
    ).rejects.toThrow();
    await expect(
      service.abortHelper({
        registrationToken: initiator.registrationToken,
        reason: "bored"
      } as never)
    ).rejects.toThrow();

    const privateKey = new Uint8Array(32).fill(5);
    const signingPublicKey = base64(ed25519.getPublicKey(privateKey));
    const message = signedMessage(created.descriptor.bundleId, "message_v2_001", privateKey);
    await expect(
      service.acceptMessage(
        { ...message, version: 2 } as unknown as SignedStampCiphertextMessage,
        ALICE_AUTH,
        signingPublicKey
      )
    ).rejects.toThrow();
  });
});

describe("real helper phones through the relay", () => {
  type Phone = {
    pairing: HelperPairing;
    registrationToken: string;
    lastAction: PairingAction | null;
  };

  async function attachPhone(
    service: StampService,
    slot: StampHelperSlot,
    userId: string,
    linkCode: string
  ): Promise<Phone> {
    const session = await HelperCryptoSession.create();
    const registration = await service.registerHelper({
      hpkePublicKey: base64(session.publicKey),
      checkCommitment: base64(session.checkCommitment)
    });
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
    // Like the borrowed-phone page: the count comes from the first status
    // that names the stamp book, and is fixed from then on.
    return {
      pairing: new HelperPairing(session, approved.helper.stampCount!),
      registrationToken: registration.registrationToken,
      lastAction: null
    };
  }

  /** One poll of the relay, then whatever the phone asks to send. */
  async function step(service: StampService, phone: Phone): Promise<PairingAction> {
    const status = await service.getHelperStatus({
      registrationToken: phone.registrationToken
    });
    const action = await phone.pairing.observe(status, NOW_MS);
    if (action.type === "publish_encapsulation") {
      await service.publishHpkeEncapsulation({
        registrationToken: phone.registrationToken,
        hpkeEncapsulation: action.hpkeEncapsulation
      });
      phone.pairing.markEncapsulationPublished();
    } else if (action.type === "reveal_check_nonce") {
      await service.revealCheckNonce({
        registrationToken: phone.registrationToken,
        checkNonce: action.checkNonce
      });
      phone.pairing.markCheckNonceRevealed();
    }
    phone.lastAction = action;
    return action;
  }

  async function runUntilCodes(service: StampService, phones: Phone[]) {
    for (let round = 0; round < 10; round += 1) {
      for (const phone of phones) {
        const action = await step(service, phone);
        if (action.type === "failed") {
          throw new Error(action.detail);
        }
      }
      if (phones.every((phone) => phone.lastAction?.type === "compare_codes")) {
        return phones.map((phone) =>
          phone.lastAction?.type === "compare_codes" ? phone.lastAction.checkCode : ""
        );
      }
    }
    throw new Error("The phones never reached the check codes");
  }

  it("brings both phones to the same check code and the same lines of 26 numbers", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const alice = await attachPhone(service, created.initiatorSlots[0]!, "alice", "111111");
    const bob = await attachPhone(service, created.recipientSlots[0]!, "bob", "222222");

    const [aliceCode, bobCode] = await runUntilCodes(service, [alice, bob]);
    expect(aliceCode).toMatch(/^\d{6}$/);
    expect(aliceCode).toBe(bobCode);

    const aliceResult = alice.pairing.checkTypedCode(bobCode!);
    const bobResult = bob.pairing.checkTypedCode(aliceCode!);
    if (aliceResult.result !== "match" || bobResult.result !== "match") {
      throw new Error("expected both phones to match");
    }
    expect(bobResult.stamps).toEqual(aliceResult.stamps);
    expect(aliceResult.stamps).toHaveLength(3);
    expect([aliceResult.role, bobResult.role]).toEqual(["initiator", "recipient"]);

    for (const phone of [alice, bob]) {
      await service.confirmHelper({ registrationToken: phone.registrationToken });
    }
    for (const phone of [alice, bob]) {
      const action = await step(service, phone);
      expect(action.type).toBe("compare_codes");
    }
  });

  it("keeps both phones on their code after the relay deletes the pair's keys", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const alice = await attachPhone(service, created.initiatorSlots[0]!, "alice", "555555");
    const bob = await attachPhone(service, created.recipientSlots[0]!, "bob", "666666");
    const [aliceCode, bobCode] = await runUntilCodes(service, [alice, bob]);
    expect(alice.pairing.checkTypedCode(bobCode!).result).toBe("match");
    expect(bob.pairing.checkTypedCode(aliceCode!).result).toBe("match");

    await service.confirmHelper({ registrationToken: alice.registrationToken });
    // One confirmation is not enough: the other phone may still need the keys.
    await expect(
      service.getHelperStatus({ registrationToken: bob.registrationToken })
    ).resolves.toMatchObject({ state: "paired", peerHpkePublicKey: expect.any(String) });

    await service.confirmHelper({ registrationToken: bob.registrationToken });
    for (const phone of [alice, bob]) {
      const status = await service.getHelperStatus({
        registrationToken: phone.registrationToken
      });
      expect(status).toMatchObject({
        state: "confirmed",
        pairId: created.initiatorSlots[0]!.pairId,
        bundleId: created.descriptor.bundleId,
        shareIndex: 0,
        ownHpkePublicKey: null,
        peerHpkePublicKey: null,
        hpkeEncapsulation: null,
        peerCheckCommitment: null,
        peerCheckNonce: null,
        ownCheckNonceRevealed: true,
        ownConfirmed: true,
        peerConfirmed: true
      });
      expect(status.role).not.toBeNull();
      expect(status.shareContext).not.toBeNull();
      expect((await phone.pairing.observe(status, NOW_MS)).type).toBe("compare_codes");
      // A confirmation sent again (a lost response, a double tap) still works.
      await expect(
        service.confirmHelper({ registrationToken: phone.registrationToken })
      ).resolves.toMatchObject({ helper: { state: "confirmed", ownConfirmed: true } });
    }
  });

  it("stops the partner phone after a code mismatch abort", async () => {
    const { service } = createHarness();
    const created = await createTwoPartBundle(service);
    const alice = await attachPhone(service, created.initiatorSlots[0]!, "alice", "333333");
    const bob = await attachPhone(service, created.recipientSlots[0]!, "bob", "444444");
    await runUntilCodes(service, [alice, bob]);

    await service.abortHelper({
      registrationToken: bob.registrationToken,
      reason: "check_mismatch"
    });
    const action = await step(service, alice);
    expect(action).toMatchObject({ type: "failed", failure: "stamp_failed" });
  });
});

describe("atomic ciphertext acceptance", () => {
  it("allows exactly one concurrent message to use a stamp", async () => {
    const { service, created } = await prepareReadyBundle();
    const privateKey = Uint8Array.from({ length: 32 }, (_, index) => index);
    const signingPublicKey = Buffer.from(ed25519.getPublicKey(privateKey)).toString("base64");
    const attempts = await Promise.allSettled([
      service.acceptMessage(signedMessage(created.descriptor.bundleId, "message_race_001", privateKey), ALICE_AUTH, signingPublicKey),
      service.acceptMessage(signedMessage(created.descriptor.bundleId, "message_race_002", privateKey), ALICE_AUTH, signingPublicKey)
    ]);
    expect(attempts.filter((item) => item.status === "fulfilled")).toHaveLength(1);
    expect(attempts.filter((item) => item.status === "rejected")).toHaveLength(1);
  });

  it("rejects spoofed senders, signatures, and plaintext fields", async () => {
    const { service, created } = await prepareReadyBundle();
    const privateKey = new Uint8Array(32).fill(4);
    const signingPublicKey = Buffer.from(ed25519.getPublicKey(privateKey)).toString("base64");
    const message = signedMessage(created.descriptor.bundleId, "message_auth_001", privateKey);
    await expect(service.acceptMessage(
      message, { ...ALICE_AUTH, userId: "mallory" }, signingPublicKey
    )).rejects.toThrow("authenticated user");
    await expect(service.acceptMessage(
      { ...message, ciphertext: "AAAAA" }, ALICE_AUTH, signingPublicKey
    )).rejects.toThrow("signature");
    await expect(service.acceptMessage(
      { ...message, plaintext: "HELLO" } as SignedStampCiphertextMessage,
      ALICE_AUTH,
      signingPublicKey
    )).rejects.toThrow();
  });

  it("delivers only to the recipient and supports acknowledgement", async () => {
    const { service, created } = await prepareReadyBundle();
    const privateKey = new Uint8Array(32).fill(9);
    const signingPublicKey = Buffer.from(ed25519.getPublicKey(privateKey)).toString("base64");
    const message = signedMessage(created.descriptor.bundleId, "message_delivery_001", privateKey);
    await service.acceptMessage(message, ALICE_AUTH, signingPublicKey);
    expect(await service.getPendingMessages("alice")).toEqual([]);
    expect(await service.getPendingMessages("bob")).toEqual([message]);
    await service.acknowledgeMessage(message.messageId, "bob");
    expect(await service.getPendingMessages("bob")).toEqual([]);
  });

  it("deletes an acknowledged message, accepts the acknowledgement again, and keeps the stamp used", async () => {
    const { service, repository, created } = await prepareReadyBundle();
    const privateKey = new Uint8Array(32).fill(11);
    const signingPublicKey = Buffer.from(ed25519.getPublicKey(privateKey)).toString("base64");
    const message = signedMessage(created.descriptor.bundleId, "message_ack_001", privateKey);
    await service.acceptMessage(message, ALICE_AUTH, signingPublicKey);

    await service.acknowledgeMessage(message.messageId, "bob");
    expect(repository.messages.has(message.messageId)).toBe(false);
    await expect(service.acknowledgeMessage(message.messageId, "bob")).resolves.toBeUndefined();
    await expect(
      service.acknowledgeMessage(message.messageId, "alice")
    ).rejects.toMatchObject({ statusCode: 404 });
    await expect(
      service.acknowledgeMessage("message_never_sent", "bob")
    ).rejects.toMatchObject({ statusCode: 404 });

    // Single use lives on the stamp, not on the message row.
    for (const messageId of [message.messageId, "message_ack_002"]) {
      await expect(
        service.acceptMessage(
          signedMessage(created.descriptor.bundleId, messageId, privateKey),
          ALICE_AUTH,
          signingPublicKey
        )
      ).rejects.toMatchObject({ statusCode: 409 });
    }
  });
});

describe("stamp books", () => {
  it("makes 3 stamps by default and 1 to 10 when asked", async () => {
    const { service } = createHarness();
    const base = {
      conversationId: "conversation_alice_bob",
      shareCount: 2,
      initiatorUserId: "alice",
      recipientUserId: "bob"
    };
    expect((await service.createBundle(base)).descriptor.stampCount).toBe(3);
    expect((await service.createBundle({ ...base, stampCount: 1 })).descriptor.stampCount).toBe(1);
    expect((await service.createBundle({ ...base, stampCount: 10 })).descriptor.stampCount).toBe(10);
    for (const stampCount of [0, 11, 2.5]) {
      await expect(service.createBundle({ ...base, stampCount })).rejects.toThrow();
    }
  });

  it("tells every borrowed phone the stamp count once it is linked", async () => {
    const { service, pairs } = await prepareReadyBundle();
    const status = await service.getHelperStatus({
      registrationToken: pairs[0]!.recipient.registrationToken
    });
    expect(status.stampCount).toBe(3);
  });

  it("lets each person send only with their own stamps, once each", async () => {
    const { service, created } = await prepareReadyBundle();
    const bundleId = created.descriptor.bundleId;
    const aliceKey = new Uint8Array(32).fill(21);
    const bobKey = new Uint8Array(32).fill(22);
    const alicePublic = base64(ed25519.getPublicKey(aliceKey));
    const bobPublic = base64(ed25519.getPublicKey(bobKey));

    await service.acceptMessage(signedMessage(bundleId, "book_1", aliceKey, 0), ALICE_AUTH, alicePublic);
    await service.acceptMessage(signedMessage(bundleId, "book_2", bobKey, 1), BOB_AUTH, bobPublic);

    // Stamp 2 is Alice's: Bob signing it as his own is the wrong direction.
    const { signature: _signature, ...unsigned } = signedMessage(bundleId, "book_3", bobKey, 1);
    const bobOnAlices = signStampCiphertextMessage({ ...unsigned, stampIndex: 2 }, bobKey);
    await expect(
      service.acceptMessage(bobOnAlices, BOB_AUTH, bobPublic)
    ).rejects.toMatchObject({ statusCode: 409, message: expect.stringContaining("other way") });
    await expect(
      service.acceptMessage(signedMessage(bundleId, "book_4", aliceKey, 0), ALICE_AUTH, alicePublic)
    ).rejects.toMatchObject({ statusCode: 409, message: expect.stringContaining("already used") });

    const listed = await service.listStampBooks("conversation_alice_bob", "bob");
    expect(listed.books).toHaveLength(1);
    expect(listed.books[0]!.stamps).toEqual([
      { stampIndex: 0, senderUserId: "alice", recipientUserId: "bob", used: true },
      { stampIndex: 1, senderUserId: "bob", recipientUserId: "alice", used: true },
      { stampIndex: 2, senderUserId: "alice", recipientUserId: "bob", used: false }
    ]);

    await service.acceptMessage(signedMessage(bundleId, "book_5", aliceKey, 2), ALICE_AUTH, alicePublic);
    expect((await service.getBundle(bundleId, "alice")).state).toBe("consumed");
    expect((await service.listStampBooks("conversation_alice_bob", "alice")).books).toEqual([]);
  });
});
