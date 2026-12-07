import {
  bytesEqual,
  deriveCheckCode,
  normalizeTypedCheckCode,
  verifyCheckCommitment
} from "../stamp/check.js";
import { encodeStampShareContext } from "../stamp/canonical.js";
import {
  STAMP_MAX_STAMP_COUNT,
  STAMP_MIN_STAMP_COUNT
} from "../stamp/constants.js";
import {
  stampHelperStatusSchema,
  type StampHelperRole,
  type StampHelperStatus,
  type StampShare,
  type StampShareContext
} from "../stamp/types.js";
import { base64ToBytes, bytesToBase64 } from "../utils/encoding.js";
import type { DerivedPairSecrets, HelperCryptoSession } from "./session.js";

export type PairingFailure =
  /** Something the relay or a main phone sent changed or did not add up. */
  | "tampered"
  /** The other side stopped this stamp, for example after a code mismatch. */
  | "stamp_failed"
  /** The setup window closed. */
  | "expired";

export type PairingAction =
  | { type: "wait"; stage: "scan" | "code" | "partner" | "exchange" | "partner_check" }
  | { type: "publish_encapsulation"; hpkeEncapsulation: string }
  | { type: "reveal_check_nonce"; checkNonce: string }
  | {
      type: "compare_codes";
      checkCode: string;
      bundleId: string;
      shareIndex: number;
      shareCount: number;
    }
  | { type: "failed"; failure: PairingFailure; detail: string };

export type TypedCodeResult =
  | {
      result: "match";
      /** One line per stamp, in stamp order. */
      stamps: StampShare[];
      /**
       * The side this phone latched. With stampSenderRole it says which
       * lines this person sends with and which they read with. It comes from
       * the frozen view the check code covers, never from a later status.
       */
      role: StampHelperRole;
    }
  | { result: "retry" }
  | { result: "mismatch" }
  | { result: "incomplete" };

interface Latched {
  role: StampHelperRole;
  pairId: string;
  bundleId: string;
  shareIndex: number;
  context: StampShareContext;
  contextBytes: Uint8Array;
  peerPublicKey: Uint8Array;
  peerCommitment: Uint8Array;
  encapsulation: Uint8Array | null;
  peerNonce: Uint8Array | null;
}

const MAX_CODE_ATTEMPTS = 2;

/**
 * Drives one borrowed phone through a pair setup from relay status polls.
 *
 * The security rule lives here: the first time this phone sees its partner's
 * key, commitment, context and role (and, for the Bob side, the
 * encapsulation) it freezes them. It reveals its own nonce only from that
 * frozen view, and any later change is treated as tampering. Without this a
 * relay could keep changing what it shows until the check codes collide.
 */
export class HelperPairing {
  private latched: Latched | null = null;
  private secrets: DerivedPairSecrets | null = null;
  private ownEncapsulation: Uint8Array | null = null;
  private encapsulationPublished = false;
  private nonceRevealed = false;
  private checkCode: string | null = null;
  private codeAttempts = 0;
  private released = false;
  private failure: { failure: PairingFailure; detail: string } | null = null;

  /**
   * `stampCount` is how many stamps the setup makes, from the first status
   * that names it. It never changes afterwards: a status that names another
   * count is treated as tampering.
   */
  constructor(
    private readonly session: HelperCryptoSession,
    private readonly stampCount = 1
  ) {
    if (
      !Number.isInteger(stampCount) ||
      stampCount < STAMP_MIN_STAMP_COUNT ||
      stampCount > STAMP_MAX_STAMP_COUNT
    ) {
      throw new Error("Stamp count is out of range");
    }
  }

  /** Feed every status the relay returns, in order. */
  async observe(rawStatus: StampHelperStatus, nowMs: number): Promise<PairingAction> {
    if (this.failure) {
      return { type: "failed", ...this.failure };
    }
    const parsed = stampHelperStatusSchema.safeParse(rawStatus);
    if (!parsed.success) {
      return this.fail("tampered", "The relay sent a status this phone does not understand.");
    }
    const status = parsed.data;

    if (status.state === "failed") {
      return this.fail("stamp_failed", "This stamp was stopped.");
    }
    if (
      status.ownHpkePublicKey !== null &&
      status.ownHpkePublicKey !== bytesToBase64(this.session.publicKey)
    ) {
      return this.fail("tampered", "This phone's key was changed on the way.");
    }
    if (status.stampCount !== null && status.stampCount !== this.stampCount) {
      return this.fail("tampered", "The number of stamps changed after it was shown.");
    }
    if (!this.released && nowMs >= status.expiresAtMs) {
      return this.fail("expired", "This stamp setup ran out of time.");
    }

    if (
      status.state === "waiting_for_scan" ||
      status.state === "waiting_for_code" ||
      status.state === "waiting_for_partner"
    ) {
      if (this.latched) {
        return this.fail("tampered", "The setup went backwards after it started.");
      }
      return {
        type: "wait",
        stage:
          status.state === "waiting_for_scan"
            ? "scan"
            : status.state === "waiting_for_code"
              ? "code"
              : "partner"
      };
    }

    const latchedOrAction = this.latch(status);
    if ("type" in latchedOrAction) {
      return latchedOrAction;
    }
    const latched = latchedOrAction;

    if (latched.role === "initiator") {
      return this.advanceInitiator(status, latched);
    }
    return this.advanceRecipient(status, latched);
  }

  /** Call after the relay accepted the encapsulation. */
  markEncapsulationPublished(): void {
    if (!this.ownEncapsulation) {
      throw new Error("No encapsulation was made");
    }
    this.encapsulationPublished = true;
  }

  /** Call after the relay accepted this phone's nonce. */
  markCheckNonceRevealed(): void {
    this.nonceRevealed = true;
  }

  /**
   * The person types the code their friend reads aloud. One retype is
   * allowed for a slip; a second wrong code means the setup was attacked.
   */
  checkTypedCode(typed: string): TypedCodeResult {
    if (this.failure || !this.checkCode || !this.secrets) {
      throw new Error("There is no code to compare yet");
    }
    const normalized = normalizeTypedCheckCode(typed);
    if (normalized.length !== this.checkCode.length) {
      return { result: "incomplete" };
    }
    const encoder = new TextEncoder();
    if (bytesEqual(encoder.encode(normalized), encoder.encode(this.checkCode))) {
      this.released = true;
      return {
        result: "match",
        stamps: this.secrets.stamps.map((stamp) => [...stamp]),
        role: this.latched!.role
      };
    }
    this.codeAttempts += 1;
    if (this.codeAttempts < MAX_CODE_ATTEMPTS) {
      return { result: "retry" };
    }
    this.fail("tampered", "The check codes did not match.");
    return { result: "mismatch" };
  }

  get isReleased(): boolean {
    return this.released;
  }

  destroy(): void {
    this.secrets?.checkExport.fill(0);
    for (const stamp of this.secrets?.stamps ?? []) {
      stamp.fill(0);
    }
    this.secrets = null;
    this.checkCode = null;
    this.latched?.contextBytes.fill(0);
    this.latched = null;
    this.session.destroy();
  }

  private latch(status: StampHelperStatus): Latched | PairingAction {
    if (
      !status.role ||
      !status.shareContext ||
      !status.pairId ||
      !status.bundleId ||
      status.shareIndex === null ||
      status.stampCount === null
    ) {
      return this.fail("tampered", "The relay left out part of the setup.");
    }
    const context = status.shareContext;
    if (
      context.bundleId !== status.bundleId ||
      context.shareIndex !== status.shareIndex ||
      context.shareIndex >= context.shareCount
    ) {
      return this.fail("tampered", "The setup details do not add up.");
    }
    let contextBytes: Uint8Array;
    try {
      contextBytes = encodeStampShareContext(context);
    } catch {
      return this.fail("tampered", "The setup details do not add up.");
    }

    if (!this.latched) {
      if (!status.peerHpkePublicKey || !status.peerCheckCommitment) {
        contextBytes.fill(0);
        return { type: "wait", stage: "exchange" };
      }
      const peerPublicKey = base64ToBytes(status.peerHpkePublicKey);
      if (bytesEqual(peerPublicKey, this.session.publicKey)) {
        contextBytes.fill(0);
        return this.fail("tampered", "This phone was paired with itself.");
      }
      this.latched = {
        role: status.role,
        pairId: status.pairId,
        bundleId: status.bundleId,
        shareIndex: status.shareIndex,
        context,
        contextBytes,
        peerPublicKey,
        peerCommitment: base64ToBytes(status.peerCheckCommitment),
        encapsulation: null,
        peerNonce: null
      };
      return this.latched;
    }

    const latched = this.latched;
    const sameFrame =
      latched.role === status.role &&
      latched.pairId === status.pairId &&
      latched.bundleId === status.bundleId &&
      latched.shareIndex === status.shareIndex &&
      bytesEqual(latched.contextBytes, contextBytes);
    contextBytes.fill(0);
    if (!sameFrame) {
      return this.fail("tampered", "The setup details changed after they were shown.");
    }
    if (
      !sameOrMissing(status.peerHpkePublicKey, latched.peerPublicKey, status.state) ||
      !sameOrMissing(status.peerCheckCommitment, latched.peerCommitment, status.state)
    ) {
      return this.fail("tampered", "The other phone's key changed after it was shown.");
    }
    return latched;
  }

  private async advanceInitiator(
    status: StampHelperStatus,
    latched: Latched
  ): Promise<PairingAction> {
    if (!this.secrets) {
      try {
        const initiated = await this.session.initiate(
          latched.peerPublicKey,
          latched.context,
          this.stampCount
        );
        this.ownEncapsulation = initiated.encapsulation;
        latched.encapsulation = initiated.encapsulation;
        this.secrets = { stamps: initiated.stamps, checkExport: initiated.checkExport };
      } catch {
        return this.fail("tampered", "The other phone's key is not valid.");
      }
    }
    const encapsulation = this.ownEncapsulation!;
    if (status.hpkeEncapsulation !== null) {
      if (!bytesEqual(base64ToBytes(status.hpkeEncapsulation), encapsulation)) {
        return this.fail("tampered", "This phone's key exchange was changed on the way.");
      }
    } else if (this.encapsulationPublished && status.state !== "confirmed") {
      return this.fail("tampered", "This phone's key exchange went missing.");
    }
    if (!this.encapsulationPublished) {
      return { type: "publish_encapsulation", hpkeEncapsulation: bytesToBase64(encapsulation) };
    }
    return this.revealOrCompare(status, latched, "initiator");
  }

  private async advanceRecipient(
    status: StampHelperStatus,
    latched: Latched
  ): Promise<PairingAction> {
    if (!latched.encapsulation) {
      if (!status.hpkeEncapsulation) {
        return { type: "wait", stage: "exchange" };
      }
      latched.encapsulation = base64ToBytes(status.hpkeEncapsulation);
    } else if (
      !sameOrMissing(status.hpkeEncapsulation, latched.encapsulation, status.state)
    ) {
      return this.fail("tampered", "The key exchange changed after it was shown.");
    }
    if (!this.secrets) {
      try {
        this.secrets = await this.session.respond(
          latched.encapsulation,
          latched.context,
          this.stampCount
        );
      } catch {
        return this.fail("tampered", "The key exchange is not valid.");
      }
    }
    return this.revealOrCompare(status, latched, "recipient");
  }

  private revealOrCompare(
    status: StampHelperStatus,
    latched: Latched,
    role: StampHelperRole
  ): PairingAction {
    if (!this.nonceRevealed) {
      return {
        type: "reveal_check_nonce",
        checkNonce: bytesToBase64(this.session.checkNonce())
      };
    }
    if (!latched.peerNonce) {
      if (!status.peerCheckNonce) {
        return { type: "wait", stage: "partner_check" };
      }
      const peerNonce = base64ToBytes(status.peerCheckNonce);
      if (!verifyCheckCommitment(latched.peerPublicKey, peerNonce, latched.peerCommitment)) {
        return this.fail("tampered", "The other phone's check did not match its promise.");
      }
      latched.peerNonce = peerNonce;
    } else if (!sameOrMissing(status.peerCheckNonce, latched.peerNonce, status.state)) {
      return this.fail("tampered", "The other phone's check changed after it was shown.");
    }

    if (!this.checkCode) {
      const ownNonce = this.session.checkNonce();
      try {
        this.checkCode = deriveCheckCode({
          context: latched.context,
          initiatorPublicKey: role === "initiator" ? this.session.publicKey : latched.peerPublicKey,
          recipientPublicKey: role === "initiator" ? latched.peerPublicKey : this.session.publicKey,
          encapsulation: latched.encapsulation!,
          initiatorNonce: role === "initiator" ? ownNonce : latched.peerNonce,
          recipientNonce: role === "initiator" ? latched.peerNonce : ownNonce,
          checkExport: this.secrets!.checkExport
        });
      } finally {
        ownNonce.fill(0);
      }
    }
    return {
      type: "compare_codes",
      checkCode: this.checkCode,
      bundleId: latched.bundleId,
      shareIndex: latched.shareIndex,
      shareCount: latched.context.shareCount
    };
  }

  private fail(failure: PairingFailure, detail: string): PairingAction {
    if (!this.failure) {
      this.failure = { failure, detail };
    }
    return { type: "failed", ...this.failure };
  }
}

/**
 * A latched value may only disappear once the pair is confirmed, because the
 * relay then deletes key material. Before that, missing means tampering.
 */
function sameOrMissing(
  value: string | null,
  latched: Uint8Array,
  state: StampHelperStatus["state"]
): boolean {
  if (value === null) {
    return state === "confirmed";
  }
  return bytesEqual(base64ToBytes(value), latched);
}
