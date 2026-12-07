import { createHash, randomBytes } from "node:crypto";

import {
  abortStampHelperRequestSchema,
  approveStampHelperClaimRequestSchema,
  attachStampHelperRequestSchema,
  CHECK_COMMITMENT_BYTES,
  CHECK_NONCE_BYTES,
  createStampBundleRequestSchema,
  HELPER_ENCAPSULATION_BYTES,
  HELPER_PUBLIC_KEY_BYTES,
  publishStampHelperEncapsulationRequestSchema,
  registeredStampHelperSchema,
  registerStampHelperRequestSchema,
  revealStampHelperCheckNonceRequestSchema,
  signedStampCiphertextMessageSchema,
  stampBookListSchema,
  stampBundleDescriptorSchema,
  stampBundleSetupSchema,
  stampDirection,
  stampHelperCapabilityRequestSchema,
  stampHelperAttachmentClaimSchema,
  stampHelperAttachmentClaimStatusSchema,
  stampHelperSlotSchema,
  stampHelperStatusSchema,
  STAMP_PROTOCOL_VERSION,
  verifyCheckCommitment,
  verifyStampCiphertextMessageSignature,
  type AbortStampHelperRequest,
  type ApproveStampHelperClaimRequest,
  type AttachStampHelperRequest,
  type CreateStampBundleRequest,
  type PublishStampHelperEncapsulationRequest,
  type RegisteredStampHelper,
  type RegisterStampHelperRequest,
  type RevealStampHelperCheckNonceRequest,
  type SignedStampCiphertextMessage,
  type StampBookList,
  type StampBundleDescriptor,
  type StampBundleSetup,
  type StampHelperAttachmentClaim,
  type StampHelperAttachmentClaimStatus,
  type StampHelperCapabilityRequest,
  type StampHelperRole,
  type StampHelperSlot,
  type StampHelperStatus
} from "@sibyl/protocol";

import type { AuthContext } from "../types/domain.js";
import { HttpError } from "../utils/httpError.js";
import { nextId } from "../utils/ids.js";
import type {
  CreateStampBundleRecord,
  StampRelayRepository,
  StampSendRefusal
} from "./stampRepository.js";

const HELPER_SETUP_TTL_MS = 30 * 60 * 1000;
const REVEAL_REFUSED =
  "A check can be revealed only once, after both helpers join and the HPKE encapsulation is published";

// Shown on the sending main phone, so in the app's own words.
const SEND_REFUSED: Record<StampSendRefusal, string> = {
  unavailable:
    "This stamp book is not ready, is used up, or is not between you two.",
  not_in_book: "This stamp book has no stamp with that number.",
  wrong_direction:
    "This stamp is for messages the other way. Only your friend can send with it.",
  used: "This stamp was already used. Each stamp carries one message.",
  duplicate_message_id: "This message id was already used. Send with a new message id."
};

export interface CreateStampBundleInput extends CreateStampBundleRequest {
  initiatorUserId: string;
  recipientUserId: string;
}

export interface CreatedStampBundle {
  descriptor: StampBundleDescriptor;
  initiatorSlots: StampHelperSlot[];
  recipientSlots: StampHelperSlot[];
}

export interface ConfirmedStampHelper {
  helper: StampHelperStatus;
  bundle: StampBundleDescriptor;
}

export interface StampServiceOptions {
  now?: () => number;
  idFactory?: (prefix: string) => string;
  tokenFactory?: () => string;
}

export class StampService {
  private readonly now: () => number;
  private readonly idFactory: (prefix: string) => string;
  private readonly tokenFactory: () => string;

  constructor(
    private readonly repository: StampRelayRepository,
    options: StampServiceOptions = {}
  ) {
    this.now = options.now ?? Date.now;
    this.idFactory = options.idFactory ?? nextId;
    this.tokenFactory =
      options.tokenFactory ?? (() => randomBytes(32).toString("base64url"));
  }

  async createBundle(input: CreateStampBundleInput): Promise<CreatedStampBundle> {
    const request = createStampBundleRequestSchema.parse({
      conversationId: input.conversationId,
      shareCount: input.shareCount,
      stampCount: input.stampCount
    });
    if (input.initiatorUserId === input.recipientUserId) {
      throw new HttpError(400, "A stamp bundle requires two different users");
    }

    const bundleId = this.idFactory("stb");
    const sessionId = this.idFactory("sts");
    const expiresAtMs = this.now() + HELPER_SETUP_TTL_MS;
    const initiatorSlots: StampHelperSlot[] = [];
    const recipientSlots: StampHelperSlot[] = [];
    const record: CreateStampBundleRecord = {
      bundleId,
      sessionId,
      conversationId: request.conversationId,
      initiatorUserId: input.initiatorUserId,
      recipientUserId: input.recipientUserId,
      shareCount: request.shareCount,
      stampCount: request.stampCount,
      expiresAtMs,
      pairs: []
    };

    for (let shareIndex = 0; shareIndex < request.shareCount; shareIndex += 1) {
      const pairId = this.idFactory("stp");
      const baseSlot = {
        version: STAMP_PROTOCOL_VERSION,
        pairId,
        bundleId,
        shareIndex,
        expiresAtMs
      };
      initiatorSlots.push(
        stampHelperSlotSchema.parse({
          ...baseSlot,
          role: "initiator"
        })
      );
      recipientSlots.push(
        stampHelperSlotSchema.parse({
          ...baseSlot,
          role: "recipient"
        })
      );
      record.pairs.push({
        pairId,
        shareIndex
      });
    }

    const descriptor = stampBundleDescriptorSchema.parse(
      await this.repository.createBundle(record)
    );
    return { descriptor, initiatorSlots, recipientSlots };
  }

  async getBundle(bundleId: string, userId: string): Promise<StampBundleDescriptor> {
    const descriptor = await this.repository.getBundleForUser(bundleId, userId);
    if (!descriptor) {
      throw new HttpError(404, "Stamp bundle not found");
    }
    return stampBundleDescriptorSchema.parse(descriptor);
  }

  /** The setup of this conversation still being made, if any. */
  async getActiveBundle(
    conversationId: string,
    userId: string
  ): Promise<StampBundleSetup | null> {
    const descriptor = await this.repository.getLatestSetupForConversationAndUser(
      conversationId,
      userId,
      this.now()
    );
    if (!descriptor) {
      return null;
    }
    const role: StampHelperRole =
      descriptor.initiatorUserId === userId ? "initiator" : "recipient";
    const helperSlots = await this.repository.getHelperSlots(
      descriptor.bundleId,
      role
    );
    const completedShareIndexes =
      await this.repository.getCompletedShareIndexes(
        descriptor.bundleId,
        role
      );
    return stampBundleSetupSchema.parse({
      descriptor,
      helperSlots,
      completedShareIndexes
    });
  }

  /**
   * Every ready stamp book of a conversation, oldest first, with each
   * stamp's direction and whether it was used. The caller must already be
   * known to be a member of the conversation.
   */
  async listStampBooks(
    conversationId: string,
    userId: string
  ): Promise<StampBookList> {
    const books = await this.repository.listReadyStampBooks(conversationId, userId);
    return stampBookListSchema.parse({
      books: books.map(({ descriptor, usedStampIndexes }) => {
        const used = new Set(usedStampIndexes);
        return {
          descriptor,
          stamps: Array.from({ length: descriptor.stampCount }, (_, stampIndex) => ({
            stampIndex,
            ...stampDirection(descriptor, stampIndex),
            used: used.has(stampIndex)
          }))
        };
      })
    });
  }

  async registerHelper(
    rawInput: RegisterStampHelperRequest
  ): Promise<RegisteredStampHelper> {
    const input = registerStampHelperRequestSchema.parse(rawInput);
    assertCanonicalBase64Length(
      input.hpkePublicKey,
      HELPER_PUBLIC_KEY_BYTES,
      "hpkePublicKey"
    );
    assertCanonicalBase64Length(
      input.checkCommitment,
      CHECK_COMMITMENT_BYTES,
      "checkCommitment"
    );
    const registrationId = this.idFactory("sth");
    const registrationToken = this.tokenFactory();
    const expiresAtMs = this.now() + HELPER_SETUP_TTL_MS;
    await this.repository.registerHelper({
      registrationId,
      accessTokenHash: hashCapabilityToken(registrationToken),
      hpkePublicKey: input.hpkePublicKey,
      checkCommitment: input.checkCommitment,
      expiresAtMs
    });
    return registeredStampHelperSchema.parse({
      version: STAMP_PROTOCOL_VERSION,
      registrationId,
      registrationToken,
      hpkePublicKey: input.hpkePublicKey,
      checkCommitment: input.checkCommitment,
      expiresAtMs
    });
  }

  async attachHelper(
    rawInput: AttachStampHelperRequest,
    userId: string
  ): Promise<StampHelperAttachmentClaim> {
    const input = attachStampHelperRequestSchema.parse(rawInput);
    const claim = await this.repository.createAttachmentClaim({
      claimId: this.idFactory("stc"),
      bundleId: input.bundleId,
      pairId: input.pairId,
      registrationId: input.registrationId,
      userId,
      linkCodeHash: hashCapabilityToken(input.linkCode),
      nowMs: this.now()
    });
    if (!claim) {
      throw new HttpError(
        409,
        "That helper QR is expired, already linked, or does not match this slot"
      );
    }
    return stampHelperAttachmentClaimSchema.parse({
      version: STAMP_PROTOCOL_VERSION,
      ...claim,
      linkCode: input.linkCode
    });
  }

  async getAttachmentClaim(
    claimId: string,
    userId: string
  ): Promise<StampHelperAttachmentClaimStatus> {
    const claim = await this.repository.getAttachmentClaim(
      claimId,
      userId,
      this.now()
    );
    if (!claim) {
      throw new HttpError(404, "Helper link request not found");
    }
    return stampHelperAttachmentClaimStatusSchema.parse({
      version: STAMP_PROTOCOL_VERSION,
      ...claim
    });
  }

  async approveAttachmentClaim(
    rawInput: ApproveStampHelperClaimRequest
  ): Promise<ConfirmedStampHelper> {
    const input = approveStampHelperClaimRequestSchema.parse(rawInput);
    const helper = await this.repository.approveAttachmentClaim(
      hashCapabilityToken(input.registrationToken),
      hashCapabilityToken(input.linkCode),
      this.now()
    );
    if (!helper?.bundleId) {
      throw new HttpError(409, "That six-digit code is incorrect or expired");
    }
    const bundle = await this.repository.getBundleById(helper.bundleId);
    if (!bundle) {
      throw new HttpError(404, "Stamp bundle not found");
    }
    return {
      helper: stampHelperStatusSchema.parse(helper),
      bundle: stampBundleDescriptorSchema.parse(bundle)
    };
  }

  async getHelperStatus(
    rawInput: StampHelperCapabilityRequest
  ): Promise<StampHelperStatus> {
    const input = stampHelperCapabilityRequestSchema.parse(rawInput);
    const helper = await this.repository.getHelperStatus(
      hashCapabilityToken(input.registrationToken),
      this.now()
    );
    if (!helper) {
      throw new HttpError(404, "Active helper session not found");
    }
    return stampHelperStatusSchema.parse(helper);
  }

  async publishHpkeEncapsulation(
    rawInput: PublishStampHelperEncapsulationRequest
  ): Promise<StampHelperStatus> {
    const input = publishStampHelperEncapsulationRequestSchema.parse(rawInput);
    assertCanonicalBase64Length(
      input.hpkeEncapsulation,
      HELPER_ENCAPSULATION_BYTES,
      "hpkeEncapsulation"
    );
    const helper = await this.repository.publishHpkeEncapsulation(
      hashCapabilityToken(input.registrationToken),
      input.hpkeEncapsulation,
      this.now()
    );
    if (!helper) {
      throw new HttpError(
        409,
        "Only the paired initiating helper can publish the HPKE encapsulation"
      );
    }
    return stampHelperStatusSchema.parse(helper);
  }

  async confirmHelper(
    rawInput: StampHelperCapabilityRequest
  ): Promise<ConfirmedStampHelper> {
    const input = stampHelperCapabilityRequestSchema.parse(rawInput);
    const helper = await this.repository.confirmHelper(
      hashCapabilityToken(input.registrationToken),
      this.now()
    );
    if (!helper) {
      throw new HttpError(
        409,
        "Both helpers must join, finish HPKE setup, and reveal their checks before confirmation"
      );
    }
    if (!helper.bundleId) {
      throw new HttpError(409, "Helper is not attached to a stamp bundle");
    }
    const bundle = await this.repository.getBundleById(helper.bundleId);
    if (!bundle) {
      throw new HttpError(404, "Stamp bundle not found");
    }
    return {
      helper: stampHelperStatusSchema.parse(helper),
      bundle: stampBundleDescriptorSchema.parse(bundle)
    };
  }

  /**
   * A helper reveals its check nonce once its pair's key exchange is fixed.
   * The nonce must open the commitment the helper made when it registered.
   */
  async revealCheckNonce(
    rawInput: RevealStampHelperCheckNonceRequest
  ): Promise<StampHelperStatus> {
    const input = revealStampHelperCheckNonceRequestSchema.parse(rawInput);
    const nonce = decodeCanonicalBase64(
      input.checkNonce,
      CHECK_NONCE_BYTES,
      "checkNonce"
    );
    const tokenHash = hashCapabilityToken(input.registrationToken);
    const commitment = await this.repository.getHelperCheckCommitment(
      tokenHash,
      this.now()
    );
    if (!commitment) {
      return this.revealWithoutCommitment(tokenHash);
    }
    if (
      !verifyCheckCommitment(
        decodeCanonicalBase64(
          commitment.hpkePublicKey,
          HELPER_PUBLIC_KEY_BYTES,
          "hpkePublicKey"
        ),
        nonce,
        decodeCanonicalBase64(
          commitment.checkCommitment,
          CHECK_COMMITMENT_BYTES,
          "checkCommitment"
        )
      )
    ) {
      throw new HttpError(400, "The check nonce does not match this helper's commitment");
    }
    const helper = await this.repository.revealCheckNonce(
      tokenHash,
      input.checkNonce,
      this.now()
    );
    if (!helper) {
      throw new HttpError(409, REVEAL_REFUSED);
    }
    return stampHelperStatusSchema.parse(helper);
  }

  /**
   * The relay deletes a helper's commitment once its pair is confirmed or its
   * stamp is stopped, so a nonce can no longer be checked. A late repeat of a
   * reveal from a confirmed helper changes nothing and gets the current
   * status, as it did before the deletion.
   */
  private async revealWithoutCommitment(
    tokenHash: string
  ): Promise<StampHelperStatus> {
    const helper = await this.repository.getHelperStatus(tokenHash, this.now());
    if (!helper) {
      throw new HttpError(404, "Active helper session not found");
    }
    if (helper.state === "confirmed" && helper.ownCheckNonceRevealed) {
      return stampHelperStatusSchema.parse(helper);
    }
    throw new HttpError(409, REVEAL_REFUSED);
  }

  /** Stops the whole stamp, for example when the two check codes differ. */
  async abortHelper(
    rawInput: AbortStampHelperRequest
  ): Promise<ConfirmedStampHelper> {
    const input = abortStampHelperRequestSchema.parse(rawInput);
    const helper = await this.repository.abortHelper(
      hashCapabilityToken(input.registrationToken),
      input.reason,
      this.now()
    );
    if (!helper?.bundleId) {
      throw new HttpError(
        409,
        "Only a helper in a stamp that is still being set up can stop it"
      );
    }
    const bundle = await this.repository.getBundleById(helper.bundleId);
    if (!bundle) {
      throw new HttpError(404, "Stamp bundle not found");
    }
    return {
      helper: stampHelperStatusSchema.parse(helper),
      bundle: stampBundleDescriptorSchema.parse(bundle)
    };
  }

  async acceptMessage(
    rawMessage: SignedStampCiphertextMessage,
    auth: AuthContext,
    signingPublicKey: string
  ): Promise<SignedStampCiphertextMessage> {
    const message = signedStampCiphertextMessageSchema.parse(rawMessage);
    if (message.senderUserId !== auth.userId) {
      throw new HttpError(403, "Message sender does not match authenticated user");
    }
    if (message.senderSigningKeyId !== auth.deviceId) {
      throw new HttpError(403, "Message signing key does not match authenticated device");
    }
    const publicKey = decodeCanonicalBase64(
      signingPublicKey,
      32,
      "signingPublicKey"
    );
    if (!verifyStampCiphertextMessageSignature(message, publicKey)) {
      throw new HttpError(401, "Invalid ciphertext message signature");
    }
    const result = await this.repository.consumeStampAndStoreMessage(message);
    if (!result.accepted) {
      throw new HttpError(409, SEND_REFUSED[result.reason]);
    }
    return message;
  }

  async getPendingMessages(userId: string): Promise<SignedStampCiphertextMessage[]> {
    const messages = await this.repository.getPendingMessages(userId);
    return messages.map((message) =>
      signedStampCiphertextMessageSchema.parse(message)
    );
  }

  async acknowledgeMessage(messageId: string, userId: string): Promise<void> {
    const acknowledged = await this.repository.acknowledgeMessage(
      messageId,
      userId
    );
    if (!acknowledged) {
      throw new HttpError(404, "Pending stamp message not found");
    }
  }
}

function hashCapabilityToken(token: string): string {
  return createHash("sha256").update(token, "utf8").digest("hex");
}

function assertCanonicalBase64Length(
  value: string,
  expectedLength: number,
  field: string
): void {
  decodeCanonicalBase64(value, expectedLength, field);
}

function decodeCanonicalBase64(
  value: string,
  expectedLength: number,
  field: string
): Uint8Array {
  const bytes = Buffer.from(value, "base64");
  if (
    bytes.length !== expectedLength ||
    Buffer.from(bytes).toString("base64") !== value
  ) {
    throw new HttpError(400, `Invalid ${field}`);
  }
  return Uint8Array.from(bytes);
}
