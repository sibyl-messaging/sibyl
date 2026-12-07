import { CipherSuite, ExportOnly, HkdfSha256 } from "@hpke/core";
import { XWing } from "@hpke/hybridkem-x-wing";
import { sha256 } from "@noble/hashes/sha2.js";

import { computeCheckCommitment } from "../stamp/check.js";
import { encodeStampShareContext } from "../stamp/canonical.js";
import {
  CHECK_EXPORT_BYTES,
  CHECK_NONCE_BYTES,
  HELPER_ENCAPSULATION_BYTES,
  HELPER_PUBLIC_KEY_BYTES,
  STAMP_MAX_STAMP_COUNT
} from "../stamp/constants.js";
import { deriveStampShare } from "../stamp/derive.js";
import type { StampShare, StampShareContext } from "../stamp/types.js";
import { utf8ToBytes } from "../utils/encoding.js";

const STAMP_EXPORTER_CONTEXT = utf8ToBytes("sibyl/stamp-exporter/v3");
const CHECK_EXPORTER_CONTEXT = utf8ToBytes("sibyl/check-code/v3");
const STAMP_EXPORT_BYTES = 32;
// One line per stamp of the book, so at most as many as a book holds.
const MAX_STAMPS_PER_PAIR = STAMP_MAX_STAMP_COUNT;

export type RandomBytes = (length: number) => Uint8Array;

type HelperKeyPair = Awaited<ReturnType<XWing["generateKeyPair"]>>;

const defaultRandomBytes: RandomBytes = (length) =>
  crypto.getRandomValues(new Uint8Array(length));

function createSuite(): CipherSuite {
  return new CipherSuite({
    kem: new XWing(),
    kdf: new HkdfSha256(),
    aead: new ExportOnly()
  });
}

export interface DerivedPairSecrets {
  /** One 26-value line per stamp this pair makes. */
  stamps: StampShare[];
  /** Feeds the check code; never shown. */
  checkExport: Uint8Array;
}

export interface InitiatedPairSecrets extends DerivedPairSecrets {
  encapsulation: Uint8Array;
}

/**
 * The key material of one borrowed phone for one part of one stamp.
 * Everything secret stays inside this object until `destroy()`.
 */
export class HelperCryptoSession {
  private keyPair: HelperKeyPair | null;
  private nonce: Uint8Array | null;
  private readonly suite: CipherSuite;
  readonly publicKey: Uint8Array;
  readonly checkCommitment: Uint8Array;

  private constructor(
    suite: CipherSuite,
    keyPair: HelperKeyPair,
    publicKey: Uint8Array,
    nonce: Uint8Array
  ) {
    this.suite = suite;
    this.keyPair = keyPair;
    this.publicKey = publicKey;
    this.nonce = nonce;
    this.checkCommitment = computeCheckCommitment(publicKey, nonce);
  }

  static async create(
    randomBytes: RandomBytes = defaultRandomBytes
  ): Promise<HelperCryptoSession> {
    const suite = createSuite();
    const keyPair = await suite.kem.generateKeyPair();
    const publicKey = new Uint8Array(
      await suite.kem.serializePublicKey(keyPair.publicKey)
    );
    if (publicKey.length !== HELPER_PUBLIC_KEY_BYTES) {
      throw new Error("Unexpected helper public key size");
    }
    const nonce = randomBytes(CHECK_NONCE_BYTES);
    if (nonce.length !== CHECK_NONCE_BYTES) {
      throw new Error("Unexpected check nonce size");
    }
    return new HelperCryptoSession(suite, keyPair, publicKey, nonce);
  }

  /** A copy of this phone's nonce, for the reveal step only. */
  checkNonce(): Uint8Array {
    if (!this.nonce) {
      throw new Error("This helper session has ended");
    }
    return this.nonce.slice();
  }

  /** The Alice-side phone encapsulates to its partner's public key. */
  async initiate(
    peerPublicKey: Uint8Array,
    context: StampShareContext,
    stampCount = 1
  ): Promise<InitiatedPairSecrets> {
    this.requireKeyPair();
    if (peerPublicKey.length !== HELPER_PUBLIC_KEY_BYTES) {
      throw new Error("Unexpected partner public key size");
    }
    const info = hpkeInfo(context);
    try {
      const recipientPublicKey = await this.suite.kem.deserializePublicKey(
        peerPublicKey
      );
      const sender = await this.suite.createSenderContext({
        recipientPublicKey,
        info
      });
      const encapsulation = new Uint8Array(sender.enc);
      if (encapsulation.length !== HELPER_ENCAPSULATION_BYTES) {
        throw new Error("Unexpected encapsulation size");
      }
      const secrets = await exportPairSecrets(
        (label, length) => sender.export(label, length),
        context,
        stampCount
      );
      return { ...secrets, encapsulation };
    } finally {
      info.fill(0);
    }
  }

  /** The Bob-side phone opens the partner's encapsulation. */
  async respond(
    encapsulation: Uint8Array,
    context: StampShareContext,
    stampCount = 1
  ): Promise<DerivedPairSecrets> {
    const keyPair = this.requireKeyPair();
    if (encapsulation.length !== HELPER_ENCAPSULATION_BYTES) {
      throw new Error("Unexpected encapsulation size");
    }
    const info = hpkeInfo(context);
    try {
      const recipient = await this.suite.createRecipientContext({
        recipientKey: keyPair.privateKey,
        enc: encapsulation,
        info
      });
      return await exportPairSecrets(
        (label, length) => recipient.export(label, length),
        context,
        stampCount
      );
    } finally {
      info.fill(0);
    }
  }

  destroy(): void {
    this.nonce?.fill(0);
    this.nonce = null;
    // X-Wing private keys are plain objects holding a 32-byte seed. Zero it
    // where the library exposes it; otherwise dropping the reference is the
    // strongest primitive a browser offers.
    const privateKey = this.keyPair?.privateKey as unknown as { key?: unknown } | undefined;
    if (privateKey && privateKey.key instanceof Uint8Array) {
      privateKey.key.fill(0);
    }
    this.keyPair = null;
  }

  private requireKeyPair(): HelperKeyPair {
    if (!this.keyPair) {
      throw new Error("This helper session has ended");
    }
    return this.keyPair;
  }
}

function hpkeInfo(context: StampShareContext): Uint8Array {
  const contextBytes = encodeStampShareContext(context);
  try {
    return sha256(contextBytes);
  } finally {
    contextBytes.fill(0);
  }
}

async function exportPairSecrets(
  exporter: (label: Uint8Array, length: number) => Promise<ArrayBuffer>,
  context: StampShareContext,
  stampCount: number
): Promise<DerivedPairSecrets> {
  if (!Number.isInteger(stampCount) || stampCount < 1 || stampCount > MAX_STAMPS_PER_PAIR) {
    throw new Error("Stamp count is out of range");
  }
  const stampSecret = new Uint8Array(
    await exporter(STAMP_EXPORTER_CONTEXT, STAMP_EXPORT_BYTES)
  );
  try {
    const checkExport = new Uint8Array(
      await exporter(CHECK_EXPORTER_CONTEXT, CHECK_EXPORT_BYTES)
    );
    const stamps = Array.from({ length: stampCount }, (_, index) =>
      deriveStampShare(stampSecret, context, index)
    );
    return { stamps, checkExport };
  } finally {
    stampSecret.fill(0);
  }
}
