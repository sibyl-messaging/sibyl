import { ed25519 } from "@noble/curves/ed25519";
import { describe, expect, it } from "vitest";

import {
  assertStampBundleTransition,
  assertStampBundleUsable,
  assertStampMessageCanUseBundle,
  decodeWithStampBundle,
  decodeWithStampShare,
  deriveStampShare,
  encodeStampShareContext,
  encodeStampCiphertextMessageForSigning,
  encodeWithStampBundle,
  encodeWithStampShare,
  formatStampName,
  formatStampShare,
  formatPublicStampLabel,
  mapUniformBytesToStampValues,
  padStampCiphertext,
  parseStampShare,
  signStampCiphertextMessage,
  stampDirection,
  stampSenderRole,
  stampUseFor,
  unsignedStampCiphertextMessageSchema,
  verifyStampCiphertextMessageSignature,
  type StampBundleDescriptor,
  type StampShare,
  type StampShareContext,
  type UnsignedStampCiphertextMessage
} from "../src/index.js";

const FIRST_SHARE: StampShare = [
  3, 1, 20, 4, 17, 0, 0, 0, 0, 0, 0, 0, 0,
  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
];

const SECOND_SHARE: StampShare = [
  5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
  18, 19, 20, 21, 22, 23, 24, 25, 0, 1, 2, 3, 4
];

const SHARE_CONTEXT: StampShareContext = {
  version: 3,
  sessionId: "session_test_001",
  bundleId: "bundle_test_001",
  initiatorUserId: "alice",
  recipientUserId: "bob",
  shareIndex: 0,
  shareCount: 2,
  bundleSequence: 7
};

const UNSIGNED_MESSAGE: UnsignedStampCiphertextMessage = {
  version: 3,
  messageId: "message_test_001",
  conversationId: "conversation_alice_bob",
  bundleId: "bundle_test_001",
  stampIndex: 0,
  senderUserId: "alice",
  recipientUserId: "bob",
  ciphertext: "PLMXO",
  createdAtMs: 1_750_000_000_000,
  senderSigningKeyId: "alice_signing_key_001"
};

const READY_BUNDLE: StampBundleDescriptor = {
  version: 3,
  sessionId: "session_test_001",
  bundleId: "bundle_test_001",
  initiatorUserId: "alice",
  recipientUserId: "bob",
  shareCount: 2,
  stampCount: 3,
  bundleSequence: 7,
  createdAtMs: 1_749_999_999_000,
  state: "ready"
};

describe("paper wheel math", () => {
  it("matches the paper wheel examples", () => {
    expect(encodeWithStampShare("HI", FIRST_SHARE)).toBe("KJ");
    expect(decodeWithStampShare("KJ", FIRST_SHARE)).toBe("HI");
    expect(encodeWithStampShare("HELLO", FIRST_SHARE)).toBe("KFFPF");
  });

  it("combines multiple shares and decodes them again", () => {
    const ciphertext = encodeWithStampBundle("HELLO", [
      FIRST_SHARE,
      SECOND_SHARE
    ]);
    expect(ciphertext).toBe("PLMXO");
    expect(
      decodeWithStampBundle(ciphertext, [FIRST_SHARE, SECOND_SHARE])
    ).toBe("HELLO");
  });

  it("formats and parses the 00-25 values written on paper", () => {
    const written = formatStampShare(FIRST_SHARE);
    expect(written.startsWith("03 01 20 04 17")).toBe(true);
    expect(parseStampShare(written)).toEqual(FIRST_SHARE);
  });

  it("rejects text, lengths, and bundles the wheel cannot safely use", () => {
    expect(() => encodeWithStampShare("HELLO BOB", FIRST_SHARE)).toThrow();
    expect(() => encodeWithStampShare("a", FIRST_SHARE)).toThrow();
    expect(() => encodeWithStampBundle("HELLO", [FIRST_SHARE])).toThrow();
    expect(() => parseStampShare("26 ".repeat(26))).toThrow();
  });
});

describe("public paper stamp labels", () => {
  it("makes the same short, paper-safe label from the same bundle", () => {
    const first = formatPublicStampLabel("bundle_test_001");
    expect(first).toBe(formatPublicStampLabel("bundle_test_001"));
    expect(first).toMatch(/^STAMP [2-9A-HJ-NP-Z]{6}$/);
  });

  it("changes when the bundle changes", () => {
    expect(formatPublicStampLabel("bundle_test_001")).not.toBe(
      formatPublicStampLabel("bundle_test_002")
    );
  });

  it("numbers each stamp of a book from 1", () => {
    expect(formatStampName("bundle_test_001", 0)).toBe("STAMP MZT9VE #1");
    expect(formatStampName("bundle_test_001", 9)).toBe("STAMP MZT9VE #10");
    expect(() => formatStampName("bundle_test_001", 10)).toThrow("out of range");
  });
});

describe("stamp book direction", () => {
  it("gives even stamps to the person who started and odd ones to the other", () => {
    expect([0, 1, 2, 3, 9].map(stampSenderRole)).toEqual([
      "initiator",
      "recipient",
      "initiator",
      "recipient",
      "recipient"
    ]);
    for (const bad of [-1, 10, 1.5, Number.NaN]) {
      expect(() => stampSenderRole(bad)).toThrow("out of range");
    }
  });

  it("tells each side whether it sends or reads", () => {
    expect([0, 1, 2].map((index) => stampUseFor("initiator", index))).toEqual([
      "send",
      "read",
      "send"
    ]);
    expect([0, 1, 2].map((index) => stampUseFor("recipient", index))).toEqual([
      "read",
      "send",
      "read"
    ]);
  });

  it("names the sender and recipient of each stamp", () => {
    const people = { initiatorUserId: "alice", recipientUserId: "bob" };
    expect(stampDirection(people, 0)).toEqual({ senderUserId: "alice", recipientUserId: "bob" });
    expect(stampDirection(people, 1)).toEqual({ senderUserId: "bob", recipientUserId: "alice" });
  });
});

describe("unbiased helper-pair share derivation", () => {
  it("rejects bytes outside the largest complete 26-value range", () => {
    expect(
      mapUniformBytesToStampValues(
        Uint8Array.from([0, 25, 26, 233, 234, 255])
      )
    ).toEqual([0, 25, 0, 25]);
    expect(mapUniformBytesToStampValues(Uint8Array.from([1]), 0)).toEqual([]);
  });

  it("matches the fixed Protocol v3 derivation vector", () => {
    const exporterSecret = Uint8Array.from({ length: 32 }, (_, index) => index);
    expect(deriveStampShare(exporterSecret, SHARE_CONTEXT)).toEqual([
      1, 13, 8, 21, 12, 5, 2, 17, 2, 10, 0, 23, 21,
      13, 12, 4, 0, 21, 7, 25, 0, 2, 5, 12, 4, 14
    ]);
    expect(deriveStampShare(exporterSecret, SHARE_CONTEXT, 1)).toEqual([
      9, 25, 9, 2, 15, 2, 13, 23, 10, 10, 4, 23, 15,
      23, 2, 16, 8, 7, 11, 24, 24, 15, 6, 18, 9, 25
    ]);
  });

  it("binds the share to the part count and refuses impossible parts", () => {
    const exporterSecret = new Uint8Array(32).fill(7);
    expect(deriveStampShare(exporterSecret, SHARE_CONTEXT)).not.toEqual(
      deriveStampShare(exporterSecret, { ...SHARE_CONTEXT, shareCount: 3 })
    );
    expect(() =>
      deriveStampShare(exporterSecret, { ...SHARE_CONTEXT, shareIndex: 2 })
    ).toThrow("smaller than the share count");
    expect(() => deriveStampShare(exporterSecret, SHARE_CONTEXT, -1)).toThrow(
      "out of range"
    );
  });

  it("binds the share to every canonical session field", () => {
    const exporterSecret = new Uint8Array(32).fill(7);
    const first = deriveStampShare(exporterSecret, SHARE_CONTEXT);
    const second = deriveStampShare(exporterSecret, {
      ...SHARE_CONTEXT,
      recipientUserId: "mallory"
    });
    expect(first).not.toEqual(second);
    expect(encodeStampShareContext(SHARE_CONTEXT)).toEqual(
      encodeStampShareContext({ ...SHARE_CONTEXT })
    );
  });

  it("refuses low-entropy exporter material", () => {
    expect(() => deriveStampShare(new Uint8Array(31), SHARE_CONTEXT)).toThrow(
      "at least 32 bytes"
    );
  });
});

describe("bundle lifecycle and recipient binding", () => {
  it("allows only the forward one-use lifecycle", () => {
    expect(() => assertStampBundleTransition("proposed", "pairing")).not.toThrow();
    expect(() => assertStampBundleTransition("pairing", "ready")).not.toThrow();
    expect(() => assertStampBundleTransition("ready", "consumed")).not.toThrow();
    expect(() => assertStampBundleTransition("consumed", "ready")).toThrow();
    expect(() => assertStampBundleTransition("ready", "ready")).toThrow();
    expect(() => assertStampBundleUsable("consumed")).toThrow();
  });

  it("accepts only the intended sender, recipient, stamp, and bundle", () => {
    expect(() =>
      assertStampMessageCanUseBundle(UNSIGNED_MESSAGE, READY_BUNDLE)
    ).not.toThrow();
    const fromBob = {
      ...UNSIGNED_MESSAGE,
      stampIndex: 1,
      senderUserId: "bob",
      recipientUserId: "alice"
    };
    expect(() => assertStampMessageCanUseBundle(fromBob, READY_BUNDLE)).not.toThrow();
    expect(() =>
      assertStampMessageCanUseBundle({ ...fromBob, stampIndex: 2 }, READY_BUNDLE)
    ).toThrow("different sender");
    expect(() =>
      assertStampMessageCanUseBundle({ ...UNSIGNED_MESSAGE, stampIndex: 1 }, READY_BUNDLE)
    ).toThrow("different sender");
    expect(() =>
      assertStampMessageCanUseBundle({ ...UNSIGNED_MESSAGE, stampIndex: 4 }, READY_BUNDLE)
    ).toThrow("no stamp with that index");
    expect(() =>
      assertStampMessageCanUseBundle(
        { ...UNSIGNED_MESSAGE, recipientUserId: "mallory" },
        READY_BUNDLE
      )
    ).toThrow("different recipient");
    expect(() =>
      assertStampMessageCanUseBundle(UNSIGNED_MESSAGE, {
        ...READY_BUNDLE,
        state: "consumed"
      })
    ).toThrow("not usable");
  });
});

describe("signed ciphertext-only messages", () => {
  it("verifies fixed-key messages and rejects tampering", () => {
    const privateKey = Uint8Array.from({ length: 32 }, (_, index) => index);
    const publicKey = ed25519.getPublicKey(privateKey);
    const signed = signStampCiphertextMessage(UNSIGNED_MESSAGE, privateKey);

    expect(verifyStampCiphertextMessageSignature(signed, publicKey)).toBe(true);
    expect(
      verifyStampCiphertextMessageSignature(
        { ...signed, ciphertext: "PLMXP" },
        publicKey
      )
    ).toBe(false);
    expect(
      verifyStampCiphertextMessageSignature(
        { ...signed, recipientUserId: "mallory" },
        publicKey
      )
    ).toBe(false);
  });

  it("matches the fixed signing bytes and signature vector", () => {
    const privateKey = Uint8Array.from({ length: 32 }, (_, index) => index);
    expect(Buffer.from(ed25519.getPublicKey(privateKey)).toString("hex")).toBe(
      "03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8"
    );
    expect(
      new TextDecoder().decode(encodeStampCiphertextMessageForSigning(UNSIGNED_MESSAGE))
    ).toBe(
      '["sibyl/stamp-ciphertext-message/v4",["version",3],["messageId","message_test_001"],' +
        '["conversationId","conversation_alice_bob"],["bundleId","bundle_test_001"],' +
        '["stampIndex",0],["senderUserId","alice"],["recipientUserId","bob"],' +
        '["ciphertext","PLMXO"],["createdAtMs",1750000000000],' +
        '["senderSigningKeyId","alice_signing_key_001"]]'
    );
    const signed = signStampCiphertextMessage(UNSIGNED_MESSAGE, privateKey);
    expect(Buffer.from(signed.signature, "base64").toString("hex")).toBe(
      "fe2abe15a5337e7f109dcfb4acef00239f02363dba024198fe5b4bb664be7ab9" +
        "0a0a9d17172df4f2242ae461833ebe7c0a502e5b9384892291baec8367b6be0a"
    );
  });

  it("signs the stamp index, so moving a message to another stamp breaks it", () => {
    const privateKey = Uint8Array.from({ length: 32 }, (_, index) => index);
    const publicKey = ed25519.getPublicKey(privateKey);
    const signed = signStampCiphertextMessage(UNSIGNED_MESSAGE, privateKey);
    for (const stampIndex of [1, 2, 9]) {
      expect(
        verifyStampCiphertextMessageSignature({ ...signed, stampIndex }, publicKey)
      ).toBe(false);
    }
  });

  it("requires a stamp index from 0 to 9", () => {
    const { stampIndex: _stampIndex, ...withoutIndex } = UNSIGNED_MESSAGE;
    for (const bad of [withoutIndex, { ...UNSIGNED_MESSAGE, stampIndex: 10 }, { ...UNSIGNED_MESSAGE, stampIndex: -1 }, { ...UNSIGNED_MESSAGE, stampIndex: 0.5 }]) {
      expect(() => unsignedStampCiphertextMessageSchema.parse(bad)).toThrow();
    }
  });

  it("rejects plaintext and other undeclared payload fields", () => {
    expect(() =>
      unsignedStampCiphertextMessageSchema.parse({
        ...UNSIGNED_MESSAGE,
        plaintext: "HELLO"
      })
    ).toThrow();
  });
});

describe("length-hiding ciphertext padding", () => {
  it("keeps the typed letters and fills the rest to 26 letters", () => {
    const padded = padStampCiphertext("KFFPF");
    expect(padded).toHaveLength(26);
    expect(padded.startsWith("KFFPF")).toBe(true);
    expect(padded).toMatch(/^[A-Z]{26}$/);
  });

  it("leaves a full 26-letter ciphertext unchanged", () => {
    const full = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    expect(padStampCiphertext(full, () => {
      throw new Error("no randomness should be needed");
    })).toBe(full);
  });

  it("skips biased bytes so every filler letter is equally likely", () => {
    const source = () =>
      Uint8Array.from({ length: 26 }, (_, index) =>
        index % 2 === 0 ? 255 : index
      );
    // Bytes 255 are rejected; bytes 1, 3, 5, ... map to B, D, F, ...
    expect(padStampCiphertext("HELLOXX", source)).toBe(
      "HELLOXXBDFHJLNPRTVXZBDFHJL"
    );
  });

  it("rejects text the wheel cannot produce", () => {
    expect(() => padStampCiphertext("")).toThrow();
    expect(() => padStampCiphertext("hello")).toThrow();
    expect(() => padStampCiphertext("A".repeat(27))).toThrow();
  });

  it("fails instead of looping when the random source is broken", () => {
    expect(() =>
      padStampCiphertext("HI", () => new Uint8Array(26).fill(255))
    ).toThrow("Unable to collect enough random filler letters");
  });
});
