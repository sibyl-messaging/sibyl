import { ed25519 } from "@noble/curves/ed25519";
import {
  STAMP_PROTOCOL_VERSION,
  bytesToBase64,
  signStampCiphertextMessage,
  type SignedStampCiphertextMessage,
  type StampBundleDescriptor
} from "@sibyl/protocol";
import { describe, expect, it } from "vitest";

import {
  checkIncomingMessage,
  checkOutgoingStamp,
  compareFriendKeys,
  type FriendPin,
  type UserLookup
} from "../src/friendKeys.js";

const bobSeed = new Uint8Array(32).fill(7);
const bobKey = bytesToBase64(ed25519.getPublicKey(bobSeed));
const otherSeed = new Uint8Array(32).fill(9);
const otherKey = bytesToBase64(ed25519.getPublicKey(otherSeed));

const bobLookup: UserLookup = {
  id: "usr_bob",
  username: "bob7",
  status: "active",
  devices: [{ id: "web_bob", signingPublicKey: bobKey }]
};

const bobPin: FriendPin = {
  username: "bob7",
  userId: "usr_bob",
  devices: [{ id: "web_bob", signingPublicKey: bobKey }],
  pinnedAtMs: 1_700_000_000_000
};

function message(
  overrides: Partial<SignedStampCiphertextMessage> = {},
  seed = bobSeed
): SignedStampCiphertextMessage {
  const { signature: _ignored, ...rest } = {
    version: STAMP_PROTOCOL_VERSION,
    messageId: "webmsg_1",
    conversationId: "con_1",
    bundleId: "stb_1",
    senderUserId: "usr_bob",
    recipientUserId: "usr_alice",
    ciphertext: "QWERTYUIOPASDFGHJKLZXCVBNM",
    createdAtMs: 1_700_000_000_000,
    senderSigningKeyId: "web_bob",
    signature: "",
    ...overrides
  };
  return signStampCiphertextMessage(rest, seed);
}

const expected = {
  ownUserId: "usr_alice",
  conversationId: "con_1",
  stampBundleId: "stb_1",
  friend: bobPin
};

describe("friend key pinning", () => {
  it("pins on first sight and stays quiet while nothing changes", () => {
    const first = compareFriendKeys(null, bobLookup, 5);
    expect(first.kind).toBe("pinned");
    expect(first.pin).toEqual({ ...bobPin, pinnedAtMs: 5 });
    expect(compareFriendKeys(first.pin, bobLookup, 9).kind).toBe("unchanged");
  });

  it("treats any change as a warning", () => {
    const swapped = { ...bobLookup, devices: [{ id: "web_bob", signingPublicKey: otherKey }] };
    const added = {
      ...bobLookup,
      devices: [...bobLookup.devices, { id: "web_new", signingPublicKey: otherKey }]
    };
    const replaced = { ...bobLookup, devices: [{ id: "web_new", signingPublicKey: bobKey }] };
    const otherUser = { ...bobLookup, id: "usr_mallory" };
    for (const lookup of [swapped, added, replaced, otherUser]) {
      expect(compareFriendKeys(bobPin, lookup, 9).kind).toBe("changed");
    }
  });

  it("refuses a damaged key from the relay", () => {
    const damaged = { ...bobLookup, devices: [{ id: "web_bob", signingPublicKey: "AAAA" }] };
    expect(() => compareFriendKeys(null, damaged, 1)).toThrow("damaged");
    expect(() => compareFriendKeys(null, { ...bobLookup, devices: [] }, 1)).toThrow("damaged");
  });
});

describe("incoming message checks", () => {
  it("accepts a message signed by the pinned phone, for this stamp", () => {
    expect(checkIncomingMessage(message(), expected)).toEqual({ ok: true });
  });

  it("refuses a message the relay wrote or changed", () => {
    const forged = message({}, otherSeed);
    const changed = { ...message(), ciphertext: "AAAAAAAAAAAAAAAAAAAAAAAAAA" };
    const cases: Array<[SignedStampCiphertextMessage, string]> = [
      [forged, "signature"],
      [changed, "signature"],
      [message({ senderSigningKeyId: "web_other" }, otherSeed), "never used"],
      [message({ bundleId: "stb_2" }), "did not help make"],
      [message({ conversationId: "con_2" }), "different conversation"],
      [message({ senderUserId: "usr_mallory" }), "does not come from bob7"],
      [message({ recipientUserId: "usr_carol" }), "not sent to you"]
    ];
    for (const [candidate, reason] of cases) {
      const result = checkIncomingMessage(candidate, expected);
      expect(result.ok).toBe(false);
      expect(result.ok ? "" : result.reason).toContain(reason);
    }
  });

  it("refuses everything when this phone made no stamp", () => {
    const result = checkIncomingMessage(message(), { ...expected, stampBundleId: undefined });
    expect(result.ok).toBe(false);
  });
});

describe("outgoing stamp check", () => {
  const descriptor: StampBundleDescriptor = {
    version: STAMP_PROTOCOL_VERSION,
    sessionId: "ses_1",
    bundleId: "stb_1",
    initiatorUserId: "usr_alice",
    recipientUserId: "usr_bob",
    shareCount: 2,
    bundleSequence: 0,
    createdAtMs: 1_700_000_000_000,
    state: "ready"
  };
  const own = { ownUserId: "usr_alice", stampBundleId: "stb_1", friend: bobPin };

  it("passes only for this pair and this stamp", () => {
    expect(checkOutgoingStamp(descriptor, own)).toEqual({ ok: true });
    expect(checkOutgoingStamp({ ...descriptor, recipientUserId: "usr_mallory" }, own).ok).toBe(false);
    expect(checkOutgoingStamp({ ...descriptor, initiatorUserId: "usr_bob" }, own).ok).toBe(false);
    expect(checkOutgoingStamp({ ...descriptor, bundleId: "stb_2" }, own).ok).toBe(false);
  });
});
