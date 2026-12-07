import { ed25519 } from "@noble/curves/ed25519";
import {
  STAMP_PROTOCOL_VERSION,
  bytesToBase64,
  signStampCiphertextMessage,
  type SignedStampCiphertextMessage
} from "@sibyl/protocol";
import { describe, expect, it } from "vitest";

import {
  checkIncomingMessage,
  checkOutgoingStamp,
  compareFriendKeys,
  type FriendPin,
  type UserLookup
} from "../src/friendKeys.js";
import type { KnownStampBook } from "../src/stampBook.js";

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
    // Bob joined the book Alice started, so he sends with the odd indexes.
    stampIndex: 1,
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

// Alice started this book of 3: she sends with #1 and #3, Bob with #2.
const book: KnownStampBook = {
  bundleId: "stb_1",
  initiatorUserId: "usr_alice",
  recipientUserId: "usr_bob",
  stampCount: 3,
  used: []
};

const expected = {
  ownUserId: "usr_alice",
  conversationId: "con_1",
  books: { stb_1: book },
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
  it("accepts a message signed by the pinned phone, on a stamp Bob sends with", () => {
    expect(checkIncomingMessage(message(), expected)).toEqual({ ok: true });
  });

  it("accepts Bob's stamps in a book Bob started", () => {
    const bobsBook = {
      ...book,
      bundleId: "stb_2",
      initiatorUserId: "usr_bob",
      recipientUserId: "usr_alice"
    };
    const books = { stb_2: bobsBook };
    for (const stampIndex of [0, 2]) {
      const candidate = message({ bundleId: "stb_2", stampIndex });
      expect(checkIncomingMessage(candidate, { ...expected, books })).toEqual({ ok: true });
    }
    const wrongWay = message({ bundleId: "stb_2", stampIndex: 1 });
    const result = checkIncomingMessage(wrongWay, { ...expected, books });
    expect(result.ok ? "" : result.reason).toContain("only you send with");
  });

  it("refuses a stamp that is Alice's to send with", () => {
    for (const stampIndex of [0, 2]) {
      const result = checkIncomingMessage(message({ stampIndex }), expected);
      expect(result.ok).toBe(false);
      expect(result.ok ? "" : result.reason).toContain("only you send with");
    }
  });

  it("refuses a stamp number past the end of the book", () => {
    for (const stampIndex of [3, 5, 9]) {
      const result = checkIncomingMessage(message({ stampIndex }), expected);
      expect(result.ok).toBe(false);
      expect(result.ok ? "" : result.reason).toContain("not in the stamp book");
    }
  });

  it("refuses a stamp this phone already crossed out", () => {
    const books = { stb_1: { ...book, used: [1] } };
    const result = checkIncomingMessage(message(), { ...expected, books });
    expect(result.ok).toBe(false);
    expect(result.ok ? "" : result.reason).toContain("already crossed out");
  });

  it("checks the stamp index under the signature", () => {
    // Alice's book of 4 has #2 and #4 for Bob. Moving his message from #2 to
    // #4 breaks the signature.
    const books = { stb_1: { ...book, stampCount: 4 } };
    const moved = { ...message(), stampIndex: 3 };
    const result = checkIncomingMessage(moved, { ...expected, books });
    expect(result.ok ? "" : result.reason).toContain("signature");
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

  it("refuses everything when this phone made no stamp book", () => {
    const result = checkIncomingMessage(message(), { ...expected, books: {} });
    expect(result.ok).toBe(false);
    expect(result.ok ? "" : result.reason).toContain("did not help make");
  });

  it("is not fooled by a bundle id that names an object property", () => {
    const result = checkIncomingMessage(message({ bundleId: "constructor" }), expected);
    expect(result.ok ? "" : result.reason).toContain("did not help make");
  });
});

describe("outgoing stamp check", () => {
  const own = { ownUserId: "usr_alice", friend: bobPin };

  it("passes only for Alice's own unused stamps in this book", () => {
    expect(checkOutgoingStamp(book, 0, own)).toEqual({ ok: true });
    expect(checkOutgoingStamp(book, 2, own)).toEqual({ ok: true });
    expect(checkOutgoingStamp(book, 1, own).ok).toBe(false);
    expect(checkOutgoingStamp(book, 3, own).ok).toBe(false);
    expect(checkOutgoingStamp(book, -1, own).ok).toBe(false);
    expect(checkOutgoingStamp(undefined, 0, own).ok).toBe(false);
    expect(checkOutgoingStamp({ ...book, used: [0] }, 0, own).ok).toBe(false);
    expect(
      checkOutgoingStamp({ ...book, recipientUserId: "usr_mallory" }, 0, own).ok
    ).toBe(false);
  });

  it("follows the book when the friend started it", () => {
    const bobsBook = { ...book, initiatorUserId: "usr_bob", recipientUserId: "usr_alice" };
    expect(checkOutgoingStamp(bobsBook, 1, own)).toEqual({ ok: true });
    expect(checkOutgoingStamp(bobsBook, 0, own).ok).toBe(false);
  });
});
