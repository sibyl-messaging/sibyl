import {
  STAMP_PROTOCOL_VERSION,
  stampDirection,
  type StampBook,
  type StampBundleDescriptor
} from "@sibyl/protocol";
import { describe, expect, it } from "vitest";

import type { FriendPin } from "../src/friendKeys.js";
import { pinStampBook, summarizeStampBooks, type KnownStampBook } from "../src/stampBook.js";

const bob: FriendPin = {
  username: "bob7",
  userId: "usr_bob",
  devices: [{ id: "web_bob", signingPublicKey: "unused" }],
  pinnedAtMs: 1
};
const own = { ownUserId: "usr_alice", friend: bob };

function descriptor(overrides: Partial<StampBundleDescriptor> = {}): StampBundleDescriptor {
  return {
    version: STAMP_PROTOCOL_VERSION,
    sessionId: "sts_1",
    bundleId: "stb_1",
    initiatorUserId: "usr_alice",
    recipientUserId: "usr_bob",
    shareCount: 2,
    stampCount: 3,
    bundleSequence: 0,
    createdAtMs: 1_700_000_000_000,
    state: "ready",
    ...overrides
  };
}

function listed(book: StampBundleDescriptor, used: number[] = []): StampBook {
  return {
    descriptor: book,
    stamps: Array.from({ length: book.stampCount }, (_, stampIndex) => ({
      stampIndex,
      ...stampDirection(book, stampIndex),
      used: used.includes(stampIndex)
    }))
  };
}

function pin(book: StampBundleDescriptor): KnownStampBook {
  const outcome = pinStampBook(undefined, book, own);
  if (!outcome.ok) throw new Error(outcome.reason);
  return outcome.book;
}

describe("pinning a stamp book", () => {
  it("pins a book between the two people, whoever started it", () => {
    expect(pin(descriptor())).toEqual({
      bundleId: "stb_1",
      initiatorUserId: "usr_alice",
      recipientUserId: "usr_bob",
      stampCount: 3,
      used: []
    });
    const bobs = descriptor({ initiatorUserId: "usr_bob", recipientUserId: "usr_alice" });
    expect(pin(bobs).initiatorUserId).toBe("usr_bob");
  });

  it("refuses a book with someone else in it", () => {
    for (const people of [
      { initiatorUserId: "usr_alice", recipientUserId: "usr_mallory" },
      { initiatorUserId: "usr_mallory", recipientUserId: "usr_bob" },
      { initiatorUserId: "usr_alice", recipientUserId: "usr_alice" }
    ]) {
      expect(pinStampBook(undefined, descriptor(people), own).ok).toBe(false);
    }
  });

  it("refuses a book that changed after it was pinned", () => {
    const first = pin(descriptor());
    expect(pinStampBook(first, descriptor({ state: "pairing" }), own)).toEqual({
      ok: true,
      book: first
    });
    for (const changed of [
      descriptor({ stampCount: 5 }),
      descriptor({ initiatorUserId: "usr_bob", recipientUserId: "usr_alice" })
    ]) {
      const outcome = pinStampBook(first, changed, own);
      expect(outcome.ok ? "" : outcome.reason).toContain("changed");
    }
  });
});

describe("the stamp book screen", () => {
  it("lists Alice's unused stamps and counts Bob's, across books", () => {
    const first = descriptor();
    const second = descriptor({
      bundleId: "stb_2",
      initiatorUserId: "usr_bob",
      recipientUserId: "usr_alice",
      stampCount: 2
    });
    const known = { stb_1: pin(first), stb_2: pin(second) };
    const summary = summarizeStampBooks(
      known,
      [listed(first, [0]), listed(second)],
      "usr_alice"
    );
    expect(summary.mine.map((stamp) => [stamp.bundleId, stamp.stampIndex])).toEqual([
      ["stb_1", 2],
      ["stb_2", 1]
    ]);
    expect(summary.mine[0]!.name).toMatch(/^STAMP [A-Z0-9]{6} #3$/);
    expect(summary.friendCount).toBe(2);
  });

  it("trusts only books and stamps this phone knows", () => {
    const first = descriptor();
    const known = { stb_1: { ...pin(first), used: [2] } };
    const stranger = descriptor({ bundleId: "stb_9" });
    // The relay claims more stamps than the book has and forgets #2.
    const padded = listed(descriptor({ stampCount: 5 }));
    padded.stamps = padded.stamps.filter((stamp) => stamp.stampIndex !== 1);
    const summary = summarizeStampBooks(known, [padded, listed(stranger)], "usr_alice");
    expect(summary.mine.map((stamp) => stamp.stampIndex)).toEqual([0]);
    expect(summary.friendCount).toBe(0);
  });
});
