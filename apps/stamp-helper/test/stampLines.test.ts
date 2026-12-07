import { STAMP_PROTOCOL_VERSION, type StampHelperStatus } from "@sibyl/protocol";
import { describe, expect, it } from "vitest";

import { beforeLinked, paperHeading, stampLines, useSentence } from "../src/stampLines.js";

const LINES = [0, 1, 2].map((value) => new Array(26).fill(value));

describe("stamp lines", () => {
  it("marks even stamps send on the initiator's side and read on the other", () => {
    const initiator = stampLines(LINES, "initiator", "bundle_test_001", 1);
    const recipient = stampLines(LINES, "recipient", "bundle_test_001", 1);
    expect(initiator.map(paperHeading)).toEqual([
      "STAMP MZT9VE #1 · Part 2 · Send",
      "STAMP MZT9VE #2 · Part 2 · Read",
      "STAMP MZT9VE #3 · Part 2 · Send"
    ]);
    expect(recipient.map((line) => useSentence(line.use))).toEqual([
      "You read with this",
      "You send with this",
      "You read with this"
    ]);
    // The lines keep the released arrays, so wiping them wipes the numbers.
    expect(initiator[2]!.values).toBe(LINES[2]);
  });
});

describe("before the phone is linked", () => {
  const status: StampHelperStatus = {
    version: STAMP_PROTOCOL_VERSION,
    registrationId: "sth_1",
    state: "waiting_for_scan",
    pairId: null,
    bundleId: null,
    shareIndex: null,
    role: null,
    shareContext: null,
    stampCount: null,
    ownHpkePublicKey: null,
    peerHpkePublicKey: null,
    hpkeEncapsulation: null,
    peerCheckCommitment: null,
    peerCheckNonce: null,
    ownCheckNonceRevealed: false,
    ownConfirmed: false,
    peerConfirmed: false,
    expiresAtMs: 2_000
  };

  it("waits for the scan and the code, and nothing else", () => {
    expect(beforeLinked(status, 1_000)).toEqual({ type: "wait", stage: "scan" });
    expect(beforeLinked({ ...status, state: "waiting_for_code" }, 1_000)).toEqual({
      type: "wait",
      stage: "code"
    });
    expect(beforeLinked({ ...status, state: "paired" }, 1_000)).toMatchObject({
      type: "failed",
      failure: "tampered"
    });
    expect(beforeLinked(status, 2_000)).toMatchObject({ type: "failed", failure: "expired" });
  });
});
