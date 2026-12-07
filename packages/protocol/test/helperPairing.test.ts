import { describe, expect, it } from "vitest";

import {
  CHECK_NONCE_BYTES,
  HELPER_ENCAPSULATION_BYTES,
  HELPER_PUBLIC_KEY_BYTES,
  bytesToBase64,
  computeCheckCommitment,
  deriveCheckCode,
  formatCheckCode,
  verifyCheckCommitment,
  type StampHelperStatus,
  type StampShareContext
} from "../src/index.js";
import {
  HelperCryptoSession,
  HelperPairing,
  type PairingAction
} from "../src/helper/index.js";

const NOW = 1_800_000_000_000;

const CONTEXT: StampShareContext = {
  version: 3,
  sessionId: "session_test_001",
  bundleId: "bundle_test_001",
  initiatorUserId: "alice",
  recipientUserId: "bob",
  shareIndex: 0,
  shareCount: 2,
  bundleSequence: 7
};

interface PublicSide {
  publicKey: Uint8Array;
  commitment: Uint8Array;
  nonce: Uint8Array | null;
}

/** What one borrowed phone is told about its partner. */
interface View {
  role: "initiator" | "recipient";
  context: StampShareContext;
  peer: PublicSide;
  encapsulation: Uint8Array | null;
  state?: StampHelperStatus["state"];
  stampCount?: number | null;
}

function status(own: HelperCryptoSession, view: View): StampHelperStatus {
  return {
    version: 3,
    registrationId: "reg",
    state: view.state ?? "paired",
    pairId: "pair_0",
    bundleId: view.context.bundleId,
    shareIndex: view.context.shareIndex,
    role: view.role,
    shareContext: view.context,
    stampCount: view.stampCount === undefined ? 1 : view.stampCount,
    ownHpkePublicKey: bytesToBase64(own.publicKey),
    peerHpkePublicKey: bytesToBase64(view.peer.publicKey),
    hpkeEncapsulation: view.encapsulation ? bytesToBase64(view.encapsulation) : null,
    peerCheckCommitment: bytesToBase64(view.peer.commitment),
    peerCheckNonce: view.peer.nonce ? bytesToBase64(view.peer.nonce) : null,
    ownCheckNonceRevealed: false,
    ownConfirmed: false,
    peerConfirmed: false,
    expiresAtMs: NOW + 60_000
  };
}

function publicSide(session: HelperCryptoSession): PublicSide {
  return { publicKey: session.publicKey, commitment: session.checkCommitment, nonce: null };
}

/**
 * Runs a phone's state machine against a view until it waits or compares,
 * applying publish/reveal actions the way the page would.
 */
async function drive(
  pairing: HelperPairing,
  own: HelperCryptoSession,
  view: () => View,
  onPublish: (encapsulation: Uint8Array) => void,
  onReveal: (nonce: Uint8Array) => void
): Promise<PairingAction> {
  for (let step = 0; step < 10; step += 1) {
    const action = await pairing.observe(status(own, view()), NOW);
    if (action.type === "publish_encapsulation") {
      onPublish(Buffer.from(action.hpkeEncapsulation, "base64"));
      pairing.markEncapsulationPublished();
      continue;
    }
    if (action.type === "reveal_check_nonce") {
      onReveal(Buffer.from(action.checkNonce, "base64"));
      pairing.markCheckNonceRevealed();
      continue;
    }
    return action;
  }
  throw new Error("state machine did not settle");
}

async function honestPair(
  contexts = { alice: CONTEXT, bob: CONTEXT },
  stampCount = 1
) {
  const alice = await HelperCryptoSession.create();
  const bob = await HelperCryptoSession.create();
  const alicePairing = new HelperPairing(alice, stampCount);
  const bobPairing = new HelperPairing(bob, stampCount);
  let encapsulation: Uint8Array | null = null;
  const aliceSide = publicSide(alice);
  const bobSide = publicSide(bob);

  const aliceView = (): View => ({ role: "initiator", context: contexts.alice, peer: bobSide, encapsulation, stampCount });
  const bobView = (): View => ({ role: "recipient", context: contexts.bob, peer: aliceSide, encapsulation, stampCount });

  let aliceAction = await drive(alicePairing, alice, aliceView, (enc) => { encapsulation = enc; }, (n) => { aliceSide.nonce = n; });
  let bobAction = await drive(bobPairing, bob, bobView, () => undefined, (n) => { bobSide.nonce = n; });
  aliceAction = await drive(alicePairing, alice, aliceView, () => undefined, () => undefined);
  bobAction = await drive(bobPairing, bob, bobView, () => undefined, () => undefined);
  return { aliceAction, bobAction, alicePairing, bobPairing };
}

function codeOf(action: PairingAction): string {
  if (action.type !== "compare_codes") {
    throw new Error(`expected a code, got ${JSON.stringify(action)}`);
  }
  return action.checkCode;
}

describe("check code primitives", () => {
  it("matches the fixed commitment and check-code vectors", () => {
    const fill = (length: number, value: number) => new Uint8Array(length).fill(value);
    expect(
      Buffer.from(computeCheckCommitment(fill(1216, 1), fill(32, 4))).toString("hex")
    ).toBe("968c375831cf2052cdfce059774a1d794ff11605ea55ecfa18abcee28129f0e3");
    expect(
      deriveCheckCode({
        context: CONTEXT,
        initiatorPublicKey: fill(1216, 1),
        recipientPublicKey: fill(1216, 2),
        encapsulation: fill(1120, 3),
        initiatorNonce: fill(32, 4),
        recipientNonce: fill(32, 5),
        checkExport: fill(32, 6)
      })
    ).toBe("431774");
    expect(formatCheckCode("431774")).toBe("431 774");
  });

  it("opens a commitment only with the same key and nonce", () => {
    const key = new Uint8Array(1216).fill(9);
    const nonce = new Uint8Array(32).fill(1);
    const commitment = computeCheckCommitment(key, nonce);
    expect(verifyCheckCommitment(key, nonce, commitment)).toBe(true);
    expect(verifyCheckCommitment(key, new Uint8Array(32).fill(2), commitment)).toBe(false);
    expect(verifyCheckCommitment(new Uint8Array(1216).fill(8), nonce, commitment)).toBe(false);
    expect(verifyCheckCommitment(key, nonce.subarray(1), commitment)).toBe(false);
  });
});

describe("quantum-safe helper session", () => {
  it("uses X-Wing sizes and gives both phones the same stamps", async () => {
    const alice = await HelperCryptoSession.create();
    const bob = await HelperCryptoSession.create();
    expect(alice.publicKey.length).toBe(HELPER_PUBLIC_KEY_BYTES);
    const sent = await alice.initiate(bob.publicKey, CONTEXT, 3);
    expect(sent.encapsulation.length).toBe(HELPER_ENCAPSULATION_BYTES);
    const received = await bob.respond(sent.encapsulation, CONTEXT, 3);
    expect(received.stamps).toEqual(sent.stamps);
    expect(received.checkExport).toEqual(sent.checkExport);
    expect(sent.stamps[0]).not.toEqual(sent.stamps[1]);
  });

  it("gives a different stamp, not an error, for a changed key exchange", async () => {
    const alice = await HelperCryptoSession.create();
    const bob = await HelperCryptoSession.create();
    const sent = await alice.initiate(bob.publicKey, CONTEXT);
    const tampered = sent.encapsulation.slice();
    tampered[10]! ^= 1;
    const received = await bob.respond(tampered, CONTEXT);
    expect(received.stamps[0]).not.toEqual(sent.stamps[0]);
    expect(received.checkExport).not.toEqual(sent.checkExport);
  });

  it("binds the key exchange to the setup details", async () => {
    const alice = await HelperCryptoSession.create();
    const bob = await HelperCryptoSession.create();
    const sent = await alice.initiate(bob.publicKey, CONTEXT);
    const received = await bob.respond(sent.encapsulation, { ...CONTEXT, shareIndex: 1 });
    expect(received.stamps[0]).not.toEqual(sent.stamps[0]);
  });

  it("wipes its nonce when destroyed", async () => {
    const session = await HelperCryptoSession.create();
    expect(session.checkNonce().length).toBe(CHECK_NONCE_BYTES);
    session.destroy();
    expect(() => session.checkNonce()).toThrow("ended");
  });
});

describe("helper pairing with an honest relay", () => {
  it("shows both phones the same code and releases the stamp after it is typed", async () => {
    const { aliceAction, bobAction, alicePairing, bobPairing } = await honestPair();
    expect(codeOf(aliceAction)).toBe(codeOf(bobAction));
    expect(aliceAction).toMatchObject({ shareIndex: 0, shareCount: 2, bundleId: "bundle_test_001" });

    const aliceResult = alicePairing.checkTypedCode(codeOf(bobAction));
    const bobResult = bobPairing.checkTypedCode(formatCheckCode(codeOf(aliceAction)));
    expect(aliceResult.result).toBe("match");
    expect(bobResult.result).toBe("match");
    if (aliceResult.result === "match" && bobResult.result === "match") {
      expect(aliceResult.stamps).toEqual(bobResult.stamps);
    }
  });

  it("allows one typing slip, then treats a second wrong code as an attack", async () => {
    const { aliceAction, alicePairing } = await honestPair();
    const wrong = codeOf(aliceAction) === "000000" ? "111111" : "000000";
    expect(alicePairing.checkTypedCode("12")).toEqual({ result: "incomplete" });
    expect(alicePairing.checkTypedCode(wrong)).toEqual({ result: "retry" });
    expect(alicePairing.checkTypedCode(wrong)).toEqual({ result: "mismatch" });
    expect(alicePairing.isReleased).toBe(false);
  });

  it("releases one line per stamp and the side each phone latched", async () => {
    const { aliceAction, bobAction, alicePairing, bobPairing } = await honestPair(undefined, 3);
    const aliceResult = alicePairing.checkTypedCode(codeOf(bobAction));
    const bobResult = bobPairing.checkTypedCode(codeOf(aliceAction));
    if (aliceResult.result !== "match" || bobResult.result !== "match") {
      throw new Error("expected both phones to match");
    }
    expect(aliceResult.role).toBe("initiator");
    expect(bobResult.role).toBe("recipient");
    expect(aliceResult.stamps).toHaveLength(3);
    expect(aliceResult.stamps).toEqual(bobResult.stamps);
    expect(new Set(aliceResult.stamps.map((line) => line.join(","))).size).toBe(3);
  });

  it("gives different codes when the relay relabels one side's part", async () => {
    const { aliceAction, bobAction } = await honestPair({
      alice: CONTEXT,
      bob: { ...CONTEXT, shareIndex: 1 }
    });
    expect(codeOf(aliceAction)).not.toBe(codeOf(bobAction));
  });
});

describe("helper pairing against a relay that swaps keys", () => {
  async function mitm() {
    const alice = await HelperCryptoSession.create();
    const bob = await HelperCryptoSession.create();
    // The attacker plays Bob's phone to Alice and Alice's phone to Bob.
    const fakeBob = await HelperCryptoSession.create();
    const fakeAlice = await HelperCryptoSession.create();
    const alicePairing = new HelperPairing(alice);
    const bobPairing = new HelperPairing(bob);

    const aliceSide = publicSide(alice);
    const bobSide = publicSide(bob);
    const fakeBobSide = publicSide(fakeBob);
    const fakeAliceSide = publicSide(fakeAlice);
    let aliceEncapsulation: Uint8Array | null = null;

    // Attacker as initiator towards Bob.
    const towardsBob = await fakeAlice.initiate(bob.publicKey, CONTEXT);
    const aliceView = (): View => ({ role: "initiator", context: CONTEXT, peer: fakeBobSide, encapsulation: aliceEncapsulation });
    const bobView = (): View => ({ role: "recipient", context: CONTEXT, peer: fakeAliceSide, encapsulation: towardsBob.encapsulation });

    // Worst case ordering: the attacker sees both real nonces before it
    // reveals its own, which are already fixed by its commitments.
    await drive(alicePairing, alice, aliceView, (enc) => { aliceEncapsulation = enc; }, (n) => { aliceSide.nonce = n; });
    await drive(bobPairing, bob, bobView, () => undefined, (n) => { bobSide.nonce = n; });
    fakeBobSide.nonce = fakeBob.checkNonce();
    fakeAliceSide.nonce = fakeAlice.checkNonce();
    const towardsAlice = await fakeBob.respond(aliceEncapsulation!, CONTEXT);

    const aliceAction = await drive(alicePairing, alice, aliceView, () => undefined, () => undefined);
    const bobAction = await drive(bobPairing, bob, bobView, () => undefined, () => undefined);
    return { aliceAction, bobAction, alicePairing, bobPairing, towardsAlice, towardsBob, alice, aliceView, aliceSide, fakeBob, fakeBobSide };
  }

  it("would learn both stamps, but the two people see different codes", async () => {
    const { aliceAction, bobAction, alicePairing, bobPairing, towardsAlice, towardsBob } = await mitm();
    expect(codeOf(aliceAction)).not.toBe(codeOf(bobAction));

    // Typing the code Alice reads aloud fails twice on Bob's phone, so no
    // numbers appear there.
    expect(bobPairing.checkTypedCode(codeOf(aliceAction)).result).toBe("retry");
    expect(bobPairing.checkTypedCode(codeOf(aliceAction)).result).toBe("mismatch");
    expect(bobPairing.isReleased).toBe(false);

    // Had the check been skipped, the attacker would hold Alice's numbers.
    const skipped = alicePairing.checkTypedCode(codeOf(aliceAction));
    expect(skipped.result).toBe("match");
    if (skipped.result === "match") {
      expect(skipped.stamps).toEqual(towardsAlice.stamps);
    }
    expect(towardsBob.stamps).toHaveLength(1);
  });

  it("stops after the first change, so the relay cannot keep trying keys", async () => {
    const alice = await HelperCryptoSession.create();
    const pairing = new HelperPairing(alice);
    const first = await HelperCryptoSession.create();
    let reveals = 0;
    let encapsulation: Uint8Array | null = null;
    const firstSide = publicSide(first);
    let current = firstSide;
    const view = (): View => ({ role: "initiator", context: CONTEXT, peer: current, encapsulation });

    const action = await drive(pairing, alice, view, (enc) => { encapsulation = enc; }, () => { reveals += 1; });
    expect(action).toEqual({ type: "wait", stage: "partner_check" });
    expect(reveals).toBe(1);

    for (let attempt = 0; attempt < 4096; attempt += 1) {
      const nonce = new Uint8Array(32);
      new DataView(nonce.buffer).setUint32(0, attempt);
      const fakeKey = first.publicKey.slice();
      fakeKey[0] = attempt & 0xff;
      current = { publicKey: fakeKey, commitment: computeCheckCommitment(fakeKey, nonce), nonce };
      const next = await pairing.observe(status(alice, view()), NOW);
      expect(next).toMatchObject({ type: "failed", failure: "tampered" });
    }
    expect(reveals).toBe(1);
  });

  it("treats a nonce that does not open the promise as tampering", async () => {
    const alice = await HelperCryptoSession.create();
    const bob = await HelperCryptoSession.create();
    const pairing = new HelperPairing(alice);
    let encapsulation: Uint8Array | null = null;
    const bobSide = publicSide(bob);
    const view = (): View => ({ role: "initiator", context: CONTEXT, peer: bobSide, encapsulation });
    await drive(pairing, alice, view, (enc) => { encapsulation = enc; }, () => undefined);
    bobSide.nonce = new Uint8Array(32).fill(1);
    expect(await pairing.observe(status(alice, view()), NOW)).toMatchObject({
      type: "failed",
      failure: "tampered"
    });
  });

  it("treats a changed key exchange, role or part after latching as tampering", async () => {
    const alice = await HelperCryptoSession.create();
    const bob = await HelperCryptoSession.create();
    const sent = await alice.initiate(bob.publicKey, CONTEXT);
    const bobPairing = new HelperPairing(bob);
    const aliceSide = publicSide(alice);
    let encapsulation: Uint8Array = sent.encapsulation;
    let context = CONTEXT;
    let role: View["role"] = "recipient";
    const view = (): View => ({ role, context, peer: aliceSide, encapsulation });
    await drive(bobPairing, bob, view, () => undefined, () => undefined);

    const other = await HelperCryptoSession.create();
    encapsulation = (await other.initiate(bob.publicKey, CONTEXT)).encapsulation;
    expect(await bobPairing.observe(status(bob, view()), NOW)).toMatchObject({ failure: "tampered" });

    for (const change of [
      () => { role = "initiator"; },
      () => { context = { ...CONTEXT, shareIndex: 1 }; }
    ]) {
      const fresh = new HelperPairing(bob);
      role = "recipient";
      context = CONTEXT;
      encapsulation = sent.encapsulation;
      await drive(fresh, bob, view, () => undefined, () => undefined);
      change();
      expect(await fresh.observe(status(bob, view()), NOW)).toMatchObject({ failure: "tampered" });
    }
  });

  it("treats a stamp count that changes, or goes missing, as tampering", async () => {
    const alice = await HelperCryptoSession.create();
    const bob = await HelperCryptoSession.create();
    const view: View = { role: "initiator", context: CONTEXT, peer: publicSide(bob), encapsulation: null, stampCount: 3 };
    expect(
      await new HelperPairing(alice, 3).observe(status(alice, { ...view, state: "waiting_for_partner", stampCount: 2 }), NOW)
    ).toMatchObject({ failure: "tampered" });
    expect(
      await new HelperPairing(alice, 3).observe(status(alice, { ...view, stampCount: null }), NOW)
    ).toMatchObject({ failure: "tampered" });

    const pairing = new HelperPairing(alice, 3);
    expect(await pairing.observe(status(alice, { ...view, state: "waiting_for_partner" }), NOW)).toEqual({
      type: "wait",
      stage: "partner"
    });
    await pairing.observe(status(alice, view), NOW);
    expect(await pairing.observe(status(alice, { ...view, stampCount: 4 }), NOW)).toMatchObject({
      failure: "tampered"
    });
  });

  it("refuses an impossible number of stamps", async () => {
    const alice = await HelperCryptoSession.create();
    for (const bad of [0, 11, 2.5]) {
      expect(() => new HelperPairing(alice, bad)).toThrow("out of range");
    }
  });

  it("refuses to be paired with its own key or to go backwards", async () => {
    const alice = await HelperCryptoSession.create();
    const self = new HelperPairing(alice);
    expect(
      await self.observe(status(alice, { role: "initiator", context: CONTEXT, peer: publicSide(alice), encapsulation: null }), NOW)
    ).toMatchObject({ failure: "tampered" });

    const bob = await HelperCryptoSession.create();
    const pairing = new HelperPairing(alice);
    const view: View = { role: "initiator", context: CONTEXT, peer: publicSide(bob), encapsulation: null };
    await pairing.observe(status(alice, view), NOW);
    expect(
      await pairing.observe(status(alice, { ...view, state: "waiting_for_partner" }), NOW)
    ).toMatchObject({ failure: "tampered" });
  });

  it("stops when the other side failed the stamp or time ran out", async () => {
    const alice = await HelperCryptoSession.create();
    const bob = await HelperCryptoSession.create();
    const view: View = { role: "initiator", context: CONTEXT, peer: publicSide(bob), encapsulation: null };
    expect(
      await new HelperPairing(alice).observe(status(alice, { ...view, state: "failed" }), NOW)
    ).toMatchObject({ failure: "stamp_failed" });
    expect(
      await new HelperPairing(alice).observe(status(alice, view), NOW + 120_000)
    ).toMatchObject({ failure: "expired" });
  });
});
