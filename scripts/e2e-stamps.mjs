// End-to-end run of the paper stamp flow against a running relay.
//
//   node scripts/e2e-stamps.mjs          honest relay: both people make a
//                                        stamp book of 3 stamps with 2 parts,
//                                        both send at once, both decode, and
//                                        the book ends used up
//   node scripts/e2e-stamps.mjs --mitm   a relay that swaps borrowed-phone
//                                        keys: the check codes must differ
//                                        and the stamp must end "failed"
//
// Borrowed phones run the real @sibyl/protocol/helper code. In --mitm mode
// their HTTP responses pass through an interceptor that plays the attacker,
// exactly as a dishonest relay or network could.
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";

import { x25519 } from "@noble/curves/ed25519";
import {
  base64ToBytes,
  bytesToBase64,
  decodeWithStampBundle,
  encodeWithStampBundle,
  padStampCiphertext,
  signStampCiphertextMessage,
  STAMP_PROTOCOL_VERSION,
  stampUseFor,
  verifyStampCiphertextMessageSignature
} from "@sibyl/protocol";
import { HelperCryptoSession, HelperPairing } from "@sibyl/protocol/helper";
import nacl from "tweetnacl";

const RELAY_URL = (process.env.RELAY_URL ?? "http://127.0.0.1:8080").replace(/\/$/, "");
const MITM = process.argv.includes("--mitm");
const SHARE_COUNT = 2;
const STAMP_COUNT = 3;
const POLL_MS = 150;
const STEP_TIMEOUT_MS = 30_000;

async function request(method, path, body, token) {
  const response = await fetch(`${RELAY_URL}${path}`, {
    method,
    headers: {
      ...(body === undefined ? {} : { "content-type": "application/json" }),
      ...(token ? { authorization: `Bearer ${token}` } : {})
    },
    body: body === undefined ? undefined : JSON.stringify(body)
  });
  const text = await response.text();
  if (!response.ok) {
    const error = new Error(`${method} ${path} failed (${response.status}): ${text}`);
    error.status = response.status;
    throw error;
  }
  return text ? JSON.parse(text) : null;
}

const post = (path, body, token) => request("POST", path, body, token);
const get = (path, token) => request("GET", path, undefined, token);

async function person(username) {
  const signing = nacl.sign.keyPair();
  const deviceId = `dev_${randomUUID().replace(/-/g, "")}`;
  await post("/v1/users/register", {
    username,
    deviceId,
    signingPublicKey: bytesToBase64(signing.publicKey),
    x25519PublicKey: bytesToBase64(x25519.getPublicKey(x25519.utils.randomPrivateKey()))
  });
  const challenge = await post("/v1/auth/challenge", { username, deviceId });
  const signature = nacl.sign.detached(base64ToBytes(challenge.nonce), signing.secretKey);
  const verified = await post("/v1/auth/verify", {
    challengeId: challenge.challengeId,
    signature: bytesToBase64(signature)
  });
  return {
    username,
    deviceId,
    signing,
    token: verified.accessToken,
    userId: verified.auth.userId
  };
}

/**
 * The attacker's view of one part: it plays Bob's phone to Alice's phone and
 * Alice's phone to Bob's phone, with key material of its own.
 */
class PartAttacker {
  static async create() {
    const attacker = new PartAttacker();
    attacker.fakeBob = await HelperCryptoSession.create();
    attacker.fakeAlice = await HelperCryptoSession.create();
    return attacker;
  }

  async towardsBob(bobPublicKey, context) {
    if (!this.sent) {
      this.sent = await this.fakeAlice.initiate(base64ToBytes(bobPublicKey), context);
    }
    return this.sent;
  }

  async rewrite(role, status) {
    if (!status.role || !status.shareContext) return status;
    const rewritten = { ...status };
    if (role === "initiator") {
      rewritten.peerHpkePublicKey = bytesToBase64(this.fakeBob.publicKey);
      rewritten.peerCheckCommitment = bytesToBase64(this.fakeBob.checkCommitment);
      // Reveal the attacker's nonce only once Alice's phone has revealed.
      rewritten.peerCheckNonce = status.ownCheckNonceRevealed
        ? bytesToBase64(this.fakeBob.checkNonce())
        : null;
      if (status.hpkeEncapsulation && !this.received) {
        this.received = await this.fakeBob.respond(
          base64ToBytes(status.hpkeEncapsulation),
          status.shareContext
        );
      }
    } else {
      rewritten.peerHpkePublicKey = bytesToBase64(this.fakeAlice.publicKey);
      rewritten.peerCheckCommitment = bytesToBase64(this.fakeAlice.checkCommitment);
      // Show Bob's phone the attacker's exchange once Alice's phone has
      // published hers, so the timing looks normal to the relay.
      if (status.hpkeEncapsulation) {
        const sent = await this.towardsBob(status.ownHpkePublicKey, status.shareContext);
        rewritten.hpkeEncapsulation = bytesToBase64(sent.encapsulation);
      }
      rewritten.peerCheckNonce = status.ownCheckNonceRevealed
        ? bytesToBase64(this.fakeAlice.checkNonce())
        : null;
    }
    return rewritten;
  }
}

/** One borrowed phone, driven the way apps/stamp-helper/src/main.ts drives it. */
class BorrowedPhone {
  static async create(name, attacker) {
    const phone = new BorrowedPhone();
    phone.name = name;
    phone.attacker = attacker;
    phone.session = await HelperCryptoSession.create();
    // Made from the first status that names the stamp book, like the page.
    phone.pairing = null;
    phone.registration = await post("/v2/stamp-helpers/register", {
      hpkePublicKey: bytesToBase64(phone.session.publicKey),
      checkCommitment: bytesToBase64(phone.session.checkCommitment)
    });
    assert.equal(phone.registration.version, STAMP_PROTOCOL_VERSION);
    return phone;
  }

  get token() {
    return this.registration.registrationToken;
  }

  async status() {
    const status = await post("/v2/stamp-helpers/status", { registrationToken: this.token });
    return this.attacker ? this.attacker.rewrite(status.role, status) : status;
  }

  /** Polls until the phone shows a check code or stops. */
  async runUntilCode() {
    const deadline = Date.now() + STEP_TIMEOUT_MS;
    while (Date.now() < deadline) {
      const status = await this.status();
      if (!this.pairing) {
        if (status.stampCount === null) {
          await new Promise((resolve) => setTimeout(resolve, POLL_MS));
          continue;
        }
        this.pairing = new HelperPairing(this.session, status.stampCount);
      }
      const action = await this.pairing.observe(status, Date.now());
      if (action.type === "publish_encapsulation") {
        await post("/v2/stamp-helpers/encapsulation", {
          registrationToken: this.token,
          hpkeEncapsulation: action.hpkeEncapsulation
        });
        this.pairing.markEncapsulationPublished();
        continue;
      }
      if (action.type === "reveal_check_nonce") {
        await post("/v2/stamp-helpers/reveal", {
          registrationToken: this.token,
          checkNonce: action.checkNonce
        });
        this.pairing.markCheckNonceRevealed();
        continue;
      }
      if (action.type === "compare_codes" || action.type === "failed") {
        return action;
      }
      await new Promise((resolve) => setTimeout(resolve, POLL_MS));
    }
    throw new Error(`${this.name} never showed a check code`);
  }
}

async function makeConversation(alice, bob) {
  const created = await post(
    "/v1/conversations",
    { recipientUsername: bob.username },
    alice.token
  );
  const invites = await get("/v1/conversations/invites", bob.token);
  const invite = invites.invites.find((item) => item.conversationId === created.conversationId);
  assert.ok(invite, "Bob sees Alice's invite");
  await post(`/v1/conversations/${encodeURIComponent(created.conversationId)}/accept`, {}, bob.token);
  return created.conversationId;
}

async function link(owner, slot, phone) {
  const linkCode = String(Math.floor(Math.random() * 1_000_000)).padStart(6, "0");
  await post(
    "/v2/stamp-helpers/attach",
    {
      bundleId: slot.bundleId,
      pairId: slot.pairId,
      registrationId: phone.registration.registrationId,
      linkCode
    },
    owner.token
  );
  await post("/v2/stamp-helpers/approve", { registrationToken: phone.token, linkCode });
}

async function main() {
  const suffix = randomUUID().slice(0, 8);
  const alice = await person(`alice_${suffix}`);
  const bob = await person(`bob_${suffix}`);
  const conversationId = await makeConversation(alice, bob);

  const created = await post(
    "/v2/stamp-bundles",
    { conversationId, shareCount: SHARE_COUNT, stampCount: STAMP_COUNT },
    alice.token
  );
  const bundleId = created.descriptor.bundleId;
  assert.equal(created.descriptor.version, STAMP_PROTOCOL_VERSION);
  assert.equal(created.descriptor.stampCount, STAMP_COUNT);
  const bobSetup = (await get(`/v2/stamp-bundles/active?conversationId=${encodeURIComponent(conversationId)}`, bob.token)).setup;
  assert.equal(bobSetup.descriptor.bundleId, bundleId);

  const parts = [];
  for (let shareIndex = 0; shareIndex < SHARE_COUNT; shareIndex += 1) {
    // In --mitm mode the attacker swaps keys on part 1 only. One swapped part
    // is enough to stop the whole stamp.
    const attacker = MITM && shareIndex === 0 ? await PartAttacker.create() : null;
    const alicePhone = await BorrowedPhone.create(`Alice phone ${shareIndex + 1}`, attacker);
    const bobPhone = await BorrowedPhone.create(`Bob phone ${shareIndex + 1}`, attacker);
    const aliceSlot = created.helperSlots.find((slot) => slot.shareIndex === shareIndex);
    const bobSlot = bobSetup.helperSlots.find((slot) => slot.shareIndex === shareIndex);
    await link(alice, aliceSlot, alicePhone);
    await link(bob, bobSlot, bobPhone);
    parts.push({ shareIndex, alicePhone, bobPhone, attacker });
  }

  const actions = await Promise.all(
    parts.map(async (part) => {
      const [aliceAction, bobAction] = await Promise.all([
        part.alicePhone.runUntilCode(),
        part.bobPhone.runUntilCode()
      ]);
      return { part, alice: aliceAction, bob: bobAction };
    })
  );

  if (MITM) {
    const attacked = actions[0];
    assert.equal(attacked.alice.type, "compare_codes");
    assert.equal(attacked.bob.type, "compare_codes");
    assert.notEqual(attacked.alice.checkCode, attacked.bob.checkCode, "swapped keys must give different codes");
    assert.ok(attacked.part.attacker.received, "the attacker completed a key exchange with Alice's phone");
    assert.ok(attacked.part.attacker.sent, "the attacker completed a key exchange with Bob's phone");

    // Each person types the code the other reads aloud. Twice wrong = stop.
    for (const [phone, heard] of [
      [attacked.part.alicePhone, attacked.bob.checkCode],
      [attacked.part.bobPhone, attacked.alice.checkCode]
    ]) {
      assert.equal(phone.pairing.checkTypedCode(heard).result, "retry");
      assert.equal(phone.pairing.checkTypedCode(heard).result, "mismatch");
    }
    await post("/v2/stamp-helpers/abort", {
      registrationToken: attacked.part.alicePhone.token,
      reason: "check_mismatch"
    });

    const aliceView = await get(`/v2/stamp-bundles/${encodeURIComponent(bundleId)}`, alice.token);
    const bobView = await get(`/v2/stamp-bundles/${encodeURIComponent(bundleId)}`, bob.token);
    assert.equal(aliceView.state, "failed");
    assert.equal(bobView.state, "failed");

    // The honest part's phones must stop too, and confirming must not work.
    const honest = parts[1];
    const after = await honest.alicePhone.pairing.observe(await honest.alicePhone.status(), Date.now());
    assert.equal(after.type, "failed");
    await assert.rejects(
      post("/v2/stamp-helpers/confirm", { registrationToken: honest.bobPhone.token }),
      (error) => error.status === 409
    );
    const refused = signStampCiphertextMessage(
      {
        version: STAMP_PROTOCOL_VERSION,
        messageId: `msg_${randomUUID().replace(/-/g, "")}`,
        conversationId,
        bundleId,
        stampIndex: 0,
        senderUserId: alice.userId,
        recipientUserId: bob.userId,
        ciphertext: "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
        createdAtMs: Date.now(),
        senderSigningKeyId: alice.deviceId
      },
      alice.signing.secretKey
    );
    await assert.rejects(post("/v2/stamp-messages", refused, alice.token), (error) => error.status === 409);
    console.log("MITM: codes differed, stamp failed, honest phones stopped. OK");
    return;
  }

  // Each person's paper: one line per stamp and part, with the word each
  // borrowed phone wrote above it.
  const alicePaper = Array.from({ length: STAMP_COUNT }, () => []);
  const bobPaper = Array.from({ length: STAMP_COUNT }, () => []);
  for (const { part, alice: aliceAction, bob: bobAction } of actions) {
    assert.equal(aliceAction.type, "compare_codes");
    assert.equal(aliceAction.checkCode, bobAction.checkCode, "honest phones show the same code");
    const aliceResult = part.alicePhone.pairing.checkTypedCode(bobAction.checkCode);
    const bobResult = part.bobPhone.pairing.checkTypedCode(aliceAction.checkCode);
    assert.equal(aliceResult.result, "match");
    assert.equal(bobResult.result, "match");
    assert.equal(aliceResult.stamps.length, STAMP_COUNT);
    assert.deepEqual(aliceResult.stamps, bobResult.stamps);
    assert.equal(aliceResult.role, "initiator");
    assert.equal(bobResult.role, "recipient");
    for (let stampIndex = 0; stampIndex < STAMP_COUNT; stampIndex += 1) {
      alicePaper[stampIndex].push({
        use: stampUseFor(aliceResult.role, stampIndex),
        values: aliceResult.stamps[stampIndex]
      });
      bobPaper[stampIndex].push({
        use: stampUseFor(bobResult.role, stampIndex),
        values: bobResult.stamps[stampIndex]
      });
    }
    for (const phone of [part.alicePhone, part.bobPhone]) {
      await post("/v2/stamp-helpers/confirm", { registrationToken: phone.token });
    }
  }
  // #1 and #3 say "Send" on every part of Alice's paper, #2 on Bob's.
  const uses = (paper) => paper.map((parts) => [...new Set(parts.map((item) => item.use))].join("/"));
  assert.deepEqual(uses(alicePaper), ["send", "read", "send"]);
  assert.deepEqual(uses(bobPaper), ["read", "send", "read"]);
  const values = (paper, stampIndex) => paper[stampIndex].map((item) => item.values);

  const ready = await get(`/v2/stamp-bundles/${encodeURIComponent(bundleId)}`, alice.token);
  assert.equal(ready.state, "ready");
  const listed = await get(`/v2/stamp-books?conversationId=${encodeURIComponent(conversationId)}`, bob.token);
  assert.deepEqual(
    listed.books.find((book) => book.descriptor.bundleId === bundleId).stamps.map((stamp) => stamp.senderUserId),
    [alice.userId, bob.userId, alice.userId]
  );

  // A person encodes on paper with every part of one stamp and types only the
  // scrambled letters.
  const message = (sender, recipient, stampIndex, paper, text) =>
    signStampCiphertextMessage(
      {
        version: STAMP_PROTOCOL_VERSION,
        messageId: `msg_${randomUUID().replace(/-/g, "")}`,
        conversationId,
        bundleId,
        stampIndex,
        senderUserId: sender.userId,
        recipientUserId: recipient.userId,
        ciphertext: padStampCiphertext(encodeWithStampBundle(text, values(paper, stampIndex))),
        createdAtMs: Date.now(),
        senderSigningKeyId: sender.deviceId
      },
      sender.signing.secretKey
    );

  /** The receiving main phone's checks, then decoding on paper. */
  async function readMessage(reader, sender, stampIndex, paper) {
    const pending = await get("/v2/stamp-messages", reader.token);
    const received = pending.messages.find(
      (item) => item.bundleId === bundleId && item.stampIndex === stampIndex
    );
    assert.ok(received, `${reader.username} receives the message on #${stampIndex + 1}`);
    const entry = await get(`/v1/users/lookup?username=${encodeURIComponent(sender.username)}`, reader.token);
    const device = entry.devices.find((item) => item.id === received.senderSigningKeyId);
    assert.ok(device, "the lookup lists the device that signed");
    assert.equal(device.signingPublicKey, bytesToBase64(sender.signing.publicKey));
    assert.ok(verifyStampCiphertextMessageSignature(received, base64ToBytes(device.signingPublicKey)));
    assert.ok(paper[stampIndex].every((item) => item.use === "read"), "every part says read");
    const decoded = decodeWithStampBundle(received.ciphertext, values(paper, stampIndex));
    await post("/v2/stamp-messages/ack", { messageId: received.messageId }, reader.token);
    return decoded.slice(0, decoded.indexOf("XX"));
  }

  // Alice sends with #1 while Bob sends with #2, at the same moment.
  await Promise.all([
    post("/v2/stamp-messages", message(alice, bob, 0, alicePaper, "MEETATNINEXX"), alice.token),
    post("/v2/stamp-messages", message(bob, alice, 1, bobPaper, "BRINGTEAXX"), bob.token)
  ]);
  assert.equal(await readMessage(bob, alice, 0, bobPaper), "MEETATNINE");
  assert.equal(await readMessage(alice, bob, 1, alicePaper), "BRINGTEA");

  // #3 is Alice's: Bob cannot send with it, even though it is unused.
  await assert.rejects(
    post("/v2/stamp-messages", message(bob, alice, 2, bobPaper, "NOXX"), bob.token),
    (error) => error.status === 409 && /other way/.test(error.message),
    "a stamp for the other direction is refused"
  );

  // Alice sends with #3, the last stamp.
  await post("/v2/stamp-messages", message(alice, bob, 2, alicePaper, "SEEYOUXX"), alice.token);
  assert.equal(await readMessage(bob, alice, 2, bobPaper), "SEEYOU");

  // Bob cannot send with #1: it is Alice's, it is used, and the book is
  // used up.
  await assert.rejects(
    post("/v2/stamp-messages", message(bob, alice, 0, bobPaper, "NOXX"), bob.token),
    (error) => error.status === 409,
    "#1 is refused for Bob"
  );
  const finished = await get(`/v2/stamp-bundles/${encodeURIComponent(bundleId)}`, alice.token);
  assert.equal(finished.state, "consumed");
  console.log(
    "Honest: codes matched, 3 stamps ready, Alice and Bob sent at once, Bob read MEETATNINE and SEEYOU, Alice read BRINGTEA, wrong-direction stamps refused, book used up. OK"
  );
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
