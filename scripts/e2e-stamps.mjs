// End-to-end run of the paper stamp flow against a running relay.
//
//   node scripts/e2e-stamps.mjs          honest relay: both people make a
//                                        2-part stamp, send, and decode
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
  verifyStampCiphertextMessageSignature
} from "@sibyl/protocol";
import { HelperCryptoSession, HelperPairing } from "@sibyl/protocol/helper";
import nacl from "tweetnacl";

const RELAY_URL = (process.env.RELAY_URL ?? "http://127.0.0.1:8080").replace(/\/$/, "");
const MITM = process.argv.includes("--mitm");
const SHARE_COUNT = 2;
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

/** One borrowed phone, driven the way apps/helper-web/src/main.ts drives it. */
class BorrowedPhone {
  static async create(name, attacker) {
    const phone = new BorrowedPhone();
    phone.name = name;
    phone.attacker = attacker;
    phone.session = await HelperCryptoSession.create();
    phone.pairing = new HelperPairing(phone.session);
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
      const action = await this.pairing.observe(await this.status(), Date.now());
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

  const created = await post("/v2/stamp-bundles", { conversationId, shareCount: SHARE_COUNT }, alice.token);
  const bundleId = created.descriptor.bundleId;
  assert.equal(created.descriptor.version, STAMP_PROTOCOL_VERSION);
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

  const aliceStamps = [];
  const bobStamps = [];
  for (const { part, alice: aliceAction, bob: bobAction } of actions) {
    assert.equal(aliceAction.type, "compare_codes");
    assert.equal(aliceAction.checkCode, bobAction.checkCode, "honest phones show the same code");
    const aliceResult = part.alicePhone.pairing.checkTypedCode(bobAction.checkCode);
    const bobResult = part.bobPhone.pairing.checkTypedCode(aliceAction.checkCode);
    assert.equal(aliceResult.result, "match");
    assert.equal(bobResult.result, "match");
    assert.deepEqual(aliceResult.stamps, bobResult.stamps);
    aliceStamps.push(aliceResult.stamps[0]);
    bobStamps.push(bobResult.stamps[0]);
    for (const phone of [part.alicePhone, part.bobPhone]) {
      await post("/v2/stamp-helpers/confirm", { registrationToken: phone.token });
    }
  }

  const ready = await get(`/v2/stamp-bundles/${encodeURIComponent(bundleId)}`, alice.token);
  assert.equal(ready.state, "ready");

  // Alice encodes on paper and types only the scrambled letters.
  const ciphertext = padStampCiphertext(encodeWithStampBundle("MEETATNINEXX", aliceStamps));
  assert.equal(ciphertext.length, 26);
  const message = signStampCiphertextMessage(
    {
      version: STAMP_PROTOCOL_VERSION,
      messageId: `msg_${randomUUID().replace(/-/g, "")}`,
      conversationId,
      bundleId,
      senderUserId: alice.userId,
      recipientUserId: bob.userId,
      ciphertext,
      createdAtMs: Date.now(),
      senderSigningKeyId: alice.deviceId
    },
    alice.signing.secretKey
  );
  await post("/v2/stamp-messages", message, alice.token);
  await assert.rejects(
    post("/v2/stamp-messages", { ...message, messageId: `msg_${randomUUID().replace(/-/g, "")}` }, alice.token),
    (error) => error.status === 409 || error.status === 401,
    "a stamp can only be used once"
  );

  const pending = await get("/v2/stamp-messages", bob.token);
  const received = pending.messages.find((item) => item.bundleId === bundleId);
  assert.ok(received, "Bob receives the message");
  // Bob checks the signature against the key the relay's directory gives for
  // Alice, as the main-phone page does before it shows any letters.
  const aliceEntry = await get(`/v1/users/lookup?username=${encodeURIComponent(alice.username)}`, bob.token);
  const aliceDevice = aliceEntry.devices.find((device) => device.id === received.senderSigningKeyId);
  assert.ok(aliceDevice, "the lookup lists the device that signed");
  assert.equal(aliceDevice.signingPublicKey, bytesToBase64(alice.signing.publicKey));
  assert.ok(verifyStampCiphertextMessageSignature(received, base64ToBytes(aliceDevice.signingPublicKey)));
  const decoded = decodeWithStampBundle(received.ciphertext, bobStamps);
  assert.ok(decoded.startsWith("MEETATNINEXX"), `Bob decodes the message (got ${decoded})`);
  await post("/v2/stamp-messages/ack", { messageId: received.messageId }, bob.token);
  console.log(`Honest: codes matched, stamp ready, Bob read ${decoded.slice(0, decoded.indexOf("XX"))}. OK`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
