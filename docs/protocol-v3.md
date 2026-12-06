# Sibyl Paper Stamp Protocol v3

## 1. Status

Experimental prototype. Protocol v3 has not been independently reviewed. Its key exchange uses X-Wing, which is an IETF Internet-Draft (`draft-connolly-cfrg-xwing-kem`), not a finished standard. This document supersedes [Protocol v2](protocol-v2.md). Where this document and the code disagree, the code is the reference and this document is wrong.

The wire `version` field is `3`. The relay's HTTP paths keep their `/v2/` prefix.

Terms: a **stamp** (called a bundle in the code) is the full key for one message. It has `n` **parts** (called shares in the code), with `n` from 2 to 10. Each part is 26 numbers from 00 to 25.

## 2. Goals and non-goals

The attacker considered here controls the relay and both main phones, actively, during setup and during messaging.

That attacker should not learn:

- any stamp number, any HPKE shared secret or export, or the readable message;
- matching numbers through a helper key swap, except with probability about 10^-6 per part. Learning a whole stamp this way needs a win on every part.

That attacker is expected to learn:

- account, device, conversation, bundle, pair, and timing metadata, and the part count;
- every helper public key, commitment, encapsulation, revealed nonce, registration ID, and link code;
- the signed 26-letter ciphertext, and, on the sending main phone, how many letters were typed before padding.

Out of scope:

- metadata privacy (who talks to whom, and when);
- blocking messages, or changing them. The shift cipher is malleable, and a hacked sending or receiving main phone can change letters without detection;
- a borrowed phone that is itself malicious;
- surveillance of the paper or the room, including a hacked main phone's camera and microphone.

## 3. Roles and parties

- **Alice and Bob (people).** Alice starts the stamp and is the only one who can send with it. Bob receives. Both must be available at the same time during setup and able to call each other by voice. They never need to meet. They copy numbers to paper and run the paper wheel.
- **Main phone.** Each person's own phone, signed in to the relay with an Ed25519 device key. It creates or joins the stamp, scans each borrowed phone's QR, shows a six-digit link code, and sends or receives signed ciphertext. It never receives a helper private key, an HPKE secret, a check code, or a stamp number.
- **Borrowed phone (helper).** A phone borrowed for one part. It loads the borrowed-phone page from its own address (`apps/stamp-helper`), keeps all secrets in memory, runs the key exchange with the matching borrowed phone on the other side, shows the check code, and shows that part's 26 numbers only after the codes match. Per part there is one borrowed phone near Alice (role `initiator`) and one near Bob (role `recipient`).
- **Relay.** A Fastify service backed by PostgreSQL. It coordinates setup, stores public values and signed ciphertext, and enforces the bundle state machine. It is not trusted for confidentiality.
- **Borrowed-phone page host.** Serves the static helper page. Each release is built twice, checked to be byte-identical, and published with a signed build-provenance attestation (see `apps/stamp-helper/README.md`).

## 4. Primitives

| Primitive | Use | Parameters | Library (pinned or resolved version) |
| --- | --- | --- | --- |
| HPKE, RFC 9180 | Helper-to-helper key exchange | Base mode (`0x00`), KEM X-Wing `0x647A`, KDF HKDF-SHA256 `0x0001`, AEAD export-only `0xFFFF` | `@hpke/core` 1.10.1 (pinned exactly) |
| X-Wing KEM | KEM inside HPKE | X25519 plus ML-KEM-768. Public key 1216 bytes, encapsulation 1120 bytes, private key 32-byte seed, shared secret 32 bytes. The library README cites `draft-connolly-cfrg-xwing-kem-06` | `@hpke/hybridkem-x-wing` 0.7.1 (pinned exactly), which depends on `mlkem` `^2.7.0` (resolved 2.7.2) and `@hpke/common` (resolved 1.13.0) |
| SHA-256 | Context hash, commitment, check-code transcript, public label | 32-byte output | `@noble/hashes` `^2.0.1` (resolved 2.0.1) |
| HKDF-SHA256, RFC 5869 | Stamp derivation | Full extract and expand per 64-byte block | `@noble/hashes` `^2.0.1` (resolved 2.0.1) |
| Ed25519, RFC 8032 | Main-phone message signatures | 32-byte public key, 64-byte signature | Signing: browser WebCrypto `Ed25519`, non-extractable key in IndexedDB. Verifying: `@noble/curves` `^1.9.7` (resolved 1.9.7) `ed25519.verify` with default options, which apply ZIP-215 acceptance rules |
| Randomness | Nonces, filler letters, link codes, keys | | `crypto.getRandomValues` in browsers (X-Wing key generation and encapsulation use it inside the library). Relay tokens use Node `crypto.randomBytes` |
| Capability hashing | Relay stores hashes of tokens and link codes | SHA-256, lowercase hex | Node `crypto.createHash` |

Schemas are validated with `zod` `^4.6.7` (resolved 4.6.7).

## 5. Encodings

### 5.1 Length prefix

```
u32be(x)  = x as a 4-byte unsigned big-endian integer
lp(x)     = u32be(len(x)) || x
```

Every field gets its own prefix, so different field lists never give the same bytes. In the code this is `encodeLengthPrefixed`.

### 5.2 Canonical share context

A share context has eight fields:

| Field | Type and range |
| --- | --- |
| `version` | the integer `3` |
| `sessionId` | string, 1 to 200 UTF-16 code units |
| `bundleId` | string, 1 to 200 UTF-16 code units |
| `initiatorUserId` | string, 1 to 200 UTF-16 code units (Alice) |
| `recipientUserId` | string, 1 to 200 UTF-16 code units (Bob) |
| `shareIndex` | integer, 0 to 9, and strictly less than `shareCount` |
| `shareCount` | integer, 2 to 10 |
| `bundleSequence` | integer, 0 to 2^53 minus 1 |

The schema is strict: an extra field is rejected. The canonical bytes are the UTF-8 encoding of `JSON.stringify` applied to this array, in this order:

```
ctx = UTF-8(JSON.stringify([
  "sibyl/stamp-share-context/v3",
  ["version", version],
  ["sessionId", sessionId],
  ["bundleId", bundleId],
  ["initiatorUserId", initiatorUserId],
  ["recipientUserId", recipientUserId],
  ["shareIndex", shareIndex],
  ["shareCount", shareCount],
  ["bundleSequence", bundleSequence]
]))
```

`JSON.stringify` (ECMAScript 2019 or later) emits no whitespace and writes integers in plain decimal. In strings it escapes `"` and `\` with a backslash, escapes control characters below U+0020 as `\b`, `\f`, `\n`, `\r`, `\t`, or `\u00XX`, escapes lone surrogates as `\uDXXX`, and writes every other character, including non-ASCII, as raw UTF-8. The relay generates `sessionId` as `sts_` plus a UUID and `bundleId` as `stb_` plus a UUID, and `bundleSequence` as one more than the largest existing sequence for the same (conversation, initiator, recipient), starting at 0.

The same `ctx` bytes feed three places: the HPKE `info` (as `SHA-256(ctx)`), the stamp derivation (as salt and inside the HKDF info), and the check-code transcript (as `SHA-256(ctx)`).

### 5.3 Domain separation strings

All are ASCII, used exactly as written:

| String | Where |
| --- | --- |
| `sibyl/stamp-share-context/v3` | first element of the canonical context array |
| `sibyl/stamp-exporter/v3` | HPKE exporter context for the stamp secret |
| `sibyl/check-code/v3` | HPKE exporter context for the check export, and also the `lp` label at the start of the check-code transcript |
| `sibyl/check-commit/v3` | `lp` label at the start of the commitment input |
| `sibyl/stamp-share/v3` | prefix of the HKDF info in stamp derivation |
| `sibyl/stamp-ciphertext-message/v3` | first element of the signed message array |
| `sibyl/public-stamp-label/v2/` | prefix of the public stamp label hash (still `v2`) |

The same string `sibyl/check-code/v3` is used both as an HPKE export label and as the transcript label. The two uses are inside different functions (HPKE `LabeledExpand` and a plain SHA-256 transcript).

### 5.4 Wire encodings

- Binary values in JSON bodies use standard base64 with padding (RFC 4648 section 4). Lengths are exact: public key 1624 characters, encapsulation 1496, commitment 44, nonce 44. The relay also rejects non-canonical base64 (it decodes, re-encodes, and compares).
- The helper registration token is 32 random bytes in unpadded base64url (43 characters). The relay stores `hex(SHA-256(UTF-8(token)))`.
- A link code is six ASCII digits. The relay stores `hex(SHA-256(UTF-8(code)))`. With only 10^6 codes, this hash hides nothing from the relay, which also sees the code in the attach request. The link code is a proximity check, not a secret from the relay.
- The QR payload is the JSON text `{"version":3,"registrationId":"sth_<uuid>"}`, QR error correction level M. It contains no secret.

### 5.5 Public stamp label

A short, non-secret name written on every paper part. It is never key material.

```
v     = first 4 bytes of SHA-256(UTF-8("sibyl/public-stamp-label/v2/" || bundleId)), read as u32 big-endian
c_i   = ALPHABET[(v >>> (27 - 5*i)) & 31]   for i = 0 to 5
label = "STAMP " || c_0 c_1 c_2 c_3 c_4 c_5
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
```

## 6. Setup flow

The relay gives a bundle 30 minutes from creation, and gives each helper registration 30 minutes from registration. Each part runs steps 6.3 to 6.11 independently.

### 6.1 Preconditions

Both main phones are signed in. Each main phone has looked up the friend's signing keys and either pinned them or found them unchanged (section 9.4).

### 6.2 Bundle creation

Alice's main phone sends `POST /v2/stamp-bundles` with `{conversationId, shareCount}` (2 to 10, the web client defaults to 2). The relay sets the recipient to the other active member of the conversation, creates the bundle in state `proposed`, and creates one pair per share index (`pairId` is `stp_` plus a UUID), each with an initiator side and a recipient side. Alice's main phone gets the initiator slots in the response. Bob's main phone gets the recipient slots over the WebSocket event `stamp.bundle.proposed` or from `GET /v2/stamp-bundles/active`.

### 6.3 Borrowed phone start and commitment publication

For part `i`, each person opens the borrowed-phone page on a borrowed phone. The page, in memory only:

```
(sk, pk) = X-Wing key generation           pk: 1216 bytes
n        = 32 bytes from crypto.getRandomValues
C        = SHA-256( lp("sibyl/check-commit/v3") || lp(pk) || lp(n) )
```

It sends `POST /v2/stamp-helpers/register` with `{hpkePublicKey: b64(pk), checkCommitment: b64(C)}`. This endpoint needs no account. The relay checks lengths and canonical base64, creates `registrationId` (`sth_` plus a UUID) and a registration token, stores `pk`, `C`, and the token hash, and returns `{version, registrationId, registrationToken, hpkePublicKey, checkCommitment, expiresAtMs}`. The page stops if the echoed key or commitment differs from what it sent.

The relay never replaces a stored key or commitment. It only deletes them, once the pair is confirmed or the stamp is stopped (10.3). The commitment is published before the borrowed phone has seen anything about its partner.

### 6.4 QR, link code, claim, approve, attach

1. The page shows the QR (section 5.4). The registration token stays in page memory.
2. The person's main phone scans the QR and makes a link code: it draws a u32 big-endian from 4 random bytes, rejects values of 4,294,000,000 or more, and takes the value mod 10^6, zero-padded to six digits.
3. The main phone sends `POST /v2/stamp-helpers/attach` (signed in) with `{bundleId, pairId, registrationId, linkCode}`. The relay creates a pending claim only if: the registration is unexpired, not yet attached, and has a commitment; the bundle is unexpired, in `proposed` or `pairing`, and protocol version 3; that side of the pair has never had a borrowed phone; and the caller is the bundle's initiator for an initiator side, or its recipient for a recipient side. The claim expires at the earlier of the registration and bundle expiry. The main phone shows the code as `ddd ddd`.
4. The borrowed phone polls `POST /v2/stamp-helpers/status` with its token. While a pending claim exists, its status is `waiting_for_code`. The person types the six digits from their main phone into the borrowed phone, which sends `POST /v2/stamp-helpers/approve` with `{registrationToken, linkCode}`.
5. With the bundle row locked, the relay finds the unapproved, unexpired claim matching both hashes, rechecks the registration, bundle, and side conditions of step 3, then attaches: it binds the registration to the side, marks the registration attached, marks the claim approved, moves the bundle from `proposed` to `pairing`, and moves the pair from `waiting` to `paired` once both sides hold a registration. Both main phones get `stamp.bundle.updated`.

A photographed QR lets someone create a claim, but only the borrowed phone that holds the token can approve it, and only with the code shown on the person's own main phone.

### 6.5 Latching

From here the borrowed phone runs the state machine `HelperPairing.observe`, once per relay status. A status carries `state`, `role`, `pairId`, `bundleId`, `shareIndex`, `shareContext`, `ownHpkePublicKey`, `peerHpkePublicKey`, `peerCheckCommitment`, `hpkeEncapsulation`, `peerCheckNonce`, and `expiresAtMs` (section 10.3). The relay reads every peer value from the peer's own registration row.

On every status, in this order:

1. If this phone has already failed, it returns the same failure. Failure is permanent.
2. The status must pass the strict schema, or the phone fails as `tampered`.
3. State `failed` makes the phone fail as `stamp_failed`.
4. If `ownHpkePublicKey` is present, it must equal this phone's own key, or `tampered`.
5. Unless the numbers were already released, `now >= expiresAtMs` fails as `expired`.
6. States `waiting_for_scan`, `waiting_for_code`, and `waiting_for_partner` mean wait. Seen after latching, any of them is `tampered`.
7. In any other state, `role`, `pairId`, `bundleId`, `shareIndex`, and `shareContext` must all be present; `shareContext.bundleId` must equal `bundleId`; `shareContext.shareIndex` must equal `shareIndex`; `shareIndex < shareCount`; and the context must encode under section 5.2. Otherwise `tampered`.

**First sight.** The first status that passes these checks and carries both `peerHpkePublicKey` and `peerCheckCommitment` freezes, all at once: `role`, `pairId`, `bundleId`, `shareIndex`, the context and its canonical bytes, the peer public key, and the peer commitment. If the peer key equals this phone's own key, the phone fails as `tampered` instead. Before both peer values are present, the phone waits and freezes nothing.

**Later.** Two more values freeze on first sight later: the encapsulation (step 6.6) and the peer nonce (step 6.7). After freezing, every status must repeat `role`, `pairId`, `bundleId`, `shareIndex`, and the canonical context bytes exactly, and must repeat every frozen key, commitment, encapsulation, and nonce byte for byte. Any difference fails the phone as `tampered`. A frozen key, commitment, encapsulation, or nonce may be missing (null) from a later status only when `state` is `confirmed`.

Because failure is permanent, a relay that changes anything after the phone has seen it gets no further output from that phone, in particular no nonce.

### 6.6 Encapsulation

```
info = SHA-256(ctx)                                      ctx: the frozen context
```

**Initiator (Alice's borrowed phone).** Once latched, it runs HPKE `SetupBaseS(pk_peer, info)` with X-Wing to the frozen peer key, keeps the 1120-byte encapsulation `enc`, and exports both secrets at once (section 6.8). If the peer key is invalid, it fails as `tampered`. It then sends `POST /v2/stamp-helpers/encapsulation` with `{registrationToken, hpkeEncapsulation: b64(enc)}`. The relay accepts this only from the initiator side of a `paired` pair in a `pairing`, unexpired, version 3 bundle, and stores the first value only (sending the same value again succeeds; a different value is refused). The initiator's `enc` is fixed the moment it is made. Any status carrying a different encapsulation is `tampered`, even before publication. After publication, a status without an encapsulation is `tampered` unless the state is `confirmed`.

**Recipient (Bob's borrowed phone).** Once latched, it waits for a status with `hpkeEncapsulation`, freezes that value, runs HPKE `SetupBaseR(enc, sk, info)`, and exports both secrets. A decapsulation error fails as `tampered`. X-Wing uses implicit rejection, so a changed encapsulation normally gives different secrets rather than an error; the check code catches that.

### 6.7 Nonce reveal ordering

A borrowed phone produces its reveal action only after all of the following hold:

- it has frozen the peer public key and the peer commitment (6.5);
- the initiator has encapsulated to the frozen peer key, the relay has accepted `enc`, and the following status repeated `enc` (or omitted it with state `confirmed`); or the recipient has frozen `enc` and decapsulated it.

So at the moment a phone reveals its nonce, every input to its own check code except the peer's nonce is fixed, and the peer's nonce is already bound by the frozen commitment.

The phone then sends `POST /v2/stamp-helpers/reveal` with `{registrationToken, checkNonce: b64(n)}`. The relay checks that `n` opens the commitment stored at registration (otherwise HTTP 400) and, with the bundle row locked, stores it only if the pair is `paired` or `confirmed`, the encapsulation is stored, the bundle is `pairing`, unexpired, and version 3. The first stored nonce is final: the same value again succeeds, a different one is refused. After the relay has deleted the commitment (6.11), a repeated reveal succeeds without change only for a helper whose pair is `confirmed` and who had already revealed; any other reveal is refused.

The phone then waits for `peerCheckNonce`. On first sight it checks:

```
SHA-256( lp("sibyl/check-commit/v3") || lp(pk_peer) || lp(n_peer) ) == C_peer
```

using the frozen `pk_peer` and `C_peer`. A failure is `tampered`. On success, `n_peer` freezes.

### 6.8 Check code

Both HPKE exports come from the same HPKE context:

```
S_stamp = Export("sibyl/stamp-exporter/v3", 32)          used only for stamp numbers (section 7)
S_check = Export("sibyl/check-code/v3", 32)              used only for the check code
```

Roles are fixed by the frozen role, not by which phone computes: `pk_I`, `n_I` belong to the initiator phone and `pk_R`, `n_R` to the recipient phone.

```
T    = lp("sibyl/check-code/v3")
    || lp(SHA-256(ctx))
    || lp(pk_I)          1216 bytes
    || lp(pk_R)          1216 bytes
    || lp(enc)           1120 bytes
    || lp(n_I)           32 bytes
    || lp(n_R)           32 bytes
    || lp(S_check)       32 bytes
D    = SHA-256(T)
v    = first 8 bytes of D, read as an unsigned 64-bit big-endian integer
code = decimal(v mod 10^6), left-padded with zeros to 6 digits
```

`T` is always 3731 bytes. The phone computes the code once and never recomputes it. It is displayed as three digits, a space, and three digits, for example `431 774`. Because 2^64 is not a multiple of 10^6, the reduction is not exactly uniform: for a uniform `v`, each code has probability 10^-6 times a factor within 3 x 10^-14 of 1. This document ignores that bias.

### 6.9 Comparison by voice

The page shows the public stamp label and "Part i of n", the phone's own code, and a field for the other person's code. It tells the person to call the other person from a phone that is not either main phone (the borrowed phone itself is suggested). Each person reads their own code aloud and types the code they hear.

The typed text is reduced to its digits. Then:

- fewer or more than 6 digits: "incomplete", not counted;
- equal to this phone's code: match, the numbers are released;
- first unequal code: the person may retype once;
- second unequal code: the phone fails as `tampered` and stops the stamp with reason `check_mismatch`.

Both phones of a part check independently, so in a normal run each part has two comparisons, one on each side. The retype does not give an attacker a second guess, because the code displayed on each phone is fixed.

### 6.10 Abort

When a borrowed phone fails as `tampered` or after a second mismatch, it calls `POST /v2/stamp-helpers/abort` with `{registrationToken, reason}`, where reason is `tampered` or `check_mismatch` (the schema also allows `cancelled`, which the page never sends). It wipes its secrets and shows a stop screen naming the stamp label, which tells the person to cross out every part of that stamp already written and to tell the other person. Failures of kind `stamp_failed` and `expired` stop the page without calling abort.

The relay, with the bundle row locked, sets a `proposed` or `pairing` bundle to `failed`, records the reason, and in the same transaction deletes the key material of every pair of the bundle: both public keys, commitments, and nonces, and the encapsulation. Aborting a bundle that is already `failed` succeeds without change. A `ready`, `consumed`, or `expired` bundle cannot be aborted, and neither can a helper whose registration has expired (HTTP 409). Every other borrowed phone of that bundle that is still open sees state `failed` on its next poll and stops as `stamp_failed`, wiping any numbers it showed. Both main phones show a stop screen when they next check the bundle. One mismatch on one part therefore fails the whole stamp.

### 6.11 Numbers and confirmation

Numbers appear only after a match. After the match the page also asks the person to put the main phone away, and shows the numbers only after the person confirms it is away. The page makes one stamp per pair (`stampCount = 1`), so it shows `stamps[0]`: 26 two-digit numbers, labelled positions 01 to 26. The person writes the label and part number, copies the numbers, and taps "I copied all 26". The page sends `POST /v2/stamp-helpers/confirm`, wipes its secrets, and shows Done. It keeps polling until then, so a stop from the other side still wipes the numbers.

The relay accepts a first confirmation, with the bundle row locked, only if the pair is `paired`, the encapsulation is stored, **both** registrations of the pair have revealed a nonce, and the bundle is `pairing` or `ready`, unexpired, and version 3. The pair becomes `confirmed` when both sides have confirmed. In the same transaction the relay deletes the pair's key material: both public keys, commitments, and nonces, and the encapsulation. From then on the borrowed phones of that pair see these values as null with state `confirmed`, which 6.5 allows. A repeated confirmation on a `confirmed` pair succeeds without change.

### 6.12 Ready

When every pair of the bundle is `confirmed`, the bundle moves from `pairing` to `ready` in the same transaction. The relay never learns whether codes matched; it learns only that both borrowed phones of every part confirmed, which the honest page does only after a match.

## 7. Stamp derivation

Inputs: `S_stamp` (32 bytes from 6.8; the function requires at least 32), the frozen context, and a stamp index. The page uses only index 0. `HelperCryptoSession` can derive up to 10 stamps per pair (indexes 0 to 9), and `deriveStampShare` accepts any index from 0 to 65535.

```
salt   = SHA-256(ctx)
info_r = "sibyl/stamp-share/v3" || ctx || u32be(stampIndex) || u32be(r)
B_r    = HKDF-SHA256(IKM = S_stamp, salt = salt, info = info_r, L = 64)
```

`info_r` is a plain concatenation without length prefixes. It is still unambiguous, because the label and the two trailing integers have fixed lengths.

Values are collected from `B_0`, `B_1`, and so on, for `r` from 0 to 255, stopping as soon as 26 values exist:

- for each byte `b` of the block, in order: if `b < 234`, append `b mod 26`; otherwise discard `b`;
- stop reading the block once 26 values exist;
- if all 256 blocks give fewer than 26 values, derivation fails with an error.

234 is 9 x 26, the largest multiple of 26 not above 256, so every value from 0 to 25 has probability exactly 1/26. Each block is a separate full HKDF call (extract then expand) with its own round counter `r`. A 64-byte block yields 58.5 accepted values on average, so one block almost always suffices; it did for both test vectors.

## 8. Paper math and message padding

Letters are numbered A=0 through Z=25. For a part with values `s_1` to `s_26` and letters at positions `j`:

```
encode:  c_j = (p_j + s_j) mod 26
decode:  p_j = (c_j - s_j) mod 26, taken in 0 to 25
```

Alice applies every part once, part 1 first. Bob removes every part once, last part first. Addition mod 26 commutes, so the combined key at each position is the sum of all parts mod 26. If at least one part is uniform, independent of the other parts, and unknown to the attacker, the sum is uniform to the attacker too.

Messages use uppercase A to Z only, 1 to 26 letters. Only as many positions are used as there are letters.

Length hiding is a client convention, not a relay rule:

1. On paper, Alice ends the real message with `XX`, then encodes it, including the `XX`. The real message can therefore have at most 24 letters.
2. She types only the encoded letters (1 to 26) into her main phone.
3. Before signing, the phone pads to 26 letters with `padStampCiphertext`: it draws 26 bytes from `crypto.getRandomValues`, keeps bytes below 234 as letter `b mod 26`, appends letters until there are 26, and repeats with fresh bytes, up to 64 rounds. It fails rather than send a short message if 64 rounds are not enough. A 26-letter input is left unchanged.
4. Bob decodes on paper. The message ends at the first `XX`; letters after it are filler that decode to random letters. The real message must not itself contain `XX`.

Without the stamp, every encoded letter is uniform over A to Z, so filler cannot be told apart from encoded letters. The relay sees 26 letters for every message. The sending main phone still sees how many letters were typed. The code does not check for the `XX` terminator.

## 9. Message format, signature, receiver checks

### 9.1 Message

| Field | Rule |
| --- | --- |
| `version` | `3` |
| `messageId` | string, 1 to 200 (the web client uses `webmsg_` plus 32 hex digits) |
| `conversationId` | string, 1 to 200 |
| `bundleId` | string, 1 to 200 |
| `senderUserId` | string, 1 to 200 (must be the bundle's initiator) |
| `recipientUserId` | string, 1 to 200 (must be the bundle's recipient) |
| `ciphertext` | matches `^[A-Z]{1,26}$` |
| `createdAtMs` | positive integer, milliseconds since the Unix epoch |
| `senderSigningKeyId` | string, 1 to 200, the sending device ID |
| `signature` | standard base64 of a 64-byte Ed25519 signature |

The unsigned schema is strict, so a field such as `plaintext` is rejected.

### 9.2 Signature

```
m = UTF-8(JSON.stringify([
  "sibyl/stamp-ciphertext-message/v3",
  ["version", version],
  ["messageId", messageId],
  ["conversationId", conversationId],
  ["bundleId", bundleId],
  ["senderUserId", senderUserId],
  ["recipientUserId", recipientUserId],
  ["ciphertext", ciphertext],
  ["createdAtMs", createdAtMs],
  ["senderSigningKeyId", senderSigningKeyId]
]))
signature = Ed25519.Sign(device key, m)
```

The web client signs with a non-extractable WebCrypto Ed25519 key, then verifies its own signature before sending. Verification (`verifyStampCiphertextMessageSignature`) requires that `signature` decodes to exactly 64 bytes and re-encodes to the same base64 text, then calls `@noble/curves` `ed25519.verify` with default options.

### 9.3 Checks before a message is accepted or shown

The relay, on `POST /v2/stamp-messages` (signed in), requires: `senderUserId` equals the signed-in user; `senderSigningKeyId` equals the signed-in device; the signature verifies under that device's registered key (canonical base64, 32 bytes); then the atomic consumption of section 10.4.

Before sending, the sending main phone checks that the bundle is the one it helped make, that it is the bundle's initiator, and that the bundle's recipient is the pinned friend.

The receiving main phone (`checkIncomingMessage` in `apps/helper-web/src/friendKeys.ts`) checks, in order, and shows the letters only if all pass:

1. `conversationId` is this conversation;
2. `recipientUserId` is this user;
3. `senderUserId` is the pinned friend's user ID;
4. `bundleId` is the stamp this phone helped make;
5. `senderSigningKeyId` is one of the friend's pinned devices;
6. the signature verifies under that pinned device's key.

A refused message shows a warning instead of letters. The person can throw it away (acknowledge it), and if it used this phone's current stamp, the phone shows that stamp as stopped.

### 9.4 Trust on first use for the friend's signing keys

The main phone looks up the friend with `GET /v1/users/lookup?username=...`, which returns the user ID, username, and a list of devices with signing public keys. It refuses the lookup if the username differs from the one asked for, if there are no devices, or if any key is not canonical base64 of 32 bytes.

- **First contact:** it stores a pin `{username, userId, devices sorted by device ID, pinnedAtMs}` in `localStorage` under `sibyl.paper-test.friend-keys.<own username>`, keyed by the friend's username.
- **Every later session:** the lookup is unchanged only if the user ID and username are equal, the device count is equal, and every (device ID, key) pair is equal after sorting by device ID. Anything else, including an added device or a removed device, counts as changed. A change stops the test with a warning. The phone never re-pins automatically.

This is trust on first use: a substitution before first contact is not detected.

## 10. Relay state machine

### 10.1 Endpoints

| Endpoint | Caller and credential | Effect |
| --- | --- | --- |
| `POST /v2/stamp-bundles` | main phone, signed in | create bundle and pairs (6.2) |
| `GET /v2/stamp-bundles/active?conversationId=` | main phone, signed in, conversation member | latest unexpired `proposed`, `pairing`, or `ready` v3 bundle, with this user's slots and completed parts |
| `GET /v2/stamp-bundles/:bundleId` | main phone, signed in, initiator or recipient | bundle descriptor |
| `POST /v2/stamp-helpers/register` | borrowed phone, no credential | register key and commitment (6.3) |
| `POST /v2/stamp-helpers/attach` | main phone, signed in | create a pending claim (6.4) |
| `GET /v2/stamp-helper-claims/:claimId` | main phone, signed in, claimant only | claim state without the link code |
| `POST /v2/stamp-helpers/approve` | borrowed phone, token and link code | attach (6.4) |
| `POST /v2/stamp-helpers/status` | borrowed phone, token | helper status (10.3) |
| `POST /v2/stamp-helpers/encapsulation` | initiator borrowed phone, token | store `enc` once (6.6) |
| `POST /v2/stamp-helpers/reveal` | borrowed phone, token | store nonce once (6.7) |
| `POST /v2/stamp-helpers/confirm` | borrowed phone, token | confirm a side (6.11) |
| `POST /v2/stamp-helpers/abort` | borrowed phone, token | fail the whole bundle (6.10) |
| `POST /v2/stamp-messages` | main phone, signed in | accept and consume (10.4) |
| `GET /v2/stamp-messages` | main phone, signed in | unacknowledged v3 messages for this user |
| `POST /v2/stamp-messages/ack` | main phone, signed in, recipient | acknowledge, which deletes the message (10.4) |

WebSocket events: `stamp.bundle.proposed` to the recipient after creation, `stamp.bundle.updated` to both users after approve, confirm, and abort, and `stamp.message` to the recipient after a message is accepted.

### 10.2 Bundle and pair states

```
bundle:  proposed --(first approved attachment)--> pairing
         pairing  --(last pair confirmed)--------> ready
         ready    --(message accepted)-----------> consumed
         proposed, pairing --(abort)-------------> failed
         proposed, pairing --(sweep, past expires_at)--> expired

pair:    waiting --(both sides attached)--> paired --(both sides confirmed)--> confirmed
```

Terminal states never return to `ready`. Attach, approve, encapsulation, reveal, confirm, and message acceptance all require the bundle's `expires_at` to be in the future, whatever its state. The sweep that writes `expired` runs at most every 10 minutes, so a bundle can sit in `proposed` or `pairing` past its window until the next sweep; none of those steps can use it meanwhile. A `ready` bundle is never moved to `expired`. `expires_at` is set once, 30 minutes after creation, and is not extended when the bundle becomes ready, so a message must be accepted within 30 minutes of bundle creation. The protocol package's lifecycle table allows `ready` to `expired`, but the relay does not use that transition. Bundles with `protocol_version` 2 stay in the database but are never offered, attached, advanced, or consumed.

Helper changes that touch a bundle (approve, reveal, confirm, abort) first lock the bundle row, so they run one at a time per bundle. An abort and the last confirmation therefore cannot both succeed: the bundle ends either `failed` or `ready`.

### 10.3 Helper status

The status a borrowed phone sees is derived, not stored. The first matching row wins:

| Status `state` | Condition |
| --- | --- |
| `waiting_for_scan` | not attached, no pending claim |
| `waiting_for_code` | not attached, an unapproved, unexpired claim exists |
| `waiting_for_partner` | attached, the other side has never joined |
| `failed` | attached, bundle is `failed` |
| `confirmed` | pair is `confirmed` |
| `paired` | otherwise |

`expiresAtMs` is the earlier of the registration and bundle expiry. An expired registration gets HTTP 404. The status also reports `ownCheckNonceRevealed`, `ownConfirmed`, and `peerConfirmed`; the pairing state machine does not use them.

Write-once rules: a registration attaches once; a side takes one registration and keeps its join time, so it never takes another, even after the sweep deletes the registration; the encapsulation, each nonce, and each confirmation are set once and repeat idempotently with the same value.

Peer values come from the peer's registration row. Once present, they stay unchanged until the relay deletes them: for one pair when it becomes `confirmed`, and for every pair of a bundle when it is stopped (6.10, 6.11). From then on the status state is `confirmed` or `failed`, which is why the borrowed phone accepts a frozen value going missing only in state `confirmed` (6.5) and stops on `failed` before looking at any value. The sweep also deletes the key material of `expired` bundles, but only an hour after expiry, when no registration attached to them can still get a status. "Joined" and "revealed" are read from timestamps the relay keeps, so a status state never goes backwards after a deletion.

### 10.4 Atomic one-use consumption

One PostgreSQL transaction:

```
UPDATE stamp_bundles
   SET state = 'consumed', consumed_message_id = :messageId, consumed_at = NOW(), finished_at = NOW()
 WHERE id = :bundleId AND conversation_id = :conversationId
   AND initiator_user_id = :senderUserId AND recipient_user_id = :recipientUserId
   AND state = 'ready' AND expires_at > :now AND protocol_version = :version
 RETURNING id;
-- no row: roll back, HTTP 409
INSERT INTO stamp_messages (...) VALUES (...);
```

`stamp_messages.bundle_id` and `stamp_bundles.consumed_message_id` are both unique. Of two racing messages, only one can move the bundle out of `ready`. One message consumes the whole bundle even when it is shorter than 26 letters.

When the recipient acknowledges a message, the relay deletes the message row. The bundle stays `consumed` and keeps naming the message, so single use does not depend on the message row, and a repeated acknowledgement still succeeds.

Retention of relay rows (including the sweep that deletes old messages, registrations, and finished stamps) and the rate limits on every public endpoint (HTTP 429 with `Retry-After`) are described in the [threat model](threat-model.md), not here.

## 11. Security argument

### 11.1 Why a key swap is caught

In a swap, the attacker shows Alice's borrowed phone `A` a fake partner `M_B` and Bob's borrowed phone `B` a fake partner `M_A`. Then:

```
code_A = Code(ctx, pk_A,   pk_M_B, enc_A, n_A,   n_M_B, S_check_A)
code_B = Code(ctx, pk_M_A, pk_B,   enc_B, n_M_A, n_B,   S_check_B)
```

The two transcripts differ. They can be equal only if `A` encapsulated to `B`'s real key and `B` opened `A`'s real encapsulation, which is not a swap, and then the attacker does not know the shared secret.

The attacker must fix each fake partner's key and commitment before the honest phone that latches them reveals its nonce, and the commitment binds the fake nonce. When `A` reveals `n_A`, everything in `code_A` is already fixed except `n_A`, and `n_A` was uniform and hidden until then. The same holds for `B`. So even in the worst ordering, where the attacker learns `n_A` and with it `code_A` before `B` latches, `code_B` still depends on the uniform `n_B`, which the attacker cannot predict. Modelling SHA-256 as a random function, `code_A == code_B` with probability about 10^-6.

The attacker gets one guess per part:

- **One guess per phone.** Each borrowed phone freezes the first partner it sees and fails permanently on any later change, so the relay cannot try many keys against one phone. The test "stops after the first change, so the relay cannot keep trying keys" tries 4096 substitutions after the reveal and gets no second reveal.
- **The retype is not a second guess.** The displayed code is fixed, and the retype only absorbs a typing slip.
- **No retries per part.** Any mismatch fails the whole stamp (6.10), so the attacker cannot rerun one part's comparison while keeping the others. A new attempt is a new stamp, with new borrowed phones and new comparisons, and every failed attempt shows both people a stop screen.

To learn a whole stamp by swapping keys, the attacker must win on every part: about 10^-6 per part, so about 10^-12 for the default 2 parts, and 10^(-6n) for n parts. This figure assumes the borrowed phones of every part are honest. A dishonest borrowed phone already knows its part, so the attacker would need to swap only the remaining parts.

### 11.2 What it relies on

- **The voice call does not go through either main phone,** or any other device the attacker controls, so the attacker cannot change the digits each person hears.
- **People actually compare every part:** each reads their own code aloud and types the code they hear. Nothing else authenticates the pairing.
- **Honest borrowed phones.** A part is protected only if both of its borrowed phones are honest. Confidentiality of a message needs at least one part whose two borrowed phones are both honest and whose exchange was not swapped.
- **The borrowed phones run the attested helper page.** The latching, reveal order, and check live in that page; a swapped page could skip them or leak numbers. The attestation and hourly public check make a swap visible after the fact only (`apps/stamp-helper/README.md`).
- **The stop is obeyed.** An honest relay fails the whole bundle on abort. A malicious relay can ignore the abort, so the property then rests on people following the stop screen, which names the stamp label and tells both people to cross out every part of it.
- **Failed setups are not retried blindly.** Each new setup gives an attacker a fresh guess at every part. Codes that differ repeatedly are a sign of an attack; the app's About page tells people to stop making stamps when that happens.
- **Standard assumptions:** SHA-256 is collision resistant and behaves like a random function on these inputs (commitment binding and hiding, code uniformity); X-Wing in HPKE gives secret exports; the browser's random number generator is sound; the paper stays private.

## 12. Test vectors

All values below were checked against the built package (`npm run build -w @sibyl/protocol`, imported from `packages/protocol/dist`). The commitment, check code, and stamp values were also recomputed from the formulas in this document using `@noble/hashes` directly, and matched. Vectors marked **(test)** are asserted by the repository tests. Vectors marked **(computed)** come from the built package and are not asserted by any test.

### 12.1 Context

`SHARE_CONTEXT` in `packages/protocol/test/stampProtocolV3.test.ts` and `CONTEXT` in `packages/protocol/test/helperPairing.test.ts` are the same object:

```
version:          3
sessionId:        "session_test_001"
bundleId:         "bundle_test_001"
initiatorUserId:  "alice"
recipientUserId:  "bob"
shareIndex:       0
shareCount:       2
bundleSequence:   7
```

Canonical bytes (219 bytes of UTF-8) **(computed)**:

```
["sibyl/stamp-share-context/v3",["version",3],["sessionId","session_test_001"],["bundleId","bundle_test_001"],["initiatorUserId","alice"],["recipientUserId","bob"],["shareIndex",0],["shareCount",2],["bundleSequence",7]]
```

`SHA-256(ctx)` **(computed)**:

```
de1fd4d97f07514bc0f9790c8c54f19ed687cc337b750d51e463b133d13c4987
```

### 12.2 Stamp derivation (test)

Exporter secret: 32 bytes where byte `i` equals `i`, that is `00 01 02 ... 1f`. Context: 12.1.

```
stamp index 0: 01 13 08 21 12 05 02 17 02 10 00 23 21 13 12 04 00 21 07 25 00 02 05 12 04 14
stamp index 1: 09 25 09 02 15 02 13 23 10 10 04 23 15 23 02 16 08 07 11 24 24 15 06 18 09 25
```

Both used one HKDF block. Block `B_0` **(computed)**:

```
index 0: 01a9f9082fdc0550e1848c6831e541c2f9d44ee5898168d26ddc38908ad129c7a8c2e6053a6539089c92ea7eb21cfdc4f193e9515c0e2533c141f0bdf5a93f85
index 1: d919a5d2c5025b4b0ac0ba175de79e7856070bf5b4ce913a1271673b7cb92283f7791d9b1007af2f674fc499fd91352f78ea9242e66be21631269dd6437a7f88
```

Rejection mapping **(test)**: bytes `[0, 25, 26, 233, 234, 255]` map to `[0, 25, 0, 25]`.

### 12.3 Commitment (test)

```
pk     = 1216 bytes, each 0x01
nonce  = 32 bytes, each 0x04
input  = lp("sibyl/check-commit/v3") || lp(pk) || lp(nonce)      1281 bytes
C      = 968c375831cf2052cdfce059774a1d794ff11605ea55ecfa18abcee28129f0e3
```

### 12.4 Check code (test)

```
context  = 12.1
pk_I     = 1216 bytes, each 0x01
pk_R     = 1216 bytes, each 0x02
enc      = 1120 bytes, each 0x03
n_I      = 32 bytes, each 0x04
n_R      = 32 bytes, each 0x05
S_check  = 32 bytes, each 0x06
```

Intermediate values **(computed)**:

```
len(T)                    = 3731
SHA-256(T)                = f6e11415f4858d5ec068510d67902bac18cf6a22a3f77c287ad6d0f507b669a6
first 8 bytes, big-endian = 17789522087619431774
mod 10^6                  = 431774
```

Result **(test)**: code `431774`, displayed `431 774`. Reading the first 8 bytes as little-endian would wrongly give `633014`.

### 12.5 Paper math (test)

```
FIRST_SHARE  = 03 01 20 04 17 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
SECOND_SHARE = 05 06 07 08 09 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 00 01 02 03 04

HI    + FIRST_SHARE             = KJ
KJ    - FIRST_SHARE             = HI
HELLO + FIRST_SHARE             = KFFPF
KFFPF + SECOND_SHARE            = PLMXO
HELLO + FIRST_SHARE, SECOND_SHARE = PLMXO, and PLMXO decodes back to HELLO
```

So `HI + 03 01 = KJ`, `HELLO + 03 01 20 04 17 = KFFPF`, and `KFFPF + 05 06 07 08 09 = PLMXO` all still hold.

### 12.6 Padding (test)

Input `HELLOXX`. The random source returns 26 bytes per call, where byte `i` is `255` for even `i` and `i` for odd `i`. Bytes 255 are rejected; bytes 1, 3, 5, and so on map to B, D, F, and so on.

```
HELLOXXBDFHJLNPRTVXZBDFHJL
```

### 12.7 Signed message (computed)

The test signs this message with a fixed key and checks only that it verifies and that tampering fails. Ed25519 is deterministic, so the signature is fixed:

```
private key (seed) = 32 bytes, byte i equals i
public key         = 03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8
signed bytes (UTF-8):
["sibyl/stamp-ciphertext-message/v3",["version",3],["messageId","message_test_001"],["conversationId","conversation_alice_bob"],["bundleId","bundle_test_001"],["senderUserId","alice"],["recipientUserId","bob"],["ciphertext","PLMXO"],["createdAtMs",1750000000000],["senderSigningKeyId","alice_signing_key_001"]]
signature (hex)    = 1cb427fd1d65c578b523fd29106fee7db54e2aac982c726f06519d3ef371f5d40724d4c31203b9aeccf99ddb5ec1eccada3193b44e5826887910d87b5299140c
signature (base64) = HLQn/R1lxXi1I/0pEG/ufbVOKqyYLHJvBlGdPvNx9dQHJNTDEgO5rsz5ndtewezK2jGTtE5YJoh5ENh7UpkUDA==
```

Changing `ciphertext` to `PLMXP` makes verification fail.

### 12.8 Public stamp label (computed)

```
formatPublicStampLabel("bundle_test_001") = STAMP MZT9VE
```

### 12.9 Not covered by fixed vectors

The tests contain no fixed vector for the X-Wing HPKE step: key generation and encapsulation randomness come from inside the library and cannot be injected through `HelperCryptoSession`. The tests check sizes (1216 and 1120 bytes) and that both sides derive equal stamps and equal check exports. A reviewer should check the HPKE and X-Wing libraries against their own published vectors.

## 13. Differences from v2

- KEM changed from DHKEM(X25519, HKDF-SHA256) to X-Wing (`0x647A`). Public keys are 1216 bytes and encapsulations 1120 bytes.
- HPKE exporter context changed from `sibyl/stamp-exporter/v2` to `sibyl/stamp-exporter/v3`, and a second export, `sibyl/check-code/v3`, feeds the check code.
- The canonical context uses `sibyl/stamp-share-context/v3` and adds `shareCount` between `shareIndex` and `bundleSequence`. `shareIndex < shareCount` is enforced.
- Stamp derivation uses `sibyl/stamp-share/v3` and adds `u32be(stampIndex)` before the round counter in the HKDF info. The v2 derivation vector no longer applies.
- New commit-reveal check code: registration requires a commitment, new `reveal` and `abort` endpoints, confirmation requires both nonces revealed, and numbers appear only after the people's codes match.
- Each borrowed phone freezes what it is shown and treats any later change as tampering.
- Any failure on any part fails the whole bundle, and the relay records the reason.
- The signed message uses `sibyl/stamp-ciphertext-message/v3` and `version` 3.
- The relay offers, advances, and accepts only protocol version 3 bundles. Version 2 rows are kept but unused.
- The relay deletes a part's key material when the part is confirmed or the stamp is stopped, deletes a message when it is acknowledged, and marks stamps whose setup window passed as `expired`.
- Main phones pin the friend's signing keys on first use, check every incoming message before showing letters, and keep their own signing key non-extractable.
- The borrowed-phone page moved to its own address with a strict Content-Security-Policy and attested builds.
- Unchanged: paper math, the rejection limit 234, message padding, the link-code flow, the public stamp label (still hashed with a `v2` string), and atomic one-use consumption.

## 14. Open items

- **No paper tamper check.** The shift cipher is malleable. Signatures stop the relay alone from changing letters, but a hacked sending or receiving main phone can change letters, and so change the decoded letters predictably, without detection. A paper-side check would cost about 26 extra wheel steps per message, so it is not done.
- **Independent review.** Neither the protocol nor the implementation has been reviewed by an outside cryptographer.
- **X-Wing is a draft.** The KEM, its identifier, and its encodings may change in later drafts. The code depends on the draft that `@hpke/hybridkem-x-wing` 0.7.1 implements.
- **Borrowed-phone honesty cannot be checked by the person.** Nothing lets a person verify that a borrowed phone is not compromised or does not keep what it showed.
- **No fixed HPKE vector** in the repository tests (12.9).
