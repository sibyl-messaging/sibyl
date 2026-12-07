# Sibyl Paper Stamp Protocol v3

## 1. Status

Experimental prototype. Protocol v3 has not been independently reviewed. Its key exchange uses X-Wing, which is an IETF Internet-Draft (`draft-connolly-cfrg-xwing-kem`), not a finished standard. This document supersedes [Protocol v2](protocol-v2.md). Where this document and the code disagree, the code is the reference and this document is wrong.

The wire `version` field is `3`. The relay's HTTP paths keep their `/v2/` prefix.

Terms: a **stamp book** (called a bundle in the code) is what one setup makes: `stamp_count` **stamps**, with `stamp_count` from 1 to 10. A **stamp** is the full key for one message. The book has `n` **parts** (called shares in the code), with `n` from 2 to 10, and every stamp of the book has one line in every part. Each line is 26 numbers from 00 to 25. Stamp index `i` (0 to `stamp_count` minus 1) is shown to people as `#i+1`.

## 2. Goals and non-goals

The attacker considered here controls the relay and both main phones, actively, during setup and during messaging.

That attacker should not learn:

- any stamp number, any HPKE shared secret or export, or the readable message;
- matching numbers through a helper key swap, except with probability about 10^-6 per part. Learning a whole stamp this way needs a win on every part. One key exchange per part makes that part of every stamp in the book, so a win on every part gives every stamp of the book, and a loss on any part protects every stamp of the book.

That attacker is expected to learn:

- account, device, conversation, bundle, pair, and timing metadata, the part count, the stamp count, and which stamp each message uses;
- every helper public key, commitment, encapsulation, revealed nonce, registration ID, and link code;
- the signed 26-letter ciphertext, and, on the sending main phone, how many letters were typed before padding.

Out of scope:

- metadata privacy (who talks to whom, and when);
- blocking messages, or changing them. The shift cipher is malleable, and a hacked sending or receiving main phone can change letters without detection;
- a borrowed phone that is itself malicious;
- surveillance of the paper or the room, including a hacked main phone's camera and microphone.

## 3. Roles and parties

- **Alice and Bob (people).** In this document Alice starts the setup, so she is the book's initiator, and Bob joins it as the recipient. Either person can start a setup; whoever starts it is the initiator of that book. Both can send: each stamp of the book carries one message, in the direction given by the rule in section 7.1: stamps with an even index are for the initiator's messages to the recipient, and stamps with an odd index for the recipient's messages to the initiator. Both must be available at the same time during setup and able to call each other by voice. They never need to meet. They copy numbers to paper and run the paper wheel.
- **Main phone.** Each person's own phone, signed in to the relay with an Ed25519 device key. It creates or joins a setup, scans each borrowed phone's QR, shows a six-digit link code, and sends or receives signed ciphertext. It never receives a helper private key, an HPKE secret, a check code, or a stamp number.
- **Borrowed phone (helper).** A phone borrowed for one part. It loads the borrowed-phone page from its own address (`apps/stamp-helper`), keeps all secrets in memory, runs the key exchange with the matching borrowed phone on the other side, shows the check code, and only after the codes match shows that part's line of 26 numbers for every stamp of the book, each marked Send or Read. Per part there is one borrowed phone near the initiator (role `initiator`) and one near the recipient (role `recipient`).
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

The book's `stamp_count` is not a field of the share context, so it is not in `ctx`, the HPKE `info`, or the check-code transcript. Section 7.1 explains what fixes it instead and what a relay gains by changing it.

### 5.3 Domain separation strings

All are ASCII, used exactly as written:

| String | Where |
| --- | --- |
| `sibyl/stamp-share-context/v3` | first element of the canonical context array |
| `sibyl/stamp-exporter/v3` | HPKE exporter context for the stamp secret |
| `sibyl/check-code/v3` | HPKE exporter context for the check export, and also the `lp` label at the start of the check-code transcript |
| `sibyl/check-commit/v3` | `lp` label at the start of the commitment input |
| `sibyl/stamp-share/v3` | prefix of the HKDF info in stamp derivation |
| `sibyl/stamp-ciphertext-message/v4` | first element of the signed message array (`STAMP_MESSAGE_FORMAT`; `v4` added `stampIndex`, section 9.2) |
| `sibyl/public-stamp-label/v2/` | prefix of the public stamp label hash (still `v2`) |

The same string `sibyl/check-code/v3` is used both as an HPKE export label and as the transcript label. The two uses are inside different functions (HPKE `LabeledExpand` and a plain SHA-256 transcript).

### 5.4 Wire encodings

- Binary values in JSON bodies use standard base64 with padding (RFC 4648 section 4). Lengths are exact: public key 1624 characters, encapsulation 1496, commitment 44, nonce 44. The relay also rejects non-canonical base64 (it decodes, re-encodes, and compares).
- The helper registration token is 32 random bytes in unpadded base64url (43 characters). The relay stores `hex(SHA-256(UTF-8(token)))`.
- A link code is six ASCII digits. The relay stores `hex(SHA-256(UTF-8(code)))`. With only 10^6 codes, this hash hides nothing from the relay, which also sees the code in the attach request. The link code is a proximity check, not a secret from the relay.
- The QR payload is the JSON text `{"version":3,"registrationId":"sth_<uuid>"}`, QR error correction level M. It contains no secret.

### 5.5 Public stamp label

A short, non-secret name for the book, written on every paper line. It is never key material.

```
v     = first 4 bytes of SHA-256(UTF-8("sibyl/public-stamp-label/v2/" || bundleId)), read as u32 big-endian
c_i   = ALPHABET[(v >>> (27 - 5*i)) & 31]   for i = 0 to 5
label = "STAMP " || c_0 c_1 c_2 c_3 c_4 c_5
ALPHABET = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ"
```

Each stamp of the book is named by `formatStampName(bundleId, stampIndex)`, which is `label || " #" || decimal(stampIndex + 1)`, for example `STAMP MZT9VE #1` for stamp index 0. It throws for an index that is not an integer from 0 to 9.

## 6. Setup flow

The relay gives a bundle 30 minutes from creation, and gives each helper registration 30 minutes from registration. These windows cover setup only. Once the book is `ready` it has no time limit: it lasts until every stamp in it is used (10.2). Each part runs steps 6.3 to 6.11 independently. One setup makes the whole book: each part runs one key exchange and one check-code comparison, and from them derives that part's line of every stamp (section 7).

### 6.1 Preconditions

Both main phones are signed in. Each main phone has looked up the friend's signing keys and either pinned them or found them unchanged (section 9.4).

### 6.2 Bundle creation

Alice's main phone sends `POST /v2/stamp-bundles` with `{conversationId, shareCount, stampCount}`: `shareCount` from 2 to 10, and `stampCount` an integer from 1 to 10, which defaults to 3 when left out. The web client offers both counts and starts at 2 parts and 3 stamps. Either person's main phone may send this request. The relay sets the initiator to the signed-in caller and the recipient to the other active member of the conversation, creates the bundle in state `proposed` with `stamp_count` stored on it (a database check keeps it from 1 to 10), and creates one pair per share index (`pairId` is `stp_` plus a UUID), each with an initiator side and a recipient side. The bundle descriptor carries `stampCount`. Alice's main phone gets the initiator slots in the response. Bob's main phone gets the recipient slots over the WebSocket event `stamp.bundle.proposed` or from `GET /v2/stamp-bundles/active`.

The first time a main phone sees the setup, before it scans any QR, it pins the book (`pinStampBook` in `apps/helper-web/src/stampBook.ts`): the bundle ID, the initiator and recipient user IDs, and the stamp count. It refuses the setup if the two user IDs are equal or are not this user and the pinned friend (9.4). If a later view of the same setup differs in any pinned field, it refuses the setup. From then on it takes the stamp count and the people of the book only from its pinned copy, never from the relay.

### 6.3 Borrowed phone start and commitment publication

For part `i`, each person opens the borrowed-phone page on a borrowed phone. The page, in memory only:

```
(sk, pk) = X-Wing key generation           pk: 1216 bytes
n        = 32 bytes from crypto.getRandomValues
C        = SHA-256( lp("sibyl/check-commit/v3") || lp(pk) || lp(n) )
```

It sends `POST /v2/stamp-helpers/register` with `{hpkePublicKey: b64(pk), checkCommitment: b64(C)}`. This endpoint needs no account. The relay checks lengths and canonical base64, creates `registrationId` (`sth_` plus a UUID) and a registration token, stores `pk`, `C`, and the token hash, and returns `{version, registrationId, registrationToken, hpkePublicKey, checkCommitment, expiresAtMs}`. The page stops if the echoed key or commitment differs from what it sent.

The relay never replaces a stored key or commitment. It only deletes them, once the pair is confirmed or the book is stopped (10.3). The commitment is published before the borrowed phone has seen anything about its partner.

### 6.4 QR, link code, claim, approve, attach

1. The page shows the QR (section 5.4). The registration token stays in page memory.
2. The person's main phone scans the QR and makes a link code: it draws a u32 big-endian from 4 random bytes, rejects values of 4,294,000,000 or more, and takes the value mod 10^6, zero-padded to six digits.
3. The main phone sends `POST /v2/stamp-helpers/attach` (signed in) with `{bundleId, pairId, registrationId, linkCode}`. The relay creates a pending claim only if: the registration is unexpired, not yet attached, and has a commitment; the bundle is unexpired, in `proposed` or `pairing`, and protocol version 3; that side of the pair has never had a borrowed phone; and the caller is the bundle's initiator for an initiator side, or its recipient for a recipient side. The claim expires at the earlier of the registration and bundle expiry. The main phone shows the code as `ddd ddd`.
4. The borrowed phone polls `POST /v2/stamp-helpers/status` with its token. While a pending claim exists, its status is `waiting_for_code`. The person types the six digits from their main phone into the borrowed phone, which sends `POST /v2/stamp-helpers/approve` with `{registrationToken, linkCode}`.
5. With the bundle row locked, the relay finds the unapproved, unexpired claim matching both hashes, rechecks the registration, bundle, and side conditions of step 3, then attaches: it binds the registration to the side, marks the registration attached, marks the claim approved, moves the bundle from `proposed` to `pairing`, and moves the pair from `waiting` to `paired` once both sides hold a registration. Both main phones get `stamp.bundle.updated`.

A photographed QR lets someone create a claim, but only the borrowed phone that holds the token can approve it, and only with the code shown on the person's own main phone.

### 6.5 Latching

From here the borrowed phone runs the state machine `HelperPairing.observe`, once per relay status. A status carries `state`, `role`, `pairId`, `bundleId`, `shareIndex`, `shareContext`, `stampCount`, `ownHpkePublicKey`, `peerHpkePublicKey`, `peerCheckCommitment`, `hpkeEncapsulation`, `peerCheckNonce`, and `expiresAtMs` (section 10.3). The relay reads every peer value from the peer's own registration row. `stampCount` is null until the registration is attached to a side, and then is the bundle's `stamp_count`.

**Stamp count.** The page creates its `HelperPairing` only when a status first names a `stampCount`, and passes that count to the constructor, which throws for a count that is not an integer from 1 to 10. The count is fixed for the life of that object. Before then, the page handles each status itself (`beforeLinked` in `apps/stamp-helper/src/stampLines.ts`): `now >= expiresAtMs` fails as `expired`; `waiting_for_scan` and `waiting_for_code` mean wait; any other state fails as `tampered`.

On every status, in this order:

1. If this phone has already failed, it returns the same failure. Failure is permanent.
2. The status must pass the strict schema, or the phone fails as `tampered`.
3. State `failed` makes the phone fail as `stamp_failed`.
4. If `ownHpkePublicKey` is present, it must equal this phone's own key, or `tampered`.
5. If `stampCount` is present, it must equal the count this phone was created with, or `tampered`.
6. Unless the numbers were already released, `now >= expiresAtMs` fails as `expired`.
7. States `waiting_for_scan`, `waiting_for_code`, and `waiting_for_partner` mean wait. Seen after latching, any of them is `tampered`.
8. In any other state, `role`, `pairId`, `bundleId`, `shareIndex`, `shareContext`, and `stampCount` must all be present; `shareContext.bundleId` must equal `bundleId`; `shareContext.shareIndex` must equal `shareIndex`; `shareIndex < shareCount`; and the context must encode under section 5.2. Otherwise `tampered`.

**First sight.** The first status that passes these checks and carries both `peerHpkePublicKey` and `peerCheckCommitment` freezes, all at once: `role`, `pairId`, `bundleId`, `shareIndex`, the context and its canonical bytes, the peer public key, and the peer commitment. If the peer key equals this phone's own key, the phone fails as `tampered` instead. Before both peer values are present, the phone waits and freezes nothing. The frozen `role` is the one `checkTypedCode` returns with the numbers (6.11), and the only input besides the stamp index to each line's Send or Read label (7.1).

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

`T` is always 3731 bytes. It does not include `stamp_count` (7.1). The phone computes the code once and never recomputes it. It is displayed as three digits, a space, and three digits, for example `431 774`. Because 2^64 is not a multiple of 10^6, the reduction is not exactly uniform: for a uniform `v`, each code has probability 10^-6 times a factor within 3 x 10^-14 of 1. This document ignores that bias.

### 6.9 Comparison by voice

The page shows the public stamp label and "Part i of n", the phone's own code, and a field for the other person's code. It tells the person to call the other person from a phone that is not either main phone (the borrowed phone itself is suggested). Each person reads their own code aloud and types the code they hear.

The typed text is reduced to its digits. Then:

- fewer or more than 6 digits: "incomplete", not counted;
- equal to this phone's code: match, the numbers are released;
- first unequal code: the person may retype once;
- second unequal code: the phone fails as `tampered` and stops the book with reason `check_mismatch`.

Both phones of a part check independently, so in a normal run each part has two comparisons, one on each side. The retype does not give an attacker a second guess, because the code displayed on each phone is fixed.

### 6.10 Abort

When a borrowed phone fails as `tampered` or after a second mismatch, it calls `POST /v2/stamp-helpers/abort` with `{registrationToken, reason}`, where reason is `tampered` or `check_mismatch` (the schema also allows `cancelled`, which the page never sends). It wipes its secrets and shows a stop screen naming the book's public label, which tells the person to cross out everything already written under that label and to tell the other person. Every line of every stamp of the book starts with that label, so this covers the whole book. Failures of kind `stamp_failed` and `expired` stop the page without calling abort.

The relay, with the bundle row locked, sets a `proposed` or `pairing` bundle to `failed`, records the reason, and in the same transaction deletes the key material of every pair of the bundle: both public keys, commitments, and nonces, and the encapsulation. Aborting a bundle that is already `failed` succeeds without change. A `ready`, `consumed`, or `expired` bundle cannot be aborted, and neither can a helper whose registration has expired (HTTP 409). Every other borrowed phone of that bundle that is still open sees state `failed` on its next poll and stops as `stamp_failed`, wiping any numbers it showed. Both main phones show a stop screen when they next check the bundle. One mismatch on one part therefore fails the whole book, every stamp of it.

### 6.11 Numbers and confirmation

Numbers appear only after a match. On a match, `checkTypedCode` returns one line per stamp, `stamps[0]` to `stamps[stampCount - 1]` in stamp order (section 7), together with the role this phone latched in 6.5. After the match the page also asks the person to put the main phone away, and shows the numbers only after the person confirms it is away.

The page then shows one block per stamp (`stampLines` in `apps/stamp-helper/src/stampLines.ts`). Each block has a heading to write on paper (`paperHeading`): the stamp name `formatStampName(bundleId, i)` (5.5), then `Part` and the part number `shareIndex + 1`, then `Send` or `Read`, joined by ` · `, for example `STAMP MZT9VE #1 · Part 1 · Send`; the sentence "You send with this" or "You read with this"; and that stamp's 26 two-digit numbers, labelled positions 01 to 26. Send or Read is `stampUseFor(role, i)` (7.1), where `role` is the latched role returned with the numbers, never a role read from a later status. The person writes each heading and copies its numbers, then taps "I copied all N stamps" ("I copied all 26" when the book has one stamp). The page sends `POST /v2/stamp-helpers/confirm`, wipes its secrets, including every line, and shows Done. It keeps polling until then, so a stop from the other side still wipes the numbers.

The relay accepts a first confirmation, with the bundle row locked, only if the pair is `paired`, the encapsulation is stored, **both** registrations of the pair have revealed a nonce, and the bundle is `pairing` or `ready`, unexpired, and version 3. The pair becomes `confirmed` when both sides have confirmed. In the same transaction the relay deletes the pair's key material: both public keys, commitments, and nonces, and the encapsulation. From then on the borrowed phones of that pair see these values as null with state `confirmed`, which 6.5 allows. A repeated confirmation on a `confirmed` pair succeeds without change.

### 6.12 Ready

When every pair of the bundle is `confirmed`, the bundle moves from `pairing` to `ready` in the same transaction. In that transaction the relay also makes the book's stamps (`insertBookStamps`): one `stamp_book_stamps` row per stamp index from 0 to `stamp_count` minus 1, with the sender and recipient user IDs that `stampDirection` (7.1) gives that index, and no message yet. Rows that already exist are left alone. The relay never learns whether codes matched; it learns only that both borrowed phones of every part confirmed, which the honest page does only after a match.

## 7. Stamp derivation

Inputs: `S_stamp` (32 bytes from 6.8; the function requires at least 32), the frozen context, and a stamp index. The page derives one line per stamp of the book, for stamp indexes 0 to `stamp_count` minus 1, all from the same `S_stamp` and the same context. `HelperCryptoSession` derives from 1 to 10 lines per pair (indexes 0 to 9) and throws for any other count, and `deriveStampShare` accepts any index from 0 to 65535. `stamp_count` is not an input to any line: line `i` depends only on `S_stamp`, `ctx`, and `i`.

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

### 7.1 Stamp books and direction

**Direction rule.** `stampSenderRole(i)` in `packages/protocol/src/stamp/direction.ts` is `initiator` when `i` is even and `recipient` when `i` is odd, and throws for an index that is not an integer from 0 to 9. So stamp index `i` is for a message from the book's initiator to its recipient when `i` is even, and from the recipient to the initiator when `i` is odd. Two functions apply it:

```
stampUseFor(ownRole, i) = "send" if stampSenderRole(i) == ownRole, otherwise "read"
stampDirection(book, i) = (sender, recipient)
                        = (initiatorUserId, recipientUserId)   if i is even
                        = (recipientUserId, initiatorUserId)   if i is odd
```

Every component decides direction with this rule and no other: the borrowed phone labels its lines with `stampUseFor` and its latched role (6.11); the relay makes the book's stamp rows with `stampDirection` when the book becomes ready (6.12) and checks a message's direction before using a stamp (10.4); the main phone applies `stampDirection` to its pinned copy of the book (6.2) when it picks a stamp to send with and when it checks a received message (9.3). Vectors are in 12.8.

**Labels within a part.** A line's Send or Read label depends only on the stamp index and the role the borrowed phone froze at first sight (6.5), never on later relay data. Within a part whose check codes matched, the two borrowed phones froze opposite roles. The role decides whether a phone puts its own key into the transcript as `pk_I` or as `pk_R` (6.8). Two phones that froze the same role each put their own key in the same position, so their transcripts differ, and their codes agree only with the probability of section 11.1. So for each stamp and each part whose two borrowed phones are honest and whose codes matched, one person's line says Send and the other person's line says Read. It follows that, as long as one part has two honest borrowed phones, which confidentiality needs anyway (11.2), at most one person can have Send on every part of a given stamp.

**Sending rule for people.** People send only with a stamp that has a line from every part they made, each saying Send, and cross a stamp out on every part after one message. People know the number of parts without any phone: they used one borrowed phone per part. The main phone's send screen says that the stamp needs a line from every part, each ending in Send, and that the person must stop if a part is missing or says Read. It has a button for that case, which stops the whole book on that phone: it marks every stamp of the book as used there and shows a stop screen that tells the person to cross out every part of the book and to ask the friend to do the same. That stop is local; the relay and the other main phone are not told. With the fact above, the rule keeps each stamp to one sender even when the relay and both main phones are hostile, because a hostile main phone can point a person at a stamp but cannot change what the paper says.

**Cross-part swap.** The relay decides which side of a pair a borrowed phone is attached to (6.4). A dishonest relay can attach a person's borrowed phone to the other side for one part only. Both phones of that part still freeze opposite roles and their codes still match, so the pairing does not fail. That person's paper then shows Send on one part and Read on another for the same stamp, for every stamp of the book, and the other person's paper shows the opposite mix. Under the sending rule nobody sends with any stamp of the book, so if people check, the attack turns into denial of service, which section 2 leaves out of scope. A message that a person encodes anyway, with every part, still decodes and keeps its secrecy, because a line's numbers do not depend on the role: both phones of a part show the same numbers whatever roles they froze. The danger in ignoring the labels is that the other person, also ignoring them, uses the same stamp for a message of their own. Honest main phones prevent that by themselves, since each offers only the stamps that the pinned book's direction gives to its own user (9.3); hostile main phones leave only the labels. If the relay instead swaps sides on every part, each person's labels agree across parts but are the opposite of what the main phones expect: an honest main phone offers a stamp whose every part says Read, so the person stops the book, and even with hostile main phones each stamp still has exactly one person with Send on every part.

**Stamp count.** `stamp_count` is not in the share context or the check-code transcript (5.2, 6.8), so matching codes do not confirm it. Two things fix it instead. Each borrowed phone takes the count from the first status that names it and fails as `tampered` on any later status that names a different count (6.5). Each main phone pins the count the first time it sees the setup, refuses the setup if the count later differs, and then uses only its pinned count (6.2). Nothing makes the counts of different phones equal: a dishonest relay can give the two phones of a part, different parts, or a main phone different counts. That costs availability, not secrecy, for three reasons:

- Line `i` depends only on `S_stamp`, `ctx`, and `i`. The count only decides how many lines a phone derives, so every line that both phones of a pair show is identical, and no line's numbers change with the count.
- The direction of stamp `i` depends only on `i` and the latched role, not on the count.
- A line that only one phone derives is shown only on that honest borrowed phone and never leaves it. The other phone simply lacks it.

So a different count makes some stamps exist on one paper and not the other, or makes a main phone offer a stamp that some part lacks. A message on such a stamp cannot be decoded, or is refused by the receiving main phone as not in the book (9.3). One case needs care: a stamp missing from one of the sender's own parts. The sending rule asks for a line from every part, so it forbids the stamp; encoding with fewer parts would leave the message with only the protection of the parts used.

## 8. Paper math and message padding

Letters are numbered A=0 through Z=25. For one stamp's line in one part, with values `s_1` to `s_26`, and letters at positions `j`:

```
encode:  c_j = (p_j + s_j) mod 26
decode:  p_j = (c_j - s_j) mod 26, taken in 0 to 25
```

The sender applies the stamp's line from every part once, part 1 first. The receiver removes the same stamp's line from every part once, last part first. Addition mod 26 commutes, so the combined key at each position is the sum of all parts mod 26. If at least one part is uniform, independent of the other parts, and unknown to the attacker, the sum is uniform to the attacker too.

Messages use uppercase A to Z only, 1 to 26 letters. Only as many positions are used as there are letters.

Length hiding is a client convention, not a relay rule:

1. On paper, the sender ends the real message with `XX`, then encodes it, including the `XX`. The real message can therefore have at most 24 letters.
2. The sender types only the encoded letters (1 to 26) into their main phone.
3. Before signing, the phone pads to 26 letters with `padStampCiphertext`: it draws 26 bytes from `crypto.getRandomValues`, keeps bytes below 234 as letter `b mod 26`, appends letters until there are 26, and repeats with fresh bytes, up to 64 rounds. It fails rather than send a short message if 64 rounds are not enough. A 26-letter input is left unchanged.
4. The receiver decodes on paper. The message ends at the first `XX`; letters after it are filler that decode to random letters. The real message must not itself contain `XX`.

Without the stamp, every encoded letter is uniform over A to Z, so filler cannot be told apart from encoded letters. The relay sees 26 letters for every message. The sending main phone still sees how many letters were typed. The code does not check for the `XX` terminator.

## 9. Message format, signature, receiver checks

### 9.1 Message

| Field | Rule |
| --- | --- |
| `version` | `3` |
| `messageId` | string, 1 to 200 (the web client uses `webmsg_` plus 32 hex digits) |
| `conversationId` | string, 1 to 200 |
| `bundleId` | string, 1 to 200 |
| `stampIndex` | integer, 0 to 9. The relay and the receiving main phone also require it to be less than the book's stamp count |
| `senderUserId` | string, 1 to 200 (must be the sender that `stampDirection` gives `stampIndex`, 7.1) |
| `recipientUserId` | string, 1 to 200 (must be the recipient that `stampDirection` gives `stampIndex`) |
| `ciphertext` | matches `^[A-Z]{1,26}$` |
| `createdAtMs` | positive integer, milliseconds since the Unix epoch |
| `senderSigningKeyId` | string, 1 to 200, the sending device ID |
| `signature` | standard base64 of a 64-byte Ed25519 signature |

The unsigned schema is strict, so a field such as `plaintext` is rejected, and `stampIndex` is required.

### 9.2 Signature

```
m = UTF-8(JSON.stringify([
  "sibyl/stamp-ciphertext-message/v4",
  ["version", version],
  ["messageId", messageId],
  ["conversationId", conversationId],
  ["bundleId", bundleId],
  ["stampIndex", stampIndex],
  ["senderUserId", senderUserId],
  ["recipientUserId", recipientUserId],
  ["ciphertext", ciphertext],
  ["createdAtMs", createdAtMs],
  ["senderSigningKeyId", senderSigningKeyId]
]))
signature = Ed25519.Sign(device key, m)
```

The stamp index is signed, so a relay cannot move a message to another stamp of the same book without breaking the signature (12.7).

The first element changed from `v3` to `v4` when `stampIndex` was added, but the `version` field stays `3`. The message and the share context use the same protocol version constant (`STAMP_PROTOCOL_VERSION`), the share context includes it (5.2), and the relay matches it against each bundle's `protocol_version`. Keeping it at 3 keeps the share context byte-identical, and with it every derivation and check-code vector in section 12. The format string alone marks the change in the signed bytes. A message signed in the old format, without `stampIndex`, does not verify under the new one.

The web client signs with a non-extractable WebCrypto Ed25519 key, then verifies its own signature before sending. Verification (`verifyStampCiphertextMessageSignature`) requires that `signature` decodes to exactly 64 bytes and re-encodes to the same base64 text, then calls `@noble/curves` `ed25519.verify` with default options.

### 9.3 Checks before a message is accepted or shown

The relay, on `POST /v2/stamp-messages` (signed in), requires: the message passes the strict schema (HTTP 400 otherwise); `senderUserId` equals the signed-in user and `senderSigningKeyId` equals the signed-in device (HTTP 403 otherwise); the signature verifies under that device's registered key (canonical base64, 32 bytes; HTTP 401 otherwise); then the checks and the atomic use of one stamp in section 10.4, which refuse with HTTP 409. There is no time limit: a `ready` book accepts messages however old it is. On success it answers HTTP 202 with `{messageId, bundleId, stampIndex, status: "accepted"}`.

Before sending, the sending main phone (`checkOutgoingStamp` in `apps/helper-web/src/friendKeys.ts`) checks, against its pinned copy of the book (6.2): the book is one this phone pinned; `stampIndex` is an integer from 0 to the pinned stamp count minus 1; `stampDirection` (7.1) gives this user as the sender and the pinned friend as the recipient; and this phone has not already used the stamp. The stamps it offers come from pinned books that the relay's book list (10.1) shows as ready, with the direction taken from the pinned copy, and leave out any stamp that either the relay's list or this phone marks as used; it runs the checks above again before it shows the send screen. The send screen then asks the person to check that every part of the stamp says Send (7.1).

The receiving main phone (`checkIncomingMessage` in `apps/helper-web/src/friendKeys.ts`) checks, in order, and shows the letters only if all pass:

1. `conversationId` is this conversation;
2. `recipientUserId` is this user;
3. `senderUserId` is the pinned friend's user ID;
4. `bundleId` is a stamp book this phone pinned, that is, one it helped make;
5. `stampIndex` is less than that book's pinned stamp count;
6. `stampDirection`, applied to the pinned book, gives the friend as the sender and this user as the recipient for `stampIndex`;
7. this phone has not already used that stamp: it has not sent with it, read a message on it, or stopped it;
8. `senderSigningKeyId` is one of the friend's pinned devices;
9. the signature verifies under that pinned device's key.

A refused message shows a warning instead of letters. The person can throw it away (acknowledge it). If it names a book this phone pinned and an index below that book's pinned stamp count, the phone marks that one stamp as used and shows it as stopped; the book's other stamps still work. After the person decodes an accepted message and acknowledges it, the phone marks that stamp as used and asks the person to cross it out on every part.

### 9.4 Trust on first use for the friend's signing keys

The main phone looks up the friend with `GET /v1/users/lookup?username=...`, which returns the user ID, username, and a list of devices with signing public keys. It refuses the lookup if the username differs from the one asked for, if there are no devices, or if any key is not canonical base64 of 32 bytes.

- **First contact:** it stores a pin `{username, userId, devices sorted by device ID, pinnedAtMs}` in `localStorage` under `sibyl.paper-test.friend-keys.<own username>`, keyed by the friend's username.
- **Every later session:** the lookup is unchanged only if the user ID and username are equal, the device count is equal, and every (device ID, key) pair is equal after sorting by device ID. Anything else, including an added device or a removed device, counts as changed. A change stops the test with a warning. The phone never re-pins automatically.

This is trust on first use: a substitution before first contact is not detected.

## 10. Relay state machine

### 10.1 Endpoints

| Endpoint | Caller and credential | Effect |
| --- | --- | --- |
| `POST /v2/stamp-bundles` | main phone, signed in | create bundle and pairs (6.2); the caller becomes the initiator |
| `GET /v2/stamp-bundles/active?conversationId=` | main phone, signed in, conversation member | latest unexpired `proposed` or `pairing` v3 bundle (a setup still being made), with this user's slots and completed parts |
| `GET /v2/stamp-books?conversationId=` | main phone, signed in, conversation member | every `ready` v3 book of the conversation that includes the caller, oldest first, each with its descriptor and, per stamp index, the sender and recipient from `stampDirection` and whether its stamp row is used. No time limit applies |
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
| `POST /v2/stamp-messages` | main phone, signed in | accept the message and use its stamp (9.3, 10.4) |
| `GET /v2/stamp-messages` | main phone, signed in | unacknowledged v3 messages for this user |
| `POST /v2/stamp-messages/ack` | main phone, signed in, the message's recipient | acknowledge, which deletes the message (10.4) |

WebSocket events: `stamp.bundle.proposed` to the recipient after creation, `stamp.bundle.updated` to both users after approve, confirm, and abort, and `stamp.message` to the recipient after a message is accepted.

### 10.2 Bundle and pair states

```
bundle:  proposed --(first approved attachment)--> pairing
         pairing  --(last pair confirmed)--------> ready
         ready    --(last unused stamp used)-----> consumed
         proposed, pairing --(abort)-------------> failed
         proposed, pairing --(sweep, past expires_at)--> expired

stamp:   unused --(message accepted)--> used       one stamp_book_stamps row per stamp,
                                                    made when the book becomes ready (6.12)

pair:    waiting --(both sides attached)--> paired --(both sides confirmed)--> confirmed
```

Terminal states never return to `ready`, and a used stamp never returns to unused. Attach, approve, encapsulation, reveal, and confirm all require the bundle's `expires_at` to be in the future, whatever its state. The sweep that writes `expired` runs at most every 10 minutes, so a bundle can sit in `proposed` or `pairing` past its window until the next sweep; none of those steps can use it meanwhile.

`expires_at` is set once, 30 minutes after creation, and ends the setup window only. Sending does not check it. A `ready` book lasts until every stamp in it is used, however old it is: the sweep never moves it to `expired` and never deletes it. A book becomes `consumed` in the transaction that uses its last unused stamp (10.4). A finished book, that is `consumed`, `failed`, or `expired`, is deleted by the sweep 30 days after it finished, together with its parts, sides, link requests, stamp rows, and messages. The protocol package's lifecycle table allows `ready` to `expired` and `ready` to `failed`, but the relay uses neither transition. Bundles with `protocol_version` 2 stay in the database but are never offered, attached, advanced, or consumed.

Helper changes that touch a bundle (approve, reveal, confirm, abort) first lock the bundle row, so they run one at a time per bundle. An abort and the last confirmation therefore cannot both succeed: the bundle ends either `failed` or `ready`. Sending a message locks the same row (10.4), so sends on one book also run one at a time.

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

`expiresAtMs` is the earlier of the registration and bundle expiry. An expired registration gets HTTP 404. `stampCount` is null while the registration is not attached to a side, and the bundle's `stamp_count` once it is, so from `waiting_for_partner` on (6.5). The status also reports `ownCheckNonceRevealed`, `ownConfirmed`, and `peerConfirmed`; the pairing state machine does not use them.

Write-once rules: a registration attaches once; a side takes one registration and keeps its join time, so it never takes another, even after the sweep deletes the registration; the encapsulation, each nonce, and each confirmation are set once and repeat idempotently with the same value.

Peer values come from the peer's registration row. Once present, they stay unchanged until the relay deletes them: for one pair when it becomes `confirmed`, and for every pair of a bundle when it is stopped (6.10, 6.11). From then on the status state is `confirmed` or `failed`, which is why the borrowed phone accepts a frozen value going missing only in state `confirmed` (6.5) and stops on `failed` before looking at any value. The sweep also deletes the key material of `expired` bundles, but only an hour after expiry, when no registration attached to them can still get a status. "Joined" and "revealed" are read from timestamps the relay keeps, so a status state never goes backwards after a deletion.

### 10.4 Atomic one-use stamps

After the checks of 9.3, `consumeStampAndStoreMessage` runs one PostgreSQL transaction:

```
BEGIN;
SELECT id, conversation_id, initiator_user_id, recipient_user_id, stamp_count, state
  FROM stamp_bundles
 WHERE id = :bundleId AND protocol_version = :version
   FOR UPDATE;
-- refuse "unavailable"     if no row, or state <> 'ready', or conversation_id <> :conversationId,
--                          or :senderUserId = :recipientUserId, or either of them is not
--                          the book's initiator or recipient
-- refuse "not_in_book"     if :stampIndex >= stamp_count
-- refuse "wrong_direction" unless (:senderUserId, :recipientUserId) = stampDirection(book, :stampIndex)
INSERT INTO stamp_book_stamps (bundle_id, stamp_index, sender_user_id, recipient_user_id)
  ... one row per index 0 to stamp_count - 1, from stampDirection ...
  ON CONFLICT (bundle_id, stamp_index) DO NOTHING;
UPDATE stamp_book_stamps
   SET consumed_at = NOW(), message_id = :messageId
 WHERE bundle_id = :bundleId AND stamp_index = :stampIndex
   AND sender_user_id = :senderUserId AND recipient_user_id = :recipientUserId
   AND consumed_at IS NULL
 RETURNING stamp_index;
-- no row: refuse "used"
INSERT INTO stamp_messages (id, version, conversation_id, bundle_id, stamp_index,
       sender_user_id, recipient_user_id, ciphertext, sender_signing_key_id,
       signature, client_created_at) VALUES (...);
UPDATE stamp_bundles
   SET state = 'consumed', consumed_at = NOW(), finished_at = NOW()
 WHERE id = :bundleId AND state = 'ready'
   AND NOT EXISTS (SELECT 1 FROM stamp_book_stamps
                    WHERE bundle_id = :bundleId AND consumed_at IS NULL);
COMMIT;
```

`:version` is the message's `version`, which the schema fixes at 3. A refusal rolls the transaction back and the relay answers HTTP 409 with a message for the reason:

| Reason | When | HTTP 409 message |
| --- | --- | --- |
| `unavailable` | no ready v3 book with these two people in this conversation | "This stamp book is not ready, is used up, or is not between you two." |
| `not_in_book` | `stampIndex` is not below the book's `stamp_count` | "This stamp book has no stamp with that number." |
| `wrong_direction` | the stamp is for messages the other way | "This stamp is for messages the other way. Only your friend can send with it." |
| `used` | the stamp already carried a message | "This stamp was already used. Each stamp carries one message." |
| `duplicate_message_id` | the message ID is already held by a stored message or by a used stamp | "This message id was already used. Send with a new message id." |

There is no `expires_at` test. The `INSERT ... ON CONFLICT DO NOTHING` changes nothing for a book made ready with stamp books, whose rows exist from 6.12. It exists for a bundle that became `ready` before stamp books: its `stamp_count` is 1 (the column default), so it is a book of one stamp, index 0, from initiator to recipient, and its row is made on the first send.

Single use rests on the conditional `UPDATE` of the stamp row: it matches only while `consumed_at` is null, and sets `consumed_at` and `message_id` together (a table check requires both null or both set). The bundle row lock makes sends on one book run one at a time, so when the last two stamps are sent at the same moment, the second send sees the first stamp used and moves the book to `consumed`. Without the lock the `UPDATE` would still be single use: the code sets no isolation level, so the transaction runs at PostgreSQL's default, READ COMMITTED, where the `UPDATE` re-reads the row after a concurrent send on the same stamp commits, and then matches nothing. Constraints back this up: `stamp_book_stamps` has primary key `(bundle_id, stamp_index)`, `stamp_index` from 0 to 9, `sender_user_id <> recipient_user_id`, and a unique `message_id`; `stamp_messages` has a unique index on `(bundle_id, stamp_index)` and its `id` is the primary key. A message ID already held by a stored message or by a used stamp breaks one of these constraints (PostgreSQL error 23505 on `stamp_book_stamps_message_id_key` or `stamp_messages_pkey`), so the transaction rolls back, the stamp stays unused, and the relay refuses with `duplicate_message_id`. Any other database error still answers HTTP 500. One message uses one whole stamp even when it is shorter than 26 letters. The other stamps of the book stay usable. `stamp_bundles.consumed_message_id` is no longer written.

When the recipient acknowledges a message, the relay deletes the message row. The stamp row stays used and keeps naming the message, so single use does not depend on the message row, and a repeated acknowledgement still succeeds: it matches `stamp_book_stamps.message_id`, or, for a bundle consumed before stamp books, `stamp_bundles.consumed_message_id`, for the same recipient. An acknowledgement that matches nothing gets HTTP 404.

Retention of relay rows (including the sweep that deletes old messages, registrations, and finished books) and the rate limits on every public endpoint (HTTP 429 with `Retry-After`) are described in the [threat model](threat-model.md), not here.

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
- **No retries per part.** Any mismatch fails the whole book (6.10), so the attacker cannot rerun one part's comparison while keeping the others. A new attempt is a new book, with new borrowed phones and new comparisons, and every failed attempt shows both people a stop screen.

To learn a whole stamp by swapping keys, the attacker must win on every part: about 10^-6 per part, so about 10^-12 for the default 2 parts, and 10^(-6n) for n parts. This figure assumes the borrowed phones of every part are honest. A dishonest borrowed phone already knows its part, so the attacker would need to swap only the remaining parts. Each part has one key exchange for the whole book (section 7), so the figure is per book, not per stamp: winning every part gives every stamp of the book, and losing any part protects every stamp of the book.

Swapping keys is not the only thing a relay can try with a book. It can also change which side a borrowed phone is on, or give phones different stamp counts. Section 7.1 shows that, when people follow the Send rule, the first turns into denial of service and the second costs availability only.

### 11.2 What it relies on

- **The voice call does not go through either main phone,** or any other device the attacker controls, so the attacker cannot change the digits each person hears.
- **People actually compare every part:** each reads their own code aloud and types the code they hear. Nothing else authenticates the pairing.
- **Honest borrowed phones.** A part is protected only if both of its borrowed phones are honest. Confidentiality of a message needs at least one part whose two borrowed phones are both honest and whose exchange was not swapped.
- **The borrowed phones run the attested helper page.** The latching, reveal order, and check live in that page; a swapped page could skip them or leak numbers. The attestation and hourly public check make a swap visible after the fact only (`apps/stamp-helper/README.md`).
- **The stop is obeyed.** An honest relay fails the whole bundle on abort. A malicious relay can ignore the abort, so the property then rests on people following the stop screen, which names the book's label and tells both people to cross out everything written under it.
- **People follow the Send rule (7.1).** Each person sends only with a stamp that has a line from every part, each saying Send, and crosses a stamp out on every part after one message. Honest main phones also offer each stamp only to its one sender and refuse a stamp they already used (9.3), and an honest relay accepts one message per stamp, in the right direction (10.4). With a hostile relay and hostile main phones, this rule is what keeps a stamp from carrying two messages, which would reveal the difference of the two plaintexts.
- **Failed setups are not retried blindly.** Each new setup gives an attacker a fresh guess at every part. Codes that differ repeatedly are a sign of an attack; the app's About page tells people to stop making stamps when that happens.
- **Standard assumptions:** SHA-256 is collision resistant and behaves like a random function on these inputs (commitment binding and hiding, code uniformity); X-Wing in HPKE gives secret exports; the browser's random number generator is sound; the paper stays private.

## 12. Test vectors

All values below were checked against the built package (`npm run build -w @sibyl/protocol`, imported from `packages/protocol/dist`). The commitment, check code, and stamp values were also recomputed from the formulas in this document using `@noble/hashes` directly, and matched. Vectors marked **(test)** are asserted by the repository tests. Vectors marked **(computed)** come from the built package and are not asserted by any test. Stamp books did not change the share context, the stamp derivation, the commitment, or the check code, so vectors 12.1 to 12.4 are the same as before; they were rechecked against the built package after the change. Only the signed message (12.7) changed, and 12.8 gained stamp names and the direction rule.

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

### 12.7 Signed message (test)

`UNSIGNED_MESSAGE` in `packages/protocol/test/stampProtocolV3.test.ts` has `stampIndex` 0, Alice as sender and Bob as recipient, which stamp index 0 requires. The test "matches the fixed signing bytes and signature vector" asserts the public key, the signed bytes, and the signature below. Ed25519 is deterministic, so the signature is fixed:

```
private key (seed) = 32 bytes, byte i equals i
public key         = 03a107bff3ce10be1d70dd18e74bc09967e4d6309ba50d5f1ddc8664125531b8
signed bytes (UTF-8, 327 bytes):
["sibyl/stamp-ciphertext-message/v4",["version",3],["messageId","message_test_001"],["conversationId","conversation_alice_bob"],["bundleId","bundle_test_001"],["stampIndex",0],["senderUserId","alice"],["recipientUserId","bob"],["ciphertext","PLMXO"],["createdAtMs",1750000000000],["senderSigningKeyId","alice_signing_key_001"]]
signature (hex)    = fe2abe15a5337e7f109dcfb4acef00239f02363dba024198fe5b4bb664be7ab90a0a9d17172df4f2242ae461833ebe7c0a502e5b9384892291baec8367b6be0a
signature (base64) = /iq+FaUzfn8Qnc+0rO8AI58CNj26AkGY/ltLtmS+erkKCp0XFy308iQq5GGDPr58ClAuW5OEiSKRuuyDZ7a+Cg==
```

Changing `ciphertext` to `PLMXP`, `recipientUserId` to `mallory`, or `stampIndex` to 1, 2, or 9 makes verification fail **(test)**. A `stampIndex` of 10, -1, or 0.5, or a missing one, fails the schema **(test)**.

### 12.8 Public stamp label, stamp names, and direction

```
formatPublicStampLabel("bundle_test_001") = STAMP MZT9VE                       (computed)
formatStampName("bundle_test_001", 0)     = STAMP MZT9VE #1                    (test)
formatStampName("bundle_test_001", 9)     = STAMP MZT9VE #10                   (test)
formatStampName("bundle_test_001", 10)    throws "Stamp index is out of range" (test)
```

Direction for a book with `initiatorUserId` `alice` and `recipientUserId` `bob`, computed from the built package:

| Stamp index | Name | `stampSenderRole` | `stampUseFor("initiator", i)` | `stampUseFor("recipient", i)` | `stampDirection`: sender to recipient |
| --- | --- | --- | --- | --- | --- |
| 0 | `STAMP MZT9VE #1` | `initiator` | `send` | `read` | `alice` to `bob` |
| 1 | `STAMP MZT9VE #2` | `recipient` | `read` | `send` | `bob` to `alice` |
| 2 | `STAMP MZT9VE #3` | `initiator` | `send` | `read` | `alice` to `bob` |
| 3 | `STAMP MZT9VE #4` | `recipient` | `read` | `send` | `bob` to `alice` |

The tests assert `stampSenderRole` for indexes 0, 1, 2, 3, and 9 (9 gives `recipient`), `stampUseFor` for indexes 0 to 2, and `stampDirection` for indexes 0 and 1; the other cells are **(computed)**. `stampSenderRole` throws "Stamp index is out of range" for -1, 10, 1.5, and NaN **(test)**.

Paper headings **(test)**, from `apps/stamp-helper/test/stampLines.test.ts` rather than the protocol package: on the initiator's borrowed phone for part 2 (`shareIndex` 1) of a book of 3 stamps, the headings are `STAMP MZT9VE #1 · Part 2 · Send`, `STAMP MZT9VE #2 · Part 2 · Read`, and `STAMP MZT9VE #3 · Part 2 · Send`. The recipient's phone shows "You read with this", "You send with this", "You read with this" for the same three stamps.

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
- The signed message uses `sibyl/stamp-ciphertext-message/v4` (it was `v3` before stamp books) and `version` 3, and signs `stampIndex` after `bundleId`.
- The relay offers, advances, and accepts only protocol version 3 bundles. Version 2 rows are kept but unused.
- The relay deletes a part's key material when the part is confirmed or the book is stopped, deletes a message when it is acknowledged, and marks setups whose window passed as `expired`.
- Main phones pin the friend's signing keys on first use, check every incoming message before showing letters, and keep their own signing key non-extractable.
- The borrowed-phone page moved to its own address with a strict Content-Security-Policy and attested builds.
- Stamp books, added within v3 without changing the wire `version`: one setup makes `stamp_count` stamps (1 to 10, default 3), stored on the bundle, pinned by each main phone, and given to each borrowed phone in its status, which fixes it at first sight. Each borrowed phone shows one line per stamp, labelled Send or Read from its latched role. Either person can start a setup, and either person can send: stamp index `i` is for the initiator's messages when `i` is even and the recipient's when `i` is odd (7.1). The relay keeps one `stamp_book_stamps` row per stamp, accepts one message per stamp in its direction, and refuses the wrong direction, a used stamp, or an index outside the book with HTTP 409. The 30-minute window now covers setup only: a ready book lasts until every stamp is used, then becomes `consumed`. `GET /v2/stamp-books` is new, and `GET /v2/stamp-bundles/active` no longer returns ready books. The share context, derivation, check code, and their vectors did not change.
- Unchanged: paper math, the rejection limit 234, message padding, the link-code flow, the public stamp label (still hashed with a `v2` string), and atomic one-use consumption, which now applies per stamp instead of per bundle.

## 14. Open items

- **No paper tamper check.** The shift cipher is malleable. Signatures stop the relay alone from changing letters, but a hacked sending or receiving main phone can change letters, and so change the decoded letters predictably, without detection. A paper-side check would cost about 26 extra wheel steps per message, so it is not done.
- **Independent review.** Neither the protocol nor the implementation has been reviewed by an outside cryptographer.
- **X-Wing is a draft.** The KEM, its identifier, and its encodings may change in later drafts. The code depends on the draft that `@hpke/hybridkem-x-wing` 0.7.1 implements.
- **Borrowed-phone honesty cannot be checked by the person.** Nothing lets a person verify that a borrowed phone is not compromised or does not keep what it showed.
- **Direction rests on people reading labels.** Against a relay that moves a borrowed phone to the other side for one part, and hostile main phones, only the Send rule of 7.1 stops both people from using the same stamp. The rule turns that attack into denial of service, but only if people check every part before they send. Nothing on the borrowed phone or in the protocol detects the move itself.
- **The stamp count is not authenticated across phones.** It is not in the share context or the check code, and no step compares the counts that different phones were given. A mismatch costs availability, and a stamp missing from one of the sender's parts must not be used (7.1); nothing but the Send rule makes a person notice that.
- **A ready book never expires.** Its stamp rows (sender, recipient, used or not, and the message ID of each used stamp) stay on the relay until the last stamp is used and then for 30 more days. Paper stamps likewise stay valid until used.
- **No fixed HPKE vector** in the repository tests (12.9).
