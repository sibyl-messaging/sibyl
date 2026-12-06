# Sibyl threat model (Protocol v3)

Status: working threat model for an experimental prototype that has not been independently reviewed. It describes intended properties and known gaps; it is not a security certification. The protocol itself is specified in [protocol-v3.md](protocol-v3.md).

## Security goal

Protect the readable content of one short message even when an attacker fully controls both main phones and the relay, as long as:

- for at least one part, both of its borrowed phones were honest;
- the people compared every part's check code on a call that did not go through a main phone;
- the paper stayed private.

The design addresses the endpoint problem: ordinary encrypted messaging eventually shows the readable message on a phone. Sibyl keeps the readable message and the stamp numbers off the main phones and the relay.

## Protected assets

- The readable message written by Alice and recovered by Bob.
- Each 26-number part created by a pair of borrowed phones.
- The complete paper stamp formed by all parts.
- Main-phone signing keys.
- Temporary borrowed-phone secrets while a part is being made.

## What the main phones and relay may see

- Account, conversation, device, stamp, part and timing metadata.
- The number of parts.
- Each borrowed phone's X-Wing public key, its check commitment, and later its check nonce, plus the encapsulation for each part. The relay deletes all of these as soon as both borrowed phones of a part confirm, and for every part when a stamp is stopped.
- Public stamp labels and stamp state.
- Signed A to Z ciphertext. The web client pads every message to 26 letters, so the relay sees a fixed length; the sending phone still sees how many letters were typed.
- Delivery and acknowledgement state.

They should never receive the readable message, stamp numbers, HPKE exporter secrets, check codes, or borrowed-phone private keys.

## Security assumptions

Confidentiality depends on all of the following:

1. Alice and Bob never type, photograph, say aloud near a phone, or display the readable message or stamp numbers on a networked device.
2. The paper stays private from cameras, bystanders, coercion and theft, and used stamps are crossed out.
3. Each complete stamp is used for exactly one message.
4. For at least one part, both of its borrowed phones are honest: each runs the published page, keeps no copy of its secrets, and was not watched while numbers were on screen. Both phones of a pair know that part's numbers, so one dishonest phone gives the part away.
5. **The people compare every part's check code**, by voice, before copying numbers, and stop on any mismatch.
6. **The call used to compare codes does not go through either main phone.** A hacked main phone that carries the call could replay or alter what each person hears.
7. **The host of the borrowed-phone page serves the attested page to everyone.** A public monitor checks this hourly, but cannot see a page served only to one chosen person.
8. People open the borrowed-phone page only at the printed address, by typing it.
9. X-Wing, HPKE, SHA-256, HKDF and Ed25519 behave as specified, the libraries implement them correctly, and the browser's random numbers are sound. X-Wing is still an IETF Internet-Draft, not a final standard.

More parts mean more borrowed phones an attacker must control: one in every pair. They do not repair skipped check codes, compromised paper, or stamp reuse.

## Attacker cases

### Main phone, watched

Spyware that reads a main phone's screen, keyboard, storage or network traffic sees only ciphertext and public metadata. A hacked main phone can also use its camera and microphone, so the app tells people to put it out of sight before stamp numbers appear and while writing or decoding. That protection depends on people doing it.

### Main phone or relay, swapping borrowed phones

During setup, a hacked main phone or a dishonest relay decides which borrowed phone is paired with which. It could pair your borrowed phone with an attacker's phone, and your friend's with another attacker phone. Without a check, both people would copy numbers the attacker also knows.

Protocol v3 catches this with a check code:

- Each borrowed phone commits to a random nonce before it sees its peer's.
- It locks the first setup details it sees, and stops on any later change.
- It reveals its nonce only after it holds its peer's commitment and the key exchange is fixed.
- The six-digit check code is derived from both keys, both nonces, the encapsulation and a separate HPKE export.

An attacker in the middle runs two separate key exchanges, so the two people's codes match only if the attacker guessed right before seeing either nonce. That is one try in 10^6 per part, so swapping both parts of a two-part stamp succeeds about once in 10^12 tries. (If one part already leaks through a dishonest borrowed phone, the attacker needs to swap only the other parts.) Any mismatch stops the whole stamp, not just the part, so a failed guess does not buy a retry within that stamp.

The stop relies on people as well as software. A dishonest relay can ignore the stop and keep other parts going, so people must stop when any code differs. And every new setup gives an attacker a fresh guess, so codes that differ again and again are a sign of an attack, not bad luck: stop making stamps, and talk to your friend in person or by landline.

The check code only works under assumptions 5 and 6 above. If people skip it, or compare it over a call that a hacked main phone carries, a swap is not caught.

### Relay, curious or dishonest

The relay can see metadata, delay or block setup and delivery, and refuse service. It cannot read stamp numbers or messages. It cannot change a message's letters undetected: each message is signed by the sender's main phone, and the receiver checks the signature, sender, recipient and stamp against the friend's key it pinned on first contact before showing any letters.

Pinning is trust on first use. A relay that swaps the friend's signing key before that first contact is not caught by this check (the check code still protects the stamp numbers). A later change to the friend's keys, including an added device, stops the test with a warning.

### Recording now, decrypting later

Someone could record the key exchanges today and break them later with a quantum computer. To guard against that, every part uses X-Wing, which combines X25519 with ML-KEM-768, so breaking it needs both broken. The relay also deletes each part's key exchange once the part is confirmed. A relay operator who copied the data before deletion keeps only material protected by X-Wing.

### Borrowed phone, hacked

One borrowed phone handles one part, and each part uses a different pair of borrowed phones. A hacked borrowed phone learns its own part. It cannot be caught by the check code, because it runs the honest protocol and simply leaks. Both phones of a pair know the same numbers, so an attacker needs one hacked borrowed phone in every pair, on either side: with two parts, two hacked borrowed phones.

The borrowed-phone page:
- shows numbers only after the codes match;
- hides them when the page is hidden;
- wipes its secrets and blanks the screen when the page is left;
- shows a restart screen if the browser brings it back from its cache.

This erasing has been tested in desktop browsers. Real iPhone and Android phones still need the manual checklist in [real-phone-checklist.md](real-phone-checklist.md).

### Borrowed-phone page, swapped

Whoever controls the server that hosts the borrowed-phone page could send a page that leaks stamp numbers.

What makes a swap harder or visible:
- The page lives at its own address (`apps/stamp-helper`), apart from the main-phone app. A strict Content-Security-Policy lets it run only its own script and talk only to the relay.
- Every release is built twice, checked to be identical, and published with a signed build-provenance attestation.
- An hourly public workflow downloads the live page and fails if any file it serves lacks an attestation from this repository.

This makes a swap visible after the fact. It does not stop one, and a server that shows the real page to the monitor and a different page to one chosen person is not caught. Anyone can run the same check: `node scripts/check-helper-deploy.mjs https://sibyl-helper.vercel.app/ --attest`. That needs a current GitHub CLI; versions from 2025 fail with "public good verifier is not available".

### Look-alike address

A message or link could send someone to a look-alike page. The rules printed on the wheel, and shown on the Getting Started page, say to type the printed address on every borrowed phone and never follow a link, message or QR code to it.

### Paper

Anyone who sees every part of a stamp and its ciphertext can read the message. Sibyl does not protect against cameras, physical search, coercion, handwriting impressions, or used stamps that were not destroyed.

### Reused stamp

Two messages on one stamp leak the difference between them, which can reveal both. The relay accepts one message per stamp atomically, and people cross a stamp out after one use.

### Abuse and floods

Every public endpoint is rate limited (see below), so one address cannot create unlimited accounts or borrowed-phone registrations, or poll without limit. Linking borrowed phones is also limited per account.

## Retention, logging and rate limits

### What the relay deletes, and when

| Data | Deleted |
| --- | --- |
| A part's encapsulation, both public keys, commitments and nonces | As soon as both borrowed phones confirm the part, in the same transaction |
| All parts' key material for a stamp | When the stamp is stopped |
| A delivered message | When the receiver acknowledges it |
| An unacknowledged message | 7 days after it was accepted |
| Borrowed-phone registrations and link requests | 1 hour after they expire |
| A finished stamp (used, failed or expired) and everything under it | 30 days after it finished |
| Expired sign-in challenges and refresh tokens | When they expire |
| Rate-limit counters | After their window |

A sweep enforces the time limits. It runs after requests, at most once every 10 minutes across all relay instances, and from a daily Vercel cron at `GET /internal/maintenance`, which needs the `CRON_SECRET` bearer token. The sweep also marks stamps whose setup window passed before they were ready as expired.

A ready stamp whose window passed before use is not swept. Its key material is already gone; only its metadata remains.

### What the relay logs

Each request line holds only the method, the path without its query string, a request id and the status code. It logs no client address, port or hostname, and a test checks this.

The hosting platform (Vercel) and the database host (Neon) keep their own logs outside Sibyl's control, and they may record client addresses.

### Rate limits

Counters are kept in Postgres so every relay instance shares them. Each counter is stored under an HMAC of the address, borrowed-phone token or account, never the raw value. The HMAC key is derived from the relay's secret.

| Route | Counted per | Limit |
| --- | --- | --- |
| Create account | address | 60 per 10 minutes |
| Sign-in challenge, sign-in answer | address | 60 per minute each |
| Register a borrowed phone | address | 120 per 10 minutes |
| Borrowed-phone status, approve, encapsulation, reveal, confirm, stop | borrowed-phone token | 300 per minute |
| The same borrowed-phone calls | address | 3000 per minute |
| Link a borrowed phone | account | 120 per 10 minutes |

Over a limit, the relay answers 429 with `Retry-After`, and both pages wait that long before trying again. The address is read from `X-Forwarded-For` only behind a trusted proxy, which is the default on Vercel only. If the counters cannot be reached, requests go through rather than fail.

## Properties not provided

Sibyl does not promise:

- anonymity, or concealment of who talks to whom and when;
- message integrity against a hacked sending phone. The A to Z shift cipher is malleable, and a hacked sending phone signs whatever it is given. There is no paper check for this: one would cost about 26 extra wheel steps per message;
- availability when the relay blocks traffic;
- deniability against signed-message records;
- protection from physical observation or coercion;
- protection once every borrowed phone or every paper part on one side is compromised;
- protection when people skip the check codes or compare them through a main phone;
- support for text beyond the 26 capital letters.

## Open items

- Independent review of the protocol and implementation.
- X-Wing is an Internet-Draft. A change before it is final would need a new protocol version.
- Main-phone signing keys use trust on first use, with no key transparency.
- The web client keeps its signing key as a non-extractable browser key in IndexedDB. A copied storage file or an injected script cannot carry the key away. A fully hacked phone can still ask the browser to sign while the page is open, and there is no recovery if the key is lost.
- Erasing on real iPhone and Android browsers needs the manual checklist.
- A swapped borrowed-phone page served to only one person is not caught by the public monitor.
- Preview deployments of the relay use the same database as production, so code on any pushed branch runs against live data. Previews should get their own database.
