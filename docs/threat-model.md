# Sibyl Protocol v2 threat model

Status: working threat model for an experimental, unaudited prototype. This document describes intended properties and known gaps; it is not a security certification.

## Security goal

Protect the readable content of one short message when an attacker can observe or compromise a main messaging phone, provided the attacker does not also obtain every paper share needed for that message and does not defeat the helper-pair setup.

The design specifically addresses the endpoint problem: ordinary encrypted messaging eventually shows plaintext on a phone. Sibyl keeps plaintext and paper stamp values off the main-phone and relay interfaces.

## Protected assets

- The readable message written by Alice and recovered by Bob.
- Each 26-value paper share created by a borrowed-phone pair.
- The complete paper stamp bundle formed by all shares.
- Main-device authentication and signing keys.
- Temporary helper secrets while a share is being derived.

## What the main phones and relay may see

- Account, conversation, device, bundle, pair, and timing metadata.
- The number of helpers selected.
- Ephemeral helper public keys and an HPKE encapsulation.
- Public stamp labels and bundle lifecycle state.
- Signed A-Z ciphertext. The web client pads every message to 26 letters, so the relay sees a fixed length; the sending phone still sees how many letters were typed.
- Delivery and acknowledgement state.

They are not intended to receive readable message text, derived stamp values, HPKE exporter secrets, or helper private keys.

## Security assumptions

Confidentiality currently depends on all of the following:

1. Alice and Bob never type, photograph, or display the readable message or paper stamp values on a networked device.
2. The paper remains private from cameras, bystanders, coercion, and physical theft.
3. Each complete stamp bundle is used for exactly one message and then destroyed or crossed out.
4. At least one required paper share remains unknown to the attacker.
5. Borrowed phones do not all collude with the attacker and do not retain recoverable helper secrets after setup.
6. The helper pairing is not successfully intercepted through relay or main-phone key substitution.
7. The implemented cryptographic libraries, browser runtime, randomness source, and canonical encodings behave as expected.

The user-selected helper count changes how many independent shares an attacker must collect. It does not repair a broken pairing protocol, compromised paper, or stamp reuse.

## Attacker cases

### Compromised main phone

The intended benefit is that spyware reading the main phone's screen, keyboard, storage, or network traffic sees ciphertext and public metadata, not plaintext. That covers passive observation only. A compromised main phone can still block messages, lie about setup state, select or reorder participants, and interfere with helper attachment.

Active control of one main phone is enough to break confidentiality today. During setup, the main phone decides which helper registration is attached to which bundle slot. A malicious main phone can attach the user's real helper to a bundle whose other side is an attacker helper, and attach an attacker helper opposite the friend's real helper. Both people then copy numbers the attacker also knows, and the attacker can decode and re-encode each message in transit without either person noticing. Preventing this needs a helper-to-helper check that passes through neither main phone nor the relay, such as a committed short authentication string compared over an independent channel.

A compromised main phone is also usually within reach during setup and paper work, and can turn on its camera or microphone. The web client asks people to put the main phone out of sight before stamp numbers appear and while writing or decoding a message, but that protection depends on people following the instruction.

### Curious or compromised relay

The relay should not receive stamp values or plaintext. It can observe metadata, delay or block setup, refuse delivery, replay public state, and attempt key substitution. Main phones pin each friend's signing keys the first time they see them and refuse any message whose signature, sender, recipient, or stamp does not match. This is trust on first use: a relay that swaps keys before that first contact is not detected, and a later change stops the test with a warning instead of being trusted. Base-mode HPKE alone does not authenticate the helper-to-helper transcript against a malicious relay. Mutual transcript authentication or an independently verified key-transparency mechanism remains a production blocker.

### Compromised borrowed phone

One helper handles one share, not the complete bundle. Compromising one of several independent helpers should reveal only that share. Compromising every required helper on one side, recording their screens, or recovering their transient secrets defeats the trust split.

### Swapped borrowed-phone page

Whoever controls the server that hosts the borrowed-phone page could send a page that leaks stamp numbers. The page lives at its own address (`apps/stamp-helper`), apart from the main-phone app, with a strict Content-Security-Policy that lets it talk only to the relay. Every release is built twice, checked to be identical, and published with a signed build-provenance attestation. An hourly public workflow downloads the live page and fails if any file it serves lacks an attestation from this repository. This makes a swap visible after the fact. It does not stop one, and a server that shows the real page to the monitor and a different page to one chosen person is not caught.

### Paper compromise

Anyone who sees every paper share for a bundle and its ciphertext can recover the message. Sibyl does not protect against cameras, physical search, coercion, handwriting leakage, or failure to destroy used stamps.

### Reused stamp

Reusing a share or bundle exposes relationships between ciphertexts and can reveal plaintext structure. A bundle is consumed for one message even when fewer than 26 positions are used.

## Properties not provided

Sibyl does not currently promise:

- anonymity or concealment of who communicated;
- concealment of message timing (length is hidden only by the web client's padding);
- message integrity against a hacked phone: the A-Z shift cipher is malleable and a hacked sending phone signs whatever it is given. The web client checks every received message against the friend's signing key it saw first, so the relay alone cannot change letters in transit;
- availability when the relay blocks traffic;
- deniability against signed-message records;
- protection from physical observation or coercion;
- protection after every helper or every paper share is compromised;
- production-grade authentication against a malicious relay;
- audited cryptographic correctness;
- support for arbitrary text beyond the versioned A–Z encoding.

## Required work before a production security claim

- Mutually authenticated helper transcripts or an equivalent independent verification path.
- Key transparency or another defense against relay key substitution.
- Recovery rules for main-device signing keys. The web client keeps its signing key as a non-extractable browser key in IndexedDB, so a copied storage file or a script injected into the page cannot carry the key away. It does not stop a fully hacked phone, which can still ask the browser to sign while the page is open.
- Rate limits and abuse controls for public registration and claim endpoints.
- Verification that helper secrets and displayed values are erased as intended across supported browsers.
- A documented deployment and logging policy.
- Independent protocol and implementation review.
