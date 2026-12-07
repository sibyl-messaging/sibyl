# Sibyl paper-stamp web prototype

This is the Protocol v3 main-phone browser application. It contains the main-phone test flow, onboarding, security explanation, and printable paper wheels. The borrowed-phone page moved to its own app and address, [`apps/stamp-helper`](../stamp-helper/README.md); `?mode=helper` links redirect there.

> **Experimental and unaudited:** do not use this prototype for real secrets or personal safety.

On the borrowed-phone page, a phone creates an ephemeral X-Wing key (X25519 plus ML-KEM-768) locally, shows a public-only QR to the main phone, and derives one 26-number line per stamp of the stamp book with its remote partner. Both borrowed phones commit to a random value before the exchange and show a six-digit check code that the two people compare by voice. The numbers appear only after the codes match.

The main phone:

- keeps its signing key as a non-extractable WebCrypto Ed25519 key in IndexedDB (`src/deviceKeys.ts`). Keys saved in localStorage by older versions move there on the next sign-in, and the old copy is deleted. Browsers without WebCrypto Ed25519 are refused.
- pins the friend's signing keys on first contact and refuses any message whose signature, sender, recipient, or stamp does not match (`src/friendKeys.ts`). The letters of a refused message are never shown.
- pins each stamp book the first time it sees the setup: the two people and the number of stamps (`src/stampBook.ts`). It picks stamps to send with, and checks stamps it receives on, from that copy and the shared direction rule (`stampSenderRole` in `@sibyl/protocol`), never from the relay. It also remembers the stamps it used, so it never offers or accepts one twice, whatever the relay says.
- retries waits that lose the connection, with backoff and a reconnect banner (`src/repeat.ts`).

This stops a copied storage file or a relay that turns malicious later. It adds little against a fully hacked main phone, which can still ask the browser to sign while the page is open.

For local development, run the relay on port 8080, then:

```sh
npm run --workspace @sibyl/helper-web dev
```

The Vite server proxies `/v1`, `/v2`, and `/health` to the local relay. In production, set `VITE_RELAY_URL` on this app and set the same app origin in the relay's `HELPER_WEB_ORIGIN`. Multiple allowed origins may be comma-separated.

Read the repository [security policy](../../SECURITY.md), [Protocol v3 specification](../../docs/protocol-v3.md), and [threat model](../../docs/threat-model.md) before changing the security flow.
