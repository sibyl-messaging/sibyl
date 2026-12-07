# Sibyl

Sibyl is an experimental messaging system where readable messages stay on paper. Phones and the relay carry only scrambled letters and public coordination data.

> **Security status:** research prototype, Protocol v3. Sibyl has not received an independent security audit. Do not use it for real secrets or personal safety.

Try the current web prototype at [sibyl-stamps.vercel.app](https://sibyl-stamps.vercel.app).

## Why it exists

Normal encrypted messaging protects a message while it travels, but the readable text still appears on the sender's and recipient's phones. Malware that can watch a keyboard or screen can bypass the transport encryption entirely.

Sibyl explores a different boundary: people write and read the real message on paper. They use a printable paper wheel and one-use paper stamps to convert between readable text and A to Z ciphertext. The main phones never need the plaintext or stamp values.

## How Protocol v3 works

1. Alice and Bob start a one-to-one conversation online.
2. Each person borrows at least two separate nearby phones and opens the printed address on each: [sibyl-helper.vercel.app](https://sibyl-helper.vercel.app).
3. Each of Alice's borrowed phones is paired remotely with one of Bob's. The pair runs an X-Wing key exchange (X25519 plus ML-KEM-768) through the relay.
4. Before any numbers appear, both borrowed phones of a pair show a six-digit check code. Alice and Bob read their codes to each other on a call from a phone that is not either main phone. A swapped borrowed phone makes the codes differ, and any mismatch stops the whole stamp book.
5. After a match, both borrowed phones show the same lines of 26 random numbers, one line per stamp (3 by default, up to 10). Each line is named, like `STAMP K7M2QX #1`, and marked "Send" or "Read": odd-numbered stamps carry messages from the person who started the setup, even-numbered ones carry replies. Each person copies every line to paper. The relay deletes that part's key exchange once both phones confirm.
6. Alice writes a message of up to 24 letters plus `XX` on paper and encodes it with every part of her next "Send" stamp on the wheel. She types only the result into her main phone, which pads it to 26 letters and signs it with the stamp number.
7. Bob's main phone checks the signature against Alice's pinned key, and that the stamp is one Alice sends with, then shows the letters. Bob copies them and decodes them on paper. Bob can send with his own stamps at the same time.
8. Both people cross out that stamp number. It must never be reused. The stamp book lasts until every stamp is used, and either person can make more stamps at any time.

The protocol uses HPKE with X-Wing, a commit-then-reveal check code, HKDF-SHA256, rejection sampling for uniform values from 0 to 25, and Ed25519 signatures for ciphertext messages. See [the Protocol v3 specification](docs/protocol-v3.md) and [threat model](docs/threat-model.md).

## What is current

| Path | Status | Purpose |
| --- | --- | --- |
| `apps/helper-web` | Current prototype | Main-phone browser flow, onboarding, and printable wheels |
| `apps/stamp-helper` | Current prototype | Borrowed-phone page, served alone at [sibyl-helper.vercel.app](https://sibyl-helper.vercel.app) with a strict CSP and attested builds |
| `packages/protocol/src/stamp` | Current protocol | Paper-share derivation, lifecycle rules, signatures, and wheel math |
| `services/relay` | Current, with legacy routes | Authentication, pairing coordination, bundle state, and ciphertext delivery |
| `scripts/generate_paper_cipher_wheel.py` | Current asset source | Generates the printable wheel, with the borrowed-phone address and the rules from `apps/helper-web/src/paper-rules.json`; CI checks the PDFs are byte-identical |
| `apps/mobile` | Legacy experiment | Earlier token/grid and ghost-rendering approach; not Protocol v3 |
| `apps/punchcard-web` | Legacy experiment | Earlier punch-card browser demo; not Protocol v3 |

Legacy code remains for research history and is not part of the current security claim. See [Legacy experiments](docs/legacy.md).

## Run locally

Requirements: Node.js 22.12 or newer, npm, Docker, and Docker Compose.

```sh
npm install
docker compose up -d
cp services/relay/.env.example services/relay/.env
npm run --workspace @sibyl/relay dev
```

In a second terminal:

```sh
npm run --workspace @sibyl/helper-web dev
npm run --workspace @sibyl/stamp-helper dev
```

Open `http://localhost:4173` for main phones and `http://localhost:4176` for borrowed phones. Both apps proxy relay requests to the local relay on port 8080.

## Verify

```sh
npm run test
npm run typecheck
```

Protocol v3 test vectors live in `packages/protocol/test/stampProtocolV3.test.ts` and `packages/protocol/test/helperPairing.test.ts`, and are repeated in [the specification](docs/protocol-v3.md). Relay state and one-use behavior are covered in `services/relay/test/stampService.test.ts`.

`scripts/e2e-stamps.mjs` runs the whole stamp flow against a running relay, honestly and with `--mitm` (a relay that swaps borrowed-phone keys, which must end with different codes and a failed stamp). CI runs both.

To rebuild the wheel PDFs, install the pinned reportlab from `scripts/requirements-printouts.txt` and run `python3 scripts/generate_paper_cipher_wheel.py --helper-url https://sibyl-helper.vercel.app`.

Concurrent helper steps are tested against a real database in `services/relay/test/stampRepository.postgres.test.ts`. Those tests run only when `TEST_DATABASE_URL` points to a PostgreSQL database (for example the Docker Compose one); each run uses and then drops its own schema. CI always runs them.

## Security and contributions

- Read [SECURITY.md](SECURITY.md) before reporting a vulnerability.
- Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing protocol changes.
- Never submit real messages, stamp values, credentials, or private keys in an issue or test fixture.

## License

Code and documentation are licensed under the [GNU Affero General Public License v3.0](LICENSE). The Sibyl name and visual identity are not granted for use by that license; see [TRADEMARKS.md](TRADEMARKS.md).
