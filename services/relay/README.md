# Sibyl relay

The relay coordinates accounts, conversations, temporary helper pairing, paper-stamp bundle state, signed ciphertext delivery, and acknowledgements.

> **Experimental and unaudited:** this service is not ready for production security claims.

## Protocol v3 data boundary

The relay stores or forwards public coordination metadata, ephemeral helper public keys (X-Wing), HPKE encapsulations, each helper's check commitment and the check nonce it reveals after its key exchange is fixed, hashes of temporary capabilities and link codes, signed A-Z ciphertext, and delivery state. Bundles and messages from protocol v2 stay in the database but are never offered or advanced again.

Protocol v3 does not define any relay field for readable message text, derived paper values, exporter secrets, or helper private keys. Strict schemas reject undeclared message fields such as `plaintext`.

Older encrypted-envelope and queue routes remain for the legacy mobile experiment. See [`docs/legacy.md`](../../docs/legacy.md).

## Stamp books

One setup makes a stamp book: `stampCount` stamps (1 to 10, default 3), one message each. Every borrowed phone of the setup gets the count in its status and shows one line of 26 numbers per stamp. Stamp index `i` (shown as `#i+1`) is for a message from the setup's initiator to its recipient when `i` is even, and back when `i` is odd: `stampSenderRole` in `@sibyl/protocol` is the only place that rule lives.

- The setup window stays 30 minutes. A `ready` book lasts until every stamp in it is used; sending does not need the window.
- When a book becomes ready, the relay makes one `stamp_book_stamps` row per stamp with its sender and recipient. `POST /v2/stamp-messages` names a `stampIndex` (it is signed). The relay uses exactly one row with a conditional `UPDATE` in the transaction that stores the message, so a stamp carries one message even when it is sent twice at once. A stamp for the other direction, a used stamp, or a number outside the book gets 409.
- The book becomes `consumed` when its last stamp is used.
- `GET /v2/stamp-books?conversationId=` lists the caller's ready books in one of their conversations, oldest first, with each stamp's sender, recipient and whether it was used. `GET /v2/stamp-bundles/active` returns only a setup still being made.
- A `ready` bundle made before stamp books counts as a book of one stamp: index 0, initiator to recipient.

## Retention: what the relay forgets, and when

| When | What is deleted |
| --- | --- |
| Both helpers of a part confirm | That part's HPKE encapsulation, both helpers' public keys, check commitments and check nonces. Same transaction as the confirmation. |
| A helper stops the stamp (`abort`, stamp becomes `failed`) | The same key material for every part of that stamp. |
| The recipient acknowledges a message | The message row. Its stamp stays used in `stamp_book_stamps`, so it can never carry another message. A repeated acknowledgement still returns `{ "ok": true }`. |
| A stamp's 30-minute setup window passes while it is `proposed` or `pairing` | The stamp is marked `expired`. Its key material is deleted an hour later, once no helper of it can still be polling. |
| 7 days after it was accepted | A message nobody acknowledged. |
| 1 hour after it expired | A helper registration (with any key, commitment and nonce still on it) and a helper link request. |
| 30 days after it finished | A finished stamp book (`consumed`: every stamp used; or `failed` or `expired` during setup) with its parts, sides, stamps, link requests and messages. |
| Expired | Sign-in challenges and refresh tokens. |
| 7 days | Legacy `delivery_audit` rows. |
| The window ends | Rate-limit counters. |

What stays after a part is confirmed: ids, roles, states, and when each helper joined, revealed and confirmed. Helper status keeps returning `role`, `shareContext`, `pairId`, `bundleId` and `shareIndex`; the deleted fields come back as `null`, and only ever together with state `confirmed` (part confirmed) or `failed` (stamp stopped). That is the one case where the helper phone accepts a value it saw before going missing. A repeated `confirm` after the deletion still succeeds, and a late repeat of `reveal` from a confirmed helper returns its status. A `ready` stamp book is never marked `expired` or deleted by these rules, however old: it lasts until its last stamp is used.

### The sweep

`purgeExpired` does all of the time-based steps above. It runs two ways:

- **After normal requests.** After a response is sent, each relay instance asks at most once a minute whether a sweep is due. One row in `relay_maintenance` holds `last_run_at`; only the request whose `UPDATE ... WHERE last_run_at < NOW() - INTERVAL '10 minutes'` returns a row runs the sweep, so instances never sweep together. A failing sweep is logged and never reaches a request. On Vercel the sweep is kept alive past the response with the request context's `waitUntil`.
- **Daily cron.** `GET /internal/maintenance` with `Authorization: Bearer $CRON_SECRET` runs the sweep at once and returns how many rows each step removed. Without `CRON_SECRET` the route answers 404; with a wrong or missing header, 401. Vercel cron sends the header itself when `CRON_SECRET` is set in the project.

## Rate limits

Fixed windows counted in Postgres (`rate_limit_windows`), shared by every instance. A counter's subject is an HMAC-SHA256 of the client address, token or user id, with a key derived from `JWT_SECRET` (label `sibyl/rate-limit/v1`); raw addresses and tokens are never stored. Over a limit the relay answers HTTP 429 with `{ "error": "Too many requests. Try again soon." }` and a `Retry-After` header in whole seconds until the window ends (CORS exposes it to the browser pages). If the counters cannot be reached the request goes ahead.

| Route | Counted per | Limit |
| --- | --- | --- |
| `POST /v1/users/register` | client address | 60 per 10 minutes |
| `POST /v1/auth/challenge` | client address | 60 per minute |
| `POST /v1/auth/verify` | client address | 60 per minute |
| `POST /v2/stamp-helpers/register` | client address | 120 per 10 minutes |
| Helper `status`, `approve`, `encapsulation`, `reveal`, `confirm`, `abort` | registration token | 300 per minute |
| The same helper calls | client address | 3000 per minute |
| `POST /v2/stamp-helpers/attach` | signed-in person | 120 per 10 minutes |

Why these numbers: a borrowed phone polls every 1.5 seconds (40 a minute), a 10-part stamp puts up to 20 borrowed phones on one home network, several homes can share one carrier address, and CI runs the end-to-end flow from 127.0.0.1 with phones polling every 150 ms. Four back-to-back runs of `scripts/e2e-stamps.mjs` (two honest, two `--mitm`) peak at 111 helper calls a minute from one address, 9 calls per token, 16 helper registrations and 8 sign-ins. The numbers live in one block, `RATE_LIMITS` in `src/services/rateLimiter.ts`.

The client address is Fastify's `request.ip`. Set `TRUST_PROXY=true` only behind a proxy that sets `X-Forwarded-For`; it defaults to on when `VERCEL` is set and off otherwise.

## Logs

Request log lines carry the method, the path without its query string (lookups put usernames there), the request id and the response status. They never include the client address, port, `Host` header or machine hostname. Unknown routes answer `{ "error": "Not found" }` without logging the URL.

## Schema

`sql/init.sql` is the whole schema and every guarded migration. A cold start runs it only when its SHA-256 differs from the one stored in `schema_meta`, behind a transaction-scoped advisory lock, so routine cold starts take no table locks.

## Environment

Copy `.env.example` to `.env` and replace every placeholder.

Required:

- `DATABASE_URL`
- `JWT_SECRET` with at least 32 characters

Optional:

- `REDIS_URL` for the legacy ephemeral queue
- `HELPER_WEB_ORIGIN` for explicit browser-origin allowlisting
- `ACCESS_TOKEN_TTL_MIN`, default 15
- `REFRESH_TOKEN_TTL_DAYS`, default 30
- `CRON_SECRET` turns on `GET /internal/maintenance` (see "The sweep")
- `TRUST_PROXY`, `true` or `false`: read the client address from `X-Forwarded-For`. Default: on when `VERCEL` is set, off otherwise

## Run locally

From the repository root:

```sh
docker compose up -d
cp services/relay/.env.example services/relay/.env
npm run --workspace @sibyl/relay dev
```

## Deployment note

`vercel.relay.json` deploys the HTTP API for prototype testing. Full WebSocket behavior requires a long-running host. Do not treat a successful deployment as a security audit.

The Vercel project builds from the repository root `vercel.json` (`vercel.relay.json` is a copy kept identical). Only `main` deploys: `git.deploymentEnabled` turns off builds for every other branch, and `loadEnv` refuses to start when `VERCEL_ENV` is `preview`, because the Neon integration gives previews the production database settings.
