# Sibyl borrowed-phone page

The page a borrowed phone opens to make one part of every stamp in a stamp book. It runs on its own address, [sibyl-helper.vercel.app](https://sibyl-helper.vercel.app), apart from the main-phone app.

> **Experimental and unaudited:** do not use this prototype for real secrets or personal safety.

## What it does

1. Makes an X-Wing key (X25519 plus ML-KEM-768) and a committed check nonce in memory, registers the public parts with the relay, and shows a QR for the main phone to scan.
2. Takes the six-digit link code from the main phone.
3. Exchanges keys with the matching borrowed phone on the other side, then shows a six-digit check code. The two people compare codes by voice from a phone that is not either main phone.
4. Only after the codes match and the person says the main phone is away, shows one line of 26 numbers per stamp of the stamp book, then erases them once they are copied. Each line starts with what to write on paper, such as "STAMP K7M2QX #1 · Part 1 · Send", and says "You send with this" or "You read with this". That word comes only from the side this phone latched, which the check code covers.

## Keeps nothing

- Secrets live only in memory. Nothing goes to localStorage, cookies, or IndexedDB.
- The check code and numbers hide behind a cover whenever the page leaves the screen (app switcher, another tab, screen lock). A tap shows them again.
- Leaving the page wipes the secrets and blanks the screen. A page brought back from the back-forward cache says it was reset.
- The code and numbers cannot be selected, copied, or long-pressed.
- The page suggests a private tab, so the browser keeps no history of it.

## Served strictly

`vercel.json` sets:

- `Content-Security-Policy`: no inline script or style, scripts and styles only from this address, connections only to the relay, no framing, no forms, no base URL changes.
- `Cache-Control: no-store`, `Referrer-Policy: no-referrer`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`, and a `Permissions-Policy` that turns off the camera, microphone, and clipboard.

The build makes one HTML file, one script, and one style sheet, with nothing inline. `scripts/add-integrity.mjs` adds Subresource Integrity hashes for the script and style sheet, and fails the build if inline script or style appears. Release builds use the production relay address set in `src/main.ts`; `VITE_RELAY_URL` overrides it for local tests.

## Public evidence of what is served

- `.github/workflows/helper-release.yml` runs on every change to this page or the protocol on `main`. It builds the page twice, fails unless both builds are byte-identical, and publishes a signed build-provenance attestation for every file.
- `.github/workflows/helper-monitor.yml` runs every hour. It downloads the live page with `scripts/check-helper-deploy.mjs --attest`, checks the security headers and integrity hashes, and runs `gh attestation verify` on each file. A failed run is public evidence that the live page is not one this repository built.

Anyone can run the same check:

```sh
node scripts/check-helper-deploy.mjs https://sibyl-helper.vercel.app/ --attest
```

The `--attest` check needs a current GitHub CLI. Versions from 2025 fail with "public good verifier is not available" because they cannot read sigstore's current trust root.

Limits: this makes a swapped page visible after the fact; it does not prevent one. A server that shows the attested page to the monitor and a different page to one chosen person is not caught. GitHub also pauses scheduled workflows in repositories with no activity for 60 days.

## Develop

Run the relay on port 8080, then:

```sh
npm run --workspace @sibyl/stamp-helper dev
```

Vite serves the page on port 4176 and proxies `/v2` to the relay. Set the relay's `HELPER_WEB_ORIGIN` to include this page's origin.

Before a release, run the real-phone checklist in [docs/real-phone-checklist.md](../../docs/real-phone-checklist.md).
