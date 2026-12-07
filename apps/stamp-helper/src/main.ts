// The borrowed-phone page. It runs on its own address, apart from the
// main-phone app, with a strict Content-Security-Policy, and keeps nothing:
// secrets live only in memory, are wiped when the page is left, and the
// numbers hide whenever the page is not on screen.
import QRCode from "qrcode";
import {
  STAMP_PROTOCOL_VERSION,
  bytesToBase64,
  formatCheckCode,
  formatPublicStampLabel,
  stampHelperQrPayloadSchema,
  type RegisteredStampHelper
} from "@sibyl/protocol";
import {
  HelperCryptoSession,
  HelperPairing,
  type PairingAction,
  type PairingFailure
} from "@sibyl/protocol/helper";

import { HelperRelayClient, HelperRelayError } from "./relayClient.js";
import { retryDelay } from "./retry.js";
import {
  beforeLinked,
  paperHeading,
  stampLines,
  useSentence,
  type StampLine
} from "./stampLines.js";
import "./style.css";

const POLL_INTERVAL_MS = 1_500;
const MAX_RETRY_DELAY_MS = 15_000;
// Release builds talk to the production relay, the only address the page's
// Content-Security-Policy (vercel.json) lets it reach. The dev server proxies
// the relay on its own origin.
const PRODUCTION_RELAY_URL = "https://sibyl-stamps-relay.vercel.app";
const relayUrl = (
  import.meta.env.VITE_RELAY_URL ||
  (import.meta.env.DEV ? window.location.origin : PRODUCTION_RELAY_URL)
).replace(/\/$/, "");
const relay = new HelperRelayClient(relayUrl);
const appElement = document.querySelector<HTMLDivElement>("#app");

if (!appElement) {
  throw new Error("Missing app root");
}
const app: HTMLDivElement = appElement;

type HelperScreen =
  | "starting"
  | "qr"
  | "code"
  | "partner"
  | "exchange"
  | "compare"
  | "numbers"
  | "status"
  | "done"
  | "stopped"
  | "error"
  | "closed";

// Screens that show a check code or stamp numbers. These hide whenever the
// page leaves the screen, so the phone's app switcher and anyone glancing at
// a set-down phone see nothing.
const SECRET_SCREENS: ReadonlySet<HelperScreen> = new Set(["compare", "numbers"]);

let cryptoSession: HelperCryptoSession | null = null;
// Made once, from the first status that names the stamp book, with that
// book's number of stamps. It never changes after that.
let pairing: HelperPairing | null = null;
let registration: RegisteredStampHelper | null = null;
let lines: StampLine[] | null = null;
let currentLabel: string | null = null;
let pollTimer: number | null = null;
let stopped = false;
let networkFailures = 0;
let codePromptVisible = false;
let screen: HelperScreen = "starting";

const veil = createVeil();

document.addEventListener("visibilitychange", () => {
  if (document.visibilityState === "hidden" && SECRET_SCREENS.has(screen)) {
    showVeil();
  }
});

// Leaving the page (closing the tab, going back, following a link) wipes the
// secrets and blanks the screen. This runs every time, not just once.
window.addEventListener("pagehide", () => {
  destroySecrets();
  hideVeil();
  app.replaceChildren();
  screen = "closed";
});

// A page brought back from the browser's back-forward cache has no secrets
// left. Say so instead of showing a half-finished screen.
window.addEventListener("pageshow", (event) => {
  if (event.persisted) renderClosed();
});

void start();

async function start(): Promise<void> {
  destroySecrets();
  hideVeil();
  stopped = false;
  networkFailures = 0;
  codePromptVisible = false;
  currentLabel = null;
  screen = "starting";
  renderStatus("Preparing this phone…", "Keep this page open.");

  try {
    if (!window.isSecureContext || !crypto?.subtle) {
      throw new Error("Open this page using a secure HTTPS link");
    }
    const session = await HelperCryptoSession.create();
    const ownPublicKey = bytesToBase64(session.publicKey);
    const ownCommitment = bytesToBase64(session.checkCommitment);
    cryptoSession = session;
    registration = await relay.register(ownPublicKey, ownCommitment);
    if (
      registration.hpkePublicKey !== ownPublicKey ||
      registration.checkCommitment !== ownCommitment
    ) {
      throw new Error("This phone's key was changed during registration");
    }
    await renderQr(registration.registrationId);
    screen = "qr";
    schedulePoll(0);
  } catch (error) {
    fail(error);
  }
}

async function poll(): Promise<void> {
  if (stopped || !registration || !cryptoSession) return;
  const token = registration.registrationToken;
  try {
    const status = await relay.status(token);
    networkFailures = 0;
    if (stopped || !cryptoSession) return;
    if (!pairing) {
      if (status.stampCount === null) {
        await handleAction(beforeLinked(status, Date.now()), token, status.shareIndex);
        return;
      }
      pairing = new HelperPairing(cryptoSession, status.stampCount);
    }
    const action = await pairing.observe(status, Date.now());
    await handleAction(action, token, status.shareIndex);
  } catch (error) {
    if (isNetworkError(error)) {
      // Keep trying with growing waits. The setup's own time limit still
      // applies: the next status that gets through ends an expired setup.
      networkFailures += 1;
      if (!pairing?.isReleased && !SECRET_SCREENS.has(screen)) {
        renderStatus("Connection paused.", "Trying again…");
        screen = "status";
      }
      schedulePoll(
        retryDelay(
          networkFailures,
          POLL_INTERVAL_MS,
          MAX_RETRY_DELAY_MS,
          error instanceof HelperRelayError ? error.retryAfterMs : undefined
        )
      );
      return;
    }
    fail(error);
  }
}

async function handleAction(
  action: PairingAction,
  token: string,
  shareIndex: number | null
): Promise<void> {
  switch (action.type) {
    case "wait":
      if (action.stage === "code") {
        if (!codePromptVisible) renderLinkCode();
        return;
      }
      if (action.stage === "partner") {
        if (screen !== "partner") {
          renderWaitingForPartner(shareIndex);
          screen = "partner";
        }
      } else if (action.stage === "exchange" || action.stage === "partner_check") {
        if (screen !== "exchange") {
          renderStatus("Both phones are linked.", "Making the check code…");
          screen = "exchange";
        }
      }
      schedulePoll();
      return;
    case "publish_encapsulation":
      await relay.publishEncapsulation(token, action.hpkeEncapsulation);
      pairing?.markEncapsulationPublished();
      schedulePoll(0);
      return;
    case "reveal_check_nonce":
      await relay.revealCheckNonce(token, action.checkNonce);
      pairing?.markCheckNonceRevealed();
      schedulePoll(0);
      return;
    case "compare_codes":
      // Keep polling while the codes are compared and the numbers are shown,
      // so this phone stops at once if the other side stops the stamp.
      if (!pairing?.isReleased && screen !== "compare") {
        renderCheckCode(action);
      }
      schedulePoll(POLL_INTERVAL_MS * 2);
      return;
    case "failed":
      await stopStamp(action.failure, action.detail, token);
      return;
  }
}

async function stopStamp(failure: PairingFailure | "check_mismatch", detail: string, token: string): Promise<void> {
  const label = currentLabel;
  destroySecrets();
  if (failure === "tampered" || failure === "check_mismatch") {
    try {
      await relay.abort(token, failure === "check_mismatch" ? "check_mismatch" : "tampered");
    } catch {
      // The page still stops. The other phones stop when their own codes fail.
    }
  }
  if (failure === "expired") {
    fail(new Error(detail));
    return;
  }
  renderStop(label, failure === "check_mismatch"
    ? "The check codes did not match. Someone may have interfered with the setup."
    : failure === "stamp_failed"
      ? "The other phone stopped this stamp."
      : detail);
}

function render(nextScreen: HelperScreen, content: string): void {
  hideVeil();
  screen = nextScreen;
  app.innerHTML = pageShell(content);
}

function renderLinkCode(): void {
  codePromptVisible = true;
  render("code", `
    <section class="step code-step" aria-labelledby="step-title">
      <p class="eyebrow">Main phone scanned</p>
      <h1 id="step-title">Type its six digits.</h1>
      <p class="detail">Ask the person holding the main phone.</p>
      <label class="code-label" for="link-code">Six-digit code</label>
      <input
        class="code-input"
        id="link-code"
        name="link-code"
        type="text"
        inputmode="numeric"
        pattern="[0-9]{6}"
        maxlength="6"
        autocomplete="off"
        aria-describedby="code-error"
      />
      <p class="code-error" id="code-error" aria-live="polite"></p>
      <button class="primary-button" type="button" id="link-button">Link this phone</button>
    </section>
  `);
  const input = document.querySelector<HTMLInputElement>("#link-code");
  input?.addEventListener("input", () => {
    if (input) input.value = input.value.replace(/\D/g, "").slice(0, 6);
  });
  document.querySelector<HTMLButtonElement>("#link-button")?.addEventListener(
    "click",
    () => void approveLinkCode()
  );
  input?.focus();
}

async function approveLinkCode(): Promise<void> {
  const input = document.querySelector<HTMLInputElement>("#link-code");
  const button = document.querySelector<HTMLButtonElement>("#link-button");
  const error = document.querySelector<HTMLElement>("#code-error");
  if (!registration || !input || !button || !error) return;
  if (!/^\d{6}$/.test(input.value)) {
    error.textContent = "Enter all six digits.";
    input.focus();
    return;
  }
  button.disabled = true;
  button.textContent = "Linking…";
  error.textContent = "";
  try {
    const status = await relay.approve(registration.registrationToken, input.value);
    input.value = "";
    codePromptVisible = false;
    renderWaitingForPartner(status.shareIndex);
    screen = "partner";
    schedulePoll(0);
  } catch (approveError) {
    button.disabled = false;
    button.textContent = "Try this code";
    error.textContent =
      approveError instanceof HelperRelayError && approveError.status === 429
        ? approveError.message
        : "Those digits did not match. Check the main phone.";
    input.focus();
  }
}

async function renderQr(registrationId: string): Promise<void> {
  const qrPayload = stampHelperQrPayloadSchema.parse({
    version: STAMP_PROTOCOL_VERSION,
    registrationId
  });
  const qrUrl = await QRCode.toDataURL(JSON.stringify(qrPayload), {
    errorCorrectionLevel: "M",
    margin: 1,
    width: 320,
    color: { dark: "#17201B", light: "#FFFFFF" }
  });
  render("qr", `
    <section class="step" aria-labelledby="step-title">
      <p class="eyebrow">Borrowed phone</p>
      <h1 id="step-title">Let the main phone scan this.</h1>
      <div class="qr-frame">
        <img class="qr" src="${qrUrl}" alt="Public helper QR code" width="320" height="320" />
      </div>
      <p class="plain-instruction"><strong>This phone shows.</strong> Their phone scans.</p>
      <p class="privacy-note">This QR contains no paper-stamp numbers. A private tab is best: the browser then keeps no history of this page.</p>
    </section>
  `);
}

function renderStatus(title: string, detail: string): void {
  render(screen, `
    <section class="step status-step" aria-labelledby="step-title" aria-live="polite">
      <div class="pulse-mark" aria-hidden="true"><span></span></div>
      <h1 id="step-title">${escapeHtml(title)}</h1>
      <p class="detail">${escapeHtml(detail)}</p>
    </section>
  `);
}

function renderWaitingForPartner(shareIndex: number | null): void {
  const phoneNumber = shareIndex === null ? "matching phone" : `Phone ${shareIndex + 1}`;
  renderStatus(
    "Linked. Keep this open.",
    `The check code appears after the other person links ${phoneNumber}.`
  );
}

// Each person reads their own code aloud and types the one they hear. If a
// relay or a hacked main phone swapped keys, the codes differ.
function renderCheckCode(action: Extract<PairingAction, { type: "compare_codes" }>): void {
  currentLabel = formatPublicStampLabel(action.bundleId);
  const part = `Part ${action.shareIndex + 1} of ${action.shareCount}`;
  render("compare", `
    <section class="step code-step" aria-labelledby="step-title">
      <p class="eyebrow">${currentLabel} · ${part}</p>
      <h1 id="step-title">Compare check codes.</h1>
      <p class="detail">Call the other person from a phone that is not either main phone. This borrowed phone works. Read your code aloud, then type the code they read to you.</p>
      <p class="code-label">Your code</p>
      <div class="link-code check-code secret" aria-label="Your check code ${action.checkCode.split("").join(" ")}">${formatCheckCode(action.checkCode)}</div>
      <label class="code-label" for="their-code">Their code</label>
      <input
        class="code-input"
        id="their-code"
        name="their-code"
        type="text"
        inputmode="numeric"
        maxlength="7"
        autocomplete="off"
        aria-describedby="check-error"
      />
      <p class="code-error" id="check-error" aria-live="polite"></p>
      <button class="primary-button" type="button" id="check-button">Check codes</button>
      <p class="privacy-note">If the codes are different, someone may be interfering. Sibyl will stop this stamp.</p>
    </section>
  `);
  const input = document.querySelector<HTMLInputElement>("#their-code");
  input?.addEventListener("input", () => {
    if (input) input.value = input.value.replace(/[^\d ]/g, "").slice(0, 7);
  });
  document.querySelector<HTMLButtonElement>("#check-button")?.addEventListener(
    "click",
    () => void submitCheckCode(action.bundleId, action.shareIndex)
  );
}

async function submitCheckCode(bundleId: string, shareIndex: number): Promise<void> {
  const input = document.querySelector<HTMLInputElement>("#their-code");
  const error = document.querySelector<HTMLElement>("#check-error");
  if (!pairing || !registration || !input || !error) return;
  const result = pairing.checkTypedCode(input.value);
  if (result.result === "incomplete") {
    error.textContent = "Enter all six digits.";
    input.focus();
    return;
  }
  if (result.result === "retry") {
    input.value = "";
    error.textContent = "That code is different. Ask them to read it again, then type it once more.";
    input.focus();
    return;
  }
  if (result.result === "mismatch") {
    await stopStamp("check_mismatch", "", registration.registrationToken);
    return;
  }
  // Send or read comes from the role this phone latched, which the matching
  // check codes cover, so both people's phones agree on every stamp.
  // The lines keep the released arrays, so destroySecrets wipes them.
  lines = stampLines(result.stamps, result.role, bundleId, shareIndex);
  renderPhoneAwayCheck(lines);
}

// A hacked main phone is usually within reach during setup and can turn on its
// camera or microphone. The numbers stay hidden until the person confirms it
// is out of sight.
function renderPhoneAwayCheck(shown: StampLine[]): void {
  render("numbers", `
    <section class="step" aria-labelledby="step-title">
      <p class="eyebrow">Codes match</p>
      <h1 id="step-title">Put your main phone away.</h1>
      <p class="detail">Put it face down in a bag or another room. If it is hacked, its camera could see this screen and your paper.</p>
      <button class="primary-button" type="button" id="phone-away-button">It’s away. Show the numbers</button>
    </section>
  `);
  document.querySelector<HTMLButtonElement>("#phone-away-button")?.addEventListener(
    "click",
    () => renderStamps(shown)
  );
}

// One line per stamp. Each starts with what to write on paper, then whether
// this person sends or reads with it, then its 26 numbers.
function renderStamps(shown: StampLine[]): void {
  const first = shown[0]!;
  const many = shown.length > 1;
  render("numbers", `
    <section class="step stamp-step" aria-labelledby="step-title">
      <p class="eyebrow">${escapeHtml(currentLabel ?? "")} · Part ${first.part}</p>
      <h1 id="step-title">${many ? `Copy these ${shown.length} stamps.` : "Copy this stamp."}</h1>
      <p class="detail">For each stamp, first write its top line, like “${escapeHtml(paperHeading(first))}.” Then copy its 26 numbers under it.</p>
      <p class="detail">Send stamps are for your messages. Read stamps are for your friend’s.</p>
      ${shown.map(stampLineMarkup).join("")}
      <button class="primary-button" type="button" id="copied-button">${many ? `I copied all ${shown.length} stamps` : "I copied all 26"}</button>
      <p class="privacy-note">Do not photograph this screen.</p>
    </section>
  `);
  document.querySelector<HTMLButtonElement>("#copied-button")?.addEventListener(
    "click",
    () => void confirmCopied()
  );
}

async function confirmCopied(): Promise<void> {
  const button = document.querySelector<HTMLButtonElement>("#copied-button");
  if (!registration || !button) return;
  const token = registration.registrationToken;
  button.disabled = true;
  button.textContent = "Finishing…";
  try {
    await relay.confirm(token);
    destroySecrets();
    renderDone();
  } catch (error) {
    if (error instanceof HelperRelayError && error.status === 409) {
      // The stamp may have been stopped by the other side meanwhile.
      try {
        const status = await relay.status(token);
        if (status.state === "failed") {
          await stopStamp("stamp_failed", "", token);
          return;
        }
      } catch {
        // Fall through to the retry button.
      }
    }
    button.disabled = false;
    button.textContent = "Try finishing again";
    const message = document.querySelector(".privacy-note");
    if (message) message.textContent = friendlyError(error);
  }
}

function renderDone(): void {
  render("done", `
    <section class="step done-step" aria-labelledby="step-title" aria-live="polite">
      <div class="done-mark" aria-hidden="true">✓</div>
      <p class="eyebrow">Numbers erased</p>
      <h1 id="step-title">Done. Return this phone.</h1>
      <p class="detail">Your paper is the only copy left. If you used a normal tab, close it now.</p>
    </section>
  `);
}

function renderStop(label: string | null, reason: string): void {
  const stampName = label ?? "this stamp";
  render("stopped", `
    <section class="step error-step" aria-labelledby="step-title" aria-live="assertive">
      <p class="eyebrow">Stamp stopped</p>
      <h1 id="step-title">Don’t use ${escapeHtml(stampName)}.</h1>
      <p class="detail">${escapeHtml(reason)}</p>
      <p class="detail">If you already wrote any part of ${escapeHtml(stampName)}, cross it all out. Tell the other person to do the same. Make a new stamp later.</p>
    </section>
  `);
}

function renderClosed(): void {
  destroySecrets();
  render("closed", `
    <section class="step error-step" aria-labelledby="step-title" aria-live="assertive">
      <p class="eyebrow">Page closed</p>
      <h1 id="step-title">This phone was reset.</h1>
      <p class="detail">Leaving the page erased everything on it. If you had not finished copying, cross out this part and start the stamp again.</p>
      <button class="primary-button" type="button" id="restart-button">Start this phone again</button>
    </section>
  `);
  document.querySelector<HTMLButtonElement>("#restart-button")?.addEventListener(
    "click",
    () => void start()
  );
}

function fail(error: unknown): void {
  destroySecrets();
  render("error", `
    <section class="step error-step" aria-labelledby="step-title" aria-live="assertive">
      <p class="eyebrow">Couldn’t finish</p>
      <h1 id="step-title">Start this phone again.</h1>
      <p class="detail">${escapeHtml(friendlyError(error))}</p>
      <button class="primary-button" type="button" id="retry-button">Start again</button>
    </section>
  `);
  document.querySelector<HTMLButtonElement>("#retry-button")?.addEventListener(
    "click",
    () => void start()
  );
}

function destroySecrets(): void {
  stopped = true;
  if (pollTimer !== null) window.clearTimeout(pollTimer);
  pollTimer = null;
  for (const line of lines ?? []) line.values.fill(0);
  lines = null;
  pairing?.destroy();
  pairing = null;
  cryptoSession?.destroy();
  cryptoSession = null;
  registration = null;
  codePromptVisible = false;
}

function schedulePoll(delay = POLL_INTERVAL_MS): void {
  if (stopped) return;
  if (pollTimer !== null) window.clearTimeout(pollTimer);
  pollTimer = window.setTimeout(() => void poll(), delay);
}

// A full-screen cover over secret screens while the page is away. The person
// taps it to see the code or numbers again.
function createVeil(): HTMLButtonElement {
  const button = document.createElement("button");
  button.type = "button";
  button.className = "veil";
  button.hidden = true;
  button.textContent = "Hidden while you were away. Tap to show again.";
  button.addEventListener("click", hideVeil);
  document.body.append(button);
  return button;
}

function showVeil(): void {
  veil.hidden = false;
  document.body.classList.add("veiled");
}

function hideVeil(): void {
  veil.hidden = true;
  document.body.classList.remove("veiled");
}

function pageShell(content: string): string {
  return `<main class="shell">
    <div class="wordmark" aria-label="Sibyl"><span aria-hidden="true">S</span> Sibyl</div>
    ${content}
    <footer>You can’t hack paper.</footer>
  </main>`;
}

function stampLineMarkup(line: StampLine): string {
  const values = line.values;
  const rows = Array.from({ length: 13 }, (_, index) => {
    const secondIndex = index + 13;
    return `<div class="stamp-row">
      ${stampEntry(index, values[index]!)}
      ${stampEntry(secondIndex, values[secondIndex]!)}
    </div>`;
  }).join("");
  const heading = escapeHtml(paperHeading(line));
  return `<section class="stamp-line" aria-label="${heading}">
    <p class="stamp-line-heading">${heading}</p>
    <p class="stamp-line-use">${useSentence(line.use)}</p>
    <div class="paper-strip secret" aria-label="26 numbers for ${escapeHtml(line.name)}">${rows}</div>
  </section>`;
}

function stampEntry(index: number, value: number): string {
  return `<div class="stamp-entry">
    <span class="stamp-index">${String(index + 1).padStart(2, "0")}</span>
    <strong>${String(value).padStart(2, "0")}</strong>
  </div>`;
}

function isNetworkError(error: unknown): boolean {
  return error instanceof TypeError ||
    (error instanceof HelperRelayError && (error.status >= 500 || error.status === 429));
}

function friendlyError(error: unknown): string {
  return error instanceof Error ? error.message : "Check the connection and try again.";
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>'"]/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "'": "&#39;",
    '"': "&quot;"
  })[character]!);
}
