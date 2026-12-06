import QRCode from "qrcode";
import {
  STAMP_PROTOCOL_VERSION,
  bytesToBase64,
  formatCheckCode,
  formatPublicStampLabel,
  stampHelperQrPayloadSchema,
  type RegisteredStampHelper,
  type StampShare
} from "@sibyl/protocol";
import {
  HelperCryptoSession,
  HelperPairing,
  type PairingAction,
  type PairingFailure
} from "@sibyl/protocol/helper";

import { HelperRelayClient, HelperRelayError } from "./relayClient.js";
import "./style.css";

const POLL_INTERVAL_MS = 1_500;
const MAX_NETWORK_FAILURES = 5;
const relayUrl = (import.meta.env.VITE_RELAY_URL || window.location.origin).replace(/\/$/, "");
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
  | "error";

let cryptoSession: HelperCryptoSession | null = null;
let pairing: HelperPairing | null = null;
let registration: RegisteredStampHelper | null = null;
let stamps: StampShare[] | null = null;
let currentLabel: string | null = null;
let pollTimer: number | null = null;
let stopped = false;
let networkFailures = 0;
let codePromptVisible = false;
let screen: HelperScreen = "starting";

const mode = new URLSearchParams(window.location.search).get("mode");

if (mode === "getting-started") {
  renderGettingStarted();
} else if (mode === "about") {
  renderAbout();
} else if (mode === "choose-phone") {
  renderPhoneChoice();
} else if (mode === "helper") {
  void start();
  window.addEventListener("pagehide", destroySecrets, { once: true });
} else if (mode === "main") {
  void import("./mainPhone.js").then(({ startMainPhone }) => {
    startMainPhone(app, relayUrl);
  });
} else {
  renderWelcome();
}

function renderWelcome(): void {
  app.innerHTML = pageShell(`
    <section class="step role-step" aria-labelledby="welcome-title">
      <h1 id="welcome-title">A messaging app where readable messages stay on paper.</h1>
      <p class="detail">Your phone sends and receives only scrambled letters.</p>
      <a class="primary-button button-link" href="?mode=getting-started">Get started</a>
      <nav class="learn-links" aria-label="More options">
        <a class="text-link" href="?mode=choose-phone">I already know what to do</a>
        <a class="text-link" href="?mode=about">Why it works</a>
      </nav>
    </section>
  `);
}

function renderPhoneChoice(): void {
  app.innerHTML = pageShell(`
    <section class="step role-step" aria-labelledby="phone-title">
      <p class="eyebrow">Phone setup</p>
      <h1 id="phone-title">Which phone is this?</h1>
      <p class="detail">Choose the phone in your hand.</p>
      <a class="primary-button button-link" href="?mode=main">My main phone</a>
      <a class="secondary-button button-link" href="?mode=helper">A borrowed phone</a>
      <a class="text-link" href="./">Back to home</a>
    </section>
  `);
}

function renderGettingStarted(): void {
  app.innerHTML = pageShell(`
    <article class="about-step getting-started-step" aria-labelledby="getting-started-title">
      <p class="eyebrow">Getting started</p>
      <h1 id="getting-started-title">Build your paper wheel first.</h1>
      <p class="about-intro">Print it, assemble it, and pass the two-letter test before borrowing any phones.</p>

      <section class="explain-section" aria-labelledby="print-title">
        <p class="section-number">1</p>
        <h2 id="print-title">Print the right size</h2>
        <p>Use US Letter in the United States or Canada. Most other countries use A4.</p>
        <div class="print-actions">
          <a class="primary-button button-link" href="/printouts/paper-cipher-wheel-us-letter.pdf" target="_blank" rel="noopener">Open US Letter PDF</a>
          <a class="secondary-button button-link" href="/printouts/paper-cipher-wheel-a4.pdf" target="_blank" rel="noopener">Open A4 PDF</a>
        </div>
        <p class="print-warning"><strong>Print at 100% or Actual Size.</strong> Turn off “Fit to Page.” The line on page 1 must measure exactly 100 mm.</p>
      </section>

      <section class="explain-section" aria-labelledby="build-title">
        <p class="section-number">2</p>
        <h2 id="build-title">Cut and assemble</h2>
        <ol class="plain-steps">
          <li>Cut out both dashed circles on page 1.</li>
          <li>Place the small wheel on top of the large wheel.</li>
          <li>Match the two center marks.</li>
          <li>Join the centers with a brass paper fastener so the small wheel can turn.</li>
        </ol>
        <p>You need scissors, a pin or hole punch, and one brass paper fastener.</p>
      </section>

      <section class="explain-section" aria-labelledby="test-title">
        <p class="section-number">3</p>
        <h2 id="test-title">Test the wheel</h2>
        <ol class="plain-steps">
          <li>Turn the blue KEY arrow to <strong>03</strong>.</li>
          <li>Find <strong>H</strong> on the inner wheel. The outer wheel should show <strong>K</strong>.</li>
          <li>Turn the blue KEY arrow to <strong>01</strong>.</li>
          <li>Find <strong>I</strong> on the inner wheel. The outer wheel should show <strong>J</strong>.</li>
        </ol>
        <p class="test-result">If <strong>HI</strong> becomes <strong>KJ</strong>, your wheel works.</p>
      </section>

      <section class="explain-section" aria-labelledby="gather-title">
        <p class="section-number">4</p>
        <h2 id="gather-title">Gather both sides</h2>
        <p>Alice and Bob each need:</p>
        <ul class="supply-list">
          <li>their own main phone</li>
          <li>one assembled paper wheel</li>
          <li>paper and a pen</li>
          <li>at least two different borrowed phones</li>
          <li>a bag or another room to put their main phone in</li>
        </ul>
        <p>Both people should be available at the same time while making the paper stamps.</p>
      </section>

      <a class="primary-button button-link about-back" href="?mode=choose-phone">Continue to phone setup</a>
      <a class="text-link about-home" href="./">Back to home</a>
    </article>
  `);
}

function renderAbout(): void {
  app.innerHTML = pageShell(`
    <article class="about-step" aria-labelledby="about-title">
      <p class="eyebrow">Why Sibyl exists</p>
      <h1 id="about-title">If your phone is hacked, encryption cannot hide what you type and read.</h1>
      <p class="about-intro">Encryption protects a message while it travels. But normal messaging still puts the readable words on your phone and your friend’s phone.</p>

      <section class="explain-section" aria-labelledby="problem-title">
        <h2 id="problem-title">The attacker does not need to break the encryption</h2>
        <p>If spyware can watch your keyboard or screen, it can copy the message before it is encrypted or after it is decrypted. It does not need to break the encryption at all.</p>
        <p>That is the problem Sibyl is designed for.</p>
      </section>

      <section class="explain-section" aria-labelledby="different-title">
        <h2 id="different-title">Sibyl keeps the readable message off the phone</h2>
        <p>Alice writes her real message on paper. She uses the paper wheel and paper stamp to turn it into scrambled letters. Only those scrambled letters go into her main phone and across the internet.</p>
        <p>Bob’s main phone shows the scrambled letters. He copies them onto paper and uses his matching paper stamp to make the message readable again.</p>
        <p><strong>The readable message never appears on either main-phone screen.</strong> A hacker watching either main phone sees only scrambled letters.</p>
      </section>

      <section class="explain-section" aria-labelledby="phones-title">
        <h2 id="phones-title">Why borrow several separate phones?</h2>
        <p>Alice and Bob do not share phones and do not need to meet. Alice borrows one phone near her. Bob separately borrows another phone near him. The app pairs those two phones so they create the same random paper part at both ends.</p>
        <p>They repeat this with at least two separate phone pairs. Each borrowed phone knows only one part. The main phones and server never receive any of the parts.</p>
        <p>So spyware that only watches a main phone sees nothing it can read. To read the message, an attacker would also need every paper part from one side, or control of every borrowed phone used on that side.</p>
      </section>

      <section class="explain-section" aria-labelledby="reuse-title">
        <h2 id="reuse-title">Why cross out each stamp?</h2>
        <p>One complete paper stamp protects one message of up to 26 letters. Reusing the same numbers can reveal patterns between messages, so both people cross out the stamp after using it.</p>
      </section>

      <section class="explain-section limits-section" aria-labelledby="limits-title">
        <h2 id="limits-title">What Sibyl does not protect</h2>
        <p>Sibyl protects the readable content, not everything around it. The server can still see which accounts exchanged data and when. It could also block a message, or change its letters without either of you noticing.</p>
        <p><strong>Sibyl does not yet protect against spyware that takes full control of a main phone while stamps are being made.</strong> That phone could secretly link your borrowed phones to an attacker’s phones instead of your friend’s, so the attacker gets the same numbers you copy. This is the most important open problem.</p>
        <p>A hacked main phone can also use its camera and microphone. Keep it out of sight whenever stamp numbers or the real message are visible.</p>
        <p>If someone watches the paper, gets every paper part from one side, controls every borrowed phone used on that side, or you type the real message into a phone, the message is no longer protected.</p>
        <p class="prototype-note">Sibyl is an experimental prototype. It has not been independently security-audited.</p>
      </section>

      <a class="secondary-button button-link about-back" href="./">Back to home</a>
    </article>
  `);
}

async function start(): Promise<void> {
  destroySecrets();
  stopped = false;
  networkFailures = 0;
  codePromptVisible = false;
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
    pairing = new HelperPairing(session);
    await renderQr(registration.registrationId);
    screen = "qr";
    schedulePoll(0);
  } catch (error) {
    fail(error);
  }
}

async function poll(): Promise<void> {
  if (stopped || !registration || !pairing) return;
  const token = registration.registrationToken;
  try {
    const status = await relay.status(token);
    networkFailures = 0;
    if (stopped || !pairing) return;
    const action = await pairing.observe(status, Date.now());
    await handleAction(action, token, status.shareIndex);
  } catch (error) {
    if (isNetworkError(error) && networkFailures < MAX_NETWORK_FAILURES) {
      networkFailures += 1;
      if (!pairing?.isReleased && screen !== "compare") {
        renderStatus("Connection paused.", "Trying again…");
        screen = "status";
      }
      schedulePoll();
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

function renderLinkCode(): void {
  codePromptVisible = true;
  screen = "code";
  app.innerHTML = pageShell(`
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
  } catch {
    button.disabled = false;
    button.textContent = "Try this code";
    error.textContent = "Those digits did not match. Check the main phone.";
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
  app.innerHTML = pageShell(`
    <section class="step" aria-labelledby="step-title">
      <p class="eyebrow">Borrowed phone</p>
      <h1 id="step-title">Let the main phone scan this.</h1>
      <div class="qr-frame">
        <img class="qr" src="${qrUrl}" alt="Public helper QR code" width="320" height="320" />
      </div>
      <p class="plain-instruction"><strong>This phone shows.</strong> Their phone scans.</p>
      <p class="privacy-note">This QR contains no paper-stamp numbers.</p>
    </section>
  `);
}

function renderStatus(title: string, detail: string): void {
  app.innerHTML = pageShell(`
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
  screen = "compare";
  currentLabel = formatPublicStampLabel(action.bundleId);
  const part = `Part ${action.shareIndex + 1} of ${action.shareCount}`;
  app.innerHTML = pageShell(`
    <section class="step code-step" aria-labelledby="step-title">
      <p class="eyebrow">${currentLabel} · ${part}</p>
      <h1 id="step-title">Compare check codes.</h1>
      <p class="detail">Call the other person from a phone that is not either main phone. This borrowed phone works. Read your code aloud, then type the code they read to you.</p>
      <p class="code-label">Your code</p>
      <div class="link-code check-code" aria-label="Your check code ${action.checkCode.split("").join(" ")}">${formatCheckCode(action.checkCode)}</div>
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
    () => void submitCheckCode(action.shareIndex)
  );
}

async function submitCheckCode(shareIndex: number): Promise<void> {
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
  stamps = result.stamps;
  renderPhoneAwayCheck(result.stamps[0]!, shareIndex);
}

// A hacked main phone is usually within reach during setup and can turn on its
// camera or microphone. The numbers stay hidden until the person confirms it
// is out of sight.
function renderPhoneAwayCheck(values: StampShare, shareIndex: number): void {
  screen = "numbers";
  app.innerHTML = pageShell(`
    <section class="step" aria-labelledby="step-title">
      <p class="eyebrow">Codes match</p>
      <h1 id="step-title">Put your main phone away.</h1>
      <p class="detail">Put it face down in a bag or another room. If it is hacked, its camera could see this screen and your paper.</p>
      <button class="primary-button" type="button" id="phone-away-button">It’s away. Show the numbers</button>
    </section>
  `);
  document.querySelector<HTMLButtonElement>("#phone-away-button")?.addEventListener(
    "click",
    () => renderStamp(values, shareIndex)
  );
}

function renderStamp(values: StampShare, shareIndex: number): void {
  const rows = Array.from({ length: 13 }, (_, index) => {
    const secondIndex = index + 13;
    return `<div class="stamp-row">
      ${stampEntry(index, values[index]!)}
      ${stampEntry(secondIndex, values[secondIndex]!)}
    </div>`;
  }).join("");
  app.innerHTML = pageShell(`
    <section class="step stamp-step" aria-labelledby="step-title">
      <p class="eyebrow">${currentLabel} · Part ${shareIndex + 1}</p>
      <h1 id="step-title">Copy these 26 numbers.</h1>
      <p class="detail">First write “${currentLabel} · Part ${shareIndex + 1}.” Then copy the numbers.</p>
      <div class="paper-strip" aria-label="Your 26 paper stamp numbers">${rows}</div>
      <button class="primary-button" type="button" id="copied-button">I copied all 26</button>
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
  screen = "done";
  app.innerHTML = pageShell(`
    <section class="step done-step" aria-labelledby="step-title" aria-live="polite">
      <div class="done-mark" aria-hidden="true">✓</div>
      <p class="eyebrow">Numbers erased</p>
      <h1 id="step-title">Done. Return this phone.</h1>
      <p class="detail">The paper stamp is the only copy left here.</p>
    </section>
  `);
}

function renderStop(label: string | null, reason: string): void {
  screen = "stopped";
  const stampName = label ?? "this stamp";
  app.innerHTML = pageShell(`
    <section class="step error-step" aria-labelledby="step-title" aria-live="assertive">
      <p class="eyebrow">Stamp stopped</p>
      <h1 id="step-title">Don’t use ${escapeHtml(stampName)}.</h1>
      <p class="detail">${escapeHtml(reason)}</p>
      <p class="detail">If you already wrote any part of ${escapeHtml(stampName)}, cross it all out. Tell the other person to do the same. Make a new stamp later.</p>
      <a class="secondary-button button-link" href="./">Back to home</a>
    </section>
  `);
}

function fail(error: unknown): void {
  destroySecrets();
  screen = "error";
  app.innerHTML = pageShell(`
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
  for (const values of stamps ?? []) values.fill(0);
  stamps = null;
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

function pageShell(content: string): string {
  return `<main class="shell">
    <div class="wordmark" aria-label="Sibyl"><span aria-hidden="true">S</span> Sibyl</div>
    ${content}
    <footer>You can’t hack paper.</footer>
  </main>`;
}

function stampEntry(index: number, value: number): string {
  return `<div class="stamp-entry">
    <span class="stamp-index">${String(index + 1).padStart(2, "0")}</span>
    <strong>${String(value).padStart(2, "0")}</strong>
  </div>`;
}

function isNetworkError(error: unknown): boolean {
  return error instanceof TypeError ||
    (error instanceof HelperRelayError && error.status >= 500);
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
