import "./style.css";
import paperRules from "./paper-rules.json";

// Borrowed phones use their own page at a separate address, with a strict
// Content-Security-Policy and nothing else on it (apps/stamp-helper).
const HELPER_URL = (import.meta.env.VITE_HELPER_URL || "https://sibyl-helper.vercel.app").replace(/\/$/, "");
// What people type on a borrowed phone. The printed wheel shows the same.
const HELPER_HOST = new URL(HELPER_URL).host;
const relayUrl = (import.meta.env.VITE_RELAY_URL || window.location.origin).replace(/\/$/, "");
const appElement = document.querySelector<HTMLDivElement>("#app");

if (!appElement) {
  throw new Error("Missing app root");
}
const app: HTMLDivElement = appElement;

const mode = new URLSearchParams(window.location.search).get("mode");

if (mode === "getting-started") {
  renderGettingStarted();
} else if (mode === "about") {
  renderAbout();
} else if (mode === "choose-phone") {
  renderPhoneChoice();
} else if (mode === "helper") {
  // Old links and printed wheels pointed here. Send them to the helper page.
  window.location.replace(`${HELPER_URL}/`);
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
      <a class="secondary-button button-link" href="${HELPER_URL}/" rel="noreferrer">A borrowed phone</a>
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
        <p>Page 1 is the wheel, page 2 shows how to use it, and page 3 has the rules.</p>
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
          <li>a way to call each other that does not use either main phone, such as a landline or a friend’s phone</li>
        </ul>
        <p>Both people should be available at the same time while making the paper stamps.</p>
      </section>

      <section class="explain-section" aria-labelledby="rules-title">
        <p class="section-number">5</p>
        <h2 id="rules-title">Follow the rules</h2>
        <p>Both people follow every rule, every time. They are also on page 3 of the PDF.</p>
        <ol class="plain-steps rules-list">
          ${paperRules.rules.map((rule) => `<li>${formatRule(rule)}</li>`).join("")}
        </ol>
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
        <p>So spyware that only watches a main phone sees nothing it can read. To read the message, an attacker would also need every paper part, or control of at least one of the two borrowed phones behind every part.</p>
      </section>

      <section class="explain-section" aria-labelledby="check-title">
        <h2 id="check-title">How Sibyl catches a swapped phone</h2>
        <p>A hacked main phone, or a dishonest server, could try to link your borrowed phone to an attacker’s phone instead of your friend’s. The attacker would then get the same numbers you copy.</p>
        <p>So before any numbers appear, each borrowed phone shows a six-digit check code. You and your friend read your codes to each other on a call from a phone that is not your main phone. If anyone swapped a phone, the codes do not match and the whole stamp stops.</p>
        <p>An attacker gets one guess per part. With two parts, the chance of getting past both codes is about one in a trillion. If the codes differ again and again, that is an attack, not bad luck: stop making stamps.</p>
      </section>

      <section class="explain-section" aria-labelledby="reuse-title">
        <h2 id="reuse-title">Why cross out each stamp?</h2>
        <p>One complete paper stamp protects one message of up to 26 letters. Reusing the same numbers can reveal patterns between messages, so both people cross out the stamp after using it.</p>
      </section>

      <section class="explain-section limits-section" aria-labelledby="limits-title">
        <h2 id="limits-title">What Sibyl does not protect</h2>
        <p>Sibyl protects the readable content, not everything around it. The server can still see which accounts exchanged data and when, and it could block or delay a message. It cannot change a message without your friend’s phone noticing. It deletes each part’s setup data as soon as both borrowed phones finish, and each message once it is delivered.</p>
        <p><strong>The check code only protects you if you compare every code, on a call that does not go through either main phone.</strong> It cannot catch a borrowed phone that is itself hacked. That is why each part uses a different borrowed phone.</p>
        <p>The borrowed-phone page has its own address, ${escapeHtml(HELPER_HOST)}, and anyone can check that it matches the published source. A public check runs every hour, but it would not catch a page swapped for just one person.</p>
        <p>A hacked main phone can also use its camera and microphone. Keep it out of sight whenever stamp numbers or the real message are visible.</p>
        <p>If someone watches the paper, gets every paper part, controls a borrowed phone behind every part, or you skip a check code or type the real message into a phone, the message is no longer protected.</p>
        <p class="prototype-note">Sibyl is an experimental prototype. It has not been independently security-audited.</p>
      </section>

      <a class="secondary-button button-link about-back" href="./">Back to home</a>
    </article>
  `);
}

function pageShell(content: string): string {
  return `<main class="shell">
    <div class="wordmark" aria-label="Sibyl"><span aria-hidden="true">S</span> Sibyl</div>
    ${content}
    <footer>You can’t hack paper.</footer>
  </main>`;
}

function formatRule(rule: string): string {
  return escapeHtml(rule).replace("{address}", `<strong>${escapeHtml(HELPER_HOST)}</strong>`);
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
