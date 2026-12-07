import { randomBytes } from "@noble/hashes/utils.js";
import {
  STAMP_DEFAULT_STAMP_COUNT,
  STAMP_MAX_STAMP_COUNT,
  STAMP_MIN_STAMP_COUNT,
  STAMP_PROTOCOL_VERSION,
  encodeStampCiphertextMessageForSigning,
  formatPublicStampLabel,
  formatStampName,
  generateX25519KeyPair,
  padStampCiphertext,
  signedStampCiphertextMessageSchema,
  stampBookListSchema,
  stampBundleDescriptorSchema,
  stampBundleSetupSchema,
  stampHelperAttachmentClaimSchema,
  stampHelperAttachmentClaimStatusSchema,
  stampHelperQrPayloadSchema,
  unsignedStampCiphertextMessageSchema,
  verifyStampCiphertextMessageSignature,
  type SignedStampCiphertextMessage,
  type StampBundleDescriptor,
  type StampBundleSetup,
  type StampHelperAttachmentClaim,
  type StampHelperAttachmentClaimStatus
} from "@sibyl/protocol";
import QrScanner from "qr-scanner";
import { z } from "zod";

import {
  createDeviceKey,
  deleteDeviceKey,
  loadDeviceKey,
  migrateLegacyKey,
  type DeviceSigningKey
} from "./deviceKeys.js";
import {
  checkIncomingMessage,
  checkOutgoingStamp,
  compareFriendKeys,
  friendPinSchema,
  userLookupSchema,
  type FriendPin
} from "./friendKeys.js";
import { PollStoppedError, repeat } from "./repeat.js";
import {
  knownBook,
  knownStampBooksSchema,
  pinStampBook,
  summarizeStampBooks,
  type KnownStampBooks,
  type StampBookSummary
} from "./stampBook.js";

const POLL_MS = 1_500;
const MAX_POLL_DELAY_MS = 30_000;
const STATE_KEY = "sibyl.paper-test.state.v1";
const CREDENTIALS_PREFIX = "sibyl.paper-test.credentials.";
const FRIEND_KEYS_PREFIX = "sibyl.paper-test.friend-keys.";

type TestRole = "start" | "join";

/** Public details only. The signing key itself lives in deviceKeys.ts. */
interface BrowserCredentials {
  username: string;
  deviceId: string;
  signingPublicKey: string;
  x25519PublicKey: string;
}

/** Older versions also kept both private keys in localStorage. */
interface SavedCredentials extends BrowserCredentials {
  signingSecretKey?: string;
  x25519PrivateKey?: string;
}

interface TestState {
  username: string;
  friendUsername: string;
  /** Who started the conversation. Either person can make more stamps later. */
  role: TestRole;
  shareCount: number;
  stampCount: number;
  conversationId?: string;
  // The stamp book being made, so a stopped setup is reported instead of
  // silently replaced by a new one.
  currentBundleId?: string;
  /** Every stamp book this phone helped make, pinned at first sight. */
  books: KnownStampBooks;
  /** A stamp just used, so a reload still asks to cross it out. */
  crossOut?: CrossOut;
}

const crossOutSchema = z.object({
  direction: z.enum(["sent", "received"]),
  bundleId: z.string().min(1),
  stampIndex: z.number().int().min(0).max(STAMP_MAX_STAMP_COUNT - 1)
});

type CrossOut = z.infer<typeof crossOutSchema>;

type HomeStep =
  | { kind: "message"; message: SignedStampCiphertextMessage }
  | { kind: "setup"; setup: StampBundleSetup }
  | { kind: "stopped"; descriptor: StampBundleDescriptor }
  | { kind: "create" };

type ClaimOutcome =
  | { kind: "claim"; state: "completed" | "expired" }
  | { kind: "stopped"; descriptor: StampBundleDescriptor };

const authChallengeSchema = z.object({
  challengeId: z.string(),
  nonce: z.string()
});

const authVerifySchema = z.object({
  accessToken: z.string(),
  auth: z.object({
    userId: z.string(),
    username: z.string(),
    deviceId: z.string()
  })
});

const conversationSchema = z.object({
  conversationId: z.string(),
  status: z.enum(["pending", "active"])
});

const conversationStatusSchema = conversationSchema.extend({
  peerUsername: z.string(),
  startedByCurrentUser: z.boolean()
});

const invitesSchema = z.object({
  invites: z.array(
    z.object({
      conversationId: z.string(),
      invitedByUsername: z.string()
    })
  )
});

const activeSetupSchema = z.object({
  setup: stampBundleSetupSchema.nullable()
});

const createdSetupSchema = stampBundleSetupSchema.omit({
  completedShareIndexes: true
});

const pendingStampMessagesSchema = z.object({
  messages: z.array(signedStampCiphertextMessageSchema)
});

const sentStampMessageSchema = z.object({
  messageId: z.string(),
  bundleId: z.string(),
  stampIndex: z.number(),
  status: z.literal("accepted")
});

const friendPinsSchema = z.record(z.string(), friendPinSchema);

export function startMainPhone(app: HTMLDivElement, relayUrl: string): void {
  const flow = new MainPhoneFlow(app, relayUrl);
  void flow.start();
}

class MainPhoneFlow {
  private readonly relay: BrowserRelayClient;
  private readonly banner: HTMLElement;
  private state: TestState | null = null;
  private accessToken: string | null = null;
  private userId: string | null = null;
  private deviceId: string | null = null;
  private deviceKey: DeviceSigningKey | null = null;
  private friend: FriendPin | null = null;
  private pendingRegistration: {
    credentials: BrowserCredentials;
    key: DeviceSigningKey;
  } | null = null;
  private scanner: QrScanner | null = null;
  private stopped = false;
  private flowId = 0;
  private screenKey: string | null = null;

  constructor(
    private readonly app: HTMLDivElement,
    relayUrl: string
  ) {
    this.relay = new BrowserRelayClient(relayUrl);
    this.banner = createConnectionBanner();
    window.addEventListener("pagehide", () => this.destroy());
    // A page restored from the back-forward cache has stopped waiting. Load
    // it fresh so it picks up where the saved test left off.
    window.addEventListener("pageshow", (event) => {
      if (event.persisted) window.location.reload();
    });
  }

  async start(): Promise<void> {
    const saved = readTestState();
    if (saved) {
      this.state = saved;
      this.renderContinue(saved);
      return;
    }
    this.renderRoleChoice();
  }

  private renderRoleChoice(): void {
    this.show(`
      <section class="step role-step" aria-labelledby="main-title">
        <p class="eyebrow">Your main phone</p>
        <h1 id="main-title">Make matching stamps together.</h1>
        <p class="detail">One person starts. The other joins.</p>
        <button class="primary-button" id="start-test" type="button">I’ll start</button>
        <button class="secondary-button" id="join-test" type="button">I’ll join</button>
        <a class="text-link" href="./">Use a different phone</a>
      </section>
    `);
    this.onClick("start-test", () => this.renderIdentity("start"));
    this.onClick("join-test", () => this.renderIdentity("join"));
  }

  private renderIdentity(role: TestRole): void {
    this.show(`
      <section class="step form-step" aria-labelledby="identity-title">
        <p class="eyebrow">${role === "start" ? "Start a test" : "Join a test"}</p>
        <h1 id="identity-title">Name both people.</h1>
        <form id="identity-form" class="simple-form">
          <label for="your-name">Your test name</label>
          <input id="your-name" name="your-name" autocomplete="username" autocapitalize="none" minlength="3" maxlength="24" placeholder="alice7" required />
          <label for="friend-name">Friend’s test name</label>
          <input id="friend-name" name="friend-name" autocapitalize="none" minlength="3" maxlength="24" placeholder="bob7" required />
          ${role === "start" ? countChoicesMarkup(2, STAMP_DEFAULT_STAMP_COUNT) : ""}
          <p class="form-error" id="identity-error" aria-live="polite"></p>
          <button class="primary-button" type="submit">${role === "start" ? "Start test" : "Find friend"}</button>
        </form>
        <button class="text-button" id="identity-back" type="button">Back</button>
      </section>
    `);
    const counts = this.wireCountChoices(2, STAMP_DEFAULT_STAMP_COUNT);
    this.onClick("identity-back", () => this.renderRoleChoice());
    this.app.querySelector<HTMLFormElement>("#identity-form")?.addEventListener(
      "submit",
      (event) => {
        event.preventDefault();
        const own = normalizeUsername(
          this.valueOf("your-name")
        );
        const friend = normalizeUsername(
          this.valueOf("friend-name")
        );
        const error = this.app.querySelector<HTMLElement>("#identity-error");
        if (!isUsername(own) || !isUsername(friend)) {
          if (error) error.textContent = "Use 3–24 letters, numbers, or underscores.";
          return;
        }
        if (own === friend) {
          if (error) error.textContent = "Use two different names.";
          return;
        }
        this.state = {
          username: own,
          friendUsername: friend,
          role,
          shareCount: counts.shareCount(),
          stampCount: counts.stampCount(),
          books: {}
        };
        saveJson(STATE_KEY, this.state);
        void this.connect();
      }
    );
  }

  private renderContinue(state: TestState): void {
    this.show(`
      <section class="step" aria-labelledby="continue-title">
        <p class="eyebrow">Unfinished test</p>
        <h1 id="continue-title">Continue as ${escapeHtml(state.username)}?</h1>
        <p class="detail">Testing with ${escapeHtml(state.friendUsername)}.</p>
        <button class="primary-button" id="continue-test" type="button">Continue test</button>
        <button class="secondary-button" id="new-test" type="button">Start a new test</button>
      </section>
    `);
    this.onClick("continue-test", () => void this.connect());
    this.onClick("new-test", () => {
      localStorage.removeItem(STATE_KEY);
      this.state = null;
      this.renderRoleChoice();
    });
  }

  private async connect(): Promise<void> {
    const state = this.state;
    if (!state) return;
    await this.run(async () => {
      this.renderWaiting("Opening your test…", "Keep this page open.");
      await this.poll(() => this.authenticate(state.username));
      if (state.conversationId) {
        await this.waitForConversation(state.conversationId);
      } else if (state.role === "start") {
        await this.startConversation();
      } else {
        await this.waitForInvite();
      }
    });
  }

  /**
   * Runs one stretch of the flow. Waits that lose the connection retry on
   * their own; any other error ends on a screen with a Try again button.
   */
  private async run(task: () => Promise<void>): Promise<void> {
    this.flowId += 1;
    this.hideBanner();
    try {
      await task();
    } catch (error) {
      if (error instanceof PollStoppedError) return;
      this.hideBanner();
      this.renderError(readError(error), () => void this.connect());
    }
  }

  private poll<T>(step: () => Promise<T | undefined>): Promise<T> {
    const flowId = this.flowId;
    return repeat(step, {
      intervalMs: POLL_MS,
      maxDelayMs: MAX_POLL_DELAY_MS,
      isStopped: () => this.stopped || flowId !== this.flowId,
      isRetryable,
      retryAfterMs: (error) =>
        error instanceof RelayError ? error.retryAfterMs : undefined,
      onTrouble: () => this.showBanner(),
      onRecovered: () => this.hideBanner()
    });
  }

  private session(): { state: TestState; token: string } {
    if (!this.state || !this.accessToken) {
      throw new Error("This test is not open. Tap Try again.");
    }
    return { state: this.state, token: this.accessToken };
  }

  /** Signs in, first registering this phone if it is new. */
  private async authenticate(username: string): Promise<true> {
    const storageKey = `${CREDENTIALS_PREFIX}${username}`;
    const saved = readJson<SavedCredentials>(storageKey);
    if (saved) {
      const key = await this.loadSavedKey(saved);
      await this.signIn(saved, key);
      return true;
    }
    // A new phone. The pending registration survives a retry, so a reply
    // lost on the way back does not leave the name taken by this same phone.
    if (this.pendingRegistration?.credentials.username !== username) {
      const key = await createDeviceKey(username);
      this.pendingRegistration = {
        credentials: createCredentials(username, key),
        key
      };
    }
    const { credentials, key } = this.pendingRegistration;
    const response = await this.relay.registerUser(credentials);
    if (response.status === 409) {
      try {
        await this.signIn(credentials, key);
      } catch (error) {
        if (isRetryable(error)) throw error;
        this.pendingRegistration = null;
        await deleteDeviceKey(username).catch(() => undefined);
        throw new Error(
          `“${username}” is already used. Go back and choose a new test name.`
        );
      }
    } else {
      if (!response.ok) throw await responseError(response);
      await this.signIn(credentials, key);
    }
    saveJson(storageKey, credentials);
    this.pendingRegistration = null;
    return true;
  }

  /**
   * Finds this phone's key in the browser's key store. A key an older version
   * kept in localStorage moves into the key store first, and the old copy is
   * deleted.
   */
  private async loadSavedKey(saved: SavedCredentials): Promise<DeviceSigningKey> {
    let key = await loadDeviceKey(saved.username);
    if (
      (!key || bytesToBase64(key.publicKey) !== saved.signingPublicKey) &&
      saved.signingSecretKey
    ) {
      const secret = base64ToBytes(saved.signingSecretKey);
      try {
        key = await migrateLegacyKey(saved.username, secret);
      } finally {
        secret.fill(0);
      }
    }
    if (!key || bytesToBase64(key.publicKey) !== saved.signingPublicKey) {
      throw new Error(
        `This phone no longer has the key for “${saved.username}”. Tap Start over and use a new test name.`
      );
    }
    if (saved.signingSecretKey !== undefined || saved.x25519PrivateKey !== undefined) {
      saveJson(`${CREDENTIALS_PREFIX}${saved.username}`, publicCredentials(saved));
    }
    return key;
  }

  private async signIn(
    credentials: BrowserCredentials,
    key: DeviceSigningKey
  ): Promise<void> {
    const challenge = authChallengeSchema.parse(
      await this.relay.postJson("/v1/auth/challenge", {
        username: credentials.username,
        deviceId: credentials.deviceId
      })
    );
    const signature = await key.sign(base64ToBytes(challenge.nonce));
    const verified = authVerifySchema.parse(
      await this.relay.postJson("/v1/auth/verify", {
        challengeId: challenge.challengeId,
        signature: bytesToBase64(signature)
      })
    );
    if (
      verified.auth.username !== credentials.username ||
      verified.auth.deviceId !== credentials.deviceId
    ) {
      throw new Error("The relay signed this phone in as someone else.");
    }
    this.accessToken = verified.accessToken;
    this.userId = verified.auth.userId;
    this.deviceId = credentials.deviceId;
    this.deviceKey = key;
  }

  private async startConversation(): Promise<void> {
    const { state, token } = this.session();
    this.renderWaiting(
      `Waiting for ${escapeHtml(state.friendUsername)}…`,
      "Ask them to choose “I’ll join.”"
    );
    await this.poll(async () => {
      const lookup = await this.relay.get(lookupPath(state.friendUsername), token);
      if (lookup.status === 404) return undefined;
      if (!lookup.ok) throw await responseError(lookup);
      return true;
    });
    const created = conversationSchema.parse(
      await this.relay.postJson(
        "/v1/conversations",
        { recipientUsername: state.friendUsername },
        token
      )
    );
    state.conversationId = created.conversationId;
    saveJson(STATE_KEY, state);
    await this.waitForConversation(created.conversationId);
  }

  private async waitForInvite(): Promise<void> {
    const { state, token } = this.session();
    this.renderWaiting(
      `Waiting for ${escapeHtml(state.friendUsername)}…`,
      "They must tap “Start test.”"
    );
    const invite = await this.poll(async () => {
      const invites = invitesSchema.parse(
        await this.relay.getJson("/v1/conversations/invites", token)
      );
      return invites.invites.find(
        (item) => item.invitedByUsername === state.friendUsername
      );
    });
    await this.relay.postJson(
      `/v1/conversations/${encodeURIComponent(invite.conversationId)}/accept`,
      {},
      token
    );
    state.conversationId = invite.conversationId;
    saveJson(STATE_KEY, state);
    await this.waitForConversation(invite.conversationId);
  }

  private async waitForConversation(conversationId: string): Promise<void> {
    const { state, token } = this.session();
    await this.poll(async () => {
      const status = conversationStatusSchema.parse(
        await this.relay.getJson(
          `/v1/conversations/${encodeURIComponent(conversationId)}`,
          token
        )
      );
      if (status.peerUsername !== state.friendUsername) {
        throw new Error(
          `This conversation is not with ${state.friendUsername}. Start a new test.`
        );
      }
      if (status.status === "active") return true;
      this.renderWaiting(
        `Waiting for ${escapeHtml(state.friendUsername)}…`,
        "Both people must keep this page open."
      );
      return undefined;
    });
    if (!(await this.checkFriendKeys())) return;
    await this.openHome();
  }

  /**
   * Remembers the friend's signing keys the first time this phone sees them.
   * Returns false, after showing a warning, if they changed since.
   */
  private async checkFriendKeys(): Promise<boolean> {
    const { state, token } = this.session();
    const lookup = await this.poll(async () =>
      userLookupSchema.parse(
        await this.relay.getJson(lookupPath(state.friendUsername), token)
      )
    );
    if (lookup.username !== state.friendUsername) {
      throw new Error(`The relay sent keys for someone other than ${state.friendUsername}.`);
    }
    const pins = readFriendPins(state.username);
    const outcome = compareFriendKeys(pins[state.friendUsername] ?? null, lookup, Date.now());
    if (outcome.kind === "changed") {
      this.friend = null;
      this.renderFriendKeyChanged();
      return false;
    }
    if (outcome.kind === "pinned") {
      pins[state.friendUsername] = outcome.pin;
      saveJson(`${FRIEND_KEYS_PREFIX}${state.username}`, pins);
    }
    this.friend = outcome.pin;
    return true;
  }

  /**
   * The main phone's home. It shows the stamp book, and keeps checking for a
   * message from the friend and for a setup either person started.
   */
  private async openHome(): Promise<void> {
    const { state, token } = this.session();
    const conversationId = state.conversationId;
    if (!conversationId) throw new Error("This test has no conversation yet. Tap Try again.");
    if (state.crossOut) {
      this.renderCrossOut(state.crossOut);
      return;
    }
    const flowId = this.flowId;
    // A tap that leaves this screen can land while a check is on its way.
    // The answer must not draw over the new screen.
    const onScreen = () => !this.stopped && flowId === this.flowId;
    const next = await this.poll(async (): Promise<HomeStep | undefined> => {
      const message = await this.findPendingMessage();
      if (message) return { kind: "message", message };
      const active = await this.fetchActiveSetup(conversationId);
      if (active) {
        if (nextOpenSlot(active)) return { kind: "setup", setup: active };
        if (onScreen()) this.renderWaiting("Your stamps are copied.", "Waiting for your friend…");
        return undefined;
      }
      if (state.currentBundleId) {
        const previous = await this.fetchBundle(state.currentBundleId);
        if (previous.state === "failed" || previous.state === "expired") {
          return { kind: "stopped", descriptor: previous };
        }
        if (previous.state === "ready" || previous.state === "consumed") {
          this.setupFinished(previous);
        }
      }
      if (Object.keys(state.books).length === 0) {
        if (state.role === "start") return { kind: "create" };
        if (onScreen()) this.renderWaiting("Your friend is starting…", "Keep this page open.");
        return undefined;
      }
      const listed = stampBookListSchema.parse(
        await this.relay.getJson(
          `/v2/stamp-books?conversationId=${encodeURIComponent(conversationId)}`,
          token
        )
      );
      if (onScreen()) {
        this.renderBook(summarizeStampBooks(state.books, listed.books, this.requireUserId()));
      }
      return undefined;
    });
    switch (next.kind) {
      case "message":
        this.showIncomingMessage(next.message);
        return;
      case "setup":
        await this.showSetup(next.setup);
        return;
      case "stopped":
        this.renderBundleStopped(next.descriptor);
        return;
      case "create":
        await this.makeStamps();
    }
  }

  private async fetchActiveSetup(conversationId: string): Promise<StampBundleSetup | null> {
    const { token } = this.session();
    return activeSetupSchema.parse(
      await this.relay.getJson(
        `/v2/stamp-bundles/active?conversationId=${encodeURIComponent(conversationId)}`,
        token
      )
    ).setup;
  }

  /** Starts a new stamp book, unless one is already being made. */
  private async makeStamps(): Promise<void> {
    const { state, token } = this.session();
    const conversationId = state.conversationId;
    if (!conversationId) throw new Error("This test has no conversation yet. Tap Try again.");
    const active = await this.fetchActiveSetup(conversationId);
    if (active) {
      await this.showSetup(active);
      return;
    }
    const response = createdSetupSchema.parse(
      await this.relay.postJson(
        "/v2/stamp-bundles",
        { conversationId, shareCount: state.shareCount, stampCount: state.stampCount },
        token
      )
    );
    await this.showSetup(
      stampBundleSetupSchema.parse({ ...response, completedShareIndexes: [] })
    );
  }

  private async showSetup(setup: StampBundleSetup): Promise<void> {
    const { state } = this.session();
    const bundleId = setup.descriptor.bundleId;
    const pinned = pinStampBook(knownBook(state.books, bundleId), setup.descriptor, {
      ownUserId: this.requireUserId(),
      friend: this.requireFriend()
    });
    if (!pinned.ok) {
      this.renderStampStopped(
        formatPublicStampLabel(bundleId),
        "Stamp book refused",
        `${pinned.reason} Someone may be trying to trick you.`
      );
      return;
    }
    state.books[bundleId] = pinned.book;
    state.currentBundleId = bundleId;
    saveJson(STATE_KEY, state);
    const slot = nextOpenSlot(setup);
    if (!slot) {
      await this.openHome();
      return;
    }
    this.renderScanner(setup, slot.shareIndex);
  }

  /** The setup this phone helped with is over, and its book is ready. */
  private setupFinished(descriptor: StampBundleDescriptor): void {
    const state = this.state;
    if (!state) return;
    if (!knownBook(state.books, descriptor.bundleId)) {
      // A test saved by an older version, which pinned no books.
      const pinned = pinStampBook(undefined, descriptor, {
        ownUserId: this.requireUserId(),
        friend: this.requireFriend()
      });
      if (pinned.ok) state.books[descriptor.bundleId] = pinned.book;
    }
    delete state.currentBundleId;
    saveJson(STATE_KEY, state);
  }

  private markStampUsed(bundleId: string, stampIndex: number): void {
    const state = this.state;
    const book = state ? knownBook(state.books, bundleId) : undefined;
    if (!state || !book) return;
    if (!book.used.includes(stampIndex)) book.used.push(stampIndex);
    saveJson(STATE_KEY, state);
  }

  private async fetchBundle(bundleId: string): Promise<StampBundleDescriptor> {
    const { token } = this.session();
    return stampBundleDescriptorSchema.parse(
      await this.relay.getJson(
        `/v2/stamp-bundles/${encodeURIComponent(bundleId)}`,
        token
      )
    );
  }

  /** Any waiting message in this conversation. It is checked before it is shown. */
  private async findPendingMessage(): Promise<SignedStampCiphertextMessage | null> {
    const { state, token } = this.session();
    const pending = pendingStampMessagesSchema.parse(
      await this.relay.getJson("/v2/stamp-messages", token)
    );
    return pending.messages.find(
      (message) => message.conversationId === state.conversationId
    ) ?? null;
  }

  /** Shows the letters only if every check passes. */
  private showIncomingMessage(message: SignedStampCiphertextMessage): void {
    const { state } = this.session();
    const check = checkIncomingMessage(message, {
      ownUserId: this.requireUserId(),
      conversationId: state.conversationId ?? "",
      books: state.books,
      friend: this.requireFriend()
    });
    if (check.ok) {
      this.renderReceivedMessage(message);
    } else {
      this.renderMessageRefused(message, check.reason);
    }
  }

  private requireUserId(): string {
    if (!this.userId) throw new Error("This phone is not signed in. Tap Try again.");
    return this.userId;
  }

  private requireFriend(): FriendPin {
    if (!this.friend) throw new Error("Your friend’s keys are not loaded. Tap Try again.");
    return this.friend;
  }

  /** Stops any wait still running behind the screen about to be shown. */
  private stopWaiting(): void {
    this.flowId += 1;
    this.hideBanner();
  }

  private backToBook(): void {
    void this.run(() => this.openHome());
  }

  private renderBook(summary: StampBookSummary): void {
    const key = `book\n${JSON.stringify(summary)}`;
    if (this.screenKey === key) return;
    const friendName = escapeHtml(this.state?.friendUsername ?? "Your friend");
    const canSend = summary.mine.length > 0;
    this.show(`
      <section class="step book-step" aria-labelledby="book-title">
        <p class="eyebrow">Stamp book</p>
        <h1 id="book-title">You can send ${countOf(summary.mine.length, "message")}.</h1>
        <p class="detail">${friendName} can send you ${countOf(summary.friendCount, "message")}.${summary.friendCount > 0 ? " Keep this page open." : ""}</p>
        ${canSend
          ? `<ul class="book-stamps" aria-label="Stamps you send with">${summary.mine
              .map((stamp) => `<li>${stamp.name}</li>`)
              .join("")}</ul>`
          : `<p class="detail">Make more stamps with ${friendName} to send again.</p>`}
        <button class="primary-button" id="${canSend ? "send-next" : "make-more"}" type="button">${canSend ? "Send a message" : "Make more stamps"}</button>
        ${canSend ? `<button class="secondary-button" id="make-more" type="button">Make more stamps</button>` : ""}
        <button class="text-button" id="finish-test" type="button">Finish test</button>
      </section>
    `, key);
    const next = summary.mine[0];
    if (next) {
      this.onClick("send-next", () => {
        this.stopWaiting();
        this.renderSendMessage(next.bundleId, next.stampIndex);
      });
    }
    this.onClick("make-more", () => {
      this.stopWaiting();
      this.renderMoreStamps();
    });
    this.onClick("finish-test", () => {
      this.stopWaiting();
      localStorage.removeItem(STATE_KEY);
      window.location.assign("./");
    });
  }

  private renderMoreStamps(): void {
    const { state } = this.session();
    const friendName = escapeHtml(state.friendUsername);
    this.show(`
      <section class="step form-step" aria-labelledby="more-title">
        <p class="eyebrow">Stamp book</p>
        <h1 id="more-title">Make more stamps.</h1>
        <p class="detail">Do this together. ${friendName} links borrowed phones too.</p>
        <form id="more-form" class="simple-form">
          ${countChoicesMarkup(state.shareCount, state.stampCount)}
          <button class="primary-button" type="submit">Make stamps</button>
        </form>
        <button class="text-button" id="more-back" type="button">Back to stamp book</button>
      </section>
    `);
    const counts = this.wireCountChoices(state.shareCount, state.stampCount);
    this.app.querySelector<HTMLFormElement>("#more-form")?.addEventListener("submit", (event) => {
      event.preventDefault();
      state.shareCount = counts.shareCount();
      state.stampCount = counts.stampCount();
      saveJson(STATE_KEY, state);
      void this.run(() => this.makeStamps());
    });
    this.onClick("more-back", () => this.backToBook());
  }

  private renderSendMessage(bundleId: string, stampIndex: number): void {
    const { state } = this.session();
    const stampName = formatStampName(bundleId, stampIndex);
    const check = checkOutgoingStamp(knownBook(state.books, bundleId), stampIndex, {
      ownUserId: this.requireUserId(),
      friend: this.requireFriend()
    });
    if (!check.ok) {
      this.renderStampStopped(
        stampName,
        "Stamp refused",
        `${check.reason} Someone may be trying to trick you.`
      );
      return;
    }
    this.show(`
      <section class="step message-step" aria-labelledby="send-title">
        <p class="eyebrow">${stampName} · Send</p>
        <h1 id="send-title">Encode with ${stampName}, every part.</h1>
        <p class="detail">On your paper, ${stampName} needs a line from every part you made, each ending in “Send”. If a part is missing or says “Read”, stop.</p>
        <p class="detail">Put this phone out of sight. Write the real message on paper, end it with XX, and encode it.</p>
        <form id="cipher-form" class="cipher-form">
          <label for="ciphertext">Encoded letters only</label>
          <textarea
            id="ciphertext"
            name="ciphertext"
            rows="3"
            maxlength="26"
            autocomplete="off"
            autocapitalize="characters"
            autocorrect="off"
            spellcheck="false"
            aria-describedby="cipher-count cipher-error"
          ></textarea>
          <div class="cipher-meta">
            <span id="cipher-count">0 of 26</span>
            <span class="form-error" id="cipher-error" aria-live="polite"></span>
          </div>
          <button class="primary-button" id="send-message" type="submit" disabled>Send encoded message</button>
        </form>
        <p class="detail">Sibyl fills any unused letters with random ones, so every message looks 26 letters long.</p>
        <p class="privacy-note"><strong>Never type the original message here.</strong></p>
        <button class="text-button" id="says-read" type="button">A part is missing or says “Read”</button>
        <button class="text-button" id="send-back" type="button">Back to stamp book</button>
      </section>
    `);
    const form = this.app.querySelector<HTMLFormElement>("#cipher-form");
    const input = this.app.querySelector<HTMLTextAreaElement>("#ciphertext");
    const count = this.app.querySelector<HTMLElement>("#cipher-count");
    const button = this.app.querySelector<HTMLButtonElement>("#send-message");
    input?.addEventListener("input", () => {
      if (!input) return;
      input.value = normalizeCiphertext(input.value);
      if (count) count.textContent = `${input.value.length} of 26`;
      if (button) button.disabled = input.value.length === 0;
    });
    form?.addEventListener("submit", (event) => {
      event.preventDefault();
      if (input) void this.sendMessage(bundleId, stampIndex, input.value);
    });
    this.onClick("says-read", () => this.stopBook(bundleId));
    this.onClick("send-back", () => this.backToBook());
  }

  /**
   * Paper and this phone disagree about a stamp: a part says Read, or a part
   * has no line for it. The borrowed phones and the relay told different
   * stories, so no stamp of that book is safe to use.
   */
  private stopBook(bundleId: string): void {
    const book = this.state ? knownBook(this.state.books, bundleId) : undefined;
    for (let stampIndex = 0; stampIndex < (book?.stampCount ?? 0); stampIndex += 1) {
      this.markStampUsed(bundleId, stampIndex);
    }
    this.renderStampStopped(
      formatPublicStampLabel(bundleId),
      "Stamp book stopped",
      "Your paper and this phone disagree about this stamp. Someone may have interfered."
    );
  }

  private async sendMessage(
    bundleId: string,
    stampIndex: number,
    rawCiphertext: string
  ): Promise<void> {
    const typed = normalizeCiphertext(rawCiphertext);
    const button = this.app.querySelector<HTMLButtonElement>("#send-message");
    const error = this.app.querySelector<HTMLElement>("#cipher-error");
    if (!typed) {
      if (error) error.textContent = "Enter at least one encoded letter.";
      return;
    }
    if (button) {
      button.disabled = true;
      button.textContent = "Sending…";
    }
    if (error) error.textContent = "";
    try {
      const { state, token } = this.session();
      const key = this.deviceKey;
      if (!key || !this.deviceId) {
        throw new Error("This phone is not signed in. Reload the page and try again.");
      }
      // Every message leaves this phone at the full stamp length so the relay
      // cannot learn how long the real message is.
      const unsigned = unsignedStampCiphertextMessageSchema.parse({
        version: STAMP_PROTOCOL_VERSION,
        messageId: `webmsg_${crypto.randomUUID().replace(/-/g, "")}`,
        conversationId: state.conversationId,
        bundleId,
        stampIndex,
        senderUserId: this.requireUserId(),
        recipientUserId: this.requireFriend().userId,
        ciphertext: padStampCiphertext(typed),
        createdAtMs: Date.now(),
        senderSigningKeyId: this.deviceId
      });
      const signature = await key.sign(encodeStampCiphertextMessageForSigning(unsigned));
      const message = signedStampCiphertextMessageSchema.parse({
        ...unsigned,
        signature: bytesToBase64(signature)
      });
      // The friend refuses anything whose signature fails, so catch a broken
      // browser here rather than on their screen.
      if (!verifyStampCiphertextMessageSignature(message, key.publicKey)) {
        throw new Error("This browser made a bad signature. Try another browser.");
      }
      sentStampMessageSchema.parse(
        await this.relay.postJson("/v2/stamp-messages", message, token)
      );
      this.markStampUsed(bundleId, stampIndex);
      this.askToCrossOut({ direction: "sent", bundleId, stampIndex });
    } catch (sendError) {
      if (button) {
        button.disabled = false;
        button.textContent = "Send encoded message";
      }
      if (error) error.textContent = readError(sendError);
    }
  }

  private renderReceivedMessage(message: SignedStampCiphertextMessage): void {
    const stampName = formatStampName(message.bundleId, message.stampIndex);
    this.show(`
      <section class="step message-step" aria-labelledby="receive-title">
        <p class="eyebrow">${stampName} · New message</p>
        <h1 id="receive-title">Decode with ${stampName}.</h1>
        <div class="encoded-strip" aria-label="Encoded message">${formatCiphertext(message.ciphertext)}</div>
        <p class="detail">Copy these encoded letters. Then put this phone out of sight and decode them on paper with every part of ${stampName}. The message ends at XX. Any letters after that are random filler.</p>
        <button class="primary-button" id="decoded-message" type="button">I decoded it</button>
        <p class="privacy-note"><strong>Never type the decoded message here.</strong></p>
      </section>
    `);
    this.onClick("decoded-message", () => void this.acknowledgeMessage(message));
  }

  private renderMessageRefused(
    message: SignedStampCiphertextMessage,
    reason: string
  ): void {
    const friendName = escapeHtml(this.state?.friendUsername ?? "your friend");
    this.show(`
      <section class="step status-step" aria-labelledby="refused-title">
        <p class="eyebrow error-eyebrow">Message refused</p>
        <h1 id="refused-title">Don’t decode this message.</h1>
        <p class="detail">${escapeHtml(reason)} Someone may be trying to trick you, so this phone will not show its letters.</p>
        <p class="detail">Call ${friendName} from a phone that is not this one and tell them.</p>
        <button class="primary-button" id="discard-message" type="button">Throw it away</button>
      </section>
    `);
    this.onClick("discard-message", () => void this.discardMessage(message, reason));
  }

  private async discardMessage(
    message: SignedStampCiphertextMessage,
    reason: string
  ): Promise<void> {
    const button = this.app.querySelector<HTMLButtonElement>("#discard-message");
    if (button) {
      button.disabled = true;
      button.textContent = "Throwing it away…";
    }
    try {
      const { state, token } = this.session();
      await this.relay.postJson(
        "/v2/stamp-messages/ack",
        { messageId: message.messageId },
        token
      );
      // Stop only the stamp the message named, and only in a book this phone
      // helped make. The book's other stamps still work.
      const book = knownBook(state.books, message.bundleId);
      if (book && message.stampIndex < book.stampCount) {
        this.markStampUsed(message.bundleId, message.stampIndex);
        this.renderStampStopped(
          formatStampName(message.bundleId, message.stampIndex),
          "Stamp stopped",
          "A message on this stamp did not pass the checks."
        );
        return;
      }
      this.backToBook();
    } catch (error) {
      this.renderError(readError(error), () => this.renderMessageRefused(message, reason));
    }
  }

  private async acknowledgeMessage(
    message: SignedStampCiphertextMessage
  ): Promise<void> {
    const button = this.app.querySelector<HTMLButtonElement>("#decoded-message");
    if (button) {
      button.disabled = true;
      button.textContent = "Finishing…";
    }
    try {
      const { token } = this.session();
      await this.relay.postJson(
        "/v2/stamp-messages/ack",
        { messageId: message.messageId },
        token
      );
      this.markStampUsed(message.bundleId, message.stampIndex);
      this.askToCrossOut({
        direction: "received",
        bundleId: message.bundleId,
        stampIndex: message.stampIndex
      });
    } catch (error) {
      this.renderError(readError(error), () => this.renderReceivedMessage(message));
    }
  }

  private askToCrossOut(crossOut: CrossOut): void {
    if (!this.state) return;
    this.state.crossOut = crossOut;
    saveJson(STATE_KEY, this.state);
    this.renderCrossOut(crossOut);
  }

  private renderCrossOut(crossOut: CrossOut): void {
    const stampName = formatStampName(crossOut.bundleId, crossOut.stampIndex);
    this.show(`
      <section class="step status-step" aria-labelledby="done-title">
        <div class="done-mark" aria-hidden="true">✓</div>
        <p class="eyebrow">${crossOut.direction === "sent" ? "Message sent" : "Message decoded"}</p>
        <h1 id="done-title">Cross out ${stampName}.</h1>
        <p class="detail">Cross out that stamp number only, on every part. Never use its numbers again.</p>
        <button class="primary-button" id="crossed-out" type="button">I crossed it out</button>
      </section>
    `);
    this.onClick("crossed-out", () => {
      if (this.state) {
        delete this.state.crossOut;
        saveJson(STATE_KEY, this.state);
      }
      this.backToBook();
    });
  }

  private renderScanner(setup: StampBundleSetup, shareIndex: number): void {
    this.destroyScanner();
    const friendName = escapeHtml(this.state?.friendUsername ?? "Your friend");
    this.show(`
      <section class="scan-step" aria-labelledby="scan-title">
        ${progressMarkup(shareIndex, setup.helperSlots.length)}
        <p class="eyebrow">Part ${shareIndex + 1}</p>
        <h1 id="scan-title">Link your Phone ${shareIndex + 1}.</h1>
        <div class="camera-frame"><video id="camera" playsinline muted></video></div>
        <p class="detail" id="camera-note">${friendName} must link Phone ${shareIndex + 1} too.</p>
        <button class="text-button" id="camera-retry" type="button" hidden>Try camera again</button>
      </section>
    `);
    const video = this.app.querySelector<HTMLVideoElement>("#camera");
    if (!video) return;
    const slot = setup.helperSlots.find((item) => item.shareIndex === shareIndex);
    if (!slot) return;
    this.scanner = new QrScanner(
      video,
      (result) => void this.onHelperScan(result.data, setup, slot.pairId),
      {
        preferredCamera: "environment",
        highlightScanRegion: true,
        highlightCodeOutline: true,
        returnDetailedScanResult: true
      }
    );
    this.scanner.start().catch(() => {
      const note = this.app.querySelector<HTMLElement>("#camera-note");
      const retry = this.app.querySelector<HTMLButtonElement>("#camera-retry");
      if (note) note.textContent = "Camera access was blocked. Allow it in browser settings.";
      if (retry) retry.hidden = false;
    });
    this.onClick("camera-retry", () => void this.scanner?.start());
  }

  private async onHelperScan(
    rawData: string,
    setup: StampBundleSetup,
    pairId: string
  ): Promise<void> {
    if (!this.scanner) return;
    let claim: StampHelperAttachmentClaim;
    try {
      const payload = stampHelperQrPayloadSchema.parse(JSON.parse(rawData));
      this.destroyScanner();
      const { token } = this.session();
      claim = stampHelperAttachmentClaimSchema.parse(
        await this.relay.postJson(
          "/v2/stamp-helpers/attach",
          {
            bundleId: setup.descriptor.bundleId,
            pairId,
            registrationId: payload.registrationId,
            linkCode: createLinkCode()
          },
          token
        )
      );
    } catch (error) {
      this.destroyScanner();
      this.renderError(
        `That QR could not be linked. ${readError(error)}`,
        () => this.backToBook()
      );
      return;
    }
    await this.run(() => this.pollClaim(claim, setup.helperSlots.length));
  }

  private async pollClaim(
    claim: StampHelperAttachmentClaim,
    total: number
  ): Promise<void> {
    const { token } = this.session();
    let shown: StampHelperAttachmentClaimStatus["state"] = "pending";
    this.renderClaim(claim, shown, total);
    const outcome = await this.poll(async (): Promise<ClaimOutcome | undefined> => {
      const status = stampHelperAttachmentClaimStatusSchema.parse(
        await this.relay.getJson(
          `/v2/stamp-helper-claims/${encodeURIComponent(claim.claimId)}`,
          token
        )
      );
      if (status.state !== shown) {
        shown = status.state;
        this.renderClaim(claim, shown, total);
      }
      if (status.state === "completed" || status.state === "expired") {
        return { kind: "claim", state: status.state };
      }
      if (status.state === "approved") {
        // A borrowed phone stops the whole stamp when codes do not match.
        const bundle = await this.fetchBundle(claim.bundleId);
        if (bundle.state === "failed" || bundle.state === "expired") {
          return { kind: "stopped", descriptor: bundle };
        }
      }
      return undefined;
    });
    if (outcome.kind === "stopped") {
      this.renderBundleStopped(outcome.descriptor);
      return;
    }
    if (outcome.state === "expired") {
      this.renderError(
        "That helper link expired.",
        () => this.backToBook()
      );
      return;
    }
    await this.openHome();
  }

  private renderClaim(
    claim: StampHelperAttachmentClaim,
    state: StampHelperAttachmentClaimStatus["state"],
    total: number
  ): void {
    const approved = state === "approved" || state === "completed";
    const friendName = escapeHtml(this.state?.friendUsername ?? "the other person");
    this.show(`
      <section class="step" aria-labelledby="claim-title">
        ${progressMarkup(claim.shareIndex, total)}
        <p class="eyebrow">${approved ? `Phone ${claim.shareIndex + 1} linked` : "Say these digits"}</p>
        <h1 id="claim-title">${approved ? "Compare codes, then put this phone away." : "Show this code to the borrowed phone."}</h1>
        ${approved
          ? `<div class="pulse-mark" aria-hidden="true"><span></span></div><p class="detail">After ${friendName} links Phone ${claim.shareIndex + 1}, the borrowed phone shows a check code. Call ${friendName} from a phone that is not this one, and compare codes on the borrowed phones.</p><p class="detail">Then put this phone face down in a bag or another room before the numbers appear. Come back for it when the borrowed phone says Done.</p>`
          : `<div class="link-code" aria-label="Link code ${claim.linkCode}">${claim.linkCode.slice(0, 3)} ${claim.linkCode.slice(3)}</div><p class="detail">A photograph of its QR is not enough.</p>`}
      </section>
    `);
  }

  private renderBundleStopped(descriptor: StampBundleDescriptor): void {
    const failed = descriptor.state === "failed";
    this.renderStampStopped(
      formatPublicStampLabel(descriptor.bundleId),
      failed ? "Stamp book stopped" : "Time ran out",
      failed
        ? "A check code did not match, or a borrowed phone stopped the setup. Someone may have interfered."
        : "These stamps were not finished in time.",
      descriptor.bundleId
    );
  }

  /**
   * `unfinishedBundleId` names a setup that stopped before its book was
   * ready. This phone forgets it, so a new setup can take its place.
   */
  private renderStampStopped(
    stampLabel: string,
    eyebrow: string,
    reason: string,
    unfinishedBundleId?: string
  ): void {
    const state = this.state;
    const booksLeft = state
      ? Object.keys(state.books).some((bundleId) => bundleId !== unfinishedBundleId)
      : false;
    const action = booksLeft
      ? "Back to stamp book"
      : state?.role === "start"
        ? "Make new stamps"
        : "Wait for new stamps";
    this.show(`
      <section class="step status-step" aria-labelledby="stopped-title">
        <p class="eyebrow error-eyebrow">${escapeHtml(eyebrow)}</p>
        <h1 id="stopped-title">Don’t use ${stampLabel}.</h1>
        <p class="detail">${escapeHtml(reason)}</p>
        <p class="detail">Cross out every part of ${stampLabel} you wrote. Ask your friend to do the same.</p>
        <button class="primary-button" id="stopped-continue" type="button">${action}</button>
      </section>
    `);
    this.onClick("stopped-continue", () => {
      if (state && unfinishedBundleId) {
        delete state.books[unfinishedBundleId];
        if (state.currentBundleId === unfinishedBundleId) delete state.currentBundleId;
        saveJson(STATE_KEY, state);
      }
      this.backToBook();
    });
  }

  private renderFriendKeyChanged(): void {
    const friendName = escapeHtml(this.state?.friendUsername ?? "your friend");
    this.show(`
      <section class="step status-step" aria-labelledby="key-title">
        <p class="eyebrow error-eyebrow">Friend’s phone changed</p>
        <h1 id="key-title">Stop this test.</h1>
        <p class="detail">${friendName}’s phone key is not the one this phone saw first. Someone may be pretending to be ${friendName}.</p>
        <p class="detail">Call ${friendName} from a phone that is not this one. Don’t use any stamp or message from this test.</p>
        <button class="secondary-button" id="key-new-test" type="button">Start a new test</button>
      </section>
    `);
    this.onClick("key-new-test", () => {
      localStorage.removeItem(STATE_KEY);
      this.state = null;
      this.renderRoleChoice();
    });
  }

  private renderWaiting(title: string, detail: string): void {
    // Waits check the relay every few seconds. Redrawing the same screen each
    // time would reset what a screen reader is reading.
    const key = `wait\n${title}\n${detail}`;
    if (this.screenKey === key) return;
    this.show(`
      <section class="step status-step" aria-labelledby="wait-title">
        <div class="pulse-mark" aria-hidden="true"><span></span></div>
        <p class="eyebrow">Making paper stamps</p>
        <h1 id="wait-title">${title}</h1>
        <p class="detail">${detail}</p>
      </section>
    `, key);
  }

  private renderError(message: string, retry: () => void): void {
    this.show(`
      <section class="step status-step" aria-labelledby="error-title">
        <p class="eyebrow error-eyebrow">Couldn’t continue</p>
        <h1 id="error-title">Try that again.</h1>
        <p class="detail">${escapeHtml(message)}</p>
        <button class="primary-button" id="retry-action" type="button">Try again</button>
        <button class="text-button" id="reset-action" type="button">Start over</button>
      </section>
    `);
    this.onClick("retry-action", retry);
    this.onClick("reset-action", () => {
      localStorage.removeItem(STATE_KEY);
      this.state = null;
      this.renderRoleChoice();
    });
  }

  /**
   * Draws a screen. A `key` lets screens that are redrawn on every check skip
   * drawing the same thing again, which would reset what a screen reader is
   * reading.
   */
  private show(content: string, key: string | null = null): void {
    this.screenKey = key;
    this.app.innerHTML = shell(content);
  }

  /** The parts and stamps counters drawn by countChoicesMarkup. */
  private wireCountChoices(
    shareCount: number,
    stampCount: number
  ): { shareCount: () => number; stampCount: () => number } {
    return {
      shareCount: this.wireCounter("helpers", "helper-count", 2, 10, shareCount),
      stampCount: this.wireCounter(
        "stamps",
        "stamp-count",
        STAMP_MIN_STAMP_COUNT,
        STAMP_MAX_STAMP_COUNT,
        stampCount
      )
    };
  }

  private wireCounter(
    name: string,
    countId: string,
    min: number,
    max: number,
    initial: number
  ): () => number {
    let value = initial;
    const shown = this.app.querySelector<HTMLElement>(`#${countId}`);
    const change = (step: number) => {
      value = Math.min(max, Math.max(min, value + step));
      if (shown) shown.textContent = String(value);
    };
    this.onClick(`fewer-${name}`, () => change(-1));
    this.onClick(`more-${name}`, () => change(1));
    return () => value;
  }

  private showBanner(): void {
    this.banner.hidden = false;
  }

  private hideBanner(): void {
    this.banner.hidden = true;
  }

  private valueOf(id: string): string {
    return this.app.querySelector<HTMLInputElement>(`#${id}`)?.value ?? "";
  }

  private onClick(id: string, action: () => void): void {
    this.app.querySelector<HTMLElement>(`#${id}`)?.addEventListener("click", action);
  }

  private destroyScanner(): void {
    this.scanner?.stop();
    this.scanner?.destroy();
    this.scanner = null;
  }

  private destroy(): void {
    this.stopped = true;
    this.destroyScanner();
  }
}

/** A relay reply that was not a success. */
class RelayError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly retryAfterMs?: number
  ) {
    super(message);
    this.name = "RelayError";
  }
}

/** The request never got an answer. */
class RelayNetworkError extends Error {
  constructor() {
    super("Can’t reach Sibyl. Check the connection and try again.");
    this.name = "RelayNetworkError";
  }
}

function isRetryable(error: unknown): boolean {
  if (error instanceof RelayNetworkError) return true;
  return error instanceof RelayError && (error.status >= 500 || error.status === 429);
}

class BrowserRelayClient {
  constructor(private readonly baseUrl: string) {}

  registerUser(credentials: BrowserCredentials): Promise<Response> {
    return this.send(`${this.baseUrl}/v1/users/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        username: credentials.username,
        deviceId: credentials.deviceId,
        signingPublicKey: credentials.signingPublicKey,
        x25519PublicKey: credentials.x25519PublicKey
      })
    });
  }

  get(path: string, token?: string): Promise<Response> {
    return this.send(`${this.baseUrl}${path}`, {
      headers: token ? { authorization: `Bearer ${token}` } : undefined
    });
  }

  async getJson(path: string, token?: string): Promise<unknown> {
    const response = await this.get(path, token);
    if (!response.ok) throw await responseError(response);
    return response.json();
  }

  async postJson(path: string, body: unknown, token?: string): Promise<unknown> {
    const response = await this.send(`${this.baseUrl}${path}`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        ...(token ? { authorization: `Bearer ${token}` } : {})
      },
      body: JSON.stringify(body)
    });
    if (!response.ok) throw await responseError(response);
    return response.json();
  }

  private async send(url: string, init: RequestInit): Promise<Response> {
    try {
      return await fetch(url, init);
    } catch {
      throw new RelayNetworkError();
    }
  }
}

function createConnectionBanner(): HTMLElement {
  const banner = document.createElement("div");
  banner.className = "connection-banner";
  banner.setAttribute("role", "status");
  banner.textContent = "Can’t reach Sibyl. Trying again…";
  banner.hidden = true;
  document.body.append(banner);
  return banner;
}

function nextOpenSlot(setup: StampBundleSetup): StampBundleSetup["helperSlots"][number] | undefined {
  const complete = new Set(setup.completedShareIndexes);
  return [...setup.helperSlots]
    .sort((a, b) => a.shareIndex - b.shareIndex)
    .find((item) => !complete.has(item.shareIndex));
}

function lookupPath(username: string): string {
  return `/v1/users/lookup?username=${encodeURIComponent(username)}`;
}

function readFriendPins(username: string): Record<string, FriendPin> {
  const raw = localStorage.getItem(`${FRIEND_KEYS_PREFIX}${username}`);
  if (!raw) return {};
  try {
    return friendPinsSchema.parse(JSON.parse(raw));
  } catch {
    throw new Error(
      "This phone’s saved keys for your friends are damaged. Start over with new test names."
    );
  }
}

function countChoicesMarkup(shareCount: number, stampCount: number): string {
  return `
    <fieldset class="helper-choice">
      <legend>Helper phones per person</legend>
      <button type="button" id="fewer-helpers" aria-label="Use one fewer helper">−</button>
      <strong id="helper-count">${shareCount}</strong>
      <button type="button" id="more-helpers" aria-label="Use one more helper">+</button>
    </fieldset>
    <fieldset class="helper-choice">
      <legend>Stamps to make</legend>
      <button type="button" id="fewer-stamps" aria-label="Make one fewer stamp">−</button>
      <strong id="stamp-count">${stampCount}</strong>
      <button type="button" id="more-stamps" aria-label="Make one more stamp">+</button>
    </fieldset>
  `;
}

/** "1 message", "3 messages" */
function countOf(count: number, noun: string): string {
  return `${count} ${noun}${count === 1 ? "" : "s"}`;
}

/** The saved test, if any. A test saved by an older version gets the new fields. */
function readTestState(): TestState | null {
  const saved = readJson<Partial<TestState>>(STATE_KEY);
  if (!saved?.username || !saved.friendUsername || !saved.role) return null;
  const books = knownStampBooksSchema.safeParse(saved.books ?? {});
  const crossOut = crossOutSchema.safeParse(saved.crossOut);
  const state: TestState = {
    username: saved.username,
    friendUsername: saved.friendUsername,
    role: saved.role,
    shareCount: saved.shareCount ?? 2,
    stampCount: saved.stampCount ?? STAMP_DEFAULT_STAMP_COUNT,
    books: books.success ? books.data : {}
  };
  if (saved.conversationId) state.conversationId = saved.conversationId;
  if (saved.currentBundleId) state.currentBundleId = saved.currentBundleId;
  if (crossOut.success) state.crossOut = crossOut.data;
  return state;
}

function progressMarkup(shareIndex: number, total: number): string {
  return `
    <div class="setup-progress" aria-label="Borrowed phone ${shareIndex + 1} of ${total}">
      <span>Phone ${shareIndex + 1} of ${total}</span>
      <div>${Array.from({ length: total }, (_, index) =>
        `<i class="${index < shareIndex ? "complete" : ""}"></i>`
      ).join("")}</div>
    </div>
  `;
}

function shell(content: string): string {
  return `
    <main class="shell">
      <header class="wordmark"><span>S</span> Sibyl</header>
      ${content}
      <footer>Main phones never receive the paper numbers.</footer>
    </main>
  `;
}

function createCredentials(
  username: string,
  key: DeviceSigningKey
): BrowserCredentials {
  // The relay still asks every device for an X25519 key. Stamps never use
  // it, so the private half is thrown away at once.
  const x25519 = generateX25519KeyPair();
  x25519.privateKey.fill(0);
  return {
    username,
    deviceId: `web_${crypto.randomUUID().replace(/-/g, "")}`,
    signingPublicKey: bytesToBase64(key.publicKey),
    x25519PublicKey: bytesToBase64(x25519.publicKey)
  };
}

function publicCredentials(saved: SavedCredentials): BrowserCredentials {
  return {
    username: saved.username,
    deviceId: saved.deviceId,
    signingPublicKey: saved.signingPublicKey,
    x25519PublicKey: saved.x25519PublicKey
  };
}

function createLinkCode(): string {
  const limit = Math.floor(0x1_0000_0000 / 1_000_000) * 1_000_000;
  let value = limit;
  while (value >= limit) {
    const bytes = randomBytes(4);
    value = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(0, false);
    bytes.fill(0);
  }
  return String(value % 1_000_000).padStart(6, "0");
}

async function responseError(response: Response): Promise<RelayError> {
  const retryAfter = Number(response.headers.get("retry-after"));
  const retryAfterMs = Number.isFinite(retryAfter) && retryAfter > 0
    ? retryAfter * 1_000
    : undefined;
  try {
    const payload = (await response.json()) as { error?: string };
    return new RelayError(
      payload.error || `Request failed (${response.status})`,
      response.status,
      retryAfterMs
    );
  } catch {
    return new RelayError(`Request failed (${response.status})`, response.status, retryAfterMs);
  }
}

function normalizeUsername(value: string): string {
  return value.trim().toLowerCase();
}

function isUsername(value: string): boolean {
  return /^[a-z0-9_]{3,24}$/.test(value);
}

function normalizeCiphertext(value: string): string {
  return value.toUpperCase().replace(/[^A-Z]/g, "").slice(0, 26);
}

function formatCiphertext(value: string): string {
  return value.match(/.{1,4}/g)?.join(" ") ?? "";
}

function saveJson(key: string, value: unknown): void {
  localStorage.setItem(key, JSON.stringify(value));
}

function readJson<T>(key: string): T | null {
  try {
    const value = localStorage.getItem(key);
    return value ? (JSON.parse(value) as T) : null;
  } catch {
    return null;
  }
}

function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

function base64ToBytes(value: string): Uint8Array {
  return Uint8Array.from(atob(value), (character) => character.charCodeAt(0));
}

function readError(error: unknown): string {
  return error instanceof Error ? error.message : "The connection failed.";
}

function escapeHtml(value: string): string {
  return value.replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    "'": "&#39;",
    '"': "&quot;"
  })[character]!);
}
