// Each main phone remembers the friend's signing keys the first time it sees
// them and refuses any message that does not match. A relay that turns
// against its users later cannot slip in a message of its own, and a key that
// changes after the first contact stops the test instead of being trusted.

import {
  base64ToBytes,
  bytesToBase64,
  stampDirection,
  verifyStampCiphertextMessageSignature,
  type SignedStampCiphertextMessage
} from "@sibyl/protocol";
import { z } from "zod";

import { knownBook, type KnownStampBook, type KnownStampBooks } from "./stampBook.js";

const ED25519_PUBLIC_KEY_BYTES = 32;

export const userLookupSchema = z.object({
  id: z.string().min(1),
  username: z.string().min(1),
  status: z.string(),
  devices: z.array(
    z.object({
      id: z.string().min(1),
      signingPublicKey: z.string().min(1)
    })
  )
});

export type UserLookup = z.infer<typeof userLookupSchema>;

export interface FriendPin {
  username: string;
  userId: string;
  devices: Array<{ id: string; signingPublicKey: string }>;
  pinnedAtMs: number;
}

export const friendPinSchema = z.object({
  username: z.string().min(1),
  userId: z.string().min(1),
  devices: z
    .array(z.object({ id: z.string().min(1), signingPublicKey: z.string().min(1) }))
    .min(1),
  pinnedAtMs: z.number().int().positive()
});

export type PinOutcome =
  | { kind: "pinned"; pin: FriendPin }
  | { kind: "unchanged"; pin: FriendPin }
  | { kind: "changed"; pin: FriendPin };

/**
 * Compares what the relay says now with what this phone saw first. Any
 * difference counts as a change: in this prototype a test name belongs to one
 * browser, so a friend's keys never change honestly.
 */
export function compareFriendKeys(
  existing: FriendPin | null,
  lookup: UserLookup,
  nowMs: number
): PinOutcome {
  const devices = lookup.devices
    .map((device) => ({ id: device.id, signingPublicKey: device.signingPublicKey }))
    .sort((left, right) => left.id.localeCompare(right.id));
  if (devices.length === 0 || !devices.every((device) => isSigningKey(device.signingPublicKey))) {
    throw new Error("The relay sent a damaged key for your friend.");
  }
  if (!existing) {
    return {
      kind: "pinned",
      pin: { username: lookup.username, userId: lookup.id, devices, pinnedAtMs: nowMs }
    };
  }
  const pinned = [...existing.devices].sort((left, right) => left.id.localeCompare(right.id));
  const same =
    existing.userId === lookup.id &&
    existing.username === lookup.username &&
    pinned.length === devices.length &&
    pinned.every(
      (device, index) =>
        device.id === devices[index]!.id &&
        device.signingPublicKey === devices[index]!.signingPublicKey
    );
  return { kind: same ? "unchanged" : "changed", pin: existing };
}

export interface IncomingMessageExpectations {
  ownUserId: string;
  conversationId: string;
  /** The stamp books this phone helped make. Messages on any other book are refused. */
  books: Readonly<KnownStampBooks>;
  friend: FriendPin;
}

export type MessageCheck = { ok: true } | { ok: false; reason: string };

/** Everything the receiver checks before it shows any letters. */
export function checkIncomingMessage(
  message: SignedStampCiphertextMessage,
  expected: IncomingMessageExpectations
): MessageCheck {
  if (message.conversationId !== expected.conversationId) {
    return refuse("It belongs to a different conversation.");
  }
  if (message.recipientUserId !== expected.ownUserId) {
    return refuse("It was not sent to you.");
  }
  if (message.senderUserId !== expected.friend.userId) {
    return refuse(`It does not come from ${expected.friend.username}.`);
  }
  const book = knownBook(expected.books, message.bundleId);
  if (!book) {
    return refuse("It uses a stamp this phone did not help make.");
  }
  if (message.stampIndex >= book.stampCount) {
    return refuse("It uses a stamp number that is not in the stamp book.");
  }
  const direction = stampDirection(book, message.stampIndex);
  if (
    direction.senderUserId !== expected.friend.userId ||
    direction.recipientUserId !== expected.ownUserId
  ) {
    return refuse("It uses a stamp that only you send with.");
  }
  if (book.used.includes(message.stampIndex)) {
    return refuse("It uses a stamp that is already crossed out.");
  }
  const device = expected.friend.devices.find(
    (item) => item.id === message.senderSigningKeyId
  );
  if (!device) {
    return refuse(`It was signed by a phone ${expected.friend.username} never used.`);
  }
  if (!verifyStampCiphertextMessageSignature(message, base64ToBytes(device.signingPublicKey))) {
    return refuse(`Its signature does not match ${expected.friend.username}’s phone.`);
  }
  return { ok: true };
}

export interface OutgoingStampExpectations {
  ownUserId: string;
  friend: FriendPin;
}

/** The sender's check before this phone asks anyone to encode with a stamp. */
export function checkOutgoingStamp(
  book: KnownStampBook | undefined,
  stampIndex: number,
  expected: OutgoingStampExpectations
): MessageCheck {
  if (!book) {
    return refuse("This is not a stamp this phone helped make.");
  }
  if (!Number.isInteger(stampIndex) || stampIndex < 0 || stampIndex >= book.stampCount) {
    return refuse("This stamp number is not in the stamp book.");
  }
  const direction = stampDirection(book, stampIndex);
  if (direction.senderUserId !== expected.ownUserId) {
    return refuse(`This stamp is for ${expected.friend.username} to send with, not you.`);
  }
  if (direction.recipientUserId !== expected.friend.userId) {
    return refuse(`This stamp was not made with ${expected.friend.username}.`);
  }
  if (book.used.includes(stampIndex)) {
    return refuse("This stamp is already crossed out.");
  }
  return { ok: true };
}

function refuse(reason: string): MessageCheck {
  return { ok: false, reason };
}

function isSigningKey(value: string): boolean {
  try {
    const bytes = base64ToBytes(value);
    return bytes.length === ED25519_PUBLIC_KEY_BYTES && bytesToBase64(bytes) === value;
  } catch {
    return false;
  }
}
