import { STAMP_MAX_STAMP_COUNT } from "./constants.js";
import { formatPublicStampLabel } from "./label.js";
import type { StampHelperRole } from "./types.js";

/** What a person does with one stamp of a book. */
export type StampUse = "send" | "read";

/** The two people of a stamp book, as the setup named them. */
export interface StampBookPeople {
  initiatorUserId: string;
  recipientUserId: string;
}

export interface StampDirection {
  senderUserId: string;
  recipientUserId: string;
}

/**
 * The one rule for which way a stamp carries its message. Stamp index i of a
 * book (shown to people as #i+1) is for a message from the person who started
 * the setup to the other person when i is even, and back when i is odd.
 *
 * Borrowed phones apply it to the role they latched, the relay applies it
 * when it accepts a message, and the main phone applies it when it picks or
 * checks a stamp. Never decide a stamp's direction any other way.
 */
export function stampSenderRole(stampIndex: number): StampHelperRole {
  assertStampIndex(stampIndex);
  return stampIndex % 2 === 0 ? "initiator" : "recipient";
}

/** Whether the person on `ownRole`'s side sends or reads with a stamp. */
export function stampUseFor(ownRole: StampHelperRole, stampIndex: number): StampUse {
  return stampSenderRole(stampIndex) === ownRole ? "send" : "read";
}

/** Who sends and who reads with one stamp of a book. */
export function stampDirection(
  book: StampBookPeople,
  stampIndex: number
): StampDirection {
  return stampSenderRole(stampIndex) === "initiator"
    ? { senderUserId: book.initiatorUserId, recipientUserId: book.recipientUserId }
    : { senderUserId: book.recipientUserId, recipientUserId: book.initiatorUserId };
}

/** The name people write and read: "STAMP K7M2QX #1" for stamp index 0. */
export function formatStampName(bundleId: string, stampIndex: number): string {
  assertStampIndex(stampIndex);
  return `${formatPublicStampLabel(bundleId)} #${stampIndex + 1}`;
}

function assertStampIndex(stampIndex: number): void {
  if (
    !Number.isInteger(stampIndex) ||
    stampIndex < 0 ||
    stampIndex >= STAMP_MAX_STAMP_COUNT
  ) {
    throw new Error("Stamp index is out of range");
  }
}
