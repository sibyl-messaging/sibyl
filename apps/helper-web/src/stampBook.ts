// The stamp books this main phone helped make. A book is saved the first time
// the phone sees its setup. After that the phone trusts its own copy, never
// the relay, for who is in the book, how many stamps it has, and which stamps
// this phone already used.

import {
  STAMP_MAX_STAMP_COUNT,
  STAMP_MIN_STAMP_COUNT,
  formatStampName,
  stampDirection,
  type StampBook,
  type StampBundleDescriptor
} from "@sibyl/protocol";
import { z } from "zod";

import type { FriendPin } from "./friendKeys.js";

export interface KnownStampBook {
  bundleId: string;
  initiatorUserId: string;
  recipientUserId: string;
  stampCount: number;
  /** Stamp indexes this phone sent with, read with, or stopped. */
  used: number[];
}

const stampIndexSchema = z.number().int().min(0).max(STAMP_MAX_STAMP_COUNT - 1);

export const knownStampBookSchema = z.object({
  bundleId: z.string().min(1),
  initiatorUserId: z.string().min(1),
  recipientUserId: z.string().min(1),
  stampCount: z.number().int().min(STAMP_MIN_STAMP_COUNT).max(STAMP_MAX_STAMP_COUNT),
  used: z.array(stampIndexSchema)
});

export const knownStampBooksSchema = z.record(z.string(), knownStampBookSchema);

export type KnownStampBooks = Record<string, KnownStampBook>;

export function knownBook(
  books: Readonly<KnownStampBooks>,
  bundleId: string
): KnownStampBook | undefined {
  return Object.hasOwn(books, bundleId) ? books[bundleId] : undefined;
}

export type BookPinOutcome =
  | { ok: true; book: KnownStampBook }
  | { ok: false; reason: string };

/**
 * Checks a setup before this phone helps make it. The first time, the book is
 * pinned. Later, any change to the people or the number of stamps is refused.
 */
export function pinStampBook(
  existing: KnownStampBook | undefined,
  descriptor: StampBundleDescriptor,
  expected: { ownUserId: string; friend: FriendPin }
): BookPinOutcome {
  const people = [descriptor.initiatorUserId, descriptor.recipientUserId];
  if (
    descriptor.initiatorUserId === descriptor.recipientUserId ||
    !people.includes(expected.ownUserId) ||
    !people.includes(expected.friend.userId)
  ) {
    return {
      ok: false,
      reason: `This stamp book is not between you and ${expected.friend.username}.`
    };
  }
  if (!existing) {
    return {
      ok: true,
      book: {
        bundleId: descriptor.bundleId,
        initiatorUserId: descriptor.initiatorUserId,
        recipientUserId: descriptor.recipientUserId,
        stampCount: descriptor.stampCount,
        used: []
      }
    };
  }
  if (
    existing.bundleId !== descriptor.bundleId ||
    existing.initiatorUserId !== descriptor.initiatorUserId ||
    existing.recipientUserId !== descriptor.recipientUserId ||
    existing.stampCount !== descriptor.stampCount
  ) {
    return { ok: false, reason: "This stamp book changed after this phone first saw it." };
  }
  return { ok: true, book: existing };
}

export interface BookStamp {
  bundleId: string;
  stampIndex: number;
  /** "STAMP K7M2QX #1" */
  name: string;
}

export interface StampBookSummary {
  /** Unused stamps this person sends with, oldest book first. */
  mine: BookStamp[];
  /** How many unused stamps the friend sends with. */
  friendCount: number;
}

/**
 * What the stamp book screen shows. Only books this phone pinned count, and
 * each stamp's direction comes from the pinned copy. A stamp counts as unused
 * only if neither the relay nor this phone has used it.
 */
export function summarizeStampBooks(
  known: Readonly<KnownStampBooks>,
  listed: StampBook[],
  ownUserId: string
): StampBookSummary {
  const mine: BookStamp[] = [];
  let friendCount = 0;
  for (const listedBook of listed) {
    const book = knownBook(known, listedBook.descriptor.bundleId);
    if (!book) continue;
    for (let stampIndex = 0; stampIndex < book.stampCount; stampIndex += 1) {
      const onRelay = listedBook.stamps.find((stamp) => stamp.stampIndex === stampIndex);
      if (!onRelay || onRelay.used || book.used.includes(stampIndex)) continue;
      if (stampDirection(book, stampIndex).senderUserId === ownUserId) {
        mine.push({
          bundleId: book.bundleId,
          stampIndex,
          name: formatStampName(book.bundleId, stampIndex)
        });
      } else {
        friendCount += 1;
      }
    }
  }
  return { mine, friendCount };
}
