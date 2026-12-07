import {
  formatStampName,
  stampUseFor,
  type StampHelperRole,
  type StampHelperStatus,
  type StampShare,
  type StampUse
} from "@sibyl/protocol";
import type { PairingAction } from "@sibyl/protocol/helper";

/** One stamp of the book, as this borrowed phone shows it. */
export interface StampLine {
  /** "STAMP K7M2QX #1" */
  name: string;
  /** 1-based, as written on paper. */
  part: number;
  use: StampUse;
  values: StampShare;
}

/**
 * Labels every line this phone released. `role` must be the role the phone
 * latched (HelperPairing returns it with the lines), never one read from a
 * later status: the check code covers the latched role, so both people's
 * phones agree on who sends with each stamp.
 */
export function stampLines(
  stamps: StampShare[],
  role: StampHelperRole,
  bundleId: string,
  shareIndex: number
): StampLine[] {
  return stamps.map((values, stampIndex) => ({
    name: formatStampName(bundleId, stampIndex),
    part: shareIndex + 1,
    use: stampUseFor(role, stampIndex),
    values
  }));
}

/** What the person writes above the numbers: "STAMP K7M2QX #1 · Part 1 · Send". */
export function paperHeading(line: StampLine): string {
  return `${line.name} · Part ${line.part} · ${line.use === "send" ? "Send" : "Read"}`;
}

export function useSentence(use: StampUse): string {
  return use === "send" ? "You send with this" : "You read with this";
}

/**
 * Before a main phone links this phone to a stamp book, the relay cannot say
 * how many stamps it makes, so there is no HelperPairing yet. Only the scan
 * and code steps can happen then.
 */
export function beforeLinked(status: StampHelperStatus, nowMs: number): PairingAction {
  if (nowMs >= status.expiresAtMs) {
    return { type: "failed", failure: "expired", detail: "This stamp setup ran out of time." };
  }
  if (status.state === "waiting_for_scan") {
    return { type: "wait", stage: "scan" };
  }
  if (status.state === "waiting_for_code") {
    return { type: "wait", stage: "code" };
  }
  return { type: "failed", failure: "tampered", detail: "The relay left out part of the setup." };
}
