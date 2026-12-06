import { sha256 } from "@noble/hashes/sha2.js";

import { utf8ToBytes } from "../utils/encoding.js";
import { encodeStampShareContext } from "./canonical.js";
import {
  CHECK_CODE_DIGITS,
  CHECK_COMMITMENT_BYTES,
  CHECK_EXPORT_BYTES,
  CHECK_NONCE_BYTES,
  HELPER_ENCAPSULATION_BYTES,
  HELPER_PUBLIC_KEY_BYTES
} from "./constants.js";
import type { StampShareContext } from "./types.js";

const COMMITMENT_LABEL = utf8ToBytes("sibyl/check-commit/v3");
const CHECK_CODE_LABEL = utf8ToBytes("sibyl/check-code/v3");
const CHECK_CODE_MODULUS = 10n ** BigInt(CHECK_CODE_DIGITS);

/**
 * Length-prefixes every field (4-byte big-endian length, then the bytes) so
 * that no two different field lists can produce the same hash input.
 */
export function encodeLengthPrefixed(...fields: Uint8Array[]): Uint8Array {
  const total = fields.reduce((sum, field) => sum + 4 + field.length, 0);
  const output = new Uint8Array(total);
  const view = new DataView(output.buffer);
  let offset = 0;
  for (const field of fields) {
    view.setUint32(offset, field.length, false);
    offset += 4;
    output.set(field, offset);
    offset += field.length;
  }
  return output;
}

function requireLength(value: Uint8Array, length: number, name: string): void {
  if (value.length !== length) {
    throw new Error(`${name} must be ${length} bytes`);
  }
}

/** The commitment a borrowed phone publishes before it learns anything. */
export function computeCheckCommitment(
  publicKey: Uint8Array,
  nonce: Uint8Array
): Uint8Array {
  requireLength(publicKey, HELPER_PUBLIC_KEY_BYTES, "Helper public key");
  requireLength(nonce, CHECK_NONCE_BYTES, "Check nonce");
  return sha256(encodeLengthPrefixed(COMMITMENT_LABEL, publicKey, nonce));
}

export function verifyCheckCommitment(
  publicKey: Uint8Array,
  nonce: Uint8Array,
  commitment: Uint8Array
): boolean {
  if (
    publicKey.length !== HELPER_PUBLIC_KEY_BYTES ||
    nonce.length !== CHECK_NONCE_BYTES ||
    commitment.length !== CHECK_COMMITMENT_BYTES
  ) {
    return false;
  }
  return bytesEqual(computeCheckCommitment(publicKey, nonce), commitment);
}

export interface CheckCodeTranscript {
  context: StampShareContext;
  initiatorPublicKey: Uint8Array;
  recipientPublicKey: Uint8Array;
  encapsulation: Uint8Array;
  initiatorNonce: Uint8Array;
  recipientNonce: Uint8Array;
  /** A separate HPKE export, so the code also covers the shared secret. */
  checkExport: Uint8Array;
}

export function encodeCheckCodeTranscript(input: CheckCodeTranscript): Uint8Array {
  requireLength(input.initiatorPublicKey, HELPER_PUBLIC_KEY_BYTES, "Initiator public key");
  requireLength(input.recipientPublicKey, HELPER_PUBLIC_KEY_BYTES, "Recipient public key");
  requireLength(input.encapsulation, HELPER_ENCAPSULATION_BYTES, "Encapsulation");
  requireLength(input.initiatorNonce, CHECK_NONCE_BYTES, "Initiator nonce");
  requireLength(input.recipientNonce, CHECK_NONCE_BYTES, "Recipient nonce");
  requireLength(input.checkExport, CHECK_EXPORT_BYTES, "Check export");
  const contextBytes = encodeStampShareContext(input.context);
  return encodeLengthPrefixed(
    CHECK_CODE_LABEL,
    sha256(contextBytes),
    input.initiatorPublicKey,
    input.recipientPublicKey,
    input.encapsulation,
    input.initiatorNonce,
    input.recipientNonce,
    input.checkExport
  );
}

/**
 * Six digits both people read aloud and compare. A relay or hacked main phone
 * that swapped keys gets one guess in a million per part, because each
 * phone's nonce is committed before and revealed after the exchange is fixed.
 */
export function deriveCheckCode(input: CheckCodeTranscript): string {
  const transcript = encodeCheckCodeTranscript(input);
  const digest = sha256(transcript);
  transcript.fill(0);
  const view = new DataView(digest.buffer, digest.byteOffset, digest.byteLength);
  const value = view.getBigUint64(0, false) % CHECK_CODE_MODULUS;
  digest.fill(0);
  return value.toString().padStart(CHECK_CODE_DIGITS, "0");
}

/** "482913" becomes "482 913". */
export function formatCheckCode(code: string): string {
  if (!/^\d{6}$/.test(code)) {
    throw new Error("A check code has six digits");
  }
  return `${code.slice(0, 3)} ${code.slice(3)}`;
}

/** Keeps only digits from what a person typed. */
export function normalizeTypedCheckCode(typed: string): string {
  return typed.replace(/\D/g, "");
}

export function bytesEqual(left: Uint8Array, right: Uint8Array): boolean {
  if (left.length !== right.length) {
    return false;
  }
  let difference = 0;
  for (let index = 0; index < left.length; index += 1) {
    difference |= left[index]! ^ right[index]!;
  }
  return difference === 0;
}
