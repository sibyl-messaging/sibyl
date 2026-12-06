import { STAMP_ALPHABET, STAMP_LENGTH } from "./constants.js";
import { mapUniformBytesToStampValues } from "./derive.js";

export type RandomByteSource = (length: number) => Uint8Array;

const MAX_PADDING_ROUNDS = 64;

const defaultRandomBytes: RandomByteSource = (length) =>
  globalThis.crypto.getRandomValues(new Uint8Array(length));

/**
 * Fills a 1-26 letter ciphertext up to the full stamp length with uniformly
 * random A-Z letters, so the relay and the network see the same length for
 * every message. One message consumes the whole bundle anyway.
 *
 * Without the paper stamp, each encoded letter is uniform over A-Z, so the
 * filler cannot be told apart from the real ciphertext. The sender's phone
 * still knows how many letters were typed.
 */
export function padStampCiphertext(
  ciphertext: string,
  randomBytes: RandomByteSource = defaultRandomBytes
): string {
  if (!new RegExp(`^[A-Z]{1,${STAMP_LENGTH}}$`).test(ciphertext)) {
    throw new Error("Ciphertext must contain 1-26 uppercase letters A-Z");
  }

  let padded = ciphertext;
  for (
    let round = 0;
    round < MAX_PADDING_ROUNDS && padded.length < STAMP_LENGTH;
    round += 1
  ) {
    const bytes = randomBytes(STAMP_LENGTH);
    for (const value of mapUniformBytesToStampValues(
      bytes,
      STAMP_LENGTH - padded.length
    )) {
      padded += STAMP_ALPHABET[value]!;
    }
    bytes.fill(0);
  }

  if (padded.length !== STAMP_LENGTH) {
    throw new Error("Unable to collect enough random filler letters");
  }
  return padded;
}
