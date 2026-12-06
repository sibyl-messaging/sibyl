export const STAMP_PROTOCOL_VERSION = 3 as const;
export const STAMP_LENGTH = 26;
export const STAMP_MIN_SHARE_COUNT = 2;
export const STAMP_MAX_SHARE_COUNT = 10;
export const STAMP_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ" as const;

// 234 is the largest multiple of 26 that fits below 256. Bytes 234-255
// are rejected so every paper value has exactly the same probability.
export const STAMP_UNIFORM_BYTE_LIMIT = 234;

// Borrowed phones use HPKE with the X-Wing KEM (X25519 + ML-KEM-768), so a
// recorded key exchange stays safe against a future quantum computer.
export const HELPER_PUBLIC_KEY_BYTES = 1216;
export const HELPER_ENCAPSULATION_BYTES = 1120;

// Each borrowed phone commits to a random nonce before it learns anything
// from its partner, and reveals it only after the key exchange is fixed.
export const CHECK_NONCE_BYTES = 32;
export const CHECK_COMMITMENT_BYTES = 32;
export const CHECK_EXPORT_BYTES = 32;
export const CHECK_CODE_DIGITS = 6;
