import { ed25519 } from "@noble/curves/ed25519";
import nacl from "tweetnacl";
import { describe, expect, it } from "vitest";

import {
  DamagedKeyError,
  createDeviceKey,
  deleteDeviceKey,
  loadDeviceKey,
  migrateLegacyKey,
  supportsDeviceKeys,
  type DeviceKeyStore,
  type StoredDeviceKey
} from "../src/deviceKeys.js";

function memoryStore(): DeviceKeyStore & { items: Map<string, StoredDeviceKey> } {
  const items = new Map<string, StoredDeviceKey>();
  return {
    items,
    async get(username) {
      return items.get(username) ?? null;
    },
    async put(username, value) {
      items.set(username, value);
    },
    async delete(username) {
      items.delete(username);
    }
  };
}

const message = new TextEncoder().encode("sibyl device key test");

describe("device signing keys", () => {
  it("runs where WebCrypto has Ed25519", async () => {
    expect(await supportsDeviceKeys()).toBe(true);
  });

  it("makes a key that signs like any Ed25519 key, and cannot be read out", async () => {
    const store = memoryStore();
    const key = await createDeviceKey("alice", store);
    expect(key.publicKey).toHaveLength(32);
    const signature = await key.sign(message);
    expect(ed25519.verify(signature, message, key.publicKey)).toBe(true);

    const stored = store.items.get("alice");
    expect(stored?.privateKey.extractable).toBe(false);
    await expect(crypto.subtle.exportKey("pkcs8", stored!.privateKey)).rejects.toThrow();

    const loaded = await loadDeviceKey("alice", store);
    expect(loaded?.publicKey).toEqual(key.publicKey);
    expect(ed25519.verify(await loaded!.sign(message), message, key.publicKey)).toBe(true);

    await deleteDeviceKey("alice", store);
    expect(await loadDeviceKey("alice", store)).toBeNull();
  });

  it("moves an old localStorage key without changing the phone's identity", async () => {
    const store = memoryStore();
    const legacy = nacl.sign.keyPair();
    const key = await migrateLegacyKey("bob", legacy.secretKey.slice(), store);
    expect(key.publicKey).toEqual(legacy.publicKey);
    // Ed25519 signatures are deterministic, so the moved key must sign exactly
    // as the old one did.
    expect(await key.sign(message)).toEqual(nacl.sign.detached(message, legacy.secretKey));
    expect(store.items.get("bob")?.privateKey.extractable).toBe(false);
  });

  it("refuses a damaged old key and stores nothing", async () => {
    const store = memoryStore();
    const legacy = nacl.sign.keyPair();
    const tampered = legacy.secretKey.slice();
    tampered[40] ^= 0x01;
    await expect(migrateLegacyKey("carol", tampered, store)).rejects.toBeInstanceOf(DamagedKeyError);
    await expect(migrateLegacyKey("carol", tampered.slice(0, 32), store)).rejects.toBeInstanceOf(
      DamagedKeyError
    );
    expect(store.items.size).toBe(0);
  });
});
