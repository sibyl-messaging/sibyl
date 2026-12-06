// The main phone's signing key lives in the browser as a non-extractable
// WebCrypto key. Page code can ask the browser to sign with it, but cannot
// read the key, so a copied localStorage or a script injected into the page
// cannot carry the key away to sign messages somewhere else.
//
// This does not protect against a fully hacked phone: whoever controls the
// phone can still ask the browser to sign while the page is open.

const DATABASE_NAME = "sibyl-device-keys";
const STORE_NAME = "signing-keys";
const ED25519 = { name: "Ed25519" } as const;

// PKCS#8 wrapper for a raw 32-byte Ed25519 seed (RFC 8410).
const PKCS8_ED25519_PREFIX = Uint8Array.from([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
  0x04, 0x22, 0x04, 0x20
]);

export class UnsupportedBrowserError extends Error {
  constructor() {
    super(
      "This browser can’t keep a signing key safely. Update it, or use a current version of Safari, Chrome or Firefox."
    );
    this.name = "UnsupportedBrowserError";
  }
}

export class DamagedKeyError extends Error {
  constructor() {
    super("The saved signing key on this phone is damaged.");
    this.name = "DamagedKeyError";
  }
}

export interface DeviceSigningKey {
  /** Raw 32-byte Ed25519 public key. */
  publicKey: Uint8Array;
  sign(data: Uint8Array): Promise<Uint8Array>;
}

export interface StoredDeviceKey {
  privateKey: CryptoKey;
  publicKey: Uint8Array;
}

/** Where keys are kept. The browser uses IndexedDB; tests use memory. */
export interface DeviceKeyStore {
  get(username: string): Promise<StoredDeviceKey | null>;
  put(username: string, value: StoredDeviceKey): Promise<void>;
  delete(username: string): Promise<void>;
}

export async function supportsDeviceKeys(): Promise<boolean> {
  if (!globalThis.crypto?.subtle) return false;
  try {
    await crypto.subtle.generateKey(ED25519, false, ["sign", "verify"]);
    return true;
  } catch {
    return false;
  }
}

/** Makes a new key for this person on this browser and stores it. */
export async function createDeviceKey(
  username: string,
  store: DeviceKeyStore = browserKeyStore
): Promise<DeviceSigningKey> {
  await requireSupport();
  const pair = (await crypto.subtle.generateKey(ED25519, false, [
    "sign",
    "verify"
  ])) as CryptoKeyPair;
  const publicKey = new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey));
  await store.put(username, { privateKey: pair.privateKey, publicKey });
  return wrap({ privateKey: pair.privateKey, publicKey });
}

export async function loadDeviceKey(
  username: string,
  store: DeviceKeyStore = browserKeyStore
): Promise<DeviceSigningKey | null> {
  const stored = await store.get(username);
  return stored ? wrap(stored) : null;
}

/**
 * Moves a key that an older version kept in localStorage (a 64-byte
 * tweetnacl secret key: 32-byte seed, then 32-byte public key) into a
 * non-extractable WebCrypto key. The device keeps the same identity.
 */
export async function migrateLegacyKey(
  username: string,
  legacySecretKey: Uint8Array,
  store: DeviceKeyStore = browserKeyStore
): Promise<DeviceSigningKey> {
  await requireSupport();
  if (legacySecretKey.length !== 64) {
    throw new DamagedKeyError();
  }
  const pkcs8 = new Uint8Array(PKCS8_ED25519_PREFIX.length + 32);
  pkcs8.set(PKCS8_ED25519_PREFIX, 0);
  pkcs8.set(legacySecretKey.subarray(0, 32), PKCS8_ED25519_PREFIX.length);
  try {
    const privateKey = await crypto.subtle.importKey("pkcs8", pkcs8, ED25519, false, ["sign"]);
    const publicKey = legacySecretKey.slice(32);
    const key = wrap({ privateKey, publicKey });
    // Prove the imported key really belongs to the saved public key before
    // the old copy is thrown away.
    const probe = crypto.getRandomValues(new Uint8Array(32));
    let ok = false;
    try {
      const verifyKey = await crypto.subtle.importKey("raw", publicKey as BufferSource, ED25519, true, ["verify"]);
      const signature = (await key.sign(probe)) as BufferSource;
      ok = await crypto.subtle.verify(ED25519, verifyKey, signature, probe);
    } catch {
      ok = false;
    }
    if (!ok) {
      throw new DamagedKeyError();
    }
    await store.put(username, { privateKey, publicKey });
    return key;
  } finally {
    pkcs8.fill(0);
  }
}

export async function deleteDeviceKey(
  username: string,
  store: DeviceKeyStore = browserKeyStore
): Promise<void> {
  await store.delete(username);
}

function wrap(stored: StoredDeviceKey): DeviceSigningKey {
  return {
    publicKey: stored.publicKey,
    async sign(data: Uint8Array): Promise<Uint8Array> {
      const signature = await crypto.subtle.sign(ED25519, stored.privateKey, data as BufferSource);
      return new Uint8Array(signature);
    }
  };
}

async function requireSupport(): Promise<void> {
  if (!(await supportsDeviceKeys())) {
    throw new UnsupportedBrowserError();
  }
}

export const browserKeyStore: DeviceKeyStore = {
  async get(username) {
    if (!globalThis.indexedDB) return null;
    return withStore("readonly", async (store) =>
      (await request<StoredDeviceKey | undefined>(store.get(username))) ?? null
    );
  },
  async put(username, value) {
    await withStore("readwrite", (store) => request(store.put(value, username)));
  },
  async delete(username) {
    if (!globalThis.indexedDB) return;
    await withStore("readwrite", (store) => request(store.delete(username)));
  }
};

async function withStore<T>(
  mode: IDBTransactionMode,
  action: (store: IDBObjectStore) => Promise<T>
): Promise<T> {
  if (!globalThis.indexedDB) {
    throw new UnsupportedBrowserError();
  }
  const database = await open();
  try {
    return await action(database.transaction(STORE_NAME, mode).objectStore(STORE_NAME));
  } finally {
    database.close();
  }
}

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const opening = indexedDB.open(DATABASE_NAME, 1);
    opening.onupgradeneeded = () => {
      opening.result.createObjectStore(STORE_NAME);
    };
    opening.onsuccess = () => resolve(opening.result);
    opening.onerror = () => reject(opening.error ?? new Error("Could not open key storage"));
  });
}

function request<T>(operation: IDBRequest<T>): Promise<T> {
  return new Promise((resolve, reject) => {
    operation.onsuccess = () => resolve(operation.result);
    operation.onerror = () => reject(operation.error ?? new Error("Key storage failed"));
  });
}
