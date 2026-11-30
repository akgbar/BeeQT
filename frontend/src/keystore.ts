// This browser's keys, kept in IndexedDB as non-extractable CryptoKeys.
//  - sign: ECDSA key that is this device's identity on the Internet Computer
//    (no Internet Identity / id.ai login — the invite link binds it)
//  - ecdh: key agreement key for end-to-end encryption
// Clearing site data removes them; the admin can then send a new invite.

import { ECDSAKeyIdentity } from '@dfinity/identity';
import { newEcdhPair } from './crypto';

type Stored = { sign: CryptoKeyPair; ecdh: CryptoKeyPair };
export type Keys = { identity: ECDSAKeyIdentity; ecdh: CryptoKeyPair };

const DB = 'beeqt';
const STORE = 'keys';
const ID = 'device';

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

function tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest): Promise<T> {
  return open().then(
    (db) =>
      new Promise<T>((resolve, reject) => {
        const req = fn(db.transaction(STORE, mode).objectStore(STORE));
        req.onsuccess = () => resolve(req.result as T);
        req.onerror = () => reject(req.error);
      }),
  );
}

let cached: Promise<Keys> | null = null;

export function loadKeys(): Promise<Keys> {
  if (!cached) {
    cached = (async () => {
      let s = await tx<Stored | undefined>('readonly', (st) => st.get(ID));
      if (!s) {
        const identity = await ECDSAKeyIdentity.generate({ extractable: false });
        s = { sign: identity.getKeyPair(), ecdh: await newEcdhPair() };
        await tx('readwrite', (st) => st.put(s, ID));
      }
      return { identity: await ECDSAKeyIdentity.fromKeyPair(s.sign), ecdh: s.ecdh };
    })();
  }
  return cached;
}
