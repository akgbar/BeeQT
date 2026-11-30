// End-to-end encryption in the browser.
//  - Every member has an ECDH P-256 key pair. The private key is
//    non-extractable and stays in this browser's IndexedDB.
//  - Two members share a pairwise AES-256-GCM key (ECDH -> HKDF).
//    It encrypts direct messages, WebRTC signals and group-key envelopes.
//  - Each group has a random AES-256 key per "epoch", sent to every
//    member encrypted with the pairwise key.
// The canister only ever sees public keys and ciphertext.

export const b64 = (buf: ArrayBuffer | Uint8Array): string => {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = '';
  for (let i = 0; i < bytes.length; i += 0x8000) s += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(s);
};

export const unb64 = (s: string): Uint8Array => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));

const ECDH = { name: 'ECDH', namedCurve: 'P-256' } as const;
const enc = new TextEncoder();
const dec = new TextDecoder();

export function newEcdhPair(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey(ECDH, false, ['deriveBits']);
}

export async function exportPublic(kp: CryptoKeyPair): Promise<string> {
  return b64(await crypto.subtle.exportKey('raw', kp.publicKey));
}

const pairCache = new Map<string, Promise<CryptoKey>>();

export function pairKey(mine: CryptoKeyPair, peerPublic: string): Promise<CryptoKey> {
  let p = pairCache.get(peerPublic);
  if (!p) {
    p = (async () => {
      const peer = await crypto.subtle.importKey('raw', unb64(peerPublic) as BufferSource, ECDH, false, []);
      const bits = await crypto.subtle.deriveBits({ name: 'ECDH', public: peer }, mine.privateKey, 256);
      const hk = await crypto.subtle.importKey('raw', bits, 'HKDF', false, ['deriveKey']);
      return crypto.subtle.deriveKey(
        { name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(32), info: enc.encode('BeeQT v1 pair') },
        hk,
        { name: 'AES-GCM', length: 256 },
        false,
        ['encrypt', 'decrypt'],
      );
    })();
    pairCache.set(peerPublic, p);
  }
  return p;
}

export async function encryptBytes(key: CryptoKey, bytes: Uint8Array): Promise<{ iv: string; data: string }> {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv as BufferSource }, key, bytes as BufferSource);
  return { iv: b64(iv), data: b64(ct) };
}

export async function decryptBytes(key: CryptoKey, iv: string, data: string): Promise<Uint8Array> {
  const pt = await crypto.subtle.decrypt(
    { name: 'AES-GCM', iv: unb64(iv) as BufferSource },
    key,
    unb64(data) as BufferSource,
  );
  return new Uint8Array(pt);
}

export async function encryptJson(key: CryptoKey, value: unknown) {
  return encryptBytes(key, enc.encode(JSON.stringify(value)));
}

export async function decryptJson<T>(key: CryptoKey, iv: string, data: string): Promise<T> {
  return JSON.parse(dec.decode(await decryptBytes(key, iv, data))) as T;
}

// Signals carry SDP, which compresses well. Falls back to plain JSON.
async function squeeze(bytes: Uint8Array, mode: 'compress' | 'decompress'): Promise<Uint8Array> {
  const Ctor = mode === 'compress' ? CompressionStream : DecompressionStream;
  const stream = new Blob([bytes as BlobPart]).stream().pipeThrough(new Ctor('deflate-raw'));
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

export async function encryptSignal(key: CryptoKey, value: unknown) {
  const raw = enc.encode(JSON.stringify(value));
  if (typeof CompressionStream === 'undefined') return encryptBytes(key, Uint8Array.of(0, ...raw));
  const z = await squeeze(raw, 'compress');
  const out = new Uint8Array(z.length + 1);
  out[0] = 1;
  out.set(z, 1);
  return encryptBytes(key, out);
}

export async function decryptSignal<T>(key: CryptoKey, iv: string, data: string): Promise<T> {
  const b = await decryptBytes(key, iv, data);
  const body = b[0] === 1 ? await squeeze(b.subarray(1), 'decompress') : b.subarray(1);
  return JSON.parse(dec.decode(body)) as T;
}

// ---- group keys ----

export function newGroupKeyBytes(): Uint8Array {
  return crypto.getRandomValues(new Uint8Array(32));
}

export function importGroupKey(raw: Uint8Array): Promise<CryptoKey> {
  return crypto.subtle.importKey('raw', raw as BufferSource, 'AES-GCM', false, ['encrypt', 'decrypt']);
}

// Both sides compute the same number from the two public keys.
// If the numbers match on both screens, nobody swapped keys in the middle.
export async function safetyNumber(a: string, b: string): Promise<string> {
  const [x, y] = [a, b].sort();
  const h = new Uint8Array(await crypto.subtle.digest('SHA-256', enc.encode(x + y) as BufferSource));
  return Array.from(h.slice(0, 6), (n) => n.toString().padStart(3, '0')).join(' ');
}
