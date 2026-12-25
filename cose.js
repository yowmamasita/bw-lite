// The parts of COSE (RFC 9052) and CBOR (RFC 8949) that Bitwarden's V2 encryption uses, on the browser's own AES.
// A V2 key is kept the way it is wrapped: a CBOR COSE key padded to more than 64 bytes. A V1 key is 64 plain bytes.
const subtle = crypto.subtle, te = new TextEncoder(), td = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }); // ignore: leave it where it is
const random = (n) => crypto.getRandomValues(new Uint8Array(n));
const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const same = (a, b) => a?.length === b?.length && a.every((x, i) => x === b[i]);

// --- CBOR ---------------------------------------------------------------
// Maps are Map, byte strings Uint8Array. What Bitwarden doesn't write (tags, floats, open-ended lengths) is refused, so that
// encode(decode(x)) is always x: an item saved again keeps everything this extension doesn't know.

export function decode(bytes) {
  let at = 0;
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const take = (n) => {
    if (at + n > bytes.length) throw new Error('CBOR ends early');
    return bytes.slice(at, (at += n));
  };
  const item = () => {
    const [first] = take(1), major = first >> 5, short = first & 31;
    if (major === 7) {
      if (short === 20 || short === 21) return short === 21;
      if (short === 22) return null;
      throw new Error('Unsupported CBOR');
    }
    let n = short;
    if (short > 23) {
      if (short > 27) throw new Error('Unsupported CBOR');
      const size = 1 << (short - 24), start = at;
      take(size);
      n = size === 1 ? view.getUint8(start) : size === 2 ? view.getUint16(start) : size === 4 ? view.getUint32(start) : Number(view.getBigUint64(start));
      if (n < [24, 2 ** 8, 2 ** 16, 2 ** 32][short - 24] || !Number.isSafeInteger(n)) throw new Error('Unsupported CBOR'); // not the shortest form
    }
    if (major === 0) return n;
    if (major === 1) return -1 - n;
    if (major === 2) return take(n);
    if (major === 3) return td.decode(take(n));
    if (major === 4) return Array.from({ length: n <= bytes.length ? n : take(n).length }, item);
    if (major === 5) {
      const map = new Map();
      for (let i = 0; i < n; i++) {
        const key = item();
        if (map.has(key)) throw new Error('CBOR key twice');
        map.set(key, item());
      }
      return map;
    }
    throw new Error('Unsupported CBOR');
  };
  const out = item();
  if (at !== bytes.length) throw new Error('CBOR goes on');
  return out;
}

export function encode(v) {
  const head = (major, n) => {
    if (n < 24) return Uint8Array.of(major << 5 | n);
    const size = n < 2 ** 8 ? 1 : n < 2 ** 16 ? 2 : n < 2 ** 32 ? 4 : 8, out = new Uint8Array(1 + size), view = new DataView(out.buffer);
    out[0] = major << 5 | 24 + Math.log2(size);
    if (size === 1) view.setUint8(1, n); else if (size === 2) view.setUint16(1, n); else if (size === 4) view.setUint32(1, n); else view.setBigUint64(1, BigInt(n));
    return out;
  };
  if (v === null || v === undefined) return Uint8Array.of(0xf6);
  if (typeof v === 'boolean') return Uint8Array.of(v ? 0xf5 : 0xf4);
  if (Number.isSafeInteger(v)) return v < 0 ? head(1, -1 - v) : head(0, v);
  if (typeof v === 'string') { const b = te.encode(v); return concat(head(3, b.length), b); }
  if (v instanceof Uint8Array) return concat(head(2, v.length), v);
  if (Array.isArray(v)) return concat(head(4, v.length), ...v.map(encode));
  if (v instanceof Map) return concat(head(5, v.size), ...[...v].flatMap(([k, x]) => [encode(k), encode(x)]));
  throw new Error('Unsupported CBOR');
}

// The last n bytes all say n; at least one.
const pad = (b, min) => { const n = Math.max(min - b.length, 1); return concat(b, new Uint8Array(n).fill(n)); };
const unpad = (b) => {
  const n = b.at(-1);
  if (!n || n > b.length) throw new Error('Bad padding');
  return b.slice(0, -n);
};

// --- keys ---------------------------------------------------------------

const A256GCM = 3, XAES = -70010; // XAES-256-GCM, https://c2sp.org/XAES-256-GCM
const parsed = new WeakMap(); // per key object, like keyCache in bw.js
export function parseKey(key) {
  if (!parsed.has(key)) {
    const map = decode(unpad(key)), k = map instanceof Map && map.get(-1), kid = k && map.get(2), alg = k && map.get(3);
    if (map.get?.(1) !== 4 || k?.length !== 32 || kid?.length !== 16) throw new Error('Not a V2 key');
    parsed.set(key, { alg, kid, k, ops: map.get(4) || [] });
  }
  return parsed.get(key);
}
export const isKey = (key) => { // one that can be an account's
  try { return parseKey(key).alg === XAES; } catch { return false; }
};
export const keyId = (key) => Array.from(parseKey(key).kid, (x) => x.toString(16).padStart(2, '0')).join('');

// AES-GCM key and nonce for one 24-byte nonce. One raw AES block is what AES-CBC makes of it with an IV of zeros.
export async function xaes(k, nonce, usage) {
  const aes = await subtle.importKey('raw', k, 'AES-CBC', false, ['encrypt']);
  const block = async (b) => new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv: new Uint8Array(16) }, aes, b)).slice(0, 16);
  const l = await block(new Uint8Array(16)), k1 = l.map((x, i) => x << 1 | (l[i + 1] || 0) >> 7);
  if (l[0] >> 7) k1[15] ^= 0x87;
  const part = (n) => { const m = concat([0, n, 0x58, 0], nonce.slice(0, 12)); return block(m.map((x, i) => x ^ k1[i])); };
  return [await subtle.importKey('raw', concat(await part(1), await part(2)), 'AES-GCM', false, [usage]), nonce.slice(12)];
}
const gcm = async ({ alg, k }, nonce, usage) => {
  if (alg === XAES && nonce?.length === 24) return xaes(k, nonce, usage);
  if (alg === A256GCM && nonce?.length === 12) return [await subtle.importKey('raw', k, 'AES-GCM', false, [usage]), nonce];
  throw new Error('Unsupported V2 key');
};

// --- encrypted objects (COSE_Encrypt0) --------------------------------------

const TEXT = 'application/x.bitwarden.utf8-padded', V1_KEY = 'application/x.bitwarden.legacy-key', V2_KEY = 101, SEALED = 'application/x.bitwarden.cbor-padded';
const OBJECT = -80002, CONTENT = -80001; // what kind of object it is and what is in it: 2, 1 is a sealed vault item
const aad = (header) => encode(['Encrypt0', header, new Uint8Array()]);

async function open(bytes, key) {
  const [header, open, data, more] = decode(bytes), { alg, kid } = parseKey(key), h = decode(header);
  if (more !== undefined || h.get(1) !== alg || !same(h.get(4), kid)) throw new Error('Encrypted with another key');
  const [aes, iv] = await gcm(parseKey(key), open.get(5), 'decrypt');
  return { h, plain: new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv, additionalData: aad(header) }, aes, data)) };
}
async function seal(plain, key, type, extra = []) {
  const { alg, kid } = parseKey(key), header = encode(new Map([[1, alg], [3, type], [4, kid], ...extra])), nonce = random(alg === XAES ? 24 : 12);
  const [aes, iv] = await gcm(parseKey(key), nonce, 'encrypt');
  return encode([header, new Map([[5, nonce]]), new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad(header) }, aes, plain))]);
}

// What an EncString of type 7 holds. A key comes back in the form keys are kept in.
export async function decrypt(bytes, key) {
  const { h, plain } = await open(bytes, key), type = h.get(3);
  if (h.has(OBJECT) || type === SEALED) throw new Error('Not an encrypted value');
  return type === TEXT ? unpad(plain) : type === V2_KEY ? pad(plain, 65) : plain;
}
export const encryptText = (text, key) => { const b = te.encode(text); return seal(pad(b, 32 * (1 + Math.floor(b.length / 32))), key, TEXT); };
export const wrapKey = (v1Key, key) => seal(v1Key, key, V1_KEY);

// A vault item sealed in one piece, with a key of its own that is never used again.
export async function openItem(bytes, key) {
  const { h, plain } = await open(bytes, key);
  if (h.get(OBJECT) !== 2 || h.get(CONTENT) !== 1 || h.get(3) !== SEALED) throw new Error('Not a vault item');
  const item = decode(unpad(plain));
  if (item.get('version') !== '1') throw new Error('Made by a newer Bitwarden');
  return item.get('content');
}
export async function sealItem(content) {
  const kid = random(16), k = random(32), make = (ops) => pad(encode(new Map([[1, 4], [2, kid], [3, A256GCM], [4, ops], [-1, k]])), 65);
  const envelope = await seal(pad(encode(new Map([['version', '1'], ['content', content]])), 64), make([3]), SEALED, [[OBJECT, 2], [CONTENT, 1]]);
  return { envelope, key: make([4]) }; // from now on for decrypting only
}
