// Argon2id (RFC 9106, version 0x13) and the BLAKE2b (RFC 7693) under it; WebCrypto has neither in the browsers we support.
// test.mjs checks both against Node's own implementations.

// --- BLAKE2b: only hashes a few KB per derivation, so BigInt is fast enough ---

const IV = [0x6a09e667f3bcc908n, 0xbb67ae8584caa73bn, 0x3c6ef372fe94f82bn, 0xa54ff53a5f1d36f1n,
  0x510e527fade682d1n, 0x9b05688c2b3e6c1fn, 0x1f83d9abfb41bd6bn, 0x5be0cd19137e2179n];
const SIGMA = ['0123456789abcdef', 'ea489fd61c02b753', 'b8c052fdae367194', '7931dcbe265a40f8', '905724afe1bc683d',
  '2c6a0b834d75fe19', 'c51fed4a0763928b', 'db7ec13950f4862a', '6fe9b308c2d714a5', 'a2847615fb9e3cd0']
  .map((row) => [...row].map((x) => parseInt(x, 16)));
const MIX = [[0, 4, 8, 12], [1, 5, 9, 13], [2, 6, 10, 14], [3, 7, 11, 15], [0, 5, 10, 15], [1, 6, 11, 12], [2, 7, 8, 13], [3, 4, 9, 14]];

export function blake2b(data, length = 64) {
  if (!(length >= 1 && length <= 64)) throw new Error('Bad BLAKE2b length');
  const h = BigUint64Array.from(IV), v = new BigUint64Array(16); // typed arrays wrap sums to 64 bits
  h[0] ^= 0x01010000n ^ BigInt(length);
  const blocks = Math.max(1, Math.ceil(data.length / 128));
  const m = new BigUint64Array(blocks * 16);
  new Uint8Array(m.buffer).set(data);
  const xorRotate = (d, a, n) => { const x = v[d] ^ v[a]; v[d] = (x >> n) | (x << (64n - n)); };
  for (let i = 0; i < blocks; i++) {
    v.set(h);
    v.set(IV, 8);
    v[12] ^= BigInt(Math.min(data.length, (i + 1) * 128));
    if (i === blocks - 1) v[14] = ~v[14];
    for (let r = 0; r < 12; r++) {
      MIX.forEach(([a, b, c, d], n) => {
        v[a] += v[b] + m[i * 16 + SIGMA[r % 10][n * 2]];
        xorRotate(d, a, 32n);
        v[c] += v[d];
        xorRotate(b, c, 24n);
        v[a] += v[b] + m[i * 16 + SIGMA[r % 10][n * 2 + 1]];
        xorRotate(d, a, 16n);
        v[c] += v[d];
        xorRotate(b, c, 63n);
      });
    }
    for (let j = 0; j < 8; j++) h[j] ^= v[j] ^ v[j + 8];
  }
  return new Uint8Array(h.buffer).slice(0, length);
}

const words = (...n) => new Uint8Array(Uint32Array.from(n).buffer); // little-endian, like every browser platform
const join = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

// H' in the RFC: BLAKE2b with any output length.
function longHash(data, length) {
  data = join(words(length), data);
  if (length <= 64) return blake2b(data, length);
  const out = new Uint8Array(length);
  let at = 0, v = blake2b(data);
  for (; length - at > 64; at += 32) {
    out.set(v.subarray(0, 32), at);
    v = blake2b(v, Math.min(64, length - at - 32));
  }
  out.set(v, at);
  return out;
}

// --- the memory-hard part: mixes 1 KiB blocks over all of `memory` ---
// JavaScript has no fast 64-bit integers (this was 9 times slower without WebAssembly), so the block function is
// WebAssembly, put together here from its opcodes.

const BLOCK = 1024; // bytes
// Memory layout: five scratch blocks, then the Argon2 blocks from FIRST on.
const [R, Z, ZERO, INPUT, ADDRESSES] = [0, 1, 2, 3, 4].map((n) => n * BLOCK), FIRST = 8 * BLOCK;

const leb = (n) => { const out = []; for (; n > 127; n >>>= 7) out.push(n & 127 | 128); return [...out, n]; }; // unsigned LEB128
const sized = (bytes) => [...leb(bytes.length), ...bytes];
const section = (id, ...items) => [id, ...sized([...leb(items.length), ...items.flat()])];

// compress(x, y, out: i32 byte offsets, keep: i64): out = P(x ^ y) ^ x ^ y ^ (out & keep)
function compressModule() {
  const X = 0, Y = 1, OUT = 2, KEEP = 3, I = 4, V = 5; // locals: 4 parameters, a loop offset, 16 words from V on
  const get = (n) => [0x20, n], set = (n) => [0x21, n];
  const load = (at) => [0x29, 3, ...leb(at)], store = (at) => [0x37, 3, ...leb(at)]; // i64, address on the stack plus `at`
  const ADD = 0x7c, MUL = 0x7e, AND = 0x83, XOR = 0x85, SHL = 0x86, ROTR = 0x8a, I32_ADD = 0x6a;
  const low = (n) => [...get(n), 0xa7, 0xad]; // wrap to i32, then extend unsigned
  const at = (base) => [...get(base), ...get(I), I32_ADD];
  const eachWord = (body) => [0x41, 0, ...set(I), 0x03, 0x40, ...body, // i = 0; do { body; i += 8 } while (i < 1024)
    ...get(I), 0x41, 8, I32_ADD, 0x22, I, 0x41, 0x80, 0x08, 0x49, 0x0d, 0, 0x0b];

  const addMul = (a, b) => [...get(a), ...get(b), ADD, ...low(a), ...low(b), MUL, 0x42, 1, SHL, ADD, ...set(a)]; // a += b + 2 * low(a) * low(b)
  const xorRotate = (d, a, n) => [...get(d), ...get(a), XOR, 0x42, ...(n > 62 ? [n | 128, 0] : [n]), ROTR, ...set(d)]; // d = (d ^ a) >>> n; signed LEB128
  // BLAKE2b's round without message words, over the 16 words of Z at these byte offsets.
  const round = (offsets) => [
    ...offsets.flatMap((o, n) => [0x41, 0, ...load(Z + o), ...set(V + n)]),
    ...MIX.flatMap((quad) => {
      const [a, b, c, d] = quad.map((n) => V + n);
      return [...addMul(a, b), ...xorRotate(d, a, 32), ...addMul(c, d), ...xorRotate(b, c, 24),
        ...addMul(a, b), ...xorRotate(d, a, 16), ...addMul(c, d), ...xorRotate(b, c, 63)];
    }),
    ...offsets.flatMap((o, n) => [0x41, 0, ...get(V + n), ...store(Z + o)]),
  ];
  const eight = [0, 1, 2, 3, 4, 5, 6, 7], sixteen = [...eight, ...eight.map((n) => n + 8)];
  const code = [
    ...eachWord([...get(I), ...at(X), ...load(0), ...at(Y), ...load(0), XOR, ...store(R), ...get(I), ...get(I), ...load(R), ...store(Z)]),
    ...eight.flatMap((row) => round(sixteen.map((n) => row * 128 + n * 8))),
    ...eight.flatMap((column) => round(sixteen.map((n) => (n >> 1) * 128 + column * 16 + (n & 1) * 8))),
    ...eachWord([...at(OUT), ...get(I), ...load(R), ...get(I), ...load(Z), XOR, ...at(OUT), ...load(0), ...get(KEEP), AND, XOR, ...store(0)]),
    0x0b,
  ];
  const I32 = 0x7f, I64 = 0x7e;
  return new Uint8Array([
    0, 0x61, 0x73, 0x6d, 1, 0, 0, 0, // \0asm, version 1
    ...section(1, [0x60, 4, I32, I32, I32, I64, 0]), // type 0: (i32, i32, i32, i64) -> ()
    ...section(2, [1, 0x65, 1, 0x6d, 2, 0, 1]), // import e.m: a memory of at least 1 page
    ...section(3, [0]), // function 0 has type 0
    ...section(7, [1, 0x66, 0, 0]), // export it as f
    ...section(10, sized([2, 1, I32, 16, I64, ...code])), // its locals and body
  ]);
}

// High half of the 64-bit product of two unsigned 32-bit numbers. a * b is rounded, but by at most 2^10, so once the exact
// low half is taken away, rounding to a multiple of 2^32 gives the exact answer.
const mulHigh = (a, b) => Math.round((a * b - (Math.imul(a, b) >>> 0)) / 0x100000000);

let compiled; // kept between derivations; the memory isn't
// password, salt: bytes; memory in KiB. Resolves to `length` bytes.
export async function argon2id(password, salt, { iterations, memory, parallelism, length = 32 }) {
  // The server picks these numbers, so refuse anything the RFC doesn't allow instead of deriving a weak key from it.
  // Memory stops just short of the 4 GiB that WebAssembly can address (Bitwarden allows up to 1 GiB).
  if (![iterations, memory, parallelism, length].every(Number.isSafeInteger) || iterations < 1 || iterations > 0xffffffff
    || parallelism < 1 || parallelism > 0xffffff || memory < 8 * parallelism || memory > 0x3fffc0
    || length < 4 || length > 0xffffffff) throw new Error('Bad Argon2 settings');
  const segment = Math.floor(memory / (4 * parallelism)), lane = segment * 4, total = lane * parallelism;
  const m = new WebAssembly.Memory({ initial: Math.ceil((FIRST + total * BLOCK) / 65536) });
  const { exports: { f: compress } } = await WebAssembly.instantiate(await (compiled ||= WebAssembly.compile(compressModule())), { e: { m } });
  const bytes = new Uint8Array(m.buffer), u32 = new Uint32Array(m.buffer);
  const block = (l, column) => FIRST + (l * lane + column) * BLOCK;

  const h0 = blake2b(join(words(parallelism, length, memory, iterations, 0x13, 2, password.length), password,
    words(salt.length), salt, words(0, 0))); // no secret, no associated data
  for (let l = 0; l < parallelism; l++) for (let i = 0; i < 2; i++) bytes.set(longHash(join(h0, words(i, l)), BLOCK), block(l, i));

  const input = u32.subarray(INPUT / 4, INPUT / 4 + BLOCK / 4);
  for (let pass = 0; pass < iterations; pass++) for (let slice = 0; slice < 4; slice++) for (let l = 0; l < parallelism; l++) {
    const independent = pass === 0 && slice < 2; // the "i" half of Argon2id: reference blocks don't depend on the password
    const first = pass === 0 && slice === 0 ? 2 : 0;
    if (independent) for (const [n, x] of [pass, l, slice, total, iterations, 2, 0].entries()) input[n * 2] = x; // the last one is a counter
    for (let i = first; i < segment; i++) {
      const column = slice * segment + i, previous = block(l, (column || lane) - 1);
      if (independent && (i % 128 === 0 || i === first)) {
        input[12]++;
        compress(ZERO, INPUT, ADDRESSES, 0n);
        compress(ZERO, ADDRESSES, ADDRESSES, 0n);
      }
      const random = (independent ? ADDRESSES + (i % 128) * 8 : previous) / 4, j1 = u32[random], j2 = u32[random + 1];
      const from = pass === 0 && slice === 0 ? l : j2 % parallelism;
      // How many finished blocks can be referenced: this lane up to the previous block, other lanes up to the current slice.
      const area = (pass === 0 ? slice * segment : lane - segment) + (from === l ? i - 1 : i === 0 ? -1 : 0);
      const start = pass === 0 || slice === 3 ? 0 : (slice + 1) * segment;
      const picked = (start + area - 1 - mulHigh(area, mulHigh(j1, j1))) % lane;
      compress(previous, block(from, picked), block(l, column), pass > 0 ? -1n : 0n);
    }
  }

  const last = bytes.slice(block(0, lane - 1), block(1, 0));
  for (let l = 1; l < parallelism; l++) for (let i = 0, at = block(l, lane - 1); i < BLOCK; i++) last[i] ^= bytes[at + i];
  return longHash(last, length);
}
