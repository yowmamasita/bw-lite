// Offline checks for bw.js; add --integration to run the optional throwaway Vaultwarden checks:
//   docker run -d --name bwlite-vw -p 127.0.0.1:8099:80 -e I_REALLY_WANT_VOLATILE_STORAGE=true vaultwarden/server
//   node test.mjs --integration
import assert from 'node:assert/strict';
import nodeCrypto from 'node:crypto';
import { access, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import vm from 'node:vm';
import * as bw from './bw.js';
import { argon2id, blake2b } from './argon2.js';
import * as cose from './cose.js';
import { mutateAccounts, withStateLock } from './coord.js';
import { fillTab } from './autofill.js';
import { chrome as submitChrome, firefox as submitFirefox } from './store.mjs';


// --package: everything the built extensions refer to is in them (after ./pack.sh)
if (process.argv.includes('--package')) {
  for (const dir of ['dist/bw-lite', 'dist/firefox']) {
    const m = JSON.parse(await readFile(`${dir}/manifest.json`, 'utf8')), seen = new Set();
    const visit = async (path) => {
      if (seen.has(path)) return;
      seen.add(path);
      await access(join(dir, path)).catch(() => assert.fail(`${dir} has no ${path}`));
      if (!/\.(js|html)$/.test(path)) return;
      const text = await readFile(join(dir, path), 'utf8');
      const refs = path.endsWith('.html') ? text.matchAll(/(?:src|href)="([^"]+)"/g) : text.matchAll(/^(?:import|export)\b[^;]*?from '([^']+)'/gm);
      for (const [, ref] of refs) {
        assert.ok(!/^\w+:/.test(ref) && (path.endsWith('.html') || ref.startsWith('.')), `${path} loads ${ref}, which isn't ours`);
        await visit(join(dirname(path), ref));
      }
    };
    // what the stores refuse a manifest for; Mozilla runs its full linter on every upload
    assert.equal(m.manifest_version, 3);
    assert.ok(m.name && m.name.length <= 45 && m.description && m.description.length <= 132, 'name and description');
    assert.match(m.version, /^(0|[1-9]\d{0,8})(\.(0|[1-9]\d{0,8})){1,3}$/);
    const gecko = m.browser_specific_settings.gecko;
    assert.ok(/^[\w.-]+@[\w.-]+$/.test(gecko.id) && gecko.strict_min_version && gecko.data_collection_permissions.required.length, 'Firefox settings');
    const b = m.background;
    assert.deepEqual(b.service_worker ? [b.service_worker] : b.scripts, ['background.js']);
    assert.equal('service_worker' in b, dir === 'dist/bw-lite', 'Firefox has no service worker');
    for (const path of [m.action.default_popup, 'background.js', 'LICENSE', ...Object.values(m.icons), ...Object.values(m.action.default_icon),
      ...m.content_scripts.flatMap((c) => c.js)]) await visit(path);
    assert.ok(seen.has('argon2.js') && seen.has('cose.js') && seen.has('popup.js'), 'imports are followed');
  }
  console.log('packages ok');
  process.exit(0);
}
const SERVER = process.env.SERVER || 'http://localhost:8099';
const PASSWORD = 'correct horse battery staple';

// Offline checks
assert.equal((await bw.totp('otpauth://totp/x?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&digits=8', 59e3)).code, '94287082'); // RFC 6238
assert.equal((await bw.totp('GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ', 1111111109e3)).code, '081804');
await assert.rejects(bw.totp('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7'), /digits/i);
await assert.rejects(bw.totp('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=100000'), /digits/i);
await assert.rejects(bw.totp('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=-1'), /period/i);
await assert.rejects(bw.totp('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&period=999999999'), /period/i);
await assert.rejects(bw.totp('otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&algorithm=MD5'), /algorithm/i);
await assert.rejects(bw.totp('otpauth://totp/x?secret=&digits=6'), /secret/i);
// Steam Guard keys: HMAC-SHA1 in Steam's own alphabet, 5 characters (vectors from Bitwarden's SDK)
assert.equal((await bw.totp('steam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ', Date.parse('2023-01-01T00:00:00Z'))).code, '7W6CJ');
assert.equal((await bw.totp('StEam://HXDMVJECJJWSRB3HWIZR4IFUGFTMXBOZ', Date.parse('2023-01-01T00:00:00Z'))).code, '7W6CJ');
assert.equal((await bw.totp('steam://JBSWY3DPEHPK3PXP', 59e3)).code, '2YXGV');
await assert.rejects(bw.totp('steam://not a secret!'), /secret/i);
const k = crypto.getRandomValues(new Uint8Array(64));
assert.equal(new TextDecoder().decode(await bw.decrypt(await bw.encrypt('héllo', k), k)), 'héllo');
await assert.rejects(bw.decrypt(await bw.encrypt('x', k), crypto.getRandomValues(new Uint8Array(64))), /MAC mismatch/);
// BLAKE2b and Argon2id against fixed vectors, then against Node's own versions (Argon2 is in Node 24.7+)
const hex = (b) => Buffer.from(b).toString('hex');
for (const n of [0, 1, 127, 128, 129, 256, 257, 1000]) {
  const data = nodeCrypto.randomBytes(n);
  assert.equal(hex(blake2b(data)), nodeCrypto.createHash('blake2b512').update(data).digest('hex'), `blake2b of ${n} bytes`);
}
assert.throws(() => blake2b(new Uint8Array(1), 65), /length/);
const kdfHex = async (password, kdfIterations, kdfMemory, kdfParallelism) =>
  hex(await bw.makeMasterKey(password, ' Me@Example.com', { kdf: 1, kdfIterations, kdfMemory, kdfParallelism }));
// made with hash-wasm 4.12.0, which releases up to 0.4.1 used
assert.equal(await kdfHex('correct horse battery staple', 3, 64, 4), 'c18768650762e76731e33a65360fe867dfa1322927c11201ad7ee2ec8a2a2b00');
assert.equal(await kdfHex('correct horse battery staple', 2, 16, 1), '372e697c9cdf776756e46b32d047af8b5d491ba65efd2e399e81b1171b32a5c7');
assert.equal(await kdfHex('pässwörd 🔑', 6, 32, 3), 'bb654da0ddf401af163bb18f8fe4d648dec9a71d661e25780378f46a8f677d0c');
assert.equal(await kdfHex('e\u0301', 2, 16, 1), '646978b46957c4a785292e82e976b5a54f2c5c81e06f38955f1d7b8dea53a400');
assert.deepEqual((await Promise.all([kdfHex('a', 2, 16, 1), kdfHex('b', 3, 17, 4)])), [await kdfHex('a', 2, 16, 1), await kdfHex('b', 3, 17, 4)],
  'the popup unlocks several accounts at once');
if (nodeCrypto.argon2Sync) {
  const salt = nodeCrypto.randomBytes(32);
  for (const parallelism of [1, 2, 3, 5, 16]) for (const extra of [0, 7, 131 * parallelism]) for (const iterations of [1, 2, 3]) {
    for (const [password, length] of [['', 32], ['pässwörd 🔑', 32], ['x'.repeat(300), 100]]) {
      const memory = 8 * parallelism + extra, message = Buffer.from(password);
      assert.equal(hex(await argon2id(message, salt, { iterations, memory, parallelism, length })),
        nodeCrypto.argon2Sync('argon2id', { message, nonce: salt, parallelism, tagLength: length, memory, passes: iterations }).toString('hex'),
        `argon2id p=${parallelism} m=${memory} t=${iterations}`);
    }
  }
} else console.log('no native Argon2 in this Node: fixed vectors only');
for (const bad of [{ iterations: 0 }, { memory: 31 }, { parallelism: 0 }, { iterations: undefined }, { memory: NaN }, { memory: 64.5 }, { memory: 4096 * 1024 }, { length: 3 }]) {
  await assert.rejects(argon2id(new Uint8Array(8), new Uint8Array(32), { iterations: 1, memory: 64, parallelism: 4, ...bad }), /Bad Argon2 settings/);
}
console.log('argon2id ok');
{ // V2 encryption, from the bottom up
  const hex = (b) => Buffer.from(b).toString('hex'), bytes = (h) => Uint8Array.from(Buffer.from(h, 'hex')), te = new TextEncoder();
  for (const [k, aad, ct] of [ // https://c2sp.org/XAES-256-GCM#test-vectors
    ['01', '', 'ce546ef63c9cc60765923609b33a9a1974e96e52daf2fcf7075e2271'],
    ['03', 'c2sp.org/XAES-256-GCM', '986ec1832593df5443a179437fd083bf3fdb41abd740a21f71eb769d'],
  ]) {
    const [key, iv] = await cose.xaes(bytes(k.repeat(32)), te.encode('ABCDEFGHIJKLMNOPQRSTUVWX'), 'encrypt');
    assert.equal(hex(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: te.encode(aad) }, key, te.encode('XAES-256-GCM'))), ct);
  }
  // RFC 8949, appendix A
  for (const [h, v] of [['00', 0], ['17', 23], ['1818', 24], ['1903e8', 1000], ['1a000f4240', 1e6], ['1b000000e8d4a51000', 1e12], ['20', -1], ['3903e7', -1000], ['f4', false], ['f5', true], ['f6', null],
    ['40', new Uint8Array()], ['4401020304', bytes('01020304')], ['6449455446', 'IETF'], ['62c3bc', 'ü'], ['80', []], ['8301820203820405', [1, [2, 3], [4, 5]]], ['a201020304', new Map([[1, 2], [3, 4]])]]) {
    assert.deepEqual(cose.decode(bytes(h)), v);
    assert.equal(hex(cose.encode(v)), h);
  }
  // not finished, too long, not the shortest form, open-ended, tag, float, undefined, a key twice, bad UTF-8, a huge list
  for (const h of ['', '18', '8201', '0000', '1801', '1b0000000000000001', '1bffffffffffffffff', '9fff', 'c001', 'f93c00', 'f7', 'a201010102', '61ff', '9affffffff', '5affffffff']) assert.throws(() => cose.decode(bytes(h)), undefined, h);

  // An account as the official web vault 2026.11.5 made it, with a login that it and BW Lite both edited
  const official = JSON.parse(await readFile(new URL('testdata/v2-account.json', import.meta.url), 'utf8')), { email, password, kdf } = official;
  await assert.rejects(bw.unlock('wrong', email, kdf, official.protectedKey), /Wrong master password/);
  const key = await bw.unlock(password, email, kdf, official.protectedKey);
  assert.ok(bw.isKey(key) && key.length > 64);
  assert.ok(![new Uint8Array(65), new Uint8Array(63), new Uint8Array(0), key.slice(1), null, 'x'].some(bw.isKey), 'nothing else is a key');
  const open = (ciphers, profile = { privateKey: official.privateKey }, k = key) => bw.decryptVault({ profile, ciphers }, k);
  const [login] = await open([official.cipher]);
  assert.deepEqual([login.name, login.username, login.password, login.totp, login.notes, login.uris, login.passkeys.length, login.passkeys[0].counter, login.passkeys[0].discoverable],
    ['Again BW Lite', 'ben', 'pw4', 'JBSWY3DPEHPK3PXP', 'nöte', ['https://example.com', 'https://b.example'], 1, '0', 'true']);
  const inside = async (c) => { const d = JSON.parse(c.data); return cose.openItem(bw.unb64(d.envelope), await bw.decrypt(d.wrapped_cek, await bw.decrypt(c.key, key))); };
  const envelope = bw.unb64(JSON.parse(official.cipher.data).envelope), before = await inside(official.cipher);
  assert.deepEqual(cose.encode(cose.decode(envelope)), envelope, 'written the same way');

  const s = { server: 'https://vault.example', tokens: { access: `x.${Buffer.from('{"sub":"user"}').toString('base64url')}.x`, expires: Date.now() + 60e3 } }, realFetch = globalThis.fetch;
  let sent, privateKey = official.privateKey;
  globalThis.fetch = async (_u, o) => (assert.equal(o.headers['Bitwarden-Client-Version'], '2026.10.1', 'V2 needs it, and from 2026.11.1 on logins may come with parts left out'),
    o.body && (sent = JSON.parse(o.body)), { ok: true, text: async () => JSON.stringify({ id: 'i', revisionDate: 'd', privateKey }) });
  // an edit keeps everything this extension doesn't show
  await bw.saveCipher(s, key, login, { ...login, name: 'Näme', password: 'pw5', uris: ['https://b.example', 'https://new.example'] });
  let after = await inside(sent);
  assert.deepEqual([after.get('name'), after.get('typeData').get('password'), after.get('passwordHistory')[0].get('password'), after.get('passwordHistory').length], ['Näme', 'pw5', 'pw4', before.get('passwordHistory').length + 1]);
  assert.ok(before.get('fields').length && before.get('typeData').get('fido2Credentials').length);
  assert.deepEqual([after.get('fields'), after.get('typeData').get('fido2Credentials'), after.get('typeData').get('httpAuthenticationEnabled')],
    [before.get('fields'), before.get('typeData').get('fido2Credentials'), before.get('typeData').get('httpAuthenticationEnabled')]);
  assert.deepEqual([sent.key, sent.name, sent.login, sent.encryptedByKeyId], [official.cipher.key, null, null, cose.keyId(key)]);
  assert.ok(!JSON.stringify(sent).includes('pw5'));
  const cek = async (c) => hex(await bw.decrypt(JSON.parse(c.data).wrapped_cek, await bw.decrypt(c.key, key)));
  const first = await cek(sent);
  await bw.saveCipher(s, key, login, { ...login, password: '\ufeffpw' });
  assert.equal(new Set([first, await cek(sent), await cek(official.cipher)]).size, 3, 'a new key for every save');
  assert.equal((await open([{ ...sent, id: 'b' }]))[0].password, '\ufeffpw', 'a byte order mark is part of it');
  // a new one, with a passkey
  const passkey = { ...login.passkeys[0], counter: '7', discoverable: 'false', creationDate: '2026-12-25T00:00:00.000Z' };
  await bw.saveCipher(s, key, null, { name: 'New', username: '', password: 'x', totp: '', notes: '', uris: [], passkey });
  after = (await inside(sent)).get('typeData');
  assert.deepEqual([after.get('username'), after.get('uris'), after.get('fido2Credentials')[0].get('counter'), after.get('fido2Credentials')[0].get('discoverable'), sent.login], [null, [], 7, false, null]);
  const { creationDate, ...plain } = passkey;
  assert.deepEqual((await open([{ ...sent, id: 'n', revisionDate: '1' }]))[0].passkeys, [plain]);

  // logins of organizations, and older ones, are still encrypted field by field
  const orgKey = crypto.getRandomValues(new Uint8Array(64));
  const spki = nodeCrypto.createPublicKey({ key: Buffer.from(await bw.decrypt(official.privateKey, key)), format: 'der', type: 'pkcs8' });
  const wrapped = `4.${nodeCrypto.publicEncrypt({ key: spki, oaepHash: 'sha1' }, orgKey).toString('base64')}`;
  const field = async (id, organizationId, k) => ({ id, type: 1, revisionDate: '1', organizationId, name: await bw.encrypt(id, k), login: { password: await bw.encrypt('p', k), uris: [] } });
  assert.equal((await open([{ ...await field('bom', null, orgKey), login: { password: await bw.encrypt('\ufeffpw', orgKey) } }], {}, orgKey))[0].password, '\ufeffpw', 'the same on V1');
  const mixed = [await field('org', 'o', orgKey), await field('old', null, key), await field('sealed for another', 'pq', orgKey), official.cipher];
  const warn = console.warn; console.warn = () => {};
  const list = await open(mixed, { privateKey: official.privateKey, organizations: [{ id: 'o', key: wrapped }, { id: 'pq', key: 'AAAA' }] });
  assert.deepEqual(list.map((i) => i.name), ['Again BW Lite', 'old', 'org']);
  for (const i of list.slice(1)) {
    await bw.saveCipher(s, key, i, { ...i, password: 'p2' });
    assert.ok(!sent.data && sent.login.password.startsWith(i.name === 'org' ? '2.' : '7.'), 'and stay that way');
    assert.equal(sent.encryptedByKeyId, i.name === 'org' ? undefined : cose.keyId(key));
    assert.equal((await open([sent], { privateKey: official.privateKey, organizations: [{ id: 'o', key: wrapped }] }))[0].password, 'p2');
  }

  // the wrong key, a changed byte, or something else in its place opens nothing
  const other = await (async () => { const m = cose.decode(key.slice(0, -key.at(-1))); m.set(-1, crypto.getRandomValues(new Uint8Array(32))); const b = cose.encode(m); return new Uint8Array([...b, 1]); })();
  assert.ok(bw.isKey(other));
  const text = await bw.encrypt('täxt', key), flipped = bw.unb64(text.slice(2));
  assert.equal(new TextDecoder().decode(await bw.decrypt(text, key)), 'täxt');
  for (const n of [0, 31, 32, 33, 5000]) assert.equal((await bw.decrypt(await bw.encrypt('x'.repeat(n), key), key)).length, n);
  flipped[flipped.length - 1] ^= 1;
  await assert.rejects(bw.decrypt(text, other));
  await assert.rejects(bw.decrypt(`7.${bw.b64(flipped)}`, key));
  for (const at of [10, 40]) { const b = bw.unb64(text.slice(2)); b[at] ^= 1; await assert.rejects(bw.decrypt(`7.${bw.b64(b)}`, key), undefined, 'the header is covered too'); }
  await assert.rejects(cose.openItem(bw.unb64(text.slice(2)), key), /Not a vault item/);
  await assert.rejects(bw.decrypt(text, orgKey), /changed in another app/);
  await assert.rejects(bw.encrypt(new Uint8Array(64), key), /Only text/);
  for (const data of [official.cipher.data.replace('"format_version":1', '"format_version":2'), 'no JSON', undefined]) assert.deepEqual(await open([{ ...official.cipher, data }]), [], 'another form is left out');
  assert.equal((await open([{ ...official.cipher, data: official.cipher.data.replace('format_version', 'format\\u005fversion') }])).length, 1);
  console.warn = warn;

  // a key from before an upgrade, or the other way round, writes nothing
  sent = null;
  privateKey = `7.${bw.b64(await cose.wrapKey(orgKey, other))}`; // logged in again with the new key, the form is still the old one
  await assert.rejects(bw.saveCipher(s, other, login, { ...login, password: 'x' }), /older vault key/);
  await assert.rejects(bw.saveCipher(s, other, { ...list[1] }, { ...list[1], password: 'x' }), /older vault key/);
  await assert.rejects(bw.saveCipher(s, orgKey, null, { name: 'x', uris: [] }), /changed in another app/);
  privateKey = await bw.encrypt('of the account', orgKey); // V1, changed to another V1 key
  await assert.rejects(bw.saveCipher(s, crypto.getRandomValues(new Uint8Array(64)), null, { name: 'x', uris: [] }), /changed in another app/);
  await assert.rejects(bw.saveCipher(s, key, null, { name: 'x', uris: [] }), /Log in again/);
  assert.equal(sent, null);
  { // V1: the key changes between the check and the save
    const v1 = crypto.getRandomValues(new Uint8Array(64)), fetchNow = globalThis.fetch;
    const [mine, others] = [await bw.encrypt('p', v1), await bw.encrypt('p', orgKey)];
    for (const [after, fails] of [[mine, false], [others, /changed during the save/], [null, /^Error: Saved, but the server did not answer/]]) {
      let posted = false;
      globalThis.fetch = async (_u, o) => {
        if (o.method === 'POST') posted = true;
        else if (posted && !after) throw new TypeError('offline'); // it is saved, and says so
        return { ok: true, text: async () => JSON.stringify(o.method === 'POST' ? { id: 'n', revisionDate: 'd' } : { privateKey: posted ? after : mine }) };
      };
      const saving = bw.saveCipher(s, v1, null, { name: 'x', uris: [] });
      await (fails ? assert.rejects(saving, fails) : saving);
    }
    // no answer to the second look: it says so, and a passkey then doesn't go to the site. A login of an organization isn't under this key, so there is none.
    let looks = 0;
    globalThis.fetch = async (_u, o) => (o.method === 'POST' || o.method === 'PUT' || !looks++ ? { ok: true, text: async () => JSON.stringify(o.method === 'GET' ? { privateKey: mine } : { id: 'n', revisionDate: 'd' }) } : new Promise(() => {}));
    const { setTimeout: wait } = globalThis, waits = [];
    globalThis.setTimeout = (f, ms) => (waits.push(ms), wait(f, ms / 1000));
    try {
      await assert.rejects(bw.saveCipher(s, v1, null, { name: 'x', uris: [], passkey }), /The site was not given this passkey/);
      looks = 0;
      await assert.rejects(bw.saveCipher(s, v1, null, { name: 'x', uris: [] }), /^Error: Saved, but the server did not answer/);
    } finally { globalThis.setTimeout = wait; }
    assert.deepEqual(waits, [20e3, 20e3]);
    looks = 0;
    await bw.saveCipher(s, v1, { id: 'o', key: orgKey, uris: [], raw: { id: 'o', organizationId: 'o', login: {} } }, { name: 'x', uris: [] });
    assert.equal(looks, 1);
    // no request but the download of the vault may hang for good
    const limits = {};
    globalThis.fetch = async (u, o) => { limits[`${o.method} ${new URL(u).pathname.split('/').at(-1)}`] = !!o.signal; return { ok: true, json: async () => ({ access_token: 'new', expires_in: 3600 }), text: async () => JSON.stringify({ id: 'n', revisionDate: 'd', privateKey: mine }) }; };
    await bw.saveCipher(s, v1, null, { name: 'x', uris: [] });
    await bw.api(s, '/sync');
    await bw.api({ ...s, onTokens: () => {}, tokens: { ...s.tokens, refresh: 'r', expires: 0 } }, '/accounts/profile');
    assert.deepEqual(limits, { 'GET profile': true, 'POST ciphers': true, 'GET sync': false, 'POST token': true });
    // the last moment to stop a save is after the checks; an edit without an answer says it may be there too
    const mineItem = { id: 'e', key: v1, uris: [], raw: { id: 'e', login: {} } }, calls = [];
    globalThis.fetch = async (_u, o) => { calls.push(o.method); if (o.method !== 'GET') throw new Error('timed out'); return { ok: true, text: async () => JSON.stringify({ privateKey: mine }) }; };
    await assert.rejects(bw.saveCipher(s, v1, mineItem, { name: 'x', uris: [] }, () => { calls.push('go'); throw new Error('Cancelled'); }), /Cancelled/);
    await assert.rejects(bw.saveCipher(s, v1, mineItem, { name: 'x', uris: [] }), /may have been saved/);
    assert.deepEqual(calls, ['GET', 'go', 'GET', 'PUT']);
    // no real answer to the check: nothing is sent
    for (const body of ['', '{}']) {
      globalThis.fetch = async (_u, o) => (assert.equal(o.method, 'GET'), { ok: true, text: async () => body });
      await assert.rejects(bw.saveCipher(s, v1, null, { name: 'x', uris: [] }), /Nothing was saved/);
    }
    // a token that runs out during the checks is renewed before that moment, not after it
    const order = [], short = { ...s, onTokens: () => {}, tokens: { ...s.tokens, refresh: 'r', expires: Date.now() + 90e3 } };
    globalThis.fetch = async (u, o) => (order.push(`${o.method} ${new URL(u).pathname.split('/').at(-1)}`), { ok: true, json: async () => ({ access_token: s.tokens.access, expires_in: 3600 }), text: async () => JSON.stringify({ id: 'n', revisionDate: 'd', privateKey: mine }) });
    await bw.saveCipher(short, v1, null, { name: 'x', uris: [] }, () => { order.push('go'); });
    assert.deepEqual(order, ['GET profile', 'POST token', 'go', 'POST ciphers', 'GET profile']);
    // a token answer that was cut off or is something else is not kept
    for (const json of [async () => { throw new DOMException('cut off', 'TimeoutError'); }, async () => ({}), async () => { throw new SyntaxError('a page'); }]) {
      const old = { access: 'old', refresh: 'r', expires: 0 }, t = { ...s, tokens: old, onTokens: () => assert.fail('kept') };
      globalThis.fetch = async () => ({ ok: true, json });
      await assert.rejects(bw.api(t, '/accounts/profile'), /cut off|did not answer as/);
      assert.equal(t.tokens, old);
    }
    globalThis.fetch = fetchNow;
  }
  // a new login whose answer is lost may be there already; one that was refused is not
  privateKey = null; // an account without one can save too
  const answering = globalThis.fetch;
  for (const [post, says] of [[() => { throw new TypeError('Failed to fetch'); }, /may have been saved/], [() => ({ ok: false, status: 502, text: async () => '' }), /may have been saved/],
    [() => ({ ok: true, text: async () => '' }), /may have been saved/], [() => ({ ok: true, text: async () => '{}' }), /may have been saved/],
    [() => ({ ok: true, text: async () => '{"id":"request-1","error":"bad gateway"}' }), /may have been saved/], [() => ({ ok: false, status: 400, text: async () => 'no' }), /^Error: POST .ciphers failed \(400\)/]]) {
    globalThis.fetch = async (u, o) => (o.method === 'POST' ? post() : answering(u, o));
    await assert.rejects(bw.saveCipher(s, key, null, { name: 'x', uris: [] }), says);
  }
  globalThis.fetch = realFetch;
  console.log('V2 encryption ok');
}
const jwt = `x.${Buffer.from(JSON.stringify({ sub: 'user' })).toString('base64url')}.x`;
const oldFetch = globalThis.fetch;
let savedBody;
globalThis.fetch = async (_url, options) => (options.body && (savedBody = JSON.parse(options.body)), { ok: true, text: async () => JSON.stringify({ id: 'saved', revisionDate: 'd', privateKey: null }) });
const rawUnknown = { id: 'raw', revisionDate: '1', type: 1, data: '{"Name":"2.old"}', opaque: 'keep', login: {} };
await bw.saveCipher({ server: 'https://vault.example', tokens: { access: jwt, expires: Date.now() + 60e3 } }, k,
  { id: 'raw', raw: rawUnknown, key: k, password: 'old', uris: [] },
  { name: 'Name', username: 'u', password: 'new', totp: '', notes: '', uris: [] });
{ // attachments go back with their keys, in the form the server takes them
  const raw = { id: 'att', revisionDate: '1', type: 1, login: {}, attachments: [{ id: 'f1', fileName: '2.name', key: '2.key', url: 'x', size: '1' }] };
  const kept = savedBody;
  await bw.saveCipher({ server: 'https://vault.example', tokens: { access: jwt, expires: Date.now() + 60e3 } }, k,
    { id: 'att', raw, key: k, uris: [] }, { name: 'Name', username: '', password: '', totp: '', notes: '', uris: [] });
  assert.deepEqual([savedBody.attachments2, savedBody.attachments], [{ f1: { fileName: '2.name', key: '2.key' } }, undefined]);
  savedBody = kept;
}
{ // logins that can't work say why
  const answer = (status, j) => ({ ok: status === 200, status, json: async () => j, text: async () => JSON.stringify(j) });
  globalThis.fetch = async () => answer(502, {});
  await assert.rejects(bw.login('https://vault.example', 'a@b.c', 'pw', 'd'), /Could not reach the server/);
  globalThis.fetch = async (u) => (String(u).includes('prelogin') ? answer(200, { kdf: 0, kdfIterations: 5000 }) : answer(400, { TwoFactorProviders2: { 7: null } }));
  await assert.rejects(bw.login('https://vault.example', 'a@b.c', 'pw', 'd'), /Only authenticator app and email 2FA/);
  { // two-step login by email: asked for when it is the only way or chosen, and not again when a code is given
    const seen = [];
    let providers = { 1: { Email: 'b***@site.example' } }, status = 200;
    globalThis.fetch = async (u, o) => {
      if (String(u).includes('prelogin')) return answer(200, { kdf: 0, kdfIterations: 5000 });
      if (String(u).endsWith('/api/two-factor/send-email-login')) return seen.push([JSON.parse(o.body), o.headers['Device-Identifier']]), answer(status, { message: 'Too many' });
      seen.push(new URLSearchParams(o.body));
      return answer(400, { TwoFactorProviders2: providers });
    };
    const fails = async (code, remember) => { seen.length = 0; return bw.login('https://vault.example', 'a@b.c', 'pw', 'dev', code, remember).then(() => assert.fail(), (e) => e); };
    let e = await fails();
    assert.deepEqual([e.message, e.need, e.provider, seen.length], ['Code emailed to b***@site.example', '2fa', 1, 2]);
    assert.deepEqual(seen[1], [{ email: 'a@b.c', masterPasswordHash: seen[0].get('password'), deviceIdentifier: 'dev' }, 'dev']);
    e = await fails({ kind: '2fa', provider: 1, value: '' });
    assert.deepEqual([e.provider, seen.length, seen[0].get('twoFactorProvider')], [1, 1, '1'], 'no second mail for an empty code');
    status = 429;
    assert.deepEqual([(await fails()).message, (await fails()).need], ['Too many', undefined], 'the mail was not sent');
    status = 200;
    providers = { 0: null, 1: { Email: 'b***@site.example' } };
    e = await fails(undefined, 'old');
    assert.deepEqual([e.message, e.provider, e.canEmail, seen.length], ['Authenticator code', 0, true, 1]);
    e = await fails({ kind: 'send' }, 'old');
    assert.deepEqual([e.provider, seen.length, seen[0].get('twoFactorToken')], [1, 2, null], 'asked for by hand');
  }
  { // the server's salt is used, now and when unlocking later; an email outside Latin-1 can log in
    const kdf = { kdf: 0, kdfIterations: 5000 }, mail = 'zoë.łukasz@site.example', key = crypto.getRandomValues(new Uint8Array(64));
    const protectedKey = await bw.encrypt(key, await bw.stretch(await bw.makeMasterKey('pw', 'old@site.example', kdf)));
    let sent;
    globalThis.fetch = async (u, o) => (String(u).includes('prelogin') ? answer(200, { ...kdf, salt: 'old@site.example' })
      : (sent = o.headers['Auth-Email'], answer(200, { Key: protectedKey, access_token: 'a', refresh_token: 'r', expires_in: 3600 })));
    const r = await bw.login('https://vault.example', mail, 'pw', 'd');
    assert.deepEqual(r.userKey, key, 'salt from the server');
    assert.deepEqual(await bw.unlock('pw', mail, r.kdf, r.protectedKey), key, 'and it is kept for unlocking');
    assert.equal(Buffer.from(sent, 'base64url').toString(), mail);
    globalThis.fetch = async () => answer(200, { ...kdf, salt: ' A@B.c' });
    assert.equal((await bw.prelogin('https://vault.example', 'a@b.C')).salt, undefined, 'the email in another case, as the official apps read it');
  }
  globalThis.fetch = async (u) => (String(u).includes('prelogin') ? answer(200, { kdf: 0, kdfIterations: 5000 }) : answer(400, { ErrorModel: { Message: 'Please update your app to continue using Bitwarden' } }));
  await assert.rejects(bw.login('https://vault.example', 'a@b.c', 'pw', 'd'), /newer version of BW Lite/, 'which is all that helps');
}
globalThis.fetch = oldFetch;
assert.equal(savedBody.opaque, 'keep', 'unknown cipher fields survive an edit');
assert.ok(!('data' in savedBody), 'Bitwarden would store the old fields it sent in there instead of the edited ones');
assert.equal(savedBody.lastKnownRevisionDate, '1', 'edits keep the revision captured by the form for optimistic concurrency');
await assert.rejects(bw.saveCipher({ server: 'https://vault.example', tokens: { access: jwt, expires: Date.now() + 60e3 } }, k,
  { id: 'ro', raw: { edit: false }, key: k }, { name: 'x', username: '', password: '', totp: '', notes: '', uris: [] }), /read-only/i);
await assert.rejects(bw.saveCipher({ server: 'https://vault.example', tokens: { access: jwt, expires: Date.now() + 60e3 } }, k,
  { id: 'missing' }, { name: 'x', username: '', password: '', totp: '', notes: '', uris: [] }), /incomplete/i);
const item = (uris, m) => ({ uris, m });
assert.ok(bw.matches(item(['https://accounts.google.com/login']), 'https://mail.google.com/'));
assert.ok(bw.matches(item(['github.com']), 'https://github.com/login'));
assert.ok(!bw.matches(item(['https://a.co.uk']), 'https://b.co.uk/'));
assert.ok(!bw.matches(item(['http://192.168.1.10']), 'http://10.0.1.10/'));
assert.ok(!bw.matches(item(['androidapp://com.foo']), 'https://evil.com/'));
assert.equal(bw.baseDomain('login.github.io'), 'login.github.io');
assert.equal(bw.baseDomain('foo.pages.dev'), 'foo.pages.dev');
assert.equal(bw.baseDomain('a.co.uk'), 'a.co.uk');
assert.ok(bw.isPublicSuffix('github.io'));
assert.ok(!bw.isPublicSuffix('login.github.io'));
assert.ok(!bw.matches(item(['https://alice.github.io']), 'https://bob.github.io/'));
assert.ok(!bw.matches(item(['https://alice.pages.dev']), 'https://bob.pages.dev/'));
assert.equal(bw.baseDomain('city.kawasaki.jp'), 'city.kawasaki.jp'); // PSL exception
assert.equal(bw.baseDomain('a.b.ck'), 'a.b.ck'); // PSL wildcard
assert.equal(bw.baseDomain('BÜCHER.DE'), 'xn--bcher-kva.de'); // IDNA normalization
assert.ok(bw.matches(item(['https://BÜCHER.DE']), 'https://xn--bcher-kva.de/'));
assert.ok(bw.isPublicSuffix('公司.cn'), 'Unicode PSL rules are normalized to IDNA');
assert.equal(bw.baseDomain('alice.公司.cn'), 'alice.xn--55qx5d.cn');
assert.ok(!bw.matches(item(['https://alice.公司.cn']), 'https://bob.公司.cn/'));
const ror = { origins: ['https://facebook.com', 'https://www.facebook.com', 'not a url', 'https://github.io', 'https://a.messenger.com', 'https://instagram.com', 'https://meta.com', 'https://muse.ai', 'https://sixth.example', 'https://www.instagram.com'] };
assert.ok(bw.relatedOrigin(ror, 'https://www.facebook.com'));
assert.ok(bw.relatedOrigin(ror, 'https://www.instagram.com'), 'a label already seen still counts after the limit');
assert.ok(!bw.relatedOrigin(ror, 'https://sixth.example'), 'only 5 distinct labels count');
assert.ok(!bw.relatedOrigin(ror, 'https://m.facebook.com'));
assert.ok(!bw.relatedOrigin({}, 'https://www.facebook.com'));
assert.ok(!bw.matches({ uris: ['https://old.invalid'], d: ['example.com'] }, 'https://example.com/', null));
// per-URI match types: 1 host, 2 starts with, 3 exact, 4 regex, 5 never
assert.ok(bw.matches(item(['https://a.example.com'], [1]), 'https://a.example.com/x'));
assert.ok(!bw.matches(item(['https://a.example.com'], [1]), 'https://b.example.com/'));
assert.ok(!bw.matches(item(['https://a.example.com:8443'], [1]), 'https://a.example.com/'));
assert.ok(bw.matches(item(['https://example.com/app'], [2]), 'https://example.com/app/login'));
assert.ok(!bw.matches(item(['https://example.com/app'], [2]), 'https://example.com/other'));
assert.ok(bw.matches(item(['https://example.com/login'], [3]), 'https://example.com/login'));
assert.ok(!bw.matches(item(['https://example.com/login'], [3]), 'https://example.com/login?x'));
assert.ok(bw.matches(item(['^https://(www\\.)?example\\.com/'], [4]), 'https://www.example.com/a'));
assert.ok(!bw.matches(item(['(unclosed'], [4]), 'https://example.com/'));
assert.ok(!bw.matches(item(['https://example.com'], [5]), 'https://example.com/'));
assert.ok(bw.matches(item(['https://example.com', 'https://x.org'], [5, null]), 'https://x.org/'));
// equivalent domains
const eq = bw.equivalents([['youtube.com', 'google.com', 'google.co.uk']]);
assert.ok(bw.matches(item(['https://accounts.google.com']), 'https://www.youtube.com/', eq));
assert.ok(bw.matches(item(['https://google.co.uk']), 'https://accounts.google.com/', eq));
assert.ok(!bw.matches(item(['https://accounts.google.com']), 'https://www.youtube.com/'));
const transitive = bw.equivalents([['one.example', 'two.example'], ['two.example', 'three.example']]);
assert.ok(bw.matches(item(['https://one.example']), 'https://three.example/', transitive));
assert.ok(!bw.matches({ bad: true }, 'https://example.com/'));
// best first: last used, then vault order
const logins = [{ a: 'v2', id: '1', uris: ['x.com'] }, { a: 'v1', id: '2', uris: ['x.com'] }, { a: 'v1', id: '3', uris: ['y.com'] }];
const rank = (a) => ['v1', 'v2'].indexOf(a);
assert.deepEqual(bw.forSite(logins, 'https://x.com/', null, rank).map((i) => i.id), ['2', '1']);
assert.deepEqual(bw.forSite(logins, 'https://x.com/', null, rank, { 'v2:1': 5 }).map((i) => i.id), ['1', '2']);
const perVaultEq = new Map([
  ['v1', bw.equivalents([['one.example', 'shared.example']])],
  ['v2', bw.equivalents([['two.example', 'other.example']])],
]);
const grouped = [{ a: 'v1', id: 'one', uris: ['https://one.example'] }, { a: 'v2', id: 'two', uris: ['https://two.example'] }];
assert.deepEqual(bw.forSite(grouped, 'https://shared.example/', (i) => perVaultEq.get(i.a), rank).map((i) => i.id), ['one']);
{ // an edited URL keeps the match type of the URL in its place
  const k = crypto.getRandomValues(new Uint8Array(64)), realFetch = globalThis.fetch;
  let body;
  globalThis.fetch = async (_, o) => (o.body && (body = JSON.parse(o.body)), { ok: true, text: async () => '{"id":"i","revisionDate":"d","privateKey":null}' });
  const s = { server: 'https://vault.example', tokens: { access: `x.${btoa('{"sub":"u"}')}.y`, expires: Infinity } };
  const old = { id: 'c', key: k, uris: ['https://old.example'], raw: { id: 'c', login: { uris: [{ uri: '2.x', match: 3 }] } } };
  await bw.saveCipher(s, k, old, { name: 'n', uris: ['https://new.example'] }).finally(() => (globalThis.fetch = realFetch));
  assert.equal(body.login.uris[0].match, 3);
}

// Two popup-like contexts must merge account patches while one is suspended;
// the second writer must never replace the first writer's latest list.
let accountRows = [{ id: 'a', label: 'A' }];
const accountStorage = {
  async get() { return { accounts: structuredClone(accountRows) }; },
  async set({ accounts }) { await new Promise((resolve) => setTimeout(resolve, 0)); accountRows = structuredClone(accounts); },
};
const oldLocks = globalThis.navigator?.locks;
Object.defineProperty(globalThis.navigator, 'locks', { configurable: true, value: {
  queue: Promise.resolve(),
  request(_name, _options, fn) { const job = this.queue.catch(() => {}).then(fn); this.queue = job.catch(() => {}); return job; },
} });
await Promise.all([
  mutateAccounts(accountStorage, async (rows) => { await new Promise((resolve) => setTimeout(resolve, 2)); return rows.map((a) => ({ ...a, label: 'renamed' })); }),
  mutateAccounts(accountStorage, (rows) => [...rows, { id: 'b', label: 'B' }]),
]);
assert.deepEqual(accountRows, [{ id: 'a', label: 'renamed' }, { id: 'b', label: 'B' }]);
await mutateAccounts(accountStorage, (rows) => rows.filter((a) => a.id !== 'a'));
await mutateAccounts(accountStorage, (rows) => rows.map((a) => a.id === 'a' ? { ...a, persistKey: 'stale' } : a));
assert.ok(!accountRows.some((a) => a.id === 'a'), 'a removed account cannot be resurrected by a stale patch');
if (oldLocks) Object.defineProperty(globalThis.navigator, 'locks', { configurable: true, value: oldLocks });
else delete globalThis.navigator.locks;
const oldChrome = globalThis.chrome;
let fillCalls = 0;
const fillTargets = [];
globalThis.chrome = { scripting: { executeScript: async ({ target, files, func }) => {
  fillCalls++;
  fillTargets.push(target);
  if (files) return [];
  if (target.allFrames) return [{ frameId: 0, result: 'https://example.com/login' }];
  return [{ result: true }];
} } };
let authorized = false;
assert.equal(await fillTab(1, { uris: ['https://example.com'] }, null, null, async () => authorized), false);
assert.equal(fillCalls, 0, 'fill does not inject before the authorization guard');
authorized = true;
assert.equal(await fillTab(1, { uris: ['https://example.com'] }, null, null, async () => authorized), true);
assert.deepEqual(fillTargets, [{ tabId: 1, allFrames: true }, { tabId: 1, allFrames: true }, { tabId: 1, frameIds: [0] }],
  'fill checks every frame and fills only the matching one');
if (oldChrome) globalThis.chrome = oldChrome;
else delete globalThis.chrome;
console.log('offline checks ok');

// Passkeys: a credential made by passkeyCreate signs assertions its public key verifies
const fromB64u = (s) => Buffer.from(s, 'base64url');
const challenge = bw.b64u(crypto.getRandomValues(new Uint8Array(32)));
const created = await bw.passkeyCreate({ challenge, rp: { name: 'Ex' }, user: { id: 'dXNlcg', name: 'ben' } }, 'https://login.example.com', 'example.com');
const pkReg = created.result.response;
assert.deepEqual(JSON.parse(fromB64u(pkReg.clientDataJSON)), { type: 'webauthn.create', challenge, origin: 'https://login.example.com', crossOrigin: false });
const regAuth = fromB64u(pkReg.authenticatorData);
assert.deepEqual(new Uint8Array(regAuth.subarray(0, 32)), new Uint8Array(nodeCrypto.createHash('sha256').update("example.com").digest()));
assert.equal(regAuth[32], 0x5d);
assert.deepEqual(new Uint8Array(regAuth.subarray(55, 55 + 16)), bw.credIdBytes(created.passkey.credentialId));
assert.ok(fromB64u(pkReg.attestationObject).includes(regAuth), 'attestationObject embeds authData');
async function verifyGet(passkey, publicKeyB64u) {
  const as = (await bw.passkeyGet(passkey, { challenge }, 'https://example.com')).response;
  const signed = Buffer.concat([fromB64u(as.authenticatorData), nodeCrypto.createHash('sha256').update(fromB64u(as.clientDataJSON)).digest()]);
  assert.ok(nodeCrypto.verify('sha256', signed, { key: fromB64u(publicKeyB64u), format: 'der', type: 'spki' }, fromB64u(as.signature)), 'assertion verifies');
  assert.equal(as.userHandle, 'dXNlcg');
}
for (let i = 0; i < 20; i++) await verifyGet(created.passkey, pkReg.publicKey); // DER edge cases (leading zero / high bit) vary per signature
assert.deepEqual(bw.credIdBytes('b64.AAEC'), new Uint8Array([0, 1, 2]));
console.log('passkey create + sign ok');

// The page bridge forwards an allowlist, never the page's arbitrary message object.
const bridgeListeners = {}, bridgePosts = [], bridgeRuntime = [];
const bridgeWindow = {};
const bridgeContext = {
  window: bridgeWindow, location: { origin: 'https://example.com' },
  addEventListener: (name, fn) => (bridgeListeners[name] = fn),
  postMessage: (m, origin) => bridgePosts.push({ m, origin }),
  chrome: {
    runtime: {
      sendMessage: async (m) => (bridgeRuntime.push(m), { bwliteRes: m.bwliteReq, fallback: true, secret: 'discard' }),
      onMessage: { addListener: (fn) => (bridgeListeners.runtime = fn) },
    },
  },
};
vm.runInNewContext(await readFile('./bridge.js', 'utf8'), bridgeContext);
await bridgeListeners.message({ source: bridgeWindow, data: {
  bwliteReq: 'bridge-1', kind: 'get', options: { challenge: 'c', rpId: 'example.com', evil: 'discard' }, evil: 'discard',
} });
assert.equal(JSON.stringify(bridgeRuntime), JSON.stringify([{ bwliteReq: 'bridge-1', kind: 'get', options: { challenge: 'c', rpId: 'example.com' } }]));
assert.equal(JSON.stringify(bridgePosts[0]), JSON.stringify({ m: { bwliteRes: 'bridge-1', fallback: true }, origin: 'https://example.com' }));
bridgeListeners.runtime({ bwliteRes: 'bridge-1', fallback: true, secret: 'discard' });
assert.equal(bridgePosts.at(-1).m.secret, undefined);
bridgeListeners.runtime({ bwliteRes: 'bridge-1', result: {
  id: 'id', rawId: 'raw', type: 'public-key', clientExtensionResults: { credProps: { rk: true }, secret: 'discard' },
  response: { signature: 's', secret: 'discard' },
} });
assert.equal(bridgePosts.at(-1).m.result.response.secret, undefined);
assert.equal(JSON.stringify(bridgePosts.at(-1).m.result.clientExtensionResults), JSON.stringify({ credProps: { rk: true } }));
await bridgeListeners.message({ source: bridgeWindow, data: {
  bwliteReq: 'bridge-2', kind: 'get', options: { challenge: 'c', allowCredentials: [{ id: 'ok' }, { noId: true }] },
} });
assert.deepEqual(bridgeRuntime.at(-1).options.allowCredentials, [{ id: 'ok' }, { noId: true }], 'bridge does not broaden malformed credential lists');
await bridgeListeners.message({ source: bridgeWindow, data: { bwliteReq: 'bridge-3', kind: 'get', options: null } });
assert.equal(JSON.stringify(bridgePosts.at(-1)), JSON.stringify({ m: { bwliteRes: 'bridge-3', fallback: true }, origin: 'https://example.com' }), 'malformed requests fall back immediately');
await bridgeListeners.message({ source: bridgeWindow, data: {
  bwliteReq: 'bridge-4', kind: 'create', options: { challenge: 'c', authenticatorSelection: { authenticatorAttachment: 'cross-platform' }, evil: 'discard' },
} });
assert.deepEqual(bridgeRuntime.at(-1).options.authenticatorSelection, { authenticatorAttachment: 'cross-platform' }, 'unsupported requirements reach the authoritative validator');
bridgeContext.chrome.runtime.sendMessage = () => { throw new Error('Extension context invalidated.'); }; // extension reloaded under the page
await bridgeListeners.message({ source: bridgeWindow, data: { bwliteReq: 'bridge-5', kind: 'get', options: { challenge: 'c' } } });
assert.equal(JSON.stringify(bridgePosts.at(-1).m), JSON.stringify({ bwliteRes: 'bridge-5', fallback: true }), 'a dead extension context hands the request to the browser');
console.log('bridge boundary checks ok');

// Minimal Chrome storage/runtime harness for service-worker regressions; no browser or Docker is needed.
let windowClosed;
const changesListeners = [], runtimeListeners = [], tabUpdates = [], sentTabs = [], createdWindows = [];
const makeArea = (area) => {
  const data = new Map();
  const keyList = (keys) => keys === null ? [...data.keys()] : Array.isArray(keys) ? keys : typeof keys === 'string' ? [keys] : Object.keys(keys || {});
  return {
    data,
    async get(keys) { const out = {}; for (const k of keyList(keys)) if (data.has(k)) out[k] = data.get(k); return out; },
    async set(values) { const changes = {}; for (const [k, v] of Object.entries(values)) { changes[k] = { oldValue: data.get(k), newValue: v }; data.set(k, v); } for (const fn of changesListeners) await fn(changes, area); },
    async remove(keys) { const changes = {}; for (const k of keyList(keys)) if (data.has(k)) { changes[k] = { oldValue: data.get(k) }; data.delete(k); } for (const fn of changesListeners) await fn(changes, area); },
    async clear() { return this.remove([...data.keys()]); },
  };
};
const localStore = makeArea('local'), sessionStore = makeArea('session');
globalThis.chrome = {
  storage: {
    local: localStore, session: sessionStore,
    onChanged: { addListener: (fn) => changesListeners.push(fn) },
  },
  action: { setBadgeBackgroundColor: () => {}, setBadgeText: async () => {}, openPopup: async () => {} },
  commands: { onCommand: { addListener: () => {} } },
  tabs: {
    query: async () => [], get: async (id) => ({ id, url: 'https://two.example/home' }),
    sendMessage: async (...args) => sentTabs.push(args),
    onUpdated: { addListener: (fn) => tabUpdates.push(fn) }, onRemoved: { addListener: () => {} },
  },
  windows: { create: async (o) => ({ id: createdWindows.push(o) }), update: async () => {}, get: async () => ({}), onRemoved: { addListener: (fn) => (windowClosed = fn) } },
  runtime: { onMessage: { addListener: (fn) => runtimeListeners.push(fn) } },
  scripting: { executeScript: async () => [] },
};
await import(`./background.js?offline=${Date.now()}`);
const sendRuntime = (message, sender = { tab: { id: 1 }, url: 'https://one.example/' }) => new Promise((resolve) => {
  for (const listener of runtimeListeners) {
    let answered = false;
    const reply = (value) => { answered = true; resolve(value); };
    const ret = listener(message, sender, reply);
    if (ret !== true && !answered) resolve(undefined);
  }
});
const accountA = { id: 'a', label: 'A' }, accountB = { id: 'b', label: 'B' };
await localStore.set({ accounts: [accountA, accountB] });
const testSessionKey = bw.b64(new Uint8Array(64));
await sessionStore.set({ 'a:key': testSessionKey, 'a:list': '{bad', 'b:key': testSessionKey, 'b:list': JSON.stringify([{ id: 'b1', name: 'B', username: 'u', password: 'p', uris: ['https://two.example'] }]) });
const warn = console.warn;
console.warn = () => {};
const menu = await sendRuntime({ bwliteMenu: true }, { tab: { id: 1 }, url: 'https://two.example/login' });
console.warn = warn;
assert.equal(menu[0].username, 'u', 'one corrupt account must not hide another account');
await localStore.set({ accounts: [accountA, accountB, { id: 'c', label: 'C' }] });
await sessionStore.set({ 'c:list': JSON.stringify([{ id: 'c1', name: 'C', username: 'leak', password: 'p', uris: ['https://two.example'] }]) });
const noStaleList = await sendRuntime({ bwliteMenu: true }, { tab: { id: 1 }, url: 'https://two.example/login' });
assert.ok(!noStaleList.some((i) => i.username === 'leak'), 'a list without its session key is never exposed');
await localStore.set({
  'a:eq': [['one.example', 'shared.example']], 'b:eq': [['two.example', 'other.example']],
});
await sessionStore.set({
  'a:key': testSessionKey,
  'a:list': JSON.stringify([{ id: 'a1', name: 'A', username: 'a', password: 'p', uris: ['https://one.example'] }]),
  'b:list': JSON.stringify([{ id: 'b1', name: 'B', username: 'b', password: 'p', uris: ['https://two.example'] }]),
});
const perAccountMenu = await sendRuntime({ bwliteMenu: true }, { tab: { id: 1 }, url: 'https://shared.example/login' });
assert.deepEqual(perAccountMenu.map((i) => i.username), ['a'], 'equivalent domains stay scoped to their account');
await sessionStore.set({ 'b:list': JSON.stringify([{ id: 'b1', name: 'B', username: 'b', password: 'p', totp: 'otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=7', uris: ['https://two.example'] }]) });
const badTotpFill = await sendRuntime({ bwliteFillKey: 'b:b1' }, { tab: { id: 1 }, url: 'https://two.example/login' });
assert.equal(badTotpFill.password, 'p', 'bad TOTP does not suppress password fill');
assert.equal(badTotpFill.code, null, 'bad TOTP is omitted from the clipboard payload');
{ // a sync that lands while the fill is being prepared
  const get = sessionStore.get;
  sessionStore.get = async (k) => {
    const was = await get.call(sessionStore, k);
    if (k !== 'b:key') return was;
    sessionStore.get = get;
    await sessionStore.set({ 'b:list': JSON.stringify([{ id: 'b1', name: 'B', username: 'b', password: 'newer', uris: ['https://two.example'] }]) });
    return was;
  };
  const page = { tab: { id: 1 }, url: 'https://two.example/login' };
  assert.equal(await sendRuntime({ bwliteFillKey: 'b:b1' }, page), null, 'a password replaced meanwhile is not filled');
  assert.equal((await sendRuntime({ bwliteFillKey: 'b:b1' }, page)).password, 'newer');
}
await Promise.all([
  sendRuntime({ bwliteUsed: { a: 'b', id: 'b1' } }, {}),
  sendRuntime({ bwliteUsed: { a: 'b', id: 'b2' } }, {}),
]);
assert.deepEqual(Object.keys((await localStore.get('used')).used).sort(), ['b:b1', 'b:b2']);
const fallback = await sendRuntime({ bwliteReq: 'rp-1', kind: 'create', options: {
  challenge: 'c', rp: { id: 'github.io', name: 'x' }, user: { id: 'u', name: 'u' }, pubKeyCredParams: [{ alg: -7 }],
} }, { origin: 'https://login.github.io', tab: { id: 1 }, url: 'https://login.github.io/' });
assert.equal(fallback.fallback, true, 'a private public suffix cannot be an RP ID');
const pagesFallback = await sendRuntime({ bwliteReq: 'rp-pages', kind: 'create', options: {
  challenge: 'c', rp: { id: 'pages.dev', name: 'x' }, user: { id: 'u', name: 'u' }, pubKeyCredParams: [{ alg: -7 }],
} }, { origin: 'https://app.pages.dev', tab: { id: 1 }, url: 'https://app.pages.dev/' });
assert.equal(pagesFallback.fallback, true, 'a private pages.dev suffix cannot be an RP ID');
const malformedAllow = await sendRuntime({ bwliteReq: 'pk-malformed', kind: 'get', options: {
  challenge: 'c', allowCredentials: [{ id: 'ok' }, { noId: true }],
} }, { origin: 'https://app.example', tab: { id: 1 }, url: 'https://app.example/' });
assert.equal(malformedAllow.fallback, true, 'malformed allowCredentials never broaden a restricted request');
await sendRuntime({ bwliteReq: 'rp-2', kind: 'create', options: {
  challenge: 'c', rp: { id: 'login.github.io', name: 'x' }, user: { id: 'u', name: 'u' }, pubKeyCredParams: [{ alg: -7 }],
} }, { origin: 'https://login.github.io', tab: { id: 1 }, url: 'https://login.github.io/' });
assert.ok(createdWindows.length, 'a registrable private suffix may be an RP ID');
const windowsBefore = createdWindows.length;
await sendRuntime({ bwliteReq: 'rp-real', kind: 'create', options: {
  challenge: 'c'.repeat(1670), timeout: 60000, rp: { name: 'x' }, user: { id: 'u', name: 'u' }, pubKeyCredParams: [{ alg: -7 }],
  authenticatorSelection: { residentKey: 'required', userVerification: 'required' }, extensions: { appid: 'x' },
} }, { origin: 'https://login.github.io', tab: { id: 2 }, url: 'https://login.github.io/' }); // tab 1 has rp-2 pending
assert.equal(createdWindows.length, windowsBefore + 1, 'everyday options (timeout, UV, residentKey, extensions) open BW Lite');
const securityKey = await sendRuntime({ bwliteReq: 'rp-key', kind: 'create', options: {
  challenge: 'c', rp: { name: 'x' }, user: { id: 'u', name: 'u' }, pubKeyCredParams: [{ alg: -7 }],
  authenticatorSelection: { authenticatorAttachment: 'cross-platform' },
} }, { origin: 'https://login.github.io', tab: { id: 1 }, url: 'https://login.github.io/' });
assert.equal(securityKey.fallback, true, 'a request for a security key goes to the browser');
await sendRuntime({ bwliteReq: 'rp-3', kind: 'create', options: {
  challenge: 'c', rp: { name: 'x' }, user: { id: 'u', name: 'u' }, pubKeyCredParams: [{ alg: -7 }],
} }, { origin: 'https://localhost', tab: { id: 3 }, url: 'https://localhost/' });
// One pending request per tab (tab 1 still has rp-2); WebAuthn L3 tolerates unknown transports and empty pubKeyCredParams.
const create = (extra = {}) => ({ challenge: 'c', rp: { name: 'x' }, user: { id: 'u', name: 'u' }, pubKeyCredParams: [{ alg: -7 }], ...extra });
const dup = await sendRuntime({ bwliteReq: 'rp-dup', kind: 'create', options: create() },
  { origin: 'https://login.github.io', tab: { id: 1 }, url: 'https://login.github.io/' });
assert.equal(dup.error?.name, 'NotAllowedError', 'a second passkey request from the same tab opens no window');
const windowsBeforeL3 = createdWindows.length;
await sendRuntime({ bwliteReq: 'rp-cable', kind: 'get', options: { challenge: 'c', allowCredentials: [{ id: 'x', transports: ['cable'] }] } },
  { origin: 'https://login.github.io', tab: { id: 4 }, url: 'https://login.github.io/' });
await sendRuntime({ bwliteReq: 'rp-noparams', kind: 'create', options: create({ pubKeyCredParams: [] }) },
  { origin: 'https://login.github.io', tab: { id: 5 }, url: 'https://login.github.io/' });
assert.equal(createdWindows.length, windowsBeforeL3 + 2, 'unknown transports and empty pubKeyCredParams open BW Lite');
const pending = () => [...sessionStore.data.values()].filter((v) => v?.tabId === 5).length;
assert.equal(pending(), 1);
await windowClosed(createdWindows.length + 100); // some other window
assert.equal(pending(), 1);
await windowClosed(createdWindows.length); // tab 5's
assert.equal(pending(), 0, 'closing a passkey window frees its tab');
for (const k of sessionStore.data.keys()) if (k.startsWith('pk:')) sessionStore.data.delete(k);
const before = sentTabs.length;
await sendRuntime({ bwliteSubmit: { username: 'alice', password: '' } }, { tab: { id: 7 }, url: 'https://one.example/login' });
await sessionStore.set({ 'b:list': JSON.stringify([{ id: 'b1', name: 'B', username: 'bob', password: 'old', uris: ['https://two.example'] }]) });
await sendRuntime({ bwliteSubmit: { username: '', password: 'secret', old: 'old' } }, { tab: { id: 7 }, url: 'https://two.example/login' });
await tabUpdates[0](7, { status: 'complete' }, { id: 7, url: 'https://two.example/home', status: 'complete' });
assert.ok(sentTabs.length > before, 'the current-origin login can create a save offer');
{ // a failed login, then another account by its number
  const page = { tab: { id: 9 }, frameId: 0, url: 'https://two.example/login' };
  const pending = () => sessionStore.data.get('pending:9');
  await sendRuntime({ bwliteSubmit: { username: 'frank', password: 'wrong' } }, page);
  await sendRuntime({ bwliteSubmit: { username: '12345678', password: '', guess: true } }, page);
  assert.equal(pending().offer.username, 'frank', 'a code after the password keeps the offer');
  await sendRuntime({ bwliteSubmit: { username: '', password: 'theirs' } }, page);
  assert.equal(pending().offer, undefined, 'a password after a code or a number is not given to anyone');
  await sendRuntime({ bwliteSubmit: { username: '', password: 'theirs' } }, page);
  assert.equal(pending().offer, undefined, 'nor when it is sent again (Show, then Sign in)');
  await sendRuntime({ bwliteSubmit: { username: 'frank', password: 'wrong' } }, page);
  assert.ok(pending().offer);
  await sendRuntime({ bwliteSubmit: { username: 'frank', password: '445566', unsure: true } }, page);
  assert.equal(pending().offer, undefined, 'an unclear password drops the offer');
  await sendRuntime({ bwliteSubmit: { username: 'frank', password: 'wrong' } }, page);
  await sendRuntime({ bwliteSubmit: { username: '12345678', password: '', guess: false } }, page);
  await sendRuntime({ bwliteSubmit: { username: '', password: 'theirs' } }, page);
  assert.deepEqual([pending().offer.username, pending().offer.password], ['12345678', 'theirs'], 'a number in a username field is a username');
  await sessionStore.remove('pending:9');
}
{ // a login in a frame: the page around it may have moved on before the offer was stored, or not at all yet
  const get = chrome.tabs.get, bars = () => sentTabs.filter(([id, m]) => id === 8 && m.bwliteBar).length;
  chrome.tabs.get = async (id) => ({ id, url: 'https://two.example/home', status: 'complete' });
  const submit = (at) => sendRuntime({ bwliteSubmit: { username: 'eve', password: 'pw', href: 'https://two.example/frame' } },
    { tab: { id: 8, url: at }, frameId: 3, url: 'https://two.example/frame' });
  await submit('https://two.example/home');
  assert.equal(bars(), 0, 'nothing moved yet');
  await sessionStore.remove('pending:8');
  const looked = submit('https://two.example/login'); // a click on Show, and the page moved on before that was stored
  await Promise.all([looked, sendRuntime({ bwliteSubmit: { username: '', password: '', onlyShown: true } }, { tab: { id: 8, url: 'https://two.example/login' }, frameId: 3, url: 'https://two.example/frame' })]);
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(bars(), 0, 'only shown');
  await submit('https://two.example/login');
  await new Promise((r) => setTimeout(r, 20)); // it is offered after what the tab sent since
  assert.equal(bars(), 1, 'moved on already');
  chrome.tabs.get = get;
  sentTabs.splice(sentTabs.findIndex(([id]) => id === 8), 1);
}
const offerKey = sentTabs.findLast(([id, m]) => id === 7 && m.bwliteBar)[1].bwliteBar;
assert.equal((await sessionStore.get(`save:${offerKey}`))[`save:${offerKey}`].username, 'bob', 'a previous origin username must not leak into the offer');
assert.equal((await sessionStore.get(`save:${offerKey}`))[`save:${offerKey}`].tabId, 7, 'save offer is tied to its tab');
assert.equal((await sendRuntime({ bwliteSaveOpen: offerKey }, { tab: { id: 8 }, frameId: 0, url: 'https://two.example/home' })).fallback, true,
  'a different tab cannot open a save offer');
assert.equal((await sendRuntime({ bwliteSaveOpen: offerKey }, { tab: { id: 7 }, frameId: 2, url: 'https://two.example/home' })).fallback, true,
  'a child frame cannot open a top-frame save offer');
assert.equal((await sendRuntime({ bwliteSaveOpen: offerKey }, { tab: { id: 7 }, frameId: 0, url: 'https://evil.example/home' })).fallback, true,
  'a different origin cannot open a save offer');
const openedSave = await sendRuntime({ bwliteSaveOpen: offerKey }, { tab: { id: 7 }, frameId: 0, url: 'https://two.example/home' });
assert.equal(openedSave.opened, true, 'a trusted page click opens the extension save window');
assert.match(createdWindows.at(-1).url, /^popup\.html#save=/);
assert.equal((await sendRuntime({ bwliteSaveOpen: offerKey }, { tab: { id: 7 }, frameId: 0, url: 'https://two.example/home' })).fallback, true,
  'a save offer is single-use');
await sendRuntime({ bwliteSubmit: { username: 'carol', password: '' } }, { tab: { id: 7 }, url: 'https://login.two.example/' });
assert.equal(sessionStore.data.get('pending:7')?.username, 'carol', 'the username step outlives the service worker');
await sendRuntime({ bwliteSubmit: { username: '', password: 'pw2' } }, { tab: { id: 7 }, url: 'https://login.two.example/password' });
const subBefore = sentTabs.length;
await tabUpdates[0](7, { status: 'complete' }, { id: 7, url: 'https://app.two.example/home', status: 'complete' });
assert.equal(sentTabs.length, subBefore + 1, 'a sign-in that lands on another subdomain is offered');
const subKey = sentTabs.at(-1)[1].bwliteBar;
assert.equal(sessionStore.data.get(`save:${subKey}`).username, 'carol', 'a two-step login keeps its username');
assert.equal(sessionStore.data.get(`save:${subKey}`).origin, 'https://login.two.example', 'the offer saves the sign-in page');
assert.deepEqual([sessionStore.data.get('pending:7').offer, JSON.stringify(sessionStore.data.get('pending:7')).includes('pw2')], [undefined, false], 'a pending login is offered once');
assert.equal((await sendRuntime({ bwliteSaveOpen: subKey }, { tab: { id: 7 }, frameId: 0, url: 'https://two.example/home' })).opened, true,
  'the save offer opens from another page of the same site');
{ // offers go nowhere once they are old or the tab is on another site, and are dropped either way
  const submit = () => sendRuntime({ bwliteSubmit: { username: 'gone', password: 'pw' } }, { tab: { id: 11 }, url: 'https://two.example/login' });
  const get = chrome.tabs.get;
  const loaded = (url) => { const at = { id: 11, url, status: 'complete' }; chrome.tabs.get = async () => at; return tabUpdates[0](11, { status: 'complete' }, at); };
  const n = sentTabs.length;
  await submit();
  await loaded('https://elsewhere.example/');
  await submit();
  await sessionStore.set({ 'pending:11': { ...sessionStore.data.get('pending:11'), at: Date.now() - 61e3 } });
  await loaded('https://two.example/home');
  assert.equal(sentTabs.length, n);
  assert.equal(sessionStore.data.get('pending:11').offer, undefined);
  chrome.tabs.get = get;
}
{ // "Never lock" after a browser restart: reading the vault from disk changes storage, which must not drop the offer
  const key = new Uint8Array(64).fill(5);
  await localStore.set({ accounts: [{ id: 'n', label: 'N', persistKey: bw.b64(key) }],
    'n:index5': await bw.encrypt(JSON.stringify([{ id: 'n1', name: 'N', username: 'kept', password: 'p', uris: ['https://two.example'] }]), key) });
  await sessionStore.clear();
  await sendRuntime({ bwliteSubmit: { username: 'after-restart', password: 'pw' } }, { tab: { id: 12 }, url: 'https://two.example/login' });
  assert.equal(sessionStore.data.get('pending:12')?.offer?.username, 'after-restart');
  assert.ok(sessionStore.data.get('n:list'), 'and the vault is open');
}
{ // What is offered to be saved, as background.js describes it. Each row starts afresh; the result is what the next page shows.
  const A = { id: 'A', username: 'alice', password: 'pw-a' }, B = { id: 'B', username: 'bob', password: 'pw-b' };
  const next = 'next', wait = 'wait'; // the page moved on; more than a minute passed
  const send = (username, password, more) => ({ username, password, ...more }), change = (username, old, password) => send(username, password, { old });
  const shown = send('', '', { onlyShown: true }), unfinished = send('', '', { unfinished: true }), unclear = send('', '1234', { unsure: true });
  const none = null, add = (username, password) => `add ${username} ${password}`, update = (ids, password) => `update ${ids} ${password}`;
  const rows = [
    // a sign-in with its username
    ['new site', [], [send('alice', 'x')], add('alice', 'x')],
    ['new site, no username', [], [send('', 'x')], add('', 'x')],
    ['another username', [A], [send('carol', 'x')], add('carol', 'x')],
    ['a new password', [A, B], [send('alice', 'x')], update('A', 'x')],
    ['the case of a username', [A], [send('Alice', 'x')], update('A', 'x')],
    ['the saved password', [A], [send('alice', 'pw-a')], none],
    ["someone else's password, with the username", [A, B], [send('alice', 'pw-b')], update('A', 'pw-b')],
    ['two logins with one username', [A, { ...A, id: 'A2', password: 'pw-2' }], [send('alice', 'x')], update('A,A2', 'x')],
    ['one of them has the password', [A, { ...A, id: 'A2', password: 'pw-2' }], [send('alice', 'pw-2')], none],
    ['a read-only login', [{ ...A, edit: false }], [send('alice', 'x')], none],
    ['one of two is read-only', [{ ...A, edit: false }, { ...A, id: 'A2' }], [send('alice', 'x')], update('A2', 'x')],
    // without
    ['no username, one saved', [A], [send('', 'x')], none],
    ['no username, a saved password', [A, B], [send('', 'pw-b')], none],
    // two steps
    ['two steps', [A], [send('alice', ''), send('', 'x')], update('A', 'x')],
    ['two steps, new', [A], [send('carol', ''), next, send('', 'x')], add('carol', 'x')],
    ['two steps, too slow', [A], [send('bob', ''), wait, send('', 'x')], none],
    ["two steps, someone else's password filled", [A, B], [send('alice', ''), next, send('', 'pw-b')], none],
    ['two steps, corrected username', [A, B], [send('alice', ''), send('bob', ''), send('', 'x')], update('B', 'x')],
    ['only a username', [A], [send('alice', '')], none],
    // again
    ['a second try', [A], [send('alice', 'typo'), send('alice', 'x')], update('A', 'x')],
    ['a second try, saved', [A], [send('alice', 'typo'), send('alice', 'pw-a')], none],
    ['a second try on a new page, saved', [A], [send('alice', 'typo'), next, send('alice', 'pw-a')], none],
    ['a corrected username', [], [send('typo', 'x'), send('alice', 'x')], add('alice', 'x')],
    ['a password on its own after an offer', [A], [send('alice', 'x'), next, send('', 'y')], none],
    ['a username after an offer', [A, B], [send('alice', 'x'), next, send('bob', ''), send('', 'y')], update('B', 'y')],
    // on one page, a chooser may have switched to someone else
    ['a password on its own after a failed one', [A], [send('alice', 'typo'), send('', 'y')], none],
    ['typed on after a click on Show', [A], [send('alice', ''), send('', '12'), send('', '123456')], none],
    ['typed on after a click on Show, new', [], [send('carol', ''), send('', '12'), send('', '123456')], add('carol', '123456')],
    ['words typed on after a click on Show', [A], [send('alice', ''), send('', 'long'), send('', 'longer')], update('A', 'longer')],
    ['a new password typed twice after a failed one', [A], [send('alice', 'typo'), change('', 'x', 'x')], none],
    ['the same password on its own again', [A], [send('alice', ''), send('', 'x'), send('', 'x')], update('A', 'x')],
    ['the same PIN again', [], [send('carol', '9876'), send('carol', '9876')], add('carol', '9876')],
    // change-password forms
    ['old and new', [A, B], [change('', 'pw-a', 'x')], update('A', 'x')],
    ['new one is used elsewhere', [A, B], [change('', 'pw-a', 'pw-b')], update('A', 'pw-b')],
    ['old one of two', [A, { ...B, password: 'pw-a' }], [change('', 'pw-a', 'x')], update('A,B', 'x')],
    ['old one of two, named', [A, { ...B, password: 'pw-a' }], [change('bob', 'pw-a', 'x')], update('B', 'x')],
    ["old one is another's", [A, B], [change('bob', 'pw-a', 'x')], none],
    ['old one is not saved', [A], [change('', 'outdated', 'x')], none],
    ['typed twice is not old and new', [A], [change('carol', 'x', 'x')], add('carol', 'x')],
    ['typed twice, no username', [A], [change('', 'x', 'x')], none],
    ['old one of two, after a failed sign-in', [A, { ...B, password: 'pw-a' }], [send('alice', 'typo'), change('', 'pw-a', 'x')], update('A,B', 'x')],
    // Show and Hide
    ['only shown', [A], [send('alice', 'half'), shown], none],
    ['shown, then sent', [A], [send('alice', 'x'), shown, send('alice', 'x')], update('A', 'x')],
    ['shown, finished and sent', [A], [send('alice', 'ha'), shown, send('alice', 'half')], update('A', 'half')],
    ['sent, then shown while the page loads', [A], [send('alice', 'x'), send('alice', 'x'), shown], update('A', 'x')],
    ['shown, hidden, then sent', [A], [send('alice', 'x'), shown, send('alice', 'x'), shown, send('alice', 'x')], update('A', 'x')],
    ['shown, then someone else signs in', [A, B], [send('alice', 'x'), shown, next, send('', 'y')], none],
    ['shown and hidden', [A], [send('alice', 'x'), shown, send('alice', 'x'), shown], none],
    ['two steps, shown, then sent', [A], [send('alice', ''), next, send('', 'x'), shown, send('', 'x')], update('A', 'x')],
    ['two steps, shown, the page moves on its own, then sent', [A], [send('alice', ''), next, send('', 'x'), shown, next, send('', 'x')], update('A', 'x')],
    // unfinished and unclear
    ['taken back', [A], [change('', 'pw-a', 'draft'), unfinished], none],
    ['taken back, then done', [A], [change('', 'pw-a', 'draft'), unfinished, change('', 'pw-a', 'x')], update('A', 'x')],
    ['taken back, username still there', [A], [send('alice', 'typo'), send('alice', '', { unfinished: true })], none],
    ['unfinished after a username', [A], [send('alice', ''), unfinished, send('', 'x')], update('A', 'x')],
    ['unclear', [A], [send('alice', 'x'), unclear], none],
    ['unclear, then a password on its own', [A], [send('alice', 'x'), unclear, send('', 'y')], none],
    ['unclear, then with a username', [A], [unclear, send('alice', 'y')], update('A', 'y')],
    // one-time codes
    ['code in a text field', [A], [send('alice', 'x'), send('123456', '', { guess: true })], update('A', 'x')],
    ['code beside the username', [A], [send('alice', 'x'), send('alice', '')], update('A', 'x')],
    ['masked code', [A], [send('alice', 'x'), send('', '123456')], none],
    ['masked code beside the username', [A], [send('alice', 'x'), send('alice', '123456')], none],
    ['masked code after the saved password', [A], [send('alice', 'pw-a'), send('', '123456')], none],
    ['masked code after an offer', [], [send('carol', 'x'), next, send('carol', '123456')], none],
    ['masked code, a PIN is saved', [{ ...A, password: '1234' }], [send('alice', 'x'), send('alice', '123456')], none],
    ['masked code, half typed at a click on Show', [A], [send('alice', 'x'), next, send('alice', '12'), send('alice', '123456')], none],
    ['masked code on the next page, a PIN is saved', [{ ...A, password: '1234' }], [send('alice', 'x'), next, send('alice', '654321')], none],
    ['masked code after a new PIN', [], [send('carol', '9876'), next, send('carol', '654321')], none],
    ['masked code at an address the login is not for', [{ ...A, m: [3], uris: ['https://two.example/login'] }], [send('alice', 'pw-a'), next, send('alice', '123456', { on: '/verify' })], none],
    ['masked code on another address of the site', [{ ...A, m: [1] }], [send('alice', 'pw-a'), next, send('alice', '123456', { on: 'verify.' })], none],
    ['masked code on another address, after a filled password', [{ ...A, m: [1] }], [send('alice', 'pw-a', { unsure: true }), next, send('alice', '123456', { on: 'verify.' })], none],
    ['masked code on another address, after Never', [], [send('alice', 'x', { on: 'never' }), next, send('alice', '123456', { on: 'verify.' })], none],
    ['a long recovery code', [A], [send('alice', 'pw-a'), next, send('alice', '123456789012')], none],
    ['a PIN typed on after a click on Show', [{ ...A, password: '1234' }], [send('alice', '98'), send('alice', '9876')], update('A', '9876')],
    ['a PIN for a PIN', [{ ...A, password: '1234' }], [send('alice', '9876')], update('A', '9876')],
    ['a changed PIN', [{ ...A, password: '2468' }], [change('', '2468', '1357')], update('A', '1357')],
    ['a new PIN', [], [send('carol', '9876')], add('carol', '9876')],
  ];
  await localStore.set({ accounts: [{ id: 'm', label: 'M' }], neverSave: ['never.two.example'] });
  const tab = { tab: { id: 13 }, frameId: 0, url: 'https://two.example/login' };
  const moved = () => tabUpdates[0](13, { status: 'complete' }, { id: 13, url: 'https://two.example/next', status: 'complete' });
  const offers = () => [...sessionStore.data].filter(([k]) => k.startsWith('save:')).map(([, r]) => r);
  const fresh = async (saved) => {
    await sessionStore.clear();
    await sessionStore.set({ 'm:key': testSessionKey, 'm:list': JSON.stringify(saved.map((i) => ({ name: 'M', uris: ['https://two.example'], ...i }))) });
  };
  for (const [name, saved, steps, expected] of rows) {
    await fresh(saved);
    for (const step of steps) {
      if (step === next) await moved();
      else if (step === wait) await sessionStore.set({ 'pending:13': { ...sessionStore.data.get('pending:13'), at: Date.now() - 61e3 } });
      else await sendRuntime({ bwliteSubmit: step }, { ...tab, url: ['verify.', 'never'].includes(step.on) ? `https://${step.on.replace('.', '')}.two.example/` : `https://two.example${step.on || '/login'}` });
    }
    await moved();
    const all = offers().map((o) => `${o.kind} ${o.kind === 'add' ? o.username : o.choices.map((c) => c.id)} ${o.password}`);
    assert.deepEqual(all, expected ? [expected] : [], `save offers: ${name}`);
  }
  // a window reviewing the first try closes with the second, also when only the username was wrong
  for (const second of [send('alice', 'right'), send('alicia', 'typo')]) {
    await fresh([A]);
    await sendRuntime({ bwliteSubmit: send('alice', 'typo') }, tab);
    await moved();
    const [k] = [...sessionStore.data.keys()].filter((x) => x.startsWith('save:'));
    await sessionStore.set({ [k]: { ...sessionStore.data.get(k), opened: true } });
    await sendRuntime({ bwliteSubmit: second }, tab);
    assert.deepEqual(offers(), []);
  }
  // the same new password for another of someone's logins
  await fresh([A, { ...A, id: 'A2', password: 'pw-2' }]);
  await sendRuntime({ bwliteSubmit: change('alice', 'pw-a', 'x') }, tab);
  await moved();
  const [k1] = [...sessionStore.data.keys()].filter((x) => x.startsWith('save:'));
  await sessionStore.set({ [k1]: { ...sessionStore.data.get(k1), opened: true } });
  await sendRuntime({ bwliteSubmit: change('alice', 'pw-2', 'x') }, tab);
  await moved();
  assert.deepEqual(offers().map((o) => o.id), ['A2']);
  // and one that leaves less to choose from
  await fresh([A, { ...A, id: 'A2', password: 'pw-2' }]);
  await sendRuntime({ bwliteSubmit: send('alice', 'x') }, tab);
  await moved();
  const [k2] = [...sessionStore.data.keys()].filter((x) => x.startsWith('save:'));
  await sessionStore.set({ [k2]: { ...sessionStore.data.get(k2), opened: true } });
  await sendRuntime({ bwliteSubmit: change('alice', 'pw-a', 'x') }, tab);
  await moved();
  assert.deepEqual(offers().map((o) => o.choices.map((c) => c.id)), [['A']], 'a review window with more to choose from');
  // a redirect page's bar goes away after the next username was already sent
  await fresh([A]);
  await sendRuntime({ bwliteSubmit: send('typo', 'x') }, tab);
  await moved();
  const gone = sessionStore.data.get('bar:13');
  await new Promise((r) => setTimeout(r, 5));
  await sendRuntime({ bwliteSubmit: send('alice', '') }, tab);
  await sendRuntime({ bwliteSaveDrop: gone, left: true }, tab);
  assert.equal(sessionStore.data.get('pending:13').username, 'alice', 'a newer sign-in is not replaced by the old offer');
  await moved();
  assert.deepEqual(offers(), []);
  // a page of another site on the way: both have loaded by the time the submission is stored
  await fresh([A]);
  {
    const get = chrome.tabs.get, home = { id: 13, url: 'https://two.example/home', status: 'complete' };
    chrome.tabs.get = async () => home;
    const sending = sendRuntime({ bwliteSubmit: { ...send('alice', 'relayed'), href: 'https://two.example/login' } }, { ...tab, url: 'https://two.example/login' });
    await Promise.all([sending, tabUpdates[0](13, { status: 'complete' }, { id: 13, url: 'https://relay.example/', status: 'complete' }), tabUpdates[0](13, { status: 'complete' }, home)]);
    await moved();
    chrome.tabs.get = get;
    assert.deepEqual(offers().map((o) => o.password), ['relayed']);
    // or it is there when the submission is stored, and the way home has begun when the offer's turn comes
    await fresh([A]);
    let asked = 0;
    chrome.tabs.get = async () => ({ id: 13, url: 'https://relay.example/', status: asked++ ? 'loading' : 'complete' });
    await sendRuntime({ bwliteSubmit: { ...send('alice', 'relayed'), href: 'https://two.example/login' } }, { ...tab, url: 'https://two.example/login' });
    await new Promise((r) => setTimeout(r, 20));
    chrome.tabs.get = get;
    await moved();
    assert.deepEqual(offers().map((o) => o.password), ['relayed']);
  }
  // the page left with its bar: a redirect keeps the offer for the next page, a closed tab must not leave its password behind
  for (const open of [true, false]) {
    await fresh([A]);
    await sendRuntime({ bwliteSubmit: send('alice', 'left-over') }, tab);
    await moved();
    const get = chrome.tabs.get;
    if (!open) chrome.tabs.get = async () => { throw new Error('No tab with id'); };
    await sendRuntime({ bwliteSaveDrop: sessionStore.data.get('bar:13'), left: true }, tab);
    chrome.tabs.get = get;
    assert.equal(JSON.stringify([...sessionStore.data.values()]).includes('left-over'), open);
  }
}
console.log('background cache, write, RP, and save-scope checks ok');

// Source-loaded popup harness. It evaluates the production popup code in a
// small VM DOM/storage environment, so these checks exercise the actual event
// handlers and start path instead of test-only helper exports.
const popupSource = await readFile('./popup.js', 'utf8');
const popupProgram = popupSource
  .replace(/^import[^\n]*\n/gm, '')
  .replace(/\nstart\(\)\.catch\([\s\S]*\);\s*$/, '\n')
  + `\nthis.__popup = { start, move, adoptAccounts, closeSave, loginView, getAccounts: () => accounts, getPk: () => pk, getSv: () => sv, getApp: () => app };\n`;

function popupStorage(name, initial, notify) {
  const data = new Map(Object.entries(initial || {}));
  const keys = (input) => input === null ? [...data.keys()]
    : Array.isArray(input) ? input : typeof input === 'string' ? [input] : Object.keys(input || {});
  return {
    data,
    async get(input) {
      const out = {};
      for (const key of keys(input)) if (data.has(key)) out[key] = data.get(key);
      return out;
    },
    async set(values) {
      const changes = {};
      for (const [key, value] of Object.entries(values)) {
        changes[key] = { oldValue: data.get(key), newValue: value };
        data.set(key, value);
      }
      await notify(changes, name);
    },
    async remove(input) {
      const changes = {};
      for (const key of keys(input)) if (data.has(key)) {
        changes[key] = { oldValue: data.get(key) };
        data.delete(key);
      }
      if (Object.keys(changes).length) await notify(changes, name);
    },
    async clear() { await this.remove([...data.keys()]); },
  };
}

function popupElement(tag) {
  return new class {
    constructor() {
      this.tagName = String(tag).toUpperCase(); this.children = []; this.listeners = {};
      this.style = {}; this.dataset = {}; this.textContent = ''; this.disabled = false;
      this.hidden = false; this.value = ''; this.checked = false; this.removed = false;
    }
    append(...children) {
      for (const child of children) {
        if (typeof child === 'string') this.textContent += child;
        else if (child) this.children.push(child);
      }
    }
    querySelectorAll() { return []; }
    replaceChildren(...children) { this.children = []; this.textContent = ''; this.append(...children); }
    addEventListener(type, fn) { this.listeners[type] = fn; if (type === 'click') this.onclick = fn; }
    remove() { this.removed = true; }
    focus() { this.focused = true; }
    setAttribute(name, value) { this[name] = String(value); }
    get firstChild() { return this.children[0]; }
  }();
}

const popupKey = bw.b64(new Uint8Array(64));
const popupAccount = (id, label = id) => ({ id, server: 'https://vault.example', email: `${id}@example.com`, label });
const popupList = (id, extra = {}) => [{ id: `${id}-item`, name: 'Login', username: 'user', password: 'pass', uris: ['https://example.com'], a: id, ...extra }];

function makePopup(hash, initial = {}, options = {}) {
  const listeners = [];
  const notify = async (changes, area) => { for (const fn of [...listeners]) await fn(changes, area); };
  const local = popupStorage('local', initial.local, notify), session = popupStorage('session', initial.session, notify);
  const sent = [], runtimeMessages = [], parentMessages = [];
  const state = { closed: false };
  const app = popupElement('main');
  const document = {
    activeElement: null,
    body: { scrollHeight: 0 },
    documentElement: { dataset: {}, append(...children) { this.children ||= []; this.children.push(...children); } },
    createElement: (tag) => popupElement(tag),
    addEventListener: () => {},
    querySelectorAll: () => [],
    getElementById(id) {
      const walk = (node) => {
        if (!node) return null;
        if (node.id === id) return node;
        for (const child of node.children || []) { const found = walk(child); if (found) return found; }
        return null;
      };
      return id === 'app' ? app : walk(app);
    },
  };
  const window = {
    close: () => { state.closed = true; },
    postMessage: (message, origin) => parentMessages.push({ message, origin }),
  };
  window.top = options.framed ? {} : window;
  window.parent = window;
  const bwHarness = { ...bw, ...(options.bw || {}) };
  const chrome = {
    storage: { local, session, onChanged: { addListener: (fn) => listeners.push(fn) } },
    tabs: {
      query: async () => options.tabs || [{ id: 9, url: 'https://example.com/login' }],
      sendMessage: async (...args) => { sent.push(args); },
      get: async (id) => ({ id, windowId: 1 }),
    },
    runtime: {
      sendMessage: async (message) => {
        runtimeMessages.push(message);
        return options.onRuntime ? options.onRuntime(message) : {};
      },
    },
    windows: { update: async () => {} },
  };
  const context = {
    window, top: window.top, parent: window.parent, location: { hash }, document, chrome,
    bw: bwHarness, fillTab: options.fillTab || (async () => false), withStateLock, mutateAccounts,
    navigator: { clipboard: { writeText: async () => {} } }, localStorage: {},
    crypto: globalThis.crypto || nodeCrypto.webcrypto, TextDecoder, URL, Intl, structuredClone,
    console, setTimeout, clearTimeout, setInterval: () => 0, clearInterval: () => {},
    addEventListener: () => {},
  };
  vm.runInNewContext(popupProgram, context, { filename: 'popup-harness-popup.js' });
  return { local, session, sent, runtimeMessages, parentMessages, app, context, api: context.__popup,
    get closed() { return state.closed; } };
}

const pkRequest = { id: 'request', kind: 'get', options: { challenge: 'c', rpId: 'example.com' },
  origin: 'https://example.com', rpId: 'example.com', tabId: 9, expires: Date.now() + 60e3 };
const listenerPopup = makePopup('#pk=handoff', { session: { 'pk:handoff': pkRequest } });
await listenerPopup.api.start();
await listenerPopup.session.set({ 'unrelated:key': 'still-open' });
assert.equal(listenerPopup.closed, false, 'unrelated session writes do not cancel a passkey window');
assert.ok(listenerPopup.api.getPk(), 'passkey hand-off survives an unrelated storage event');
await listenerPopup.session.remove('pk:handoff');
assert.equal(listenerPopup.closed, true, 'deleting the passkey hand-off cancels the window');
assert.equal(listenerPopup.sent.at(-1)[1].bwliteRes, 'request');

let passkeyCalls = 0;
const passkeyAccount = popupAccount('acct', 'Vault');
const passkeyItem = popupList('acct', { id: 'cipher', passkeys: [{ rpId: 'example.com', credentialId: 'b64.AAEC', userName: 'user' }] });
const passkeyPopup = makePopup('#pk=use', {
  local: { accounts: [passkeyAccount] },
  session: {
    'acct:key': popupKey, 'acct:list': JSON.stringify(passkeyItem), 'pk:use': { ...pkRequest, id: 'use-request' },
  },
}, { bw: { passkeyGet: async () => (passkeyCalls++, { id: 'credential-result' }) } });
await passkeyPopup.api.start();
const findButton = (node, text) => {
  if (node?.tagName === 'BUTTON' && node.textContent === text) return node;
  for (const child of node?.children || []) { const found = findButton(child, text); if (found) return found; }
  return null;
};
const useButton = findButton(passkeyPopup.app, 'Use');
assert.ok(useButton?.onclick, 'passkey view renders the real Use handler');
await useButton.onclick({ isTrusted: true });
assert.equal(passkeyCalls, 1, 'Use invokes passkey signing');
assert.equal(passkeyPopup.sent.at(-1)[1].bwliteRes, 'use-request', 'passkey Use answers the originating request');
assert.deepEqual(passkeyPopup.sent.at(-1)[1].result, { id: 'credential-result' });
const expiryPk = makePopup('#pk=expiry', { session: { 'pk:expiry': { ...pkRequest, id: 'expiry-request', expires: Date.now() + 20 } } });
await expiryPk.api.start();
await new Promise((resolve) => setTimeout(resolve, 40));
assert.equal(expiryPk.closed, true, 'a passkey window closes at its deadline');
assert.equal(expiryPk.sent.at(-1)[1].error.name, 'NotAllowedError', 'the page hears the timeout');
assert.equal(JSON.stringify(expiryPk.sent.at(-1)[2]), '{"frameId":0}','no documentId means no documentId option (Firefox < 153)');
// A create excluded by a BW Lite passkey still offers the security key; a locked second vault offers unlock.
const excludePk = makePopup('#pk=exclude', {
  local: { accounts: [passkeyAccount, popupAccount('locked')] },
  session: { 'acct:key': popupKey, 'acct:list': JSON.stringify(passkeyItem), 'pk:exclude': { ...pkRequest, kind: 'create',
    options: { challenge: 'c', rp: { name: 'x' }, user: { id: 'u', name: 'u' }, pubKeyCredParams: [],
      excludeCredentials: [{ id: bw.b64u(bw.credIdBytes('b64.AAEC')), type: 'public-key' }] } } },
});
await excludePk.api.start();
assert.ok(!excludePk.closed && findButton(excludePk.app, 'Use device or security key'), 'an excluded create is not auto-answered');
assert.equal(findButton(excludePk.app, 'Save as new login'), null, 'an excluded create offers no save');
assert.ok(findButton(excludePk.app, '1 locked'), 'a locked vault can be unlocked from the passkey window');

// Opening the popup syncs a vault last synced over 5 minutes ago in the background; a recent one is left alone.
const textOf = (node) => `${node?.textContent || ''} ${(node?.children || []).map(textOf).join(' ')}`;
const findById = (node, id) => node?.id === id ? node : (node?.children || []).reduce((f, c) => f || findById(c, id), null);
for (const [lastSync, expectSync] of [[Date.now() - 6 * 60e3, true], [Date.now() - 60e3, false]]) {
  let syncCalls = 0;
  const fresh = [{ id: 'fresh-item', name: 'Login', username: 'fresh-user', password: 'p', uris: ['https://example.com'] }];
  const popup = makePopup('', {
    local: { accounts: [{ ...popupAccount('acct', 'Vault'), lastSync }] },
    session: { 'acct:key': popupKey, 'acct:list': JSON.stringify(popupList('acct')) },
  }, { bw: { api: async (_, path) => (path === '/sync' && syncCalls++, { ciphers: [], profile: {}, domains: {} }), decryptVault: async () => fresh } });
  await popup.api.start();
  const search = findById(popup.app, 'search');
  search.value = 'fresh'; search.listeners.input(); // typing while the sync runs
  popup.context.document.activeElement = search;
  for (let i = 0; i < 20 && !textOf(popup.app).includes('fresh-user'); i++) await new Promise((r) => setTimeout(r, 5));
  assert.equal(syncCalls, expectSync ? 1 : 0, expectSync ? 'a stale vault syncs when the popup opens' : 'a recent vault does not sync on open');
  assert.equal(textOf(popup.app).includes('fresh-user'), expectSync, 'the list shows what the background sync brought');
  if (expectSync) {
    const redrawn = findById(popup.app, 'search');
    assert.ok(redrawn !== search && redrawn.focused && redrawn.value === 'fresh', 'the redraw keeps the search text and focus');
  }
}

const staleAccount = popupAccount('stale');
const adoptPopup = makePopup('', { local: { accounts: [staleAccount] } });
adoptPopup.api.adoptAccounts([{ ...staleAccount, persistKey: popupKey }]);
adoptPopup.api.adoptAccounts([{ ...staleAccount }]);
assert.equal(adoptPopup.api.getAccounts()[0].persistKey, undefined, 'an omitted persisted key is removed from the existing account object');
await adoptPopup.api.start();
assert.equal(adoptPopup.api.getAccounts()[0].persistKey, undefined, 'adopting current storage removes a stale persisted key');

const moveA = popupAccount('move-a'), moveB = popupAccount('move-b'), moveC = popupAccount('move-c');
const movePopup = makePopup('', { local: { accounts: [moveA, moveB, moveC] } });
movePopup.api.adoptAccounts([moveA, moveB]);
await movePopup.api.move(0, 1);
assert.equal(JSON.stringify((await movePopup.local.get('accounts')).accounts.map((a) => a.id)), JSON.stringify(['move-b', 'move-a', 'move-c']),
  'moving a stale account snapshot preserves a concurrently added account');

const saveBase = {
  kind: 'add', username: 'user', password: 'new', origin: 'https://example.com', tabId: 9,
};
const listenerSave = makePopup('#save=listener', {
  local: { accounts: [popupAccount('save')] },
  session: { 'save:listener': { ...saveBase, expires: Date.now() + 10_000 }, 'save:key': popupKey,
    'save:list': JSON.stringify(popupList('save')) },
}, { tabs: [{ id: 99, url: 'chrome-extension://other/popup.html' }] });
await listenerSave.api.start();
await listenerSave.session.set({ 'unrelated:key': 'still-open' });
assert.ok(listenerSave.api.getSv() && !listenerSave.closed, 'unrelated session writes preserve a save window');
await listenerSave.session.remove('save:listener');
assert.equal(listenerSave.closed, true, 'deleting a save hand-off closes the save window');
assert.equal(listenerSave.parentMessages.length, 0, 'save windows never use page postMessage');

const expirySave = makePopup('#save=expiry', {
  local: { accounts: [popupAccount('expiry')] },
  session: { 'save:expiry': { ...saveBase, tabId: 9, expires: Date.now() + 15 }, 'expiry:key': popupKey,
    'expiry:list': JSON.stringify(popupList('expiry')) },
}, { tabs: [{ id: 99, url: 'chrome-extension://other/popup.html' }] });
await expirySave.api.start();
await new Promise((resolve) => setTimeout(resolve, 35));
assert.equal(expirySave.closed, true, 'an open save offer closes when its expiry timer fires');
assert.equal(expirySave.app.children.length, 0, 'expired save UI is cleared');

const framedSave = makePopup('#save=framed', {
  session: { 'save:framed': { ...saveBase, expires: Date.now() + 10_000 } },
}, { framed: true });
await framedSave.api.start();
assert.equal(framedSave.closed, true, 'a web frame cannot render the save confirmation');
assert.equal(framedSave.parentMessages.length, 0);

// Logging in to a vault that is already added (master password changed elsewhere) updates it in place.
const loginCalls = [];
const reloginPopup = makePopup('', { local: { accounts: [{ ...popupAccount('acct', 'Vault'), protectedKey: 'old-pk' }], deviceId: 'dev' } }, { bw: {
  login: async (...args) => (loginCalls.push(args), { kdf: { kdf: 0, kdfIterations: 1 }, protectedKey: 'new-pk', userKey: new Uint8Array(64),
    tokens: { access: 't', refresh: 'r', expires: Date.now() + 3600e3 }, twoFactorToken: loginCalls.length === 1 ? 'remember-me' : undefined }),
  api: async () => ({ ciphers: [], profile: {}, domains: {} }), decryptVault: async () => [] } });
const relogin = async () => {
  reloginPopup.api.loginView();
  const form = reloginPopup.app.children[1];
  form.children[1].children[0].value = 'ACCT@example.com';
  form.children[2].children[0].value = 'new password';
  form.listeners.submit({ preventDefault() {} });
  for (let i = 0; i < 50 && !findById(reloginPopup.app, 'search'); i++) await new Promise((r) => setTimeout(r, 5));
};
await reloginPopup.api.start();
await relogin();
await relogin();
const [patched, ...added] = (await reloginPopup.local.get('accounts')).accounts;
assert.equal(added.length, 0, 'logging in to an added vault does not add it twice');
assert.deepEqual([patched.id, patched.label, patched.protectedKey, patched.twoFactorToken], ['acct', 'Vault', 'new-pk', 'remember-me']);
assert.equal(loginCalls[1][5], 'remember-me', 'the next login sends the remembered 2FA token');
assert.equal(reloginPopup.session.data.get('acct:key'), popupKey, 'the vault opens with the new key');

// Re-prompt logins ask for the master password before the password is copied; a policy-hidden password has no copy button.
const buttonsOf = (node, text) => [...(node?.tagName === 'BUTTON' && node.textContent === text ? [node] : []), ...(node?.children || []).flatMap((c) => buttonsOf(c, text))];
const rpItems = [{ ...popupList('rp')[0], id: 'r', username: 'ruser', reprompt: true }, { ...popupList('rp')[0], id: 'v', username: 'vuser', viewPassword: false }];
const rpPopup = makePopup('', { local: { accounts: [{ ...popupAccount('rp'), lastSync: Date.now() }] }, session: { 'rp:key': popupKey, 'rp:list': JSON.stringify(rpItems) } },
  { bw: { unlock: async (pw) => new Uint8Array(64).fill(pw === 'right' ? 0 : 1) } });
await rpPopup.api.start();
const copied = [];
rpPopup.context.navigator.clipboard.writeText = async (t) => { copied.push(t); };
const passButtons = buttonsOf(rpPopup.app, 'pass');
assert.equal(passButtons.length, 1, 'viewPassword: false hides the copy button');
passButtons[0].onclick({ target: passButtons[0] });
const rpForm = rpPopup.app.children[1];
for (const pw of ['wrong', 'right']) {
  rpForm.children[0].children[0].value = pw;
  rpForm.listeners.submit({ preventDefault() {} });
  await new Promise((r) => setTimeout(r, 5));
  assert.deepEqual(copied, pw === 'right' ? ['pass'] : [], `copies only after the right master password (${pw})`);
}
console.log('popup storage, passkey, account, save-window, and move checks ok');
// page.js: the credential it hands the page takes the toJSON that @github/webauthn-json assigns (in strict mode).
{
  const listeners = [];
  const ctx = {
    btoa, atob, crypto, setTimeout, clearTimeout, DOMException,
    PublicKeyCredential: class { static async getClientCapabilities() { return { conditionalGet: true }; } },
    AuthenticatorAssertionResponse: class {}, AuthenticatorAttestationResponse: class {},
    navigator: { credentials: { create: async () => null, get: async () => null } },
    addEventListener: (_, f) => listeners.push(f), removeEventListener: () => {},
    postMessage: (m) => queueMicrotask(() => listeners.forEach((f) => f({ source: vm.runInContext('window', ctx), data: { bwliteRes: m.bwliteReq, result: {
      id: 'aWQ', rawId: 'aWQ', type: 'public-key', clientExtensionResults: {},
      response: { clientDataJSON: 'e30', authenticatorData: 'AA', signature: 'AA', userHandle: null } } } }))),
  };
  ctx.window = ctx;
  vm.runInNewContext(await readFile('./page.js', 'utf8'), ctx);
  const cred = await ctx.navigator.credentials.get({ publicKey: { challenge: new Uint8Array([1]) } });
  assert.doesNotThrow(() => { 'use strict'; cred.toJSON = () => 'mine'; }, 'credential.toJSON is assignable');
  assert.equal(cred.toJSON(), 'mine');
  assert.equal(await ctx.PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable(), true, 'sites see a platform authenticator');
  assert.equal(JSON.stringify(await ctx.PublicKeyCredential.getClientCapabilities()), '{"conditionalGet":true,"userVerifyingPlatformAuthenticator":true}',
    'client capabilities keep the native fields and add the platform authenticator');
  const unreadable = { get challenge() { throw new Error('no'); } };
  assert.equal(await ctx.navigator.credentials.get({ publicKey: unreadable }), null, 'options we cannot read are left to the browser');
  console.log('page credential checks ok');
}
const inpageSource = await readFile('./inpage.js', 'utf8');
{ // a click on a page with no password field and no single username-like field (Google's OAuth consent page) used to
  // throw in capture(): loginFields gave user = false and `false?.value.trim()` failed
  const on = {}, sent = [];
  class El { closest() { return null; } }
  class HTMLInput extends El { getAttribute() { return null; } getBoundingClientRect() { return { width: 100, right: 100, bottom: 10 }; } }
  const input = (name) => Object.assign(new HTMLInput(), { name, id: '', autocomplete: '', type: 'text', value: 'x' });
  const button = Object.assign(new El(), { closest: (s) => (s.includes('button') ? button : null) });
  for (const inputs of [[], [input('q'), input('code')]]) {
    const ctx = {
      HTMLInputElement: HTMLInput, scrollX: 0, scrollY: 0, getComputedStyle: () => ({ visibility: 'visible' }), navigator: {}, addEventListener() {},
      document: { activeElement: null, querySelectorAll: () => inputs, addEventListener: (t, f) => (on[t] ||= []).push(f) },
      chrome: { runtime: { sendMessage: async (m) => (sent.push(m), null), onMessage: { addListener() {} } } },
    };
    ctx.globalThis = ctx;
    for (const k in on) delete on[k];
    vm.runInNewContext(inpageSource, ctx);
    for (const f of on.click) assert.doesNotThrow(() => f({ isTrusted: true, target: button }), 'a click on a page without login fields');
  }
  assert.ok(!sent.some((m) => m.bwliteSubmit), 'no login to offer when there is no username or password');
}
{ // the save bar goes when its offer expires
  const timers = [], shown = [], dropped = [];
  const node = () => ({ style: {}, append() {}, addEventListener() {}, attachShadow: node, remove() { shown.splice(shown.indexOf(this), 1); } });
  let message;
  const ctx = { HTMLInputElement: class {}, addEventListener() {}, setTimeout: (f, ms) => timers.push([f, ms]),
    document: { activeElement: null, createElement: node, documentElement: { append: (n) => shown.push(n) }, addEventListener() {} },
    chrome: { runtime: { sendMessage: async (m) => { dropped.push(m); }, onMessage: { addListener: (f) => (message = f) } } } };
  ctx.window = ctx.top = ctx.globalThis = ctx;
  vm.runInNewContext(inpageSource.replaceAll('window !== top', 'false'), ctx);
  message({ bwliteBar: '0'.repeat(36) });
  message({ bwliteBar: '1'.repeat(36) });
  assert.equal(shown.length, 1);
  assert.deepEqual(timers.map(([, ms]) => ms), [60e3, 60e3]);
  timers[0][0]();
  assert.equal(shown.length, 1, 'an older timer leaves a newer bar alone');
  timers[1][0]();
  assert.equal(shown.length, 0);
  assert.deepEqual(dropped.map((m) => m.bwliteSaveDrop), ['1'.repeat(36)], 'and its password is forgotten');
}
assert.equal(inpageSource.includes('popup.html#save='), false, 'the page bar cannot frame the extension popup');
assert.equal(inpageSource.includes('attachShadow({ mode: \'closed\' })'), true, 'the save token stays in a closed extension bar');
assert.match(inpageSource, /addEventListener\('click', async \(e\) => \{[^}]*elementFromPoint/, 'a menu click fills only when it hit the visible menu');

// store.mjs against fake store APIs
{
  const dir = await mkdtemp(join(tmpdir(), 'bwlite-')), zip = join(dir, 'x.zip'), source = join(dir, 's.zip'), realFetch = globalThis.fetch;
  await writeFile(zip, 'ZIP'); await writeFile(source, 'SRC');
  let calls, answers;
  globalThis.fetch = async (url, o = {}) => {
    calls.push({ url: String(url), method: o.method || 'GET', ...o });
    const a = answers.shift();
    return new Response(typeof a === 'number' ? 'nope' : JSON.stringify(a), { status: typeof a === 'number' ? a : 200 });
  };
  const start = (...a) => { calls = []; answers = a; };
  const paths = () => calls.map((c) => `${c.method} ${c.url}`);
  const amoEnv = { AMO_JWT_ISSUER: 'user:1', AMO_JWT_SECRET: 's3cret' }, meta = { version: { approval_notes: 'n' } };
  const AMO = 'https://addons.mozilla.org/api/v5/addons/', ID = `${AMO}addon/bw-lite%40bensarmiento.com/`;
  const ff = () => submitFirefox(zip, source, meta, amoEnv, 0);
  start({ uuid: 'u1' }, { processed: false }, { processed: true, valid: true }, { version: { id: 7, edit_url: 'https://edit' } }, {});
  assert.match(await ff(), /https:\/\/edit/);
  assert.deepEqual(paths(), [`POST ${AMO}upload/`, `GET ${AMO}upload/u1/`, `GET ${AMO}upload/u1/`, `PUT ${ID}`, `PATCH ${ID}versions/7/`]);
  assert.equal(calls[0].body.get('channel'), 'listed');
  assert.equal(calls[0].body.get('upload').name, 'x.zip');
  assert.equal(await calls[0].body.get('upload').text(), 'ZIP');
  assert.deepEqual(JSON.parse(calls[3].body), { version: { approval_notes: 'n', upload: 'u1' } });
  assert.equal(await calls[4].body.get('source').text(), 'SRC');
  const [head, claims, signature] = calls[0].headers.Authorization.replace(/^JWT /, '').split('.');
  assert.equal(signature, nodeCrypto.createHmac('sha256', 's3cret').update(`${head}.${claims}`).digest('base64url'));
  const claim = JSON.parse(Buffer.from(claims, 'base64url'));
  assert.ok(claim.iss === 'user:1' && claim.exp - claim.iat <= 300 && claim.jti);
  start({ uuid: 'u1' }, { processed: true, valid: false, validation: { errors: 1 } });
  await assert.rejects(ff(), /Validation failed/);
  assert.equal(calls.length, 2, 'an invalid upload is never submitted');
  start({ uuid: 'u1' }, { processed: true, valid: true }, 500);
  await assert.rejects(ff(), /Submission failed \(500\)/);
  assert.equal(calls.length, 3, 'a failed submission is not retried');

  const cwsEnv = { CLIENT_ID: 'c', CLIENT_SECRET: 's', REFRESH_TOKEN: 'r', EXTENSION_ID: 'ext', PUBLISHER_ID: 'pub' };
  const CWS = 'https://chromewebstore.googleapis.com', cr = () => submitChrome(zip, cwsEnv, 0);
  start({ access_token: 't' }, { uploadState: 'IN_PROGRESS' }, { lastAsyncUploadState: 'IN_PROGRESS' }, { lastAsyncUploadState: 'SUCCEEDED' }, { state: 'PENDING_REVIEW' });
  assert.match(await cr(), /PENDING_REVIEW/);
  const status = `GET ${CWS}/v2/publishers/pub/items/ext:fetchStatus`;
  assert.deepEqual(paths(), ['POST https://oauth2.googleapis.com/token', `POST ${CWS}/upload/v2/publishers/pub/items/ext:upload`, status, status, `POST ${CWS}/v2/publishers/pub/items/ext:publish`]);
  assert.equal(String(calls[0].body), 'grant_type=refresh_token&client_id=c&client_secret=s&refresh_token=r');
  assert.equal(String(calls[1].body), 'ZIP');
  assert.equal(calls[4].headers.Authorization, 'Bearer t');
  start({ access_token: 't' }, { uploadState: 'FAILED' });
  await assert.rejects(cr(), /FAILED/);
  assert.equal(calls.length, 2, 'a failed upload is never published');
  start({ access_token: 't' }, { uploadState: 'SUCCEEDED' }, { state: 'REJECTED' });
  await assert.rejects(cr(), /REJECTED/);
  globalThis.fetch = realFetch;
  await rm(dir, { recursive: true });
  console.log('store submission checks ok');
}

if (!process.argv.includes('--integration')) process.exit(0);

// Registration is not part of the extension; done here with the same primitives.
async function register(email, kdf) {
  const mk = await bw.makeMasterKey(PASSWORD, email, kdf);
  const userKey = crypto.getRandomValues(new Uint8Array(64));
  const rsa = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
  const pub = new Uint8Array(await crypto.subtle.exportKey('spki', rsa.publicKey));
  const json = { method: 'POST', headers: { 'Content-Type': 'application/json' } };
  const token = await (await fetch(`${SERVER}/identity/accounts/register/send-verification-email`, { ...json, body: JSON.stringify({ email, name: 'test' }) })).text();
  const r = await fetch(`${SERVER}/identity/accounts/register/finish`, {
    ...json,
    body: JSON.stringify({
      email, emailVerificationToken: token, masterPasswordHash: await bw.passwordHash(mk, PASSWORD), masterPasswordHint: null, ...kdf,
      userSymmetricKey: await bw.encrypt(userKey, await bw.stretch(mk)),
      userAsymmetricKeys: { publicKey: bw.b64(pub), encryptedPrivateKey: await bw.encrypt(new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsa.privateKey)), userKey) },
    }),
  });
  assert.ok(r.ok, `register: ${r.status} ${await r.text()}`);
  return { userKey, publicKey: rsa.publicKey };
}

const run = Date.now();
const email = `pbkdf-${run}@example.com`;
const reg = await register(email, { kdf: 0, kdfIterations: 600000 });
const deviceId = crypto.randomUUID();

await assert.rejects(bw.login(SERVER, email, 'wrong', deviceId), /Username or password is incorrect|invalid/i);
const r = await bw.login(SERVER, email, PASSWORD, deviceId);
assert.deepEqual(r.userKey, reg.userKey);
assert.deepEqual(await bw.unlock(PASSWORD, email, r.kdf, r.protectedKey), reg.userKey);
await assert.rejects(bw.unlock('nope', email, r.kdf, r.protectedKey), /Wrong master password/);
const s = { server: SERVER, tokens: r.tokens };
const me = (await bw.api(s, '/sync')).profile.id;
console.log('pbkdf2 login + unlock ok');

// Create, then edit a personal login
await bw.saveCipher(s, r.userKey, null, { name: 'Example', username: 'ben', password: 'pw1', totp: 'JBSWY3DPEHPK3PXP', notes: 'n', uris: ['https://example.com'] });
let vault = await bw.decryptVault(await bw.api(s, '/sync'), r.userKey);
assert.equal(vault.length, 1);
assert.deepEqual([vault[0].name, vault[0].username, vault[0].password, vault[0].uris], ['Example', 'ben', 'pw1', ['https://example.com']]);
// add a custom field the extension doesn't show, to make sure edits keep it
const raw = vault[0].raw;
await bw.api(s, `/ciphers/${raw.id}`, 'PUT', { ...raw, data: undefined, encryptedFor: me, attachments: undefined, fields: [{ type: 0, name: await bw.encrypt('pin', r.userKey), value: await bw.encrypt('1234', r.userKey) }] });
vault = await bw.decryptVault(await bw.api(s, '/sync'), r.userKey);
await bw.saveCipher(s, r.userKey, vault[0], { ...vault[0], password: 'pw2', uris: ['https://example.com', 'https://login.example.org'] });
const sync = await bw.api(s, '/sync');
vault = await bw.decryptVault(sync, r.userKey);
assert.equal(vault[0].password, 'pw2');
assert.deepEqual(vault[0].uris, ['https://example.com', 'https://login.example.org']);
const c = sync.ciphers[0];
assert.equal(c.fields.length, 1, 'custom field kept');
assert.equal(new TextDecoder().decode(await bw.decrypt(c.passwordHistory[0].password, r.userKey)), 'pw1');
assert.equal(new TextDecoder().decode(await bw.decrypt(c.login.uris[1].uriChecksum, r.userKey)),
  bw.b64(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('https://login.example.org'))));
await assert.rejects(bw.saveCipher(s, r.userKey, { ...vault[0], raw: { ...c, revisionDate: '2020-01-01T00:00:00.000000Z' } }, { ...vault[0], password: 'clobber' }), /out of date/i,
  'the server refuses an edit of an old revision, in the words popup.js looks for');
console.log('create + edit ok (custom field kept, password history, uri checksum)');

// Passkey saved into the login survives the round trip through the server and still signs
await bw.saveCipher(s, r.userKey, vault[0], { ...vault[0], passkey: created.passkey });
const synced = (await bw.decryptVault(await bw.api(s, '/sync'), r.userKey))[0];
assert.equal(synced.passkeys.length, 1);
assert.equal(synced.passkeys[0].keyValue, created.passkey.keyValue);
assert.equal(synced.password, 'pw2');
await verifyGet(synced.passkeys[0], pkReg.publicKey);
console.log('passkey stored in vault ok');

// Incremental decrypt: unchanged items come back as the same object, changed ones are decrypted fresh
const prev = new Map(vault.map((i) => [i.id, i]));
assert.equal((await bw.decryptVault(sync, r.userKey, prev))[0], vault[0]);
const stale = new Map([[vault[0].id, { ...vault[0], rev: 'old', password: 'stale' }]]);
assert.equal((await bw.decryptVault(sync, r.userKey, stale))[0].password, 'pw2');
assert.equal(vault[0].d, undefined, 'derived domains are not trusted for matching');
assert.equal(vault[0].m, undefined, 'no match types set');
console.log('incremental decrypt ok');

// Item with its own cipher key
const ck = crypto.getRandomValues(new Uint8Array(64));
await bw.api(s, '/ciphers', 'POST', { type: 1, encryptedFor: me, key: await bw.encrypt(ck, r.userKey), name: await bw.encrypt('Keyed', ck), login: { username: await bw.encrypt('u', ck) } });
vault = await bw.decryptVault(await bw.api(s, '/sync'), r.userKey);
let keyed = vault.find((i) => i.name === 'Keyed');
await bw.saveCipher(s, r.userKey, keyed, { ...keyed, password: 'kp' });
keyed = (await bw.decryptVault(await bw.api(s, '/sync'), r.userKey)).find((i) => i.name === 'Keyed');
assert.equal(keyed.password, 'kp');
console.log('per-item cipher key ok');

// Organization item
const orgKey = crypto.getRandomValues(new Uint8Array(64));
const wrapped = '4.' + bw.b64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, reg.publicKey, orgKey));
const org = await bw.api(s, '/organizations', 'POST', { name: 'Org', billingEmail: email, key: wrapped, collectionName: await bw.encrypt('Default', orgKey), planType: 0,
  keys: { publicKey: bw.b64(new Uint8Array(await crypto.subtle.exportKey('spki', reg.publicKey))), encryptedPrivateKey: await bw.encrypt('unused', orgKey) } })
  .catch((e) => { if (!/not self hosted/.test(e.message)) throw e; }); // Bitwarden's own server wants a licence for one
let shared = keyed;
if (org) {
const cols = await bw.api(s, `/organizations/${org.id}/collections`);
await bw.api(s, '/ciphers/create', 'POST', {
  cipher: { type: 1, encryptedFor: me, organizationId: org.id, name: await bw.encrypt('Shared', orgKey), login: { password: await bw.encrypt('orgpw', orgKey) } },
  collectionIds: [cols.data[0].id],
});
vault = await bw.decryptVault(await bw.api(s, '/sync'), r.userKey);
shared = vault.find((i) => i.name === 'Shared');
assert.equal(shared.password, 'orgpw');
await bw.saveCipher(s, r.userKey, shared, { ...shared, password: 'orgpw2' });
shared = (await bw.decryptVault(await bw.api(s, '/sync'), r.userKey)).find((i) => i.name === 'Shared');
assert.equal(shared.password, 'orgpw2');
console.log('organization item read + edit ok');
}

// Delete moves to the trash
await bw.deleteCipher(s, shared.id);
const trashed = (await bw.api(s, '/sync')).ciphers.find((c) => c.id === shared.id);
assert.ok(trashed?.deletedDate, 'in the trash');
assert.ok(!(await bw.decryptVault(await bw.api(s, '/sync'), r.userKey)).some((i) => i.id === shared.id));
console.log('delete to trash ok');

// Token refresh
s.tokens.expires = 0;
let refreshed;
s.onTokens = (t) => (refreshed = t);
await bw.api(s, '/sync');
assert.ok(refreshed?.access && refreshed.expires > Date.now());
console.log('token refresh ok');

// Argon2id account
const email2 = `argon-${run}@example.com`;
const reg2 = await register(email2, { kdf: 1, kdfIterations: 3, kdfMemory: 64, kdfParallelism: 4 });
assert.deepEqual((await bw.login(SERVER, email2, PASSWORD, deviceId)).userKey, reg2.userKey);
console.log('argon2id login ok');

v2: { // the same on V2 encryption, with the account the official web vault made
  const { email: mail, password, register } = JSON.parse(await readFile(new URL('testdata/v2-account.json', import.meta.url), 'utf8')), json = { method: 'POST', headers: { 'Content-Type': 'application/json' } };
  const token = await (await fetch(`${SERVER}/identity/accounts/register/send-verification-email`, { ...json, body: JSON.stringify({ email: mail, name: 'test' }) })).text();
  const made = await fetch(`${SERVER}/identity/accounts/register/finish`, { ...json, body: JSON.stringify({ ...register, emailVerificationToken: token.replace(/^"|"$/g, '') }) });
  if (!made.ok) assert.match(await made.text(), /already|Invalid email verification/, 'made in an earlier run at most');
  const v = await bw.login(SERVER, mail, password, crypto.randomUUID()), w = { server: SERVER, tokens: v.tokens };
  assert.ok(v.userKey.length > 64);
  if (!(await bw.api(w, '/accounts/profile')).privateKey) { console.log('V2 encryption: this server does not have it'); break v2; } // Vaultwarden before 1.38
  const list = async () => { const y = await bw.api(w, '/sync'); return bw.decryptVault(y, v.userKey); };
  const clear = async () => { for (const x of await list()) if (['Sealed', 'Old'].includes(x.name)) await bw.deleteCipher(w, x.id); };
  await clear();
  await bw.saveCipher(w, v.userKey, null, { name: 'Sealed', username: 'u', password: 'p1', notes: 'n', uris: ['https://example.com'], passkey: created.passkey });
  const mine = async () => (await list()).find((x) => x.name === 'Sealed');
  let i = await mine();
  assert.ok(i.raw.data.includes('format_version') && !i.raw.login);
  const saved = await bw.saveCipher(w, v.userKey, i, { ...i, password: 'p2' });
  assert.equal((await bw.decryptVault({ profile: {}, ciphers: [saved] }, v.userKey))[0].password, 'p2', 'the answer has it too');
  await assert.rejects(bw.saveCipher(w, v.userKey, { ...i, raw: { ...i.raw, revisionDate: '2020-01-01T00:00:00.000000Z' } }, { ...i, password: 'clobber' }), /out of date/i);
  i = await mine();
  const { creationDate, ...passkey } = created.passkey;
  assert.deepEqual([i.name, i.username, i.password, i.notes, i.uris, i.passkeys], ['Sealed', 'u', 'p2', 'n', ['https://example.com'], [{ ...passkey, userDisplayName: passkey.userDisplayName || '' }]]);
  // field by field, as one from before an upgrade
  await bw.api(w, '/ciphers', 'POST', { type: 1, encryptedFor: (await bw.api(w, '/accounts/profile')).id, name: await bw.encrypt('Old', v.userKey), login: { password: await bw.encrypt('o1', v.userKey) } });
  const old = (await list()).find((x) => x.name === 'Old');
  await bw.saveCipher(w, v.userKey, old, { ...old, password: 'o2' });
  assert.equal((await list()).find((x) => x.name === 'Old').password, 'o2');
  await clear();
  assert.equal(await mine(), undefined);
  console.log('V2 encryption: log in, create, edit, passkey, older login ok');
}
