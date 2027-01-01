// Bitwarden protocol: key derivation, EncString crypto, API calls, TOTP. No chrome.* here so it runs in Node tests too.
import { argon2id } from './argon2.js';
import * as cose from './cose.js';
import { PUBLIC_SUFFIX_LIST } from './vendor/public_suffix_list.js';
const subtle = crypto.subtle, te = new TextEncoder(), td = new TextDecoder('utf-8', { ignoreBOM: true }); // ignore: leave it where it is, it may be part of a password
// Servers refuse V2 accounts to clients that say they are older than 2026.10.1. From 2026.11.1 on Bitwarden may send logins
// with parts left out, which saveCipher would then save without them, so don't raise it to that before handling partialData.
const CLIENT = { 'Device-Type': '2', 'Bitwarden-Client-Name': 'browser', 'Bitwarden-Client-Version': '2026.10.1' };

export const b64 = (buf) => {
  const a = new Uint8Array(buf);
  if (a.toBase64) return a.toBase64();
  let s = '';
  for (let i = 0; i < a.length; i += 0x8000) s += String.fromCharCode(...a.subarray(i, i + 0x8000));
  return btoa(s);
};
export const unb64 = (s) => {
  if (Uint8Array.fromBase64) return Uint8Array.fromBase64(s);
  const bin = atob(s), out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
};
const concat = (...parts) => { const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0)); let o = 0; for (const p of parts) { out.set(p, o); o += p.length; } return out; };
const sha256 = async (data) => new Uint8Array(await subtle.digest('SHA-256', typeof data === 'string' ? te.encode(data) : data));
const hmac = async (key, data, hash = 'SHA-256') =>
  new Uint8Array(await subtle.sign('HMAC', await subtle.importKey('raw', key, { name: 'HMAC', hash }, false, ['sign']), data));

export function urls(server) {
  const cloud = server.match(/^https:\/\/vault\.bitwarden\.(com|eu)$/);
  if (cloud) return { api: `https://api.bitwarden.${cloud[1]}`, identity: `https://identity.bitwarden.${cloud[1]}` };
  return { api: `${server}/api`, identity: `${server}/identity` };
}

// --- keys ---------------------------------------------------------------

export async function makeMasterKey(password, email, kdf) {
  const salt = te.encode(kdf.salt || email.trim().toLowerCase());
  if (kdf.kdf === 0) {
    const k = await subtle.importKey('raw', te.encode(password), 'PBKDF2', false, ['deriveBits']);
    return new Uint8Array(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations: kdf.kdfIterations }, k, 256));
  }
  if (kdf.kdf === 1) {
    return argon2id(te.encode(password), await sha256(salt), {
      iterations: kdf.kdfIterations, memory: kdf.kdfMemory * 1024, parallelism: kdf.kdfParallelism });
  }
  throw new Error(`Unsupported KDF ${kdf.kdf}`);
}

export async function passwordHash(masterKey, password) {
  const k = await subtle.importKey('raw', masterKey, 'PBKDF2', false, ['deriveBits']);
  return b64(await subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: te.encode(password), iterations: 1 }, k, 256));
}

// HKDF-Expand only (Bitwarden skips the extract step), one 32-byte block each for enc and mac.
export const stretch = async (mk) => concat(await hmac(mk, concat(te.encode('enc'), [1])), await hmac(mk, concat(te.encode('mac'), [1])));

// --- EncString (type 2: AES-256-CBC + HMAC-SHA256; type 4: RSA-OAEP-SHA1) ---

// Accounts made or upgraded since late 2026 (Bitwarden, Vaultwarden 1.38) are on V2 encryption: type 7, in cose.js.
const CHANGED = "This account's encryption key was changed in another app. Log in again with Add vault using the same server and email";

// A vault key as this file keeps it: 64 bytes, or a V2 key (see cose.js).
export const isKey = (key) => key instanceof Uint8Array && (key.length === 64 || cose.isKey(key));
const isV2 = (key) => key.length > 64;

// Imported CryptoKeys per key object: a vault decrypt reuses the same few keys thousands of times.
const keyCache = new WeakMap();
function cryptoKeys(key) {
  if (!keyCache.has(key)) keyCache.set(key, Promise.all([
    subtle.importKey('raw', key.slice(0, 32), 'AES-CBC', false, ['encrypt', 'decrypt']),
    subtle.importKey('raw', key.slice(32), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']),
  ]));
  return keyCache.get(key);
}

export async function decrypt(s, key) {
  const [type, rest] = [s.slice(0, s.indexOf('.')), s.slice(s.indexOf('.') + 1)];
  if (type === '7') {
    if (!isV2(key)) throw new Error(CHANGED);
    return cose.decrypt(unb64(rest), key);
  }
  if (type !== '2' || isV2(key)) throw new Error(`Unsupported EncString type ${type}`);
  const [iv, ct, mac] = rest.split('|').map(unb64);
  const [aes, hmacKey] = await cryptoKeys(key);
  if (!(await subtle.verify('HMAC', hmacKey, mac, concat(iv, ct)))) throw new Error('MAC mismatch');
  return new Uint8Array(await subtle.decrypt({ name: 'AES-CBC', iv }, aes, ct));
}
const decStr = async (s, key) => (s ? td.decode(await decrypt(s, key)) : '');

export async function encrypt(data, key) {
  if (isV2(key)) {
    if (typeof data !== 'string') throw new Error('Only text can be encrypted with a V2 key');
    return `7.${b64(await cose.encryptText(data, key))}`;
  }
  if (typeof data === 'string') data = te.encode(data);
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const [aes, hmacKey] = await cryptoKeys(key);
  const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-CBC', iv }, aes, data));
  return `2.${b64(iv)}|${b64(ct)}|${b64(await subtle.sign('HMAC', hmacKey, concat(iv, ct)))}`;
}

async function rsaDecrypt(s, pkcs8) {
  if (!s.startsWith('4.')) throw new Error(`Unsupported org key type ${s[0]}`);
  const k = await subtle.importKey('pkcs8', pkcs8, { name: 'RSA-OAEP', hash: 'SHA-1' }, false, ['decrypt']);
  return new Uint8Array(await subtle.decrypt({ name: 'RSA-OAEP' }, k, unb64(s.slice(2))));
}

// --- API ----------------------------------------------------------------

async function post(url, body, headers = {}) {
  const r = await fetch(url, { method: 'POST', headers: { ...CLIENT, ...headers }, body, signal: AbortSignal.timeout(30e3) });
  return { ok: r.ok, status: r.status, json: await r.json().catch((e) => { if (e instanceof SyntaxError) return {}; throw e; }) }; // cut off is not the same as empty
}

// salt: only one that is really another than the email. The official apps ignore it and use the email in lower case, so one
// that differs in case or spaces must not be used.
const norm = (s) => String(s || '').trim().toLowerCase();
export async function prelogin(server, email) {
  const { identity, api } = urls(server);
  for (const base of [identity, api]) {
    const r = await post(`${base}/accounts/prelogin`, JSON.stringify({ email }), { 'Content-Type': 'application/json' });
    if (r.ok) return { kdf: r.json.kdf, kdfIterations: r.json.kdfIterations, kdfMemory: r.json.kdfMemory, kdfParallelism: r.json.kdfParallelism, ...(norm(r.json.salt) !== norm(email) && r.json.salt && { salt: r.json.salt }) };
  }
  throw new Error('Could not reach the server (prelogin failed)');
}

const tokens = (j) => {
  if (typeof j.access_token !== 'string' || !(j.expires_in > 0)) throw new Error('The server did not answer as a Bitwarden server does; try again');
  return { access: j.access_token, refresh: j.refresh_token, expires: Date.now() + j.expires_in * 1000 };
};

// code: {kind: '2fa', value, provider} or {kind: 'device', value} on the second attempt, after login threw an error with .need
// set; {kind: 'send'} asks for a new code by email. provider: 0 authenticator app, 1 email. An emailed code was sent when that
// error arrives, unless a code was given; .canEmail and .canApp say which of the two the account has.
// remember: the twoFactorToken an earlier 2FA login returned, tried before asking for a code.
export async function login(server, email, password, deviceId, code, remember) {
  const kdf = await prelogin(server, email);
  const mk = await makeMasterKey(password, email, kdf), hash = await passwordHash(mk, password);
  const body = new URLSearchParams({
    grant_type: 'password', username: email, password: hash, scope: 'api offline_access',
    client_id: 'browser', deviceType: '2', deviceIdentifier: deviceId, deviceName: 'chrome',
  });
  if (code?.kind === '2fa') body.append('twoFactorToken', code.value), body.append('twoFactorProvider', code.provider), body.append('twoFactorRemember', '1');
  else if (remember && code?.kind !== 'send') body.append('twoFactorToken', remember), body.append('twoFactorProvider', '5'); // 5 = remember; a stale one gets the 2FA prompt again
  if (code?.kind === 'device') body.append('newDeviceOtp', code.value);
  const authEmail = b64(te.encode(email)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const r = await post(`${urls(server).identity}/connect/token`, body, { 'Content-Type': 'application/x-www-form-urlencoded', 'Auth-Email': authEmail });
  const j = r.json;
  if (!r.ok) {
    const providers = j.TwoFactorProviders2 || j.twoFactorProviders2;
    if (providers) {
      const canEmail = '1' in providers;
      if (!canEmail && !('0' in providers)) throw new Error('Only authenticator app and email 2FA are supported');
      const provider = code?.kind === '2fa' ? code.provider : canEmail && (code || !('0' in providers)) ? 1 : 0;
      if (provider === 1 && code?.kind !== '2fa') { // the server sends nothing by itself
        const sent = await post(`${urls(server).api}/two-factor/send-email-login`, JSON.stringify({ email, masterPasswordHash: hash, deviceIdentifier: deviceId }),
          { 'Content-Type': 'application/json', 'Device-Identifier': deviceId });
        if (!sent.ok) throw new Error(sent.json.ErrorModel?.Message || sent.json.errorModel?.message || sent.json.message || `The code could not be emailed (${sent.status})`);
      }
      const to = providers[1]?.Email || providers[1]?.email;
      throw Object.assign(new Error(provider ? `Code emailed to ${to || 'you'}` : 'Authenticator code'), { need: '2fa', provider, canEmail, canApp: '0' in providers });
    }
    if (/new device/i.test(JSON.stringify(j))) throw Object.assign(new Error('Code emailed to you'), { need: 'device' });
    const message = j.ErrorModel?.Message || j.errorModel?.message || j.message || j.error_description || `Login failed (${r.status})`;
    throw new Error(/^please update your app/i.test(message) ? 'This account needs a newer version of BW Lite' : message);
  }
  const protectedKey = j.Key || j.key;
  return { kdf, protectedKey, userKey: await openUserKey(protectedKey, mk), tokens: tokens(j), twoFactorToken: j.TwoFactorToken || j.twoFactorToken };
}

async function openUserKey(protectedKey, mk) {
  const key = await decrypt(protectedKey, await stretch(mk));
  if (!isKey(key)) throw new Error("This account uses an encryption BW Lite can't open");
  return key;
}

export async function unlock(password, email, kdf, protectedKey) {
  try {
    return await openUserKey(protectedKey, await makeMasterKey(password, email, kdf));
  } catch (e) {
    if (e.message === 'MAC mismatch') throw new Error('Wrong master password');
    throw e;
  }
}

export async function refresh(server, refreshToken) {
  const body = new URLSearchParams({ grant_type: 'refresh_token', client_id: 'browser', refresh_token: refreshToken });
  const r = await post(`${urls(server).identity}/connect/token`, body, { 'Content-Type': 'application/x-www-form-urlencoded' });
  if (!r.ok) throw new Error(r.status === 400 || r.status === 401 ? 'Session expired; log in again with Add vault using the same server and email' : `Token refresh failed (${r.status})`);
  return { ...tokens(r.json), refresh: r.json.refresh_token || refreshToken };
}

// s: {server, tokens, onTokens(tokens)}; refreshes the access token when it is about to expire.
const renew = async (s, ahead = 60e3) => { if (Date.now() > s.tokens.expires - ahead) await s.onTokens?.((s.tokens = await refresh(s.server, s.tokens.refresh))); };
export async function api(s, path, method = 'GET', body) {
  await renew(s);
  const r = await fetch(urls(s.server).api + path, {
    method, body: body && JSON.stringify(body),
    signal: path.startsWith('/sync') ? undefined : AbortSignal.timeout(30e3), // a big vault may take longer
    cache: 'no-store', // nothing of it on disk, and Chrome downloads two vaults of one server at the same time
    headers: { ...CLIENT, Authorization: `Bearer ${s.tokens.access}`, ...(body && { 'Content-Type': 'application/json' }) },
  });
  if (!r.ok) throw new Error(`${method} ${path} failed (${r.status}): ${(await r.text()).slice(0, 200)}`);
  const text = await r.text(); // some calls (delete) answer with an empty body
  return text && JSON.parse(text);
}

// --- vault --------------------------------------------------------------

// On V2 accounts all fields of a personal login are sealed in one piece, in `data`, and the ones beside it are empty. Older ones
// and those of organizations stay as they were. cose.openItem gives the content as Maps, with everything this file doesn't know.
const isSealed = (c) => { try { return JSON.parse(c.data).format_version !== undefined; } catch { return false; } };
async function openSealed(c, key) {
  const { format_version: version, wrapped_cek: cek, envelope } = JSON.parse(c.data);
  if (version !== 1) throw new Error('Made by a newer Bitwarden');
  return cose.openItem(unb64(envelope), await decrypt(cek, key));
}
const rules = (uris) => (uris?.some((u) => u.match != null) ? uris.map((u) => u.match ?? null) : undefined); // per-URI match type, when any is set
function fromSealed(content) {
  const l = content.get('typeData'), text = (k) => l.get(k) || '', uris = (l.get('uris') || []).map((u) => ({ uri: u.get('uri') || '', match: u.get('match') }));
  if (l.get('type') !== 'login') throw new Error('Not a login');
  return { name: content.get('name') || '', notes: content.get('notes') || '', username: text('username'), password: text('password'), totp: text('totp'),
    uris: uris.map((u) => u.uri), m: rules(uris),
    passkeys: l.get('fido2Credentials')?.length ? l.get('fido2Credentials').map((f) => Object.fromEntries(PASSKEY_FIELDS.map((k) => [k, String(f.get(k) ?? '')]))) : undefined };
}
// v into the content of a login, or into a new one.
function toSealed(content, v, item, now) {
  content ||= new Map([['name', ''], ['notes', null], ['typeData', new Map([['type', 'login'], ['username', null], ['password', null], ['passwordRevisionDate', null],
    ['uris', []], ['totp', null], ['autofillOnPageLoad', null], ['httpAuthenticationEnabled', false]])]]);
  const l = content.get('typeData'), old = l.get('uris') || [], from = sameUrls(v.uris, item?.uris || []);
  if (item?.password && item.password !== v.password) {
    content.set('passwordHistory', [new Map([['password', item.password], ['lastUsedDate', now]]), ...(content.get('passwordHistory') || [])].slice(0, 5));
    l.set('passwordRevisionDate', now);
  }
  content.set('name', v.name).set('notes', v.notes || null);
  l.set('username', v.username || null).set('password', v.password || null).set('totp', v.totp || null)
    .set('uris', v.uris.map((uri, n) => new Map([['uri', uri], ['match', old[from[n]]?.get('match') ?? null]])));
  if (v.passkey) l.set('fido2Credentials', [new Map([...PASSKEY_FIELDS.map((k) => [k, k === 'counter' ? Number(v.passkey[k]) || 0
    : k === 'discoverable' ? v.passkey[k] === 'true' : v.passkey[k] || null]), ['creationDate', v.passkey.creationDate]])]);
  return content;
}
// Which old URL each one was, for its match type (a URL can be listed twice): the same one in the same place, else the same
// one elsewhere (a copy takes its rule too), else it is an edit of the one in its place, if that one is not still listed.
function sameUrls(uris, old) {
  const from = uris.map((u, n) => (old[n] === u ? n : -1));
  uris.forEach((u, n) => { if (from[n] < 0) from[n] = old.findIndex((o, i) => o === u && !from.includes(i)); });
  uris.forEach((u, n) => { if (from[n] < 0) from[n] = old.indexOf(u); });
  uris.forEach((u, n) => { if (from[n] < 0 && n < old.length && !from.includes(n)) from[n] = n; });
  return from;
}

// ponytail: logins only; secure notes, cards and identities are skipped.
const collator = new Intl.Collator();
// prev: Map of id -> earlier result; entries whose revisionDate is unchanged are reused instead of decrypted again.
export async function decryptVault(sync, userKey, prev) {
  const priv = sync.profile.privateKey && (await decrypt(sync.profile.privateKey, userKey));
  const orgKeys = {};
  for (const o of sync.profile.organizations || []) if (o.key) {
    try { orgKeys[o.id] = await rsaDecrypt(o.key, priv); } catch (e) { console.warn('Skipping organization', o.id, e); } // its logins fail below; the rest open
  }
  const out = await Promise.all(sync.ciphers.filter((c) => c.type === 1 && !c.deletedDate).map(async (c) => {
    const old = prev?.get(c.id), no = (x) => (x === false ? false : undefined); // undefined keeps the cached JSON small
    const viewPassword = no(c.viewPassword), edit = no(c.edit);
    // one of an organization that can't be opened now is left out: it could be seen, but not edited or filled
    const open = !c.organizationId || orgKeys[c.organizationId];
    if (open && old?.rev === c.revisionDate && old.viewPassword === viewPassword && old.edit === edit) return old; // a permission change leaves revisionDate alone
    try {
      const key = c.key ? await decrypt(c.key, orgKeys[c.organizationId] || userKey) : orgKeys[c.organizationId] || userKey;
      const common = { id: c.id, rev: c.revisionDate, raw: c, key, reprompt: c.reprompt === 1 || undefined, viewPassword, edit };
      if (isSealed(c)) return { ...common, ...fromSealed(await openSealed(c, key)) };
      if (!c.name && !c.login) throw new Error('Unknown kind of item'); // opened as an empty one, it could be saved as that
      const l = c.login || {};
      const [name, notes, username, password, totp, ...uris] = await Promise.all(
        [c.name, c.notes, l.username, l.password, l.totp, ...(l.uris || []).map((u) => u.uri)].map((x) => decStr(x, key)));
      const passkeys = l.fido2Credentials?.length ? await Promise.all(l.fido2Credentials.map(async (f) =>
        Object.fromEntries(await Promise.all(PASSKEY_FIELDS.map(async (k) => [k, await decStr(f[k], key)]))))) : undefined;
      return { ...common, name, notes, username, password, totp, uris, m: rules(l.uris), passkeys };
    } catch (e) {
      console.warn('Skipping undecryptable item', c.id, e);
    }
  }));
  return out.filter(Boolean).sort((a, b) => collator.compare(a.name, b.name) || collator.compare(a.username, b.username));
}

// item: a decryptVault() entry to edit, or null to create. Starts from the synced (still encrypted) cipher so
// fields this client doesn't show (custom fields, passkeys, attachments, history) are sent back untouched.
// beforeWrite runs when all checks are done, right before the request that saves; it can still stop it by throwing.
export async function saveCipher(s, userKey, item, v, beforeWrite = () => {}) {
  if (item?.raw?.edit === false) throw new Error('This login is read-only');
  if (item && (!item.raw || typeof item.raw !== 'object' || !item.id)) throw new Error('Login data is incomplete; sync and try again');
  if (!v || !Array.isArray(v.uris)) throw new Error('Login URLs are invalid');
  // The account may have a new key by now (upgraded to V2 or changed in another app): the server would take what the old one
  // encrypts, and no app could open it. The key that opens the account's private key is the right one.
  const v2 = isV2(userKey), { privateKey } = await api(s, '/accounts/profile');
  if (privateKey === undefined) throw new Error('The server did not answer as a Bitwarden server does. Nothing was saved; try again'); // null: an account without one
  if (privateKey) await decrypt(privateKey, userKey).catch(() => { throw new Error(CHANGED); });
  // A form opened before the account got a new key: what it holds is under the old one, which no app could open any more.
  if (item?.key && !item.raw.organizationId) {
    const own = item.raw.key ? await decrypt(item.raw.key, userKey).catch(() => null) : userKey;
    if (!own || b64(own) !== b64(item.key)) throw new Error('This login was opened with an older vault key; sync and try again');
  }
  const sealed = item ? isSealed(item.raw) : v2; // one that isn't stays that way; the other apps read both
  const key = item?.key || (sealed ? crypto.getRandomValues(new Uint8Array(64)) : userKey);
  const e = (x) => (x ? encrypt(x, key) : null);
  const c = item ? structuredClone(item.raw) : { type: 1, organizationId: null, folderId: null, favorite: false, reprompt: 0, login: {} };
  const now = new Date().toISOString();
  if (c.attachments) c.attachments2 = Object.fromEntries(c.attachments.map((a) => [a.id, { fileName: a.fileName, key: a.key }]));
  delete c.attachments;
  c.encryptedFor = JSON.parse(atob(s.tokens.access.split('.')[1].replace(/-/g, '+').replace(/_/g, '/'))).sub; // user id from the JWT
  if (v2 && !c.organizationId) c.encryptedByKeyId = cose.keyId(userKey); // a server with another key by now refuses it
  if (item) c.lastKnownRevisionDate = c.revisionDate;
  const write = () => (item ? api(s, `/ciphers/${item.id}`, 'PUT', c) : api(s, '/ciphers', 'POST', c)).then((saved) => {
    if (!saved?.id || typeof saved.revisionDate !== 'string') throw new Error('not a login'); // a proxy's page, or nothing at all
    return saved;
  }).catch((e) => {
    if (/failed \(4\d\d\)/.test(e.message)) throw e; // refused
    throw new Error(`No proper answer from the server, the login may have been saved. Sync and look before trying again (${e.message})`); // a new one would be there twice
  });
  const send = async () => {
    await renew(s, 120e3); // well before write() would, so that nothing comes between the two
    await beforeWrite();
    const saved = await write();
    // V2 servers compare encryptedByKeyId. For V1 only looking again shows a key that changed between the check above and the save.
    if (!v2 && privateKey && !c.organizationId) {
      let timer;
      const now = await Promise.race([api(s, '/accounts/profile').then((p) => p.privateKey, () => null), new Promise((r) => { timer = setTimeout(r, 20e3); })]); // a site waits a minute or more for its passkey
      clearTimeout(timer);
      // the site must not get a passkey that may be impossible to open later
      if (!now) throw new Error(v.passkey ? 'The site was not given this passkey, because the server did not answer the check after saving it. Try again with Save as new login; the one saved now will not work'
        : 'Saved, but the server did not answer the check after it. Sync and look at the login instead of saving again');
      if (now && !await decrypt(now, userKey).catch(() => null)) throw new Error('The encryption key of this account changed during the save, so other apps cannot open this login. Keep what you entered, log in again with Add vault and save it once more');
    }
    return saved;
  };
  if (sealed) {
    const { envelope, key: cek } = await cose.sealItem(toSealed(item && await openSealed(item.raw, key), v, item, now));
    if (!item) c.key = `7.${b64(await cose.wrapKey(key, userKey))}`, c.login = null;
    c.data = JSON.stringify({ format_version: 1, wrapped_cek: await encrypt(cek, key), envelope: b64(envelope) });
    return send();
  }
  c.login ||= {};
  if (item?.password && item.password !== v.password) {
    c.passwordHistory = [{ password: c.login.password, lastUsedDate: now }, ...(c.passwordHistory || [])].slice(0, 5);
    c.login.passwordRevisionDate = now;
  }
  c.name = await e(v.name);
  c.notes = await e(v.notes);
  Object.assign(c.login, { username: await e(v.username), password: await e(v.password), totp: await e(v.totp) });
  const from = sameUrls(v.uris, item?.uris || []);
  c.login.uris = await Promise.all(v.uris.map(async (u, n) => {
    return {
      uri: await encrypt(u, key),
      uriChecksum: await encrypt(b64(await sha256(u)), key), // official clients drop a URI whose checksum doesn't match
      match: item?.raw.login?.uris?.[from[n]]?.match ?? null,
    };
  }));
  // one passkey per login, as in the official clients: saving one replaces the old
  if (v.passkey) c.login.fido2Credentials = [{
    ...Object.fromEntries(await Promise.all(PASSKEY_FIELDS.map(async (k) => [k, await e(v.passkey[k])]))), creationDate: v.passkey.creationDate }];
  delete c.data; // the same fields once more, as Bitwarden sent them: it would store these instead of the edited ones
  delete c.login.uri; // legacy single-URI field; the server would append it to uris
  return send();
}

// Moves an item to the trash, as the official clients' Delete does (restorable there for 30 days).
export const deleteCipher = (s, id) => api(s, `/ciphers/${id}/delete`, 'PUT');

// The list includes ICANN and private suffixes (for example github.io and pages.dev).
const psl = (() => {
  const exact = new Set(), wildcard = new Set(), exception = new Set();
  const idna = (rule) => {
    if (/^[\x21-\x7e]+$/.test(rule)) return rule.toLowerCase(); // nearly all of them; building 10,000 URLs is slow
    const prefix = rule.startsWith('!') ? '!' : rule.startsWith('*.') ? '*.' : '';
    const body = rule.slice(prefix === '!' ? 1 : prefix === '*.' ? 2 : 0);
    try { return `${prefix}${new URL(`https://${body}`).hostname.toLowerCase().replace(/\.$/, '')}`; } catch { return rule.toLowerCase(); }
  };
  for (const raw of PUBLIC_SUFFIX_LIST.split(/\s+/)) {
    if (!raw || raw.startsWith('//')) continue;
    const rule = idna(raw);
    if (rule[0] === '!') exception.add(rule.slice(1));
    else if (rule.startsWith('*.')) wildcard.add(rule.slice(2));
    else exact.add(rule);
  }
  return { exact, wildcard, exception };
})();

const normalizeHost = (host) => {
  let value = String(host || '').trim();
  try {
    // URL.hostname applies IDNA (for example bücher.de -> xn--bcher-kva.de)
    // consistently for both saved URIs and page origins.
    if (value && !value.includes('/') && !value.startsWith('[')) value = new URL(`https://${value}`).hostname;
  } catch {}
  return value.toLowerCase().replace(/\.$/, '');
};
const ipHost = (host) => /^[\d.]+$/.test(host) || host.includes(':');
const suffixLength = (host) => {
  const labels = normalizeHost(host).split('.');
  let best = 1;
  for (let i = 0; i < labels.length; i++) {
    const rule = labels.slice(i).join('.');
    if (psl.exception.has(rule)) return labels.length - i - 1;
    if (psl.exact.has(rule)) best = Math.max(best, labels.length - i);
    if (i > 0 && psl.wildcard.has(labels.slice(i).join('.'))) best = Math.max(best, labels.length - i + 1);
  }
  return best;
};

export function isPublicSuffix(host) {
  host = normalizeHost(host);
  return !!host && !ipHost(host) && host.split('.').length === suffixLength(host);
}

// WebAuthn related origins (L3 5.11.1): may `origin` use an rpId whose /.well-known/webauthn returned `json`?
// Like Chrome, only the first 5 distinct registrable-domain labels in the list count.
export function relatedOrigin(json, origin) {
  const seen = new Set();
  for (const o of Array.isArray(json?.origins) ? json.origins : []) {
    let u;
    try { u = new URL(o); } catch { continue; }
    const host = normalizeHost(u.hostname);
    if (!host || ipHost(host) || isPublicSuffix(host)) continue;
    const label = baseDomain(host).split('.')[0];
    if (seen.size >= 5 && !seen.has(label)) continue;
    if (u.origin === origin) return true;
    seen.add(label);
  }
  return false;
}

export function baseDomain(host) {
  host = normalizeHost(host);
  if (!host || ipHost(host)) return host;
  const p = host.split('.'), suffix = suffixLength(host);
  return p.length <= suffix ? host : p.slice(-(suffix + 1)).join('.');
}

const toURL = (u) => new URL(/^[a-z][\w+.-]*:\/\//i.test(u) ? u : `https://${u}`);

export function domainOf(u) {
  try {
    return baseDomain(toURL(u).hostname);
  } catch {
    return null;
  }
}

// groups: lists of domains the server treats as one site (sync.domains). Returns domain -> every domain it equals.
export function equivalents(groups) {
  const parent = new Map();
  const find = (x) => {
    if (!parent.has(x)) parent.set(x, x);
    while (parent.get(x) !== x) {
      parent.set(x, parent.get(parent.get(x)));
      x = parent.get(x);
    }
    return x;
  };
  const union = (a, b) => {
    a = find(a); b = find(b);
    if (a !== b) parent.set(b, a);
  };
  for (const group of groups || []) {
    if (!Array.isArray(group)) continue;
    const domains = group.map(domainOf).filter(Boolean);
    for (const d of domains) find(d);
    for (const d of domains.slice(1)) union(domains[0], d);
  }
  const components = new Map();
  for (const d of parent.keys()) {
    const root = find(d), set = components.get(root) || new Set();
    set.add(d); components.set(root, set);
  }
  const out = new Map();
  for (const set of components.values()) for (const d of set) out.set(d, set);
  return out;
}

// Per saved URI, its match type as in Bitwarden: null/0 base domain (or an equivalent one), 1 host (with port),
// 2 starts with, 3 exact, 4 regular expression, 5 never.
export function matches(item, url, equiv) {
  if (!item || !Array.isArray(item.uris)) return false;
  let page;
  try { page = new URL(url); } catch { return false; }
  const site = baseDomain(page.hostname);
  return item.uris.some((u, n) => {
    try {
      switch (item.m?.[n] ?? 0) {
        case 0: { const d = domainOf(u); return !!d && (d === site || !!equiv?.get(site)?.has(d)); }
        case 1: return toURL(u).host === page.host;
        case 2: return url.startsWith(u);
        case 3: return url === u;
        case 4: return new RegExp(u, 'i').test(url);
        default: return false;
      }
    } catch {
      return false;
    }
  });
}

// The logins for a page, best first: last used (used: {'account:cipher': time}), then vault order (rank).
export const forSite = (items, url, equiv, rank, used = {}) => (Array.isArray(items) ? items : []).filter((i) => matches(i, url, typeof equiv === 'function' ? equiv(i) : equiv))
  .sort((x, y) => (used[`${y.a}:${y.id}`] || 0) - (used[`${x.a}:${x.id}`] || 0) || rank(x.a) - rank(y.a));

// --- passkeys (WebAuthn, ES256 only) --------------------------------------
// Stored as the official clients store them (login.fido2Credentials, every field an EncString), so a passkey made here
// works there and back. Requests and results use the WebAuthn JSON shapes: binary values are base64url strings.

const PASSKEY_FIELDS = ['credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'rpName', 'userHandle',
  'userName', 'userDisplayName', 'counter', 'discoverable'];
export const b64u = (buf) => b64(buf).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const unb64u = (s) => unb64(s.replace(/-/g, '+').replace(/_/g, '/').padEnd(Math.ceil(s.length / 4) * 4, '='));
// Official clients give passkeys they create a GUID id and imported ones 'b64.' + base64url.
export const credIdBytes = (id) =>
  id.startsWith('b64.') ? unb64u(id.slice(4)) : Uint8Array.from(id.replace(/-/g, '').match(/../g), (x) => parseInt(x, 16));
const cborBytes = (b) => concat(b.length < 24 ? [0x40 + b.length] : b.length < 256 ? [0x58, b.length] : [0x59, b.length >> 8, b.length & 255], b);
const cborText = (s) => concat([0x60 + s.length], te.encode(s)); // short ASCII keys only
const toJSON = (r) => Object.fromEntries(Object.entries(r).map(([k, v]) => [k, v instanceof ArrayBuffer || ArrayBuffer.isView(v) ? b64u(v) : v]));
const clientData = (type, o, origin) => te.encode(JSON.stringify({ type, challenge: o.challenge, origin, crossOrigin: false }));
// The signature counter stays 0 (allowed by WebAuthn), so signing in never writes to the vault.
const authData = async (rpId, flags, extra = []) => concat(await sha256(rpId), [flags, 0, 0, 0, 0], extra);
const UP_UV_BE_BS = 0x1d, AT = 0x40; // user present + verified, backup eligible + backed up (synced), attested data

// WebCrypto signs ECDSA as r|s; WebAuthn wants DER.
function der(sig) {
  const int = (b) => {
    let i = 0;
    while (i < b.length - 1 && !b[i]) i++;
    b = b.slice(i);
    return concat([2, b.length + (b[0] >> 7)], b[0] >> 7 ? [0] : [], b);
  };
  const body = concat(int(sig.slice(0, 32)), int(sig.slice(32)));
  return concat([0x30, body.length], body);
}

// o: PublicKeyCredentialCreationOptions as JSON. Returns the passkey to store and the result for the page.
export async function passkeyCreate(o, origin, rpId) {
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign']);
  const id = crypto.randomUUID(), rawId = credIdBytes(id);
  const pub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey)); // 04 | x | y
  const cose = concat([0xa5, 1, 2, 3, 0x26, 0x20, 1, 0x21, 0x58, 32], pub.slice(1, 33), [0x22, 0x58, 32], pub.slice(33)); // EC2, ES256, P-256
  const auth = await authData(rpId, UP_UV_BE_BS | AT, concat(new Uint8Array(16), [0, rawId.length], rawId, cose)); // zero AAGUID
  const att = concat([0xa3], cborText('fmt'), cborText('none'), cborText('attStmt'), [0xa0], cborText('authData'), cborBytes(auth));
  const passkey = {
    credentialId: id, keyType: 'public-key', keyAlgorithm: 'ECDSA', keyCurve: 'P-256', keyValue: b64u(await subtle.exportKey('pkcs8', kp.privateKey)),
    rpId, rpName: o.rp.name, userHandle: o.user.id, userName: o.user.name, userDisplayName: o.user.displayName,
    counter: '0', discoverable: 'true', creationDate: new Date().toISOString(),
  };
  const response = toJSON({
    clientDataJSON: clientData('webauthn.create', o, origin), attestationObject: att, authenticatorData: auth,
    publicKey: await subtle.exportKey('spki', kp.publicKey), publicKeyAlgorithm: -7, transports: ['internal', 'hybrid'],
  });
  const ext = o.extensions?.credProps ? { credProps: { rk: true } } : {};
  return { passkey, result: { id: b64u(rawId), rawId: b64u(rawId), type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: ext, response } };
}

// p: a decrypted passkey; o: PublicKeyCredentialRequestOptions as JSON.
export async function passkeyGet(p, o, origin) {
  const auth = await authData(p.rpId, UP_UV_BE_BS);
  const cd = clientData('webauthn.get', o, origin);
  const key = await subtle.importKey('pkcs8', unb64u(p.keyValue), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const sig = new Uint8Array(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, key, concat(auth, await sha256(cd))));
  const id = b64u(credIdBytes(p.credentialId));
  const response = toJSON({ clientDataJSON: cd, authenticatorData: auth, signature: der(sig), userHandle: p.userHandle ? unb64u(p.userHandle) : null });
  return { id, rawId: id, type: 'public-key', authenticatorAttachment: 'platform', clientExtensionResults: {}, response };
}

// --- TOTP (RFC 6238) ------------------------------------------------------

function base32(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let bits = '';
  for (const ch of s.toUpperCase().replace(/[\s=-]/g, '')) {
    const v = A.indexOf(ch);
    if (v < 0) throw new Error('Bad TOTP secret');
    bits += v.toString(2).padStart(5, '0');
  }
  return Uint8Array.from(bits.match(/.{8}/g) || [], (b) => parseInt(b, 2));
}

// Steam Guard codes are HMAC-SHA1 too, but printed in Steam's own alphabet
const STEAM_CHARS = '23456789BCDFGHJKMNPQRTVWXY';

export async function totp(secret, now = Date.now()) {
  if (typeof secret !== 'string' || !secret.trim()) throw new Error('Bad TOTP secret');
  const steam = /^steam:\/\//i.test(secret);
  let algo = 'SHA-1', digits = 6, period = 30;
  if (steam) { secret = secret.slice(8); digits = 5; } // Steam is always HMAC-SHA1, 5 characters, 30 seconds
  if (/^otpauth:/i.test(secret)) {
    const q = new URL(secret).searchParams;
    secret = q.get('secret') || '';
    const algorithm = q.get('algorithm')?.toUpperCase() || 'SHA1';
    algo = { SHA1: 'SHA-1', 'SHA-1': 'SHA-1', SHA256: 'SHA-256', 'SHA-256': 'SHA-256', SHA512: 'SHA-512', 'SHA-512': 'SHA-512' }[algorithm];
    if (!algo) throw new Error('Unsupported TOTP algorithm');
    digits = q.has('digits') ? Number(q.get('digits')) : 6;
    period = q.has('period') ? Number(q.get('period')) : 30;
  }
  if (!steam && ![6, 8].includes(digits)) throw new Error('Unsupported TOTP digits');
  if (!Number.isSafeInteger(period) || period <= 0 || period > 86400) throw new Error('Bad TOTP period');
  const key = base32(secret);
  if (!key.length) throw new Error('Bad TOTP secret');
  const counter = new Uint8Array(8);
  for (let t = Math.floor(now / 1000 / period), i = 7; i >= 0; i--, t = Math.floor(t / 256)) counter[i] = t & 0xff;
  const h = await hmac(key, counter, algo);
  const o = h[h.length - 1] & 0xf;
  let n = ((h[o] & 0x7f) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  let code;
  if (steam) {
    code = '';
    while (code.length < digits) { code += STEAM_CHARS[n % STEAM_CHARS.length]; n = Math.floor(n / STEAM_CHARS.length); }
  } else code = String(n % 10 ** digits).padStart(digits, '0');
  return { code, remaining: period - (Math.floor(now / 1000) % period) };
}
