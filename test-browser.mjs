// Runs the built extension in a real Chrome or Firefox against a fake vault server and fake sites, all in this process.
//   ./pack.sh && CHROME=/path/to/chrome node test-browser.mjs      (Chrome for Testing, Chromium or Chrome)
//   ./pack.sh && FIREFOX=/path/to/firefox node test-browser.mjs      (both at once run side by side)
// Needs openssl for a throwaway certificate. ONLY=<words> runs the matching tests; HEADFUL=1 shows the browser.
import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import nodeCrypto from 'node:crypto';
import { mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import http from 'node:http';
import https from 'node:https';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import * as bw from './bw.js';
import * as cose from './cose.js';

if (!process.env.CHROME && !process.env.FIREFOX) throw new Error('set CHROME and/or FIREFOX to a browser binary');
if (!process.env.PART) { // each browser and each third of the tests in its own process, at the same time
  // (Firefox needs parts anyway: it drops the connection for good after 4096 commands.)
  const runs = ['CHROME', 'FIREFOX'].filter((k) => process.env[k]).flatMap((k) => ['app', 'pages', 'offers'].map((PART) => ({ CHROME: '', FIREFOX: '', [k]: process.env[k], PART })));
  const children = [], stop = () => { for (const c of children) c.kill(); process.exit(1); };
  for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, stop);
  const codes = await Promise.all(runs.map((env) => new Promise((done) => {
    children.push(spawn(process.execPath, [import.meta.filename], { stdio: 'inherit', env: { ...process.env, ...env } }).on('exit', done));
  })));
  process.exit(codes.every((c) => c === 0) ? 0 : 1);
}
const dir = await mkdtemp(join(tmpdir(), 'bwlite-browser-'));
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function until(what, check, ms = 6000) {
  let last;
  for (const end = Date.now() + ms; Date.now() < end; await sleep(20)) {
    try { if ((last = await check())) return last; } catch (e) { last = e; }
  }
  throw new Error(`timed out waiting for ${what}${last instanceof Error ? `: ${last.message}` : ''}`);
}

// --- fake Bitwarden server -------------------------------------------------

const users = new Map(); // email -> { password, kdf, key, protectedKey, privateKey, ciphers, code?, domains }
const server = { delay: null, after: null, fail: null, expired: false, log: [] }; // delay(path) before and after(path) once it is stored -> promise, fail(path) -> { status, body }
// V2=1 runs everything with accounts on V2 encryption, as new ones are; without it only the test that is about it does.
const v2Key = () => {
  const b = cose.encode(new Map([[1, 4], [2, crypto.getRandomValues(new Uint8Array(16))], [3, -70010], [4, [3, 4, 5, 6]], [-1, crypto.getRandomValues(new Uint8Array(32))]]));
  return new Uint8Array([...b, ...Array(Math.max(1, 65 - b.length)).fill(Math.max(1, 65 - b.length))]);
};
const b7 = async (bytes) => `7.${bw.b64(await bytes)}`;
async function addUser(email, password, kdf, { v2 = !!process.env.V2, ...more } = {}) {
  const mk = await bw.makeMasterKey(password, email, kdf), key = v2 ? v2Key() : crypto.getRandomValues(new Uint8Array(64));
  const rsa = await crypto.subtle.generateKey({ name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-1' }, true, ['encrypt', 'decrypt']);
  const user = { email, kdf, key, hash: await bw.passwordHash(mk, password), protectedKey: await bw.encrypt(key, await bw.stretch(mk)),
    privateKey: await (v2 ? (x) => b7(cose.wrapKey(x, key)) : (x) => bw.encrypt(x, key))(new Uint8Array(await crypto.subtle.exportKey('pkcs8', rsa.privateKey))), ciphers: new Map(), domains: {}, orgs: [], publicKey: rsa.publicKey, ...more };
  users.set(email, user);
  return user;
}
let clock = Date.now();
const revision = () => new Date(clock += 1000).toISOString();
async function addCipher(user, { name, username = '', password = '', totp = '', notes = '', uris = [], match, key = user.key, ...raw }) {
  const e = (x) => (x ? bw.encrypt(x, key) : null), id = crypto.randomUUID();
  user.ciphers.set(id, { id, type: 1, revisionDate: revision(), deletedDate: null, edit: true, viewPassword: true, reprompt: 0, name: await e(name), notes: await e(notes), ...raw,
    login: { username: await e(username), password: await e(password), totp: await e(totp), uris: await Promise.all(uris.map(async (u) => ({ uri: await e(u), match: match ?? null }))) } });
  return id;
}
const decrypted = (user) => bw.decryptVault({ profile: { privateKey: user.privateKey }, ciphers: [...user.ciphers.values()].filter((c) => !c.organizationId) }, user.key);
const jwt = (email) => `x.${Buffer.from(JSON.stringify({ sub: email })).toString('base64url')}.x`;
const body = async (q) => { let s = ''; for await (const c of q) s += c; return s; };

// Bitwarden also keeps an item's fields in one JSON string, `data`. It sends that along, and one that comes back is stored
// instead of the fields beside it.
const inData = ({ name, notes, login, fields, passwordHistory }) => ({ name, notes, login, fields, passwordHistory });
const sealed = (c) => !!c.data?.includes('format_version');
// To a V2 account it sends personal items sealed in one piece. They are kept here field by field all the same, for the tests.
const PASSKEY = ['credentialId', 'keyType', 'keyAlgorithm', 'keyCurve', 'keyValue', 'rpId', 'userHandle', 'userName', 'counter', 'rpName', 'userDisplayName', 'discoverable'];
async function toClient(user, c) {
  if (user.key.length === 64 || c.organizationId || c.key) return { ...c, data: JSON.stringify(inData(c)) };
  const d = async (x) => (x ? new TextDecoder().decode(await bw.decrypt(x, user.key)) : null), all = (list, fn) => Promise.all((list || []).map(async (x) => new Map(await fn(x)))), l = c.login;
  try {
    const own = crypto.getRandomValues(new Uint8Array(64)), type = [['type', 'login']];
    for (const k of ['username', 'password', 'totp']) type.push([k, await d(l[k])]);
    type.push(['passwordRevisionDate', l.passwordRevisionDate || null], ['uris', await all(l.uris, async (u) => [['uri', await d(u.uri)], ['match', u.match ?? null]])],
      ['fido2Credentials', await all(l.fido2Credentials, async (f) => [...await Promise.all(PASSKEY.map(async (k) => [k, await d(f[k]).then((x) => (k === 'counter' ? Number(x) : k === 'discoverable' ? x === 'true' : x))])), ['creationDate', f.creationDate]])]);
    const s = await cose.sealItem(new Map([['name', await d(c.name)], ['notes', await d(c.notes)], ['typeData', new Map(type)], ['fields', await all(c.fields, (x) => Object.entries(x))],
      ['passwordHistory', await all(c.passwordHistory, async (h) => [['password', await d(h.password)], ['lastUsedDate', h.lastUsedDate]])]]));
    return { ...c, name: null, notes: null, login: null, fields: null, passwordHistory: null, key: await b7(cose.wrapKey(own, user.key)),
      data: JSON.stringify({ format_version: 1, wrapped_cek: await bw.encrypt(s.key, own), envelope: bw.b64(s.envelope) }) };
  } catch { return c; } // one that can't be decrypted
}
async function fromClient(user, j) {
  if (!sealed(j)) return j.data ? JSON.parse(j.data) : inData(j);
  const own = await bw.decrypt(j.key, user.key), { wrapped_cek: cek, envelope } = JSON.parse(j.data), c = await cose.openItem(bw.unb64(envelope), await bw.decrypt(cek, own));
  const e = async (x) => (x === null || x === undefined ? null : bw.encrypt(String(x), user.key)), all = (list, fn) => Promise.all((list || []).map(async (x) => Object.fromEntries(await fn(x)))), l = c.get('typeData');
  return { name: await e(c.get('name')), notes: await e(c.get('notes')), key: null, fields: await all(c.get('fields'), (x) => [...x]),
    passwordHistory: await all(c.get('passwordHistory'), async (h) => [['password', await e(h.get('password'))], ['lastUsedDate', h.get('lastUsedDate')]]),
    login: { username: await e(l.get('username')), password: await e(l.get('password')), totp: await e(l.get('totp')), passwordRevisionDate: l.get('passwordRevisionDate'),
      uris: await all(l.get('uris'), async (u) => [['uri', await e(u.get('uri'))], ['match', u.get('match')]]),
      fido2Credentials: l.get('fido2Credentials')?.length ? await all(l.get('fido2Credentials'), async (f) => [...await Promise.all(PASSKEY.map(async (k) => [k, await e(f.get(k))])), ['creationDate', f.get('creationDate')]]) : undefined } };
}

async function vaultServer(q, r) {
  const text = await body(q), path = new URL(q.url, 'http://x').pathname;
  const send = (status, j) => { r.writeHead(status, { 'Content-Type': 'application/json' }); r.end(j === undefined ? '' : JSON.stringify(j)); };
  server.log.push(`${q.method} ${path}`);
  const snapshot = path === '/api/sync' && users.get(JSON.parse(Buffer.from((q.headers.authorization || '').split('.')[1] || 'e30', 'base64url')).sub);
  const synced = snapshot && { profile: { privateKey: snapshot.privateKey, organizations: snapshot.orgs }, ciphers: structuredClone([...snapshot.ciphers.values()]), domains: snapshot.domains };
  await server.delay?.(path);
  const failure = server.fail?.(path);
  if (failure) return send(failure.status, failure.body || {});
  if (path === '/identity/accounts/prelogin') return send(200, users.get(JSON.parse(text).email)?.kdf || { kdf: 0, kdfIterations: 5000 });
  if (path === '/identity/connect/token') {
    const f = new URLSearchParams(text);
    if (f.get('grant_type') === 'refresh_token' && !server.expired) return send(200, { access_token: f.get('refresh_token'), expires_in: 3600 });
    const user = users.get(f.get('username'));
    if (user?.hash !== f.get('password')) return send(400, { ErrorModel: { Message: 'Username or password is incorrect. Try again' } });
    if (user.key.length > 64 && q.headers['bitwarden-client-version'] < '2026.10.1') return send(400, { ErrorModel: { Message: 'Please update your app to continue using Bitwarden' } });
    const given = f.get('twoFactorToken'), by = f.get('twoFactorProvider');
    if ((user.code || user.mail) && !(given && ((given === user.code && by === '0') || (given === user.mail && by === '1') || (given === 'remembered' && by === '5')))) {
      if (given && by === '1') return send(400, { ErrorModel: { Message: 'Two-step token is invalid. Try again.' } });
      return send(400, { TwoFactorProviders2: { ...(user.code && { 0: null }), ...(user.mail && { 1: { Email: 'm***@site.example' } }) } });
    }
    if (user.device && f.get('newDeviceOtp') !== user.device) return send(400, { ErrorModel: { Message: 'New device verification required' } });
    return send(200, { ...((user.code || user.mail) && { TwoFactorToken: 'remembered' }), access_token: jwt(user.email), refresh_token: jwt(user.email), expires_in: 3600, Key: user.protectedKey });
  }
  if (path === '/api/two-factor/send-email-login') {
    const j = JSON.parse(text), user = users.get(j.email);
    if (user?.hash !== j.masterPasswordHash || !q.headers['device-identifier']) return send(400, { message: 'Username or password is incorrect' });
    return user.mail = String(100000 + ++user.mails), send(200);
  }
  if (synced) return send(200, { ...synced, ciphers: await Promise.all(synced.ciphers.map((c) => toClient(snapshot, c))) });
  const user = users.get(JSON.parse(Buffer.from(q.headers.authorization.split('.')[1], 'base64url')).sub);
  if (path === '/api/accounts/profile') return send(200, { privateKey: user.privateKey });
  const [, id, action] = path.match(/^\/api\/ciphers(?:\/([\w-]+))?(?:\/(\w+))?$/) || [];
  const stored = user.ciphers.get(id);
  if (action === 'delete') return stored.deletedDate = revision(), send(200);
  const j = JSON.parse(text);
  if (!j.organizationId && j.encryptedByKeyId !== (user.key.length > 64 ? cose.keyId(user.key) : undefined)) return send(400, { message: 'Cipher was not encrypted with the current user key. Please try again.' });
  if (stored && j.lastKnownRevisionDate !== stored.revisionDate) { // what Vaultwarden and Bitwarden answer
    return send(400, { message: 'The client copy of this cipher is out of date. Resync the client and try again.' });
  }
  const cipher = { edit: true, viewPassword: true, deletedDate: null, ...stored, ...j, ...await fromClient(user, j), id: id || crypto.randomUUID(), revisionDate: revision() };
  delete cipher.data;
  user.ciphers.set(cipher.id, cipher);
  await server.after?.(path);
  return send(200, await toClient(user, cipher));
}

// --- fake sites ------------------------------------------------------------

// Forms and what a login from the menu puts into them, by the rules above `refuses` in inpage.js: [name, form, steps, the
// field to open the menu on, values]. Ids say nothing (f1), so that the names count. U and P stand for the username and the password; a step is a click or [field, text].
const FILL = [
  ['login', `<input id=f1 name=username><input id=pw type=password name=password><button id=go>Sign in</button>`, [], '#f1', { f1: 'U', pw: 'P' }],
  ['login, from the password field', `<input id=f1 name=username><input id=pw type=password name=password>`, [], '#pw', { f1: 'U', pw: 'P' }],
  ['remember me and a search field', `<input id=q type=search name=q><input id=f1 type=email name=email><input id=pw type=password name=password><input type=checkbox name=remember>`, [], '#f1', { q: '', f1: 'U', pw: 'P' }],
  ['phone number', `<input id=f1 type=tel name=phone><input id=pw type=password name=password>`, [], '#f1', { f1: 'U', pw: 'P' }],
  ['account number', `<input id=f1 name=kontonummer><input id=pw type=password name=password>`, [], '#f1', { f1: 'U', pw: 'P' }],
  ['webauthn beside username', `<input id=f1 name=x1 autocomplete="username webauthn"><input id=nick name=x2><input id=pw type=password name=x3 autocomplete="current-password webauthn">`, [], '#f1', { f1: 'U', nick: '', pw: 'P' }],
  ['no names at all', `<input id=f1><input id=pw type=password>`, [], '#f1', { f1: 'U', pw: 'P' }],
  ['company first', `<input id=company name=login_company><input id=f1 name=kunde><input id=pw type=password name=password>`, [], '#pw', { company: '', f1: 'U', pw: 'P' }],
  ['company last', `<input id=f1 name=account><input id=company name=login_company><input id=pw type=password name=password>`, [], '#pw', { f1: 'U', company: '', pw: 'P' }],
  ['company_login first', `<input id=company name=company_login><input id=f1 name=kunde><input id=pw type=password name=password>`, [], '#pw', { company: '', f1: 'U', pw: 'P' }],
  ['company account, then phone number', `<input id=company name=account value=acme><input id=f1 type=tel name=phone><input id=pw type=password name=password>`, [], '#pw', { company: 'acme', f1: 'U', pw: 'P' }],
  ['account and a code', `<input id=f1 name=account><input id=code type=tel name=token maxlength=6><input id=pw type=password name=password>`, [], '#pw', { f1: 'U', code: '', pw: 'P' }],
  ['dialing prefix', `<input id=pre type=tel name=countryCode value=+49><input id=f1 name=mobile inputmode=numeric><input id=pw type=password name=password>`, [], '#pw', { pre: '+49', f1: 'U', pw: 'P' }],
  ['email and phone number', `<input id=f1 type=email name=email><input id=phone type=tel name=phone><input id=pw type=password name=password>`, [], '#pw', { f1: 'U', phone: '', pw: 'P' }],
  ['email and tenant', `<input id=f1 type=email name=email><input id=tenant name=tenant_account><input id=pw type=password name=password>`, [], '#pw', { f1: 'U', tenant: '', pw: 'P' }],
  ['display name', `<input id=f1 type=email name=email><input id=nick name=display_name><input id=pw type=password name=password>`, [], '#pw', { f1: 'U', nick: '', pw: 'P' }],
  ['new-password against autofill, on the username', `<input id=f1 name=username autocomplete=new-password><input id=pw type=password name=password>`, [], '#pw', { f1: 'U', pw: 'P' }],
  ['new-password against autofill, on the password', `<input id=f1 name=username><input id=pw type=password name=password autocomplete=new-password>`, [], '#f1', { f1: 'U', pw: 'P' }],
  ['a fixed username', `<input id=f1 name=username value=fixed readonly><input id=pw type=password name=password>`, [], '#pw', { f1: 'fixed', pw: 'P' }],
  // steps
  ['username step', `<input id=f1 type=email name=email>`, [], '#f1', { f1: 'U' }],
  ['password step', `<input id=pw type=password name=password>`, [], '#pw', { pw: 'P' }],
  ['the password field became the email field', `<div id=box><input id=f type=password placeholder=Password><button type=button id=go onclick="box.innerHTML='<input id=f autocomplete=email placeholder=Email>'">Back</button></div>`, ['#f', '#go'], '#f', { f: 'U' }],
  ['the password field became the username field', `<div id=box><input id=f name=credential type=password><button type=button id=go onclick="box.innerHTML='<input id=f name=credential autocomplete=username value=me>'">Back</button></div>`, ['#f', '#go'], '#f', { f: 'U' }],
  // show password
  ['shown', `<input id=f1 name=username><input id=pw type=password name=password><button type=button id=go onclick="pw.type='text'">Show</button>`, [['#pw', 'x'], '#go'], '#pw', { f1: 'U', pw: 'P' }],
  ['shown in another field', `<input id=f1 name=username><input id=pw type=password name=password><button type=button id=go onclick="const n=pw.cloneNode();n.type='text';n.value=pw.value;pw.replaceWith(n)">Show</button>`, [['#pw', 'x'], '#go'], '#f1', { f1: '', pw: 'x' }],
  ['old one shown, same name', `<input id=old type=password name=current><button type=button id=go onclick="const n=old.cloneNode();n.type='text';n.value=old.value;old.replaceWith(n)">Show</button><input id=pw type=password name=password>`, [['#old', 'x'], '#go'], '#pw', { old: 'x', pw: '' }],
  ['old one shown, another id', `<input id=old type=password name=currentPassword><button type=button id=go onclick="const n=old.cloneNode();n.type='text';n.id='seen';old.replaceWith(n)">Show</button><input id=pw type=password name=newPassword autocomplete=new-password>`, ['#go'], '#pw', { seen: '', pw: '' }],
  ['old one shown, marked', `<input id=old type=password autocomplete=current-password><button type=button id=go onclick="const n=document.createElement('input');n.id='seen';n.autocomplete='current-password';old.replaceWith(n)">Show</button><input id=pw type=password autocomplete=new-password>`, ['#go'], '#pw', { seen: '', pw: '' }],
  ['the shown field asks for a recovery code now', `<input id=f1 name=username><input id=f name=credential type=password><button type=button id=go onclick="f.value='';f.type='text'">Next</button>`, [['#f1', 'me'], ['#f', 'x'], '#go'], '#f', { f1: 'me', f: '' }],
  // new passwords
  ['registration, not marked', `<input id=f1 type=email name=email><input id=pw type=password name=password><input id=again type=password name=password_confirm>`, [], '#f1', { f1: '', pw: '', again: '' }],
  ['reset, only the id says so', `<input id=new_password type=password name=password autocomplete=new-password>`, [], '#new_password', { new_password: '' }],
  ['change, namespaced', `<input id=old type=password name=new_password[current_password]><input id=pw type=password name=new_password[new_password]>`, [], '#old', { old: 'P', pw: '' }],
  ['reset, not marked', `<input id=pw type=password name=new_password1><input id=f2 type=password name=new_password2>`, [], '#pw', { pw: '', f2: '' }],
  ['change, one id for all', `<input id=new-password-current type=password name=current_password autocomplete=current-password><input id=pw type=password name=new_password autocomplete=new-password>`, [], '#new-password-current', { 'new-password-current': 'P', pw: '' }],
  ['change', `<input id=old type=password name=old><input id=pw type=password name=new autocomplete=new-password><input id=again type=password name=again autocomplete=new-password>`, [], '#old', { old: 'P', pw: '', again: '' }],
  ['registration', `<input id=f1 type=email name=email><input id=pw type=password name=password autocomplete=new-password><input id=again type=password name=confirm>`, [], '#f1', { f1: '', pw: '', again: '' }],
  ['reset', `<input id=pw type=password name=new_password autocomplete=new-password>`, [], '#pw', { pw: '' }],
  // codes
  ['one-time-code', `<input id=pw type=password autocomplete=one-time-code>`, [], '#pw', { pw: '' }],
  ['a code from an email', `<input id=f1 name=email_otp>`, [], '#f1', { f1: '' }],
  ['a code, named the Rails way', `<input id=user_otp_attempt name=user[otp_attempt]>`, [], '#user_otp_attempt', { user_otp_attempt: '' }],
  ['verification code', `<input id=pw type=password name=verificationCode>`, [], '#pw', { pw: '' }],
  ['six digits', `<input id=pw type=password name=code inputmode=numeric maxlength=6><input type=checkbox name=remember>`, [], '#pw', { pw: '' }],
  ['six digits after the username', `<input id=f1 name=username><input id=pw type=password name=pin inputmode=numeric maxlength=6>`, [], '#f1', { f1: '', pw: '' }],
  ['six digits, for a PIN', `<input id=f1 name=username><input id=pw type=password name=pin inputmode=numeric maxlength=6>`, [], '#f1', { f1: 'U', pw: 'P' }, '2468'],
  ['access code, for a PIN', `<input id=pw type=password name=access_code autocomplete=current-password inputmode=numeric maxlength=8>`, [], '#pw', { pw: 'P' }, '2468'],
];

const APPS = ['login', 'username step', 'password step', 'shown', 'registration', 'six digits']; // also without a <form>

const PAGES = {
  '/login': `<form method=post action=/welcome><input name=search type=search><input id=user name=username><input id=pw type=password name=password><button id=go>Sign in</button></form>`,
  '/welcome': `<h1>Welcome</h1><button id=any>Anything</button>`,
  '/plain': `<h1>Nothing to fill</h1><button id=any>Anything</button>`,
  '/step1': `<form method=post action=/step2><input id=user type=email name=email><button id=go>Next</button></form>`,
  '/step2': `<form method=post action=/welcome><input id=pw type=password name=password><button id=go>Sign in</button></form>`,
  '/show': `<form method=post action=/welcome><input id=user name=username><input id=pw type=password name=password><button type=button id=show onclick="pw.type='text'">Show</button><button id=go>Sign in</button></form>`,
  '/reuse': `<input id=user name=username><input id=pw type=password name=password><button id=go onclick="pw.type='text';pw.name='otp';pw.value='';this.id='verify'">Next</button>`,
  '/number': `<input id=user name=username><input id=pw type=password name=password><button id=go onclick="pw.value='';pw.type='number';this.id='verify'">Next</button>`,
  '/masked': `<input id=user name=username><input id=pw type=password name=password><button id=go onclick="pw.value='';pw.autocomplete='one-time-code';this.id='verify'">Next</button>`,
  '/maskedname': `<input id=user name=username><input id=pw type=password name=secret><button id=go onclick="pw.value='';pw.name='userOtp';this.id='verify'">Next</button>`,
  '/label': `<input id=user name=username><input id=pw type=password name=secret><button id=go onclick="pw.value='';pw.type='text';this.id='verify'">Next</button>`,
  '/shownretry': `<input id=user name=username><input id=pw type=password name=password><button id=show onclick="pw.type='text'">Show</button><button id=go onclick="window.n?history.pushState(0,'','/home'):(window.n=1);pw.value=''">Sign in</button>`,
  '/otpstep': `<form method=post action=/step2><input id=user name=code autocomplete=one-time-code><button id=go>Verify</button></form>`,
  '/mfapw': `<input id=user name=username><input id=pw type=password name='mfa[password]'><button id=go onclick="history.pushState(0,'','/home')">Sign in</button>`,
  '/retry': `<input id=user name=username><input id=pw type=password name=password><button id=go onclick="history.pushState(0,'','/failed');user.value=pw.value=''">Sign in</button>`,
  '/child': `<input id=user name=username><input id=pw type=password name=password><button id=go onclick="parent.postMessage('in','*')">Sign in</button>`,
  '/embed': `<iframe id=f src="/child" width=600 height=300></iframe><script>onmessage=(e)=>e.data==='in'&&history.pushState(0,'','/home')</script>`,
  '/spa': `<div id=app><input id=user name=username><input id=pw type=password><button id=go onclick="history.pushState(0,'','/home');app.remove()">Sign in</button></div>`,
  '/change': `<form method=post action=/welcome><input type=password id=old><input type=password id=pw autocomplete=new-password><input type=password id=again><button id=go>Change</button></form>`,
  '/change2': `<form method=post action=/welcome><input type=password id=old><input type=password id=pw autocomplete=new-password><button type=button id=show>Show</button><button id=go formnovalidate>Cancel</button></form>`,
  '/appstep': `<form id=f><input id=user name=username><button id=go onclick="window.pw&&history.pushState(0,'','/home')">Go</button></form><script>f.onsubmit=(e)=>{e.preventDefault();if(!window.pw)f.innerHTML=f.innerHTML.replace('id="user" name="username"','id="pw" type="password"')}</script>`,
  '/signup': `<form method=post action=/welcome><input id=mail type=email name=email><input id=nick name=display_name><input id=pw type=password name=password><button id=go>Sign up</button></form>`,
  '/fixed': `<form method=post action=/welcome><input id=who name=username value=bob@fixed readonly><input type=password id=old><input type=password id=pw><button id=go>Change</button></form>`,
  '/disabled': `<form method=post action=/welcome><input id=who name=username value=bob@fixed disabled><input type=password id=old><input type=password id=pw><button id=go>Change</button></form>`,
  '/hiddenname': `<form method=post action=/welcome><input name=username autocomplete=username value=bob@fixed style="display:none"><input type=password id=old><input type=password id=pw><button id=go>Change</button></form>`,
  '/namelast': `<form method=post action=/welcome><input type=password id=old><input type=password id=pw><input name=username autocomplete=username value=bob@fixed style="display:none"><button id=go>Change</button></form>`,
  '/swap3': `<form method=post action=/welcome><input id=acct name=account><input id=pw type=password name=password><button type=button id=show onclick="const n=pw.cloneNode();n.type='text';n.value=pw.value;pw.replaceWith(n)">Show</button><button id=go>Sign in</button></form>`,
  '/chosen': `<form method=post action=/welcome><input name=username value=someone@else readonly><input id=pw type=password name=password><button id=go>Sign in</button></form>`,
  '/mailotp': `<form method=post action=/newpw><input id=user name=email_otp><button id=go>Next</button></form>`,
  '/newpw': `<form method=post action=/welcome><input id=pw type=password autocomplete=new-password><input id=again type=password autocomplete=new-password><button id=go>Save</button></form>`,
  '/chosenshow': `<form method=post action=/welcome><input name=username value=m1 readonly><input id=pw type=password name=password><button type=button id=show onclick="const n=pw.cloneNode();n.type='text';n.value=pw.value;pw.replaceWith(n)">Show</button><button id=go>Sign in</button></form>`,
  '/showold': `<form method=post action=/welcome><input id=user name=username><input id=old type=password name=current><button type=button id=show onclick="const n=old.cloneNode();n.type='text';n.value=old.value;old.replaceWith(n)">Show</button><input id=pw type=password name=password><button id=go>Change</button></form>`,
  '/labelpw': `<input id=user name=username><input id=pw type=password name=password><button id=go onclick="pw.value='';pw.type='text';this.id='verify'">Next</button>`,
  '/step2dialog': `<form method=post action=/welcome><input id=pw type=password name=password><button type=button id=show onclick="pw.type='text'">Show</button><a id=help href=/plain onclick="event.preventDefault()">Need help?</a><button id=go>Sign in</button></form>`,
  '/mfaemail': `<form method=post action=/welcome><input id=mail type=email name="mfa[user_email]"><input id=pw type=password name="mfa[password]"><button id=go>Sign in</button></form>`,
  '/verifyemail': `<form method=post action=/welcome><input id=verification-email type=email name="user[email]"><input id=pw type=password name=password><button id=go>Sign in</button></form>`,
  '/maskedretry': `<form id=f><input id=user name=username><input id=pw type=password name=password><button type=button id=show onclick="pw.type='text'">Show</button><button id=go>Sign in</button></form><script>f.onsubmit=(e)=>{e.preventDefault();if(window.n)history.pushState(0,'','/home');else{window.n=1;pw.value=''}}</script>`,
  '/workspaces': `<form id=f><input id=user name=username><input id=pw type=password name=password><button id=go>Sign in</button></form><a id=space href=/plain hidden>Acme</a><script>f.onsubmit=(e)=>{e.preventDefault();space.hidden=false}</script>`,
  '/workspacesapp': `<input id=user name=username><input id=pw type=password name=password><button type=button id=go onclick="space.hidden=false">Sign in</button><a id=space href=/plain hidden>Acme</a>`,
  '/forgot': `<form method=post action=/welcome><input id=user name=username><input id=pw type=password name=password><button type=button id=show onclick="pw.type=pw.type==='text'?'password':'text'">Show</button><a id=forgot href=/plain>Forgot password?</a><button id=go>Sign in</button></form>`,
  '/forgotswap': `<form method=post action=/welcome><input id=user name=username><input id=pw type=password name=password><button type=button id=show onclick="const n=pw.cloneNode();n.type=pw.type==='text'?'password':'text';n.value=pw.value;pw.replaceWith(n)">Show</button><a id=forgot href=/plain>Forgot password?</a><button id=go>Sign in</button></form>`,
  '/redraw': `<div id=app><input id=user name=username><input id=pw type=password name=password><button type=button id=go onclick="const n=pw.cloneNode();n.value=pw.value;n.disabled=true;pw.replaceWith(n);setTimeout(()=>location.assign('/welcome'),100)">Sign in</button></div>`,
  '/hides': `<div id=app><input id=user name=username><input id=pw type=password name=password><button type=button id=go onclick="pw.type='hidden';setTimeout(()=>location.assign('/welcome'),100)">Sign in</button></div>`,
  '/kennwort': `<input id=user name=username><input id=secret type=password name=kennwort autocomplete=current-password><button id=show onclick="secret.type='text'">Show</button><button id=go onclick="window.n?history.pushState(0,'','/home'):(window.n=1);secret.value=''">Sign in</button>`,
  '/kennwortnew': `<input id=user name=username><input id=secret type=password name=kennwort autocomplete=new-password><button id=show onclick="secret.type='text'">Show</button><button id=go onclick="window.n?history.pushState(0,'','/home'):(window.n=1);secret.value=''">Sign in</button>`,
  '/kennwortcode': `<input id=user name=username><input id=secret type=password name=kennwort autocomplete=current-password><button id=show onclick="secret.type='text'">Show</button><button id=go onclick="window.n?history.pushState(0,'','/home'):(window.n=1);secret.value='';secret.autocomplete='one-time-code'">Sign in</button>`,
  '/shownrename': `<input id=user name=username><input id=secret name=password type=password><button id=show onclick="secret.type='text'">Show</button><button id=go onclick="secret.name='code';secret.value='';this.id='verify'">Next</button>`,
  '/saveout': `<form method=post action=/welcome><input id=old type=password name=current_password><input id=pw type=password name=new_password minlength=8 required><button id=go>Save</button><button type=button id=out onclick="this.form.submit()">Save and sign out</button></form>`,
  '/step2help': `<form method=post action=/welcome><input id=pw type=password name=password><button type=button id=show onclick="pw.type='text'">Show</button><a id=help href=/plain target=_blank>Need help?</a><button id=go>Sign in</button></form>`,
  '/changecancel': `<form method=post action=/welcome><input id=old type=password name=current_password><input id=pw type=password name=new_password><input id=again type=password name=confirm_password><button id=go>Save</button><button type=button id=cancel onclick="location.assign('/plain')">Cancel</button></form>`,
  '/newsletter': `<form><input id=news type=email name=newsletter></form><div><input id=phone type=tel name=phone><input id=pw type=password name=password><button id=go onclick="history.pushState(0,'','/home')">Sign in</button></div>`,
  '/step2id': `<form method=post action=/welcome><input type=hidden name=user value=48291><input id=pw type=password name=password><button id=go>Sign in</button></form>`,
  '/hiddenplain': `<form method=post action=/welcome><input type=hidden name=username value=bob@fixed><input type=password id=old><input type=password id=pw><button id=go>Change</button></form>`,
  '/signupcode': `<form method=post action=/welcome><input id=mail type=email name=email><input id=code name=email_otp><input id=pw type=password name=password><button id=go>Sign up</button></form>`,
  '/autosubmit': `<form method=post action=/welcome><input name=username value=m1 readonly><input id=pw type=password name=password oninput="this.form.requestSubmit()"></form>`,
  '/step2show': `<form method=post action=/welcome><input id=pw type=password name=password><button type=button id=show onclick="pw.type='text'">Show</button><button id=go>Sign in</button></form>`,
  '/register': `<form method=post action=/welcome><input id=mail type=email name=email><input id=nick name=user_name><input id=pw type=password name=password><input id=again type=password name=confirm><button id=go>Register</button></form>`,
  '/starred': `<form method=post action=/welcome><input name=email value="l***@step.example" readonly><input id=pw type=password name=password><button id=go>Sign in</button></form>`,
  '/barenew': `<form method=post action=/welcome><input type=password><button type=button id=show onclick="const p=this.form.querySelector('input'),n=document.createElement('input');n.value=p.value;p.replaceWith(n)">Show</button><input id=pw type=password autocomplete=new-password><input id=again type=password autocomplete=new-password><button id=go>Change</button></form>`,
  '/register2': `<form method=post action=/welcome><input id=mail type=email name=email><input id=nick name=login><input id=pw type=password name=password><input id=again type=password name=confirm><button id=go>Register</button></form>`,
  '/barenew1': `<form method=post action=/welcome><input type=password><button type=button id=show onclick="const p=this.form.querySelector('input'),n=document.createElement('input');n.value=p.value;p.replaceWith(n)">Show</button><input id=pw type=password autocomplete=new-password><button id=go>Change</button></form>`,
  '/recovery': `<input id=user name=username><input id=pw type=password name=password><button id=go onclick="pw.type='text';pw.name='recovery_code';pw.value='';this.id='verify'">Next</button>`,
  '/swap2': `<form method=post action=/welcome><input id=user type=email name=email><input id=pw type=password name=user[password]><button type=button id=show onclick="const n=pw.cloneNode();n.type='text';n.value=pw.value;pw.replaceWith(n)">Show</button><button id=go>Sign in</button></form>`,
  '/swap': `<form method=post action=/welcome><input id=user type=email name=email><input id=pw type=password name=password><button type=button id=show onclick="const n=pw.cloneNode();n.type='text';n.value=pw.value;n.placeholder='Visible';pw.replaceWith(n)">Show</button><button id=go>Sign in</button></form>`,
  '/reset': `<form method=post action=/welcome><input type=email id=user><input type=password id=pw autocomplete=new-password><input type=password id=again><button id=go formnovalidate>Cancel</button></form>`,
  ...Object.fromEntries(FILL.flatMap(([, form], n) => [[`/fill${n}`, `<form onsubmit="return false">${form}</form>`], [`/fillapp${n}`, `<div>${form}</div>`]])),
  '/honeypot': `<form><input name=username id=user><input name=email style="position:absolute;left:-9999px" id=trap><input name=x tabindex=-1 id=trap2><input type=password id=pw></form>`,
  '/decoy': `<form><input id=user name=username><input id=pw type=password></form><style>bwlite-menu{opacity:0 !important}</style>`,
};
function site(q, r) {
  const u = new URL(q.url, 'http://x'), other = u.searchParams.get('other');
  q.resume();
  r.writeHead(200, { 'Content-Type': 'text/html' });
  if (u.pathname === '/frames') return r.end(`<!doctype html><title>frames</title><iframe id=a src="/login"></iframe><iframe id=b src="${other}"></iframe>`);
  r.end(`<!doctype html><title>${u.pathname}</title>${PAGES[u.pathname] || ''}`);
}

execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '2', '-subj', '/CN=example', '-addext', 'subjectAltName=DNS:*.example,DNS:*.site.example',
  '-keyout', join(dir, 'key.pem'), '-out', join(dir, 'cert.pem')], { stdio: 'ignore' });
const tls = { key: await readFile(join(dir, 'key.pem')), cert: await readFile(join(dir, 'cert.pem')) };
const listen = (s) => new Promise((done) => s.listen(0, '127.0.0.1', () => done(s.address().port)));
const vaultHttp = http.createServer((q, r) => vaultServer(q, r).catch((e) => { console.error('fake server', e); r.destroy(); }));
const siteHttp = http.createServer(site), siteHttps = https.createServer(tls, site);
const VAULT = `http://vault.example:${await listen(vaultHttp)}`, insecure = await listen(siteHttp), secure = await listen(siteHttps);
const url = (host, path = '/login') => `https://${host}.example:${secure}${path}`;
const plainUrl = (host, path = '/login') => `http://${host}.example:${insecure}${path}`;
const HOSTS = ['fill', 'vault', 'site', 'login.site', 'app.site', 'other', 'plain', 'new', 'step', 'show', 'spa', 'never', 'pk', 'frames', 'multi', 'hidden', 'steam', 'locked', 'reprompt', 'once', 'twin', 'mixed', 'sole', 'path', 'many', 'edit'].map((h) => `${h}.example`);

// --- browsers: open(url), pages(), and per page eval(fn, ...args), click(selector), type(text), press(key), close() -----------------

// A browser that never answers fails its test instead of stopping the run.
const answered = (method, params, answer) => {
  let timer;
  return Promise.race([answer, new Promise((_, fail) => { timer = setTimeout(() => fail(new Error(`no answer to ${method} ${JSON.stringify(params).slice(0, 200)}`)), 30e3); })]).finally(() => clearTimeout(timer));
};
const call = (fn, args) => `(${fn})(...${JSON.stringify(args)})`;
const KEYS = { Enter: ['Enter', 13, '\r', '\uE007'], Escape: ['Escape', 27, undefined, '\uE00C'], Tab: ['Tab', 9, undefined, '\uE004'] };
// where to click: the middle of the element, scrolled into view
const center = (s) => { const e = document.querySelector(s); if (!e) throw new Error(`no ${s}`); e.scrollIntoView({ block: 'nearest' }); const r = e.getBoundingClientRect(); return [r.left + r.width / 2, r.top + r.height / 2]; };

for (const signal of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(signal, () => process.exit(1));
const withUs = (p) => (process.on('exit', () => p.kill('SIGKILL')), p); // a run that is stopped takes its browser along

async function chrome(bin, profile) {
  const p = withUs(spawn(bin, [...(process.env.HEADFUL ? [] : ['--headless=new']), '--remote-debugging-pipe', '--enable-unsafe-extension-debugging', '--no-first-run', '--no-sandbox', '--password-store=basic', '--use-mock-keychain', '--disable-background-networking', '--disable-component-update',
    '--ignore-certificate-errors', '--host-resolver-rules=MAP *.example 127.0.0.1', '--disable-features=HttpsUpgrades,HttpsFirstBalancedMode', '--window-size=1000,800',
    `--user-data-dir=${profile}`, 'about:blank'], { stdio: ['ignore', 'ignore', process.env.DEBUG ? 'inherit' : 'ignore', 'pipe', 'pipe'] }));
  let n = 0, buffer = '';
  const waiting = new Map(), sessions = new Map();
  const send = (method, params = {}, sessionId) => answered(method, params, new Promise((done, fail) => {
    waiting.set(++n, { done, fail, method, sessionId });
    p.stdio[3].write(`${JSON.stringify({ id: n, method, params, sessionId })}\0`);
  }));
  p.stdio[4].setEncoding('utf8').on('data', (d) => {
    const parts = (buffer + d).split('\0');
    buffer = parts.pop();
    for (const m of parts.map((x) => JSON.parse(x))) {
      const w = waiting.get(m.id);
      if (m.method === 'Target.detachedFromTarget') { // closed, or a stopped worker
        for (const [k, x] of waiting) if (x.sessionId === m.params.sessionId) waiting.delete(k), x.fail(new Error('page closed'));
        for (const [k, x] of sessions) if (x.sessionId === m.params.sessionId) sessions.delete(k);
      }
      if (!w) continue;
      waiting.delete(m.id);
      m.error ? w.fail(new Error(`${w.method}: ${m.error.message}`)) : w.done(m.result);
    }
  });
  const { id } = await send('Extensions.loadUnpacked', { path: resolve('dist/bw-lite') });
  const attach = async (targetId) => {
    if (sessions.has(targetId)) return sessions.get(targetId);
    const { sessionId } = await send('Target.attachToTarget', { targetId, flatten: true });
    const cdp = (m, x) => send(m, x, sessionId);
    if (coverage) await cdp('Profiler.enable'), await cdp('Profiler.startPreciseCoverage', { callCount: false, detailed: true });
    const evaluate = async (fn, ...args) => {
      const r = await cdp('Runtime.evaluate', { expression: call(fn, args), awaitPromise: true, returnByValue: true, userGesture: true });
      if (r.exceptionDetails) throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text);
      if (coverage) await cdp('Profiler.takePreciseCoverage').then((c) => coverage.push(...c.result.filter((x) => x.url.startsWith('chrome-extension://'))), () => {});
      return r.result.value;
    };
    const page = {
      targetId, sessionId, eval: evaluate,
      async click(selector, at) {
        const [x, y] = at || await evaluate(center, selector);
        // Chrome answers with the next frame. It takes no clicks before a page has painted, so the first is waited for.
        const mouse = (type, button) => cdp('Input.dispatchMouseEvent', { type, x, y, button, clickCount: 1 });
        await mouse('mouseMoved', 'none');
        await Promise.all([mouse('mousePressed', 'left'), mouse('mouseReleased', 'left')]);
      },
      type: (text) => cdp('Input.insertText', { text }),
      async press(key) {
        const [code, keyCode, text] = KEYS[key];
        await cdp('Input.dispatchKeyEvent', { type: 'keyDown', key, code, windowsVirtualKeyCode: keyCode, text });
        await cdp('Input.dispatchKeyEvent', { type: 'keyUp', key, code, windowsVirtualKeyCode: keyCode });
      },
      close: () => send('Target.closeTarget', { targetId }).catch(() => {}), cdp,
      shot: async (file) => writeFile(file, Buffer.from((await cdp('Page.captureScreenshot')).data, 'base64')),
      front: () => cdp('Page.bringToFront'),
    };
    sessions.set(targetId, page);
    return page;
  };
  const targets = async () => (await send('Target.getTargets')).targetInfos;
  return {
    name: 'Chrome', base: `chrome-extension://${id}/`,
    open: async (u) => attach((await send('Target.createTarget', { url: u })).targetId),
    pages: async () => (await targets()).filter((t) => t.type === 'page'),
    attach: (t) => attach(t.targetId),
    worker: () => until('the service worker', async () => { const t = (await targets()).find((x) => x.type === 'service_worker' && x.url.includes(id)); return t && attach(t.targetId); }),
    async stopWorker() { // as Chrome does with an idle one
      await (await this.worker()).eval(() => { self.old = true; });
      const page = await this.open('about:blank'), { sessionId } = await send('Target.attachToTarget', { targetId: page.targetId, flatten: true });
      await send('ServiceWorker.enable', {}, sessionId);
      await send('ServiceWorker.stopAllWorkers', {}, sessionId);
      await page.close();
      await until('the worker to stop', async () => { // gone, or already started afresh
        const t = (await targets()).find((x) => x.type === 'service_worker' && x.url.includes(id));
        return !t || !await (await attach(t.targetId)).eval(() => !!self.old);
      });
      await sleep(500); // the target goes first; a message in the moment of the stop itself is lost, and nobody is that quick
    },
    quit: () => new Promise((done) => { p.on('exit', done); send('Browser.close').catch(() => {}); setTimeout(() => p.kill('SIGKILL'), 3000).unref(); }),
  };
}

async function firefox(bin, profile) {
  const uuid = '11111111-2222-4333-8444-555555555555';
  await writeFile(join(profile, 'user.js'), Object.entries({
    'extensions.webextensions.uuids': JSON.stringify({ 'bw-lite@bensarmiento.com': uuid }), 'network.dns.localDomains': HOSTS.join(), 'browser.shell.checkDefaultBrowser': false,
    'datareporting.policy.dataSubmissionEnabled': false, 'browser.aboutwelcome.enabled': false, 'dom.security.https_first': false, 'extensions.webextensions.remote': true,
    'xpinstall.signatures.required': false, 'app.update.enabled': false, 'dom.disable_open_during_load': false, 'remote.prefs.recommended': true,
  }).map(([k, v]) => `user_pref(${JSON.stringify(k)}, ${JSON.stringify(v)});\n`).join(''));
  const p = withUs(spawn(bin, [...(process.env.HEADFUL ? [] : ['--headless']), '--no-remote', '--profile', profile, '--remote-debugging-port=0', '--remote-allow-system-access'], { stdio: ['ignore', 'ignore', 'pipe'], env: { ...process.env, MOZ_REMOTE_ALLOW_SYSTEM_ACCESS: '1' } }));
  const endpoint = await new Promise((done, fail) => {
    let s = '';
    p.stderr.on('data', (d) => { s += d; if (process.env.DEBUG) process.stderr.write(d); const m = s.match(/WebDriver BiDi listening on (ws:\S+)/); if (m) done(m[1]); });
    p.on('exit', () => fail(new Error(`Firefox quit: ${s.slice(-500)}`)));
  });
  const ws = new WebSocket(`${endpoint}/session`);
  await new Promise((done, fail) => { ws.onopen = done; ws.onerror = fail; });
  let n = 0;
  const waiting = new Map();
  const send = (method, params = {}) => answered(method, params, new Promise((done, fail) => { waiting.set(++n, { done, fail, method }); ws.send(JSON.stringify({ id: n, method, params })); }));
  ws.onmessage = ({ data }) => {
    const m = JSON.parse(data), w = waiting.get(m.id);
    if (!w) return;
    waiting.delete(m.id);
    m.type === 'error' ? w.fail(new Error(`${w.method}: ${m.message}`)) : w.done(m.result);
  };
  ws.onclose = () => { for (const w of waiting.values()) w.fail(new Error(`Firefox closed the connection after ${n} commands`)); };
  await send('session.new', { capabilities: { alwaysMatch: { acceptInsecureCerts: true } } });
  await send('webExtension.install', { extensionData: { type: 'path', path: resolve('dist/firefox') } });
  const attach = (context) => {
    const evaluate = async (fn, ...args) => {
      const r = await send('script.evaluate', { expression: `(async () => JSON.stringify(await ${call(fn, args)}))()`, target: { context }, awaitPromise: true, userActivation: true });
      if (r.type === 'exception') throw new Error(r.exceptionDetails.text);
      return r.result.value === undefined ? undefined : JSON.parse(r.result.value);
    };
    const keys = (actions) => send('input.performActions', { context, actions: [{ type: 'key', id: 'k', actions }] });
    return {
      targetId: context, eval: evaluate,
      async click(selector, at) {
        const [x, y] = (at || await evaluate(center, selector)).map(Math.round);
        await send('input.performActions', { context, actions: [{ type: 'pointer', id: 'm', actions: [{ type: 'pointerMove', x, y }, { type: 'pointerDown', button: 0 }, { type: 'pointerUp', button: 0 }] }] });
      },
      // the first character as a key press, the rest at once: Firefox waits after every key
      async type(text) {
        await keys([{ type: 'keyDown', value: text[0] }, { type: 'keyUp', value: text[0] }]);
        if (text.length > 1) await evaluate((t) => { document.execCommand('insertText', false, t); }, text.slice(1));
      },
      press: (key) => keys([{ type: 'keyDown', value: KEYS[key][3] }, { type: 'keyUp', value: KEYS[key][3] }]),
      close: () => send('browsingContext.close', { context }).catch(() => {}),
      shot: async (file) => writeFile(file, Buffer.from((await send('browsingContext.captureScreenshot', { context })).data, 'base64')),
      front: () => send('browsingContext.activate', { context }),
    };
  };
  // BiDi may not navigate to extension pages, but the browser's own window can open them
  const inChrome = async (fn, ...args) => {
    const [{ context }] = (await send('browsingContext.getTree', { 'moz:scope': 'chrome', maxDepth: 0 })).contexts;
    const r = await send('script.evaluate', { expression: call(fn, args), target: { context }, awaitPromise: true });
    if (r.type === 'exception') throw new Error(r.exceptionDetails.text);
    return r.result.value;
  };
  const tree = async () => (await send('browsingContext.getTree', { maxDepth: 0 })).contexts;
  const openExtension = async (u) => {
    const before = new Set((await tree()).map((c) => c.context));
    await inChrome((x) => { gBrowser.selectedTab = gBrowser.addTab(x, { triggeringPrincipal: Services.scriptSecurityManager.getSystemPrincipal() }); }, u);
    return attach((await until('the extension tab', async () => (await tree()).find((c) => !before.has(c.context) && c.url === u))).context);
  };
  return {
    name: 'Firefox', inChrome, commands: () => n,
base: `moz-extension://${uuid}/`,
    async open(u) {
      if (u.startsWith('moz-extension:')) return openExtension(u);
      const { context } = await send('browsingContext.create', { type: 'tab' }); await send('browsingContext.navigate', { context, url: u, wait: 'complete' }); return attach(context); },
    pages: async () => (await send('browsingContext.getTree', { maxDepth: 0 })).contexts.map((c) => ({ targetId: c.context, url: c.url })),
    attach: (t) => attach(t.targetId),
    quit: () => new Promise((done) => { p.on('exit', done); send('browser.close').catch(() => {}); setTimeout(() => p.kill('SIGKILL'), 4000).unref(); }),
  };
}

// --- helpers for the extension's own pages -----------------------------------

const coverage = process.env.COVERAGE ? [] : null;
let b;
const text = async (page) => {
  const t = await page.eval(() => (/extension:$/.test(location.protocol) ? '' : 'page:') + document.body.innerText);
  if (!t.startsWith('page:')) assert.ok(!/\b(false|true|null|undefined|NaN|\[object)\b/i.test(t), `an empty value is shown as text: ${t.slice(0, 200)}`);
  return t.replace(/^page:/, '');
};
const button = (page, label, nth = 0) => page.eval((l, i) => { const all = [...document.querySelectorAll('button')].filter((x) => x.textContent === l); if (!all[i]) throw new Error(`no button ${l} in: ${document.body.innerText.replace(/\s+/g, ' ').slice(0, 300)}`); all[i].click(); }, label, nth).catch((e) => { if (e.message !== 'page closed') throw e; }); // the click may close its own window
const shows = (page, words, ms) => until(`“${words}”`, async () => { const t = await text(page); if (!t.toLowerCase().includes(words.toLowerCase())) throw new Error(`page shows: ${t.replace(/\s+/g, ' ').slice(0, 300)}`); return true; }, ms);
const value = (page, selector) => page.eval((s) => document.querySelector(s)?.value, selector);
const form = (page, fields) => page.eval((f) => {
  for (const [label, v] of Object.entries(f)) {
    const l = [...document.querySelectorAll('label')].find((x) => x.firstChild.textContent.toLowerCase().startsWith(label.toLowerCase()));
    if (!l) throw new Error(`no field ${label} in: ${document.body.innerText.replace(/\s+/g, ' ').slice(0, 300)}`);
    l.querySelector('input, textarea, select').value = v;
  }
}, fields);
const popupTab = async () => { const p = await b.open(`${b.base}popup.html`); await until('the popup', () => p.eval(() => !!document.querySelector('main').children.length)); return p; };
const reload = async (p) => { await p.eval(() => { window.old = true; setTimeout(() => location.reload()); }); await until('the reload', () => p.eval(() => !window.old && !!document.querySelector('main')?.children.length)); };
const nextWindow = async (part, act) => { // the extension window that act() opens
  const before = new Set((await b.pages()).map((t) => t.targetId));
  await act();
  const t = await until(`a ${part} window`, async () => (await b.pages()).find((x) => !before.has(x.targetId) && x.url.includes(part)));
  const page = await b.attach(t);
  await until('its content', () => page.eval(() => !!document.querySelector('main')?.children.length));
  return page;
};
const gone = (page) => until('the window to close', async () => !(await b.pages()).some((t) => t.targetId === page.targetId));
const visit = async (u) => { const page = await b.open(u); await until(`${u} to load`, () => page.eval((x) => document.readyState === 'complete' && location.href === x, u)); await page.front(); return page; };
const has = (page, selector) => page.eval((s) => !!document.querySelector(s), selector);
const menuOf = async (page, selector) => { await page.click(selector); await until('the login menu', () => has(page, 'bwlite-menu')); };
const clickInMenu = async (page, row = 0) => page.click(null, await page.eval((r) => { const x = document.querySelector('bwlite-menu').getBoundingClientRect(); return [x.left + 30, x.top + 20 + r * 45]; }, row));
const bar = (page) => until('the save bar', () => has(page, 'bwlite-save'));
const reviewSave = (page) => nextWindow('#save=', async () => page.click(null, await page.eval(() => { const r = document.querySelector('bwlite-save').getBoundingClientRect(); return [r.left + 50, r.bottom - 25]; })));
const storage = (page, area) => page.eval((a) => chrome.storage[a].get(null), area);
const submitLogin = async (page, username, password) => {
  for (const [s, v] of [['#user', username], ['#pw', password]]) if (v != null) { await page.click(s); await page.type(v); }
  await page.press('Escape');
  await page.click('#go');
};
const waitAt = (page, path) => until(`${path}`, () => page.eval((x) => location.pathname === x && document.readyState === 'complete', path));

// The real toolbar popup over the page (Chrome only: Firefox has no way to open it from a test).
const toolbarPopup = async (page) => {
  await page.front();
  return nextWindow('popup.html', async () => (await b.worker()).eval(() => chrome.action.openPopup()));
};
const noteCopies = (page) => page.eval(() => { window.copied = []; navigator.clipboard.writeText = async (t) => { window.copied.push(t); }; });

const tests = [];
let part = 'app'; // or 'pages' and 'offers': what pages do and get, from their forms to the save offers
const test = (name, fn, only) => tests.push({ name, fn, only, part });

// --- tests: they run in order and share the browser and the two vaults ----------------

const ben = await addUser('ben@site.example', 'master one', { kdf: 1, kdfIterations: 2, kdfMemory: 16, kdfParallelism: 2 });
const work = await addUser('work@site.example', 'master two', { kdf: 0, kdfIterations: 5000 }, { code: '123456' });
const T = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
await addCipher(ben, { name: 'Site', username: 'ben', password: 'pw-ben', totp: T, uris: [url('site', '/')] });
await addCipher(ben, { name: 'Plain', username: 'plain-user', password: 'pw-plain', totp: T, uris: [plainUrl('plain', '/')] });
await addCipher(ben, { name: 'Multi', username: 'm1', password: 'pw-m1', uris: ['https://multi.example'] });
await addCipher(ben, { name: 'Careful', username: 'careful', password: 'pw-careful', totp: T, uris: ['https://reprompt.example'], reprompt: 1 });
await addCipher(ben, { name: 'Hidden', username: 'hidden-user', password: 'pw-hidden', uris: ['https://hidden.example'], viewPassword: false });
await addCipher(ben, { name: 'Steam', username: 'gamer', password: 'pw-steam', totp: 'steam://JBSWY3DPEHPK3PXP', uris: ['https://steam.example'] });
await addCipher(ben, { name: 'Edit me', username: 'editor', password: 'pw-edit', notes: 'a note', uris: ['https://edit.example', 'https://exact.example/x'], match: 3 });
await addCipher(ben, { name: 'Read only', username: 'viewer', password: 'pw-ro', uris: ['https://readonly.example'], edit: false });
await addCipher(ben, { name: 'Trashed', username: 'trashed', password: 'x', uris: ['https://site.example'], deletedDate: revision() });
await addCipher(ben, { name: 'Note', type: 2, uris: [] });
await addCipher(work, { name: 'Multi work', username: 'm2', password: 'pw-m2', uris: ['https://multi.example'] });
await addCipher(work, { name: '<img src=x onerror=alert(1)>', username: '<b>bold</b>', password: 'x', uris: ['https://xss.example'] });
for (let i = 0; i < 60; i++) await addCipher(work, { name: `Bulk ${String(i).padStart(2, '0')}`, username: `bulk${i}`, password: 'x', uris: ['https://bulk.example'] });

test('log in: wrong password, then right', async () => {
  const p = await popupTab();
  await form(p, { Server: `${VAULT}/`, Email: ben.email, 'Master password': 'nope', Label: 'Home' });
  await button(p, 'Log in');
  await shows(p, 'Username or password is incorrect');
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Log in');
  await shows(p, 'Careful');
  const t = await text(p);
  assert.ok(!/trashed/i.test(t), 'trash stays hidden');
  assert.match(t, /8 logins/); // and neither the secure note nor the trash is counted
  const { accounts } = await storage(p, 'local');
  assert.equal(accounts[0].persistKey, undefined);
  assert.ok(!JSON.stringify(await storage(p, 'local')).includes('pw-ben'), 'nothing decrypted on disk');
  await p.close();
});

test('add a second vault with two-step login', async () => {
  const p = await popupTab();
  await button(p, 'Vaults');
  await button(p, 'Add vault');
  await form(p, { Server: VAULT, Email: work.email, 'Master password': 'master two', Label: 'Work' });
  await button(p, 'Log in');
  await shows(p, 'Authenticator code');
  await form(p, { 'Authenticator code': '000000' });
  await button(p, 'Log in');
  await until('the refusal', () => p.eval(() => [...document.querySelectorAll('button')].some((x) => x.textContent === 'Log in' && !x.disabled)));
  await form(p, { 'Authenticator code': ' 123456 ' });
  await button(p, 'Log in');
  await shows(p, '70 logins, first 50 shown');
  await p.eval(() => { const q = document.getElementById('search'); q.value = 'onerror'; q.dispatchEvent(new Event('input')); });
  await shows(p, '<img src=x onerror=alert(1)>');
  assert.equal(await has(p, 'img'), false, 'names are text, never HTML');
  await p.close();
});

test('page menu fills on a real click', async () => {
  const p = await visit(url('site'));
  await menuOf(p, '#user');
  assert.equal(await p.eval(() => document.querySelector('bwlite-menu').shadowRoot), null, 'closed to the page');
  await clickInMenu(p);
  await until('the fill', async () => (await value(p, '#pw')) === 'pw-ben');
  assert.equal(await value(p, '#user'), 'ben');
  assert.equal(await value(p, '[name=search]'), '');
  assert.equal(await has(p, 'bwlite-menu'), false);
  await p.close();
});

test('page menu: Escape and scrolling close it, a scripted click does nothing, other sites and new passwords get none', async () => {
  const p = await visit(url('site'));
  await menuOf(p, '#pw');
  await p.press('Escape');
  await until('it to close', async () => !await has(p, 'bwlite-menu'));
  await menuOf(p, '#user');
  await p.eval(() => { const m = document.querySelector('bwlite-menu'), r = m.getBoundingClientRect(); m.click(); document.elementFromPoint(r.left + 30, r.top + 20).click(); dispatchEvent(new Event('scroll')); });
  await sleep(100);
  assert.equal(await value(p, '#pw'), '');
  assert.equal(await has(p, 'bwlite-menu'), false);
  await p.close();
  for (const u of [url('other'), url('reprompt'), url('site', '/change')]) {
    const q = await visit(u);
    await q.click('#pw');
    await sleep(150);
    assert.equal(await has(q, 'bwlite-menu'), false, u);
    await q.close();
  }
});

test('page menu hidden by the page never fills', async () => {
  const p = await visit(url('site', '/decoy'));
  await menuOf(p, '#user');
  await clickInMenu(p);
  await sleep(200);
  assert.equal(await value(p, '#pw'), '');
  await p.close();
});

test('honeypot fields are skipped', async () => {
  const p = await visit(url('site', '/honeypot'));
  await menuOf(p, '#user');
  await clickInMenu(p);
  await until('the fill', async () => (await value(p, '#pw')) === 'pw-ben');
  assert.deepEqual([await value(p, '#user'), await value(p, '#trap'), await value(p, '#trap2')], ['ben', '', '']);
  await p.close();
});

test('toolbar popup: Enter fills, the badge counts, the last used login leads', async () => {
  const p = await visit(url('multi'));
  const w = await b.worker();
  await until('the badge', () => w.eval(async (u) => (await chrome.action.getBadgeText({ tabId: (await chrome.tabs.query({ url: '*://multi.example/*' }))[0].id })) === '2'));
  let popup = await toolbarPopup(p);
  await shows(popup, '2 logins for multi.example');
  await button(popup, 'Fill', 1); // the second vault's
  await until('the fill', async () => (await value(p, '#pw')) === 'pw-m2');
  await gone(popup);
  popup = await toolbarPopup(p);
  await popup.eval(() => document.getElementById('search').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })));
  await gone(popup);
  assert.equal(await value(p, '#user'), 'm2', 'last used first');
  await p.close();
}, 'Chrome');

test('toolbar popup fills an http page and its TOTP code', async () => {
  const p = await visit(plainUrl('plain'));
  assert.equal(await p.eval(() => !navigator.clipboard), true, 'no clipboard on http pages');
  const popup = await toolbarPopup(p);
  await shows(popup, 'plain-user');
  await noteCopies(popup);
  await button(popup, 'Fill');
  await until('the fill', async () => (await value(p, '#pw')) === 'pw-plain');
  await gone(popup);
  await p.close();
}, 'Chrome');

test('toolbar popup says when there is nothing to fill', async () => {
  const p = await visit(url('site', '/plain'));
  const popup = await toolbarPopup(p);
  await button(popup, 'Fill');
  await shows(popup, 'No login form for this login on the page');
  await popup.close();
  await p.close();
}, 'Chrome');

test('frames: only the frame of the login\'s site is filled', async () => {
  const p = await visit(url('site', `/frames?other=${encodeURIComponent(url('other'))}`));
  const popup = await toolbarPopup(p);
  await button(popup, 'Fill');
  await gone(popup);
  assert.equal(await p.eval(() => document.getElementById('a').contentDocument.getElementById('pw').value), 'pw-ben');
  const other = await (await b.worker()).eval(async () => {
    const [tab] = await chrome.tabs.query({ url: '*://site.example/frames*' });
    return (await chrome.scripting.executeScript({ target: { tabId: tab.id, allFrames: true }, func: () => [location.host, document.getElementById('pw')?.value] })).map((r) => r.result).find(([h]) => h.startsWith('other'))[1];
  });
  assert.equal(other, '');
  await p.close();
}, 'Chrome');

test('shortcut fills the top login, but never a re-prompt one, and survives a stopped worker', async () => {
  await b.stopWorker();
  const shortcut = async (host, path) => {
    const p = await visit(url(host, path));
    await p.click('#user'); // wakes the worker
    await until('the worker', async () => (await b.worker()).eval(() => typeof chrome === 'object' && !!chrome.commands?.onCommand));
    await (await b.worker()).eval(async (h) => { chrome.commands.onCommand.dispatch('autofill', (await chrome.tabs.query({ url: `*://${h}.example/*` }))[0]); }, host);
    return p;
  };
  let p = await shortcut('site');
  await until('the fill', async () => (await value(p, '#pw')) === 'pw-ben');
  await p.close();
  // one that only holds a passkey was used last: the next one may be someone else's
  const s = await popupTab();
  const [k, v, used] = await s.eval(async () => {
    const all = await chrome.storage.session.get(null), { used } = await chrome.storage.local.get('used');
    const [k, v] = Object.entries(all).find(([k, v]) => k.endsWith(':list') && JSON.parse(v).some((i) => i.password === 'pw-ben'));
    const list = JSON.parse(v), from = list.find((i) => i.password === 'pw-ben');
    await chrome.storage.session.set({ [k]: JSON.stringify([...list, { ...from, id: 'only-a-passkey', password: '', passkeys: [{}] }]) });
    await chrome.storage.local.set({ used: { ...used, [`${k.slice(0, -5)}:only-a-passkey`]: Date.now() + 1e6 } });
    return [k, v, used];
  });
  p = await shortcut('site');
  await sleep(500);
  assert.equal(await value(p, '#pw'), ''); // not the next login's
  await p.close();
  // the only one there is, but the browser filled another login: not its username beside that password
  await s.eval(async (k) => {
    const list = JSON.parse((await chrome.storage.session.get(k))[k]);
    await chrome.storage.session.set({ [k]: JSON.stringify(list.map((i) => (i.id === 'only-a-passkey' ? { ...i, username: 'pk', uris: ['https://new.example'], m: undefined } : i))) });
  }, k);
  p = await visit(url('new'));
  await p.eval(() => { document.getElementById('user').value = 'bob'; document.getElementById('pw').value = 'pw-browser'; });
  await (await b.worker()).eval(async () => { chrome.commands.onCommand.dispatch('autofill', (await chrome.tabs.query({ url: '*://new.example/*' }))[0]); });
  await sleep(500);
  assert.deepEqual([await value(p, '#user'), await value(p, '#pw')], ['bob', 'pw-browser']);
  await p.close();
  await s.eval(async ([k, v, used]) => { await chrome.storage.session.set({ [k]: v }); await (used ? chrome.storage.local.set({ used }) : chrome.storage.local.remove('used')); }, [k, v, used]);
  await s.close();
  p = await shortcut('reprompt');
  await sleep(300);
  assert.equal(await value(p, '#pw'), '');
  for (const t of await b.pages()) if (t.url.includes('popup.html')) await (await b.attach(t)).close();
  await p.close();
}, 'Chrome');

test('save a new login', async () => {
  const p = await visit(url('new'));
  await submitLogin(p, 'newbie', 'pw-new');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for newbie?');
  await w.eval((email) => { const s = document.querySelector('select'); s.value = [...s.options].find((o) => o.textContent === 'Home').value; }, ben.email);
  await button(w, 'Save');
  await gone(w);
  const saved = (await decrypted(ben)).find((i) => i.username === 'newbie');
  assert.deepEqual([saved.name, saved.password, saved.uris], ['new.example', 'pw-new', [new URL(url('new')).origin]]);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
  const q = await visit(url('new'));
  await menuOf(q, '#user'); // and it is there to fill at once
  await q.close();
});

test('one login offered in two tabs is saved once', async () => {
  const tabs = [];
  for (let n = 0; n < 2; n++) {
    const p = await visit(url('new'));
    await submitLogin(p, 'twotabs', 'pw-two');
    await waitAt(p, '/welcome');
    await bar(p);
    tabs.push([p, await reviewSave(p)]);
  }
  let release;
  const held = new Promise((r) => (release = r)), before = server.log.length;
  server.delay = (path) => path === '/api/ciphers' && held;
  for (const [, w] of tabs) await button(w, 'Save'); // the second while the first is on its way
  await until('the first save', () => server.log.slice(before).includes('POST /api/ciphers'));
  await sleep(200);
  server.delay = null;
  release();
  for (const [p, w] of tabs) await gone(w), await p.close();
  const made = (await Promise.all([work, ben].map(async (u) => (await decrypted(u)).filter((i) => i.username === 'twotabs').map((i) => [u, i.id])))).flat();
  assert.equal(made.length, 1);
});

test('an offer sees a login saved where its window could not', async () => {
  const twins = async (name) => {
    const tabs = [];
    for (let n = 0; n < 2; n++) {
      const p = await visit(url('new'));
      await submitLogin(p, name, 'pw-two');
      await waitAt(p, '/welcome');
      await bar(p);
      tabs.push(p);
    }
    return tabs;
  };
  const made = async (name) => (await Promise.all([work, ben].map(decrypted))).flat().filter((i) => i.username === name).length;
  { // the first window saves, but cannot store the list
    const [p, q] = await twins('unstored'), w = await reviewSave(p);
    const x = await reviewSave(q);
    await w.eval(() => { const set = chrome.storage.local.set; chrome.storage.local.set = (v) => (Object.keys(v).some((k) => k.includes(':c:')) && window.sent ? Promise.reject(new Error('disk full')) : set.call(chrome.storage.local, v));
      const f = window.fetch; window.fetch = (u, o) => { if (o?.method === 'POST' && /ciphers$/.test(u)) window.sent = true; return f(u, o); }; });
    await button(w, 'Save');
    await shows(w, 'Saved, but this list could not be updated');
    await button(x, 'Save');
    await gone(x);
    assert.equal(await made('unstored'), 1);
    await w.close(); await p.close(); await q.close();
  }
  { // a vault that was locked when the window opened has it by now
    const [p, q] = await twins('unlocked'), any = await popupTab();
    const { accounts } = await storage(any, 'local'), id = accounts.find((a) => a.email === work.email).id, all = await storage(any, 'session');
    const part = { [`${id}:key`]: all[`${id}:key`], [`${id}:list`]: all[`${id}:list`] };
    await any.eval((keys) => chrome.storage.session.remove(keys), Object.keys(part));
    // and a third vault, to change to after the question
    const third = await addUser('third@site.example', 'x', { kdf: 0, kdfIterations: 5000 }), tokens = { access: jwt(third.email), refresh: jwt(third.email), expires: Date.now() + 36e5 };
    await any.eval(async (a, key) => {
      await chrome.storage.local.set({ accounts: [...(await chrome.storage.local.get('accounts')).accounts, a] });
      await chrome.storage.session.set({ [`${a.id}:key`]: key, [`${a.id}:list`]: '[]' });
    }, { id: 'third', server: VAULT, email: third.email, label: 'Third', kdf: third.kdf, protectedKey: third.protectedKey, tokens, lastSync: Date.now() }, bw.b64(third.key));
    try {
      const x = await reviewSave(q);
      await any.eval((v) => chrome.storage.session.set(v), part);
      await addCipher(work, { name: 'By another window', username: 'unlocked', password: 'pw-two', uris: [new URL(url('new')).origin] });
      await reload(any);
      await button(any, 'sync');
      await until('it in the list', async () => (await cached(any)).some((i) => i.username === 'unlocked'));
      // it says so, whatever that vault's server does, and adds it only when asked again
      const choose = (to) => x.eval((v) => (document.querySelector('select').value = v), to), target = accounts.find((a) => a.id !== id).id;
      await choose(target);
      let syncs = 0;
      server.delay = (path) => path === '/api/sync' && syncs++ > 0 && new Promise(() => {}); // only the vault it goes to is asked
      await button(x, 'Save');
      await shows(x, 'Already saved in');
      assert.equal(await made('unlocked'), 1);
      assert.equal(syncs, 1, target);
      server.delay = null;
      await choose('third'); // the answer was about another vault
      await button(x, 'Save');
      await shows(x, 'to add it to Third too');
      assert.equal(third.ciphers.size, 0);
      await button(x, 'Save');
      await gone(x);
      assert.deepEqual([await made('unlocked'), third.ciphers.size], [1, 1]);
    } finally {
      server.delay = null;
      await any.eval(async () => {
        const { local, session } = chrome.storage, mine = async (area) => Object.keys(await area.get(null)).filter((k) => k.startsWith('third:'));
        await local.set({ accounts: (await local.get('accounts')).accounts.filter((a) => a.id !== 'third') });
        await session.remove(await mine(session)), await local.remove(await mine(local));
      });
    }
    await reload(any);
    for (const u of [work, ben]) for (const i of await decrypted(u)) if (['unlocked', 'unstored'].includes(i.username)) u.ciphers.delete(i.id);
    await button(any, 'sync');
    await until('them gone', async () => !(await cached(any)).some((i) => ['unlocked', 'unstored'].includes(i.username)));
    await any.close(); await p.close(); await q.close();
  }
});

test('an offer whose save is on its way stays until the answer, and a vault that does not load does not keep it empty', async () => {
  const any = await popupTab();
  const offer = async (name) => {
    const p = await visit(url('new'));
    await submitLogin(p, name, 'pw-slow');
    await waitAt(p, '/welcome');
    await bar(p);
    return p;
  };
  const p = await offer('slowly');
  await any.eval(async (ms) => { // about to run out
    const all = await chrome.storage.session.get(null);
    for (const k in all) if (k.startsWith('save:')) await chrome.storage.session.set({ [k]: { ...all[k], expires: Date.now() + ms } });
  }, 4000);
  const w = await reviewSave(p);
  let release;
  const held = new Promise((r) => (release = r)), before = server.log.length;
  try {
    server.delay = (path) => path === '/api/ciphers' && held;
    server.fail = (path) => path === '/api/ciphers' && { status: 502, body: {} };
    await button(w, 'Save');
    await until('the save', () => server.log.slice(before).includes('POST /api/ciphers'));
    await any.eval(async () => chrome.storage.session.remove(Object.keys(await chrome.storage.session.get(null)).filter((k) => k.startsWith('save:')))); // the site's next page made it moot
    await sleep(4200);
    release();
    await shows(w, 'may have been saved');
    Object.assign(server, { delay: null, fail: null });
    await button(w, 'Save'); // withdrawn meanwhile, so not again
    await gone(w);
    assert.equal(server.log.slice(before).filter((l) => l === 'POST /api/ciphers').length, 1);
  } finally { release(); Object.assign(server, { delay: null, fail: null }); }
  await p.close();
  // withdrawn before it went out: the checks were still running
  const r = await offer('withdrawn'), v = await reviewSave(r);
  let go;
  const checking = new Promise((x) => (go = x)), from = server.log.length;
  try {
    server.delay = (path) => path === '/api/accounts/profile' && checking;
    await button(v, 'Save');
    await until('the check', () => server.log.slice(from).includes('GET /api/accounts/profile'));
    await any.eval(async () => chrome.storage.session.remove(Object.keys(await chrome.storage.session.get(null)).filter((k) => k.startsWith('save:'))));
    await gone(v);
  } finally { go(); server.delay = null; }
  await sleep(300);
  assert.ok(!server.log.slice(from).includes('POST /api/ciphers'));
  await r.close();

  const q = await offer('unloaded');
  const { accounts } = await storage(any, 'local'), id = accounts.find((a) => a.email === work.email).id;
  await any.eval(async (i) => { await chrome.storage.session.remove(`${i}:list`); await chrome.storage.local.remove(`${i}:index5`); }, id);
  try {
    server.delay = (path) => path === '/api/sync' && new Promise(() => {});
    const x = await reviewSave(q);
    await shows(x, 'Save the login for unloaded?');
    await button(x, 'Not now');
    await gone(x);
  } finally { server.delay = null; }
  await reload(any);
  await button(any, 'sync');
  await until('both lists', async () => Object.keys(await storage(any, 'session')).filter((k) => k.endsWith(':list')).length === 2);
  await any.close(); await q.close();
});

test('the same login again is not offered; a changed password is an update', async () => {
  const p = await visit(url('new'));
  await submitLogin(p, 'newbie', 'pw-new');
  await waitAt(p, '/welcome');
  await sleep(400);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
  const q = await visit(url('new'));
  await submitLogin(q, 'NEWBIE', 'pw-newer');
  await waitAt(q, '/welcome');
  await bar(q);
  const w = await reviewSave(q);
  await shows(w, 'Update the password for newbie?');
  await button(w, 'Update');
  await gone(w);
  const all = (await decrypted(ben)).filter((i) => i.username === 'newbie');
  assert.deepEqual(all.map((i) => i.password), ['pw-newer']);
  assert.equal(all[0].raw.passwordHistory.length, 1);
  await q.close();
});

test('an update never lands on a login that became another one', async () => {
  const p = await visit(url('new'));
  await submitLogin(p, 'newbie', 'pw-third');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Update the password for newbie?');
  const q = await popupTab();
  const rename = async (from, to) => {
    await until('the list', () => has(q, '#search'));
    await q.eval((n) => { const x = document.getElementById('search'); x.value = n; x.dispatchEvent(new Event('input')); }, from);
    await button(q, 'edit');
    await shows(q, 'Edit login');
    await form(q, { Username: to });
    await button(q, 'Save');
    await until('the list', () => has(q, '#search'));
  };
  await rename('newbie', 'bobby');
  await button(w, 'Update');
  await shows(w, 'changed meanwhile');
  assert.equal((await decrypted(ben)).find((i) => i.username === 'bobby').password, 'pw-newer');
  await button(w, 'Not now');
  await gone(w);
  await rename('bobby', 'newbie');
  await q.close();
  await p.close();
});

test('an update names its login, asks when there are several, and never replaces a newer password', async () => {
  const ids = [];
  for (const name of ['Wiki', 'Tracker']) ids.push(await addCipher(ben, { name: 'Company', username: 'same@site', password: `pw-${name}`, uris: [`https://${name.toLowerCase()}.twin.example`] }));
  const s = await popupTab();
  await button(s, 'sync');
  await until('the sync', async () => Object.values(await storage(s, 'session')).some((v) => typeof v === 'string' && v.includes('tracker.twin')));
  const passwords = async () => { const all = await decrypted(ben); return ids.map((id) => all.find((i) => i.id === id).password); };
  const change = async (pw, n) => {
    const p = await visit(url('twin'));
    await submitLogin(p, 'same@site', pw);
    await waitAt(p, '/welcome');
    await bar(p);
    const w = await reviewSave(p);
    await shows(w, 'Update the password for same@site?');
    await w.eval((i) => { const x = document.querySelector('select'); x.value = [...x.options].find((o) => o.textContent.startsWith(`Company · ${i.toLowerCase()}.`)).value; }, n);
    return [p, w];
  };
  let [p, w] = await change('pw-changed', 'Tracker');
  await button(w, 'Update');
  await gone(w);
  assert.deepEqual(await passwords(), ['pw-Wiki', 'pw-changed']);
  await p.close();
  [p, w] = await change('pw-older', 'Wiki');
  const c = ben.ciphers.get(ids[0]);
  c.login.password = await bw.encrypt('pw-newest', ben.key);
  c.revisionDate = revision();
  await button(s, 'sync');
  await until('the newer password', async () => Object.values(await storage(s, 'session')).some((v) => typeof v === 'string' && v.includes('pw-newest')));
  await button(w, 'Update');
  await shows(w, 'changed meanwhile');
  assert.deepEqual(await passwords(), ['pw-newest', 'pw-changed']);
  await button(w, 'Not now');
  await gone(w);
  await p.close(); await s.close();
});

part = 'pages';
test('a PIN finished after pressing Show is saved whole', async () => {
  const p = await visit(url('step', '/show'));
  await p.click('#user'); await p.type('pinned');
  await p.click('#pw'); await p.type('12');
  await p.click('#show');
  await p.click('#pw'); await p.press('Escape');
  await p.eval(() => pw.setSelectionRange(99, 99));
  await p.type('3456');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  assert.equal(Object.values(await storage(w, 'session')).find((v) => v?.kind === 'add').password, '123456');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a two-step login is offered with its username', async () => {
  const p = await visit(url('step', '/step1'));
  await submitLogin(p, 'two@step', null);
  await waitAt(p, '/step2');
  const s = await popupTab();
  await until('the username to be kept', async () => Object.values(await storage(s, 'session')).some((v) => v?.username === 'two@step'));
  await s.close();
  await p.front();
  if (b.stopWorker) await b.stopWorker();
  await submitLogin(p, null, 'pw-step');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for two@step?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a login submitted with its password shown is still offered', async () => {
  const p = await visit(url('show', '/show'));
  await p.click('#user'); await p.type('shower');
  await p.click('#pw'); await p.type('pw-sh');
  await p.click('#show');
  await p.click('#pw'); await p.press('Escape');
  await p.eval(() => pw.setSelectionRange(99, 99));
  await p.type('own');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for shower?');
  assert.equal(Object.values(await storage(w, 'session')).find((v) => v?.kind === 'add').password, 'pw-shown');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a single-page login is offered, and Never is remembered', async () => {
  const p = await visit(url('spa', '/spa'));
  await submitLogin(p, 'spa', 'pw-spa');
  await bar(p);
  const w = await reviewSave(p);
  await button(w, 'Never');
  await gone(w);
  await p.close();
  const q = await visit(url('spa', '/spa'));
  await submitLogin(q, 'spa', 'pw-spa');
  await sleep(400);
  assert.equal(await has(q, 'bwlite-save'), false);
  await q.close();
});

test('a password field reused for a code is not a password', async () => {
  const p = await visit(url('step', '/reuse'));
  await submitLogin(p, 'otp-user', 'pw-real');
  await p.click('#pw'); await p.type('123123');
  await p.click('#verify');
  await sleep(200);
  const s = await popupTab();
  const pending = Object.entries(await storage(s, 'session')).filter(([k]) => k.startsWith('pending:')).map(([, v]) => v);
  assert.ok(!JSON.stringify(pending).includes('123123'), JSON.stringify(pending));
  await s.close();
  await p.front();
  await p.eval(() => { history.pushState(0, '', '/home'); });
  await bar(p); // the code step did not lose the password step's offer
  const w = await reviewSave(p);
  await shows(w, 'Save the login for otp-user?');
  assert.equal(Object.values(await storage(w, 'session')).find((v) => v?.kind === 'add').password, 'pw-real');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

for (const [what, path] of [['turned into a number field', '/number'], ['that asks for a one-time code', '/masked'], ['named like a code', '/maskedname']]) test(`a password field ${what} is not a password`, async () => {
  const p = await visit(url('step', path));
  await submitLogin(p, 'num-user', 'pw-num');
  await p.click('#pw'); await p.type('456456');
  await p.click('#verify');
  await p.eval(() => { history.pushState(0, '', '/home'); });
  await bar(p);
  const w = await reviewSave(p);
  assert.equal(Object.values(await storage(w, 'session')).find((v) => v?.kind === 'add').password, 'pw-num');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

for (const [what, how] of [['typed', (p) => p.type('123456')], ['pasted', (p) => p.eval(() => { document.getElementById('pw').value = '123456'; })]]) {
  test(`digits ${what} into an emptied, unmasked password field: a PIN or a code, so nothing is offered`, async () => {
    const p = await visit(url('step', '/label'));
    await submitLogin(p, 'unclear', 'pw-first');
    await p.click('#pw');
    await how(p);
    await p.click('#verify');
    await p.eval(() => { history.pushState(0, '', '/home'); });
    await sleep(300);
    assert.equal(await has(p, 'bwlite-save'), false);
    await p.close();
  });
}

test('a second PIN with the password shown closes the first one\'s offer', async () => {
  const s = await popupTab(), p = await visit(url('step', '/shownretry'));
  await p.eval(() => { window.n = 1; }); // moves on at once, so the first is offered
  await p.click('#user'); await p.type('pin-user');
  await p.click('#pw'); await p.type('111111');
  await p.click('#show');
  await p.click('#go');
  await bar(p);
  const w = await reviewSave(p);
  await p.front();
  await p.click('#pw'); await p.type('222222');
  await p.press('Escape');
  await p.click('#go');
  await gone(w);
  await until('nothing to be left', async () => !JSON.stringify(await storage(s, 'session')).includes('111111'));
  await p.close(); await s.close();
});

test('leaving a half-filled change-password form offers nothing', async () => {
  const p = await visit(url('multi', '/change'));
  for (const [id, v] of [['#old', 'pw-m1'], ['#pw', 'pw-ha']]) { await p.click(id); await p.type(v); }
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
});

test('a password change that was filled in, shown and then cleared is not offered', async () => {
  const p = await visit(url('multi', '/change2'));
  for (const [id, v] of [['#old', 'pw-m1'], ['#pw', 'pw-draft']]) { await p.click(id); await p.type(v); }
  await p.press('Escape');
  await p.click('#show');
  await p.eval(() => { document.getElementById('pw').value = ''; });
  await p.click('#go');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
});

test('one click that is also a submit keeps the offer of a two-step login in a single-page app', async () => {
  const p = await visit(url('step', '/appstep'));
  await p.click('#user'); await p.type('eve@app');
  await p.press('Escape');
  await p.click('#go');
  await until('the password step', () => p.eval(() => !!document.getElementById('pw')));
  await p.click('#pw'); await p.type('pw-eve');
  await p.press('Escape');
  await p.click('#go');
  await bar(p);
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), true);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for eve@app?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a sign-up form: the email is the username, not the display name', async () => {
  const p = await visit(url('step', '/signup'));
  await p.click('#mail'); await p.type('eve@signup.example');
  await p.click('#nick'); await p.type('Eve Smith');
  await p.click('#pw'); await p.type('pw-signup');
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for eve@signup.example?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

for (const page of ['/fixed', '/disabled', '/hiddenname', '/namelast', '/hiddenplain']) test(`a change-password form for someone else updates nobody: ${page.slice(1)}`, async () => {
  const p = await visit(url('multi', page)); // names bob@fixed; the old password is m1's
  for (const [id, v] of [['#old', 'pw-m1'], ['#pw', 'pw-new']]) { await p.click(id); await p.type(v); }
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
});

test('a password filled for a fixed username that is someone else is not offered for them', async () => {
  const p = await visit(url('site', '/chosen'));
  const popup = await toolbarPopup(p);
  await button(popup, 'Fill');
  await gone(popup);
  assert.equal(await value(p, '#pw'), 'pw-ben');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
}, 'Chrome');

test('a filled password stays one when Show puts another field in its place', async () => {
  const p = await visit(url('multi', '/chosenshow'));
  const popup = await toolbarPopup(p); // two logins here, the page names m1
  const n = await popup.eval(() => [...document.querySelectorAll('.row')].findIndex((r) => r.textContent.includes('m2')));
  assert.ok(n >= 0);
  await button(popup, 'Fill', n);
  await gone(popup);
  await p.click('#show');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
}, 'Chrome');

test('an old password that was shown in another field does not widen the update', async () => {
  const p = await visit(url('multi', '/showold'));
  await p.click('#user'); await p.type('m1');
  await p.click('#old'); await p.type('not-saved');
  await p.press('Escape');
  await p.click('#show');
  await p.click('#pw'); await p.type('pw-new');
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
});

test('a look at the password with Show does not lose the offer of a two-step login', async () => {
  const p = await visit(url('step', '/step1'));
  await p.click('#user'); await p.type('look@step.example');
  await p.click('#go');
  await waitAt(p, '/step2');
  await p.eval(() => { location.href = '/step2show'; });
  await waitAt(p, '/step2show');
  await p.click('#pw'); await p.type('pw-look');
  await p.press('Escape');
  await p.click('#show');
  await sleep(1200);
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for look@step.example?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a shown current password without any name: no fill into the new one, and it is no username', async () => {
  const p = await visit(url('site', '/barenew'));
  await p.click('input'); await p.type('pw-ben');
  await p.press('Escape');
  await p.click('#show');
  const popup = await toolbarPopup(p);
  await button(popup, 'Fill');
  await sleep(500);
  assert.deepEqual([await value(p, 'input'), await value(p, '#pw'), await value(p, '#again')], ['pw-ben', '', '']);
  await popup.close();
  await p.front();
  for (const id of ['#pw', '#again']) { await p.click(id); await p.type('pw-new'); }
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Update the password for ben?'); // the login with that old password
  await button(w, 'Not now');
  await gone(w);
  await p.close();
}, 'Chrome');

for (const early of [true, false]) test(`a two-field password change where Show replaced the old one: ${early ? 'typed before' : 'typed after'}`, async () => {
  const p = await visit(url('multi', '/barenew1'));
  if (early) { await p.click('input'); await p.type('pw-m1'); await p.press('Escape'); }
  await p.click('#show');
  if (!early) { await p.click('input'); await p.type('pw-m1'); await p.press('Escape'); }
  await p.click('#pw'); await p.type('pw-new');
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  if (early) { // known for the old password: the update finds its login
    await bar(p);
    const w = await reviewSave(p);
    await shows(w, 'Update the password for m1?');
    await button(w, 'Not now');
    await gone(w);
  } else {
    await sleep(300);
    assert.equal(await has(p, 'bwlite-save'), false);
  }
  await p.close();
});

for (const page of ['/register', '/register2']) test(`a registration with a contact email saves the chosen username: ${page.slice(1)}`, async () => {
  const p = await visit(url('step', page));
  for (const [id, v] of [['#mail', 'eve@contact.example'], ['#nick', 'evening'], ['#pw', 'pw-reg'], ['#again', 'pw-reg']]) { await p.click(id); await p.type(v); }
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for evening?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a masked email on the password step does not replace the one typed before', async () => {
  const p = await visit(url('step', '/step1'));
  await p.click('#user'); await p.type('long@step.example');
  await p.click('#go');
  await waitAt(p, '/step2');
  await p.eval(() => { location.href = '/starred'; });
  await waitAt(p, '/starred');
  await p.click('#pw'); await p.type('pw-star');
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for long@step.example?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('what a login fills, form by form', async () => {
  const id = await addCipher(ben, { name: 'Fill', username: 'filler', password: 'pw-letters', uris: ['https://fill.example'] });
  const s = await popupTab(), p = await visit(url('fill', '/plain')), wrong = [];
  const sync = async (pw) => { await button(s, 'sync'); await until('the sync', async () => JSON.stringify(await storage(s, 'session')).includes(pw)); };
  let now = 'pw-letters';
  await sync(now);
  await p.front();
  for (const [n, [name, , steps, on, expected, pw = 'pw-letters']] of FILL.entries()) {
    if (pw !== now) {
      const c = ben.ciphers.get(id);
      c.login.password = await bw.encrypt(pw, ben.key);
      c.revisionDate = revision();
      await sync(now = pw);
      await p.front();
    }
    for (const kind of APPS.includes(name) ? ['fill', 'fillapp'] : ['fill']) {
      await p.eval((to) => { location.href = to; }, `/${kind}${n}`);
      await waitAt(p, `/${kind}${n}`);
      for (const step of steps) {
        await p.click([step].flat()[0]);
        if (Array.isArray(step)) await p.type(step[1]);
        await p.press('Escape');
      }
      await p.eval(() => document.activeElement.blur());
      await p.click(on);
      const want = JSON.stringify(Object.fromEntries(Object.entries(expected).map(([k, v]) => [k, { U: 'filler', P: pw }[v] ?? v])));
      const got = () => p.eval((ids) => JSON.stringify(Object.fromEntries(ids.map((x) => [x, document.getElementById(x).value]))), Object.keys(expected));
      const fills = /"(filler|pw-letters|2468)"/.test(want);
      const opened = await p.eval(async (ms) => { // where nothing is filled there may be no menu
        const end = Date.now() + ms;
        while (!document.querySelector('bwlite-menu') && Date.now() < end) await new Promise((r) => { setTimeout(r, 10); });
        return !!document.querySelector('bwlite-menu');
      }, fills ? 1500 : 100);
      if (opened) await clickInMenu(p);
      for (let k = 0; k < (fills ? 60 : 1) && await got() !== want; k++) await sleep(25);
      if (!fills) await sleep(75);
      if (await got() !== want) wrong.push(`${name} (${kind}): ${await got()} instead of ${want}`);
    }
  }
  ben.ciphers.delete(id);
  await button(s, 'sync');
  await until('the login to be gone', async () => !JSON.stringify(await storage(s, 'session')).includes('filler'));
  await p.close(); await s.close();
  assert.deepEqual(wrong, []);
});
part = 'offers';

test('a page that submits as soon as it is filled gets no offer', async () => {
  const p = await visit(url('multi', '/autosubmit'));
  const popup = await toolbarPopup(p);
  await button(popup, 'Fill', await popup.eval(() => [...document.querySelectorAll('.row')].findIndex((r) => r.textContent.includes('m2'))));
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
}, 'Chrome');

test('a password that was shown and then cleared is not offered', async () => {
  const p = await visit(url('step', '/swap'));
  await p.click('#user'); await p.type('swap@step.example');
  await p.click('#pw'); await p.type('draft');
  await p.press('Escape');
  await p.click('#show');
  await p.eval(() => { document.getElementById('pw').value = ''; });
  await p.click('#go');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
});

test('a sign-up form with a mailed code: the email is the username', async () => {
  const p = await visit(url('step', '/signupcode'));
  for (const [id, v] of [['#mail', 'eve@code.example'], ['#code', 'AB12CD'], ['#pw', 'pw-code']]) { await p.click(id); await p.type(v); }
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for eve@code.example?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('an update names the login that is left when the first one is gone', async () => {
  const p = await visit(url('multi', '/login'));
  await submitLogin(p, 'm1', 'pw-other');
  await waitAt(p, '/welcome');
  await bar(p);
  const s = await popupTab();
  await s.eval(async () => { // as for two logins with one old password, the first in a vault that was removed
    const all = await chrome.storage.session.get(null), [k, o] = Object.entries(all).find(([x]) => x.startsWith('save:'));
    const [list, items] = Object.entries(all).filter(([x]) => x.endsWith(':list')).map(([x, v]) => [x, JSON.parse(v)]).find(([, v]) => v.some((i) => i.username === 'm2'));
    const m2 = items.find((i) => i.username === 'm2'), a = list.slice(0, -5);
    await chrome.storage.session.set({ [k]: { ...o, choices: [{ ...o.choices[0], a: 'removed' }, { a, id: m2.id, name: m2.name, username: 'm2', uris: m2.uris, rev: m2.rev }] } });
  });
  await p.front();
  const w = await reviewSave(p);
  await shows(w, 'Update the password for m2?');
  await button(w, 'Not now');
  await gone(w);
  await p.close(); await s.close();
});

for (const code of ['654321', 'AB12CD']) test(`a code sent by email is not a username: ${code}`, async () => {
  const p = await visit(url('step', '/mailotp'));
  await p.click('#user'); await p.type(code);
  await p.click('#go');
  await waitAt(p, '/newpw');
  for (const id of ['#pw', '#again']) { await p.click(id); await p.type('pw-new'); }
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  assert.ok(!(await text(w)).includes(code));
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

for (const page of ['/swap', '/swap2', '/swap3']) test(`a password corrected in the field that Show put in its place is offered as corrected: ${page.slice(1)}`, async () => {
  const p = await visit(url('step', page));
  await p.click(page === '/swap3' ? '#acct' : '#user'); await p.type('swap@step.example');
  await p.click('#pw'); await p.type('wrng');
  await p.press('Escape');
  await p.click('#show');
  await p.eval(() => { const i = document.getElementById('pw'); i.focus(); i.value = ''; });
  await p.type('wrong');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for swap@step.example?');
  assert.equal(Object.values(await storage(w, 'session')).find((v) => v?.kind === 'add').password, 'wrong');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a recovery code typed into the password field that was shown and emptied is not saved', async () => {
  const s = await popupTab(), p = await visit(url('step', '/label'));
  await submitLogin(p, 'rec-user', 'pw-real');
  await p.click('#pw'); await p.type('ABCD-EFGH');
  await p.press('Escape');
  await p.click('#verify');
  await sleep(200);
  assert.ok(!JSON.stringify(await storage(s, 'session')).includes('ABCD-EFGH'));
  await p.close(); await s.close();
});

for (const page of ['/label', '/labelpw']) test(`a password field filled from the vault and reused for a recovery code is no password any more: ${page}`, async () => {
  const s = await popupTab(), p = await visit(url('site', page));
  await menuOf(p, '#user');
  await clickInMenu(p);
  await until('the fill', async () => (await value(p, '#pw')) === 'pw-ben');
  await p.click('#go');
  await p.click('#pw');
  await sleep(150);
  assert.equal(await has(p, 'bwlite-menu'), false);
  await p.type('ABCD-EFGH');
  await p.click('#verify');
  await p.eval(() => { history.pushState(0, '', '/home'); });
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  assert.ok(!JSON.stringify(await storage(s, 'session')).includes('ABCD-EFGH'));
  await p.close(); await s.close();
});

for (const page of ['/step2help', '/step2dialog']) test(`help does not lose the offer of a two-step login: ${page}`, async () => {
  const p = await visit(url('step', '/step1'));
  await p.click('#user'); await p.type('helped@step.example');
  await p.click('#go');
  await waitAt(p, '/step2');
  await p.eval((to) => { location.href = to; }, page);
  await waitAt(p, page);
  await p.click('#pw'); await p.type('pw-helped');
  await p.press('Escape');
  await p.click('#show');
  await p.eval(() => { document.getElementById('help').addEventListener('click', (e) => e.preventDefault()); }); // the click counts, not the tab
  await p.click('#help');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for helped@step.example?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

for (const [page, mail] of [['/mfaemail', '#mail'], ['/verifyemail', '#verification-email']]) test(`an email on the password step replaces the one before it: ${page}`, async () => {
  const p = await visit(url('step', '/step1'));
  await p.click('#user'); await p.type('alice@step.example');
  await p.click('#go');
  await waitAt(p, '/step2');
  await p.eval((to) => { location.href = to; }, page);
  await waitAt(p, page);
  await p.click(mail); await p.type('bob@step.example');
  await p.click('#pw'); await p.type('pw-bob');
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for bob@step.example?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

for (const [page, offered] of [['/kennwort', true], ['/kennwortcode', false], ['/kennwortnew', false]]) test(`a second try in a shown field is offered only where it is marked as the current password: ${page}`, async () => {
  const s = await popupTab(), p = await visit(url('step', page));
  await p.click('#user'); await p.type('marked');
  await p.click('#secret'); await p.type('pw-bad');
  await p.press('Escape');
  await p.click('#show');
  await p.click('#go');
  await until('the empty field', async () => (await value(p, '#secret')) === '');
  await p.click('#secret'); await p.type('pw-second');
  await p.press('Escape');
  await p.click('#go');
  if (offered) {
    await bar(p);
    await until('the second one', async () => JSON.stringify(await storage(s, 'session')).includes('pw-second'));
  } else {
    await sleep(300);
    assert.ok(!JSON.stringify(await storage(s, 'session')).includes('pw-second'));
  }
  await p.close(); await s.close();
});

test('a password corrected with Show after the page emptied the field is offered', async () => {
  const p = await visit(url('step', '/maskedretry'));
  await p.click('#user'); await p.type('second-try');
  await p.click('#pw'); await p.type('pw-bad');
  await p.press('Escape');
  await p.click('#go');
  await until('the empty field', async () => (await value(p, '#pw')) === '');
  await p.click('#show');
  await p.click('#pw'); await p.type('pw-good');
  await p.press('Escape');
  await p.click('#go');
  await bar(p);
  const w = await reviewSave(p);
  assert.equal(Object.values(await storage(w, 'session')).find((v) => v?.kind === 'add').password, 'pw-good');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

for (const page of ['/workspaces', '/workspacesapp']) test(`a workspace picked by a link after signing in keeps the offer: ${page}`, async () => {
  const p = await visit(url('step', page));
  await p.click('#user'); await p.type('worker');
  await p.click('#pw'); await p.type('pw-worker');
  await p.press('Escape');
  await p.click('#go');
  await p.click('#space');
  await waitAt(p, '/plain');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for worker?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a shown password field that is renamed for the next step is no password any more', async () => {
  const s = await popupTab(), p = await visit(url('step', '/shownrename'));
  await p.click('#user'); await p.type('renamed');
  await p.click('#secret'); await p.type('pw-real');
  await p.press('Escape');
  await p.click('#show');
  await p.click('#go');
  await p.click('#secret'); await p.type('ABCD-EFGH');
  await p.click('#verify');
  await sleep(200);
  assert.ok(!JSON.stringify(await storage(s, 'session')).includes('ABCD-EFGH'));
  await p.close(); await s.close();
});

test('a new password that the form refused is not offered', async () => {
  const s = await popupTab(), p = await visit(url('multi', '/saveout'));
  await p.click('#old'); await p.type('pw-m1');
  await p.click('#pw'); await p.type('short');
  await p.press('Escape');
  await p.click('#go');
  await p.click('#pw'); await p.type('-but-longer');
  await p.click('#out');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  assert.ok(!JSON.stringify(await storage(s, 'session')).includes('"short"'));
  await p.close(); await s.close();
});

test('Cancel on a filled-in password change offers nothing, Save does', async () => {
  const s = await popupTab();
  for (const [how, to, offered] of [['#cancel', '/plain', false], ['#go', '/welcome', true]]) {
    const p = await visit(url('multi', '/changecancel'));
    for (const [id, v] of [['#old', 'pw-m1'], ['#pw', 'pw-given-up'], ['#again', 'pw-given-up']]) { await p.click(id); await p.type(v); }
    await p.press('Escape');
    await p.click(how);
    await waitAt(p, to);
    if (offered) await bar(p);
    else await sleep(300);
    assert.equal(await has(p, 'bwlite-save'), offered);
    assert.equal(JSON.stringify(await storage(s, 'session')).includes('pw-given-up'), offered);
    if (offered) { const w = await reviewSave(p); await button(w, 'Not now'); await gone(w); }
    await p.close();
  }
  await s.close();
});

for (const page of ['/forgot', '/forgotswap']) for (const clicks of [1, 2]) test(`a password that was only ${clicks > 1 ? 'shown and hidden again' : 'shown'} was not sent: ${page}`, async () => {
  const s = await popupTab();
  for (const sends of [false, true]) {
    const p = await visit(url('step', page));
    await p.click('#user'); await p.type('forgetful');
    await p.click('#pw'); await p.type('pw-half');
    await p.press('Escape');
    for (let k = 0; k < clicks; k++) await p.click('#show');
    await p.click(sends ? '#go' : '#forgot');
    await waitAt(p, sends ? '/welcome' : '/plain');
    if (sends) await bar(p);
    else await sleep(300);
    assert.equal(await has(p, 'bwlite-save'), sends);
    assert.equal(JSON.stringify(await storage(s, 'session')).includes('pw-half'), sends);
    await p.close();
  }
  await s.close();
});

for (const page of ['/redraw', '/hides']) test(`a sign-in button that redraws or hides the password field is a submission: ${page}`, async () => {
  const p = await visit(url('step', page));
  await submitLogin(p, 'redrawn', 'pw-redrawn');
  await waitAt(p, '/welcome');
  await bar(p);
  await p.close();
});

test('a login outside a form beside a newsletter form', async () => {
  const p = await visit(url('step', '/newsletter'));
  await p.click('#news'); await p.type('news@step.example');
  await p.click('#phone'); await p.type('4930123');
  await p.click('#pw'); await p.type('pw-phone');
  await p.press('Escape');
  await p.click('#go');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for 4930123?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('an account number hidden on the password step is not the username', async () => {
  const p = await visit(url('step', '/step1'));
  await p.click('#user'); await p.type('hid@step.example');
  await p.click('#go');
  await waitAt(p, '/step2');
  await p.eval(() => { location.href = '/step2id'; });
  await waitAt(p, '/step2id');
  await submitLogin(p, null, 'pw-hid');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for hid@step.example?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a recovery code typed into the reused password field is not saved', async () => {
  const s = await popupTab(), p = await visit(url('step', '/recovery'));
  await submitLogin(p, 'rec-user', 'pw-real');
  await p.click('#pw'); await p.type('ABCD-EFGH');
  await p.click('#verify');
  await sleep(200);
  assert.ok(!JSON.stringify(await storage(s, 'session')).includes('ABCD-EFGH'));
  await p.close(); await s.close();
});

for (const [typed, fixed] of [['half', 'half-whole']]) test(`a password finished in the field that Show put in its place is saved whole: ${fixed}`, async () => {
  const p = await visit(url('step', '/swap'));
  await p.click('#user'); await p.type('swap@step.example');
  await p.click('#pw'); await p.type(typed);
  await p.press('Escape');
  await p.click('#show');
  await p.eval(() => { const i = document.getElementById('pw'); i.focus(); i.value = ''; });
  await p.type(fixed);
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Save the login for swap@step.example?');
  assert.equal(Object.values(await storage(w, 'session')).find((v) => v?.kind === 'add').password, fixed);
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('leaving a half-filled password reset offers nothing', async () => {
  const p = await visit(url('multi', '/reset'));
  await p.click('#user'); await p.type('m1');
  await p.click('#pw'); await p.type('pw-ha');
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
});

test('a popup opened during a sync shows the synced list', async () => {
  const q = await popupTab();
  // hold the state lock, as a sync in another window does, until the new popup waits for it
  await q.eval(() => { navigator.locks.request('bwlite:state', () => new Promise((r) => { window.release = r; })); });
  await until('the lock', () => q.eval(() => !!window.release));
  const p = await b.open(`${b.base}popup.html`);
  await until('the popup to wait', () => q.eval(async () => (await navigator.locks.query()).pending.length > 0));
  const old = await q.eval(async () => {
    const all = await chrome.storage.session.get(null), k = Object.keys(all).find((x) => x.endsWith(':list') && JSON.parse(all[x]).length);
    const list = JSON.parse(all[k]);
    list[0].name = 'Synced just now';
    await chrome.storage.session.set({ [k]: JSON.stringify(list) });
    window.release();
    return [k, all[k]];
  });
  await until('the list', () => p.eval(() => !!document.getElementById('search')));
  await p.eval(() => { const x = document.getElementById('search'); x.value = 'synced just'; x.dispatchEvent(new Event('input')); });
  await shows(p, 'Synced just now');
  await q.eval(([k, v]) => chrome.storage.session.set({ [k]: v }), old);
  await p.close(); await q.close();
});

test('a re-prompt copies what a sync brought meanwhile', async () => {
  const id = await addCipher(ben, { name: 'Renewed', username: 'renewed', password: 'pw-stale', uris: [], reprompt: 1 });
  const p = await popupTab(), q = await popupTab();
  const synced = async (page, pw) => { await button(page, 'sync'); await until('the sync', async () => Object.values(await storage(page, 'session')).some((v) => typeof v === 'string' && v.includes(pw))); };
  await synced(p, 'pw-stale');
  await until('the list', () => p.eval(() => document.getElementById('sync')?.textContent === 'sync'));
  await p.eval(() => { const x = document.getElementById('search'); x.value = 'renewed'; x.dispatchEvent(new Event('input')); });
  await noteCopies(p);
  await button(p, 'pass');
  await shows(p, 'Master password for Renewed');
  const c = ben.ciphers.get(id);
  c.login.password = await bw.encrypt('pw-current', ben.key);
  c.revisionDate = revision();
  await synced(q, 'pw-current');
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Continue');
  await shows(p, 'Password copied');
  assert.deepEqual(await p.eval(() => window.copied), ['pw-current']);
  await p.close(); await q.close();
});

test('a change-password form updates the login its old password belongs to', async () => {
  const p = await visit(url('multi', '/change'));
  for (const [id, v] of [['#old', 'pw-m1'], ['#pw', 'pw-fresh'], ['#again', 'pw-fresh']]) { await p.click(id); await p.type(v); }
  await p.press('Escape');
  await p.click('#go');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  await shows(w, 'Update the password for m1?');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a retry that asks only for the password is not taken for another login', async () => {
  await addCipher(ben, { name: 'Sole', username: 'alice@sole', password: 'pw-sole', uris: ['https://sole.example'] });
  const s = await popupTab();
  await button(s, 'sync');
  await until('the sync', async () => Object.values(await storage(s, 'session')).some((v) => typeof v === 'string' && v.includes('alice@sole')));
  await s.close();
  const p = await visit(url('sole', '/step1'));
  await submitLogin(p, 'bob@sole', null);
  await waitAt(p, '/step2');
  await submitLogin(p, null, 'pw-wrong');
  await waitAt(p, '/welcome');
  await bar(p);
  await p.eval(() => { location.href = '/step2'; });
  await waitAt(p, '/step2');
  await submitLogin(p, null, 'pw-right');
  await waitAt(p, '/welcome');
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false); // no update of alice, the only one saved
  await p.close();
});

test('a code before a new password is not its username', async () => {
  const p = await visit(url('step', '/otpstep'));
  await submitLogin(p, '654321', null);
  await waitAt(p, '/step2');
  await submitLogin(p, null, 'pw-reset');
  await waitAt(p, '/welcome');
  await bar(p);
  const w = await reviewSave(p);
  assert.ok(!(await text(w)).includes('654321'));
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('filling a login without a password does not keep the one before; a passkey can go to a login for part of the site', async () => {
  await addCipher(ben, { name: 'Paths', username: 'path-user', password: 'x', uris: ['https://path.example:PORT/account/'.replace('PORT', secure)], match: 2 });
  await addCipher(ben, { name: 'Full', username: 'alice', password: 'pw-alice', uris: ['https://mixed.example'] });
  await addCipher(ben, { name: 'Half', username: 'zoe', uris: ['https://mixed.example'] });
  const s = await popupTab();
  await button(s, 'sync');
  await until('the sync', async () => Object.values(await storage(s, 'session')).some((v) => typeof v === 'string' && v.includes('"zoe"')));
  await s.close();
  const k = await visit(url('path', '/account/security'));
  const w = await nextWindow('#pk=', () => start(k, CREATE));
  await shows(w, 'path-user'); // a login for only this part of the site can take the passkey
  await button(w, 'Cancel');
  await answer(k);
  await gone(w);
  await k.close();
  const p = await visit(url('mixed'));
  await menuOf(p, '#user');
  await clickInMenu(p, 0);
  await until('the first', async () => (await value(p, '#pw')) === 'pw-alice');
  await p.eval(() => document.activeElement.blur());
  await menuOf(p, '#user');
  await until('the other', async () => { await clickInMenu(p, (await value(p, '#user')) === 'alice' ? 1 : 0); await sleep(100); return (await value(p, '#user')) === 'zoe'; });
  assert.equal(await value(p, '#pw'), '');
  await p.close();
});

test('a second try with the password still shown replaces the first', async () => {
  const p = await visit(url('step', '/shownretry'));
  await p.click('#user'); await p.type('retrier');
  await p.click('#pw'); await p.type('pw-bad');
  await p.click('#show');
  await p.click('#go');
  await p.click('#pw'); await p.type('pw-good');
  await p.press('Escape');
  await p.click('#go');
  await bar(p);
  const w = await reviewSave(p);
  assert.equal(Object.values(await storage(w, 'session')).find((v) => v?.kind === 'add').password, 'pw-good');
  await button(w, 'Not now');
  await gone(w);
  await p.close();
});

test('a password field with a code-like name is still a password', async () => {
  const p = await visit(url('step', '/mfapw'));
  await submitLogin(p, 'mfa-user', 'pw-mfa');
  await bar(p);
  await p.close();
});

test('a wrong password on offer is dropped once the right one is used, or the page is left', async () => {
  const s = await popupTab(), p = await visit(url('multi', '/retry'));
  const kept = async () => Object.keys(await storage(s, 'session')).filter((k) => /^(save|bar):/.test(k)).length;
  await submitLogin(p, 'm1', 'pw-wrong');
  await bar(p);
  await submitLogin(p, 'm1', 'pw-m1');
  await until('the bar to go', async () => !await has(p, 'bwlite-save'));
  await until('the wrong password to be forgotten', async () => !await kept());
  await submitLogin(p, 'm1', 'pw-wrong');
  await bar(p);
  const w = await reviewSave(p); // also when it is being reviewed, and another wrong one came after it
  await p.front();
  await submitLogin(p, 'm1', 'pw-wrong-too');
  await bar(p);
  await submitLogin(p, 'm1', 'pw-m1');
  await gone(w);
  await until('the wrong password to be forgotten', async () => !await kept());
  await submitLogin(p, 'm1', 'pw-wrong');
  await bar(p);
  assert.equal(await kept(), 2);
  await p.eval(() => { location.href = '/welcome'; }); // gone before anyone could read it: a redirect after signing in
  await waitAt(p, '/welcome');
  await bar(p);
  await s.eval(async () => { // as if it had been there for a while
    const all = await chrome.storage.session.get(null);
    for (const k in all) if (k.startsWith('save:')) await chrome.storage.session.set({ [k]: { ...all[k], expires: all[k].expires - 10e3 } });
  });
  await p.eval(() => { location.href = '/plain'; });
  await waitAt(p, '/plain');
  await until('it to be forgotten with the page', async () => !await kept());
  await p.close(); await s.close();
});

test('a login in a frame is offered when the page around it moves on at once', async () => {
  const p = await visit(url('step', '/embed'));
  await until('the frame', () => p.eval(() => !!document.getElementById('f').contentDocument?.getElementById('go')));
  const at = (s) => p.eval((x) => { const f = document.getElementById('f').getBoundingClientRect(), r = document.getElementById('f').contentDocument.querySelector(x).getBoundingClientRect(); return [f.left + r.left + r.width / 2, f.top + r.top + r.height / 2]; }, s);
  await p.click(null, await at('#user')); await p.type('framed');
  await p.click(null, await at('#pw')); await p.type('pw-framed');
  await p.press('Escape');
  await p.click(null, await at('#go'));
  await bar(p);
  await p.close();
});

test('showing the password in a frame offers nothing yet', async () => {
  const p = await visit(url('show', `/frames?other=${encodeURIComponent(url('show', '/show'))}`));
  await until('the frame', () => p.eval(() => !!document.getElementById('b').contentDocument?.getElementById('show')));
  const at = (s) => p.eval((x) => { const f = document.getElementById('b').getBoundingClientRect(), r = document.getElementById('b').contentDocument.querySelector(x).getBoundingClientRect(); return [f.left + r.left + r.width / 2, f.top + r.top + r.height / 2]; }, s);
  await p.click(null, await at('#pw')); await p.type('half');
  await p.press('Escape');
  await p.click(null, await at('#show'));
  await sleep(300);
  assert.equal(await has(p, 'bwlite-save'), false);
  await p.close();
});

test('the save bar can be dismissed', async () => {
  const p = await visit(url('never'));
  await submitLogin(p, 'x', 'y');
  await waitAt(p, '/welcome');
  await bar(p);
  await p.click(null, await p.eval(() => { const r = document.querySelector('bwlite-save').getBoundingClientRect(); return [r.left + 134, r.bottom - 25]; }));
  await until('it to go', async () => !await has(p, 'bwlite-save'));
  const s = await popupTab();
  const kept = async () => Object.keys(await storage(s, 'session')).filter((k) => /^(save|bar):/.test(k));
  await until('the password to be forgotten', async () => !(await kept()).length);
  await p.front();
  await p.eval(() => { location.href = '/login'; });
  await waitAt(p, '/login');
  await submitLogin(p, 'x', 'y');
  await waitAt(p, '/welcome');
  await bar(p);
  assert.equal((await kept()).length, 2);
  await p.close();
  await until('it to go with the tab', async () => !(await kept()).length);
  await s.close();
});
part = 'app';

// --- passkeys

const CREATE = async (o) => {
  const bytes = (s) => new TextEncoder().encode(s);
  try {
    const c = await navigator.credentials.create({ publicKey: { challenge: bytes('challenge-1'), rp: { name: 'PK site' }, user: { id: bytes('user-1'), name: 'pat', displayName: 'Pat' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }], ...o, ...(o?.exclude && { excludeCredentials: o.exclude.map((id) => ({ type: 'public-key', id: Uint8Array.from(atob(id.replace(/-/g, '+').replace(/_/g, '/')), (x) => x.charCodeAt(0)) })) }) } });
    return { real: c instanceof PublicKeyCredential && c.response instanceof AuthenticatorAttestationResponse, spki: btoa(String.fromCharCode(...new Uint8Array(c.response.getPublicKey()))), ...c.toJSON() };
  } catch (e) { return { error: e.name }; }
};
const GET = async (o) => {
  try {
    const c = await navigator.credentials.get({ publicKey: { challenge: new TextEncoder().encode('challenge-2'), ...o } });
    return { real: c instanceof PublicKeyCredential && c.response instanceof AuthenticatorAssertionResponse, ...c.toJSON() };
  } catch (e) { return { error: e.name }; }
};
const start = (page, fn, o = {}) => page.eval(`(o) => { window.answer = null; (${fn})(o).then((r) => (window.answer = r)); }`, o);
const answer = (page) => until('the page\'s answer', () => page.eval(() => window.answer));
let made;

test('passkey: create, sign in, and verify both like a site would', async () => {
  const p = await visit(url('pk', '/plain'));
  assert.equal(await p.eval(() => PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable()), true);
  let w = await nextWindow('#pk=', () => start(p, CREATE));
  await shows(w, 'Save a passkey for pat on pk.example?');
  await w.eval(() => { const s = document.querySelector('select'); s.value = [...s.options].find((o) => o.textContent === 'Home').value; });
  await button(w, 'Save as new login');
  made = await answer(p);
  assert.ok(made.real, JSON.stringify(made));
  await gone(w);
  assert.equal((await decrypted(ben)).find((i) => i.passkeys)?.passkeys[0].userName, 'pat');
  w = await nextWindow('#pk=', () => start(p, GET));
  await shows(w, 'Passkeys for pk.example');
  await button(w, 'Use');
  const got = await answer(p);
  assert.ok(got.real);
  assert.equal(got.id, made.id);
  const from = (s) => Buffer.from(s, 'base64url');
  const client = JSON.parse(from(got.response.clientDataJSON));
  assert.deepEqual([client.type, client.origin, from(client.challenge).toString()], ['webauthn.get', new URL(url('pk')).origin, 'challenge-2']);
  assert.ok(nodeCrypto.verify('sha256', Buffer.concat([from(got.response.authenticatorData), nodeCrypto.createHash('sha256').update(from(got.response.clientDataJSON)).digest()]),
    { key: Buffer.from(made.spki, 'base64'), format: 'der', type: 'spki' }, from(got.response.signature)), 'signature');
  await p.close();
});

test('passkey: cancel, closing the window, an excluded one and a second request', async () => {
  const p = await visit(url('pk', '/plain'));
  let w = await nextWindow('#pk=', () => start(p, GET));
  assert.equal((await p.eval(GET)).error, 'NotAllowedError', 'one request at a time');
  await button(w, 'Cancel');
  assert.equal((await answer(p)).error, 'NotAllowedError');
  await gone(w);
  w = await nextWindow('#pk=', () => start(p, GET));
  await w.close();
  assert.equal((await answer(p)).error, 'NotAllowedError', 'closing cancels');
  await sleep(100); // until the background has dropped the request
  w = await nextWindow('#pk=', () => start(p, CREATE, { exclude: [made.id] }));
  await shows(w, 'already in BW Lite');
  await button(w, 'Cancel');
  await answer(p);
  await p.close();
});

test('passkey: a window closed before it has started still cancels', async () => {
  const p = await visit(url('pk', '/plain'));
  for (let i = 0; i < 4; i++) {
    const before = new Set((await b.pages()).map((t) => t.targetId));
    await start(p, GET);
    const t = await until('the window', async () => (await b.pages()).find((x) => !before.has(x.targetId)));
    await sleep(i * 15);
    await until('it to close', async () => { // Firefox ignores this for a window that is still being made
      if (!(await b.pages()).some((x) => x.targetId === t.targetId)) return true;
      await (await b.attach(t)).close();
    });
    assert.equal((await answer(p)).error, 'NotAllowedError');
    await sleep(100);
  }
  await p.close();
});

test('passkey: a sync at the same moment does not send the request to the browser', async () => {
  const s = await popupTab(), p = await visit(url('pk', '/plain'));
  await s.eval(() => { navigator.locks.request('bwlite:state', () => new Promise((r) => { window.release = r; })); });
  await sleep(50);
  const w = await nextWindow('#pk=', async () => {
    await start(p, GET);
    await sleep(100);
    await s.eval(async () => { await chrome.storage.local.set({ touched: 1 }); window.release(); });
  });
  await button(w, 'Cancel');
  await answer(p);
  await s.eval(() => chrome.storage.local.remove('touched'));
  await s.close();
  await p.close();
});

test('passkey: an aborted request closes its window and the next one opens', async () => {
  const p = await visit(url('pk', '/plain'));
  const abortable = async () => p.eval(() => {
    window.answer = null; window.ctl = new AbortController();
    navigator.credentials.get({ signal: ctl.signal, publicKey: { challenge: new Uint8Array(8) } }).then(() => (window.answer = { ok: 1 }), (e) => (window.answer = { error: e.name }));
  });
  const w = await nextWindow('#pk=', abortable);
  await p.eval(() => ctl.abort());
  assert.equal((await answer(p)).error, 'AbortError');
  const w2 = await nextWindow('#pk=', abortable);
  await gone(w);
  await p.eval(() => ctl.abort());
  await gone(w2);
  await abortable(); // and before its window is there
  await p.eval(() => ctl.abort());
  await sleep(400);
  await until('no window', async () => !(await b.pages()).some((t) => t.url.includes('#pk=')));
  const w3 = await nextWindow('#pk=', () => start(p, GET));
  await button(w3, 'Cancel');
  assert.equal((await answer(p)).error, 'NotAllowedError');
  await gone(w3);
  await p.close();
});

test('passkey: reloading the page closes its window and it can ask again', async () => {
  const p = await visit(url('pk', '/plain'));
  const w = await nextWindow('#pk=', () => start(p, GET));
  await p.eval(() => { setTimeout(() => location.reload()); });
  await gone(w);
  await until('the page', () => p.eval(() => document.readyState === 'complete' && window.answer === undefined));
  const w2 = await nextWindow('#pk=', () => start(p, GET));
  await button(w2, 'Cancel');
  assert.equal((await answer(p)).error, 'NotAllowedError');
  await gone(w2);
  await p.close();
});

test('passkey: one answer per request, however often it is clicked', async () => {
  const p = await visit(url('once', '/plain'));
  const w = await nextWindow('#pk=', () => start(p, CREATE));
  let release;
  const held = new Promise((r) => (release = r));
  server.after = () => held;
  await button(w, 'Save as new login');
  await until('the save', async () => server.log.at(-1) === 'POST /api/ciphers');
  assert.ok(await w.eval(() => [...document.querySelectorAll('button')].every((x) => x.disabled)));
  await button(w, 'Save as new login').catch(() => {});
  server.after = null;
  release();
  assert.ok((await answer(p)).real);
  await gone(w);
  assert.equal([...await decrypted(ben), ...await decrypted(work)].filter((i) => i.passkeys?.[0].rpId === 'once.example').length, 1);
  await p.close();
});

test('passkey: a login with a master password re-prompt asks for it', async () => {
  const c = [...ben.ciphers.values()].find((x) => x.login.fido2Credentials);
  Object.assign(c, { reprompt: 1, revisionDate: revision() });
  const s = await popupTab();
  await button(s, 'sync');
  await until('the sync', async () => Object.entries(await storage(s, 'session')).some(([k, v]) => k.endsWith(':list') && JSON.parse(v).some((i) => i.passkeys && i.reprompt)));
  await s.close();
  const p = await visit(url('pk', '/plain'));
  const w = await nextWindow('#pk=', () => start(p, GET));
  await button(w, 'Use');
  await shows(w, 'Master password for');
  await form(w, { 'Master password': 'nope' });
  await button(w, 'Continue');
  await shows(w, 'Wrong master password');
  assert.equal(await p.eval(() => window.answer), null);
  await form(w, { 'Master password': 'master one' });
  await button(w, 'Continue');
  assert.equal((await answer(p)).id, made.id);
  await p.close();
});

test('passkey: a read-only login is not offered to keep one', async () => {
  const s = await popupTab();
  const names = await s.eval(async () => Object.entries(await chrome.storage.session.get(null)).filter(([k]) => k.endsWith(':list')).flatMap(([, v]) => JSON.parse(v)).filter((i) => i.edit === false).map((i) => i.name));
  assert.deepEqual(names, ['Read only']);
  const change = (edit) => s.eval(async (e) => { // as if it belonged to this site, too
    for (const [k, v] of Object.entries(await chrome.storage.session.get(null))) if (k.endsWith(':list')) {
      const list = JSON.parse(v), i = list.find((x) => x.name === 'Read only');
      if (i) { i.uris = [e.uri]; i.edit = e.edit; await chrome.storage.session.set({ [k]: JSON.stringify(list) }); }
    }
  }, edit);
  const p = await visit(url('pk', '/plain')), rows = async () => {
    const w = await nextWindow('#pk=', () => start(p, CREATE));
    const t = await text(w);
    await button(w, 'Cancel'); await gone(w); await answer(p);
    return t.includes('viewer');
  };
  await change({ uri: 'https://pk.example' }); // editable: the same login is offered
  assert.equal(await rows(), true);
  await change({ uri: 'https://pk.example', edit: false });
  assert.equal(await rows(), false);
  await change({ uri: 'https://readonly.example', edit: false });
  await p.close(); await s.close();
});

test('passkey: one removed while its re-prompt is open does not sign', async () => {
  const s = await popupTab(), p = await visit(url('pk', '/plain'));
  const w = await nextWindow('#pk=', () => start(p, GET));
  await button(w, 'Use');
  await shows(w, 'Master password for');
  const old = await s.eval(async () => {
    const all = await chrome.storage.session.get(null);
    const [k, v] = Object.entries(all).find(([k, v]) => k.endsWith(':list') && JSON.parse(v).some((i) => i.passkeys && i.reprompt));
    await chrome.storage.session.set({ [k]: JSON.stringify(JSON.parse(v).map((i) => (i.passkeys && i.reprompt ? { ...i, passkeys: undefined } : i))) });
    return [k, v];
  });
  await sleep(100);
  await form(w, { 'Master password': 'master one' });
  await button(w, 'Continue');
  await shows(w, 'This passkey was changed or deleted meanwhile');
  assert.equal(await p.eval(() => window.answer), null);
  await button(w, 'Cancel');
  await gone(w);
  await s.eval(([k, v]) => chrome.storage.session.set({ [k]: v }), old);
  await p.close(); await s.close();
});

// --- the popup's own views

test('edit: fields survive, an unusual TOTP does not block it, read-only and hidden passwords hold', async () => {
  const p = await popupTab();
  const edit = async (name) => {
    await until('the list', () => has(p, '#search'));
    await p.eval((n) => { const q = document.getElementById('search'); q.value = n; q.dispatchEvent(new Event('input')); }, name);
    await button(p, 'edit');
    await shows(p, 'Edit login');
  };
  await edit('steam');
  await form(p, { Username: 'gamer2' });
  await button(p, 'Save');
  await until('the save', async () => (await decrypted(ben)).some((i) => i.username === 'gamer2' && i.totp.startsWith('steam://')));
  await shows(p, 'gamer2');
  await edit('gamer2');
  await form(p, { TOTP: 'not a secret!' });
  await button(p, 'Save');
  await shows(p, 'Bad TOTP secret');
  await button(p, 'Cancel');
  await edit('editor');
  assert.equal(await p.eval(() => [...document.querySelectorAll('textarea')][1].value), 'a note');
  await form(p, { URLs: 'https://edit.example\n\n  https://moved.example/x ', Notes: '' });
  await button(p, 'Save');
  await shows(p, 'editor');
  const e = (await decrypted(ben)).find((i) => i.username === 'editor');
  assert.deepEqual([e.uris, e.m, e.notes, e.password], [['https://edit.example', 'https://moved.example/x'], [3, 3], '', 'pw-edit']);
  await edit('hidden-user');
  assert.equal(await p.eval(() => document.querySelector('input[type=password]').value), '', 'a hidden password is not shown');
  await form(p, { Name: 'Hidden still' });
  await button(p, 'Save');
  await until('the save', async () => (await decrypted(ben)).some((i) => i.name === 'Hidden still' && i.password === 'pw-hidden'));
  await edit('viewer');
  await shows(p, 'Read-only');
  await p.close();
});

test('edit: a login changed elsewhere is not overwritten and says what to do', async () => {
  const p = await popupTab();
  await p.eval(() => { const q = document.getElementById('search'); q.value = 'editor'; q.dispatchEvent(new Event('input')); });
  await button(p, 'edit');
  await shows(p, 'Edit login');
  [...ben.ciphers.values()].find((c) => c.login.uris.length === 2).revisionDate = revision();
  await form(p, { Username: 'clobber' });
  await button(p, 'Save');
  await shows(p, 'Login changed elsewhere; sync and try again');
  await p.close();
});

test('add, generate, delete', async () => {
  const p = await popupTab();
  await button(p, 'new');
  await form(p, { Vault: await p.eval(() => [...document.querySelector('select').options].find((o) => o.textContent === 'Home').value), Name: 'Fresh', Username: 'fresh', URLs: 'fresh.example' });
  await button(p, 'Gen');
  await button(p, 'Save');
  await until('the save', async () => (await decrypted(ben)).some((i) => i.name === 'Fresh' && i.password.length === 20));
  await until('the list', () => has(p, '#search'));
  await p.eval(() => { const q = document.getElementById('search'); q.value = 'fresh.example'; q.dispatchEvent(new Event('input')); });
  await button(p, 'edit');
  await shows(p, 'Edit login');
  await button(p, 'Delete');
  await button(p, 'Sure?');
  await shows(p, 'No logins matching');
  assert.ok(!(await decrypted(ben)).some((i) => i.name === 'Fresh'));
  await p.close();
});

test('copy: repeated clicks, and re-prompt logins hide their password and TOTP code', async () => {
  const p = await popupTab();
  await noteCopies(p);
  const search = (s) => p.eval((x) => { const q = document.getElementById('search'); q.value = x; q.dispatchEvent(new Event('input')); }, s);
  await search('viewer');
  await p.eval(() => { const x = [...document.querySelectorAll('button')].find((e) => e.textContent === 'user'); x.click(); setTimeout(() => x.click(), 200); });
  await sleep(1500);
  assert.match(await text(p), /user/, 'the label comes back');
  await search('hidden-user');
  assert.ok(!/\bpass\b/.test(await text(p)));
  await search('careful');
  await sleep(50);
  assert.ok(!/\d{6}/.test(await text(p)), `no code without the master password: ${await text(p)}`);
  await p.eval(() => (window.copied.length = 0));
  await button(p, 'pass');
  await shows(p, 'Master password for Careful');
  assert.deepEqual(await p.eval(() => window.copied), []);
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Continue');
  await shows(p, 'Password copied');
  assert.deepEqual(await p.eval(() => window.copied), ['pw-careful']);
  await search('careful');
  await p.eval(() => document.querySelector('.totp').click());
  await shows(p, 'Master password for Careful');
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Continue');
  await until('the code', () => p.eval(() => /^\d{6}$/.test(window.copied[1])));
  await p.close();
});

test('sync: failures are shown, and a slow one never undoes an edit', async () => {
  const p = await popupTab();
  server.fail = (path) => path === '/api/sync' && { status: 500, body: { message: 'server is down' } };
  await button(p, 'sync');
  await shows(p, 'server is down');
  server.fail = null;
  let release;
  const held = new Promise((r) => (release = r));
  let holding = true;
  server.delay = (path) => path === '/api/sync' && holding && held;
  await button(p, 'sync');
  await until('the sync to start', async () => server.log.at(-1) === 'GET /api/sync');
  await p.eval(() => { const q = document.getElementById('search'); q.value = 'steam'; q.dispatchEvent(new Event('input')); });
  await button(p, 'edit');
  await shows(p, 'Edit login');
  await form(p, { Username: 'gamer3' });
  await button(p, 'Save');
  await shows(p, 'gamer3');
  holding = false;
  release();
  await sleep(500);
  server.delay = null;
  const lists = Object.entries(await storage(p, 'session')).filter(([k]) => k.endsWith(':list')).flatMap(([, v]) => JSON.parse(v));
  assert.ok(lists.some((i) => i.username === 'gamer3') && !lists.some((i) => i.username === 'gamer2'), 'the edit is still there');
  await p.close();
});

test('sync: another window\'s save survives it, and it leaves an open form alone', async () => {
  const p = await popupTab(), q = await popupTab();
  let release, holding = true;
  const held = new Promise((r) => (release = r));
  server.delay = (path) => path === '/api/sync' && holding && held;
  await button(p, 'sync');
  await until('the sync to start', async () => server.log.at(-1) === 'GET /api/sync');
  await q.eval(() => { const x = document.getElementById('search'); x.value = 'steam'; x.dispatchEvent(new Event('input')); });
  await button(q, 'edit');
  await shows(q, 'Edit login');
  await form(q, { Username: 'gamer4' });
  await button(q, 'Save');
  await shows(q, 'gamer4');
  await button(p, 'new');
  await form(p, { Name: 'half typed' });
  holding = false;
  release();
  await sleep(500);
  server.delay = null;
  assert.equal(await p.eval(() => [...document.querySelectorAll('input')][0].value), 'half typed');
  const lists = Object.entries(await storage(p, 'session')).filter(([k]) => k.endsWith(':list')).flatMap(([, v]) => JSON.parse(v));
  assert.ok(lists.some((i) => i.username === 'gamer4'), 'the other window\'s save is still there');
  await p.close(); await q.close();
});

test('sync: a failure while a form is open shows once the list is back', async () => {
  const p = await popupTab();
  let release;
  const held = new Promise((r) => (release = r));
  server.delay = (path) => path === '/api/sync' && held;
  server.fail = (path) => path === '/api/sync' && { status: 500, body: { message: 'server is down' } };
  await button(p, 'sync');
  await button(p, 'new');
  release();
  await sleep(300);
  Object.assign(server, { delay: null, fail: null });
  assert.ok(!/server is down/.test(await text(p)));
  await button(p, 'Cancel');
  await shows(p, 'server is down');
  await p.close();
});

const cached = async (p) => Object.entries(await storage(p, 'session')).filter(([k]) => k.endsWith(':list')).flatMap(([, v]) => JSON.parse(v));

test('sync: the older of two never wins', async () => {
  const p = await popupTab(), q = await popupTab();
  const id = await addCipher(ben, { name: 'Order', username: 'older', uris: [] });
  let release, first = true;
  const held = new Promise((r) => (release = r));
  const before = server.log.length;
  server.delay = (path) => path === '/api/sync' && first && held;
  await button(p, 'sync');
  await until('both vaults asked', async () => server.log.length >= before + 2);
  first = false;
  const c = ben.ciphers.get(id);
  c.login.username = await bw.encrypt('newer', ben.key);
  c.revisionDate = revision();
  await button(q, 'sync');
  await until('the newer sync', async () => (await cached(q)).some((i) => i.username === 'newer'));
  release();
  await until('the older sync', () => p.eval(() => document.getElementById('sync')?.textContent === 'sync'));
  server.delay = null;
  assert.ok((await cached(q)).some((i) => i.username === 'newer'));
  await p.close(); await q.close();
});

test('sync: two at once and a save in between all finish, and every window follows', async () => {
  const p = await popupTab(), q = await popupTab(), r = await popupTab();
  let release, holding = true;
  const held = new Promise((x) => (release = x)), before = server.log.length;
  server.delay = (path) => path === '/api/sync' && holding && held;
  await button(p, 'sync'); await button(q, 'sync');
  await until('both to ask', async () => server.log.length >= before + 4);
  await r.eval(() => { const x = document.getElementById('search'); x.value = 'steam'; x.dispatchEvent(new Event('input')); });
  await button(r, 'edit');
  await shows(r, 'Edit login');
  await form(r, { Username: 'gamer4b' });
  await button(r, 'Save');
  await shows(r, 'gamer4b');
  await p.eval(() => { const x = document.getElementById('search'); x.value = 'steam'; x.dispatchEvent(new Event('input')); });
  await shows(p, 'gamer4b'); // while its own sync is still waiting
  holding = false;
  release();
  for (const x of [p, q]) await until('its sync to finish', () => x.eval(() => document.getElementById('sync').textContent === 'sync'));
  server.delay = null;
  await sleep(200);
  const n = server.log.length;
  assert.ok(n <= before + 13, `${n - before} requests`);
  await sleep(200);
  assert.equal(server.log.length, n, 'nothing keeps asking');
  assert.ok((await cached(p)).some((i) => i.username === 'gamer4b'));
  for (const x of [p, q, r]) await x.close();
});

test('an account without a private key can add and edit; a save the list cannot take says it was saved', async () => {
  const p = await popupTab(), old = [work.privateKey, ben.privateKey], had = new Set([...work.ciphers.keys(), ...ben.ciphers.keys()]);
  work.privateKey = ben.privateKey = null;
  await button(p, 'sync');
  await until('the sync', async () => Object.entries(await storage(p, 'local')).filter(([k]) => k.endsWith(':profile')).every(([, v]) => v.privateKey === null));
  await button(p, 'new');
  await form(p, { Name: 'Keyless', Username: 'keyless', Password: 'x' });
  await button(p, 'Save');
  await until('the list', () => has(p, '#search'));
  await button(p, 'new');
  await form(p, { Name: 'Unlisted', Username: 'unlisted', Password: 'x' });
  await p.eval(() => { const set = chrome.storage.local.set; chrome.storage.local.set = (v) => (Object.keys(v).some((k) => k.includes(':c:')) ? Promise.reject(new Error('disk full')) : set.call(chrome.storage.local, v)); });
  await button(p, 'Save');
  await shows(p, 'Saved, but this list could not be updated');
  [work.privateKey, ben.privateKey] = old;
  const added = [work, ben].flatMap((u) => [...u.ciphers.keys()].filter((id) => !had.has(id)).map((id) => u.ciphers.delete(id)));
  assert.equal(added.length, 2);
  await reload(p);
  await button(p, 'sync');
  await until('both gone', async () => !(await cached(p)).some((i) => ['keyless', 'unlisted'].includes(i.username)));
  await p.close();
});

test('a save counts even when the server is gone right after', async () => {
  const p = await popupTab(), q = await popupTab();
  let release;
  const held = new Promise((r) => (release = r));
  await p.eval(() => { const x = document.getElementById('search'); x.value = 'steam'; x.dispatchEvent(new Event('input')); });
  await button(p, 'edit');
  await shows(p, 'Edit login');
  await form(p, { Username: 'gamer4c' });
  server.after = () => held;
  server.delay = async (path) => { if (path === '/api/sync') await sleep(20); };
  const before = server.log.length;
  const old = structuredClone(ben.ciphers);
  await button(p, 'Save');
  await until('the save', async () => server.log.at(-1).startsWith('PUT /api/ciphers/'));
  const now = ben.ciphers;
  ben.ciphers = old; // a sync that saw the vault just before the save
  await button(q, 'sync');
  await until('the sync', async () => server.log.length >= before + 3 && await q.eval(() => document.getElementById('sync')?.textContent === 'sync'));
  ben.ciphers = now;
  server.fail = (path) => path === '/api/sync' && { status: 500, body: {} };
  server.after = null;
  release();
  await until('the list', () => has(p, '#search'));
  assert.ok((await cached(p)).some((i) => i.username === 'gamer4c'));
  Object.assign(server, { delay: null, fail: null });
  await p.close(); await q.close();
});

test('a late answer to a save does not bring back a login deleted meanwhile', async () => {
  const p = await popupTab(), q = await popupTab();
  const open = async (page) => {
    await page.eval(() => { const x = document.getElementById('search'); x.value = 'newer'; x.dispatchEvent(new Event('input')); });
    await button(page, 'edit');
    await shows(page, 'Edit login');
  };
  await open(p); await open(q);
  let release;
  const held = new Promise((r) => (release = r));
  server.after = () => held;
  await form(p, { Notes: 'late' });
  await button(p, 'Save');
  await until('the save', async () => server.log.at(-1).startsWith('PUT /api/ciphers/'));
  await button(q, 'Delete'); await button(q, 'Sure?');
  await until('the list', () => has(q, '#search'));
  server.after = null;
  release();
  await until('the list', () => has(p, '#search'));
  assert.ok(!(await cached(p)).some((i) => i.name === 'Order'), 'gone from the list');
  await p.close(); await q.close();
});

test('edit: URL match types stay with their URLs', async () => {
  const id = await addCipher(ben, { name: 'Matchy', username: 'matchy', uris: ['https://dup.example', 'https://dup.example', 'https://z.example'] });
  ben.ciphers.get(id).login.uris.forEach((u, i) => { u.match = [5, 3, 1][i]; });
  const p = await popupTab();
  const edit = async (fields) => {
    await p.eval(() => { const x = document.getElementById('search'); x.value = 'matchy'; x.dispatchEvent(new Event('input')); });
    await button(p, 'edit');
    await shows(p, 'Edit login');
    await form(p, fields);
    await button(p, 'Save');
    await until('the list', () => has(p, '#search'));
    return ben.ciphers.get(id).login.uris.map((u) => u.match);
  };
  await button(p, 'sync');
  await until('the login', async () => (await cached(p)).some((i) => i.username === 'matchy') && await p.eval(() => document.getElementById('sync')?.textContent === 'sync'));
  assert.deepEqual(await edit({ Notes: 'only this' }), [5, 3, 1]);
  assert.deepEqual(await edit({ URLs: 'https://dup.example\nhttps://dup.example\nhttps://z2.example' }), [5, 3, 1], 'an edited URL keeps its rule');
  assert.deepEqual(await edit({ URLs: 'https://dup.example\nhttps://dup2.example\nhttps://z2.example' }), [5, 3, 1], 'also when its twin stays');
  assert.deepEqual(await edit({ URLs: 'https://dup.example\nhttps://z2.example\nhttps://dup.example' }), [5, 1, 5], 'a copy takes the rule of its original');
  assert.deepEqual(await edit({ URLs: 'https://first.example\nhttps://z2.example' }), [5, 1]);
  assert.deepEqual(await edit({ URLs: 'https://put.example\nhttps://first.example\nhttps://z2.example' }), [null, 5, 1], 'one put before them takes no rule from them');
  await p.close();
});

test('a re-prompt login whose code cannot be made says so', async () => {
  const c = [...ben.ciphers.values()].find((x) => x.login.totp && !x.reprompt && x.login.uris.length === 1 && x.name);
  const id = await addCipher(ben, { name: 'Odd', username: 'odd', totp: 'not base32!', uris: [], reprompt: 1 });
  assert.ok(c);
  const p = await popupTab();
  const n = server.log.length;
  await button(p, 'sync');
  await until('the sync', async () => server.log.length > n + 1 && await p.eval(() => document.getElementById('sync')?.textContent === 'sync'));
  await p.eval(() => { const q = document.getElementById('search'); q.value = 'odd'; q.dispatchEvent(new Event('input')); });
  await button(p, 'TOTP');
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Continue');
  await shows(p, 'Bad TOTP secret');
  ben.ciphers.delete(id);
  await p.close();
});

test('a steam:// key shows a Steam Guard code, not six digits', async () => {
  const p = await popupTab();
  await noteCopies(p);
  await p.eval(() => { const q = document.getElementById('search'); q.value = 'steam'; q.dispatchEvent(new Event('input')); });
  await until('the Steam code', () => p.eval(() => /^[2-9A-Z]{5} · \d+s$/.test(document.querySelector('.totp')?.textContent ?? '')));
  await p.eval(() => document.querySelector('.totp').click());
  await until('the copy', () => p.eval(() => /^[2-9A-Z]{5}$/.test(window.copied.at(-1) ?? '')));
  await p.close();
});

test('vaults: rename, reorder, theme', async () => {
  const p = await popupTab();
  await button(p, 'day');
  assert.equal(await p.eval(() => document.documentElement.dataset.theme), 'light');
  await button(p, 'night');
  await button(p, 'Vaults (2)');
  await p.eval(() => { const i = document.querySelector('.row input'); i.value = 'Casa'; i.dispatchEvent(new Event('change')); });
  await until('the new label', async () => (await storage(p, 'local')).accounts[0].label === 'Casa');
  await button(p, '↓');
  await until('the new order', async () => (await storage(p, 'local')).accounts.map((a) => a.label).join() === 'Work,Casa');
  await button(p, 'Done');
  await p.eval(() => { const q = document.getElementById('search'); q.value = 'multi'; q.dispatchEvent(new Event('input')); });
  await shows(p, 'Casa'); // both vaults in the list: the rows say which
  await p.close();
});

const sync = async (p) => { const n = server.log.filter((x) => x === 'GET /api/sync').length; await button(p, 'sync'); await until('the sync', async () => server.log.filter((x) => x === 'GET /api/sync').length > n && await p.eval(() => document.getElementById('sync')?.textContent === 'sync')); };
const search = (p, words) => p.eval((x) => { const q = document.getElementById('search'); q.value = x; q.dispatchEvent(new Event('input')); }, words);

test('organization logins and equivalent domains; an organization that cannot be opened hides only its own', async () => {
  const orgKey = crypto.getRandomValues(new Uint8Array(64));
  const wrap = async (k) => `4.${bw.b64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, ben.publicKey, k))}`;
  ben.orgs = [{ id: 'org-good', key: await wrap(orgKey) }, { id: 'org-bad', key: '4.AAAA' }, { id: 'org-invited', key: null }];
  await addCipher(ben, { name: 'Shared', username: 'shared-user', password: 'pw-shared', uris: ['https://org.example'], organizationId: 'org-good', key: orgKey });
  await addCipher(ben, { name: 'Unreadable', username: 'nobody', uris: ['https://org.example'], organizationId: 'org-bad', key: crypto.getRandomValues(new Uint8Array(64)) });
  ben.domains = { equivalentDomains: [['site.example', 'other.example']], globalEquivalentDomains: [{ domains: ['site.example', 'show.example'], excluded: true }] };
  const p = await popupTab();
  await sync(p);
  await search(p, 'org.example');
  await shows(p, '1 login matching');
  await button(p, 'edit');
  await shows(p, 'Edit login');
  await form(p, { Password: 'pw-shared-2' });
  await button(p, 'Save');
  await until('the save under the organization key', async () => { const c = [...ben.ciphers.values()].find((x) => x.organizationId === 'org-good'); return new TextDecoder().decode(await bw.decrypt(c.login.password, orgKey)) === 'pw-shared-2'; });
  await p.close();
  const q = await popupTab(), good = ben.orgs[0].key;
  ben.orgs[0].key = '4.AAAA'; // it can't be opened any more: a login that could no longer be edited is not shown
  await sync(q);
  await search(q, 'org.example');
  await shows(q, 'No logins matching');
  ben.orgs[0].key = good;
  await sync(q);
  await shows(q, '1 login matching');
  await q.close();
  const o = await visit(url('other'));
  await menuOf(o, '#user');
  await o.close();
  const x = await visit(url('show'));
  await x.click('#user');
  await sleep(150);
  assert.equal(await has(x, 'bwlite-menu'), false, 'an excluded group does not count');
  await x.close();
});

test('sync drops what the server dropped and follows a permission change', async () => {
  const p = await popupTab();
  const id = await addCipher(ben, { name: 'Shortlived', username: 'gone', uris: [] });
  await sync(p);
  await search(p, 'shortlived');
  await shows(p, '1 login matching');
  ben.ciphers.delete(id);
  const viewer = [...ben.ciphers.values()].find((c) => c.edit === false);
  viewer.viewPassword = false; // the server leaves revisionDate alone
  await sync(p);
  await search(p, 'shortlived');
  await shows(p, 'No logins matching');
  assert.ok(!Object.keys(await storage(p, 'local')).some((k) => k.includes(id)), 'nothing left on disk');
  await search(p, 'viewer');
  assert.ok(!/\bpass\b/.test(await text(p)), 'the password is hidden now');
  await p.close();
});

test('a sync that brings nothing new leaves the lists as they were', async () => { // the fill guards compare logins
  const p = await popupTab();
  const lists = async () => Object.fromEntries(Object.entries(await storage(p, 'session')).filter(([k]) => k.endsWith(':list')));
  await sync(p);
  const before = await lists();
  assert.equal(Object.keys(before).length, 2);
  await sync(p);
  assert.deepEqual(await lists(), before);
  await p.close();
});

test('an expired token is refreshed; a dead session says to log in again', async () => {
  const p = await popupTab();
  const expire = () => p.eval(async () => { const { accounts } = await chrome.storage.local.get('accounts'); await chrome.storage.local.set({ accounts: accounts.map((a) => ({ ...a, tokens: { ...a.tokens, expires: 0 } })) }); });
  await expire();
  await reload(p);
  await sync(p);
  assert.ok((await storage(p, 'local')).accounts.every((a) => a.tokens.expires > Date.now()));
  await expire();
  await reload(p);
  server.expired = true;
  await button(p, 'sync');
  await shows(p, 'Session expired; log in again');
  server.expired = false;
  await p.close();
});

test('logging in to an added vault again repairs it, with the remembered second step', async () => {
  const p = await popupTab();
  await button(p, 'Vaults (2)');
  await button(p, 'Add vault');
  await form(p, { Server: VAULT, Email: work.email.toUpperCase(), 'Master password': 'master two' });
  users.set(work.email.toUpperCase(), work);
  await button(p, 'Log in');
  await until('the list', () => has(p, '#search'));
  users.delete(work.email.toUpperCase());
  assert.equal((await storage(p, 'local')).accounts.length, 2, 'not added twice');
  await p.close();
});

test('two-step login by email, also after the popup closed to read the mail', async () => {
  const user = await addUser('mail@site.example', 'master four', { kdf: 0, kdfIterations: 5000 }, { mail: 'none yet', mails: 0 });
  let p = await popupTab();
  await button(p, 'Vaults (2)');
  await button(p, 'Add vault');
  await form(p, { Server: VAULT, Email: user.email, 'Master password': 'master four', Label: 'Mail' });
  await button(p, 'Log in');
  await shows(p, 'Code emailed to m***@site.example');
  await p.close();
  p = await popupTab();
  await shows(p, 'Code emailed to m***@site.example');
  assert.deepEqual(await p.eval(() => [...document.querySelectorAll('input')].map((i) => i.value)), [VAULT, user.email, '', 'Mail', ''], 'everything but the password');
  assert.ok(!JSON.stringify([await storage(p, 'session'), await storage(p, 'local')]).includes('master four'), 'which is stored nowhere');
  await form(p, { 'Master password': 'master four', 'Code emailed': '000000' });
  await button(p, 'Log in');
  await shows(p, 'Two-step token is invalid');
  assert.equal(user.mails, 1, 'no more mail without asking');
  await button(p, 'Send a new code');
  await until('the second mail', () => user.mails === 2);
  await until('an empty code field', () => p.eval(() => [...document.querySelectorAll('input')].at(-1).value === ''));
  await form(p, { 'Code emailed': user.mail });
  await button(p, 'Log in');
  await until('the list', () => has(p, '#search'));
  await reload(p);
  await until('the list, not the login', () => has(p, '#search'));
  // with an authenticator app too, that is what is asked for first
  user.code = '654321';
  await p.eval(async () => { const { accounts } = await chrome.storage.local.get('accounts'); delete accounts[2].twoFactorToken; await chrome.storage.local.set({ accounts }); });
  await reload(p);
  await button(p, 'Vaults (3)');
  await button(p, 'Add vault');
  await form(p, { Server: VAULT, Email: user.email, 'Master password': 'master four' });
  await button(p, 'Log in');
  await shows(p, 'Authenticator code');
  assert.equal(user.mails, 2);
  await button(p, 'Email me a code instead');
  await shows(p, 'Code emailed to');
  await button(p, 'Use the authenticator app instead');
  await shows(p, 'Authenticator code');
  assert.equal((await storage(p, 'session')).login, undefined, 'the mail is no longer waited for');
  await button(p, 'Email me a code instead');
  await shows(p, 'Code emailed to');
  // another account: the code and its buttons are not for that one
  await p.eval(() => { const i = document.querySelectorAll('input')[1]; i.value = 'other@site.example'; i.dispatchEvent(new Event('input')); });
  assert.ok(!(await text(p)).includes('emailed') && !(await text(p)).includes('Send a new code'), 'asked for again');
  assert.equal((await storage(p, 'session')).login, undefined);
  await p.eval((e) => { document.querySelectorAll('input')[1].value = e; }, user.email);
  await button(p, 'Log in');
  await shows(p, 'Authenticator code');
  // Cancel while the mail is being sent stays cancelled
  let release;
  server.delay = (path) => path.endsWith('send-email-login') && new Promise((r) => (release = r));
  await button(p, 'Email me a code instead');
  await until('the request', () => release);
  assert.deepEqual(await p.eval(() => [[...document.querySelectorAll('input')].every((i) => i.readOnly), [...document.querySelectorAll('button')].filter((x) => !x.hidden && !x.disabled).map((x) => x.textContent).at(-1),
    [...document.querySelectorAll('form .link')].every((x) => x.disabled)]), [true, 'Cancel', true], 'nothing but Cancel until the answer');
  await button(p, 'Cancel');
  server.delay = null;
  const mails = user.mails;
  release();
  await until('the mail', () => user.mails > mails);
  await shows(p, 'Order is the autofill priority');
  assert.equal((await storage(p, 'session')).login, undefined, 'cancelled');
  // once logged in the vault is added, so there is nothing to cancel any more
  await button(p, 'Add vault');
  await form(p, { Server: VAULT, Email: user.email, 'Master password': 'master four' });
  await button(p, 'Log in');
  await shows(p, 'Authenticator code');
  await form(p, { 'Authenticator code': '654321' });
  let go;
  server.delay = (path) => path === '/api/sync' && new Promise((r) => (go = r));
  await button(p, 'Log in');
  await until('the first sync', () => go);
  assert.ok(await p.eval(() => [...document.querySelectorAll('button')].find((x) => x.textContent === 'Cancel').disabled));
  server.delay = null;
  go();
  await until('the list after logging in', () => has(p, '#search'));
  await button(p, 'Vaults (3)');
  await button(p, 'Remove', 2);
  await button(p, 'Sure?');
  await until('two vaults', async () => (await storage(p, 'local')).accounts.length === 2);
  await p.close();
});

test('a new device code is asked for', async () => {
  const user = await addUser('nowy.łukasz@site.example', 'master three', { kdf: 0, kdfIterations: 5000 }, { device: '777777' }); // and a letter that a type=email field refuses
  let p = await popupTab();
  await button(p, 'Vaults (2)');
  await button(p, 'Add vault');
  await form(p, { Server: VAULT, Email: user.email, 'Master password': 'master three', Label: 'Third' });
  await button(p, 'Log in');
  await shows(p, 'Code emailed to you');
  await p.close();
  p = await popupTab(); // back from the mail
  await shows(p, 'Code emailed to you');
  const asked = server.log.length;
  await form(p, { 'Master password': 'master three' });
  await button(p, 'Send a new code');
  await until('a login without a code', () => server.log.slice(asked).includes('POST /identity/connect/token'));
  await until('the answer', () => p.eval(() => !document.querySelector('.primary').disabled));
  await shows(p, 'Code emailed to you');
  await form(p, { 'Code emailed': '777777' });
  await button(p, 'Log in');
  await until('the list', () => has(p, '#search'));
  await button(p, 'Vaults (3)');
  await button(p, 'Remove', 2);
  await button(p, 'Sure?');
  await until('two vaults', async () => (await storage(p, 'local')).accounts.length === 2);
  await p.close();
});

test('an account upgraded to V2 encryption elsewhere: says so and saves nothing with the old key', async () => {
  if (process.env.V2) return;
  const p = await popupTab(), old = [work.privateKey, ben.privateKey], count = work.ciphers.size + ben.ciphers.size;
  work.privateKey = ben.privateKey = '7.AAAA';
  try {
    await button(p, 'new'); // before any sync could tell
    await form(p, { Name: 'Lost', Username: 'x', Password: 'y' });
    await button(p, 'Save');
    await shows(p, 'encryption key was changed in another app. Log in again');
    await button(p, 'Cancel');
    await button(p, 'sync');
    await shows(p, 'encryption key was changed in another app. Log in again');
    assert.equal(work.ciphers.size + ben.ciphers.size, count, 'nothing sent');
  } finally { [work.privateKey, ben.privateKey] = old; }
  await p.close();
});

test('an account on V2 encryption: log in, fill the list, save, edit, reopen, and an upgraded one logs in again in place', async () => {
  const user = await addUser('v2@site.example', 'master five', { kdf: 0, kdfIterations: 5000 }, { v2: false });
  await addCipher(user, { name: 'Upgraded', username: 'up', password: 'pw', uris: ['https://up.example'], match: 3 });
  const p = await popupTab();
  const login = async () => {
    await button(p, 'Vaults (2)').catch(() => button(p, 'Vaults (3)'));
    await button(p, 'Add vault');
    await form(p, { Server: VAULT, Email: user.email, 'Master password': 'master five', Label: 'Five' });
    await button(p, 'Log in');
    await until('the list', () => has(p, '#search'));
  };
  await login();
  // another app upgrades the account: a new key, and every login encrypted again
  const [{ name, username, password }] = await decrypted(user), next = await addUser(user.email, 'master five', user.kdf, { v2: true });
  await addCipher(next, { name, username, password, uris: ['https://up.example'], match: 3 });
  await button(p, 'sync');
  await shows(p, 'Log in again with Add vault');
  // the first sync after that fails: the old list is gone, not kept beside the new key
  const q = await popupTab(), stored = async () => (await storage(p, 'local')).accounts.at(-1), { id } = await stored();
  server.fail = (path) => path === '/api/sync' && { status: 500, body: { message: 'server is down' } };
  await button(p, 'Vaults (3)');
  await button(p, 'Add vault');
  await form(p, { Server: VAULT, Email: user.email, 'Master password': 'master five' });
  await button(p, 'Log in');
  await shows(p, 'server is down');
  const session = await storage(p, 'session');
  assert.deepEqual([session[`${id}:key`], session[`${id}:list`]], [bw.b64(next.key), undefined]);
  // nothing can be saved to a vault that isn't there yet: it would arrive, look failed, and be sent again
  await reload(p);
  const asked = server.log.length;
  await until('the list', () => has(p, '#search'));
  await button(p, 'new');
  await p.eval((v) => { const s = document.querySelector('select'); s.value = v; s.dispatchEvent(new Event('change')); }, id);
  await form(p, { Name: 'Twice', Password: 'x' });
  await button(p, 'Save');
  await shows(p, 'not been downloaded yet');
  assert.ok(!server.log.slice(asked).includes('POST /api/ciphers'));
  // the window opened before that no longer shows the old list, and keeps the new key, not its old one
  await until('the old list to go', async () => !(await text(q)).includes('UPGRADED') && !(await text(q)).includes('Upgraded'));
  await q.eval(() => document.querySelector('input[type=checkbox]').click());
  await until('the kept key', async () => (await stored()).persistKey);
  assert.equal((await stored()).persistKey, bw.b64(next.key));
  await q.eval(() => document.querySelector('input[type=checkbox]').click());
  await until('no kept key', async () => !(await stored()).persistKey);
  await q.close();
  server.fail = null;
  await reload(p);
  await until('the list, synced', async () => (await storage(p, 'session'))[`${id}:list`]);
  assert.equal((await storage(p, 'local')).accounts.length, 3, 'the same vault');
  assert.equal((await stored()).protectedKey, next.protectedKey);
  const find = async (words) => { await p.eval((w) => { const s = document.querySelector('#search'); s.value = w; s.dispatchEvent(new Event('input')); }, words); await until('only that one', async () => (await p.eval(() => [...document.querySelectorAll('button')].filter((b) => b.textContent === 'edit').length)) === 1 && (await text(p)).toLowerCase().includes(words.toLowerCase())); };
  await find('Upgraded');
  await button(p, 'edit');
  await until('its password', () => p.eval(() => [...document.querySelectorAll('label')].find((l) => /^Password/.test(l.firstChild.textContent))?.querySelector('input').value === 'pw'));
  await form(p, { Password: 'pw2', Notes: 'nöte' });
  await button(p, 'Save');
  await until('the edit', async () => (await decrypted(next))[0].password === 'pw2');
  const [saved] = await decrypted(next);
  assert.deepEqual([saved.name, saved.username, saved.notes, saved.uris, saved.m, saved.raw.passwordHistory.length], ['Upgraded', 'up', 'nöte', ['https://up.example'], [3], 1]);
  await until('the list again', () => has(p, '#search'));
  await reload(p);
  await until('the list from the session', () => has(p, '#search'));
  await find('Upgraded');
  await button(p, 'Vaults (3)');
  await button(p, 'Remove', 2);
  await button(p, 'Sure?');
  await until('two vaults', async () => (await storage(p, 'local')).accounts.length === 2);
  await p.close();
});

test('equivalent domains count right after unlocking', async () => {
  const s = await popupTab();
  await button(s, 'lock');
  await shows(s, 'Locked:');
  await s.close();
  const p = await visit(url('other'));
  const popup = await toolbarPopup(p);
  await form(popup, { 'Master password': 'master one' });
  await button(popup, 'Unlock');
  await shows(popup, '1 login for other.example');
  await button(popup, '1 locked');
  await form(popup, { 'Master password': 'master two' });
  await button(popup, 'Unlock');
  await until('both open', async () => !/\d locked/.test(await text(popup)) && await has(popup, '#search'));
  await popup.close();
  await p.close();
}, 'Chrome');

const unlockBoth = async (p) => {
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Unlock');
  await shows(p, '1 locked');
  await button(p, '1 locked');
  await form(p, { 'Master password': 'master two' });
  await button(p, 'Unlock');
  await until('both open', async () => !/\d locked/.test(await text(p)) && await has(p, '#search'));
};

test('sync: locking and unlocking meanwhile does not let an old answer in', async () => {
  const p = await popupTab(), q = await popupTab();
  await button(p, 'lock');
  await shows(q, 'Locked:');
  await unlockBoth(p);
  await reload(q);
  let release, holding = true;
  const held = new Promise((r) => (release = r)), before = server.log.length;
  server.delay = (path) => path === '/api/sync' && holding && held;
  await button(p, 'sync');
  await until('both vaults asked', async () => server.log.length >= before + 2);
  await search(q, 'steam');
  await button(q, 'edit');
  await shows(q, 'Edit login');
  await form(q, { Username: 'gamer5' });
  await button(q, 'Save');
  await shows(q, 'gamer5');
  await button(p, 'lock');
  await shows(p, 'Locked:');
  await unlockBoth(p);
  holding = false;
  release();
  await sleep(500);
  server.delay = null;
  assert.ok((await cached(p)).some((i) => i.username === 'gamer5'), 'the edit is still there');
  await p.close(); await q.close();
});

test('passkey: a window opened on a stale vault shows what the sync brings', async () => {
  const s = await popupTab(), p = await visit(url('hidden', '/plain'));
  await button(s, 'lock');
  await shows(s, 'Locked:');
  await s.eval(async () => { const { accounts } = await chrome.storage.local.get('accounts'); await chrome.storage.local.set({ accounts: accounts.map((a) => ({ ...a, lastSync: 1 })) }); });
  const { passkey } = await bw.passkeyCreate({ challenge: 'YQ', rp: { id: 'hidden.example', name: 'H' }, user: { id: 'dQ', name: 'late', displayName: 'Late' }, pubKeyCredParams: [{ type: 'public-key', alg: -7 }] }, new URL(url('hidden')).origin, 'hidden.example');
  const id = await addCipher(ben, { name: 'Late', username: 'late', uris: ['https://hidden.example'] });
  ben.ciphers.get(id).login.fido2Credentials = [{ ...Object.fromEntries(await Promise.all(Object.entries(passkey).filter(([k]) => k !== 'creationDate').map(async ([k, v]) => [k, v ? await bw.encrypt(v, ben.key) : null]))), creationDate: passkey.creationDate }];
  let release;
  const held = new Promise((r) => (release = r));
  server.delay = (path) => path === '/api/sync' && held;
  let w = await nextWindow('#pk=', () => start(p, GET));
  assert.ok((await text(w)).includes('Use device or security key'), 'there is a way out while locked');
  await button(w, 'Cancel');
  assert.equal((await answer(p)).error, 'NotAllowedError');
  await gone(w);
  w = await nextWindow('#pk=', () => start(p, GET));
  await form(w, { 'Master password': 'master one' });
  await button(w, 'Unlock');
  await shows(w, 'No passkey for hidden.example');
  release();
  await shows(w, 'Passkeys for hidden.example');
  server.delay = null;
  await button(w, 'Use');
  assert.ok((await answer(p)).real);
  await gone(w);
  // unlocked and stale: the sync redraws the list, and the button in focus stays in focus
  await s.eval(async () => { const { accounts } = await chrome.storage.local.get('accounts'); await chrome.storage.local.set({ accounts: accounts.map((a) => ({ ...a, lastSync: 1 })) }); });
  const later = new Promise((r) => (release = r));
  server.delay = (path) => path === '/api/sync' && later;
  w = await nextWindow('#pk=', () => start(p, GET));
  await shows(w, 'Passkeys for hidden.example');
  await w.eval(() => { const x = [...document.querySelectorAll('button')].find((y) => y.textContent === 'Use'); x.focus(); window.before = x; });
  release();
  await until('the redraw', () => w.eval(() => !window.before.isConnected));
  server.delay = null;
  assert.equal(await w.eval(() => document.activeElement.textContent), 'Use');
  await w.press('Enter');
  assert.ok((await answer(p)).real);
  await gone(w);
  // the sync brings another passkey in its place that looks the same: the focus must not go to that one
  const c = ben.ciphers.get(id), [cred] = c.login.fido2Credentials;
  c.login.fido2Credentials = [{ ...cred, credentialId: await bw.encrypt(crypto.randomUUID(), ben.key) }];
  c.revisionDate = revision();
  await s.eval(async () => { const { accounts } = await chrome.storage.local.get('accounts'); await chrome.storage.local.set({ accounts: accounts.map((a) => ({ ...a, lastSync: 1 })) }); });
  const last = new Promise((r) => (release = r));
  server.delay = (path) => path === '/api/sync' && last;
  w = await nextWindow('#pk=', () => start(p, GET));
  await shows(w, 'Passkeys for hidden.example');
  await w.eval(() => { const x = [...document.querySelectorAll('button')].find((y) => y.textContent === 'Use'); x.focus(); window.before = x; });
  release();
  await until('the other one', () => w.eval(() => { const x = [...document.querySelectorAll('button')].find((y) => y.textContent === 'Use'); return x && x !== window.before; }));
  server.delay = null;
  assert.notEqual(await w.eval(() => document.activeElement.textContent), 'Use');
  await button(w, 'Cancel');
  await answer(p);
  await gone(w);
  await p.close();
  await reload(s);
  if (/\d locked/.test(await text(s))) { await button(s, '1 locked'); await form(s, { 'Master password': 'master two' }); await button(s, 'Unlock'); await until('both open', async () => !/\d locked/.test(await text(s)) && await has(s, '#search')); }
  await s.close();
});

test('passkey: locking while the window starts cancels the request', async () => {
  const s = await popupTab(), p = await visit(url('pk', '/plain'));
  await s.eval(() => chrome.storage.onChanged.addListener((c) => {
    if (Object.entries(c).some(([k, v]) => k.startsWith('pk:') && v.newValue)) [...document.querySelectorAll('button')].find((x) => x.textContent === 'lock')?.click();
  }));
  await start(p, GET);
  assert.equal((await answer(p)).error, 'NotAllowedError');
  await until('the window to go', async () => !(await b.pages()).some((t) => t.url.includes('#pk=')));
  await shows(s, 'Locked:');
  await unlockBoth(s);
  await s.close(); await p.close();
});

test('damaged caches are rebuilt', async () => {
  let p = await popupTab();
  await p.eval(async () => {
    const [s, l] = [await chrome.storage.session.get(null), await chrome.storage.local.get(null)];
    await chrome.storage.session.set(Object.fromEntries(Object.keys(s).filter((k) => k.endsWith(':list')).map((k) => [k, '{broken'])));
    await chrome.storage.local.set(Object.fromEntries(Object.keys(l).filter((k) => k.endsWith(':index5')).map((k) => [k, '2.broken|x|y'])));
  });
  await p.close();
  const q = await visit(url('site')); // the background meets them first
  await q.click('#user');
  await sleep(200);
  await q.close();
  p = await popupTab();
  if (/Locked:/.test(await text(p))) for (const [pw, more] of [['master one', true], ['master two']]) {
    await form(p, { 'Master password': pw });
    await button(p, 'Unlock');
    if (more) await shows(p, '1 locked'), await button(p, '1 locked');
  }
  await shows(p, 'logins, first 50 shown');
  await p.close();
});

test('Ctrl+S syncs; Show and note buttons work', async () => {
  const p = await popupTab();
  await sync(p);
  const n = server.log.length;
  await p.eval(() => document.dispatchEvent(new KeyboardEvent('keydown', { key: 's', ctrlKey: true, bubbles: true, cancelable: true })));
  await until('the sync', async () => server.log.length > n && await p.eval(() => document.getElementById('sync')?.textContent === 'sync'));
  ben.ciphers.get([...ben.ciphers.values()].find((c) => c.login.totp && c.revisionDate).id).notes = await bw.encrypt('remember this', ben.key);
  for (const c of ben.ciphers.values()) if (c.notes) c.revisionDate = revision();
  await sync(p);
  await search(p, 'site.example');
  await button(p, 'note');
  await shows(p, 'Edit login');
  assert.equal(await p.eval(() => [...document.querySelectorAll('textarea')][1].value), 'remember this');
  await button(p, 'Show');
  assert.equal(await p.eval(() => [...document.querySelectorAll('input')][2].type), 'text');
  await p.close();
});

test('toolbar popup: a re-prompt login asks before filling; the whole vault is one click away', async () => {
  const p = await visit(url('reprompt'));
  let popup = await toolbarPopup(p);
  await popup.eval(() => document.getElementById('search').dispatchEvent(new KeyboardEvent('keydown', { key: 'Enter' })));
  await shows(popup, 'Master password for Careful');
  assert.equal(await value(p, '#pw'), '');
  await form(popup, { 'Master password': 'master one' });
  await noteCopies(popup);
  await button(popup, 'Continue');
  await until('the fill', async () => (await value(p, '#pw')) === 'pw-careful');
  popup = await toolbarPopup(p);
  await search(popup, 'editor');
  await shows(popup, 'No logins for reprompt.example matching');
  await button(popup, 'search whole vault');
  await shows(popup, '1 login matching');
  await popup.close();
  await p.close();
}, 'Chrome');

test('passkey: into an existing login, from a subdomain, and never for a foreign or public-suffix rpId', async () => {
  await addCipher(ben, { name: 'PK holder', username: 'holder', password: 'pw-holder', uris: ['https://app.site.example'] });
  const s = await popupTab();
  await sync(s);
  await s.close();
  const p = await visit(url('app.site', '/plain'));
  const w = await nextWindow('#pk=', () => start(p, CREATE, { rp: { id: 'site.example', name: 'Site' } }));
  await shows(w, 'holder');
  const row = await w.eval(() => [...document.querySelectorAll('.row')].findIndex((x) => x.textContent.includes('holder')));
  await button(w, 'Save here', row);
  const got = await answer(p);
  assert.ok(got.real, JSON.stringify(got));
  const holder = (await decrypted(ben)).find((i) => i.username === 'holder');
  assert.deepEqual([holder.passkeys[0].rpId, holder.password], ['site.example', 'pw-holder']);
  const before = (await b.pages()).length;
  for (const id of ['other.example', 'example', 'evil-site.example']) await start(p, GET, { rpId: id }).catch(() => {});
  await sleep(300);
  assert.equal((await b.pages()).length, before, 'no window: the browser answers these');
  await p.close();
});

test('passkey: two windows for one login do not replace each other\'s passkey', async () => {
  await addCipher(ben, { name: 'Twice', username: 'twice', password: 'x', uris: ['https://multi.example'] });
  const s = await popupTab();
  await sync(s);
  await s.close();
  const p = await visit(url('multi', '/plain')), q = await visit(url('multi', '/plain'));
  const w1 = await nextWindow('#pk=', () => start(p, CREATE)), w2 = await nextWindow('#pk=', () => start(q, CREATE));
  const here = async (w) => button(w, 'Save here', await w.eval(() => [...document.querySelectorAll('.row')].findIndex((x) => x.textContent.includes('twice'))));
  await here(w1);
  const first = await answer(p);
  await until('the login to go from the other window', async () => !(await text(w2)).includes('twice'));
  await button(w2, 'Cancel');
  await answer(q);
  const kept = (await decrypted(ben)).find((i) => i.username === 'twice').passkeys[0];
  assert.equal(bw.b64u(bw.credIdBytes(kept.credentialId)), first.id);
  await p.close(); await q.close();
});

test('passkey: "Use device or security key" hands over to the browser', async () => {
  const p = await visit(url('pk', '/plain'));
  await p.cdp('WebAuthn.enable');
  await p.cdp('WebAuthn.addVirtualAuthenticator', { options: { protocol: 'ctap2', transport: 'usb', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
  const w = await nextWindow('#pk=', () => start(p, CREATE));
  await button(w, 'Use device or security key');
  const got = await answer(p);
  assert.ok(got.id && got.id !== made.id, JSON.stringify(got));
  assert.equal(got.response.transports[0], 'usb', 'made by the browser\'s authenticator');
  await gone(w);
  await start(p, CREATE, { authenticatorSelection: { authenticatorAttachment: 'cross-platform' } }); // straight to the browser
  assert.equal((await answer(p)).response.transports[0], 'usb');
  await p.close();
}, 'Chrome');

test('lock closes everything; one password opens the vaults it fits', async () => {
  const p = await popupTab(), q = await popupTab();
  await button(p, 'lock');
  await shows(p, 'Locked:');
  await shows(q, 'Locked:');
  assert.deepEqual(Object.keys(await storage(p, 'session')).filter((k) => /key|list/.test(k)), []);
  const s = await visit(url('site'));
  await s.click('#user');
  await sleep(200);
  assert.equal(await has(s, 'bwlite-menu'), false);
  await submitLogin(s, 'ben', 'changed');
  await waitAt(s, '/welcome');
  await sleep(300);
  assert.equal(await has(s, 'bwlite-save'), false, 'nothing is offered while locked');
  await s.close();
  await q.close();
  await form(p, { 'Master password': 'nope' });
  await button(p, 'Unlock');
  await shows(p, 'Wrong master password');
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Unlock');
  await shows(p, '1 locked');
  await button(p, '1 locked');
  await form(p, { 'Master password': 'master two' });
  await button(p, 'Unlock');
  await until('both open', async () => !/\d locked/.test(await text(p)) && /logins/.test(await text(p)));
  await p.close();
});

test('Never lock survives a browser restart; without it the vaults are locked', async () => {
  let p = await popupTab();
  await p.eval(() => document.querySelector('footer input').click());
  await until('the kept keys', async () => (await storage(p, 'local')).accounts.every((a) => a.persistKey));
  await sleep(500);
  await b.quit();
  b = await chrome(process.env.CHROME, profile);
  const s = await visit(url('site'));
  await menuOf(s, '#user'); // straight from disk, before any popup
  await s.close();
  p = await popupTab();
  await shows(p, 'logins');
  await p.eval(() => document.querySelector('footer input').click());
  await until('the keys to go', async () => (await storage(p, 'local')).accounts.every((a) => !a.persistKey));
  await sleep(500);
  await b.quit();
  b = await chrome(process.env.CHROME, profile);
  p = await popupTab();
  await shows(p, 'Locked:');
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Unlock');
  await shows(p, '1 locked');
  await p.close();
}, 'Chrome');

test('removing a vault keeps you on the vault list and leaves nothing behind', async () => {
  const p = await popupTab();
  await p.eval(() => [...document.querySelectorAll('footer .link')].at(-1).click());
  const { accounts } = await storage(p, 'local');
  const casa = accounts.findIndex((a) => a.label === 'Casa');
  await button(p, 'Remove', casa);
  await button(p, 'Sure?');
  await until('one vault', async () => (await storage(p, 'local')).accounts.length === 1);
  await sleep(200);
  await shows(p, 'Order is the autofill priority');
  const left = [...Object.keys(await storage(p, 'local')), ...Object.keys(await storage(p, 'session'))].filter((k) => k.startsWith(`${accounts[casa].id}:`));
  assert.deepEqual(left, []);
  await button(p, 'Remove');
  await button(p, 'Sure?');
  await shows(p, 'Log in');
  await p.close();
});

test('a vault from version 0.2 is carried over', async () => {
  const p = await popupTab();
  await p.eval(async (a) => { await chrome.storage.local.clear(); await chrome.storage.local.set(a); }, { server: VAULT, email: ben.email, kdf: ben.kdf, protectedKey: ben.protectedKey, deviceId: 'old-device',
    tokens: { access: jwt(ben.email), refresh: jwt(ben.email), expires: Date.now() + 3600e3 }, index: 'old' });
  await reload(p);
  await shows(p, `Locked: ${ben.email}`);
  await form(p, { 'Master password': 'master one' });
  await button(p, 'Unlock');
  await shows(p, 'Careful');
  const l = await storage(p, 'local');
  assert.deepEqual([l.deviceId, l.server, l.index, l.accounts.length], ['old-device', undefined, undefined, 1]);
  await p.close();
});

// --- run -----------------------------------------------------------------------

let failed = 0;
const began = Date.now(), [launch, bin] = process.env.CHROME ? [chrome, process.env.CHROME] : [firefox, process.env.FIREFOX];
const profile = await mkdtemp(join(dir, 'profile-'));
b = await launch(bin, profile);
for (const { name, fn, only, part: of } of tests) {
  const setup = /^log in|^add a second/.test(name); // everything after needs the vaults
  if ((only && only !== b.name) || (of !== process.env.PART && !setup) || (process.env.ONLY && !name.includes(process.env.ONLY) && !setup)) continue;
  const t0 = Date.now();
  try {
    await fn();
    console.log(`ok   ${b.name}: ${name} (${Date.now() - t0} ms)`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${b.name}: ${name}\n     ${e.stack.split('\n').filter((l) => !l.includes('node:')).slice(0, 6).join('\n     ')}`);
    if (setup) break;
    Object.assign(server, { fail: null, delay: null, after: null, expired: false });
    for (const t of await b.pages()) if (t.url.includes('.example') || t.url.includes('popup.html')) await (await b.attach(t)).close();
  }
}
await b.quit();
console.log(`${b.name}, ${process.env.PART}: ${failed ? `${failed} failed` : 'all passed'} in ${((Date.now() - began) / 1000).toFixed(1)} s`);
if (b.commands?.() > 3000) console.log(`${b.name}, ${process.env.PART}: ${b.commands()} of the 4096 commands Firefox takes; split the tests further`);
if (process.env.DEBUG) console.log('commands', b.commands?.());
if (coverage) await writeFile(`${process.env.COVERAGE}.${process.env.PART}`, JSON.stringify(coverage));
await rm(dir, { recursive: true, force: true, maxRetries: 5 });
process.exit(failed ? 1 : 0);
