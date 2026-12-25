// Service worker: passkey requests, the toolbar badge, the autofill shortcut, the in-page login menu and the
// "save this login?" offer. It reads the vaults the popup has opened (session storage); writing stays in the
// extension-owned save confirmation and passkey windows.
import * as bw from './bw.js';
import { fillTab } from './autofill.js';
import { withStateLock } from './coord.js';

const local = chrome.storage.local, session = chrome.storage.session, td = new TextDecoder();
const http = (url) => /^https?:\/\//i.test(url || '');
const https = (url) => /^https:\/\//i.test(url || '');
const accountId = (id) => typeof id === 'string' && /^[\w-]{1,64}$/.test(id);
const requestId = (id) => typeof id === 'string' && id.length > 0 && id.length < 200;

// --- vault state, cached until anything in storage changes -------------------

let state, building, stateVersion = 0, usedWrite = Promise.resolve();
// One build shared by every caller: a storage change has every tab's badge ask at once.
async function vault() {
  return state || (building ??= build().finally(() => (building = null)));
}
async function build() {
  const version = stateVersion;
  const stored = await local.get(['accounts', 'used', 'neverSave']);
  const seen = new Set();
  const accounts = Array.isArray(stored.accounts) ? stored.accounts.filter((a) => accountId(a?.id) && !seen.has(a.id) && seen.add(a.id)) : [];
  const used = stored.used && typeof stored.used === 'object' ? stored.used : {};
  const neverSave = Array.isArray(stored.neverSave) ? stored.neverSave.filter((h) => typeof h === 'string') : [];
  const s = await session.get(accounts.flatMap((a) => [`${a.id}:key`, `${a.id}:list`]));
  const validSessionKey = (key) => {
    try { return typeof key === 'string' && bw.unb64(key).length === 64; } catch { return false; }
  };
  const items = [];
  let open = 0;
  for (const a of accounts) {
    let list = s[`${a.id}:list`];
    if (list && !validSessionKey(s[`${a.id}:key`])) {
      // A list without its key is a stale half of a lock/removal. Never expose it.
      await session.remove([`${a.id}:list`, `${a.id}:key`]).catch(() => {});
      list = null;
    }
    try {
      let parsed;
      if (!list && a.persistKey) { // Never lock, browser restarted: open the encrypted list as the popup would
        list = await withStateLock(async () => {
          // A popup can lock or remove this account while decrypt is suspended.
          // Re-read the account under the same lock and publish only while its
          // current persisted key still authorizes the restore.
          const latest = (await local.get('accounts')).accounts?.find((x) => x?.id === a.id);
          if (!latest?.persistKey || latest.persistKey !== a.persistKey || stateVersion !== version) return null;
          const current = await session.get([`${a.id}:key`, `${a.id}:list`]);
          if (validSessionKey(current[`${a.id}:key`]) && current[`${a.id}:list`]) return current[`${a.id}:list`];
          const { [`${a.id}:index4`]: index } = await local.get(`${a.id}:index4`);
          if (!index) return null;
          const persistKey = bw.unb64(latest.persistKey);
          if (persistKey.length !== 64) throw new Error('bad persisted vault key');
          const text = td.decode(await bw.decrypt(index, persistKey));
          parsed = JSON.parse(text);
          if (!Array.isArray(parsed)) throw new Error('cached list is not an array');
          const currentLatest = (await local.get('accounts')).accounts?.find((x) => x?.id === a.id);
          if (currentLatest?.persistKey !== latest.persistKey || stateVersion !== version) return null;
          await session.set({ [`${a.id}:list`]: text, [`${a.id}:key`]: latest.persistKey });
          return text;
        });
      }
      if (list) {
        parsed ||= JSON.parse(list);
        if (!Array.isArray(parsed)) throw new Error('cached list is not an array');
        open++, items.push(...parsed.filter((i) => i && Array.isArray(i.uris) && i.uris.every((u) => typeof u === 'string')
          && (!i.passkeys || Array.isArray(i.passkeys))).map((i) => ({ ...i, a: a.id })));
      }
    } catch (e) {
      console.warn('Skipping corrupt cached vault', a.id, e);
      await session.remove([`${a.id}:list`, `${a.id}:key`]).catch(() => {});
    }
  }
  // Recheck the session snapshot while holding the same lock as popup lock and
  // removal. A key/list can be revoked after the first read but before this
  // state is published; in that case discard the build and retry.
  const stable = await withStateLock(async () => {
    if (version !== stateVersion) return false;
    const rawLatest = (await local.get('accounts')).accounts;
    const seenLatest = new Set();
    const latestAccounts = Array.isArray(rawLatest) ? rawLatest.filter((a) => accountId(a?.id) && !seenLatest.has(a.id) && seenLatest.add(a.id)) : [];
    if (!Array.isArray(latestAccounts) || latestAccounts.length !== accounts.length
      || accounts.some((a, i) => latestAccounts[i]?.id !== a.id || latestAccounts[i]?.persistKey !== a.persistKey)) return false;
    const current = await session.get(accounts.flatMap((a) => [`${a.id}:key`, `${a.id}:list`]));
    return accounts.every((a) => current[`${a.id}:key`] === s[`${a.id}:key`] && current[`${a.id}:list`] === s[`${a.id}:list`]);
  });
  if (!stable) return build();
  const eq = await local.get(accounts.map((a) => `${a.id}:eq`));
  const rank = (id) => accounts.findIndex((a) => a.id === id);
  if (version !== stateVersion) return build();
  const equiv = new Map(accounts.map((a) => [a.id, bw.equivalents(eq[`${a.id}:eq`])]))
  return (state = { accounts, used, neverSave, items, open, equiv, rank });
}
const forSite = (v, url) => bw.forSite(v.items, url, (i) => v.equiv.get(i.a), v.rank, v.used);
const markUsed = (i) => {
  const job = usedWrite.catch(() => {}).then(async () => {
    const { accounts = [], used = {} } = await local.get(['accounts', 'used']);
    if (!accounts.some((a) => a?.id === i.a)) return false;
    await local.set({ used: { ...(used && typeof used === 'object' ? used : {}), [`${i.a}:${i.id}`]: Date.now() } });
    return true;
  });
  usedWrite = job.catch(() => {});
  return job;
};

// --- badge: number of logins for the tab's page --------------------------------

async function badge(tabId, url) {
  const n = http(url) ? forSite(await vault(), url).length : 0;
  await chrome.action.setBadgeText({ tabId, text: n ? String(n) : '' }).catch(() => {});
}
let redraw;
chrome.storage.onChanged.addListener((changes, area) => {
  const relevant = area === 'local' || Object.keys(changes).some((k) => /:key$|:list$/.test(k));
  if (!relevant) return; // save/passkey hand-off records do not change the cached vault
  if (area === 'local' && Object.keys(changes).join() === 'used') { // a fill's timestamp only reorders: no rebuild, no redraw
    const used = changes.used.newValue;
    if (state) state.used = used && typeof used === 'object' ? used : {};
    return;
  }
  state = null;
  stateVersion++;
  clearTimeout(redraw);
  redraw = setTimeout(async () => (await chrome.tabs.query({})).forEach((t) => badge(t.id, t.url)), 300);
});
chrome.action.setBadgeBackgroundColor({ color: '#555' });

// A check that this login's vault stays open with the same key and no sync changed or removed the login.
async function stillOpen(item) {
  const name = `${item.a}:key`, { [name]: key } = await session.get(name), was = JSON.stringify(item);
  return async () => !!key && (await session.get(name))[name] === key
    && JSON.stringify((await vault()).items.find((i) => i.a === item.a && i.id === item.id)) === was;
}

// --- autofill shortcut (Ctrl/Cmd+Shift+L): the top login, as the popup's highlighted Fill -------------

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== 'autofill' || !http(tab?.url)) return;
  const v = await vault();
  const items = forSite(v, tab.url).filter((i) => !i.reprompt); // re-prompt logins need the master password, in the popup
  if (!items.length) return chrome.action.openPopup().catch(() => {}); // locked or nothing saved: show why
  const [item] = items;
  // it only holds a passkey: the next login may be someone else's, so ask in the popup
  if (!item.password && item.passkeys && items.length > 1) return chrome.action.openPopup().catch(() => {});
  const open = await stillOpen(item);
  const code = item.totp ? (await bw.totp(item.totp).catch(() => null))?.code || null : null;
  if (await fillTab(tab.id, item, v.equiv.get(item.a), code, open)) await markUsed(item);
});

// --- save offers: remembered per tab when a login is submitted, offered once the page has moved on -----------

// session storage pending:<tabId> -> { at, username, url, origin, offer? }: the service worker is stopped when idle,
// often between the two steps of a two-step login
// What is offered (the table in test.mjs has a row for each case); anything else is offered nothing:
// - A click that only showed or hid the password is no submission.
// - The latest submission counts. One that is unfinished or unclear takes back what an earlier one would have offered;
//   an offer that is on the screen already is the user's to answer, except that an unclear or newer one replaces it.
// - Who: the username sent along, or the one of the step before (60 s, same site). Once a password was sent it is forgotten,
//   as the next one may be a second try or, from an account chooser, someone else's; unless that one is the same or goes on from it.
// - Old and new password together: only logins with that old password, and that username if there is one, can be updated.
// - A password saved already is not offered, nor one BW Lite filled in. With no username beside it that means saved for any login of the site.
// - Digits are taken for a one-time code once any password was sent, or where the saved one is no PIN.
// One at a time and before the navigation they cause: each one builds on what the last left behind.
let submitting = Promise.resolve();
const digits = (s) => /^\d+$/.test(s);
async function submitted({ tab: { id: tabId, url: tabUrl }, frameId, url }, credentials) {
  if (!credentials || typeof credentials !== 'object') return;
  let { username, password, href, guess, unsure, unfinished, onlyShown, old: current } = credentials;
  if (!Number.isInteger(tabId) || !http(url) || typeof username !== 'string' || typeof password !== 'string') return;
  let page;
  try { page = new URL(url); } catch { return; }
  const now = Date.now(), origin = page.origin, key = `pending:${tabId}`;
  const { [key]: old } = await session.get(key);
  const prev = old && now - old.at <= 60e3 && old.origin === origin ? old : null;
  // Not sent after all: what follows may go on from it, but it is not offered. Unless the same one was sent before.
  if (onlyShown) return prev?.offer && !prev.again ? session.set({ [key]: { ...prev, shown: true } }) : undefined;
  // Unclear whose or what this password is: offer nothing rather than the wrong thing.
  // a password was sent a moment ago, also on another address of the site
  const sent = !!(old && now - old.at <= 60e3 && (old.offer || old.sent) && bw.baseDomain(new URL(old.origin).hostname) === bw.baseDomain(page.hostname));
  const unclear = async () => { await dropOffers(tabId); await session.set({ [key]: { at: now, username: '', url, origin, unsure: true, sent: sent || !!password } }); };
  const changing = current && current !== password; // and not a new password typed twice
  // typed on after a click on "show password", or all the same again
  const more = prev?.offer && password.startsWith(prev.offer.password);
  if (unsure || (password && !username && !changing && (prev?.unsure || (prev?.offer && !more)))) return unclear();
  if (!password) {
    if (unfinished && prev?.offer) return session.set({ [key]: { at: now, username: '', url, origin, unsure: true, sent } });
    if (!username) return;
    // The code after a password, sent with the username still on the page or taken for one: the offer stands.
    if (prev?.offer && username === prev.username) return session.set({ [key]: { ...prev, at: now } });
    // Digits from a field nothing names: a code, or another account's number.
    if ((prev?.offer || prev?.unsure) && guess && /^\d{4,10}$/.test(username)) return session.set({ [key]: { ...prev, at: now, unsure: true } });
    return session.set({ [key]: { at: now, username, url, origin, sent } }); // username step of a two-step login
  }
  const named = !!username;
  if (!prev?.offer || more) username ||= prev?.username || '';
  const v = await vault();
  if (!v.open || v.neverSave.includes(new URL(url).hostname)) return session.set({ [key]: { at: now, username: '', url, origin, unsure: true, sent: true } });
  const logins = forSite(v, url);
  const lower = username.toLowerCase();
  // A change-password form names its login by the old password. Without that or a username it could be any login's.
  const same = logins.filter((i) => (username || changing) && (!username || i.username.toLowerCase() === lower) && (!changing || i.password === current));
  if (changing && !same.length) return unclear(); // an old password that isn't saved for whoever the form names
  const known = named ? logins.filter((i) => i.username.toLowerCase() === lower) : changing ? [] : logins;
  if (known.some((i) => i.password === password) || (!username && !same.length && logins.length)) {
    // e.g. the right password after a wrong one that is still being offered
    await dropOffers(tabId);
    return session.set({ [key]: { at: now, username: '', url, origin, unsure: true, sent: true } });
  }
  // Some sites mask a one-time code without saying what it is.
  if (digits(password) && ((sent && !more) || (!changing && (prev?.unsure || !username)) || same.some((i) => !digits(i.password)))) return unclear();
  const can = same.filter((i) => i.edit !== false); // the others are read-only: shared by an organization
  if (same.length && !can.length) return unclear();
  const offer = can.length ? { kind: 'update', a: can[0].a, id: can[0].id, username: can[0].username,
    choices: can.map((i) => ({ a: i.a, id: i.id, name: i.name, username: i.username, uris: i.uris, rev: i.rev })) } : { kind: 'add', username };
  await dropOffers(tabId, { ...offer, password }); // this one is newer
  // domain: sign-in often lands on another subdomain (login.example.com -> app.example.com)
  const again = !!prev?.offer && !prev.shown && prev.offer.password === password;
  await session.set({ [key]: { at: now, username, url, origin, again, named, offer: { ...offer, password, origin, domain: bw.baseDomain(page.hostname) } } });
  // a single-page app may have moved on before this was stored; onUpdated then found nothing to offer
  const from = frameId === 0 ? href : tabUrl; // where the tab was; a frame knows only its own address
  const tab = typeof from === 'string' && await chrome.tabs.get(tabId).catch(() => null);
  // after what this tab has sent since: that this was only a click on Show, or a newer password
  if (tab?.status === 'complete' && tab.url && tab.url !== from) submitting = submitting.catch(() => {}).then(() => offerNow(tabId, tab)).catch(() => {});
}
chrome.tabs.onUpdated.addListener(async (tabId, info, tab) => {
  if (info.url || info.status === 'complete') badge(tabId, tab.url);
  // loaded, or a single-page app moved to another URL
  if (!(info.status === 'complete' || (info.url && tab.status === 'complete'))) return;
  await (submitting = submitting.catch(() => {}).then(async () => { // in turn: a submission must not change what this reads
    await forgetOffer(tabId, (key, offer) => offer.expires <= Date.now()); // left behind by a page that is gone
    await offerNow(tabId, tab);
  }));
});
// Where the tab is by now: another page may have been passed on the way, on another site too.
async function offerNow(tabId, tab) {
  const now = await chrome.tabs.get(tabId).catch(() => null);
  if (now?.status !== 'loading') await offerSave(tabId, now?.url ? now : tab);
}
async function offerSave(tabId, tab) {
  const name = `pending:${tabId}`;
  const p = await withStateLock(async () => {
    const { [name]: pending } = await session.get(name);
    if (pending?.shown) { // only looked at: what is left is a username from the step before, not one beside that password
      const { at, url, origin, named } = pending;
      await session.set({ [name]: { at, username: named ? '' : pending.username, url, origin } });
      return null;
    }
    // offered once, or dropped; a password on its own after it may be a second try or, from an account chooser, someone else's
    if (pending?.offer) await session.set({ [name]: { at: pending.at, username: '', url: pending.url, origin: pending.origin, unsure: true, sent: true } });
    return pending;
  });
  if (!p?.offer) return;
  if (Date.now() - p.at > 60e3) return;
  let current;
  try { current = new URL(tab.url); } catch { return; }
  if (!http(tab.url) || bw.baseDomain(current.hostname) !== p.offer.domain) return;
  const key = crypto.randomUUID();
  await forgetOffer(tabId); // its bar is replaced
  await session.set({ [`save:${key}`]: { ...p.offer, tabId, expires: Date.now() + 60e3 }, [`bar:${tabId}`]: key });
  chrome.tabs.sendMessage(tabId, { bwliteBar: key }, { frameId: 0 }).catch(() => session.remove(`save:${key}`));
}
// Every offer of a tab, its bar and a window reviewing one; not those for this same login, if given.
async function dropOffers(tabId, but) {
  const what = (o) => JSON.stringify([o.kind, o.username, o.password, o.choices?.map((c) => [c.a, c.id])]), same = (r) => but && what(r) === what(but);
  const offers = Object.entries(await session.get(null)).filter(([k, r]) => k.startsWith('save:') && r?.tabId === tabId && !same(r)).map(([k]) => k);
  if (!offers.length) return;
  await session.remove(offers);
  chrome.tabs.sendMessage(tabId, { bwliteBar: false }, { frameId: 0 }).catch(() => {});
}
// bar:<tabId> is the offer that tab's save bar shows. Its password goes with the bar, unless its window is open.
async function forgetOffer(tabId, onlyIf = () => true) {
  const name = `bar:${tabId}`, { [name]: key } = await session.get(name);
  if (!key) return;
  const { [`save:${key}`]: offer } = await session.get(`save:${key}`);
  if (offer && !onlyIf(key, offer)) return;
  await session.remove(offer?.opened ? name : [name, `save:${key}`]);
}
// The bar was dismissed, ran out or left with its page. Nobody could read one shown for a moment on a page that was only
// passed through (a redirect after signing in), so that offer waits for the next page.
async function barGone(tabId, key, left) {
  const saved = `save:${key}`, name = `pending:${tabId}`, s = await session.get([saved, name]), offer = s[saved];
  if (left && offer?.tabId === tabId && !offer.opened && !s[name]?.offer && !(s[name]?.at > offer.expires - 60e3) && Date.now() - (offer.expires - 60e3) < 3000) {
    const { tabId: _, expires, ...rest } = offer;
    await session.set({ [name]: { at: Date.now(), username: '', url: offer.origin, origin: offer.origin, offer: rest } });
    if (!await chrome.tabs.get(tabId).catch(() => null)) await session.remove(name); // it left because the tab was closed
  }
  await forgetOffer(tabId, (k) => k === key);
}
chrome.tabs.onRemoved.addListener((tabId) => { session.remove(`pending:${tabId}`); forgetOffer(tabId); });

// The page bar only asks for review. The offer itself stays in session storage
// and is opened in an extension window after Chrome authenticates the sender's
// tab and origin. This keeps the password out of a web-accessible iframe.
async function openSave(key, sender) {
  if (!requestId(key) || !sender?.tab || !Number.isInteger(sender.tab.id) || sender.frameId !== 0
    || typeof sender.url !== 'string' || !http(sender.url)) {
    return { fallback: true };
  }
  let page;
  try { page = new URL(sender.url); } catch { return { fallback: true }; }
  if (typeof sender.origin === 'string' && sender.origin !== page.origin) return { fallback: true };
  let current;
  try { current = await chrome.tabs.get(sender.tab.id); } catch { return { fallback: true }; }
  let currentOrigin;
  try { currentOrigin = new URL(current?.url || '').origin; } catch { return { fallback: true }; }
  if (current?.id !== sender.tab.id || currentOrigin !== page.origin) return { fallback: true };
  const keyName = `save:${key}`;
  const offer = await withStateLock(async () => {
    const stored = await session.get(keyName);
    const offer = stored[keyName];
    if (!offer || offer.opened || offer.tabId !== sender.tab.id || offer.domain !== bw.baseDomain(page.hostname)
      || !Number.isFinite(offer.expires) || offer.expires <= Date.now()) return null;
    await session.set({ [keyName]: { ...offer, opened: true } });
    return offer;
  });
  if (!offer) return { fallback: true };
  try {
    await openWindow('save', key, 240); // not under the lock: see openWindow
    return { opened: true };
  } catch {
    await session.set({ [keyName]: offer });
    return { fallback: true };
  }
}

// A BW Lite window for the hand-off `${kind}:${key}`. Closing it with its X must drop the hand-off (a password, or a request
// that keeps its tab busy), and Firefox doesn't finish what a closing page starts.
// In Firefox create() never settles for a window that is closed while it is being made; `opening` covers those.
const opening = new Set();
async function openWindow(kind, key, height) {
  const handoff = `${kind}:${key}`;
  opening.add(handoff);
  const w = await chrome.windows.create({ url: `popup.html#${kind}=${key}`, type: 'popup', width: 410, height }).finally(() => opening.delete(handoff));
  if (!w) return;
  await session.set({ [`window:${w.id}`]: handoff });
  await chrome.windows.get(w.id).catch(() => windowClosed(w.id)); // closed before that was stored
}
async function windowClosed(id) {
  const name = `window:${id}`, { [name]: handoff } = await session.get(name);
  if (handoff) return session.remove(name).then(() => dropHandoff(handoff));
  const stuck = [...opening];
  if (!stuck.length) return;
  await new Promise((resolve) => setTimeout(resolve, 1000)); // one that is merely slow has its tab by then
  const tabs = await chrome.tabs.query({});
  for (const h of stuck) if (opening.has(h) && !tabs.some((t) => t.url?.endsWith(`#${h.replace(':', '=')}`))) opening.delete(h), await dropHandoff(h);
}
async function dropHandoff(handoff) {
  const { [handoff]: r } = await session.get(handoff);
  await session.remove(handoff);
  // closed too early for the window itself to tell the page (which ignores a second answer)
  if (r && handoff.startsWith('pk:')) chrome.tabs.sendMessage(r.tabId, { bwliteRes: r.id, error: { name: 'NotAllowedError', message: 'Cancelled' } },
    r.documentId ? { documentId: r.documentId } : { frameId: 0 }).catch(() => {});
}
chrome.windows.onRemoved.addListener(windowClosed);

// --- messages from inpage.js / bridge.js -----------------------------------------------

// WebAuthn says to ignore unknown transports and descriptors of an unknown type (popup.js ids() skips those).
const validDescriptor = (d) => d && typeof d === 'object' && typeof d.id === 'string' && d.id.length > 0 && d.id.length < 1000
  && (d.transports === undefined || Array.isArray(d.transports) && d.transports.every((t) => typeof t === 'string'));
const supportedPasskeyOptions = (kind, o) => {
  // Every passkey here is a user-verified platform discoverable key, so timeout, userVerification and residentKey
  // are always satisfiable and unknown extensions are ignored, as WebAuthn allows. Only a request that insists on a
  // security key or enterprise attestation goes to the browser.
  if (o.authenticatorSelection?.authenticatorAttachment === 'cross-platform' || o.attestation === 'enterprise') return false;
  return kind === 'get' || kind === 'create';
};
const validPasskeyOptions = (kind, o) => {
  if (!o || typeof o !== 'object' || typeof o.challenge !== 'string' || !o.challenge.length || o.challenge.length > 16384) return false; // Google sends ~1.7k chars
  if (!supportedPasskeyOptions(kind, o)) return false;
  if (kind === 'create') return o.rp && typeof o.rp === 'object' && typeof o.rp.name === 'string' && o.rp.name.length < 1000
    && (o.rp.id === undefined || (typeof o.rp.id === 'string' && o.rp.id.length > 0))
    && o.user && typeof o.user === 'object' && typeof o.user.id === 'string' && o.user.id.length > 0 && typeof o.user.name === 'string'
    // an empty list means ES256 and RS256; params of an unknown type are ignored
    && Array.isArray(o.pubKeyCredParams) && o.pubKeyCredParams.every((p) => p && typeof p === 'object' && Number.isInteger(p.alg))
    && (!o.pubKeyCredParams.length || o.pubKeyCredParams.some((p) => p.alg === -7 && (p.type ?? 'public-key') === 'public-key'))
    && (!o.excludeCredentials || (Array.isArray(o.excludeCredentials) && o.excludeCredentials.every(validDescriptor)));
  return kind === 'get' && (o.rpId === undefined || (typeof o.rpId === 'string' && o.rpId.length > 0))
    && (!o.allowCredentials || (Array.isArray(o.allowCredentials) && o.allowCredentials.every(validDescriptor)));
};

chrome.runtime.onMessage.addListener((m, sender, reply) => {
  const senderOrigin = (() => {
    if (!sender?.tab || !Number.isInteger(sender.tab.id) || typeof sender.origin !== 'string' || typeof sender.url !== 'string') return false;
    try { return new URL(sender.url).origin === sender.origin; } catch { return false; }
  })();
  const job = m?.bwliteReq
    ? requestId(m.bwliteReq) && (m.kind === 'create' || m.kind === 'get') && validPasskeyOptions(m.kind, m.options)
      && senderOrigin
      ? passkey(m, sender).catch(() => ({ bwliteRes: m.bwliteReq, fallback: true }))
      : Promise.resolve({ bwliteRes: m.bwliteReq, fallback: true })
    : m?.bwliteMenu === true && sender.tab && http(sender.url) ? menu(sender)
    : typeof m?.bwliteFillKey === 'string' && m.bwliteFillKey.length < 200 && sender.tab && http(sender.url) ? fillFromMenu(m.bwliteFillKey, sender)
    : m?.bwliteSubmit && sender.tab ? (submitting = submitting.then(() => submitted(sender, m.bwliteSubmit)).catch(() => {})).then(() => null)
    : typeof m?.bwliteSaveDrop === 'string' && sender.tab && sender.frameId === 0 ? (submitting = submitting.then(() => barGone(sender.tab.id, m.bwliteSaveDrop, m.left)).catch(() => {})).then(() => null)
    : requestId(m?.bwliteAbort) && senderOrigin ? abortPasskey(m.bwliteAbort, sender.tab.id).then(() => null)
    : typeof m?.bwliteSaveOpen === 'string' ? openSave(m.bwliteSaveOpen, sender)
    : m?.bwliteUsed && typeof m.bwliteUsed.a === 'string' && m.bwliteUsed.a.length < 65
      && typeof m.bwliteUsed.id === 'string' && m.bwliteUsed.id.length < 200 ? markUsed(m.bwliteUsed)
    : null;
  if (!job) return;
  job.then(reply, () => reply(null));
  return true;
});

// The menu sees usernames and names only; the password goes out on a click, to the frame whose URL matches.
async function menu(sender) {
  if (!http(sender.url)) return [];
  const v = await vault();
  const multi = v.accounts.length > 1;
  return forSite(v, sender.url).filter((i) => !i.reprompt).slice(0, 8).map((i) => ({
    k: `${i.a}:${i.id}`, username: i.username, name: multi ? `${i.name} · ${v.accounts.find((a) => a.id === i.a)?.label}` : i.name,
  }));
}

async function fillFromMenu(k, sender) {
  const v = await vault();
  const item = v.items.find((i) => `${i.a}:${i.id}` === k);
  if (!item || item.reprompt || !http(sender.url) || !bw.matches(item, sender.url, v.equiv.get(item.a))) return null;
  const open = await stillOpen(item);
  const code = item.totp ? (await bw.totp(item.totp).catch(() => null))?.code || null : null;
  if (!await open()) return null;
  return { username: item.username, password: item.password, code };
}

// --- passkeys: check the request and open a BW Lite window for it; that window (popup.js passkeyView) answers the
// page directly. The origin comes from Chrome (sender.origin), never from the page.

// The page gave up on a request: dropping the hand-off closes its window. One that isn't stored yet never will be.
const aborted = new Set();
const abortPasskey = (id, tabId) => withStateLock(async () => {
  const [name] = Object.entries(await session.get(null)).find(([k, r]) => k.startsWith('pk:') && r?.tabId === tabId && r.id === id) || [];
  if (name) await session.remove(name);
  else aborted.add(id);
});

async function passkey({ bwliteReq, kind, options: o }, { origin, url, tab, documentId }) {
  const fallback = { bwliteRes: bwliteReq, fallback: true };
  let page;
  try { page = new URL(origin); } catch { return fallback; }
  const host = page.hostname.toLowerCase();
  const requested = (kind === 'create' ? o.rp?.id : o.rpId) || host;
  if (typeof requested !== 'string' || !requested || /[\s\/?#@:]/.test(requested)) return fallback;
  let rpId;
  try { rpId = new URL(`https://${requested}`).hostname.toLowerCase().replace(/\.$/, ''); } catch { return fallback; }
  // rpId must be the page's host, a registrable-domain suffix or a related origin, never a public suffix.
  if (page.origin !== origin || !https(origin)
    || (bw.isPublicSuffix(rpId) && !(host === 'localhost' && rpId === 'localhost'))) return fallback;
  if (!(host === rpId || host.endsWith(`.${rpId}`)) && !(await relatedOrigins(rpId, origin))) return fallback;
  if (!(await mayAnswer(kind, rpId))) return fallback;
  const key = crypto.randomUUID();
  // One window per tab; the lock makes check-and-set atomic against a page firing many requests at once. The window
  // closes itself at `expires` (page.js uses the same clamp plus slack), so a stale record frees the tab.
  const busy = await withStateLock(async () => {
    if (aborted.delete(bwliteReq)) return 'aborted';
    if (Object.entries(await session.get(null)).some(([k, r]) => k.startsWith('pk:') && r?.tabId === tab.id && r.expires > Date.now())) return true;
    await session.set({ [`pk:${key}`]: { id: bwliteReq, kind, options: o, origin, url, rpId, tabId: tab.id, documentId,
      expires: Date.now() + Math.min(Math.max(Number(o.timeout) || 300e3, 60e3), 600e3) } });
  });
  if (busy) return { bwliteRes: bwliteReq, error: { name: 'NotAllowedError', message: 'A passkey request is already pending' } };
  try {
    await openWindow('pk', key, 320);
  } catch (e) {
    await session.remove(`pk:${key}`);
    throw e;
  }
  return null;
}

// e.g. www.facebook.com signing in with rpId accounts.meta.com, allowed by https://accounts.meta.com/.well-known/webauthn
async function relatedOrigins(rpId, origin) {
  try {
    const r = await fetch(`https://${rpId}/.well-known/webauthn`, { credentials: 'omit', referrerPolicy: 'no-referrer', redirect: 'error' });
    return r.ok && bw.relatedOrigin(await r.json(), origin);
  } catch { return false; }
}

// No vaults: leave passkeys to the browser. Sign-in: skip the window when every vault is open and none has a
// passkey for the site (e.g. it wants a security key).
async function mayAnswer(kind, rpId) {
  const v = await vault();
  if (kind === 'create' || !v.accounts.length) return v.accounts.length > 0;
  return v.open < v.accounts.length || v.items.some((i) => i.passkeys?.some((p) => typeof p.rpId === 'string' && p.rpId.toLowerCase() === rpId));
}
