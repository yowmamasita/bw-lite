// Submits a release to the stores through their own APIs; run by .github/workflows/store.yml. Nothing is retried after an
// error: a submission may have gone through anyway, so look at the store's dashboard first.
//   node store.mjs firefox <extension.zip> <source.zip> <metadata.json>   env: AMO_JWT_ISSUER, AMO_JWT_SECRET
//   node store.mjs chrome <extension.zip>   env: CLIENT_ID, CLIENT_SECRET, REFRESH_TOKEN, EXTENSION_ID, PUBLISHER_ID
import { createHmac, randomUUID } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { basename } from 'node:path';
import { pathToFileURL } from 'node:url';

const ADDON_ID = JSON.parse(await readFile(new URL('manifest.json', import.meta.url), 'utf8')).browser_specific_settings.gecko.id;

async function request(what, url, options) {
  const r = await fetch(url, { signal: AbortSignal.timeout(120e3), ...options }), text = await r.text();
  if (!r.ok) throw new Error(`${what} failed (${r.status}): ${text.slice(0, 2000)}`);
  return JSON.parse(text);
}

// Calls check every `interval` ms until it returns something, for at most 5 minutes.
async function poll(what, check, interval) {
  for (const end = Date.now() + 300e3; Date.now() < end;) {
    const done = await check();
    if (Date.now() >= end) break; // too late to act on
    if (done) return done;
    await new Promise((resolve) => setTimeout(resolve, interval));
  }
  throw new Error(`${what} is still not finished after 5 minutes; check the store's dashboard`);
}

const file = async (path) => new File([await readFile(path)], basename(path));
const form = (fields) => { const f = new FormData(); for (const [k, v] of Object.entries(fields)) f.set(k, v); return f; };

// https://mozilla.github.io/addons-server/topics/api/addons.html
export async function firefox(zip, source, metadata, { AMO_JWT_ISSUER: iss, AMO_JWT_SECRET: secret }, interval = 1000) {
  const API = 'https://addons.mozilla.org/api/v5/addons/', part = (x) => Buffer.from(JSON.stringify(x)).toString('base64url');
  const amo = (what, path, method, body) => {
    const iat = Math.floor(Date.now() / 1000); // a fresh token per call: they last 5 minutes at most
    const unsigned = `${part({ alg: 'HS256', typ: 'JWT' })}.${part({ iss, jti: randomUUID(), iat, exp: iat + 240 })}`;
    const token = `${unsigned}.${createHmac('sha256', secret).update(unsigned).digest('base64url')}`;
    return request(what, API + path, { method, headers: { Authorization: `JWT ${token}`, Accept: 'application/json',
      ...(typeof body === 'string' && { 'Content-Type': 'application/json' }) }, body });
  };
  const files = { upload: await file(zip), source: await file(source) }; // read both before anything is sent
  const { uuid } = await amo('Upload', 'upload/', 'POST', form({ channel: 'listed', upload: files.upload }));
  const checked = await poll('Validation', async () => {
    const u = await amo('Validation', `upload/${uuid}/`, 'GET');
    return u.processed && u;
  }, interval);
  if (!checked.valid) throw new Error(`Validation failed: ${JSON.stringify(checked.validation, null, 2)}`);
  const addon = `addon/${encodeURIComponent(ADDON_ID)}/`;
  const { version } = await amo('Submission', addon, 'PUT', JSON.stringify({ ...metadata, version: { ...metadata.version, upload: uuid } }));
  await amo(`Version ${version.id} is submitted, but adding its source`, `${addon}versions/${version.id}/`, 'PATCH', form({ source: files.source }));
  return `Submitted to Firefox Add-ons: ${version.edit_url}`;
}

// https://developer.chrome.com/docs/webstore/using-api
export async function chrome(zip, env, interval = 2000) {
  const body = await readFile(zip), API = 'https://chromewebstore.googleapis.com';
  const item = `v2/publishers/${env.PUBLISHER_ID}/items/${env.EXTENSION_ID}`;
  const { access_token } = await request('Chrome Web Store login', 'https://oauth2.googleapis.com/token', { method: 'POST',
    body: new URLSearchParams({ grant_type: 'refresh_token', client_id: env.CLIENT_ID, client_secret: env.CLIENT_SECRET, refresh_token: env.REFRESH_TOKEN }) });
  const headers = { Authorization: `Bearer ${access_token}` };
  let { uploadState } = await request('Upload', `${API}/upload/${item}:upload`, { method: 'POST', body,
    headers: { ...headers, 'X-Goog-Upload-Protocol': 'raw', 'X-Goog-Upload-File-Name': 'extension.zip' } });
  const busy = (state) => /IN_PROGRESS$/.test(state); // the docs also call it UPLOAD_IN_PROGRESS
  if (busy(uploadState)) uploadState = await poll('Upload', async () => {
    await new Promise((resolve) => setTimeout(resolve, interval));
    const { lastAsyncUploadState: state } = await request('Upload status', `${API}/${item}:fetchStatus`, { headers });
    return !busy(state) && (state || 'unknown');
  }, 0);
  if (uploadState !== 'SUCCEEDED') throw new Error(`Upload ended as ${uploadState}`);
  const { state } = await request('Publishing', `${API}/${item}:publish`, { method: 'POST',
    headers: { ...headers, 'Content-Type': 'application/json' }, body: JSON.stringify({ publishType: 'DEFAULT_PUBLISH' }) });
  if (state === 'REJECTED' || state === 'CANCELLED') throw new Error(`Publishing ended as ${state}`);
  return `Submitted to the Chrome Web Store: ${state}`;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [store, zip, source, metadata] = process.argv.slice(2);
  const needs = { firefox: ['AMO_JWT_ISSUER', 'AMO_JWT_SECRET'], chrome: ['CLIENT_ID', 'CLIENT_SECRET', 'REFRESH_TOKEN', 'EXTENSION_ID', 'PUBLISHER_ID'] }[store];
  if (!needs || !zip || (store === 'firefox' && !metadata)) throw new Error('usage: see the top of store.mjs');
  const missing = needs.filter((k) => !process.env[k]);
  if (missing.length) throw new Error(`Not set: ${missing.join(', ')}`);
  console.log(store === 'firefox' ? await firefox(zip, source, JSON.parse(await readFile(metadata, 'utf8')), process.env) : await chrome(zip, process.env));
}
