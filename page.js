// Runs in the page itself (MAIN world) so it can wrap navigator.credentials. Passkey requests go to BW Lite via
// bridge.js; the answer is a credential, an error, or "fallback" to hand the call to the browser's own passkey UI.
(() => {
  const c = navigator.credentials;
  if (!c || !window.PublicKeyCredential) return;
  const native = { create: c.create.bind(c), get: c.get.bind(c) };
  const bytes = (b) => (ArrayBuffer.isView(b) ? new Uint8Array(b.buffer, b.byteOffset, b.byteLength) : new Uint8Array(b));
  const b64u = (b) => btoa(String.fromCharCode(...bytes(b))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
  const buf = (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), (ch) => ch.charCodeAt(0)).buffer;
  const toJSON = (v) => (v instanceof ArrayBuffer || ArrayBuffer.isView(v) ? b64u(v)
    : Array.isArray(v) ? v.map(toJSON)
    : v && typeof v === 'object' ? Object.fromEntries(Object.entries(v).map(([k, x]) => [k, toJSON(x)])) : v);
  // writable: @github/webauthn-json assigns its own credential.toJSON, which throws on a read-only property
  const props = (o) => Object.fromEntries(Object.entries(o).map(([k, value]) => [k, { value, enumerable: true, writable: true, configurable: true }]));

  // Objects with the real prototypes, so `instanceof PublicKeyCredential` holds; own values shadow the native getters.
  function credential(j) {
    const r = j.response;
    const response = r.attestationObject
      ? Object.create(AuthenticatorAttestationResponse.prototype, props({
        clientDataJSON: buf(r.clientDataJSON), attestationObject: buf(r.attestationObject), getTransports: () => r.transports,
        getAuthenticatorData: () => buf(r.authenticatorData), getPublicKey: () => buf(r.publicKey), getPublicKeyAlgorithm: () => r.publicKeyAlgorithm,
      }))
      : Object.create(AuthenticatorAssertionResponse.prototype, props({
        clientDataJSON: buf(r.clientDataJSON), authenticatorData: buf(r.authenticatorData), signature: buf(r.signature),
        userHandle: r.userHandle ? buf(r.userHandle) : null,
      }));
    return Object.create(PublicKeyCredential.prototype, props({
      id: j.id, rawId: buf(j.rawId), type: j.type, authenticatorAttachment: j.authenticatorAttachment, response,
      getClientExtensionResults: () => j.clientExtensionResults, toJSON: () => j,
    }));
  }

  // Aborting (the user picked another way to sign in) closes the BW Lite window, so the site can ask again.
  const ask = (kind, publicKey, signal) => new Promise((resolve, reject) => {
    const id = crypto.randomUUID();
    const stop = () => (removeEventListener('message', on), clearTimeout(t), signal?.removeEventListener('abort', aborted));
    const done = (r) => (stop(), resolve(r));
    const aborted = () => (stop(), postMessage({ bwliteAbort: id }, '*'), reject(signal.reason));
    const on = (e) => e.source === window && e.data?.bwliteRes === id && done(e.data);
    // background.js gives the window the same clamped deadline; the 5 s slack lets the window's answer arrive first
    const t = setTimeout(() => done({ error: { name: 'NotAllowedError', message: 'Timed out' } }),
      Math.min(Math.max(Number(publicKey.timeout) || 300e3, 60e3), 600e3) + 5e3);
    addEventListener('message', on);
    signal?.addEventListener('abort', aborted);
    postMessage({ bwliteReq: id, kind, options: publicKey }, '*');
  });

  // Passkey autofill (mediation: conditional) stays with the browser.
  const wrap = (kind) => async function (o) {
    if (!o?.publicKey || o.mediation === 'conditional' || (o.signal && (!(o.signal instanceof AbortSignal) || o.signal.aborted))) return native[kind](o);
    let options;
    try { options = toJSON(o.publicKey); } catch { return native[kind](o); } // not something we can read: the browser's to judge
    const r = await ask(kind, options, o.signal);
    if (r.fallback) return native[kind](o);
    if (r.error) throw new DOMException(r.error.message, r.error.name);
    return credential(r.result);
  };
  c.create = wrap('create');
  c.get = wrap('get');
  // BW Lite is a user-verifying platform authenticator, so sites offer passkey creation even without Hello / Touch ID.
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
  const caps = PublicKeyCredential.getClientCapabilities?.bind(PublicKeyCredential);
  if (caps) PublicKeyCredential.getClientCapabilities = async () => ({ ...await caps(), userVerifyingPlatformAuthenticator: true });
})();
